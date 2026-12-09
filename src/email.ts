import { writeLog, bumpCount } from "./activity";
import { decide, type Decision } from "./decide";
import { loadConfig } from "./store";
import { makeToken } from "./token";
import type { Env, LogEntry, Outcome } from "./types";
import { GLOBAL_TIMEOUT, withTimeout } from "./util";

const MAX_STORE_BYTES = 10 * 1024 * 1024;

async function readRaw(message: ForwardableEmailMessage): Promise<string> {
  try {
    if (!message.raw || message.rawSize > MAX_STORE_BYTES) return "(body unavailable or too large)";
    return await new Response(message.raw).text();
  } catch (e) {
    console.error("Failed to read raw email:", (e as Error).message);
    return "(body unavailable)";
  }
}

function ntfy(env: Env, ctx: ExecutionContext, topic: string, body: string, headers: Record<string, string>) {
  ctx.waitUntil(
    fetch(`${env.NTFY_BASE}/${topic}`, {
      method: "POST",
      body,
      headers,
      signal: AbortSignal.timeout(GLOBAL_TIMEOUT),
    }).catch((e) => console.error(`NTFY ${topic} failed:`, (e as Error).message)),
  );
}

export async function handleEmail(message: ForwardableEmailMessage, env: Env, ctx: ExecutionContext): Promise<void> {
  const sender = (message.from || "").toLowerCase();
  const recipient = (message.to || "").toLowerCase();
  const subject = message.headers.get("subject") || "";
  if (!sender || !recipient) {
    console.warn("Missing sender or recipient, cannot process email.");
    return;
  }

  const rawEmail = await readRaw(message);

  const log = (outcome: Outcome, d: Partial<Decision>, targets: string[], reason?: string) => {
    if (!env.DB) return;
    const entry: LogEntry = { at: new Date().toISOString(), sender, recipient, subject, outcome, rule: d.rule, targets, reason };
    ctx.waitUntil(writeLog(env.DB, entry).catch((e) => console.error("log write failed:", (e as Error).message)));
  };

  const storeAndNotify = async (reason: string) => {
    let viewUrl: string | null = null;
    try {
      const id = `${Date.now()}-${Math.random().toString(36).substring(2, 8)}`;
      await withTimeout(
        env.DB.put(
          `failed-email:${id}`,
          JSON.stringify({ storedAt: new Date().toUTCString(), reason, from: sender, to: recipient, subject, raw: rawEmail }),
          { expirationTtl: 60 * 60 * 24 * 7 },
        ),
      );
      const token = await makeToken(env.ADMIN_SECRET, "view-failed", id);
      viewUrl = `${env.WORKER_URL}/view-failed?id=${encodeURIComponent(id)}&token=${token}`;
    } catch (e) {
      console.error("Failed to store failed email in KV:", (e as Error).message);
    }
    ntfy(
      env,
      ctx,
      "m-fail",
      `DELIVERY FAILURE\nReason: ${reason}\nFrom: ${sender}\nTo: ${recipient}\nSubject: ${subject}${viewUrl ? `\nView email: ${viewUrl}` : ""}`,
      { Priority: "5", Title: "Email Delivery Failure" },
    );
  };

  // ---- Routing decision. Any error here falls back to DEFAULT_EMAIL. ----
  let decision: Decision;
  try {
    const cfg = await loadConfig(env.DB);
    decision = await decide(env, cfg, { sender, recipient, subject, headers: message.headers });
  } catch (e) {
    console.error("Routing error, falling back to DEFAULT_EMAIL:", e);
    decision = {
      action: "forward",
      targets: [],
      ntfy: [],
      debug: { regexMatch: false, expiry: "None", max: "None", count: 0, rawPlus: "None" },
      steps: ["routing error"],
    };
  }

  if (decision.action === "reject") {
    message.setReject(decision.reason ?? "Rejected.");
    console.log(`Rejected (${decision.steps.at(-1)}): ${sender} -> ${recipient}`);
    log("rejected", decision, [], decision.reason);
    return;
  }

  if (decision.newCount !== undefined && env.DB) {
    ctx.waitUntil(bumpCount(env.DB, recipient, decision.newCount).catch((e) => console.error("counter update failed:", e.message)));
  }

  const otp = subject.match(/\b\d{4,8}\b/);
  if (otp) ntfy(env, ctx, "m-otp", `OTP: ${otp[0]}\nFrom: ${sender}`, { Priority: "5", Title: "New OTP" });
  for (const topic of decision.ntfy) ntfy(env, ctx, topic, `From: ${sender}\nSub: ${subject}`, { Title: "New Email" });

  const targets = decision.targets.length ? decision.targets : [env.DEFAULT_EMAIL];

  // ---- Headers (best effort) ----
  const headers = new Headers(message.headers);
  try {
    const token = await makeToken(env.ADMIN_SECRET, "unsub", sender);
    const unsubUrl = `${env.WORKER_URL}/unsub?sender=${encodeURIComponent(sender)}&token=${token}`;
    const replyTo = headers.get("reply-to");
    if (replyTo) {
      const seen = new Set<string>();
      const deduped = replyTo
        .split(/[,;]/)
        .map((s) => s.trim())
        .filter(Boolean)
        .filter((p) => !seen.has(p.toLowerCase()) && seen.add(p.toLowerCase()));
      headers.set("reply-to", deduped.join(", "));
    }
    headers.set("List-Unsubscribe", `<${unsubUrl}>`);
    headers.set("List-Unsubscribe-Post", "List-Unsubscribe=One-Click");
    headers.set("X-VMD1-Unsubscribe", unsubUrl);
    headers.set("X-VMD1-Forwarder", "Active");
    headers.set("X-VMD1-Debug-Regex-Match", decision.debug.regexMatch ? "Yes" : "No");
    headers.set("X-VMD1-Debug-Forward-To", targets.join(", "));
    headers.set("X-VMD1-Debug-Expiry", decision.debug.expiry);
    headers.set("X-VMD1-Debug-Max", decision.debug.max);
    headers.set("X-VMD1-Debug-Count", String(decision.debug.count));
    headers.set("X-VMD1-Debug-Raw-Plus", decision.debug.rawPlus);
    if (decision.internalKind) headers.set("X-VMD1-Internal", decision.internalKind);
  } catch (e) {
    console.error("Error setting custom headers (non-critical):", (e as Error).message);
  }

  // ---- Resilient forwarding ----
  const delivered: string[] = [];
  const failed: string[] = [];
  for (const target of targets) {
    try {
      await message.forward(target, headers);
      delivered.push(target);
    } catch (e) {
      console.error(`Forward failed for ${target} from ${sender}: ${(e as Error).message}`);
      failed.push(target);
    }
  }

  let outcome: Outcome = "forwarded";
  let reason: string | undefined;
  if (failed.length && delivered.length) {
    reason = `Partial failure: ${failed.join(", ")}`;
    ctx.waitUntil(storeAndNotify(reason));
  } else if (!delivered.length) {
    outcome = "failed";
    reason = `All targets failed: ${failed.join(", ")}`;
    let ok = false;
    if (!failed.includes(env.DEFAULT_EMAIL)) {
      try {
        await message.forward(env.DEFAULT_EMAIL, headers);
        delivered.push(env.DEFAULT_EMAIL);
        outcome = "fallback";
        ok = true;
      } catch (e) {
        console.error("DEFAULT_EMAIL fallback failed:", (e as Error).message);
      }
    }
    if (!ok) {
      ctx.waitUntil(storeAndNotify(reason));
      try {
        await message.forward(env.LAST_RESORT_EMAIL, headers);
        delivered.push(env.LAST_RESORT_EMAIL);
        outcome = "fallback";
      } catch (e) {
        console.error(`TOTAL FAILURE for ${sender}:`, (e as Error).message);
      }
    }
  }
  log(outcome, decision, delivered, reason);
}
