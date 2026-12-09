import { isBlocked } from "./blocklist";
import { parsePlus, senderAllowed } from "./plus";
import { evaluateRules } from "./rules";
import type { Config, Env, Rule } from "./types";
import { withTimeout } from "./util";

export interface Ctx {
  sender: string;
  recipient: string;
  subject: string;
  headers?: Headers;
}

export interface Decision {
  action: "forward" | "reject";
  targets: string[];
  reason?: string;
  rule?: string;
  ntfy: string[];
  internalKind?: string;
  /** Set when a max.N policy applies: persist this as the new counter. */
  newCount?: number;
  debug: { regexMatch: boolean; expiry: string; max: string; count: number; rawPlus: string };
  steps: string[];
}

export type AuthVerdict = "pass" | "fail" | "none";

export function authVerdict(headers?: Headers): AuthVerdict {
  const h = headers?.get("authentication-results");
  if (!h) return "none";
  const v = h.toLowerCase();
  if (/dmarc=fail/.test(v)) return "fail";
  return /(dmarc|dkim|spf)=pass/.test(v) ? "pass" : "fail";
}

/** `you@gmail.com` + `internal-cc` -> `you+internal-cc@gmail.com`. Leaves addresses that already have a tag alone. */
export function tagAddress(address: string, tag: string): string {
  const at = address.lastIndexOf("@");
  if (at === -1) return address;
  const local = address.slice(0, at);
  return local.includes("+") ? address : `${local}+${tag}${address.slice(at)}`;
}

/**
 * Pure-ish routing decision. Reads KV (blocklist, kill switch, counters) but never writes,
 * so the admin "rule tester" can call it as a dry run.
 */
export async function decide(env: Env, cfg: Config, ctx: Ctx): Promise<Decision> {
  const { sender, recipient, subject } = ctx;
  const d: Decision = {
    action: "forward",
    targets: [],
    ntfy: [],
    debug: { regexMatch: false, expiry: "None", max: "None", count: 0, rawPlus: "None" },
    steps: [],
  };
  const reject = (reason: string, step: string, rule?: string): Decision => {
    d.action = "reject";
    d.reason = reason;
    d.rule = rule ?? d.rule;
    d.steps.push(step);
    return d;
  };

  // 1. internal.<kind>@ fast path: runs before everything else, no blocklist/expiry/limits.
  const ic = cfg.internal;
  if (ic.enabled) {
    const m = recipient.match(/^([^@+]+)@/);
    const local = m?.[1] ?? "";
    const prefix = `${ic.prefix}.`;
    const kind = local.startsWith(prefix) ? local.slice(prefix.length) : "";
    if (kind && ic.kinds.includes(kind)) {
      const own = ic.ownSenders.includes(sender);
      if (!own) return reject("Not authorised.", `internal.${kind}: sender not in own-senders list`, `internal.${kind}`);
      const verdict = authVerdict(ctx.headers);
      if (ic.auth !== "off" && (verdict === "fail" || (verdict === "none" && ic.auth === "strict"))) {
        return reject("Not authorised.", `internal.${kind}: sender authentication ${verdict}`, `internal.${kind}`);
      }
      d.internalKind = kind;
      d.rule = `internal.${kind}`;
      d.targets = [tagAddress(ic.inbox, `internal-${kind}`)];
      d.steps.push(`internal.${kind}: own sender (auth: ${verdict}) -> ${d.targets[0]}`);
      return d;
    }
  }

  // 2. Blocklist
  if (env.DB) {
    try {
      const hit = await isBlocked(env.DB, sender);
      if (hit) return reject("Sender blocked.", `blocklist: ${hit}`);
      if (await withTimeout(env.DB.get(`kill:${recipient}`))) return reject("Alias disabled.", "alias killed in admin");
    } catch (e) {
      console.error("Blocklist check failed, continuing:", (e as Error).message);
      d.steps.push("blocklist: lookup failed, continued");
    }
  }

  // 3. Rules
  const forward = new Set<string>();
  const ntfy = new Set<string>();
  const res = evaluateRules(cfg.rules, { sender, recipient, subject });
  res.forward.forEach((t) => forward.add(t));
  res.ntfy.forEach((t) => ntfy.add(t));
  if (res.matched.length) {
    d.debug.regexMatch = true;
    d.rule = res.matched.map((r: Rule) => r.name).join(", ");
    d.steps.push(`rules matched: ${d.rule}`);
  }
  if (res.reject) return reject(res.reject.reason, `rule "${res.reject.rule.name}" rejects`, res.reject.rule.name);

  // 4. Plus-address policy
  const plus = recipient.includes("+") ? parsePlus(recipient) : null;
  if (plus) {
    d.debug.rawPlus = plus.raw;
    if (plus.all) Object.values(cfg.addressMap).forEach((t) => forward.add(t));
    for (const code of plus.codes) {
      const t = cfg.addressMap[code];
      if (t) forward.add(t);
    }
    plus.ntfyTopics.forEach((t) => ntfy.add(t));
    if (plus.expiry) {
      d.debug.expiry = plus.expiry.toUTCString();
      if (new Date() > plus.expiry) return reject("Alias expired.", "plus: expired");
    }
    if (plus.onlyDomain && !senderAllowed(sender, plus.onlyDomain)) {
      return reject("Unauthorized sender.", `plus: sender not allowed (only.${plus.onlyDomain})`);
    }
    if (plus.maxUses && env.DB) {
      d.debug.max = String(plus.maxUses);
      try {
        const current = parseInt((await withTimeout(env.DB.get(`count:${recipient}`))) ?? "0", 10) || 0;
        d.debug.count = current + 1;
        if (current >= plus.maxUses) return reject("Limit reached.", `plus: limit ${plus.maxUses} reached`);
        d.newCount = current + 1;
      } catch (e) {
        console.error("Counter check failed, continuing:", (e as Error).message);
      }
    }
  }

  d.targets = [...forward];
  d.ntfy = [...ntfy];
  d.steps.push(d.targets.length ? `forward -> ${d.targets.join(", ")}` : "no targets, default address");
  return d;
}
