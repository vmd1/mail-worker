import { bumpCount, listAliases, listLogs } from "./activity";
import { addBlock, listBlocks, removeBlock } from "./blocklist";
import {
  checkPassword,
  clearCookie,
  clearLoginFailures,
  createSessionCookie,
  getSession,
  loginAttemptsExceeded,
  recordLoginFailure,
  type Session,
} from "./auth";
import { decide } from "./decide";
import { buildAlias } from "./plus";
import { validateConfig } from "./rules";
import { listVersions, loadConfig, rollbackTo, saveConfig } from "./store";
import type { Config, Env, Matcher, Rule } from "./types";
import { escapeHtml as h, randomId, safeEqual, withTimeout } from "./util";
import { html, layout, loginPage, postForm } from "./ui";

const redirect = (base: string, page: string, msg?: string, error = false) =>
  new Response(null, {
    status: 303,
    headers: { Location: `${base}/admin/${page}${msg ? `?${error ? "err" : "ok"}=${encodeURIComponent(msg)}` : ""}` },
  });

const list = (s: string) => s.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
function parseMatcher(form: FormData, name: string): Matcher | undefined {
  const value = String(form.get(`${name}_value`) ?? "").trim();
  return value ? { type: String(form.get(`${name}_type`)) as Matcher["type"], value } : undefined;
}

export async function handleAdmin(request: Request, env: Env, path: string, base: string): Promise<Response> {
  const url = new URL(request.url);
  const ip = request.headers.get("cf-connecting-ip") ?? "unknown";

  if (path === "/admin/login" && request.method === "POST") {
    if (await loginAttemptsExceeded(env, ip)) return html(loginPage(base, "Too many attempts. Try again later."), 429);
    const form = await request.formData();
    if (!(await checkPassword(env, String(form.get("password") ?? "")))) {
      await recordLoginFailure(env, ip);
      return html(loginPage(base, "Wrong password."), 401);
    }
    await clearLoginFailures(env, ip);
    const { cookie } = await createSessionCookie(env);
    return new Response(null, { status: 303, headers: { Location: `${base}/admin/activity`, "Set-Cookie": cookie } });
  }

  const session = await getSession(request, env);
  if (!session) return html(loginPage(base), path === "/admin" || path === "/admin/" ? 200 : 401);
  if (path === "/admin" || path === "/admin/") return redirect(base, "activity");

  let form: FormData | null = null;
  if (request.method === "POST") {
    form = await request.formData();
    if (!safeEqual(String(form.get("csrf") ?? ""), session.csrf)) return new Response("Bad CSRF token", { status: 403 });
    if (path === "/admin/logout") {
      return new Response(null, { status: 303, headers: { Location: `${base}/admin`, "Set-Cookie": clearCookie } });
    }
    return handleAction(path, form, env, base, session);
  }

  const flash = url.searchParams.get("ok")
    ? { msg: url.searchParams.get("ok")! }
    : url.searchParams.get("err")
      ? { msg: url.searchParams.get("err")!, error: true }
      : undefined;
  const page = await renderPage(path, url, env, base, session);
  return page
    ? html(layout(page.title, base, page.body, flash, { path, csrf: session.csrf, lead: page.lead }))
    : new Response("Not found", { status: 404 });
}

const OUTCOME: Record<string, { label: string; cls: "ok" | "bad" | "warn" }> = {
  forwarded: { label: "Delivered", cls: "ok" },
  fallback: { label: "Used fallback", cls: "warn" },
  rejected: { label: "Rejected", cls: "bad" },
  failed: { label: "Failed", cls: "bad" },
};

const fmtTime = (iso: string) => {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "" : `${d.toLocaleString("en-GB", { timeZone: "UTC", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" })}`;
};
const empty = (cols: number, text: string) => `<tr><td colspan="${cols}" class="empty">${text}</td></tr>`;
const table = (head: string[], rows: string) =>
  `<div class="panel flush"><div class="scroll"><table><thead><tr>${head.map((x) => `<th>${x}</th>`).join("")}</tr></thead><tbody>${rows}</tbody></table></div></div>`;
const hidden = (name: string, value: string) => `<input type="hidden" name="${name}" value="${h(value)}">`;
const field = (label: string, control: string, hint?: string) =>
  `<div class="field"><span>${label}${hint ? ` <small>${hint}</small>` : ""}</span>${control}</div>`;
const check = (name: string, label: string, on: boolean) => `<label><input type="checkbox" name="${name}"${on ? " checked" : ""}>${label}</label>`;

type Page = { title: string; body: string; lead?: string };

async function renderPage(path: string, url: URL, env: Env, base: string, s: Session): Promise<Page | null> {
  const cfg = await loadConfig(env.DB, { fresh: true });
  const f = (action: string, inner: string, inline = false) => postForm(`${base}/admin/${action}`, s.csrf, inner, { inline });
  const btn = (action: string, fields: Record<string, string>, label: string, cls = "ghost") =>
    f(action, `${Object.entries(fields).map(([k, v]) => hidden(k, v)).join("")}<button class="${cls}">${label}</button>`, true);

  switch (path) {
    case "/admin/activity": {
      const logs = await listLogs(env.DB, 100);
      const rows = logs
        .map((l) => {
          const o = OUTCOME[l.outcome] ?? { label: l.outcome, cls: "warn" as const };
          const detail = l.reason ? `<div class="muted small">${h(l.reason)}</div>` : l.targets.length ? `<div class="muted small">to ${h(l.targets.join(", "))}</div>` : "";
          return `<tr class="${o.cls}"><td class="nowrap muted small">${h(fmtTime(l.at))}</td>
<td><div class="route"><i></i><span>${h(l.sender)}</span><span class="to">${h(l.recipient)}</span><i></i></div></td>
<td class="subj">${h(l.subject) || '<span class="muted">(no subject)</span>'}${l.rule ? `<div class="muted small">rule: ${h(l.rule)}</div>` : ""}</td>
<td><span class="chip ${o.cls}">${o.label}</span>${detail}</td>
<td>${l.outcome !== "rejected" ? btn("blocklist/add", { target: l.sender, reason: "Blocked from activity" }, "Block sender", "ghost danger") : ""}</td></tr>`;
        })
        .join("");
      return {
        title: "Activity",
        lead: "Every message from the last 14 days, newest first. Times are UTC.",
        body: table(["Time", "From and to", "Subject", "Result", ""], rows || empty(5, "No mail yet. Send a message to one of your addresses and it will show up here.")),
      };
    }
    case "/admin/rules": {
      const rows = cfg.rules
        .map(
          (r, i) => `<tr><td class="muted">${i + 1}</td><td><a href="${base}/admin/rules/edit?id=${encodeURIComponent(r.id)}"><b>${h(r.name)}</b></a></td>
<td><code>${h(r.match.recipient.value)}</code> <span class="muted small">${h(r.match.recipient.type)}</span></td>
<td>${r.reject ? `<span class="chip bad">Reject</span> <span class="muted small">${h(r.reject)}</span>` : h(r.forward.join(", ")) || '<span class="muted">no targets</span>'}</td>
<td><span class="chip ${r.enabled ? "ok" : "off"}">${r.enabled ? "On" : "Off"}</span></td>
<td><div class="actions">${btn("rules/toggle", { id: r.id }, r.enabled ? "Turn off" : "Turn on")}${btn("rules/move", { id: r.id, dir: "up" }, "Move up")}${btn("rules/move", { id: r.id, dir: "down" }, "Move down")}${btn("rules/delete", { id: r.id }, "Delete", "ghost danger")}</div></td></tr>`,
        )
        .join("");
      return {
        title: "Rules",
        lead: 'Checked from top to bottom. Every matching rule adds its targets, until one rejects the message or is set to stop.',
        body: `<p><a class="btn primary" href="${base}/admin/rules/edit">New rule</a></p>${table(["#", "Name", "Matches", "Does", "", ""], rows || empty(6, "No rules yet. Mail goes to your default address."))}`,
      };
    }
    case "/admin/rules/edit": {
      const r = cfg.rules.find((x) => x.id === url.searchParams.get("id"));
      const matcher = (name: string, m: Matcher | undefined, label: string, hint?: string) =>
        field(label, `<div class="pair"><select name="${name}_type" aria-label="${label} match type">${["exact", "glob", "regex"].map((t) => `<option${m?.type === t ? " selected" : ""}>${t}</option>`).join("")}</select>
<input name="${name}_value" aria-label="${label}" value="${h(m?.value ?? "")}"${name === "recipient" ? " required" : ""}></div>`, hint);
      return {
        title: r ? `Edit rule: ${r.name}` : "New rule",
        lead: "Glob uses * as a wildcard, for example <code>*.sf.edu@vmd1.dev</code>. Regex is case-insensitive.",
        body: `<div class="panel">${f(
          "rules/save",
          `${hidden("id", r?.id ?? "")}<div class="fields">
${field("Name", `<input name="name" value="${h(r?.name ?? "")}" required>`)}
<div class="checks">${check("enabled", "Rule is on", !r || r.enabled)}${check("stop", "Stop checking later rules after this one", !!r?.stop)}</div>
${matcher("recipient", r?.match.recipient, "Recipient address")}
${matcher("sender", r?.match.sender, "Sender", "optional")}
${matcher("subject", r?.match.subject, "Subject", "optional")}
${field("Forward to", `<textarea name="forward" rows="2">${h(r?.forward.join(", ") ?? "")}</textarea>`, "separate addresses with commas or spaces")}
${field("Reject with message", `<input name="reject" value="${h(r?.reject ?? "")}">`, "leave empty to forward instead")}
${field("Notify ntfy topics", `<input name="ntfy" value="${h(r?.ntfy.join(", ") ?? "")}">`, "without the m- prefix")}
<div class="bar"><button class="primary">Save rule</button><a href="${base}/admin/rules">Cancel</a></div></div>`,
        )}</div>`,
      };
    }
    case "/admin/addresses": {
      const lines = Object.entries(cfg.addressMap).map(([k, v]) => `${k} = ${v}`).join("\n");
      return {
        title: "Address map",
        lead: "Short codes you can use in an alias, like <code>name+fwd.1009@</code>. One <code>code = address</code> per line.",
        body: `<div class="panel">${f("addresses/save", `<div class="fields">${field("Codes", `<textarea name="map" rows="12">${h(lines)}</textarea>`)}<div><button class="primary">Save address map</button></div></div>`)}</div>`,
      };
    }
    case "/admin/internal": {
      const i = cfg.internal;
      return {
        title: "Internal addresses",
        lead: `Mail to <code>${h(i.prefix)}.&lt;kind&gt;@</code> skips the blocklist, expiry and limits, and lands in your inbox as <code>${h(i.inbox.split("@")[0] ?? "")}+internal-&lt;kind&gt;@…</code>. Match that address in a Gmail filter to mark it important. Only the senders listed here can use it.`,
        body: `<div class="panel">${f(
          "internal/save",
          `<div class="fields"><div class="checks">${check("enabled", "Internal addresses are on", i.enabled)}</div>
${field("Prefix", `<input name="prefix" value="${h(i.prefix)}">`)}
${field("Kinds", `<input name="kinds" value="${h(i.kinds.join(", "))}">`, "for example fwds, cc, bcc")}
${field("Your inbox", `<input name="inbox" value="${h(i.inbox)}">`)}
${field("Check sender authentication", `<select name="auth">${[["off", "off"], ["if-present", "if-present"], ["strict", "strict"]].map(([v]) => `<option${i.auth === v ? " selected" : ""}>${v}</option>`).join("")}</select>`, "if-present rejects only when the check fails")}
${field("Your sending addresses", `<textarea name="ownSenders" rows="5">${h(i.ownSenders.join("\n"))}</textarea>`, "one per line")}
<div><button class="primary">Save settings</button></div></div>`,
        )}</div>`,
      };
    }
    case "/admin/blocklist": {
      const blocks = await listBlocks(env.DB);
      const rows = blocks
        .map(
          (b) => `<tr><td><b>${h(b.target)}</b></td><td>${h(b.info.reason)}</td><td class="nowrap muted small">${h(b.info.at.slice(0, 10))}</td><td class="muted small">${h(b.info.source)}</td>
<td>${btn("blocklist/remove", { target: b.target }, "Unblock")}</td></tr>`,
        )
        .join("");
      return {
        title: "Blocklist",
        lead: "Blocked senders are rejected. A bare domain like <code>spam.com</code> also covers its subdomains.",
        body: `<div class="panel">${f("blocklist/add", `<div class="bar"><input name="target" aria-label="Address or domain" placeholder="user@example.com, *@example.com or example.com" class="grow" required><input name="reason" aria-label="Reason" placeholder="Reason (optional)"><button class="primary">Block</button></div>`)}</div>${table(["Blocked", "Reason", "Since", "Added by", ""], rows || empty(5, "Nothing blocked. Use Block sender on the Activity page, or the unsubscribe link in any forwarded email."))}`,
      };
    }
    case "/admin/aliases": {
      const aliases = await listAliases(env.DB);
      const domain = url.searchParams.get("domain") ?? "vmd1.dev";
      const local = url.searchParams.get("local");
      const q = (k: string) => h(url.searchParams.get(k) ?? "");
      const generated = local
        ? buildAlias({
            local,
            domain,
            forward: list(url.searchParams.get("fwd") ?? ""),
            ntfy: list(url.searchParams.get("ntfy") ?? ""),
            expires: url.searchParams.get("exp") || undefined,
            maxUses: parseInt(url.searchParams.get("max") ?? "", 10) || undefined,
            onlyDomain: url.searchParams.get("only") || undefined,
          })
        : "";
      const rows = aliases
        .map(
          (a) => `<tr><td><code>${h(a.address)}</code></td><td>${a.uses}</td><td><span class="chip ${a.killed ? "bad" : "ok"}">${a.killed ? "Disabled" : "Live"}</span></td>
<td><div class="actions">${btn("aliases/reset", { address: a.address }, "Reset count")}${a.killed ? btn("aliases/revive", { address: a.address }, "Turn back on") : btn("aliases/kill", { address: a.address }, "Disable", "ghost danger")}</div></td></tr>`,
        )
        .join("");
      const known = Object.keys(cfg.addressMap).join(", ");
      return {
        title: "Aliases",
        lead: "Build a throwaway address with an expiry, a use limit or a sender restriction, then copy it.",
        body: `<div class="panel"><form method="get" action="${base}/admin/aliases" class="fields">
<div class="bar"><div class="field grow"><span>Name</span><input name="local" aria-label="Name" value="${q("local")}" required></div><div class="field"><span>Domain</span><input name="domain" value="${h(domain)}"></div></div>
<div class="bar"><div class="field"><span>Forward to <small>codes: ${h(known) || "none yet"}</small></span><input name="fwd" value="${q("fwd")}"></div><div class="field"><span>ntfy topics</span><input name="ntfy" value="${q("ntfy")}"></div></div>
<div class="bar"><div class="field"><span>Expires</span><input type="date" name="exp" value="${q("exp")}"></div><div class="field"><span>Max uses</span><input type="number" min="1" name="max" value="${q("max")}"></div><div class="field"><span>Only from domain</span><input name="only" value="${q("only")}"></div></div>
<div><button class="primary">Build address</button></div></form>
${generated ? `<p class="copy"><input readonly aria-label="Generated address" value="${h(generated)}"></p><p class="muted small">Select the address and copy it.</p>` : ""}</div>
<h2>Aliases with a use limit or kill switch</h2>
${table(["Address", "Uses", "State", ""], rows || empty(4, "None yet. Aliases appear here after their first use, or when you disable one."))}
<div class="panel">${f("aliases/kill", `<div class="bar"><input name="address" aria-label="Alias address" class="grow" placeholder="Full alias address to disable" required><button class="danger">Disable alias</button></div>`)}</div>`,
      };
    }
    case "/admin/tester": {
      const sender = (url.searchParams.get("sender") ?? "").toLowerCase();
      const recipient = (url.searchParams.get("recipient") ?? "").toLowerCase();
      const subject = url.searchParams.get("subject") ?? "";
      let result = "";
      if (sender && recipient) {
        const d = await decide(env, cfg, { sender, recipient, subject });
        const verdict = d.action === "reject" ? `<span class="chip bad">Rejected</span> <span class="muted">${h(d.reason ?? "")}</span>` : '<span class="chip ok">Delivered</span>';
        result = `<h2>Result</h2><div class="panel"><p>${verdict}</p><pre>${h(
          [`goes to:  ${d.action === "reject" ? "-" : d.targets.join(", ") || "your default address"}`, `ntfy:     ${d.ntfy.join(", ") || "-"}`, "", ...d.steps.map((x) => `- ${x}`)].join("\n"),
        )}</pre><p class="muted small">Dry run: nothing was sent and no counters changed.</p></div>`;
      }
      return {
        title: "Rule tester",
        lead: "See what would happen to a message without sending it.",
        body: `<div class="panel"><form method="get" action="${base}/admin/tester" class="bar"><input name="sender" aria-label="Sender" placeholder="From address" value="${h(sender)}" required><input name="recipient" aria-label="Recipient" placeholder="To address" value="${h(recipient)}" required><input name="subject" aria-label="Subject" placeholder="Subject (optional)" value="${h(subject)}"><button class="primary">Test</button></form></div>${result}`,
      };
    }
    case "/admin/history": {
      const versions = await listVersions(env.DB);
      const rows = versions
        .map(
          (v, i) => `<tr><td><b>v${v.version}</b></td><td class="nowrap muted small">${h(fmtTime(v.savedAt))}</td><td>${h(v.note)}</td><td>${v.config.rules.length} rules</td>
<td>${i === 0 ? '<span class="chip ok">Current</span>' : btn("history/rollback", { version: String(v.version) }, "Restore")}</td></tr>`,
        )
        .join("");
      return {
        title: "History",
        lead: "The last 10 saved versions of your rules and settings. Restoring one saves it as a new version.",
        body: table(["Version", "Saved (UTC)", "Change", "", ""], rows || empty(5, "Nothing saved yet.")),
      };
    }
    case "/admin/config":
      return {
        title: "Import and export",
        lead: "This is your full configuration as JSON. Edit it and import to replace everything; it is checked first and saved as a new version.",
        body: `<div class="panel">${f("config/import", `<div class="fields" style="max-width:none">${field("Configuration", `<textarea name="json" rows="24">${h(JSON.stringify(cfg, null, 2))}</textarea>`)}<div><button class="primary">Import</button></div></div>`)}</div>`,
      };
    default:
      return null;
  }
}

async function handleAction(path: string, form: FormData, env: Env, base: string, _s: Session): Promise<Response> {
  const field = (k: string) => String(form.get(k) ?? "").trim();
  const mutate = async (page: string, note: string, fn: (c: Config) => void): Promise<Response> => {
    try {
      const cfg = structuredClone(await loadConfig(env.DB, { fresh: true }));
      fn(cfg);
      await saveConfig(env.DB, cfg, note);
      return redirect(base, page, `Saved: ${note}`);
    } catch (e) {
      return redirect(base, page, (e as Error).message, true);
    }
  };

  switch (path) {
    case "/admin/rules/save": {
      const id = field("id") || randomId();
      const rule: Rule = {
        id,
        name: field("name"),
        enabled: form.get("enabled") === "on",
        stop: form.get("stop") === "on",
        match: {
          recipient: parseMatcher(form, "recipient") ?? { type: "exact", value: "" },
          sender: parseMatcher(form, "sender"),
          subject: parseMatcher(form, "subject"),
        },
        forward: list(field("forward")),
        reject: field("reject") || undefined,
        ntfy: list(field("ntfy")),
      };
      return mutate("rules", `Rule "${rule.name}"`, (c) => {
        const i = c.rules.findIndex((r) => r.id === id);
        if (i === -1) c.rules.push(rule);
        else c.rules[i] = rule;
      });
    }
    case "/admin/rules/toggle":
      return mutate("rules", "Toggled rule", (c) => {
        const r = c.rules.find((x) => x.id === field("id"));
        if (r) r.enabled = !r.enabled;
      });
    case "/admin/rules/move":
      return mutate("rules", "Reordered rules", (c) => {
        const i = c.rules.findIndex((x) => x.id === field("id"));
        const j = field("dir") === "up" ? i - 1 : i + 1;
        const a = c.rules[i];
        const b = c.rules[j];
        if (a && b) {
          c.rules[i] = b;
          c.rules[j] = a;
        }
      });
    case "/admin/rules/delete":
      return mutate("rules", "Deleted rule", (c) => {
        c.rules = c.rules.filter((r) => r.id !== field("id"));
      });
    case "/admin/addresses/save":
      return mutate("addresses", "Address map", (c) => {
        const map: Record<string, string> = {};
        for (const line of field("map").split("\n")) {
          const [k, v] = line.split("=").map((x) => x.trim());
          if (k && v) map[k] = v;
        }
        c.addressMap = map;
      });
    case "/admin/internal/save":
      return mutate("internal", "Internal addresses", (c) => {
        c.internal = {
          enabled: form.get("enabled") === "on",
          prefix: field("prefix"),
          kinds: list(field("kinds")),
          inbox: field("inbox"),
          auth: field("auth") as Config["internal"]["auth"],
          ownSenders: list(field("ownSenders")).map((x) => x.toLowerCase()),
        };
      });
    case "/admin/blocklist/add":
      if (!field("target")) return redirect(base, "blocklist", "Target required", true);
      await addBlock(env.DB, field("target"), field("reason") || "Blocked in admin", "admin");
      return redirect(base, "blocklist", `Blocked ${field("target")}`);
    case "/admin/blocklist/remove":
      await removeBlock(env.DB, field("target"));
      return redirect(base, "blocklist", `Unblocked ${field("target")}`);
    case "/admin/aliases/kill":
      await withTimeout(env.DB.put(`kill:${field("address").toLowerCase()}`, "1"));
      return redirect(base, "aliases", "Alias killed");
    case "/admin/aliases/revive":
      await withTimeout(env.DB.delete(`kill:${field("address").toLowerCase()}`));
      return redirect(base, "aliases", "Alias revived");
    case "/admin/aliases/reset":
      await bumpCount(env.DB, field("address").toLowerCase(), 0);
      return redirect(base, "aliases", "Counter reset");
    case "/admin/history/rollback":
      try {
        const v = await rollbackTo(env.DB, parseInt(field("version"), 10));
        return redirect(base, "history", `Rolled back (now v${v.version})`);
      } catch (e) {
        return redirect(base, "history", (e as Error).message, true);
      }
    case "/admin/config/import":
      try {
        validateConfig(JSON.parse(field("json")));
        await saveConfig(env.DB, JSON.parse(field("json")), "Imported JSON");
        return redirect(base, "config", "Imported");
      } catch (e) {
        return redirect(base, "config", (e as Error).message, true);
      }
    default:
      return new Response("Not found", { status: 404 });
  }
}
