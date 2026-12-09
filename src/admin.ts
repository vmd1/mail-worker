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
const matcherField = (name: string, m?: Matcher) =>
  `<select name="${name}_type">${["exact", "glob", "regex"].map((t) => `<option${m?.type === t ? " selected" : ""}>${t}</option>`).join("")}</select>
   <input name="${name}_value" value="${h(m?.value ?? "")}" size="40" placeholder="${name}">`;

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
  return page ? html(layout(page.title, base, page.body + postForm(`${base}/admin/logout`, session.csrf, "<button>Log out</button>"), flash)) : new Response("Not found", { status: 404 });
}

async function renderPage(path: string, url: URL, env: Env, base: string, s: Session): Promise<{ title: string; body: string } | null> {
  const cfg = await loadConfig(env.DB, { fresh: true });
  const f = (action: string, inner: string, inline = false) => postForm(`${base}/admin/${action}`, s.csrf, inner, { inline });

  switch (path) {
    case "/admin/activity": {
      const logs = await listLogs(env.DB, 100);
      const rows = logs
        .map(
          (l) => `<tr><td>${h(l.at.slice(0, 19).replace("T", " "))}</td><td>${h(l.outcome)}</td><td>${h(l.sender)}</td><td>${h(l.recipient)}</td>
<td>${h(l.subject)}</td><td>${h(l.rule ?? "")}</td><td>${h(l.targets.join(", "))}${l.reason ? `<br><span class="muted">${h(l.reason)}</span>` : ""}</td>
<td>${l.outcome !== "rejected" ? f("blocklist/add", `<input type="hidden" name="target" value="${h(l.sender)}"><input type="hidden" name="reason" value="Blocked from activity"><button class="danger">block</button>`, true) : ""}</td></tr>`,
        )
        .join("");
      return {
        title: "Activity (last 14 days)",
        body: `<table><tr><th>time (UTC)</th><th>outcome</th><th>from</th><th>to</th><th>subject</th><th>rule</th><th>targets</th><th></th></tr>${rows || '<tr><td colspan="8" class="muted">No activity yet.</td></tr>'}</table>`,
      };
    }
    case "/admin/rules": {
      const rows = cfg.rules
        .map(
          (r, i) => `<tr><td>${i + 1}</td><td><a href="${base}/admin/rules/edit?id=${encodeURIComponent(r.id)}">${h(r.name)}</a></td>
<td>${h(r.match.recipient.type)}: ${h(r.match.recipient.value)}</td><td>${h(r.reject ? `reject: ${r.reject}` : r.forward.join(", "))}</td><td>${r.enabled ? "on" : "off"}</td>
<td>${f("rules/toggle", `<input type="hidden" name="id" value="${h(r.id)}"><button>${r.enabled ? "disable" : "enable"}</button>`, true)}
${f("rules/move", `<input type="hidden" name="id" value="${h(r.id)}"><input type="hidden" name="dir" value="up"><button>↑</button>`, true)}
${f("rules/move", `<input type="hidden" name="id" value="${h(r.id)}"><input type="hidden" name="dir" value="down"><button>↓</button>`, true)}
${f("rules/delete", `<input type="hidden" name="id" value="${h(r.id)}"><button class="danger">delete</button>`, true)}</td></tr>`,
        )
        .join("");
      return {
        title: "Rules",
        body: `<p class="muted">Evaluated top to bottom. All matching rules add their targets unless one rejects or has "stop".</p>
<table><tr><th>#</th><th>name</th><th>recipient</th><th>action</th><th></th><th></th></tr>${rows}</table><p><a href="${base}/admin/rules/edit">+ new rule</a></p>`,
      };
    }
    case "/admin/rules/edit": {
      const id = url.searchParams.get("id");
      const r = cfg.rules.find((x) => x.id === id);
      return {
        title: r ? `Edit rule: ${r.name}` : "New rule",
        body: f(
          "rules/save",
          `<input type="hidden" name="id" value="${h(r?.id ?? "")}">
<div class="row">name <input name="name" value="${h(r?.name ?? "")}" required></div>
<div class="row"><label><input type="checkbox" name="enabled"${!r || r.enabled ? " checked" : ""}> enabled</label>
<label><input type="checkbox" name="stop"${r?.stop ? " checked" : ""}> stop after match</label></div>
<div class="row">recipient ${matcherField("recipient", r?.match.recipient)}</div>
<div class="row">sender (optional) ${matcherField("sender", r?.match.sender)}</div>
<div class="row">subject (optional) ${matcherField("subject", r?.match.subject)}</div>
<div class="row">forward to (comma/space separated)<br><textarea name="forward" rows="2">${h(r?.forward.join(", ") ?? "")}</textarea></div>
<div class="row">reject with message (leave empty to forward) <input name="reject" value="${h(r?.reject ?? "")}" size="40"></div>
<div class="row">ntfy topics (without the m- prefix) <input name="ntfy" value="${h(r?.ntfy.join(", ") ?? "")}"></div>
<button>Save</button>`,
        ),
      };
    }
    case "/admin/addresses": {
      const lines = Object.entries(cfg.addressMap).map(([k, v]) => `${k} = ${v}`).join("\n");
      return {
        title: "Address map",
        body: `<p class="muted">Codes used in <code>+fwd.&lt;code&gt;</code>. One <code>code = address</code> per line.</p>${f("addresses/save", `<textarea name="map" rows="12">${h(lines)}</textarea><br><button>Save</button>`)}`,
      };
    }
    case "/admin/internal": {
      const i = cfg.internal;
      return {
        title: "Internal addresses",
        body: `<p class="muted">${h(i.prefix)}.&lt;kind&gt;@ bypasses blocklist, expiry and limits and delivers to your inbox with a Gmail plus-tag (<code>${h(i.inbox.split("@")[0] ?? "")}+internal-&lt;kind&gt;@…</code>) so a Gmail filter on <code>deliveredto:</code> can mark it important. Only senders in the list below may use it.</p>
${f(
  "internal/save",
  `<div class="row"><label><input type="checkbox" name="enabled"${i.enabled ? " checked" : ""}> enabled</label></div>
<div class="row">prefix <input name="prefix" value="${h(i.prefix)}"> kinds <input name="kinds" value="${h(i.kinds.join(", "))}"></div>
<div class="row">your inbox <input name="inbox" value="${h(i.inbox)}" size="40"></div>
<div class="row">sender authentication <select name="auth">${["off", "if-present", "strict"].map((a) => `<option${i.auth === a ? " selected" : ""}>${a}</option>`).join("")}</select></div>
<div class="row">own senders (one per line)<br><textarea name="ownSenders" rows="5">${h(i.ownSenders.join("\n"))}</textarea></div><button>Save</button>`,
)}`,
      };
    }
    case "/admin/blocklist": {
      const blocks = await listBlocks(env.DB);
      const rows = blocks
        .map(
          (b) => `<tr><td>${h(b.target)}</td><td>${h(b.info.reason)}</td><td>${h(b.info.at.slice(0, 10))}</td><td>${h(b.info.source)}</td>
<td>${f("blocklist/remove", `<input type="hidden" name="target" value="${h(b.target)}"><button>unblock</button>`, true)}</td></tr>`,
        )
        .join("");
      return {
        title: "Blocklist",
        body: `<table><tr><th>target</th><th>reason</th><th>since</th><th>source</th><th></th></tr>${rows || '<tr><td colspan="5" class="muted">Empty.</td></tr>'}</table>
${f("blocklist/add", `<div class="row"><input name="target" placeholder="user@x.com, *@x.com or x.com" size="34" required><input name="reason" placeholder="reason" size="30"><button>Block</button></div>`)}
<p class="muted">A bare domain blocks that domain and its subdomains.</p>`,
      };
    }
    case "/admin/aliases": {
      const aliases = await listAliases(env.DB);
      const domain = url.searchParams.get("domain") ?? "vmd1.dev";
      const local = url.searchParams.get("local");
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
          (a) => `<tr><td>${h(a.address)}</td><td>${a.uses}</td><td>${a.killed ? "killed" : "live"}</td><td>
${f("aliases/reset", `<input type="hidden" name="address" value="${h(a.address)}"><button>reset count</button>`, true)}
${f(a.killed ? "aliases/revive" : "aliases/kill", `<input type="hidden" name="address" value="${h(a.address)}"><button class="${a.killed ? "" : "danger"}">${a.killed ? "revive" : "kill"}</button>`, true)}</td></tr>`,
        )
        .join("");
      const known = Object.keys(cfg.addressMap).join(", ");
      return {
        title: "Aliases",
        body: `<form method="get" action="${base}/admin/aliases"><div class="row">
<input name="local" placeholder="local part" value="${h(local ?? "")}" required> @ <input name="domain" value="${h(domain)}">
<input name="fwd" placeholder="fwd codes (${h(known)})" value="${h(url.searchParams.get("fwd") ?? "")}" size="26">
<input name="ntfy" placeholder="ntfy topics" size="12" value="${h(url.searchParams.get("ntfy") ?? "")}">
<input type="date" name="exp" value="${h(url.searchParams.get("exp") ?? "")}">
<input type="number" min="1" name="max" placeholder="max uses" style="width:6rem" value="${h(url.searchParams.get("max") ?? "")}">
<input name="only" placeholder="only domain" size="14" value="${h(url.searchParams.get("only") ?? "")}">
<button>Generate</button></div></form>
${generated ? `<p>Copy: <input readonly size="${generated.length + 2}" value="${h(generated)}"></p>` : ""}
<table><tr><th>alias with a use limit or kill switch</th><th>uses</th><th>state</th><th></th></tr>${rows || '<tr><td colspan="4" class="muted">None yet.</td></tr>'}</table>
${f("aliases/kill", `<div class="row"><input name="address" placeholder="full alias address to kill" size="40" required><button class="danger">Kill</button></div>`)}`,
      };
    }
    case "/admin/tester": {
      const sender = (url.searchParams.get("sender") ?? "").toLowerCase();
      const recipient = (url.searchParams.get("recipient") ?? "").toLowerCase();
      const subject = url.searchParams.get("subject") ?? "";
      let result = "";
      if (sender && recipient) {
        const d = await decide(env, cfg, { sender, recipient, subject });
        result = `<h2>Result (dry run)</h2><pre>${h(
          [`action:  ${d.action}${d.reason ? ` (${d.reason})` : ""}`, `targets: ${d.targets.join(", ") || "(default address)"}`, `ntfy:    ${d.ntfy.join(", ") || "-"}`, "", ...d.steps.map((x) => `- ${x}`)].join("\n"),
        )}</pre>`;
      }
      return {
        title: "Rule tester",
        body: `<form method="get" action="${base}/admin/tester"><div class="row"><input name="sender" placeholder="sender" value="${h(sender)}" size="28" required>
<input name="recipient" placeholder="recipient" value="${h(recipient)}" size="34" required><input name="subject" placeholder="subject" value="${h(subject)}" size="24"><button>Test</button></div></form>${result}`,
      };
    }
    case "/admin/history": {
      const versions = await listVersions(env.DB);
      const rows = versions
        .map(
          (v, i) => `<tr><td>v${v.version}</td><td>${h(v.savedAt.slice(0, 19).replace("T", " "))}</td><td>${h(v.note)}</td><td>${v.config.rules.length} rules</td>
<td>${i === 0 ? '<span class="muted">current</span>' : f("history/rollback", `<input type="hidden" name="version" value="${v.version}"><button>roll back</button>`, true)}</td></tr>`,
        )
        .join("");
      return { title: "Config history (last 10)", body: `<table><tr><th>version</th><th>saved (UTC)</th><th>note</th><th></th><th></th></tr>${rows || '<tr><td colspan="5" class="muted">No saved versions.</td></tr>'}</table>` };
    }
    case "/admin/config":
      return {
        title: "Import / export",
        body: `<p class="muted">Validated before saving. A new version is created, so you can roll back.</p>${f("config/import", `<textarea name="json" rows="24">${h(JSON.stringify(cfg, null, 2))}</textarea><br><button>Import</button>`)}`,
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
