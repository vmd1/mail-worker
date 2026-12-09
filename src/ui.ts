import { escapeHtml as h } from "./util";

export const CSP =
  "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

export function html(body: string, status = 200, extra: Record<string, string> = {}): Response {
  return new Response(body, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy": CSP,
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      "Cache-Control": "no-store",
      ...extra,
    },
  });
}

// System fonts only: the CSP forbids loading web fonts.
const STYLE = `
:root{--bg:#eceff4;--panel:#fff;--panel2:#f6f8fb;--ink:#14202f;--muted:#66758a;--line:#dbe1e9;--accent:#2745e8;--accent-ink:#fff;--accent-soft:#e6ebff;
--danger:#c42f29;--danger-soft:#fdeceb;--ok:#13795b;--ok-soft:#e1f5ee;--warn:#9a5b00;--warn-soft:#fff2da;--radius:10px;
--serif:ui-serif,"New York","Iowan Old Style",Georgia,serif;--sans:system-ui,-apple-system,"Segoe UI",sans-serif;--mono:ui-monospace,SFMono-Regular,Menlo,monospace}
@media(prefers-color-scheme:dark){:root{--bg:#0d121a;--panel:#151c27;--panel2:#1b2432;--ink:#e7ecf3;--muted:#8b9ab0;--line:#263245;--accent:#8a9cff;--accent-ink:#0d121a;--accent-soft:#222c4f;
--danger:#ff7b72;--danger-soft:#3a1d1f;--ok:#4fd1a5;--ok-soft:#14302a;--warn:#f0b35a;--warn-soft:#352a14}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 var(--sans);display:grid;grid-template-columns:232px minmax(0,1fr);min-height:100vh}
a{color:var(--accent);text-underline-offset:2px}
:focus-visible{outline:2px solid var(--accent);outline-offset:2px;border-radius:4px}
aside{background:var(--panel);border-right:1px solid var(--line);padding:22px 14px;display:flex;flex-direction:column;gap:18px;position:sticky;top:0;height:100vh;overflow-y:auto}
.brand{font:600 21px/1.1 var(--serif);padding:0 10px;letter-spacing:-.01em}.brand small{display:block;font:13px var(--sans);color:var(--muted);margin-top:4px;letter-spacing:0}
.group{display:flex;flex-direction:column;gap:2px}.group b{font-weight:500;font-size:12.5px;color:var(--muted);padding:0 10px 4px}
.group a{color:var(--ink);text-decoration:none;padding:7px 10px;border-radius:8px}
.group a:hover{background:var(--panel2)}.group a[aria-current=page]{background:var(--accent-soft);color:var(--accent);font-weight:600}
aside form{margin-top:auto}
main{padding:34px clamp(18px,4vw,48px) 60px;max-width:1120px;width:100%}
h1{font:600 30px/1.15 var(--serif);letter-spacing:-.015em;margin:0 0 6px}.lead{color:var(--muted);margin:0 0 22px;max-width:62ch}
h2{font:600 17px var(--serif);margin:28px 0 10px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:var(--radius);padding:18px;margin:0 0 18px}
.panel.flush{padding:0;overflow:hidden}.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%}
th{font-weight:500;color:var(--muted);font-size:13px;text-align:left;padding:10px 14px;background:var(--panel2);border-bottom:1px solid var(--line);white-space:nowrap}
td{padding:11px 14px;border-bottom:1px solid var(--line);vertical-align:top}tr:last-child td{border-bottom:0}
tbody tr:hover td{background:color-mix(in srgb,var(--panel2) 60%,transparent)}
td.subj{min-width:170px}td.empty{color:var(--muted);text-align:center;padding:34px 14px}
.muted{color:var(--muted)}.small{font-size:13px}.nowrap{white-space:nowrap}code,.mono{font-family:var(--mono);font-size:13px}
input,select,textarea,button{font:inherit;color:var(--ink)}
input,select,textarea{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:8px 10px;min-width:0}
input:hover,select:hover,textarea:hover{border-color:var(--muted)}
input[type=checkbox]{width:17px;height:17px;padding:0;accent-color:var(--accent);vertical-align:-3px;margin-right:6px}
textarea{width:100%;font-family:var(--mono);font-size:13px;line-height:1.5}
button{white-space:nowrap;background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:7px 13px;cursor:pointer;font-weight:500}
button:hover{background:var(--panel2);border-color:var(--muted)}
a.btn{display:inline-block;text-decoration:none;border-radius:8px;padding:7px 13px;font-weight:500}a.btn.primary{background:var(--accent);color:var(--accent-ink)}
button.primary{background:var(--accent);border-color:var(--accent);color:var(--accent-ink)}button.primary:hover{filter:brightness(1.08)}
button.danger{color:var(--danger);border-color:color-mix(in srgb,var(--danger) 40%,var(--line))}button.danger:hover{background:var(--danger-soft)}
button.ghost{border-color:transparent;background:none;padding:5px 9px;color:var(--accent)}button.ghost.danger{color:var(--danger)}button.ghost:hover{background:var(--panel2)}
form.inline{display:inline-block;margin:0}
.fields{display:grid;gap:16px;max-width:640px}
.field{display:grid;gap:6px}.field>span,.field>label{font-weight:600;font-size:14px}.field small{color:var(--muted);font-weight:400}
.pair{display:grid;grid-template-columns:120px 1fr;gap:8px}.pair input{width:100%}
.checks{display:flex;gap:22px;flex-wrap:wrap}
.bar{display:flex;gap:10px;flex-wrap:wrap;align-items:center}.bar input{flex:1 1 180px}.bar .grow{flex:2 1 260px}
.actions{display:flex;gap:6px;flex-wrap:wrap}
.chip{display:inline-block;padding:2px 9px;border-radius:99px;font-size:12.5px;font-weight:600;white-space:nowrap}
.chip.ok{background:var(--ok-soft);color:var(--ok)}.chip.bad{background:var(--danger-soft);color:var(--danger)}.chip.warn{background:var(--warn-soft);color:var(--warn)}.chip.off{background:var(--panel2);color:var(--muted)}
.route{position:relative;padding-left:16px;display:grid;gap:2px;min-width:200px}
.route::before{content:"";position:absolute;left:3px;top:9px;bottom:9px;width:2px;background:var(--rail,var(--line));border-radius:2px}
.route i{position:absolute;left:0;width:8px;height:8px;border-radius:50%;background:var(--rail,var(--line));font-style:normal}
.route i:first-child{top:5px}.route i:last-of-type{bottom:5px}.route span{overflow-wrap:anywhere}.route .to{color:var(--muted);font-size:13.5px}
tr.ok{--rail:var(--ok)}tr.bad{--rail:var(--danger)}tr.warn{--rail:var(--warn)}
.flash{margin:0 0 18px;padding:11px 14px;border-radius:var(--radius);background:var(--ok-soft);color:var(--ok);border:1px solid color-mix(in srgb,var(--ok) 30%,transparent);font-weight:500}
.flash.err{background:var(--danger-soft);color:var(--danger);border-color:color-mix(in srgb,var(--danger) 30%,transparent)}
pre{background:var(--panel2);border:1px solid var(--line);border-radius:8px;padding:14px;overflow:auto;font:13px/1.6 var(--mono);margin:0}
.copy{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.copy input{flex:1 1 320px;font-family:var(--mono);font-size:13px}
.login{grid-column:1/-1;display:grid;place-items:center;padding:24px}.login .panel{width:min(380px,100%);padding:28px}
@media(max-width:820px){body{grid-template-columns:1fr}aside{position:static;height:auto;flex-direction:row;flex-wrap:wrap;align-items:center;padding:12px;border-right:0;border-bottom:1px solid var(--line)}
.brand{flex:1 0 100%}.group{flex-direction:row;flex-wrap:wrap}.group b{display:none}aside form{margin:0 0 0 auto}main{padding-top:22px}.pair{grid-template-columns:1fr}}
@media(prefers-reduced-motion:no-preference){button,a,input{transition:background .12s,border-color .12s}}`;

const NAV: { title: string; items: [string, string][] }[] = [
  { title: "Mail", items: [["activity", "Activity"], ["rules", "Rules"], ["aliases", "Aliases"], ["blocklist", "Blocklist"], ["tester", "Rule tester"]] },
  { title: "Settings", items: [["addresses", "Address map"], ["internal", "Internal addresses"], ["history", "History"], ["config", "Import and export"]] },
];

const head = (title: string) =>
  `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark"><title>${h(title)} · mail-worker</title><style>${STYLE}</style></head>`;

export function layout(
  title: string,
  base: string,
  body: string,
  flash?: { msg: string; error?: boolean },
  nav?: { path: string; csrf: string; lead?: string },
): string {
  const current = nav?.path.replace(/^\/admin\/?/, "").split("/")[0] ?? "";
  const links = NAV.map(
    (g) => `<div class="group"><b>${g.title}</b>${g.items
      .map(([p, label]) => `<a href="${base}/admin/${p}"${current === p ? ' aria-current="page"' : ""}>${label}</a>`)
      .join("")}</div>`,
  ).join("");
  return `${head(title)}<body>
<aside><div class="brand">mail-worker<small>Inbound mail routing</small></div><nav aria-label="Main" style="display:contents">${links}</nav>
${nav ? postForm(`${base}/admin/logout`, nav.csrf, "<button>Log out</button>") : ""}</aside>
<main>${flash ? `<p class="flash${flash.error ? " err" : ""}" role="status">${h(flash.msg)}</p>` : ""}
<h1>${h(title)}</h1>${nav?.lead ? `<p class="lead">${nav.lead}</p>` : ""}${body}</main></body></html>`;
}

export function loginPage(base: string, error?: string): string {
  return `${head("Log in")}<body><div class="login"><div class="panel">
<div class="brand" style="padding:0 0 18px">mail-worker<small>Inbound mail routing</small></div>
${error ? `<p class="flash err" role="alert">${h(error)}</p>` : ""}
<form method="post" action="${base}/admin/login" class="fields">
<div class="field"><label for="pw">Password</label><input id="pw" type="password" name="password" autocomplete="current-password" autofocus required></div>
<button class="primary">Log in</button></form></div></div></body></html>`;
}

export const csrfField = (csrf: string) => `<input type="hidden" name="csrf" value="${h(csrf)}">`;

export function postForm(action: string, csrf: string, inner: string, opts: { inline?: boolean } = {}): string {
  return `<form method="post" action="${h(action)}"${opts.inline ? ' class="inline"' : ""}>${csrfField(csrf)}${inner}</form>`;
}
