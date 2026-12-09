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

const STYLE = `
body{font-family:ui-monospace,Menlo,monospace;max-width:1000px;margin:1.5rem auto;padding:0 1rem;background:#111;color:#eee}
a{color:#7cb7ff}nav a{margin-right:1rem}h1{color:#f66;font-size:1.3rem}h2{font-size:1.1rem;margin-top:2rem}
table{border-collapse:collapse;width:100%;margin:.5rem 0 1rem}td,th{padding:4px 8px;border-bottom:1px solid #333;text-align:left;vertical-align:top}
th{color:#aaa;font-weight:normal}input,select,textarea{background:#1a1a1a;color:#eee;border:1px solid #444;padding:4px;font:inherit}
textarea{width:100%;box-sizing:border-box}button{background:#243b55;color:#eee;border:1px solid #456;padding:4px 10px;font:inherit;cursor:pointer}
button.danger{background:#5a2020}form.inline{display:inline}.flash{background:#1d3a1d;padding:6px 10px;border:1px solid #3a6}.err{background:#3a1d1d;border-color:#a33}
.muted{color:#888}.row{display:flex;gap:.5rem;flex-wrap:wrap;margin:.4rem 0;align-items:center}pre{background:#1a1a1a;padding:1rem;overflow:auto;border:1px solid #333}`;

export function layout(title: string, base: string, body: string, flash?: { msg: string; error?: boolean }): string {
  const nav = ["activity", "rules", "addresses", "internal", "blocklist", "aliases", "tester", "history", "config"]
    .map((p) => `<a href="${base}/admin/${p}">${p}</a>`)
    .join("");
  return `<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${h(title)} · mail-worker</title><style>${STYLE}</style></head><body>
<h1>mail-worker</h1><nav>${nav}</nav>
${flash ? `<p class="flash${flash.error ? " err" : ""}">${h(flash.msg)}</p>` : ""}
<h2>${h(title)}</h2>${body}</body></html>`;
}

export function loginPage(base: string, error?: string): string {
  return `<!DOCTYPE html><html><head><meta charset="utf-8"><title>Login · mail-worker</title><style>${STYLE}</style></head><body>
<h1>mail-worker</h1>${error ? `<p class="flash err">${h(error)}</p>` : ""}
<form method="post" action="${base}/admin/login"><div class="row"><input type="password" name="password" placeholder="password" autofocus required>
<button>Log in</button></div></form></body></html>`;
}

export const csrfField = (csrf: string) => `<input type="hidden" name="csrf" value="${h(csrf)}">`;

export function postForm(action: string, csrf: string, inner: string, opts: { inline?: boolean; confirm?: boolean } = {}): string {
  return `<form method="post" action="${h(action)}"${opts.inline ? ' class="inline"' : ""}>${csrfField(csrf)}${inner}</form>`;
}
