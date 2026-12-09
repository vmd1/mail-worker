import { handleAdmin } from "./admin";
import { handleApi } from "./api";
import { removeBlock, addBlock } from "./blocklist";
import { handleEmail } from "./email";
import { makeToken, verifyToken } from "./token";
import type { Env } from "./types";
import { escapeHtml, withTimeout } from "./util";

const page = (title: string, body: string, status = 200) =>
  new Response(`<html><body><h1>${escapeHtml(title)}</h1>${body}</body></html>`, {
    status,
    headers: { "Content-Type": "text/html; charset=utf-8", "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'" },
  });

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    try {
      const url = new URL(request.url);
      const base = new URL(env.WORKER_URL).pathname.replace(/\/$/, "");
      const path = url.pathname.startsWith(base) ? url.pathname.slice(base.length) || "/" : url.pathname;

      if (path === "/unsub" || path === "/unblock") {
        const sender = (url.searchParams.get("sender") ?? "").toLowerCase();
        const token = url.searchParams.get("token");
        const purpose = path === "/unsub" ? "unsub" : "unblock";
        if (!sender || !(await verifyToken(env.ADMIN_SECRET, purpose, sender, token))) {
          return new Response("Invalid Token", { status: 403 });
        }
        try {
          if (purpose === "unsub") await addBlock(env.DB, sender, "Unsubscribed via link", "unsub-link");
          else await removeBlock(env.DB, sender);
        } catch (e) {
          console.error(`${purpose} failed for ${sender}:`, (e as Error).message);
        }
        if (purpose === "unsub") {
          const undo = await makeToken(env.ADMIN_SECRET, "unblock", sender);
          const href = `${base}/unblock?sender=${encodeURIComponent(sender)}&token=${undo}`;
          return page("Blocked!", `<p>Sender blocked.</p><p><a href="${escapeHtml(href)}">Undo</a></p>`);
        }
        return page("Unblocked", "<p>Sender unblocked.</p>");
      }

      if (path === "/view-failed") {
        const id = url.searchParams.get("id") ?? "";
        if (!(await verifyToken(env.ADMIN_SECRET, "view-failed", id, url.searchParams.get("token")))) {
          return new Response("Invalid Token", { status: 403 });
        }
        let stored: string | null;
        try {
          stored = await withTimeout(env.DB.get(`failed-email:${id}`));
        } catch {
          return new Response("KV lookup timed out.", { status: 503 });
        }
        if (!stored) return new Response("Not found. Email may have expired (TTL: 7 days).", { status: 404 });
        let meta: Record<string, string>;
        try {
          meta = JSON.parse(stored);
        } catch {
          return new Response("Corrupt record.", { status: 500 });
        }
        const e = (k: string) => escapeHtml(meta[k] ?? "");
        return new Response(
          `<!DOCTYPE html><html><head><meta charset="utf-8"><title>Failed Email — ${escapeHtml(id)}</title>
<style>body{font-family:monospace;max-width:900px;margin:2rem auto;padding:0 1rem;background:#111;color:#eee}h1{color:#f66}td{padding:4px 8px;border-bottom:1px solid #333}
td:first-child{color:#aaa;white-space:nowrap}pre{background:#1a1a1a;padding:1rem;white-space:pre-wrap;word-break:break-word;border:1px solid #333}</style></head><body>
<h1>⚠ Failed Email</h1><table><tr><td>ID</td><td>${escapeHtml(id)}</td></tr><tr><td>Stored at</td><td>${e("storedAt")}</td></tr><tr><td>Reason</td><td>${e("reason")}</td></tr>
<tr><td>From</td><td>${e("from")}</td></tr><tr><td>To</td><td>${e("to")}</td></tr><tr><td>Subject</td><td>${e("subject")}</td></tr></table>
<h2>Raw Email</h2><pre>${escapeHtml(meta.raw || "(not available)")}</pre></body></html>`,
          { headers: { "Content-Type": "text/html; charset=utf-8", "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'", "Cache-Control": "no-store" } },
        );
      }

      if (path.startsWith("/admin")) return await handleAdmin(request, env, path, base);
      if (path.startsWith("/api/")) return await handleApi(request, env, path);
    } catch (e) {
      console.error("Web handler error:", e);
      return new Response("Error processing request", { status: 500 });
    }
    return new Response("Active", { status: 200 });
  },

  async email(message: ForwardableEmailMessage, env: Env, ctx: ExecutionContext): Promise<void> {
    await handleEmail(message, env, ctx);
  },
} satisfies ExportedHandler<Env>;
