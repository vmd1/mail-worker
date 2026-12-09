import { addBlock, isBlocked, removeBlock } from "./blocklist";
import { checkBearer } from "./auth";
import type { Env } from "./types";
import { withTimeout } from "./util";

const ALLOWED_ORIGIN = "https://mail.google.com";

function json(request: Request, body: unknown, status = 200): Response {
  const headers: Record<string, string> = { "Content-Type": "application/json", Vary: "Origin" };
  if (request.headers.get("origin") === ALLOWED_ORIGIN) headers["Access-Control-Allow-Origin"] = ALLOWED_ORIGIN;
  return new Response(JSON.stringify(body), { status, headers });
}

/** Bearer-token API used by the Gmail userscript. Mounted at <base>/api/*. */
export async function handleApi(request: Request, env: Env, path: string): Promise<Response> {
  if (request.method === "OPTIONS") {
    const origin = request.headers.get("origin");
    return new Response(null, {
      status: 204,
      headers:
        origin === ALLOWED_ORIGIN
          ? {
              "Access-Control-Allow-Origin": ALLOWED_ORIGIN,
              "Access-Control-Allow-Headers": "authorization, content-type",
              "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
              "Access-Control-Max-Age": "600",
              Vary: "Origin",
            }
          : { Vary: "Origin" },
    });
  }
  if (!checkBearer(request, env)) return json(request, { error: "unauthorized" }, 401);

  const url = new URL(request.url);
  try {
    if (path === "/api/status" && request.method === "GET") {
      const sender = (url.searchParams.get("sender") ?? "").toLowerCase();
      const recipient = (url.searchParams.get("recipient") ?? "").toLowerCase();
      return json(request, {
        blocked: sender ? await isBlocked(env.DB, sender) : null,
        killed: recipient ? !!(await withTimeout(env.DB.get(`kill:${recipient}`))) : false,
      });
    }
    if (request.method !== "POST") return json(request, { error: "not found" }, 404);
    const body = (await request.json().catch(() => ({}))) as Record<string, string>;
    const target = (body.target ?? "").trim().toLowerCase();
    const recipient = (body.recipient ?? "").trim().toLowerCase();
    if (path === "/api/block" && target) {
      return json(request, { blocked: await addBlock(env.DB, target, body.reason || "Blocked from Gmail", "userscript") });
    }
    if (path === "/api/unblock" && target) {
      await removeBlock(env.DB, target);
      return json(request, { ok: true });
    }
    if (path === "/api/kill" && recipient) {
      await withTimeout(env.DB.put(`kill:${recipient}`, "1"));
      return json(request, { ok: true });
    }
    if (path === "/api/revive" && recipient) {
      await withTimeout(env.DB.delete(`kill:${recipient}`));
      return json(request, { ok: true });
    }
    return json(request, { error: "not found" }, 404);
  } catch (e) {
    console.error("api error:", (e as Error).message);
    return json(request, { error: "internal" }, 500);
  }
}
