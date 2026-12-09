import { hmacHex } from "./token";
import type { Env } from "./types";
import { bytesToHex, safeEqual, withTimeout } from "./util";

const COOKIE = "vmd1_session";
const SESSION_SECONDS = 60 * 60 * 8;
const MAX_ATTEMPTS = 5;

export interface Session {
  exp: number;
  csrf: string;
}

const b64 = (s: string) => btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64 = (s: string) => atob(s.replace(/-/g, "+").replace(/_/g, "/"));

export async function createSessionCookie(env: Env): Promise<{ cookie: string; session: Session }> {
  const session: Session = {
    exp: Math.floor(Date.now() / 1000) + SESSION_SECONDS,
    csrf: bytesToHex(crypto.getRandomValues(new Uint8Array(16))),
  };
  const payload = b64(JSON.stringify(session));
  const sig = await hmacHex(env.ADMIN_SECRET, `session:${payload}`);
  const cookie = `${COOKIE}=${payload}.${sig}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_SECONDS}`;
  return { cookie, session };
}

export const clearCookie = `${COOKIE}=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0`;

export async function getSession(request: Request, env: Env): Promise<Session | null> {
  const header = request.headers.get("cookie") ?? "";
  const raw = header.split(/;\s*/).find((c) => c.startsWith(`${COOKIE}=`))?.slice(COOKIE.length + 1);
  if (!raw) return null;
  const [payload, sig] = raw.split(".");
  if (!payload || !sig) return null;
  if (!safeEqual(await hmacHex(env.ADMIN_SECRET, `session:${payload}`), sig)) return null;
  try {
    const s = JSON.parse(unb64(payload)) as Session;
    return s.exp > Date.now() / 1000 ? s : null;
  } catch {
    return null;
  }
}

/** Compare via HMAC so neither length nor early-exit leaks the password. */
export async function checkPassword(env: Env, given: string): Promise<boolean> {
  if (!env.ADMIN_PASSWORD) return false;
  const [a, b] = await Promise.all([hmacHex("pw", given), hmacHex("pw", env.ADMIN_PASSWORD)]);
  return safeEqual(a, b);
}

export async function loginAttemptsExceeded(env: Env, ip: string): Promise<boolean> {
  try {
    const n = parseInt((await withTimeout(env.DB.get(`rl:login:${ip}`))) ?? "0", 10);
    return n >= MAX_ATTEMPTS;
  } catch {
    return false;
  }
}

export async function recordLoginFailure(env: Env, ip: string): Promise<void> {
  try {
    const n = parseInt((await withTimeout(env.DB.get(`rl:login:${ip}`))) ?? "0", 10) || 0;
    await withTimeout(env.DB.put(`rl:login:${ip}`, String(n + 1), { expirationTtl: 15 * 60 }));
  } catch {
    /* best effort */
  }
}

export async function clearLoginFailures(env: Env, ip: string): Promise<void> {
  await env.DB.delete(`rl:login:${ip}`).catch(() => undefined);
}

export function checkBearer(request: Request, env: Env): boolean {
  if (!env.API_TOKEN) return false;
  const m = (request.headers.get("authorization") ?? "").match(/^Bearer (.+)$/);
  return !!m?.[1] && safeEqual(m[1], env.API_TOKEN);
}
