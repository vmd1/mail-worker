import { bytesToHex, safeEqual } from "./util";

async function hmacHex(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return bytesToHex(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message)));
}

export type TokenPurpose = "unsub" | "unblock" | "view-failed" | "session";

/** HMAC-SHA256 over `purpose:input`, truncated to 32 hex chars. Purposes are domain-separated. */
export async function makeToken(secret: string, purpose: TokenPurpose, input: string): Promise<string> {
  return (await hmacHex(secret, `${purpose}:${input}`)).slice(0, 32);
}

export async function verifyToken(
  secret: string,
  purpose: TokenPurpose,
  input: string,
  token: string | null | undefined,
): Promise<boolean> {
  if (!token || !input) return false;
  return safeEqual(await makeToken(secret, purpose, input), token);
}

export { hmacHex };
