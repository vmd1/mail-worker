import { env } from "cloudflare:workers";
import { vi } from "vitest";
import type { Env } from "../src/types";

export const testEnv = (): Env =>
  ({
    ...env,
    ADMIN_SECRET: "test-secret",
    ADMIN_PASSWORD: "hunter2",
    API_TOKEN: "api-token",
    DEFAULT_EMAIL: "default@example.com",
    LAST_RESORT_EMAIL: "last@example.com",
  }) as unknown as Env;

export function fakeMessage(opts: {
  from: string;
  to: string;
  subject?: string;
  headers?: Record<string, string>;
  failTargets?: string[];
}) {
  const headers = new Headers({ subject: opts.subject ?? "hello", ...opts.headers });
  const forward = vi.fn(async (target: string, _headers?: Headers) => {
    if (opts.failTargets?.includes(target)) throw new Error("forward failed");
  });
  const setReject = vi.fn();
  const message = {
    from: opts.from,
    to: opts.to,
    headers,
    raw: new Response("raw body").body,
    rawSize: 8,
    forward,
    setReject,
    reply: vi.fn(),
  } as unknown as ForwardableEmailMessage;
  return { message, forward, setReject };
}

export function fakeCtx() {
  const pending: Promise<unknown>[] = [];
  const ctx = { waitUntil: (p: Promise<unknown>) => void pending.push(p), passThroughOnException() {} } as unknown as ExecutionContext;
  return { ctx, flush: () => Promise.allSettled(pending) };
}

export async function clearKv(db: KVNamespace) {
  const { keys } = await db.list();
  await Promise.all(keys.map((k) => db.delete(k.name)));
}
