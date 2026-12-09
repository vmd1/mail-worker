import { beforeEach, describe, expect, it } from "vitest";
import { listLogs } from "../src/activity";
import { addBlock } from "../src/blocklist";
import { handleEmail } from "../src/email";
import { DEFAULT_CONFIG } from "../src/rules";
import { clearConfigCache, saveConfig } from "../src/store";
import type { Config } from "../src/types";
import { clearKv, fakeCtx, fakeMessage, testEnv } from "./helpers";

const env = testEnv();
const cfg = (over: Partial<Config> = {}): Config => ({
  ...structuredClone(DEFAULT_CONFIG),
  addressMap: { "1009": "me@example.com", ki: "me+ki@example.com" },
  internal: { ...DEFAULT_CONFIG.internal, enabled: true, inbox: "me@example.com", ownSenders: ["me@work.com"] },
  rules: [
    { id: "a", name: "school", enabled: true, stop: false, forward: ["a@example.com", "b@example.com"], ntfy: [], match: { recipient: { type: "glob", value: "*.sf.edu@vmd1.dev" } } },
  ],
  ...over,
});

async function run(opts: Parameters<typeof fakeMessage>[0]) {
  const m = fakeMessage(opts);
  const c = fakeCtx();
  await handleEmail(m.message, env, c.ctx);
  await c.flush();
  return m;
}

beforeEach(async () => {
  await clearKv(env.DB);
  clearConfigCache();
  await saveConfig(env.DB, cfg(), "test");
});

describe("routing", () => {
  it("forwards to the default address when nothing matches", async () => {
    const m = await run({ from: "x@y.com", to: "nobody@vmd1.dev" });
    expect(m.forward.mock.calls.map((c) => c[0])).toEqual(["default@example.com"]);
  });
  it("applies regex/glob rules with multiple targets", async () => {
    const m = await run({ from: "x@y.com", to: "kid.sf.edu@vmd1.dev" });
    expect(m.forward.mock.calls.map((c) => c[0])).toEqual(["a@example.com", "b@example.com"]);
  });
  it("adds unsubscribe headers and dedupes Reply-To", async () => {
    const m = await run({ from: "x@y.com", to: "n@vmd1.dev", headers: { "reply-to": "A@x.com, a@x.com, b@x.com" } });
    const h = m.forward.mock.calls[0]![1] as unknown as Headers;
    expect(h.get("list-unsubscribe")).toMatch(/\/unsub\?sender=x%40y\.com&token=[0-9a-f]{32}/);
    expect(h.get("reply-to")).toBe("A@x.com, b@x.com");
    expect(h.get("x-vmd1-forwarder")).toBe("Active");
  });
  it("resolves plus-address codes via the address map", async () => {
    const m = await run({ from: "x@y.com", to: "shop+fwd.1009@vmd1.dev" });
    expect(m.forward.mock.calls.map((c) => c[0])).toEqual(["me@example.com"]);
  });
  it("rejects blocked senders, including by domain", async () => {
    await addBlock(env.DB, "spam.com", "test", "test");
    const m = await run({ from: "a@mail.spam.com", to: "n@vmd1.dev" });
    expect(m.setReject).toHaveBeenCalledWith("Sender blocked.");
    expect(m.forward).not.toHaveBeenCalled();
  });
  it("rejects expired aliases and enforces only.", async () => {
    expect((await run({ from: "x@y.com", to: "a+exp.01012020@vmd1.dev" })).setReject).toHaveBeenCalledWith("Alias expired.");
    expect((await run({ from: "x@evily.com", to: "a+only.y.com@vmd1.dev" })).setReject).toHaveBeenCalledWith("Unauthorized sender.");
    expect((await run({ from: "x@y.com", to: "a+only.y.com@vmd1.dev" })).forward).toHaveBeenCalled();
  });
  it("enforces max uses and then rejects", async () => {
    const to = "a+max.2@vmd1.dev";
    await run({ from: "x@y.com", to });
    await run({ from: "x@y.com", to });
    expect((await run({ from: "x@y.com", to })).setReject).toHaveBeenCalledWith("Limit reached.");
  });
  it("falls back to the default config if KV config is corrupt", async () => {
    await env.DB.put("config:current", "2");
    await env.DB.put("config:v2", "{not json");
    clearConfigCache();
    const m = await run({ from: "x@y.com", to: "kid.sf.edu@vmd1.dev" });
    // v2 is unreadable, v1 (valid) is used
    expect(m.forward.mock.calls.map((c) => c[0])).toEqual(["a@example.com", "b@example.com"]);
  });
  it("posts an OTP-free log entry for each email", async () => {
    await run({ from: "x@y.com", to: "n@vmd1.dev" });
    const logs = await listLogs(env.DB);
    expect(logs[0]).toMatchObject({ outcome: "forwarded", sender: "x@y.com", targets: ["default@example.com"] });
  });
});

describe("internal addresses", () => {
  it("delivers own-sender mail to a plus-tagged inbox, bypassing the blocklist", async () => {
    await addBlock(env.DB, "me@work.com", "test", "test");
    const m = await run({ from: "me@work.com", to: "internal.cc@vmd1.dev" });
    expect(m.forward.mock.calls.map((c) => c[0])).toEqual(["me+internal-cc@example.com"]);
    expect((m.forward.mock.calls[0]![1] as unknown as Headers).get("x-vmd1-internal")).toBe("cc");
  });
  it.each(["fwds", "cc", "bcc"])("kind %s maps to its own tag", async (kind) => {
    const m = await run({ from: "ME@work.com", to: `Internal.${kind}@vmd1.dev` });
    expect(m.forward.mock.calls[0]![0]).toBe(`me+internal-${kind}@example.com`);
  });
  it("rejects senders that are not yours", async () => {
    const m = await run({ from: "stranger@evil.com", to: "internal.fwds@vmd1.dev" });
    expect(m.setReject).toHaveBeenCalledWith("Not authorised.");
    expect(m.forward).not.toHaveBeenCalled();
  });
  it("rejects a spoofed own sender when authentication fails", async () => {
    const m = await run({ from: "me@work.com", to: "internal.fwds@vmd1.dev", headers: { "authentication-results": "mx; spf=fail; dmarc=fail" } });
    expect(m.setReject).toHaveBeenCalled();
  });
  it("accepts when authentication passes, and strict mode needs a verdict", async () => {
    expect((await run({ from: "me@work.com", to: "internal.cc@vmd1.dev", headers: { "authentication-results": "mx; dmarc=pass" } })).forward).toHaveBeenCalled();
    await saveConfig(env.DB, cfg({ internal: { ...cfg().internal, auth: "strict" } }), "strict");
    clearConfigCache();
    expect((await run({ from: "me@work.com", to: "internal.cc@vmd1.dev" })).setReject).toHaveBeenCalled();
  });
  it("unknown kinds fall through to normal routing", async () => {
    const m = await run({ from: "x@y.com", to: "internal.other@vmd1.dev" });
    expect(m.forward.mock.calls[0]![0]).toBe("default@example.com");
  });
});

describe("delivery fallbacks", () => {
  it("falls back to DEFAULT when every custom target fails (even with several targets)", async () => {
    const m = await run({ from: "x@y.com", to: "kid.sf.edu@vmd1.dev", failTargets: ["a@example.com", "b@example.com"] });
    expect(m.forward.mock.calls.map((c) => c[0])).toEqual(["a@example.com", "b@example.com", "default@example.com"]);
    expect((await listLogs(env.DB))[0]?.outcome).toBe("fallback");
  });
  it("goes to the last resort and stores the email when DEFAULT also fails", async () => {
    const m = await run({ from: "x@y.com", to: "n@vmd1.dev", failTargets: ["default@example.com"] });
    expect(m.forward.mock.calls.map((c) => c[0])).toEqual(["default@example.com", "last@example.com"]);
    const keys = await env.DB.list({ prefix: "failed-email:" });
    expect(keys.keys).toHaveLength(1);
  });
  it("does not fall back when only some targets fail", async () => {
    const m = await run({ from: "x@y.com", to: "kid.sf.edu@vmd1.dev", failTargets: ["a@example.com"] });
    expect(m.forward.mock.calls.map((c) => c[0])).toEqual(["a@example.com", "b@example.com"]);
  });
  it("ignores messages without sender or recipient", async () => {
    const m = await run({ from: "", to: "n@vmd1.dev" });
    expect(m.forward).not.toHaveBeenCalled();
  });
});
