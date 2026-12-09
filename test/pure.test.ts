import { describe, expect, it } from "vitest";
import { buildAlias, parsePlus, senderAllowed } from "../src/plus";
import { compileMatcher, evaluateRules, validateConfig, DEFAULT_CONFIG } from "../src/rules";
import { makeToken, verifyToken } from "../src/token";
import { escapeHtml } from "../src/util";
import { authVerdict, tagAddress } from "../src/decide";
import { blockKeys } from "../src/blocklist";
import type { Rule } from "../src/types";

describe("plus addressing", () => {
  it("parses fwd/exp/max/only", () => {
    const p = parsePlus("x+fwd.1009.ntfy-home_exp.01012027_max.3_only.example.com@vmd1.dev")!;
    expect(p.codes).toEqual(["1009"]);
    expect(p.ntfyTopics).toEqual(["m-home"]);
    expect(p.expiry?.toISOString()).toBe("2027-01-01T23:59:59.000Z");
    expect(p.maxUses).toBe(3);
    expect(p.onlyDomain).toBe("example.com");
  });
  it("drf means all", () => expect(parsePlus("x+fwd.drf@a.b")!.all).toBe(true));
  it("returns null without plus", () => expect(parsePlus("x@a.b")).toBeNull());
  it("ignores malformed expiry and max", () => {
    const p = parsePlus("x+exp.123_max.abc@a.b")!;
    expect(p.expiry).toBeUndefined();
    expect(p.maxUses).toBeUndefined();
  });
  it("only. matches exact domain or subdomain, not suffix lookalikes", () => {
    expect(senderAllowed("a@example.com", "example.com")).toBe(true);
    expect(senderAllowed("a@mail.example.com", "example.com")).toBe(true);
    expect(senderAllowed("a@evilexample.com", "example.com")).toBe(false);
    expect(senderAllowed("a@x.com", "a@x.com")).toBe(true);
  });
  it("builds aliases that parse back", () => {
    const a = buildAlias({ local: "shop", domain: "vmd1.dev", forward: ["1009"], ntfy: ["x"], expires: "2027-03-04", maxUses: 2, onlyDomain: "a.com" });
    expect(a).toBe("shop+fwd.1009.ntfy-x_exp.04032027_max.2_only.a.com@vmd1.dev");
    expect(parsePlus(a)?.maxUses).toBe(2);
    expect(buildAlias({ local: "plain", domain: "vmd1.dev" })).toBe("plain@vmd1.dev");
  });
});

describe("rules", () => {
  const rule = (over: Partial<Rule>): Rule => ({
    id: "r", name: "r", enabled: true, forward: [], ntfy: [], stop: false,
    match: { recipient: { type: "glob", value: "*.sf.edu@vmd1.dev" } }, ...over,
  });
  it("glob/exact/regex matching", () => {
    expect(compileMatcher({ type: "glob", value: "*.sf.edu@vmd1.dev" }).test("a.sf.edu@vmd1.dev")).toBe(true);
    expect(compileMatcher({ type: "exact", value: "a.b@x.dev" }).test("axb@x.dev")).toBe(false);
    expect(compileMatcher({ type: "regex", value: "^bambu" }).test("BAMBULAB@x")).toBe(true);
  });
  it("rejects nested-quantifier regexes", () => {
    expect(() => compileMatcher({ type: "regex", value: "(a+)+$" })).toThrow(/risky/);
  });
  it("accumulates targets, skips disabled, honours stop and reject", () => {
    const ctx = { sender: "s@x.com", recipient: "a.sf.edu@vmd1.dev", subject: "" };
    const r = evaluateRules([rule({ forward: ["a@x.com"] }), rule({ id: "2", enabled: false, forward: ["no@x.com"] }), rule({ id: "3", forward: ["b@x.com"], stop: true }), rule({ id: "4", forward: ["c@x.com"] })], ctx);
    expect([...r.forward]).toEqual(["a@x.com", "b@x.com"]);
    const rej = evaluateRules([rule({ reject: "nope" }), rule({ id: "2", forward: ["z@x.com"] })], ctx);
    expect(rej.reject?.reason).toBe("nope");
    expect(rej.forward.size).toBe(0);
  });
  it("sender and subject filters narrow a rule", () => {
    const base = { recipient: { type: "glob", value: "*" } as const };
    const r = rule({ match: { ...base, sender: { type: "glob", value: "*@bank.com" }, subject: { type: "regex", value: "statement" } }, forward: ["a@x.com"] });
    expect(evaluateRules([r], { sender: "x@bank.com", recipient: "q@v", subject: "Your Statement" }).matched).toHaveLength(1);
    expect(evaluateRules([r], { sender: "x@other.com", recipient: "q@v", subject: "Your Statement" }).matched).toHaveLength(0);
  });
  it("a rule that fails to compile is skipped, not thrown", () => {
    const bad = rule({ match: { recipient: { type: "regex", value: "(a+)+" } } });
    expect(evaluateRules([bad], { sender: "a", recipient: "a", subject: "" }).matched).toEqual([]);
  });
  it("validateConfig rejects bad shapes and duplicate ids", () => {
    expect(() => validateConfig({})).toThrow();
    const r = rule({ forward: ["a@x.com"] });
    expect(() => validateConfig({ ...DEFAULT_CONFIG, rules: [r, r] })).toThrow(/Duplicate/);
    expect(() => validateConfig({ ...DEFAULT_CONFIG, rules: [rule({ forward: ["not-an-email"] })] })).toThrow();
    expect(validateConfig(DEFAULT_CONFIG).rules).toEqual([]);
  });
});

describe("tokens", () => {
  it("verifies and domain-separates by purpose", async () => {
    const t = await makeToken("s", "unsub", "a@x.com");
    expect(await verifyToken("s", "unsub", "a@x.com", t)).toBe(true);
    expect(await verifyToken("s", "unblock", "a@x.com", t)).toBe(false);
    expect(await verifyToken("s", "unsub", "b@x.com", t)).toBe(false);
    expect(await verifyToken("other", "unsub", "a@x.com", t)).toBe(false);
    expect(await verifyToken("s", "unsub", "a@x.com", null)).toBe(false);
  });
});

describe("helpers", () => {
  it("escapeHtml", () => expect(escapeHtml(`<a href="x">&'`)).toBe("&lt;a href=&quot;x&quot;&gt;&amp;&#39;"));
  it("tagAddress", () => {
    expect(tagAddress("me@gmail.com", "internal-cc")).toBe("me+internal-cc@gmail.com");
    expect(tagAddress("me+x@gmail.com", "internal-cc")).toBe("me+x@gmail.com");
  });
  it("authVerdict", () => {
    expect(authVerdict()).toBe("none");
    expect(authVerdict(new Headers({ "authentication-results": "mx; spf=pass; dkim=pass; dmarc=pass" }))).toBe("pass");
    expect(authVerdict(new Headers({ "authentication-results": "mx; spf=pass; dmarc=fail" }))).toBe("fail");
    expect(authVerdict(new Headers({ "authentication-results": "mx; spf=none" }))).toBe("fail");
  });
  it("blockKeys covers exact + parent domains", () => {
    expect(blockKeys("A@mail.example.com")).toEqual(["block:a@mail.example.com", "block:*@mail.example.com", "block:*@example.com"]);
  });
});
