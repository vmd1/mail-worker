import { z } from "zod";
import type { Config, Matcher, Rule } from "./types";

const matcher = z.object({
  type: z.enum(["exact", "glob", "regex"]),
  value: z.string().min(1).max(200),
});

const email = z.string().email().max(254);

export const ruleSchema = z.object({
  id: z.string().min(1).max(64),
  name: z.string().min(1).max(100),
  enabled: z.boolean(),
  match: z.object({ recipient: matcher, sender: matcher.optional(), subject: matcher.optional() }),
  forward: z.array(email).max(20),
  reject: z.string().max(200).optional(),
  ntfy: z.array(z.string().regex(/^[a-z0-9-]{1,40}$/)).max(10),
  stop: z.boolean(),
});

export const configSchema = z.object({
  addressMap: z.record(z.string().regex(/^[a-z0-9-]{1,30}$/), email),
  rules: z.array(ruleSchema).max(200),
  internal: z.object({
    enabled: z.boolean(),
    prefix: z.string().regex(/^[a-z0-9-]{1,30}$/),
    kinds: z.array(z.string().regex(/^[a-z0-9-]{1,20}$/)).max(20),
    ownSenders: z.array(email).max(50),
    inbox: email,
    auth: z.enum(["off", "if-present", "strict"]),
  }),
});

/** Cheap guard against catastrophic backtracking shapes like (a+)+ or (a|a)*. */
const NESTED_QUANTIFIER = /\([^)]*[+*{][^)]*\)[+*{]/;

export function compileMatcher(m: Matcher): RegExp {
  if (m.type === "exact") return new RegExp(`^${escapeRe(m.value)}$`, "i");
  if (m.type === "glob") return new RegExp(`^${m.value.split("*").map(escapeRe).join(".*")}$`, "i");
  if (NESTED_QUANTIFIER.test(m.value)) throw new Error(`Regex too risky (nested quantifier): ${m.value}`);
  return new RegExp(m.value, "i");
}

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Validate shape and that every matcher compiles. Throws with a readable message. */
export function validateConfig(input: unknown): Config {
  const parsed = configSchema.safeParse(input);
  if (!parsed.success) {
    throw new Error(parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; "));
  }
  const cfg = parsed.data as Config;
  const ids = new Set<string>();
  for (const r of cfg.rules) {
    if (ids.has(r.id)) throw new Error(`Duplicate rule id: ${r.id}`);
    ids.add(r.id);
    for (const m of [r.match.recipient, r.match.sender, r.match.subject]) {
      if (m) {
        try {
          compileMatcher(m);
        } catch (e) {
          throw new Error(`Rule "${r.name}": ${(e as Error).message}`);
        }
      }
    }
  }
  cfg.internal.ownSenders = cfg.internal.ownSenders.map((s) => s.toLowerCase());
  return cfg;
}

export const DEFAULT_CONFIG: Config = {
  addressMap: {},
  rules: [],
  internal: {
    enabled: false,
    prefix: "internal",
    kinds: ["fwds", "cc", "bcc"],
    ownSenders: [],
    inbox: "you@example.com",
    auth: "if-present",
  },
};

export interface RuleContext {
  sender: string;
  recipient: string;
  subject: string;
}

export interface RuleResult {
  matched: Rule[];
  forward: Set<string>;
  ntfy: Set<string>;
  reject?: { reason: string; rule: Rule };
}

export function evaluateRules(rules: Rule[], ctx: RuleContext): RuleResult {
  const out: RuleResult = { matched: [], forward: new Set(), ntfy: new Set() };
  for (const rule of rules) {
    if (!rule.enabled) continue;
    try {
      const { recipient, sender, subject } = rule.match;
      if (!compileMatcher(recipient).test(ctx.recipient)) continue;
      if (sender && !compileMatcher(sender).test(ctx.sender)) continue;
      if (subject && !compileMatcher(subject).test(ctx.subject)) continue;
    } catch {
      continue; // a broken rule must never break delivery
    }
    out.matched.push(rule);
    rule.forward.forEach((t) => out.forward.add(t));
    rule.ntfy.forEach((t) => out.ntfy.add(`m-${t}`));
    if (rule.reject) {
      out.reject = { reason: rule.reject, rule };
      break;
    }
    if (rule.stop) break;
  }
  return out;
}
