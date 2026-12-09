export interface Env {
  DB: KVNamespace;
  /** Signs unsubscribe/undo links and admin sessions. */
  ADMIN_SECRET: string;
  /** Shared password for the admin UI. */
  ADMIN_PASSWORD: string;
  /** Bearer token for the userscript API. */
  API_TOKEN?: string;
  /** Hard fail-safe targets. Secrets so they are not committed to the public repo. */
  DEFAULT_EMAIL: string;
  LAST_RESORT_EMAIL: string;
  WORKER_URL: string;
  NTFY_BASE: string;
}

export type Matcher = { type: "exact" | "glob" | "regex"; value: string };

export interface Rule {
  id: string;
  name: string;
  enabled: boolean;
  match: { recipient: Matcher; sender?: Matcher; subject?: Matcher };
  forward: string[];
  reject?: string;
  ntfy: string[];
  /** Stop evaluating later rules once this one matches. */
  stop: boolean;
}

export interface InternalConfig {
  enabled: boolean;
  /** Local-part prefix: `internal.<kind>@`. */
  prefix: string;
  kinds: string[];
  /** Addresses allowed to use the internal path (lowercase). */
  ownSenders: string[];
  /** Your inbox. Delivery uses a plus-tag per kind, e.g. you+internal-cc@. */
  inbox: string;
  /** if-present: reject only when an auth verdict exists and fails. strict: also reject when none. */
  auth: "off" | "if-present" | "strict";
}

export interface Config {
  addressMap: Record<string, string>;
  rules: Rule[];
  internal: InternalConfig;
}

export interface StoredVersion {
  version: number;
  savedAt: string;
  note: string;
  config: Config;
}

export type Outcome = "forwarded" | "rejected" | "failed" | "fallback";

export interface LogEntry {
  at: string;
  sender: string;
  recipient: string;
  subject: string;
  outcome: Outcome;
  rule?: string;
  targets: string[];
  reason?: string;
}
