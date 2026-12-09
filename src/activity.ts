import type { LogEntry } from "./types";
import { randomId, withTimeout } from "./util";

const TTL = 60 * 60 * 24 * 14;
const MAX_TS = 9_999_999_999_999;

/** Keys sort newest-first because the timestamp is inverted. Summary lives in metadata so a list is one call. */
export async function writeLog(db: KVNamespace, entry: LogEntry): Promise<void> {
  const key = `log:${String(MAX_TS - Date.now()).padStart(13, "0")}-${randomId()}`;
  const meta = { ...entry, subject: entry.subject.slice(0, 120), reason: entry.reason?.slice(0, 200) };
  // KV metadata is capped at 1 KiB; trim the longest field if needed.
  if (JSON.stringify(meta).length > 1000) meta.subject = meta.subject.slice(0, 40);
  await withTimeout(db.put(key, "1", { expirationTtl: TTL, metadata: meta }));
}

export async function listLogs(db: KVNamespace, limit = 100): Promise<LogEntry[]> {
  const res = await withTimeout(db.list<LogEntry>({ prefix: "log:", limit }));
  return res.keys.flatMap((k) => (k.metadata ? [k.metadata] : []));
}

export interface AliasRow {
  address: string;
  uses: number;
  killed: boolean;
}

export async function listAliases(db: KVNamespace): Promise<AliasRow[]> {
  const [counts, kills] = await Promise.all([
    withTimeout(db.list<{ n: number }>({ prefix: "count:", limit: 500 })),
    withTimeout(db.list({ prefix: "kill:", limit: 500 })),
  ]);
  const killed = new Set(kills.keys.map((k) => k.name.slice(5)));
  const rows = new Map<string, AliasRow>();
  for (const k of counts.keys) {
    const address = k.name.slice(6);
    rows.set(address, { address, uses: k.metadata?.n ?? 0, killed: killed.has(address) });
  }
  for (const address of killed) if (!rows.has(address)) rows.set(address, { address, uses: 0, killed: true });
  return [...rows.values()];
}

export async function bumpCount(db: KVNamespace, recipient: string, n: number): Promise<void> {
  await withTimeout(db.put(`count:${recipient}`, String(n), { metadata: { n } }));
}
