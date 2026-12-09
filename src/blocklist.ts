import { domainOf, withTimeout } from "./util";

export interface BlockInfo {
  reason: string;
  at: string;
  source: string;
}

/** Keys checked for a sender: exact, then `*@domain` for the domain and each parent domain. */
export function blockKeys(sender: string): string[] {
  const s = sender.toLowerCase();
  const keys = [`block:${s}`];
  const labels = domainOf(s).split(".").filter(Boolean);
  for (let i = 0; i < labels.length - 1; i++) keys.push(`block:*@${labels.slice(i).join(".")}`);
  return keys;
}

export async function isBlocked(db: KVNamespace, sender: string): Promise<string | null> {
  const results = await Promise.all(blockKeys(sender).map(async (k) => ((await withTimeout(db.get(k))) ? k : null)));
  return results.find(Boolean) ?? null;
}

export async function addBlock(db: KVNamespace, target: string, reason: string, source: string): Promise<string> {
  const t = target.trim().toLowerCase();
  const key = t.startsWith("*@") ? `block:${t}` : t.includes("@") ? `block:${t}` : `block:*@${t}`;
  const info: BlockInfo = { reason, at: new Date().toISOString(), source };
  await withTimeout(db.put(key, JSON.stringify(info), { metadata: info }));
  return key.slice("block:".length);
}

export async function removeBlock(db: KVNamespace, target: string): Promise<void> {
  const t = target.trim().toLowerCase();
  const key = t.includes("@") ? `block:${t}` : `block:*@${t}`;
  await withTimeout(db.delete(key));
}

export async function listBlocks(db: KVNamespace): Promise<{ target: string; info: BlockInfo }[]> {
  const res = await withTimeout(db.list<BlockInfo>({ prefix: "block:", limit: 500 }));
  return res.keys.map((k) => ({
    target: k.name.slice("block:".length),
    info: k.metadata ?? { reason: "(legacy)", at: "", source: "legacy" },
  }));
}
