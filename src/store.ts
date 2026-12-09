import { DEFAULT_CONFIG, validateConfig } from "./rules";
import type { Config, StoredVersion } from "./types";
import { withTimeout } from "./util";

const KEEP_VERSIONS = 10;
const CACHE_MS = 30_000;
let cache: { at: number; config: Config } | null = null;

export function clearConfigCache(): void {
  cache = null;
}

const vKey = (n: number) => `config:v${n}`;

async function readVersion(db: KVNamespace, n: number): Promise<StoredVersion | null> {
  const raw = await withTimeout(db.get(vKey(n)));
  if (!raw) return null;
  try {
    return JSON.parse(raw) as StoredVersion;
  } catch {
    return null;
  }
}

async function currentVersionNumber(db: KVNamespace): Promise<number> {
  const n = parseInt((await withTimeout(db.get("config:current"))) ?? "0", 10);
  return Number.isFinite(n) ? n : 0;
}

/**
 * Load the live config. Never throws: a stored version that fails validation is skipped
 * in favour of the newest earlier one that passes, then the built-in default.
 */
export async function loadConfig(db: KVNamespace | undefined, opts: { fresh?: boolean } = {}): Promise<Config> {
  if (!db) return DEFAULT_CONFIG;
  if (!opts.fresh && cache && Date.now() - cache.at < CACHE_MS) return cache.config;
  try {
    const current = await currentVersionNumber(db);
    for (let n = current; n > 0 && n > current - KEEP_VERSIONS; n--) {
      const stored = await readVersion(db, n);
      if (!stored) continue;
      try {
        const config = validateConfig(stored.config);
        cache = { at: Date.now(), config };
        return config;
      } catch (e) {
        console.error(`config v${n} invalid, trying earlier:`, (e as Error).message);
      }
    }
  } catch (e) {
    console.error("config load failed, using default:", (e as Error).message);
  }
  return DEFAULT_CONFIG;
}

export async function saveConfig(db: KVNamespace, input: unknown, note: string): Promise<StoredVersion> {
  const config = validateConfig(input);
  const next = (await currentVersionNumber(db)) + 1;
  const stored: StoredVersion = { version: next, savedAt: new Date().toISOString(), note, config };
  await db.put(vKey(next), JSON.stringify(stored));
  await db.put("config:current", String(next));
  if (next > KEEP_VERSIONS) await db.delete(vKey(next - KEEP_VERSIONS));
  clearConfigCache();
  return stored;
}

export async function listVersions(db: KVNamespace): Promise<StoredVersion[]> {
  const current = await currentVersionNumber(db);
  const out: StoredVersion[] = [];
  for (let n = current; n > 0 && n > current - KEEP_VERSIONS; n--) {
    const v = await readVersion(db, n);
    if (v) out.push(v);
  }
  return out;
}

export async function rollbackTo(db: KVNamespace, version: number): Promise<StoredVersion> {
  const target = await readVersion(db, version);
  if (!target) throw new Error(`Version ${version} not found`);
  return saveConfig(db, target.config, `Rollback to v${version}`);
}
