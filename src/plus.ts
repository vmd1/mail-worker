import { domainOf } from "./util";

export interface PlusPolicy {
  codes: string[];
  ntfyTopics: string[];
  all: boolean;
  expiry?: Date;
  maxUses?: number;
  onlyDomain?: string;
  raw: string;
}

/** Parse `local+fwd.1009.ntfy-x_exp.01012027_max.3_only.example.com@domain`. */
export function parsePlus(recipient: string): PlusPolicy | null {
  const m = recipient.match(/\+([^@]+)/);
  if (!m?.[1]) return null;
  const policy: PlusPolicy = { codes: [], ntfyTopics: [], all: false, raw: m[1] };
  for (const part of m[1].split("_")) {
    if (part.startsWith("fwd.")) {
      for (const code of part.slice(4).split(".")) {
        if (code.startsWith("ntfy-")) policy.ntfyTopics.push(`m-${code.slice(5)}`);
        else if (code === "drf") policy.all = true;
        else if (code) policy.codes.push(code);
      }
    } else if (part.startsWith("exp.")) {
      const d = part.slice(4);
      if (/^\d{8}$/.test(d)) {
        // DDMMYYYY, end of that day in UTC (the original used the runtime's local TZ).
        const t = Date.UTC(+d.slice(4, 8), +d.slice(2, 4) - 1, +d.slice(0, 2), 23, 59, 59);
        if (!Number.isNaN(t)) policy.expiry = new Date(t);
      }
    } else if (part.startsWith("max.")) {
      const n = parseInt(part.slice(4), 10);
      if (Number.isFinite(n) && n > 0) policy.maxUses = n;
    } else if (part.startsWith("only.")) {
      const d = part.slice(5).toLowerCase();
      if (d) policy.onlyDomain = d;
    }
  }
  return policy;
}

/** Exact domain or subdomain. The original used endsWith(), so `only.example.com` accepted `evilexample.com`. */
export function senderAllowed(sender: string, only: string): boolean {
  const s = sender.toLowerCase();
  if (only.includes("@")) return s === only;
  const d = domainOf(s);
  return d === only || d.endsWith(`.${only}`);
}

export function buildAlias(opts: {
  local: string;
  domain: string;
  forward?: string[];
  ntfy?: string[];
  expires?: string; // YYYY-MM-DD
  maxUses?: number;
  onlyDomain?: string;
}): string {
  const parts: string[] = [];
  const fwd = [...(opts.forward ?? []), ...(opts.ntfy ?? []).map((t) => `ntfy-${t}`)];
  if (fwd.length) parts.push(`fwd.${fwd.join(".")}`);
  if (opts.expires) {
    const [y, mo, d] = opts.expires.split("-");
    if (y && mo && d) parts.push(`exp.${d}${mo}${y}`);
  }
  if (opts.maxUses) parts.push(`max.${opts.maxUses}`);
  if (opts.onlyDomain) parts.push(`only.${opts.onlyDomain}`);
  return `${opts.local}${parts.length ? "+" + parts.join("_") : ""}@${opts.domain}`;
}
