# mail-worker

Cloudflare Email Worker for inbound mail on a custom domain: rule-based forwarding, plus-address policies
(expiry, use limits, sender restrictions), a blocklist, one-click unsubscribe, a delivery log, and an admin web UI.

**Deliveries never fail.** Any routing error falls back to `DEFAULT_EMAIL`, then `LAST_RESORT_EMAIL`; failed mail is stored
in KV for 7 days and a high-priority ntfy notification is sent.

## How a message is routed

1. `internal.<kind>@` (fwds/cc/bcc by default): own senders only → your inbox, bypasses everything below.
2. Blocklist (`user@x.com`, or `*@domain` which covers subdomains) and per-alias kill switch → reject.
3. Rules, top to bottom (exact / glob / regex on recipient, optional sender and subject). Targets accumulate; a rule can reject or stop.
4. Plus-address policy: `name+fwd.<code>.ntfy-<topic>_exp.DDMMYYYY_max.N_only.<domain>@your.domain`.
5. No targets → `DEFAULT_EMAIL`.

## Admin UI

`<WORKER_URL>/admin` (default `https://api.vmd1.dev/v1/mail/admin`): activity log, rules, address map, internal addresses,
blocklist, alias builder, rule tester (dry run), config history with rollback, JSON import/export.
Every save is versioned (last 10 kept). If the stored config fails validation the Worker uses the newest earlier version that
passes, then a built-in empty default, so a bad edit cannot stop delivery.

## Internal self-addresses + Gmail

`internal.fwds@`, `internal.cc@`, `internal.bcc@` are accepted only from addresses in the *own senders* list (and, when Email
Routing supplies an `Authentication-Results` header, only if it does not fail). Mail is delivered to `you+internal-<kind>@gmail.com`.
Gmail filters cannot match custom headers and a Bcc recipient is never in the headers, so filter on the plus-address:

> Matches: `deliveredto:(you+internal-fwds@gmail.com OR you+internal-cc@gmail.com OR you+internal-bcc@gmail.com)`
> Do this: Never send to Spam, Always mark it as important (and apply a label)

Each plus address must be accepted by your destination address in Email Routing (verified destinations).

## Gmail userscript

`userscript/vmd1-gmail.user.js` (Tampermonkey) adds **Block sender / Block domain / Unblock / Kill alias / Revive alias** buttons
under the subject of an open message. It talks to `<base>/api/*` with a bearer token (`API_TOKEN`). After installing, use the
Tampermonkey menu: *set API token*, and optionally *set base URL* / *set alias domains*. Gmail's DOM is undocumented, so selectors
may need updating if Google changes it.

## Setup

```sh
npm ci
npm run check                      # typecheck + lint + tests
cp .dev.vars.example .dev.vars     # local secrets for `npm run dev`
```

1. In `wrangler.jsonc` set the KV namespace id (reuse the existing one to keep blocklist/counters) and make `name` match the
   Worker your Email Routing rule currently targets.
2. Secrets: `wrangler secret put` each of `ADMIN_SECRET` (long random; signs links and sessions), `ADMIN_PASSWORD`, `API_TOKEN`,
   `DEFAULT_EMAIL`, `LAST_RESORT_EMAIL`. **Never commit these.**
3. Add the route (`api.vmd1.dev/v1/mail*`) in `wrangler.jsonc`, deploy, log in to the admin UI and import your rules
   (see `rules.example.json`).
4. CI deploys on push to `main` using repo secrets `CLOUDFLARE_API_TOKEN` (Workers Scripts: Edit) and `CLOUDFLARE_ACCOUNT_ID`.

### Moving from the single-file worker

- Unsubscribe / view-failed links in already-delivered mail used the old token scheme and stop working (clean cutover to HMAC tokens).
- The old `ADMIN_SECRET` was committed in source: treat it as leaked and use a new one.
- Behaviour changes: `only.` matches the exact domain or a subdomain (not any suffix); `exp.` is end-of-day UTC; if *all* targets
  fail the message goes to the default address even when there were several targets.

## Development

`npm test` runs Vitest inside the Workers runtime (Miniflare KV). CI runs typecheck, lint, tests with a coverage gate, a Wrangler
dry-run bundle, and gitleaks.

MIT licensed.
