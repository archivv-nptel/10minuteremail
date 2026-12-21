# R25-F01 route management

The Worker route-management API is off unless `ENABLE_R25_F01_ROUTER=true`.
Before enabling it, apply
`db/2026-12-18-prod-r25-f01-multi-domain-router.sql` to the Worker’s D1 database.
Set `PROD_AUTH_SIGNING_SECRET` and `R25_F01_CHECKPOINT_SECRET` as separate Worker
secrets (at least 32 characters each). Use production tenant credentials with
the existing viewer, editor, or admin scope; mailbox tokens are not accepted
by the route-management API. An unavailable D1 operation returns HTTP 503
rather than pretending that an in-memory write was saved.

This switch exposes route management only. To opt into outbound selection,
also set `ENABLE_R25_F01_OUTBOUND=true` and configure the deployment-owned
`R25_F01_DOMAIN_TENANTS` JSON object with exact lowercase sender domains
mapped to authorized tenant IDs. Neither callers nor route editors can change
this ownership mapping. For a mapped domain, one active outbound or
bidirectional route can select the existing `resend`, `smtp`, or
`cloudflare` provider; unconfigured, unsupported, or ambiguous selection
fails rather than trying a different provider. Unmapped domains, domains
with no active match, and the existing verified-recipient path are unchanged.
No custom SMTP endpoints or DNS changes are enabled by these switches.

An optional deployment-owned `R25_F01_OUTBOUND_FALLBACKS` JSON object maps
exact lowercase sender domains to one of those same three providers. It is
used only for an otherwise valid active route whose selected provider has no
configured sender for that domain. Its named fallback must itself be
configured. A send attempt that errors or times out is never retried through
another provider; delivery might already have been accepted.

Set `ENABLE_R25_F01_DISPATCH_DAG=true` to additionally require a bounded
dispatch path for matched routes. Strict dispatch caps each stored graph at 128 nodes, 512 edges, and 131,072
UTF-16 code units before validation. A single ingress can traverse filter nodes
to a terminal pool-dispatch node. Conditions are limited to `always`, `inbound`,
and `outbound` (empty means always); lower priority numbers win and tied
preferred edges are rejected. Rewrite, egress, arbitrary expressions,
and changing the deployment transport are not supported by this mode.

Set `ENABLE_R25_F01_INBOUND=true` separately to opt into inbound policy.
For a deployment-owned domain, use a single active inbound-only route with
pool `mailbox-only` to store mail for existing recipients without forwarding,
auto-reply, Telegram, webhooks, or other delivery integrations. It never changes
the envelope recipient. The `mailbox` pool, unmapped domains, and domains
without an active route retain the existing pipeline. Existing block/junk
checks still run. Roll back the switch to restore the legacy inbound flow.

For the local HTTP integration test, create a local Wrangler config from
`worker/wrangler.toml.template`, then run `pnpm exec wrangler deploy --dry-run
--outdir ./test-bundle` in `worker/` with that config. Set `WORKER_BUNDLE` to
the absolute path of the output `worker.js`; run
`node --test --experimental-strip-types src/core/multi_domain/r25_f01_worker.integration.mjs`.
The test uses SQLite and does not open an SMTP connection or deploy the Worker.

The feature API also supports a short `GET /stream` watch for authenticated
viewers. It sends tenant-scoped aggregate progress, another progress event
if persisted counts or revisions change, and then a done event. It does not
send record identifiers, mail content, or routing rules. It is not a durable
background-job queue.
