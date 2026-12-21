# R25-F02 MIME job API

The endpoint is disabled unless `ENABLE_R25_F02_MIME=true`. Before enabling it,
apply `db/2026-12-18-prod-r25-f02-mime-smime-parser.sql` to D1 and provision
distinct Worker secrets `PROD_AUTH_SIGNING_SECRET` and
`R25_F02_MIME_AUDIT_SECRET` (at least 32 characters each). Requests use a
production tenant bearer token. POST /parse accepts the `Idempotency-Key`
header or the legacy JSON field; supplying two different values is rejected.
Unavailable D1 storage returns an error;
the mounted Worker does not acknowledge an in-memory job as saved.

The endpoint uses the existing bounded TypeScript MIME parser, not a Rust/WASM
binary. Signed-looking messages are reported as unverified. It does not
validate certificates and is not a source of sender identity. The job summary
includes extracted content; apply deployment retention policy before enabling.

For the bundled integration test, build with Wrangler `deploy --dry-run`
using a local config derived from `worker/wrangler.toml.template`. Point
`WORKER_BUNDLE` at the absolute path to its `worker.js`, then run
`node --test --experimental-strip-types src/core/rust/r25_f02_worker.integration.mjs`
in `worker/`. It exercises the bundled HTTP entry with SQLite and no deployment.

The feature API also supports a short `GET /stream` watch for authenticated
viewers. It sends tenant-scoped aggregate progress, another progress event
if persisted counts or revisions change, and then a done event. It does not
send record identifiers, mail content, or routing rules. It is not a durable
background-job queue.
