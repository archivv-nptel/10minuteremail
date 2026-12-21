# R25-F02 MIME job API

The endpoint is disabled unless `ENABLE_R25_F02_MIME=true`. Before enabling it,
apply `db/2026-12-18-prod-r25-f02-mime-smime-parser.sql` to D1 and provision
distinct Worker secrets `PROD_AUTH_SIGNING_SECRET` and
`R25_F02_MIME_AUDIT_SECRET` (at least 32 characters each). Requests use a
production tenant bearer token. POST /parse accepts the `Idempotency-Key`
header or the legacy JSON field; supplying two different values is rejected.
Unavailable D1 storage returns an error;
the mounted Worker does not acknowledge an in-memory job as saved.

Without the optional Rust/WASM binding below, the endpoint uses the bounded
TypeScript MIME parser. Signed-looking messages are reported as unverified. It does not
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

Optional Rust header and MIME leaf parsing uses a private Worker service binding, not a public
HTTP service. Build the fork with `wasm-pack build --out-dir web --target web
--release --no-opt --locked` inside `mail-parser-wasm/`; the adjacent
`worker/wrangler.header-summary.toml` is the sidecar config. Bind its service
as `R25_F02_MIME_WASM` on the main Worker configuration and set
`REQUIRE_R25_F02_MIME_WASM=true` to require it. A configured but unavailable
sidecar fails closed (503). Without a binding, the existing TypeScript parser is unchanged. The sidecar
returns bounded header and leaf metadata. The main Worker limits the response
to 1 MiB and applies a single 1.5-second deadline across headers and body.
Metadata includes lengths and SHA-256 digests
of decoded part bytes. It receives MIME only over the private binding;
S/MIME certificate validation is not implemented by this option.

Run `node --test worker/header-summary.test.mjs` in `mail-parser-wasm/`
after generating the binary. For the main Worker integration, set
`TEST_FORK_MIME_WASM=1` in addition to `WORKER_BUNDLE`.

### Offline S/MIME acceptance reference

Run `node --test --experimental-strip-types src/core/rust/smime_openssl_reference.integration.mjs` from
`worker/` with OpenSSL 3.x. The test generates temporary certificates and
checks detached and opaque signatures using an explicit test trust root and
expected mailbox. It rejects a different trust root, a different mailbox,
and altered signed content. No live mail, persistent keys, or network used.
See [OpenSSL CMS verification](https://docs.openssl.org/3.5/man1/openssl-cms/).

This is an interoperability reference, not Worker signature verification.
In production, the trust roots and expected identity must come from an
authorized tenant policy, not the submitted message. Runtime verifier
integration, certificate revocation policy, and the UI trust signal remain
open. The Worker continues to label signed-looking mail as unverified.
