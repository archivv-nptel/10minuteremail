# R25-F01 route management

The Worker route-management API is off unless `ENABLE_R25_F01_ROUTER=true`.
Before enabling it, apply
`db/2026-12-18-prod-r25-f01-multi-domain-router.sql` to the Worker’s D1 database.
Set `PROD_AUTH_SIGNING_SECRET` and `R25_F01_CHECKPOINT_SECRET` as separate Worker
secrets (at least 32 characters each). Use production tenant credentials with
the existing viewer, editor, or admin scope; mailbox tokens are not accepted
by the route-management API. An unavailable D1 operation returns HTTP 503
rather than pretending that an in-memory write was saved.

This switch exposes route management only. It does not dispatch mail through
those routes, configure DNS, or enable a UI.

For the local HTTP integration test, create a local Wrangler config from
`worker/wrangler.toml.template`, then run `pnpm exec wrangler deploy --dry-run
--outdir ./test-bundle` in `worker/` with that config. Set `WORKER_BUNDLE` to
the absolute path of the output `worker.js`; run
`node --test --experimental-strip-types src/core/multi_domain/r25_f01_worker.integration.mjs`.
The test uses SQLite and does not open an SMTP connection or deploy the Worker.
