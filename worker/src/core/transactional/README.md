# R25-F07 transactional batch API

This opt-in Worker route persists template batches and records progress. It does
not send messages, run a dispatch queue, call providers, or deliver webhooks.
The `queued` state means saved for future processing, not accepted by a provider.
Do not turn on live delivery or tell users an email was sent based on this API.

The default is off. The production API requires D1 with the R25-F07 migration,
`ENABLE_R25_F07_BATCH_API=true`, and separately provisioned
`PROD_AUTH_SIGNING_SECRET` and `R25_F07_WEBHOOK_SIGNING_SECRET` (minimum 32
non-whitespace characters after trimming). No secrets should be committed.

Base: `/api/v2/10minuteremail/transactional-template-batch-api`.

- Authorize requests with a signed production Bearer token. Viewer can read;
  editor can submit and cancel. All records are scoped to the token tenant.
- POST accepts JSON with `schemaVersion: 1`, template fields and recipients.
  Send a printable `Idempotency-Key` (1–128 characters, no commas). Reuse it only
  to retry the same operation. The key remains reserved after cancellation.
- GET on the base lists the latest 25 active batches; GET `/<id>` fetches a
  batch; GET `/<id>/progress` streams only saved progress for up to 10 seconds.
  Reconnect with a valid Bearer token if needed. DELETE `/<id>` cancels a batch.
- HTTP responses omit templates and recipient data. Limits include a 512 KiB
  JSON body and bounded template render work/output. D1 state and audit writes
  share a transaction; failed mutations do not acknowledge a saved batch.
- Remaining acceptance: dispatch and circuit-breaker/fallback integrations,
  CloudEvents and external contract checks, UI, and hosted throughput/lag tests.
