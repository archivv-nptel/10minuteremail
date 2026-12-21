# R25-F10 local routing and DLP preview

The default-off Worker endpoint returns model estimates from the built-in
catalog. It neither calls a provider nor returns generated content. Pattern
checks are not exhaustive data classification. High-risk matches block preview
selection regardless of request flags. A fallback must fit both supplied
budgets; otherwise the API returns 422.

Configure the normal Worker and D1 migration, `ENABLE_R25_F10_ROUTER_PREVIEW=true`,
and distinct `PROD_AUTH_SIGNING_SECRET` and `R25_F10_TRACE_SIGNING_SECRET` (at
least 32 characters after trimming). Never commit these secrets.

Use a signed production Bearer token. Editors can POST schemaVersion 1 with an
Idempotency-Key to `/api/v2/10minuteremail/r38-unified-ai-router-dlp-guardrails/preview`.
Viewers can read their tenant's metadata from `/traces` or `/traces/:id` under
the same base. New rows store findings and model estimates, never the raw or
redacted prompt; reused requests do not add another ledger entry. Existing rows
are not rewritten by reads and require a separate retention/remediation decision.

Formally verifying OWN-04, provider adapters, policy integration and hosted
latency/fallback drills remains future work. Do not enable external calls using
this preview's pattern detection as a guarantee of safe disclosure.
