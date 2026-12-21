# R25-F09 tenant relationship policy API

This default-off API evaluates a local D1 policy snapshot for the signed tenant.
It does not contact Authzed/SpiceDB or grant access to any other Worker route.
Do not treat an unavailable evaluation as approval. No fail-open or cached
authorization fallback is used.

Set up the R25-F09 migration and the existing Worker configuration before
enabling `ENABLE_R25_F09_REBAC_API=true`. Provision distinct
`PROD_AUTH_SIGNING_SECRET` and `R25_F09_TUPLE_SIGNING_SECRET` (at least 32
characters after trimming). Do not commit keys.

At `/api/v2/10minuteremail/r22-authzed-rebac-tenant-isolation`, POST `/check`
accepts `schemaVersion: 1`, `objectType`, `objectId`, and `permission`. It only
evaluates the user and tenant in the signed production Bearer token. Results
contain no relationship identifiers. Unknown objects deny without consulting
another tenant’s data or recording an incident based on foreign matches.
Unsupported or incomplete policy returns 503. Evaluation is limited to five
membership hops and at most 1,000 relevant active tuples; deny overrides allow.

Tenant-admin Bearer tokens can POST `/tuples` with an `Idempotency-Key`, PATCH
`/tuples/:id` with `expectedVersion`, or DELETE `/tuples/:id`; mutation + usage
entries are atomic. Only the supported role/member relations can be managed.
Signatures on stored records support audit; D1 is the trust boundary for reads.

Outstanding: OWN-19 gRPC interoperability, production resource-edge integration,
outbox/circuit breaker/fallback drills, hosted CI and SLA evidence.
