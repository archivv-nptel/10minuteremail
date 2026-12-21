# Engineering Verification Standard — `10minuteremail`

This document defines the mandatory local and CI verification contract for every pull request targeting `main`.

## 1. Mandatory 4-Layer Vertical Completion Standard

Every feature or defect fix MUST be implemented end-to-end across all four vertical layers before moving to the next item:

1. **Layer 1 — Real Persistence & Schema (`db/`)**: Normalized D1 SQLite migrations (`db/YYYY-MM-DD-prod-<feature>.sql`) appended to `db/schema.sql` with primary keys, composite `(tenant_id, ...)` indexes, `version` columns for optimistic locking, and typed D1 repository classes. Never rely solely on volatile in-memory Maps.
2. **Layer 2 — Production Domain Logic & Real Cryptography (`worker/src/`)**: WebCrypto `HMAC-SHA256`, `AES-256-GCM`, constant-time comparisons, per-tenant isolated degraded-mode sets, optimistic locking (`409 Conflict` on stale `expectedVersion`), server-measured latency, cascading deletes preventing resurrection, DAG cycle detection where applicable, and immutable usage accounting. Zero FNV-1a, MD5, or placeholder hashes.
3. **Layer 3 — Fail-Closed Authenticated API & RBAC (`worker/src/auth/prod_auth_guard.ts`)**: Every API route MUST authenticate via `requireAuthenticatedPrincipal` (signed Bearer token, server-registered API key, or signed `__Host-10m_session` cookie). Raw `x-tenant-id`, `x-actor-id`, `x-actor-roles`, and `x-actor-permissions` headers are NEVER trusted as credentials. Enforce strict status codes (`401`, `403`, `400`, `409`, `200`/`201`) and `Cache-Control: no-store` on auth errors.
4. **Layer 4 — Accessible Production UI & Positive/Negative Regression Tests (`frontend/src/components/prod/` & `*.test.*`)**: Vue 3 + TypeScript components with explicit `loading`, `empty`, `error`, and `healthy`/`degraded` active states, ARIA landmarks/roles, and zero broken imports, paired with automated positive and negative tests proving both happy paths and security/concurrency regressions.

## 2. Canonical Local & CI Baseline Commands

Run from repository root:

```bash
# 1. Worker verification
cd worker
pnpm install --frozen-lockfile
cp wrangler.toml.template wrangler.toml
pnpm typecheck
pnpm lint
pnpm build
rm -rf wrangler.toml dist
node --test src/email/junk_mail_policy.test.mjs src/auth/prod_auth_guard.test.mjs

# 2. Frontend verification
cd ../frontend
pnpm install --frozen-lockfile
pnpm typecheck
pnpm test -- --reporter=json --outputFile=../tmp-frontend-report.json

# 3. CI Policy & Evidence Validator
cd ..
node --test scripts/ci/verify-pr-evidence.test.mjs
node scripts/ci/verify-pr-evidence.mjs --test-report tmp-frontend-report.json
```

## 3. Master Tracker Safety Rule

Issues `#1` and `#2` are master roadmap trackers covering 80 features (`R25-F01`–`R25-F80`).
- **ALWAYS** write `Part of #1 (R25-FXX)` or `Part of #2 (R25-FXX)` in commits and PR bodies.
- **NEVER** write `Closes #1`, `Fixes #1`, `Resolves #1`, `Closes #2`, `Fixes #2`, or `Resolves #2`.
- Keep incomplete PRs in **Draft** until all 8 verification checklist items and negative-case proofs pass.
