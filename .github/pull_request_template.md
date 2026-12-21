## Summary

- Scope: <!-- Concise summary of changes -->
- Tracker Reference: `Part of #1 (R25-FXX)` <!-- NEVER write Closes #1 / Fixes #1 / Closes #2 / Fixes #2 on master trackers -->

## Acceptance Evidence

| Layer | Deliverable | Status | Notes |
| :--- | :--- | :--- | :--- |
| Layer 1 — Persistence | D1 SQL migration + typed repository | Complete | Composite tenant indexes + `version` column |
| Layer 2 — Domain & Crypto | Real WebCrypto HMAC-SHA256 / AES-256-GCM + optimistic lock | Complete | Zero FNV-1a/MD5, per-tenant degraded isolation |
| Layer 3 — Auth & RBAC API | Wired via `worker/src/auth/prod_auth_guard.ts` | Complete | 401/403/400/409/200/201 + `Cache-Control: no-store` |
| Layer 4 — UI & Tests | Accessible Vue 3 component + positive & negative tests | Complete | Loading/empty/error/active states |

## Before-Fix / Negative-Case Proof

<!-- Document concrete negative tests proving spoofed headers -> 401, cross-tenant/header mismatch/viewer write -> 403, stale expectedVersion -> 409, tamper rejection, etc. -->
- Spoofed identity headers (`x-tenant-id` / `x-actor-roles` without signed token) -> `401 UNAUTHENTICATED`
- Cross-tenant access & `x-tenant-id` mismatch -> `403 TENANT_MISMATCH` / `403 TENANT_HEADER_MISMATCH`
- Viewer role write attempt & empty roles -> `403 FORBIDDEN_ROLE`
- Stale `expectedVersion` write -> `409 CONFLICT`

## Verification Commands & Observed Outputs

```bash
# Paste exact commands run and observed pass counts (0 failed, 0 skipped)
```

## Verification Checklist

- [ ] Layer 1: D1 SQL migration added and appended to `db/schema.sql`
- [ ] Layer 2: Real WebCrypto cryptography and optimistic concurrency (`409`) verified
- [ ] Layer 3: Every route wired through `worker/src/auth/prod_auth_guard.ts` (zero raw identity header trust)
- [ ] Layer 4: Accessible Vue 3 UI component covers loading, empty, error, and active states
- [ ] Positive AND negative regression tests pass with 0 failures and 0 skipped tests
- [ ] Worker `pnpm typecheck`, `pnpm lint` (0 errors, 0 warnings), and `pnpm build` pass cleanly
- [ ] Frontend `pnpm typecheck` and `pnpm test` pass cleanly with JSON report verified by `verify-pr-evidence.mjs`
- [ ] Tracker reference uses `Part of #<tracker>` (never `Closes #` or `Fixes #` on master trackers); PR kept in Draft if incomplete
