# Engineering Incidents & Root-Cause Catalog — `10minuteremail`

This durable catalog records concrete architectural, security, and CI defects audited in `archivv-nptel/10minuteremail`, why prior workflows missed them, and the permanent automated controls installed to prevent recurrence.

## INC-001: Spoofable Raw Identity Headers in v2 Feature Endpoints
- **Symptom:** Early v2 service endpoints accepted raw `x-tenant-id` headers without cryptographic principal verification, allowing any caller to impersonate another tenant or privilege tier.
- **Root Cause:** No centralized server-side auth & RBAC guard existed in `worker/src/auth/`, so each feature parsed headers ad hoc.
- **Why Missed Earlier:** Unit tests passed `X-Tenant-Id` directly and did not test unauthenticated spoofed headers or empty-role RBAC downgrade.
- **Permanent Prevention:**
  - Centralized fail-closed guard in `worker/src/auth/prod_auth_guard.ts` + `worker/src/auth/prod_auth_guard.test.mjs`.
  - `scripts/ci/verify-pr-evidence.mjs` fails CI if newly added route handlers read `x-actor-roles`, `x-actor-permissions`, or raw unverified `x-tenant-id`/`x-actor-id` headers.

## INC-002: Missing Layer 4 Accessible Frontend UI for Backend v2 Features
- **Symptom:** Backend REST endpoints shipped without matching Vue 3 management panels, leaving features unobservable and inoperable from `frontend/`.
- **Root Cause:** Prior workflow treated backend worker modules and backend tests as "done" without enforcing vertical Layer 4 UI completion.
- **Why Missed Earlier:** `frontend` typecheck and `vitest` were not coupled to feature acceptance criteria in PR validation.
- **Permanent Prevention:**
  - Mandatory 4-layer vertical standard in `docs/engineering/verification.md` and `.github/pull_request_template.md`.
  - `.github/workflows/10minuteremail-verification-gate.yml` runs both `worker` and `frontend` strict typecheck + JSON-reported test suites on every PR.

## INC-003: Shared-File Merge-Conflict Cluster (`worker/tsconfig.json`, `worker/src/error_codes.ts`)
- **Symptom:** Independent feature branches each edited `worker/tsconfig.json` (`allowImportingTsExtensions`, `noEmit`) and `worker/src/error_codes.ts`, guaranteeing merge conflicts across concurrent PRs.
- **Root Cause:** Shared TypeScript and error registry configuration was modified per feature instead of consolidated into a foundation commit.
- **Permanent Prevention:**
  - Consolidated `worker/tsconfig.json` and shared `worker/src/error_codes.ts` base registry on the foundation branch `chore/engineering-standards-ci-and-verification-gate`.

## INC-004: Unpinned Third-Party GitHub Actions & Missing PR Evidence Gate
- **Symptom:** Existing `.github/workflows/pr_agent.yml` referenced `qodo-ai/pr-agent@main` (mutable branch ref), and `.github/workflows/e2e.yml` used floating major tags (`@v6`, `@v5`) without `step-security/harden-runner`, PR evidence checks, or JSON test report validation.
- **Root Cause:** No fail-closed policy job existed to verify PR templates, block skipped tests (`test.skip` / `it.skip`), reject `Closes #1`/`Fixes #2` on master trackers, or verify non-zero test execution.
- **Permanent Prevention:**
  - Hardened two-job `.github/workflows/10minuteremail-verification-gate.yml` with commit-SHA pinned actions, `step-security/harden-runner`, least-privilege `contents: read`, and fail-closed `scripts/ci/verify-pr-evidence.mjs`.

## INC-005: Global Degraded-Mode & Missing Optimistic Concurrency Controls
- **Symptom:** In-memory fallback stores lacked per-tenant degraded-mode isolation and optimistic `expectedVersion` locking, creating risks of cross-tenant DoS and silent lost updates.
- **Permanent Prevention:**
  - All production repositories enforce per-tenant degraded-mode sets (`Set<string>` keyed by `tenantId`), composite `(tenantId, resourceId)` keys, `expectedVersion` -> `409 Conflict`, and cascading deletes verified by negative regression tests.
