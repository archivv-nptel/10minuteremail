# Standing Engineering Governance & 4-Layer Verification Gate

Every PR targeting `main` MUST pass both required checks (`10minuteremail Policy` and `10minuteremail Verification Gate`):

1. **4-Layer Vertical Standard**: D1 SQL migration + typed repository, real WebCrypto & optimistic concurrency (`409`), fail-closed `worker/src/auth/prod_auth_guard.ts` RBAC, and accessible Vue 3 UI + positive/negative tests.
2. **Master Tracker Safety**: Always reference `Part of #1 (R25-FXX)` or `Part of #2 (R25-FXX)`. Never auto-close `#1` or `#2`.
3. **Zero Skipped Tests & Zero Spoofable Headers**: Enforced automatically by `scripts/ci/verify-pr-evidence.mjs`.

See `docs/engineering/verification.md`, `docs/engineering/incidents.md`, and `docs/engineering/controls.md`.
