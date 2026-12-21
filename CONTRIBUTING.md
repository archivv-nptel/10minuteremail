# Contributing to `10minuteremail`

Thank you for contributing. All human and AI-agent contributions MUST satisfy our 4-layer production standard and verification gate before merging to `main`.

## Standing Rules

1. **4-Layer Vertical Completion**: Every feature must ship with (1) D1 SQL migration & typed repository, (2) WebCrypto/concurrency-hardened domain logic, (3) fail-closed API wired through `worker/src/auth/prod_auth_guard.ts`, and (4) accessible Vue 3 UI component (`frontend/src/components/prod/`) + positive and negative regression tests.
2. **Never Auto-Close Master Trackers**: Reference roadmap items as `Part of #1 (R25-FXX)` or `Part of #2 (R25-FXX)`. Never use `Closes #1`, `Fixes #1`, `Closes #2`, or `Fixes #2`.
3. **Zero Spoofable Headers or Toy Crypto**: Never authenticate or authorize from raw `x-tenant-id`, `x-actor-id`, `x-actor-roles`, or `x-actor-permissions` headers. Never use FNV-1a or MD5 for tokens, signatures, or seals.
4. **Zero Skipped Tests**: `test.skip`, `it.skip`, `describe.skip`, `test.only`, `it.only`, and `continue-on-error: true` on required CI steps are prohibited and rejected by `scripts/ci/verify-pr-evidence.mjs`.
5. **Draft Until Verified**: Keep incomplete PRs in Draft until all local checks in `docs/engineering/verification.md` pass with zero errors and zero warnings.

See `docs/engineering/verification.md`, `docs/engineering/incidents.md`, and `docs/engineering/controls.md` for full baseline commands and incident prevention controls.
