# Automated Engineering Controls Inventory — `10minuteremail`

## In-Repo Automated Controls

| Control | Path | Enforcement |
| :--- | :--- | :--- |
| Fail-closed PR & Diff Validator | `scripts/ci/verify-pr-evidence.mjs` | Blocks missing PR sections/checklists, master-tracker auto-close keywords, missing negative-case proof, `.skip`/`.only`/`continue-on-error`, spoofable identity headers, FNV-1a/MD5 placeholders, and empty/failing/skipped JSON test reports |
| Validator Regression Suite | `scripts/ci/verify-pr-evidence.test.mjs` | Positive & negative tests covering every fail-closed rule |
| Hardened 2-Job CI Gate | `.github/workflows/10minuteremail-verification-gate.yml` | Pinned SHA actions + `harden-runner`, `10minuteremail Policy` + `10minuteremail Verification Gate` (worker + frontend + JSON report verification) |
| Centralized Auth & RBAC Guard | `worker/src/auth/prod_auth_guard.ts` | WebCrypto HMAC-SHA256 Bearer/API-key/cookie auth, tenant binding, role hierarchy, `Cache-Control: no-store` |
| Auth Guard Regression Suite | `worker/src/auth/prod_auth_guard.test.mjs` | Verifies 401/403 fail-closed behavior on spoofed headers, cross-tenant IDOR, header mismatch, and empty/insufficient roles |
| PR Evidence Template | `.github/pull_request_template.md` | Enforces Acceptance Evidence table, before-fix/negative proof, exact commands, 8-item checklist, and `Part of #<tracker>` |
| Code Ownership | `CODEOWNERS` | Protects `.github/workflows/`, `scripts/ci/`, `ci/`, `docs/engineering/`, `worker/src/auth/`, `AGENTS.md`, `CONTRIBUTING.md` |

## Host-Side Admin Activation Commands

Run once by a repository administrator with authenticated `gh` CLI:

```bash
# Install branch protection ruleset requiring both Policy and Verification Gate checks on main
bash ci/protect-main.sh archivv-nptel/10minuteremail

# Create/update and pin the standing governance guide issue
bash ci/install-standing-guide.sh archivv-nptel/10minuteremail
```
