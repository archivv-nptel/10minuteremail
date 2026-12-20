import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import {
  runCli,
  validateDiff,
  validatePrBody,
  validateTestReport,
} from './verify-pr-evidence.mjs';

const VALID_PR_BODY = `## Summary
- Scope: Implement Batch 1 production features
- Tracker Reference: Part of #1 (R25-F01, R25-F02)

## Acceptance Evidence
| Layer | Status |
| :--- | :--- |
| Layer 1-4 | Complete |

## Before-Fix / Negative-Case Proof
- Spoofed x-tenant-id / x-actor-roles headers rejected with 401 UNAUTHENTICATED
- Cross-tenant IDOR rejected with 403 TENANT_MISMATCH
- Stale expectedVersion rejected with 409 CONFLICT

## Verification Commands & Observed Outputs
\`\`\`bash
pnpm typecheck && pnpm lint && pnpm test
\`\`\`

## Verification Checklist
- [x] Layer 1 complete
- [x] Layer 2 complete
- [x] Layer 3 complete
- [x] Layer 4 complete
- [x] Positive and negative tests pass
- [x] Worker checks pass
- [x] Frontend checks pass
- [x] Tracker reference uses Part of #1
`;

describe('scripts/ci/verify-pr-evidence.mjs', () => {
  it('accepts a valid PR body, clean diff, and passing JSON test report', () => {
    assert.deepEqual(validatePrBody(VALID_PR_BODY), []);
    const cleanDiff = [
      '+++ b/worker/src/auth/prod_auth_guard.ts',
      '+export const GUARD_VERSION = 1;',
      '+++ b/worker/src/routers/prod_router.ts',
      '+const principal = await requireAuthenticatedPrincipal(c, { requiredRole: "editor" });',
    ].join('\n');
    assert.deepEqual(validateDiff(cleanDiff), []);
    assert.deepEqual(
      validateTestReport({
        numTotalTests: 24,
        numPassedTests: 24,
        numFailedTests: 0,
        numPendingTests: 0,
        success: true,
      }),
      [],
    );
    assert.deepEqual(
      validateTestReport({ total: 15, passed: 15, failed: 0, skipped: 0 }),
      [],
    );
  });

  it('rejects missing template sections and unchecked checklist items', () => {
    const errors = validatePrBody('## Summary\n- [ ] Incomplete item\n');
    assert.ok(errors.some((e) => e.includes('Missing required PR template section')));
    assert.ok(errors.some((e) => e.includes('unchecked Verification Checklist')));
  });

  it('rejects auto-close keywords targeting master trackers #1 and #2', () => {
    const bad1 = VALID_PR_BODY.replace('Part of #1', 'Closes #1');
    const bad2 = VALID_PR_BODY.replace('Part of #1', 'Fixes #2');
    assert.ok(validatePrBody(bad1).some((e) => e.includes('Forbidden auto-close keyword')));
    assert.ok(validatePrBody(bad2).some((e) => e.includes('Forbidden auto-close keyword')));
  });

  it('rejects missing negative-case proof', () => {
    const noNeg = VALID_PR_BODY.replace(
      /- Spoofed[\s\S]*?409 CONFLICT/,
      'Looks good.',
    );
    assert.ok(validatePrBody(noNeg).some((e) => e.includes('negative-case')));
  });

  it('rejects skipped/only tests, continue-on-error workflows, and unresolved TODOs', () => {
    const badDiff = [
      '+++ b/worker/src/foo.test.mjs',
      '+it.skip("bypassed", () => {});',
      '+test.only("focused", () => {});',
      '+++ b/.github/workflows/10minuteremail-verification-gate.yml',
      '+    continue-on-error: true',
      '+++ b/worker/src/foo_service.ts',
      '+// TODO: wire auth later',
    ].join('\n');
    const errors = validateDiff(badDiff);
    assert.ok(errors.some((e) => e.includes('skipped/focused test')));
    assert.ok(errors.some((e) => e.includes('continue-on-error: true')));
    assert.ok(errors.some((e) => e.includes('TODO/FIXME')));
  });

  it('rejects spoofable raw identity headers and FNV-1a/MD5 placeholder hashes', () => {
    const badDiff = [
      '+++ b/worker/src/foo_api/foo_service.ts',
      '+const role = c.req.header("x-actor-roles");',
      '+const tenant = c.req.header("x-tenant-id");',
      '+const hash = 0x811c9dc5;',
      '+const digest = crypto.createHash("md5").update(x).digest("hex");',
    ].join('\n');
    const errors = validateDiff(badDiff);
    assert.ok(errors.some((e) => e.includes('spoofable role/permission header')));
    assert.ok(errors.some((e) => e.includes('raw identity header')));
    assert.ok(errors.some((e) => e.includes('FNV-1a/MD5')));
  });

  it('rejects empty, failing, and skipped JSON test reports', () => {
    assert.ok(
      validateTestReport({ total: 0, passed: 0, failed: 0, skipped: 0 }).some((e) =>
        e.includes('0 executed tests'),
      ),
    );
    assert.ok(
      validateTestReport({ total: 10, passed: 9, failed: 1, skipped: 0 }).some((e) =>
        e.includes('1 failing test'),
      ),
    );
    assert.ok(
      validateTestReport({
        numTotalTests: 10,
        numPassedTests: 9,
        numFailedTests: 0,
        numPendingTests: 1,
        success: true,
      }).some((e) => e.includes('1 skipped/todo')),
    );
  });

  it('runs end-to-end via runCli with temporary files', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'verify-pr-'));
    const bodyFile = path.join(tmpDir, 'pr.md');
    const reportFile = path.join(tmpDir, 'report.json');
    fs.writeFileSync(bodyFile, VALID_PR_BODY, 'utf8');
    fs.writeFileSync(
      reportFile,
      JSON.stringify({ total: 5, passed: 5, failed: 0, skipped: 0 }),
      'utf8',
    );
    assert.deepEqual(
      runCli(['--pr-body', bodyFile, '--test-report', reportFile]),
      [],
    );
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });
});
