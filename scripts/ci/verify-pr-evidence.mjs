#!/usr/bin/env node
/**
 * Fail-closed PR Evidence, Diff, and JSON Test Report Validator for 10minuteremail.
 * Usage:
 *   node scripts/ci/verify-pr-evidence.mjs [--pr-body <file>] [--diff <file>] [--test-report <file>...]
 */
import fs from 'node:fs';
import path from 'node:path';

export const MASTER_TRACKER_ISSUES = new Set([1, 2]);

export function parseArgs(argv) {
  const opts = {
    prBodyPath: null,
    diffPath: null,
    testReportPaths: [],
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--pr-body' && argv[i + 1]) {
      opts.prBodyPath = argv[++i];
    } else if (arg === '--diff' && argv[i + 1]) {
      opts.diffPath = argv[++i];
    } else if (arg === '--test-report' && argv[i + 1]) {
      opts.testReportPaths.push(argv[++i]);
    } else {
      throw new Error(`Unknown or incomplete argument: ${arg}`);
    }
  }
  return opts;
}

export function validatePrBody(bodyText) {
  const errors = [];
  if (typeof bodyText !== 'string' || bodyText.trim().length === 0) {
    return ['PR body is empty or missing.'];
  }

  const requiredSections = [
    '## Summary',
    '## Acceptance Evidence',
    '## Before-Fix / Negative-Case Proof',
    '## Verification Commands & Observed Outputs',
    '## Verification Checklist',
  ];
  for (const heading of requiredSections) {
    if (!bodyText.includes(heading)) {
      errors.push(`Missing required PR template section: "${heading}".`);
    }
  }

  // (a) Check for unchecked checklist items
  const unchecked = bodyText.match(/^\s*-\s*\[\s\]\s+.+$/gm) ?? [];
  if (unchecked.length > 0) {
    errors.push(
      `Found ${unchecked.length} unchecked Verification Checklist item(s); keep incomplete PRs in Draft.`,
    );
  }
  const checked = bodyText.match(/^\s*-\s*\[[xX]\]\s+.+$/gm) ?? [];
  if (checked.length < 8) {
    errors.push(
      `Expected at least 8 checked Verification Checklist items, found ${checked.length}.`,
    );
  }

  // (b) Block auto-close keywords targeting master tracker issues (#1, #2)
  const closeRegex = /\b(?:close[sd]?|fix(?:e[sd])?|resolve[sd]?)\s+#(\d+)\b/gi;
  let closeMatch = closeRegex.exec(bodyText);
  while (closeMatch !== null) {
    const issueNum = Number.parseInt(closeMatch[1], 10);
    if (MASTER_TRACKER_ISSUES.has(issueNum)) {
      errors.push(
        `Forbidden auto-close keyword "${closeMatch[0]}" targeting master tracker #${issueNum}; use "Part of #${issueNum} (<FEATURE_IDs>)".`,
      );
    }
    closeMatch = closeRegex.exec(bodyText);
  }

  // (c) Require concrete negative-case / before-fix proof content
  const negIdx = bodyText.indexOf('## Before-Fix / Negative-Case Proof');
  if (negIdx !== -1) {
    const rest = bodyText.slice(negIdx + '## Before-Fix / Negative-Case Proof'.length);
    const nextHeadingIdx = rest.search(/\n##\s+/);
    const negSection = (nextHeadingIdx === -1 ? rest : rest.slice(0, nextHeadingIdx))
      .replace(/<!--[\s\S]*?-->/g, '')
      .trim();
    if (
      negSection.length < 25 ||
      !/(401|403|409|reject|fail|denied|spoof|tamper|mismatch|conflict|before[- ]fix|negative)/i.test(
        negSection,
      )
    ) {
      errors.push(
        'Missing concrete negative-case / before-fix proof under "## Before-Fix / Negative-Case Proof".',
      );
    }
  }

  return errors;
}

export function validateDiff(diffText) {
  const errors = [];
  if (typeof diffText !== 'string' || diffText.trim().length === 0) {
    return errors;
  }

  let currentFile = '';
  const lines = diffText.split(/\r?\n/);

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (line.startsWith('+++ b/')) {
      currentFile = line.slice(6).trim();
      continue;
    }
    if (!line.startsWith('+') || line.startsWith('+++')) {
      continue;
    }
    const added = line.slice(1);
    const isTestFile = /\.(?:test|spec)\.[cm]?[jt]sx?$/i.test(currentFile);
    const isValidatorSelf = currentFile.startsWith('scripts/ci/verify-pr-evidence');
    const isWorkflowFile = currentFile.startsWith('.github/workflows/');
    const isSourceCode = /\.[cm]?[jt]sx?$/i.test(currentFile) && !isValidatorSelf;
    const isRouteOrService =
      isSourceCode &&
      !isTestFile &&
      !currentFile.endsWith('prod_auth_guard.ts') &&
      /(?:service|router|route|handler|api|worker)\.[cm]?[jt]s$/i.test(currentFile);

    // (d) Hidden test failures / bypasses
    if (isSourceCode && /\b(?:it|test|describe)\.(?:skip|only)\s*\(/.test(added)) {
      errors.push(`Forbidden skipped/focused test in ${currentFile}: ${added.trim()}`);
    }
    if (isWorkflowFile && /continue-on-error\s*:\s*true\b/i.test(added)) {
      errors.push(
        `Forbidden "continue-on-error: true" in required workflow ${currentFile}: ${added.trim()}`,
      );
    }
    if (isSourceCode && !isTestFile && /\b(?:TODO|FIXME)\b/.test(added)) {
      errors.push(`Unresolved TODO/FIXME in newly added source ${currentFile}: ${added.trim()}`);
    }

    // (e) Spoofable raw identity/role headers in API route handlers
    if (isRouteOrService) {
      if (/['"`]x-actor-(?:roles|permissions)['"`]/i.test(added)) {
        errors.push(
          `Forbidden spoofable role/permission header read in ${currentFile}: ${added.trim()}`,
        );
      }
      if (
        /\.header\(\s*['"`]x-(?:tenant-id|actor-id)['"`]\s*\)/i.test(added) &&
        !/prod_auth_guard|requireAuthenticatedPrincipal/i.test(added)
      ) {
        errors.push(
          `Forbidden raw identity header read in route handler ${currentFile} (use prod_auth_guard): ${added.trim()}`,
        );
      }
    }

    // (f) Non-cryptographic placeholder hashes (FNV-1a / MD5) for security
    if (
      isSourceCode &&
      !isTestFile &&
      (/(?:0x811c9dc5|2166136261|fnv1a|fnv_1a)/i.test(added) ||
        /createHash\(\s*['"`]md5['"`]\s*\)/i.test(added))
    ) {
      errors.push(
        `Forbidden non-cryptographic placeholder hash (FNV-1a/MD5) in ${currentFile}: ${added.trim()}`,
      );
    }
  }

  return errors;
}

export function validateTestReport(reportObj, label = 'test-report') {
  const errors = [];
  if (!reportObj || typeof reportObj !== 'object') {
    return [`${label}: JSON test report is missing or not an object.`];
  }

  // Support both Vitest JSON report format and custom Node test JSON report format
  let total = 0;
  let passed = 0;
  let failed = 0;
  let skipped = 0;

  if (typeof reportObj.numTotalTests === 'number') {
    total = reportObj.numTotalTests;
    passed = Number(reportObj.numPassedTests ?? 0);
    failed = Number(reportObj.numFailedTests ?? 0);
    skipped =
      Number(reportObj.numPendingTests ?? 0) + Number(reportObj.numTodoTests ?? 0);
    if (reportObj.success === false && failed === 0) {
      errors.push(`${label}: test runner reported success=false.`);
    }
  } else if (typeof reportObj.total === 'number') {
    total = reportObj.total;
    passed = Number(reportObj.passed ?? 0);
    failed = Number(reportObj.failed ?? 0);
    skipped = Number(reportObj.skipped ?? 0) + Number(reportObj.todo ?? 0);
  } else {
    return [`${label}: unrecognized JSON test report schema.`];
  }

  if (total <= 0) {
    errors.push(`${label}: test report contains 0 executed tests.`);
  }
  if (failed > 0) {
    errors.push(`${label}: test report has ${failed} failing test(s).`);
  }
  if (skipped > 0) {
    errors.push(`${label}: test report has ${skipped} skipped/todo test(s).`);
  }
  if (passed !== total) {
    errors.push(`${label}: passed (${passed}) !== total (${total}).`);
  }

  return errors;
}

export function runCli(argv = process.argv.slice(2)) {
  const opts = parseArgs(argv);
  if (!opts.prBodyPath && !opts.diffPath && opts.testReportPaths.length === 0) {
    throw new Error(
      'At least one of --pr-body, --diff, or --test-report must be provided.',
    );
  }

  const allErrors = [];
  if (opts.prBodyPath) {
    const text = fs.readFileSync(path.resolve(opts.prBodyPath), 'utf8');
    allErrors.push(...validatePrBody(text));
  }
  if (opts.diffPath) {
    const text = fs.readFileSync(path.resolve(opts.diffPath), 'utf8');
    allErrors.push(...validateDiff(text));
  }
  for (const reportPath of opts.testReportPaths) {
    const raw = fs.readFileSync(path.resolve(reportPath), 'utf8');
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      allErrors.push(`${reportPath}: invalid JSON (${String(err)}).`);
      continue;
    }
    allErrors.push(...validateTestReport(parsed, reportPath));
  }

  return allErrors;
}

if (
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(new URL(import.meta.url).pathname)
) {
  try {
    const errors = runCli();
    if (errors.length > 0) {
      console.error('PR EVIDENCE / VERIFICATION GATE FAILED:');
      for (const e of errors) {
        console.error(`  - ${e}`);
      }
      process.exit(1);
    }
    console.log('PR EVIDENCE / VERIFICATION GATE PASSED');
    process.exit(0);
  } catch (err) {
    console.error(`PR EVIDENCE VALIDATOR ERROR: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}
