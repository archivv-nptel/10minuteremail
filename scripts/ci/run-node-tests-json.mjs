#!/usr/bin/env node
/**
 * Runs node:test files and emits a deterministic JSON test report verified by verify-pr-evidence.mjs.
 * Usage: node scripts/ci/run-node-tests-json.mjs <output.json> <test-file-1> [test-file-2...]
 */
import fs from 'node:fs';
import path from 'node:path';
import { run } from 'node:test';

const [outputPath, ...testFiles] = process.argv.slice(2);
if (!outputPath || testFiles.length === 0) {
  console.error('Usage: node run-node-tests-json.mjs <output.json> <test-files...>');
  process.exit(1);
}

const resolvedFiles = testFiles.map((f) => path.resolve(f));
let total = 0;
let passed = 0;
let failed = 0;
let skipped = 0;
let todo = 0;
const failures = [];

for await (const event of run({ files: resolvedFiles })) {
  if (event.type === 'test:pass') {
    const data = event.data;
    if (data.details?.type === 'suite') continue;
    if (data.skip) {
      skipped += 1;
      total += 1;
    } else if (data.todo) {
      todo += 1;
      total += 1;
    } else {
      passed += 1;
      total += 1;
    }
  } else if (event.type === 'test:fail') {
    const data = event.data;
    if (data.details?.type === 'suite') continue;
    failed += 1;
    total += 1;
    failures.push({
      name: data.name,
      file: data.file,
      error: String(data.details?.error?.message ?? data.details?.error ?? 'unknown error'),
    });
  }
}

const report = {
  generatedAt: new Date().toISOString(),
  files: testFiles,
  total,
  passed,
  failed,
  skipped,
  todo,
  success: failed === 0 && skipped === 0 && todo === 0 && total > 0,
  failures,
};
fs.mkdirSync(path.dirname(path.resolve(outputPath)), { recursive: true });
fs.writeFileSync(path.resolve(outputPath), JSON.stringify(report, null, 2) + '\n', 'utf8');
console.log(
  `Node test JSON report written to ${outputPath}: total=${total} passed=${passed} failed=${failed} skipped=${skipped}`,
);
if (!report.success) {
  for (const f of failures) {
    console.error(`FAIL ${f.file} :: ${f.name}: ${f.error}`);
  }
  process.exit(1);
}
process.exit(0);
