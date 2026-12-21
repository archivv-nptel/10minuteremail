import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { headerSummaryHandler } from './header-summary.js';
import { initSync, parse_message } from '../web/mail_parser_wasm.js';

test('the fork-built Rust parser decodes real RFC 2047 MIME headers', async () => {
  initSync({ module: readFileSync(new URL('../web/mail_parser_wasm_bg.wasm', import.meta.url)) });
  const handle = headerSummaryHandler(parse_message);
  const mail = 'From: Alice <alice@example.test>\r\nSubject: =?UTF-8?B?Q2Fmw6k=?=\r\n\r\nhello';
  const response = await handle(new Request('https://internal/header-summary', { method: 'POST', body: mail }));
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { subject: 'Café', sender: 'Alice <alice@example.test>' });
  const oversized = await handle(new Request('https://internal/header-summary', { method: 'POST', body: 'x'.repeat(1048577) }));
  assert.equal(oversized.status, 413);
});
