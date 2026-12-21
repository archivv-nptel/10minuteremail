import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { headerSummaryHandler } from './header-summary.js';
import { initSync, parse_message, parse_mime_leaves } from '../web/mail_parser_wasm.js';

test('the fork-built Rust parser decodes real RFC 2047 MIME headers', async () => {
  initSync({ module: readFileSync(new URL('../web/mail_parser_wasm_bg.wasm', import.meta.url)) });
  const handle = headerSummaryHandler(parse_message, parse_mime_leaves);
  const mail = 'From: Alice <alice@example.test>\r\nSubject: =?UTF-8?B?Q2Fmw6k=?=\r\n\r\nhello';
  const response = await handle(new Request('https://internal/header-summary', { method: 'POST', body: mail }));
  assert.equal(response.status, 200);
  const result = await response.json();
  assert.equal(result.subject, 'Café');
  assert.equal(result.sender, 'Alice <alice@example.test>');
  assert.equal(result.parts[0].textPreview, 'hello');
  const binary = [
    'Content-Type: multipart/mixed; boundary=fx', '', '--fx',
    'Content-Type: application/octet-stream; name="sample.bin"',
    'Content-Disposition: attachment; filename="sample.bin"',
    'Content-Transfer-Encoding: base64', '', 'AP+A', '--fx--',
  ].join('\r\n');
  const data = await (await handle(new Request('https://internal/header-summary', { method: 'POST', body: binary }))).json();
  assert.equal(data.parts[0].filename, 'sample.bin');
  assert.equal(data.parts[0].byteSize, 3);
  assert.equal(data.parts[0].textPreview, '');
  const expected = await crypto.subtle.digest('SHA-256', Uint8Array.of(0,255,128));
  assert.equal(data.parts[0].sha256Hex, Buffer.from(expected).toString('hex'));
  const oversized = await handle(new Request('https://internal/header-summary', { method: 'POST', body: 'x'.repeat(1048577) }));
  assert.equal(oversized.status, 413);
});
