// Build the Worker using Wrangler's deploy --dry-run, then pass the absolute
// bundled entry path as WORKER_BUNDLE and run this file with node --test.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { registerHooks } from 'node:module';
import { env as processEnv } from 'node:process';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { signProdAuthToken } from '../../auth/prod_auth_guard.ts';
import { createSqliteD1Database } from '../test_d1_helper.mjs';
import { R25_F02_ROUTE_BASE } from './rust_wasm_mime_smime_parser_schema.ts';

test('bundled Worker gates MIME parsing and persists authenticated jobs', async () => {
  globalThis.self = globalThis;
  const mock = registerHooks({ resolve(specifier, context, next) {
    if (specifier === 'cloudflare:sockets') {
      return next('data:text/javascript,export function connect(){throw new Error("Unexpected SMTP connection")}', context);
    }
    return next(specifier, context);
  } });
  const { default: worker } = await import(pathToFileURL(processEnv.WORKER_BUNDLE).href)
    .finally(() => mock.deregister());
  const db = Object.assign(createSqliteD1Database(), {
    async batch(statements) {
      this.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        this.exec('COMMIT');
        return results;
      } catch (error) {
        this.exec('ROLLBACK');
        throw error;
      }
    },
  });
  const authSecret = 'test-only-prod-auth-worker-mime-2026';
  const env = { DB: db, JWT_SECRET: 'test-only-legacy-auth', PROD_AUTH_SIGNING_SECRET: authSecret,
    R25_F02_MIME_AUDIT_SECRET: 'test-only-worker-mime-audit-secret-2026' };
  const send = (path, options = {}, bindings = env) =>
    worker.fetch(new Request('https://worker.example.test' + path, options), bindings);
  const jobs = `${R25_F02_ROUTE_BASE}/jobs`;
  const parse = `${R25_F02_ROUTE_BASE}/parse`;
  assert.equal((await send(jobs)).status, 404);
  env.ENABLE_R25_F02_MIME = 'true';
  assert.equal((await send(jobs, {}, { ...env, R25_F02_MIME_AUDIT_SECRET: '' })).status, 503);
  assert.equal((await send(jobs)).status, 401);
  const token = await signProdAuthToken({ actorId: 'worker-test', tenantId: 'tenant-a', roles: ['admin'] }, authSecret);
  const headers = { authorization: `Bearer ${token}`, 'content-type': 'application/json' };
  const payload = { rawMime: 'From: billing@example.com\r\nSubject: Invoice\r\n\r\nSample body' };
  const post = {
    method: 'POST', headers: { ...headers, 'Idempotency-Key': 'bundled-mime' }, body: JSON.stringify(payload),
  };
  const conflicting = await send(parse, {
    ...post, body: JSON.stringify({ ...payload, idempotencyKey: 'different-key' }),
  });
  assert.equal(conflicting.status, 400);
  assert.equal((await conflicting.json()).error.code, 'OWN18_IDEMPOTENCY_KEY_MISMATCH');
  assert.equal((await send(parse, post)).status, 503);
  db.exec(readFileSync(new URL('../../../../db/2026-12-18-prod-r25-f02-mime-smime-parser.sql', import.meta.url), 'utf8'));
  const created = await send(parse, post);
  assert.equal(created.status, 201);
  const { job } = await created.json();
  const replay = await send(parse, post);
  assert.equal(replay.status, 200);
  assert.equal((await replay.json()).job.id, job.id);
  assert.equal(job.subject, 'Invoice');
  assert.equal(job.smime.verified, false);
  const oversized = await send(parse, { ...post, body: ' '.repeat(7 * 1024 * 1024) });
  assert.equal(oversized.status, 413);
  const listed = await (await send(jobs, { headers })).json();
  assert.equal(listed.jobs[0].id, job.id);
  assert.equal(listed.usage.totalParsedMessages, 1);
  assert.equal((await send(jobs + '?tenantId=tenant-b', { headers })).status, 403);
  assert.equal((await send('/api/settings', { headers })).status, 401);
  assert.equal((await send(jobs + '/' + job.id, { method: 'DELETE', headers })).status, 200);
  assert.deepEqual((await (await send(jobs, { headers })).json()).jobs, []);

  const streamPath = `${R25_F02_ROUTE_BASE}/stream`;
  assert.equal((await send(streamPath)).status, 401);
  assert.equal((await send(streamPath + '?tenantId=foreign', { headers })).status, 403);
  const stream = await send(streamPath, { headers });
  assert.equal(stream.status, 200);
  assert.match(stream.headers.get('content-type'), /text\/event-stream/);
  assert.equal(stream.headers.get('cache-control'), 'no-store');
  const reader = stream.body.getReader();
  const decoder = new TextDecoder();
  const initial = decoder.decode((await reader.read()).value);
  assert.match(initial, /event: progress/);
  assert.match(initial, /"records":0/);
  const newJob = await send(parse, {
    ...post, headers: { ...headers, 'Idempotency-Key': 'new-job' },
  });
  assert.equal(newJob.status, 201);
  let observed = '';
  for (;;) {
    const chunk = await reader.read();
    if (chunk.done) break;
    observed += decoder.decode(chunk.value, { stream: true });
  }
  assert.match(observed, /"revisions":1/);
  assert.match(observed, /event: done/);
  assert.doesNotMatch(observed, /fixture@example|rawMime|target_pool/);

  const noWasm = await send(jobs, { headers }, { ...env, REQUIRE_R25_F02_MIME_WASM: 'true' });
  assert.equal(noWasm.status, 503);
  const brokenWasm = { fetch: async () => new Response(null, { status: 503 }) };
  const wasmPost = { ...post, headers: { ...headers, 'Idempotency-Key': 'wasm-integration' },
    body: JSON.stringify({ rawMime: 'From: Alice <alice@example.test>\r\nSubject: =?UTF-8?B?Q2Fmw6k=?=\r\n\r\nhello' }) };
  assert.equal((await send(parse, wasmPost, { ...env, R25_F02_MIME_WASM: brokenWasm })).status, 503);
  let sidecarCancelled = false;
  const oversizedWasm = { fetch: async () => new Response(new ReadableStream({
    pull(controller) { controller.enqueue(new Uint8Array(600_000)); },
    cancel() { sidecarCancelled = true; },
  })) };
  const rejected = await send(parse, wasmPost, { ...env, R25_F02_MIME_WASM: oversizedWasm });
  assert.equal(rejected.status, 503);
  assert.equal(sidecarCancelled, true);
  const afterRejection = await (await send(jobs, { headers })).json();
  assert.deepEqual(afterRejection.jobs.map(saved => saved.subject), ['Invoice']);
  assert.equal(afterRejection.usage.totalParsedMessages, 2);
  if (processEnv.TEST_FORK_MIME_WASM === '1') {
    const generated = await import('../../../../mail-parser-wasm/web/mail_parser_wasm.js');
    const { headerSummaryHandler } = await import('../../../../mail-parser-wasm/worker/header-summary.js');
    generated.initSync({ module: readFileSync(new URL('../../../../mail-parser-wasm/web/mail_parser_wasm_bg.wasm', import.meta.url)) });
    const response = await send(parse, wasmPost, { ...env, REQUIRE_R25_F02_MIME_WASM: 'true',
      R25_F02_MIME_WASM: { fetch: headerSummaryHandler(generated.parse_message, generated.parse_mime_leaves) } });
    assert.equal(response.status, 201);
    const { job: parsed } = await response.json();
    assert.equal(parsed.subject, 'Café');
    assert.equal(parsed.parts[0].byteSize, 5);
    assert.equal(await db.prepare('SELECT byte_size FROM prod_r25_f02_mime_parts WHERE job_id = ?')
      .bind(parsed.id).first('byte_size'), 5);
  }
});
