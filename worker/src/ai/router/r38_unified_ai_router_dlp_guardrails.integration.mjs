// Local Worker bundle and D1 only; no model clients or provider calls.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import { env } from 'node:process';
import { test } from 'node:test';
import { signProdAuthToken } from '../../auth/prod_auth_guard.ts';

const base = '/api/v2/10minuteremail/r38-unified-ai-router-dlp-guardrails';
const require = createRequire(import.meta.url);
const { Miniflare, convertV4MiniflareOptions } = createRequire(require.resolve('wrangler'))('miniflare');

test('bundled local preview blocks high-risk fixtures without keeping prompt text or suggesting a model', async (t) => {
  const secret = 'integration-only-local-preview-auth-secret';
  const mf = new Miniflare(convertV4MiniflareOptions({
    modules: true, scriptPath: resolve(env.WORKER_BUNDLE),
    compatibilityDate: '2026-10-01', compatibilityFlags: ['nodejs_compat'],
    d1Databases: ['DB'],
    bindings: {
      JWT_SECRET: 'integration-only-unused-legacy-jwt-secret',
      ENABLE_R25_F10_ROUTER_PREVIEW: 'true', PROD_AUTH_SIGNING_SECRET: secret,
      R25_F10_TRACE_SIGNING_SECRET: 'integration-only-local-preview-signing-secret',
    },
  }));
  t.after(() => mf.dispose());
  const token = (tenantId, role) => signProdAuthToken({ actorId: 'fixture', tenantId, roles: [role] }, secret);
  const [editor, viewer, other] = await Promise.all([token('a', 'editor'), token('a', 'viewer'), token('b', 'viewer')]);
  const send = (method, path, bearer, body, key = 'fixture') =>
    mf.dispatchFetch('http://worker.example.invalid' + base + path, {
      method, headers: {
        ...(bearer ? { authorization: `Bearer ${bearer}` } : {}),
        ...(body ? { 'content-type': 'application/json', 'idempotency-key': key } : {}),
      },
      ...(body ? { body: JSON.stringify(body) } : {}),
    });
  const fixture = { schemaVersion: 1, taskType: 'summarize', blockOnHighRiskDlp: false,
    prompt: 'Synthetic Japanese flower example and fixture ID 123-45-6789 for test only' };
  assert.equal((await send('POST', '/preview', undefined, fixture)).status, 401);
  assert.equal((await send('POST', '/preview', viewer, fixture)).status, 403);
  assert.equal((await send('POST', '/preview', editor, fixture)).status, 503);
  const db = await mf.getD1Database('DB');
  const sql = readFileSync(new URL('../../../../db/schema.sql', import.meta.url), 'utf8');
  for (const statement of sql.replace(/^\s*--.*$/gm, '').split(';')) {
    if (statement.trim()) await db.prepare(statement).run();
  }
  const blocked = await send('POST', '/preview', editor, fixture);
  assert.equal(blocked.status, 201);
  const result = await blocked.json();
  assert.equal(result.trace.status, 'blocked_dlp');
  assert.equal(result.trace.selectedModel, null);
  assert.equal(result.inferencePerformed, false);
  assert.doesNotMatch(JSON.stringify(result), /Japanese flower|123-45-6789/);
  const id = result.trace.id;
  assert.equal(await db.prepare('SELECT redacted_prompt FROM f10_ai_routing_traces WHERE id = ?1').bind(id).first('redacted_prompt'), '');
  assert.equal((await send('GET', '/traces/' + id, other)).status, 404);
  const own = await send('GET', '/traces/' + id, viewer);
  assert.equal(own.status, 200);
  assert.equal(own.headers.get('cache-control'), 'no-store');
  assert.equal((await send('POST', '/preview', editor, { ...fixture, prompt: 'fixture only', simulatePrimaryOutage: true, maxLatencyMs: 50 }, 'budget')).status, 422);
  const clean = await send('POST', '/preview', editor, { ...fixture, prompt: 'ordinary synthetic example' }, 'clean');
  assert.equal(clean.status, 201);
  assert.equal((await clean.json()).inferencePerformed, false);
  assert.equal(await db.prepare('SELECT COUNT(*) AS n FROM f10_ai_dlp_usage_ledger').first('n'), 2);
});
