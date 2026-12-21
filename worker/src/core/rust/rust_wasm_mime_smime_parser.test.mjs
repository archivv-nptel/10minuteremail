import { Buffer } from 'node:buffer';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { describe, it } from 'node:test';
import {
  PROD_AUTH_ERROR_CODES,
  signProdAuthToken,
} from '../../auth/prod_auth_guard.ts';
import {
  MimeSmimeParserRepository,
} from './rust_wasm_mime_smime_parser_adapter.ts';
import { createSqliteD1Database } from '../test_d1_helper.mjs';
import { R25_F02_ROUTE_BASE } from './rust_wasm_mime_smime_parser_schema.ts';
import { createMimeSmimeParserApp } from './rust_wasm_mime_smime_parser_service.ts';

const AUTH_SECRET = 'r25-f02-test-auth-signing-secret-key-2026';
const SEAL_SECRET = 'r25-f02-test-seal-secret-key-2026';

const SAMPLE_MULTIPART_MIME = [
  'From: Billing <billing@example.com>',
  'Subject: Quarterly Receipt',
  'MIME-Version: 1.0',
  'Content-Type: multipart/mixed; boundary="bnd_r25_f02"',
  '',
  '--bnd_r25_f02',
  'Content-Type: text/plain; charset="utf-8"',
  'Content-Transfer-Encoding: quoted-printable',
  '',
  'Hello=20World! Receipt attached.',
  '--bnd_r25_f02',
  'Content-Type: application/pdf; name="receipt.pdf"',
  'Content-Disposition: attachment; filename="receipt.pdf"',
  'Content-Transfer-Encoding: base64',
  '',
  Buffer.from('%PDF-1.4 sample receipt', 'utf8').toString('base64'),
  '--bnd_r25_f02--',
].join('\r\n');

function withSqliteBatch(db) {
  return Object.assign(db, {
    async batch(statements) {
      db.exec('BEGIN');
      try {
        const results = [];
        for (const statement of statements) results.push(await statement.run());
        db.exec('COMMIT');
        return results;
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
    },
  });
}

describe('R25-F02 Rust WASM MIME & S/MIME Parser v2 (4-Layer Production Suite)', () => {
  it('replays the durable winner when two writers share a MIME idempotency key', async () => {
    const db = withSqliteBatch(createSqliteD1Database());
    db.exec(readFileSync(new URL('../../../../db/2026-12-18-prod-r25-f02-mime-smime-parser.sql', import.meta.url), 'utf8'));
    const makeRepo = () => new MimeSmimeParserRepository({ db, sealSecret: SEAL_SECRET });
    const tenant = 'tenant-race';
    const input = { idempotencyKey: 'race-key', rawMime: SAMPLE_MULTIPART_MIME };
    const batch = db.batch.bind(db);
    let winner;
    db.batch = async (statements) => {
      db.batch = batch;
      winner = await makeRepo().parseAndStore(tenant, input);
      return batch(statements);
    };
    const repo = makeRepo();
    const replay = await repo.parseAndStore(tenant, input);
    assert.equal(winner.replayed, false);
    assert.equal(replay.replayed, true);
    assert.equal(replay.job.id, winner.job.id);
    assert.equal(repo.isTenantDegraded(tenant), false);
    assert.equal((await repo.readUsage(tenant)).totalParsedMessages, 1);
    assert.equal(await db.prepare('SELECT COUNT(*) AS count FROM prod_r25_f02_mime_parts').first('count'), 2);
    const other = await makeRepo().parseAndStore('tenant-other', input);
    assert.equal(other.replayed, false);
    assert.notEqual(other.job.id, winner.job.id);
  });

  it('rolls back durable MIME job creation when a part write fails', async () => {
    const db = withSqliteBatch(createSqliteD1Database());
    db.exec(readFileSync(new URL('../../../../db/2026-12-18-prod-r25-f02-mime-smime-parser.sql', import.meta.url), 'utf8'));
    db.exec(`CREATE TRIGGER reject_bad_part BEFORE INSERT ON prod_r25_f02_mime_parts
      WHEN NEW.tenant_id = 'tenant-bad' AND NEW.part_index = 1 BEGIN SELECT RAISE(ABORT, 'part rejected'); END;`);
    const repo = new MimeSmimeParserRepository({ db, sealSecret: SEAL_SECRET });
    const app = createMimeSmimeParserApp({ repository: repo, authConfig: { signingSecret: AUTH_SECRET } });
    const create = async (tenantId) => {
      const token = await signProdAuthToken({ actorId: 'editor', tenantId, roles: ['editor'] }, AUTH_SECRET);
      return app.request(`${R25_F02_ROUTE_BASE}/parse`, {
        method: 'POST',
        headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
        body: JSON.stringify({ idempotencyKey: 'atomic-mime-job', rawMime: SAMPLE_MULTIPART_MIME }),
      });
    };
    const bad = await create('tenant-bad');
    assert.equal(bad.status, 201);
    assert.equal(repo.isTenantDegraded('tenant-bad'), true);
    for (const table of ['prod_r25_f02_mime_jobs', 'prod_r25_f02_mime_parts', 'prod_r25_f02_usage']) {
      assert.equal(await db.prepare(`SELECT COUNT(*) AS count FROM ${table} WHERE tenant_id = ?`).bind('tenant-bad').first('count'), 0);
    }
    const good = await create('tenant-good');
    assert.equal(good.status, 201);
    assert.equal(repo.isTenantDegraded('tenant-good'), false);
    assert.equal(await db.prepare('SELECT COUNT(*) AS count FROM prod_r25_f02_mime_parts WHERE tenant_id = ?').bind('tenant-good').first('count'), 2);
  });

  it('lists durable jobs and immutable usage from a fresh API instance', async () => {
    const db = withSqliteBatch(createSqliteD1Database());
    db.exec(readFileSync(new URL('../../../../db/2026-12-18-prod-r25-f02-mime-smime-parser.sql', import.meta.url), 'utf8'));
    const makeRepo = () => new MimeSmimeParserRepository({ db, sealSecret: SEAL_SECRET });
    const makeApp = () => createMimeSmimeParserApp({ repository: makeRepo(), authConfig: { signingSecret: AUTH_SECRET } });
    const token = async (tenantId) => signProdAuthToken({ actorId: 'admin', tenantId, roles: ['admin'] }, AUTH_SECRET);
    const tenant = 'tenant-durable';
    const authorization = `Bearer ${await token(tenant)}`;
    const response = await makeApp().request(`${R25_F02_ROUTE_BASE}/parse`, {
      method: 'POST', headers: { authorization, 'content-type': 'application/json' },
      body: JSON.stringify({ idempotencyKey: 'durable-usage', rawMime: SAMPLE_MULTIPART_MIME }),
    });
    assert.equal(response.status, 201);
    const { job } = await response.json();
    const list = async (auth) => {
      const result = await makeApp().request(`${R25_F02_ROUTE_BASE}/jobs`, { headers: { authorization: auth } });
      assert.equal(result.status, 200);
      return result.json();
    };
    const listed = await list(authorization);
    assert.deepEqual(listed.jobs.map(({ id }) => id), [job.id]);
    assert.equal(listed.usage.totalParsedMessages, 1);
    assert.equal(listed.usage.totalBytesProcessed, Buffer.byteLength(SAMPLE_MULTIPART_MIME));
    const unrelated = await list(`Bearer ${await token('tenant-unrelated')}`);
    assert.deepEqual(unrelated.jobs, []);
    assert.equal(unrelated.usage.totalParsedMessages, 0);
    const del = () => makeApp().request(`${R25_F02_ROUTE_BASE}/jobs/${job.id}`, { method: 'DELETE', headers: { authorization } });
    db.exec("CREATE TRIGGER reject_delete BEFORE DELETE ON prod_r25_f02_mime_jobs BEGIN SELECT RAISE(ABORT, 'delete rejected'); END;");
    assert.notEqual((await del()).status, 200);
    assert.equal(await db.prepare('SELECT COUNT(*) AS count FROM prod_r25_f02_mime_parts WHERE job_id = ?').bind(job.id).first('count'), 2);
    db.exec('DROP TRIGGER reject_delete');
    assert.equal((await del()).status, 200);
    const after = await list(authorization);
    assert.deepEqual(after.jobs, []);
    assert.equal(after.usage.totalParsedMessages, 1);
  });

  it('marks signed MIME unverified and does not trust historical HMAC flags', async () => {
    const db = withSqliteBatch(createSqliteD1Database());
    db.exec(readFileSync(new URL('../../../../db/2026-12-18-prod-r25-f02-mime-smime-parser.sql', import.meta.url), 'utf8'));
    const makeRepo = () => new MimeSmimeParserRepository({ db, sealSecret: SEAL_SECRET });
    const tenant = 'tenant-signature';
    const rawMime = [
      'From: billing@example.com',
      'MIME-Version: 1.0',
      'Content-Type: multipart/signed; protocol="application/pkcs7-signature"; boundary="signed"',
      '', '--signed', 'Content-Type: text/plain', '', 'Signed fixture text',
      '--signed', 'Content-Type: application/pkcs7-signature', '', 'fixture', '--signed--',
    ].join('\r\n');
    const { job } = await makeRepo().parseAndStore(tenant, { idempotencyKey: 'signed-message', rawMime });
    assert.equal(job.smime.signed, true);
    assert.equal(job.smime.verified, false);
    assert.equal(job.smime.signerHint, null);
    await db.prepare('UPDATE prod_r25_f02_mime_jobs SET smime_verified = 1, parsed_summary_json = ? WHERE tenant_id = ? AND id = ?')
      .bind(JSON.stringify({ parts: job.parts, smime: { signed: true, verified: true, algorithm: 'HMAC-SHA256', signerHint: 'untrusted' } }), tenant, job.id).run();
    const stored = await makeRepo().getJob(tenant, job.id);
    assert.equal(stored.smime.verified, false);
    assert.equal(stored.smime.signed, false);
    assert.equal(stored.smime.signerHint, null);
  });

  it('reports healthy D1 only when the tenant storage query succeeds', async () => {
    const db = createSqliteD1Database();
    const repo = new MimeSmimeParserRepository({ db, sealSecret: SEAL_SECRET });
    const app = createMimeSmimeParserApp({ repository: repo, authConfig: { signingSecret: AUTH_SECRET } });
    const check = async (tenantId) => {
      const token = await signProdAuthToken({ actorId: 'viewer', tenantId, roles: ['viewer'] }, AUTH_SECRET);
      const response = await app.request(`${R25_F02_ROUTE_BASE}/health`, {
        headers: { authorization: `Bearer ${token}` },
      });
      assert.equal(response.status, 200);
      return response.json();
    };

    const unprovisioned = await check('tenant-a');
    assert.equal(unprovisioned.status, 'degraded');
    assert.equal(unprovisioned.storageMode, 'local_fallback');
    db.exec(readFileSync(new URL('../../../../db/2026-12-18-prod-r25-f02-mime-smime-parser.sql', import.meta.url), 'utf8'));
    const ready = await check('tenant-b');
    assert.equal(ready.status, 'healthy');
    assert.equal(ready.storageMode, 'd1');
    repo.setTenantDegraded('tenant-a', true);
    assert.equal((await check('tenant-a')).status, 'degraded');
    assert.equal((await check('tenant-b')).status, 'healthy');
  });

  it('parses unsigned multipart MIME, replays idempotency key, and enforces optimistic updates', async () => {
    const repo = new MimeSmimeParserRepository({ sealSecret: SEAL_SECRET });
    const app = createMimeSmimeParserApp({
      repository: repo,
      authConfig: { signingSecret: AUTH_SECRET },
    });

    const editorToken = await signProdAuthToken(
      { actorId: 'ed-1', tenantId: 'tenant-a', roles: ['editor'] },
      AUTH_SECRET,
    );
    const adminToken = await signProdAuthToken(
      { actorId: 'adm-1', tenantId: 'tenant-a', roles: ['admin'] },
      AUTH_SECRET,
    );

    const createRes = await app.request(`${R25_F02_ROUTE_BASE}/parse`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${editorToken}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        idempotencyKey: 'idem-mime-001',
        rawMime: SAMPLE_MULTIPART_MIME,
      }),
    });
    assert.equal(createRes.status, 201);
    const created = await createRes.json();
    assert.equal(created.ok, true);
    assert.equal(created.replayed, false);
    assert.equal(created.job.partCount, 2);
    assert.equal(created.job.attachmentCount, 1);
    assert.equal(created.job.smime.signed, false);
    assert.equal(created.job.smime.verified, false);
    assert.equal(created.job.version, 1);
    assert.match(created.job.auditChecksum, /^[a-f0-9]{64}$/);

    // Idempotency replay returns 200 with same job ID
    const replayRes = await app.request(`${R25_F02_ROUTE_BASE}/parse`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${editorToken}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        idempotencyKey: 'idem-mime-001',
        rawMime: SAMPLE_MULTIPART_MIME,
      }),
    });
    assert.equal(replayRes.status, 200);
    const replayed = await replayRes.json();
    assert.equal(replayed.replayed, true);
    assert.equal(replayed.job.id, created.job.id);

    // Optimistic update with matching expectedVersion=1 succeeds (version -> 2)
    const updateRes = await app.request(
      `${R25_F02_ROUTE_BASE}/jobs/${created.job.id}`,
      {
        method: 'PUT',
        headers: {
          authorization: `Bearer ${editorToken}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ expectedVersion: 1, status: 'archived' }),
      },
    );
    assert.equal(updateRes.status, 200);
    const updated = await updateRes.json();
    assert.equal(updated.job.version, 2);
    assert.equal(updated.job.status, 'archived');

    // Negative: stale expectedVersion=1 returns 409 CONFLICT
    const staleRes = await app.request(
      `${R25_F02_ROUTE_BASE}/jobs/${created.job.id}`,
      {
        method: 'PUT',
        headers: {
          authorization: `Bearer ${editorToken}`,
          'content-type': 'application/json',
        },
        body: JSON.stringify({ expectedVersion: 1, status: 'quarantined' }),
      },
    );
    assert.equal(staleRes.status, 409);

    // Admin cascading delete removes job without decrementing immutable usage
    const delRes = await app.request(
      `${R25_F02_ROUTE_BASE}/jobs/${created.job.id}`,
      {
        method: 'DELETE',
        headers: { authorization: `Bearer ${adminToken}` },
      },
    );
    assert.equal(delRes.status, 200);
    const delBody = await delRes.json();
    assert.equal(delBody.usage.totalParsedMessages, 1);

    // Non-resurrection check: job is gone
    const listRes = await app.request(`${R25_F02_ROUTE_BASE}/jobs`, {
      headers: { authorization: `Bearer ${editorToken}` },
    });
    assert.equal((await listRes.json()).jobs.length, 0);
  });

  it('enforces fail-closed auth (401/403), tamper detection, and per-tenant degraded-mode isolation', async () => {
    const repo = new MimeSmimeParserRepository({ sealSecret: SEAL_SECRET });
    const app = createMimeSmimeParserApp({
      repository: repo,
      authConfig: { signingSecret: AUTH_SECRET },
    });

    // 401 on spoofed-only headers
    const spoofRes = await app.request(`${R25_F02_ROUTE_BASE}/jobs`, {
      headers: {
        'x-tenant-id': 'tenant-a',
        'x-actor-roles': 'owner',
      },
    });
    assert.equal(spoofRes.status, 401);
    assert.equal(spoofRes.headers.get('cache-control'), 'no-store');
    assert.equal(
      (await spoofRes.json()).error.code,
      PROD_AUTH_ERROR_CODES.UNAUTHENTICATED,
    );

    // 403 on viewer write downgrade
    const viewerToken = await signProdAuthToken(
      { actorId: 'v1', tenantId: 'tenant-a', roles: ['viewer'] },
      AUTH_SECRET,
    );
    const viewerWrite = await app.request(`${R25_F02_ROUTE_BASE}/parse`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${viewerToken}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        idempotencyKey: 'idem-viewer-blocked',
        rawMime: SAMPLE_MULTIPART_MIME,
      }),
    });
    assert.equal(viewerWrite.status, 403);
    assert.equal(
      (await viewerWrite.json()).error.code,
      PROD_AUTH_ERROR_CODES.FORBIDDEN_ROLE,
    );

    // 403 on cross-tenant x-tenant-id mismatch
    const editorA = await signProdAuthToken(
      { actorId: 'ed-a', tenantId: 'tenant-a', roles: ['editor'] },
      AUTH_SECRET,
    );
    const mismatchRes = await app.request(`${R25_F02_ROUTE_BASE}/jobs`, {
      headers: {
        authorization: `Bearer ${editorA}`,
        'x-tenant-id': 'tenant-b',
      },
    });
    assert.equal(mismatchRes.status, 403);
    assert.equal(
      (await mismatchRes.json()).error.code,
      PROD_AUTH_ERROR_CODES.TENANT_HEADER_MISMATCH,
    );

    // App-specific HMAC fields cannot be submitted as S/MIME proof.
    const tamperRes = await app.request(`${R25_F02_ROUTE_BASE}/parse`, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${editorA}`,
        'content-type': 'application/json',
      },
      body: JSON.stringify({
        idempotencyKey: 'idem-tamper-01',
        rawMime: SAMPLE_MULTIPART_MIME,
        smimeDetachedHmacHex: '0'.repeat(64),
      }),
    });
    assert.equal(tamperRes.status, 400);
    assert.equal((await tamperRes.json()).error.code, 'OWN18_UNSUPPORTED_SIGNATURE_INPUT');

    // Without a D1 binding neither tenant can be reported as durable.
    repo.setTenantDegraded('tenant-a', true);
    const editorB = await signProdAuthToken(
      { actorId: 'ed-b', tenantId: 'tenant-b', roles: ['viewer'] },
      AUTH_SECRET,
    );
    const healthA = await (
      await app.request(`${R25_F02_ROUTE_BASE}/health`, {
        headers: { authorization: `Bearer ${editorA}` },
      })
    ).json();
    const healthB = await (
      await app.request(`${R25_F02_ROUTE_BASE}/health`, {
        headers: { authorization: `Bearer ${editorB}` },
      })
    ).json();
    assert.equal(healthA.status, 'degraded');
    assert.equal(healthB.status, 'degraded');
    assert.equal(healthB.storageMode, 'local_fallback');
  });
});
