import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createSqliteD1Database } from '../test_d1_helper.mjs';
import { signProdAuthToken } from '../../auth/prod_auth_guard.ts';
import {
  OtpInvoiceExtractionRepository,
  extractInvoiceDeterministically,
  verifyAuditSealHmacSha256,
} from './r38_otp_invoice_extraction_adapter.ts';
import {
  R25_F03_CLOUDEVENT_TYPE,
  R25_F03_FEATURE_ID,
  R25_F03_ROUTE_BASE,
} from './r38_otp_invoice_extraction_schema.ts';
import { createOtpInvoiceExtractionApp } from './r38_otp_invoice_extraction_service.ts';

const TEST_SIGNING_SECRET = 'test-r25-f03-signing-secret-32-chars-minimum';
const TEST_AUDIT_SECRET = 'test-r25-f03-audit-hmac-secret-32-chars-min';

function createTestApp(extraRepoOptions = {}) {
  const repository = new OtpInvoiceExtractionRepository({
    auditSecret: TEST_AUDIT_SECRET,
    ...extraRepoOptions,
  });
  const app = createOtpInvoiceExtractionApp({
    repository,
    authConfig: { signingSecret: TEST_SIGNING_SECRET },
  });
  return { app, repository };
}

async function authHeaders(
  tenantId,
  roles,
  actorId = 'actor-1',
  extra = {},
) {
  const token = await signProdAuthToken(
    { actorId, tenantId, roles },
    TEST_SIGNING_SECRET,
  );
  return {
    authorization: `Bearer ${token}`,
    'content-type': 'application/json',
    ...extra,
  };
}

describe('R25-F03: R38 Structured OTP/Invoice Extraction (Positive Suite)', () => {
  test('extracts only invoice fields and excludes credentials from output', async () => {
    const subject = 'Billing Invoice INV-2026-8841 and Security Verification';
    const bodyText =
      'Copyright 2026 Acme Corp. Your one-time verification code is 482910. ' +
      'Subtotal: $1,200.00. Total Due: $1,249.50 USD for Invoice #INV-2026-8841.';

    const inv = extractInvoiceDeterministically(subject, bodyText);
    assert.equal(inv.invoiceNumber, 'INV-2026-8841');
    assert.equal(inv.currency, 'USD');
    assert.equal(inv.invoiceTotalCents, 124950);
    assert.ok(inv.invoiceConfidence >= 0.9);

    const db = createSqliteD1Database();
    db.exec(readFileSync(new URL('../../../../db/2026-12-18-prod-r25-f03-otp-invoice-extraction.sql', import.meta.url), 'utf8'));
    const { app, repository } = createTestApp({ db });
    const headers = await authHeaders('tenant-alpha', ['editor'], 'ed-1', {
      'idempotency-key': 'idem-extract-001',
    });

    const res = await app.request(`${R25_F03_ROUTE_BASE}/extractions`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        mailboxId: 'mbx-billing-01',
        subject,
        bodyText,
      }),
    });

    assert.equal(res.status, 201);
    const data = await res.json();
    assert.equal(data.ok, true);
    assert.equal(data.featureId, R25_F03_FEATURE_ID);
    assert.equal(data.eventType, R25_F03_CLOUDEVENT_TYPE);
    assert.equal(data.idempotentReplay, false);
    assert.ok(!('otpCode' in data.extraction));
    assert.ok(!('payloadDigest' in data.extraction));
    assert.ok(!('auditChecksum' in data.extraction));
    const listed = await app.request(`${R25_F03_ROUTE_BASE}/extractions`, {
      headers: await authHeaders('tenant-alpha', ['viewer'], 'view-fixture'),
    });
    assert.equal(listed.status, 200);
    const records = (await listed.json()).items;
    assert.equal(records.length, 1);
    assert.ok(!('otpCode' in records[0]) && !('payloadDigest' in records[0]));

    const internal = (await repository.listExtractions('tenant-alpha')).items[0];
    assert.equal(internal.otpCode, null);
    assert.equal(await db.prepare('SELECT otp_code FROM prod_r25_f03_extractions').first('otp_code'), null);
    const rejected = await app.request(`${R25_F03_ROUTE_BASE}/extractions/${internal.id}`, {
      method: 'PUT', headers, body: JSON.stringify({ expectedVersion: 1, otpCode: 'fixture' }),
    });
    assert.equal(rejected.status, 400);
    assert.equal(data.extraction.invoiceNumber, 'INV-2026-8841');
    assert.equal(data.extraction.invoiceTotalCents, 124950);
    assert.equal(data.extraction.currency, 'USD');
    assert.equal(data.extraction.version, 1);
    assert.equal(data.totalExtractions, 1);
    assert.equal(typeof data.serverLatencyMs, 'number');
    assert.ok(data.serverLatencyMs >= 0);
  });

  test('verifies WebCrypto HMAC-SHA256 audit seal and SHA-256 payload digest', async () => {
    const { app, repository } = createTestApp();
    const headers = await authHeaders('tenant-alpha', ['editor'], 'ed-1', {
      'idempotency-key': 'idem-seal-001',
    });

    const res = await app.request(`${R25_F03_ROUTE_BASE}/extractions`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        mailboxId: 'mbx-sec-01',
        subject: 'Invoice INV-7391',
        bodyText: 'Invoice #INV-7391. Total Due: EUR 12.00.',
      }),
    });

    assert.equal(res.status, 201);
    const data = await res.json();
    const rec = (await repository.listExtractions('tenant-alpha')).items.find(row => row.id === data.extraction.id);

    assert.match(rec.auditChecksum, /^[0-9a-f]{64}$/);
    assert.match(rec.payloadDigest, /^[0-9a-f]{64}$/);

    const valid = await verifyAuditSealHmacSha256(rec, TEST_AUDIT_SECRET);
    assert.equal(valid, true);

    const tampered = await verifyAuditSealHmacSha256(
      { ...rec, invoiceTotalCents: 999999 },
      TEST_AUDIT_SECRET,
    );
    assert.equal(tampered, false);
  });

  test('enforces monotonic Lamport clock ordering across sequential writes', async () => {
    const { app } = createTestApp();
    const headers1 = await authHeaders('tenant-clock', ['editor'], 'ed-1', {
      'idempotency-key': 'idem-clk-1',
    });

    const res1 = await app.request(`${R25_F03_ROUTE_BASE}/extractions`, {
      method: 'POST',
      headers: headers1,
      body: JSON.stringify({
        mailboxId: 'mbx-1',
        subject: 'OTP 1',
        bodyText: 'Your OTP is 112233.',
      }),
    });
    const d1 = await res1.json();
    assert.equal(d1.extraction.lamportClock, 1);

    const headers2 = await authHeaders('tenant-clock', ['editor'], 'ed-1', {
      'idempotency-key': 'idem-clk-2',
    });
    const res2 = await app.request(`${R25_F03_ROUTE_BASE}/extractions`, {
      method: 'POST',
      headers: headers2,
      body: JSON.stringify({
        mailboxId: 'mbx-1',
        subject: 'OTP 2',
        bodyText: 'Your OTP is 445566.',
        lamportClock: 10,
      }),
    });
    const d2 = await res2.json();
    assert.equal(d2.extraction.lamportClock, 11);

    const listRes = await app.request(`${R25_F03_ROUTE_BASE}/extractions`, {
      method: 'GET',
      headers: await authHeaders('tenant-clock', ['viewer'], 'vw-1'),
    });
    assert.equal(listRes.status, 200);
    const listed = await listRes.json();
    assert.equal(listed.items.length, 2);
    assert.equal(listed.items[0].lamportClock, 11);
    assert.equal(listed.items[1].lamportClock, 1);
  });

  test('deduplicates idempotent replay without double-counting usage', async () => {
    const { app } = createTestApp();
    const headers = await authHeaders('tenant-idem', ['editor'], 'ed-1', {
      'idempotency-key': 'idem-replay-key-99',
    });
    const payload = JSON.stringify({
      mailboxId: 'mbx-idem',
      subject: 'Your passcode',
      bodyText: 'Passcode: 908172 for account verification.',
    });

    const first = await app.request(`${R25_F03_ROUTE_BASE}/extractions`, {
      method: 'POST',
      headers,
      body: payload,
    });
    assert.equal(first.status, 201);
    const firstJson = await first.json();
    assert.equal(firstJson.idempotentReplay, false);
    assert.equal(firstJson.totalExtractions, 1);

    const second = await app.request(`${R25_F03_ROUTE_BASE}/extractions`, {
      method: 'POST',
      headers,
      body: payload,
    });
    assert.equal(second.status, 201);
    const secondJson = await second.json();
    assert.equal(secondJson.idempotentReplay, true);
    assert.equal(secondJson.extraction.id, firstJson.extraction.id);
    assert.equal(secondJson.totalExtractions, 1);
  });

  test('supports optimistic update and admin delete', async () => {
    const { app, repository } = createTestApp();
    const editorHeaders = await authHeaders('tenant-crud', ['editor'], 'ed-1', {
      'idempotency-key': 'idem-crud-1',
    });

    const createdRes = await app.request(`${R25_F03_ROUTE_BASE}/extractions`, {
      method: 'POST',
      headers: editorHeaders,
      body: JSON.stringify({
        mailboxId: 'mbx-crud',
        subject: 'Invoice INV-5501',
        bodyText: 'Invoice #INV-5501 Total Due: EUR 89.00.',
      }),
    });
    assert.equal(createdRes.status, 201);
    const created = await createdRes.json();
    const id = created.extraction.id;

    const updatedRes = await app.request(
      `${R25_F03_ROUTE_BASE}/extractions/${id}`,
      {
        method: 'PUT',
        headers: await authHeaders('tenant-crud', ['editor'], 'ed-1'),
        body: JSON.stringify({
          expectedVersion: 1,
          invoiceTotalCents: 9500,
          currency: 'EUR',
        }),
      },
    );
    assert.equal(updatedRes.status, 200);
    const updated = await updatedRes.json();
    assert.equal(updated.extraction.version, 2);
    assert.equal(updated.extraction.invoiceTotalCents, 9500);
    assert.equal(updated.extraction.lamportClock, 2);
    assert.equal(
      await verifyAuditSealHmacSha256((await repository.listExtractions('tenant-crud')).items[0], TEST_AUDIT_SECRET),
      true,
    );

    const deleteRes = await app.request(
      `${R25_F03_ROUTE_BASE}/extractions/${id}`,
      {
        method: 'DELETE',
        headers: await authHeaders('tenant-crud', ['admin'], 'adm-1'),
      },
    );
    assert.equal(deleteRes.status, 200);
    const deleted = await deleteRes.json();
    assert.equal(deleted.deleted, true);
    assert.equal(deleted.id, id);
  });
});

describe('R25-F03: R38 Structured OTP/Invoice Extraction (Negative & Security Suite)', () => {
  test('returns 401 when only spoofed raw headers are provided without credentials', async () => {
    const { app } = createTestApp();
    const res = await app.request(`${R25_F03_ROUTE_BASE}/extractions`, {
      method: 'GET',
      headers: {
        'x-tenant-id': 'tenant-spoof',
        'x-actor-id': 'spoof-admin',
        'x-actor-roles': 'owner,admin',
      },
    });
    assert.equal(res.status, 401);
    const body = await res.json();
    assert.equal(body.error.code, 'UNAUTHENTICATED');
  });

  test('returns 403 on cross-tenant body/query, x-tenant-id header mismatch, viewer write, editor delete, and empty roles', async () => {
    const { app } = createTestApp();

    // 1. x-tenant-id header mismatch
    const headerMismatch = await app.request(`${R25_F03_ROUTE_BASE}/health`, {
      method: 'GET',
      headers: await authHeaders('tenant-a', ['viewer'], 'u-1', {
        'x-tenant-id': 'tenant-b',
      }),
    });
    assert.equal(headerMismatch.status, 403);
    assert.equal((await headerMismatch.json()).error.code, 'TENANT_HEADER_MISMATCH');

    // 2. Cross-tenant query param
    const queryMismatch = await app.request(
      `${R25_F03_ROUTE_BASE}/extractions?tenantId=tenant-b`,
      {
        method: 'GET',
        headers: await authHeaders('tenant-a', ['viewer'], 'u-1'),
      },
    );
    assert.equal(queryMismatch.status, 403);
    assert.equal((await queryMismatch.json()).error.code, 'TENANT_MISMATCH');

    // 3. Cross-tenant body tenantId on POST
    const bodyMismatch = await app.request(`${R25_F03_ROUTE_BASE}/extractions`, {
      method: 'POST',
      headers: await authHeaders('tenant-a', ['editor'], 'ed-1', {
        'idempotency-key': 'idem-xtenant',
      }),
      body: JSON.stringify({
        tenantId: 'tenant-b',
        mailboxId: 'mbx-1',
        subject: 'OTP',
        bodyText: 'Code 123456',
      }),
    });
    assert.equal(bodyMismatch.status, 403);
    assert.equal((await bodyMismatch.json()).error.code, 'TENANT_MISMATCH');

    // 4. Viewer attempting POST write
    const viewerWrite = await app.request(`${R25_F03_ROUTE_BASE}/extractions`, {
      method: 'POST',
      headers: await authHeaders('tenant-a', ['viewer'], 'vw-1', {
        'idempotency-key': 'idem-vw',
      }),
      body: JSON.stringify({
        mailboxId: 'mbx-1',
        subject: 'OTP',
        bodyText: 'Code 123456',
      }),
    });
    assert.equal(viewerWrite.status, 403);
    assert.equal((await viewerWrite.json()).error.code, 'FORBIDDEN_ROLE');

    // 5. Editor attempting DELETE (requires admin)
    const editorDelete = await app.request(
      `${R25_F03_ROUTE_BASE}/extractions/ext_any`,
      {
        method: 'DELETE',
        headers: await authHeaders('tenant-a', ['editor'], 'ed-1'),
      },
    );
    assert.equal(editorDelete.status, 403);
    assert.equal((await editorDelete.json()).error.code, 'FORBIDDEN_ROLE');

    // 6. Empty roles []
    const emptyRoles = await app.request(`${R25_F03_ROUTE_BASE}/health`, {
      method: 'GET',
      headers: await authHeaders('tenant-a', [], 'u-empty'),
    });
    assert.equal(emptyRoles.status, 403);
    assert.equal((await emptyRoles.json()).error.code, 'FORBIDDEN_ROLE');
  });

  test('returns 400 on empty bodyText validation failure', async () => {
    const { app } = createTestApp();
    const res = await app.request(`${R25_F03_ROUTE_BASE}/extractions`, {
      method: 'POST',
      headers: await authHeaders('tenant-val', ['editor'], 'ed-1', {
        'idempotency-key': 'idem-empty-body',
      }),
      body: JSON.stringify({
        mailboxId: 'mbx-1',
        subject: 'Empty body test',
        bodyText: '   ',
      }),
    });
    assert.equal(res.status, 400);
    const data = await res.json();
    assert.equal(data.error.code, 'VALIDATION_ERROR');
  });

  test('returns 409 on stale expectedVersion during optimistic update', async () => {
    const { app } = createTestApp();
    const createRes = await app.request(`${R25_F03_ROUTE_BASE}/extractions`, {
      method: 'POST',
      headers: await authHeaders('tenant-lock', ['editor'], 'ed-1', {
        'idempotency-key': 'idem-lock-1',
      }),
      body: JSON.stringify({
        mailboxId: 'mbx-lock',
        subject: 'OTP',
        bodyText: 'Your verification code is 334455.',
      }),
    });
    const created = await createRes.json();
    const id = created.extraction.id;

    // First update advances version 1 -> 2
    const okUpdate = await app.request(
      `${R25_F03_ROUTE_BASE}/extractions/${id}`,
      {
        method: 'PUT',
        headers: await authHeaders('tenant-lock', ['editor'], 'ed-1'),
        body: JSON.stringify({ expectedVersion: 1, invoiceNumber: 'INV-TEST' }),
      },
    );
    assert.equal(okUpdate.status, 200);

    // Stale update with expectedVersion: 1 must return 409 Conflict
    const staleUpdate = await app.request(
      `${R25_F03_ROUTE_BASE}/extractions/${id}`,
      {
        method: 'PUT',
        headers: await authHeaders('tenant-lock', ['editor'], 'ed-1'),
        body: JSON.stringify({ expectedVersion: 1, invoiceNumber: 'INV-TEST' }),
      },
    );
    assert.equal(staleUpdate.status, 409);
    const conflict = await staleUpdate.json();
    assert.equal(conflict.error.code, 'VERSION_CONFLICT');
    assert.equal(conflict.error.currentVersion, 2);
  });

  test('isolates degraded mode per tenant without impacting other healthy tenants', async () => {
    // Mock D1 that fails ONLY for tenant-sick, while succeeding for tenant-healthy
    const mockDb = {
      prepare(sql) {
        return {
          bind(...params) {
            const tenantParam = params[0];
            return {
              async first() {
                if (tenantParam === 'tenant-sick') {
                  throw new Error('D1_SHARD_UNAVAILABLE');
                }
                if (sql.includes('prod_r25_f03_usage')) {
                  return { total_extractions: 0, updated_at: '2026-12-18T00:00:00.000Z' };
                }
                return null;
              },
              async all() {
                if (tenantParam === 'tenant-sick') {
                  throw new Error('D1_SHARD_UNAVAILABLE');
                }
                return { results: [] };
              },
              async run() {
                if (tenantParam === 'tenant-sick') {
                  throw new Error('D1_SHARD_UNAVAILABLE');
                }
                return { success: true, meta: { changes: 1 } };
              },
            };
          },
        };
      },
    };

    const { app } = createTestApp({ db: mockDb });

    // Trigger D1 failure for tenant-sick
    const sickHealthRes = await app.request(`${R25_F03_ROUTE_BASE}/health`, {
      method: 'GET',
      headers: await authHeaders('tenant-sick', ['viewer'], 'u-sick'),
    });
    assert.equal(sickHealthRes.status, 200);
    const sickHealth = await sickHealthRes.json();
    assert.equal(sickHealth.status, 'degraded');
    assert.equal(sickHealth.storageMode, 'local_fallback');

    // Verify tenant-healthy remains completely unaffected in D1 mode
    const healthyRes = await app.request(`${R25_F03_ROUTE_BASE}/health`, {
      method: 'GET',
      headers: await authHeaders('tenant-healthy', ['viewer'], 'u-ok'),
    });
    assert.equal(healthyRes.status, 200);
    const healthyData = await healthyRes.json();
    assert.equal(healthyData.status, 'healthy');
    assert.equal(healthyData.storageMode, 'd1');
  });

  test('prevents resurrection after delete and preserves immutable usage counter', async () => {
    const { app } = createTestApp();
    const tenantId = 'tenant-immut';

    const createRes = await app.request(`${R25_F03_ROUTE_BASE}/extractions`, {
      method: 'POST',
      headers: await authHeaders(tenantId, ['editor'], 'ed-1', {
        'idempotency-key': 'idem-del-1',
      }),
      body: JSON.stringify({
        mailboxId: 'mbx-del',
        subject: 'OTP',
        bodyText: 'Your login code is 519283.',
      }),
    });
    assert.equal(createRes.status, 201);
    const created = await createRes.json();
    const id = created.extraction.id;
    assert.equal(created.totalExtractions, 1);

    // Admin deletes the extraction
    const delRes = await app.request(`${R25_F03_ROUTE_BASE}/extractions/${id}`, {
      method: 'DELETE',
      headers: await authHeaders(tenantId, ['admin'], 'adm-1'),
    });
    assert.equal(delRes.status, 200);
    const delJson = await delRes.json();
    assert.equal(delJson.totalExtractions, 1);

    // Listing must NOT return the deleted record, while totalExtractions stays 1
    const listRes = await app.request(`${R25_F03_ROUTE_BASE}/extractions`, {
      method: 'GET',
      headers: await authHeaders(tenantId, ['viewer'], 'vw-1'),
    });
    assert.equal(listRes.status, 200);
    const listed = await listRes.json();
    assert.equal(listed.items.length, 0);
    assert.equal(listed.totalExtractions, 1);

    // Attempting to PUT the deleted ID must return 404 (no resurrection)
    const resurrectPut = await app.request(
      `${R25_F03_ROUTE_BASE}/extractions/${id}`,
      {
        method: 'PUT',
        headers: await authHeaders(tenantId, ['editor'], 'ed-1'),
        body: JSON.stringify({ expectedVersion: 1, invoiceNumber: 'INV-TEST' }),
      },
    );
    assert.equal(resurrectPut.status, 404);

    // Attempting to DELETE a second time must return 404
    const secondDel = await app.request(
      `${R25_F03_ROUTE_BASE}/extractions/${id}`,
      {
        method: 'DELETE',
        headers: await authHeaders(tenantId, ['admin'], 'adm-1'),
      },
    );
    assert.equal(secondDel.status, 404);

    // Health check still reports immutable totalExtractions === 1
    const healthRes = await app.request(`${R25_F03_ROUTE_BASE}/health`, {
      method: 'GET',
      headers: await authHeaders(tenantId, ['viewer'], 'vw-1'),
    });
    const health = await healthRes.json();
    assert.equal(health.totalExtractions, 1);
  });
});

test('fails closed without an explicitly configured extraction audit key', async () => {
  assert.throws(() => new OtpInvoiceExtractionRepository(), /AUDIT_SECRET_UNAVAILABLE/);
  const url = `${R25_F03_ROUTE_BASE}/extractions`;
  const headers = await authHeaders('tenant-fixture', ['editor'], 'fixture', {
    'idempotency-key': 'invoice-config-test',
  });
  const invoice = { mailboxId: 'invoice-fixture', subject: 'Invoice INV-023', bodyText: 'Total Due: USD 25.00' };
  for (const auditSecret of [undefined, 'short', ' '.repeat(32)]) {
    const app = createOtpInvoiceExtractionApp({
      repositoryOptions: { auditSecret },
      authConfig: { signingSecret: TEST_SIGNING_SECRET },
    });
    const noAuth = await app.request(url);
    assert.equal(noAuth.status, 401);
    for (const response of [
      await app.request(`${R25_F03_ROUTE_BASE}/health`, { headers }),
      await app.request(url, { method: 'POST', headers, body: JSON.stringify(invoice) }),
    ]) {
      assert.equal(response.status, 503);
      assert.equal(response.headers.get('cache-control'), 'no-store');
      assert.equal((await response.json()).error.code, 'EXTRACTION_UNAVAILABLE');
    }
  }
  const configured = createOtpInvoiceExtractionApp({
    repositoryOptions: { auditSecret: TEST_AUDIT_SECRET },
    authConfig: { signingSecret: TEST_SIGNING_SECRET },
  });
  const response = await configured.request(url, { method: 'POST', headers, body: JSON.stringify(invoice) });
  assert.equal(response.status, 201);
  const { extraction } = await response.json();
  assert.equal(extraction.invoiceNumber, 'INV-023');
  assert.equal('auditChecksum' in extraction, false);
});

test('only reports durable health when both extraction tables exist and rejects conflicting keys', async () => {
  const path = `${R25_F03_ROUTE_BASE}/health`;
  const headers = await authHeaders('tenant-invoice-fixture', ['editor'], 'fixture', {
    'idempotency-key': 'invoice-header-key',
  });
  const memory = createTestApp().app;
  assert.equal((await (await memory.request(path, { headers })).json()).status, 'degraded');
  const db = createSqliteD1Database();
  db.exec(readFileSync(new URL('../../../../db/2026-12-18-prod-r25-f03-otp-invoice-extraction.sql', import.meta.url), 'utf8'));
  const { app } = createTestApp({ db });
  assert.equal((await (await app.request(path, { headers })).json()).storageMode, 'd1');
  const res = await app.request(`${R25_F03_ROUTE_BASE}/extractions`, {
    method: 'POST', headers, body: JSON.stringify({
      mailboxId: 'invoice-fixture', subject: 'Invoice INV-023', bodyText: 'Total Due: USD 25.00',
      idempotencyKey: 'different-body-key',
    }),
  });
  assert.equal(res.status, 400);
  assert.equal(await db.prepare('SELECT COUNT(*) AS count FROM prod_r25_f03_extractions').first('count'), 0);
  db.exec('DROP TABLE prod_r25_f03_extractions');
  const unavailable = await (await app.request(path, { headers })).json();
  assert.equal(unavailable.status, 'degraded');
  assert.equal(unavailable.storageMode, 'local_fallback');
});

test('authorizes before parsing and rejects oversized synthetic invoice bodies', async () => {
  const { app } = createTestApp();
  const endpoint = `${R25_F03_ROUTE_BASE}/extractions`;
  const body = JSON.stringify({ bodyText: 'X'.repeat(132_000) });
  const unauthorized = await app.request(endpoint, { method: 'POST', body });
  assert.equal(unauthorized.status, 401);
  const headers = await authHeaders('fixture-size', ['editor'], 'editor-fixture');
  const tooLarge = await app.request(endpoint, { method: 'POST', headers, body });
  assert.equal(tooLarge.status, 413);
  assert.equal(tooLarge.headers.get('cache-control'), 'no-store');
  const list = await app.request(endpoint, { headers });
  assert.deepEqual((await list.json()).items, []);
});
