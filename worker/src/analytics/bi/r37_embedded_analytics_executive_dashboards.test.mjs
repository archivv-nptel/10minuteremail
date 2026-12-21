import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';

import {
  validateCreateReportScheduleInput,
  validateMintEmbedTokenInput,
  validateUpdateReportScheduleInput,
} from './r37_embedded_analytics_executive_dashboards_schema.ts';
import {
  ReportScheduleConflictError,
  ReportScheduleNotFoundError,
  ReportScheduleRepository,
  mintShortLivedEmbedJwt,
  verifyShortLivedEmbedJwt,
} from './r37_embedded_analytics_executive_dashboards_adapter.ts';

const SCHEMA_SQL = readFileSync(
  new URL('../../../../db/migrations/r25-f23_r37_embedded_analytics_executive_dashboards.sql', import.meta.url),
  'utf8',
);

function createDb() {
  const sqlite = new DatabaseSync(':memory:');
  sqlite.exec(SCHEMA_SQL);
  return {
    sqlite,
    async batch(statements) {
      sqlite.exec('BEGIN');
      try {
        const result = statements.map((stmt) => stmt.runSync());
        sqlite.exec('COMMIT');
        return result;
      } catch (error) {
        sqlite.exec('ROLLBACK');
        throw error;
      }
    },
    prepare(sql) {
      let params = [];
      const stmt = {
        bind(...args) {
          params = args;
          return stmt;
        },
        async first() {
          const row = sqlite.prepare(sql).get(...params);
          return row === undefined ? null : row;
        },
        async all() {
          return {
            results: sqlite.prepare(sql).all(...params),
            success: true,
            meta: { changes: 0 },
          };
        },
        runSync() {
          const info = sqlite.prepare(sql).run(...params);
          return {
            results: [],
            success: true,
            meta: { changes: Number(info.changes ?? 0) },
          };
        },
        async run() { return stmt.runSync(); },
      };
      return stmt;
    },
  };
}

describe('R25-F23 R37 Embedded Analytics & Executive Dashboards', () => {
  it('validates create, update, and mint embed token inputs', () => {
    const validCreate = validateCreateReportScheduleInput({
      dashboardSlug: 'exec-revenue-q4',
      scheduleCron: '0 8 * * 1',
      embedTtlSeconds: 300,
      allowedFilters: ['region', 'region', 'plan_tier'],
      renderP95Ms: 95.5,
    });
    assert.equal(validCreate.ok, true);
    if (validCreate.ok) {
      assert.deepEqual(validCreate.value.allowedFilters, ['region', 'plan_tier']);
    }

    assert.equal(
      validateCreateReportScheduleInput({
        dashboardSlug: 'Invalid Slug!',
        scheduleCron: '0 8 * * 1',
      }).ok,
      false,
    );
    assert.equal(
      validateCreateReportScheduleInput({
        dashboardSlug: 'exec-summary',
        scheduleCron: 'bad cron',
      }).ok,
      false,
    );
    assert.equal(
      validateCreateReportScheduleInput({
        dashboardSlug: 'exec-summary',
        scheduleCron: '0 8 * * 1',
        embedTtlSeconds: 99999,
      }).ok,
      false,
    );
    assert.equal(
      validateCreateReportScheduleInput({
        dashboardSlug: 'exec-summary',
        scheduleCron: '0 8 * * 1',
        allowedFilters: ['ok', 'bad filter with spaces'],
      }).ok,
      false,
    );

    assert.equal(
      validateUpdateReportScheduleInput({ expectedVersion: 1, status: 'paused' }).ok,
      true,
    );
    assert.equal(validateUpdateReportScheduleInput({ expectedVersion: 1 }).ok, false);
    assert.equal(
      validateUpdateReportScheduleInput({ expectedVersion: 0, status: 'paused' }).ok,
      false,
    );
    assert.equal(
      validateUpdateReportScheduleInput({ expectedVersion: 1, status: 'unknown' }).ok,
      false,
    );

    assert.equal(validateMintEmbedTokenInput({ ttlSeconds: 180 }).ok, true);
    assert.equal(validateMintEmbedTokenInput({}).ok, true);
    assert.equal(validateMintEmbedTokenInput({ ttlSeconds: 5 }).ok, false);
    assert.equal(validateMintEmbedTokenInput({ ttlSeconds: 7200 }).ok, false);
  });

  it('mints and verifies HS256 short-lived embed JWTs and rejects expired/tampered tokens', async () => {
    const secret = 'bi-jwt-signing-secret-v1';
    const now = 1_760_000_000;
    const minted = await mintShortLivedEmbedJwt({
      tenantId: 'tenant-alpha',
      dashboardSlug: 'exec-kpis',
      allowedFilters: ['region', 'segment'],
      ttlSeconds: 300,
      signingSecret: secret,
      nowSeconds: now,
    });

    assert.equal(minted.token.split('.').length, 3);
    assert.equal(minted.tokenSha256.length, 64);
    assert.equal(minted.expiresAt, new Date((now + 300) * 1000).toISOString());

    const ok = await verifyShortLivedEmbedJwt(minted.token, secret, now + 120);
    assert.equal(ok.valid, true);
    if (ok.valid) {
      assert.equal(ok.payload.jti, minted.jti);
      assert.equal(ok.payload.tenant_id, 'tenant-alpha');
      assert.equal(ok.payload.dashboard_slug, 'exec-kpis');
      assert.deepEqual(ok.payload.filters, ['region', 'segment']);
      assert.equal(ok.payload.iat, now);
      assert.equal(ok.payload.exp, now + 300);
    }

    const expired = await verifyShortLivedEmbedJwt(minted.token, secret, now + 300);
    assert.equal(expired.valid, false);

    const wrongSecret = await verifyShortLivedEmbedJwt(minted.token, 'wrong-secret', now + 10);
    assert.equal(wrongSecret.valid, false);

    const parts = minted.token.split('.');
    const tamperedPayload = `${parts[0]}.${parts[1].slice(0, -1)}A.${parts[2]}`;
    const tamperedPayloadRes = await verifyShortLivedEmbedJwt(tamperedPayload, secret, now + 10);
    assert.equal(tamperedPayloadRes.valid, false);

    const tamperedSig = `${parts[0]}.${parts[1]}.${parts[2].slice(0, -1)}B`;
    const tamperedSigRes = await verifyShortLivedEmbedJwt(tamperedSig, secret, now + 10);
    assert.equal(tamperedSigRes.valid, false);

    const malformed = await verifyShortLivedEmbedJwt('not-a-jwt', secret, now + 10);
    assert.equal(malformed.valid, false);
  });

  it('supports CRUD, idempotency, token rotation, tenant isolation, optimistic locking, and usage ledger', async () => {
    const db = createDb();
    const secret = 'bi-repo-signing-secret';
    const repo = new ReportScheduleRepository(db, secret);

    const c1 = await repo.create(
      'tenant-a',
      {
        dashboardSlug: 'board-overview',
        scheduleCron: '0 9 * * 1',
        embedTtlSeconds: 300,
        allowedFilters: ['region', 'product'],
        renderP95Ms: 88.2,
      },
      'idem-bi-001',
    );
    assert.equal(c1.deduplicated, false);
    assert.ok(c1.embedToken !== null);
    assert.equal(c1.record.version, 1);
    assert.equal(c1.record.lastEmbedTokenJti, c1.embedToken.jti);
    assert.equal(c1.record.lastEmbedTokenSha256, c1.embedToken.tokenSha256);

    const verifiedInitial = await verifyShortLivedEmbedJwt(c1.embedToken.token, secret);
    assert.equal(verifiedInitial.valid, true);

    // Idempotency replay
    const c2 = await repo.create(
      'tenant-a',
      {
        dashboardSlug: 'board-overview',
        scheduleCron: '0 9 * * 1',
        embedTtlSeconds: 300,
        allowedFilters: ['region', 'product'],
        renderP95Ms: 88.2,
      },
      'idem-bi-001',
    );
    assert.equal(c2.deduplicated, true);
    assert.equal(c2.embedToken, null);
    assert.equal(c2.record.id, c1.record.id);

    // List scoped to tenant
    assert.equal((await repo.list('tenant-a')).length, 1);
    assert.equal((await repo.list('tenant-b')).length, 0);

    // Optimistic locking update
    const updated = await repo.update('tenant-a', c1.record.id, {
      expectedVersion: 1,
      scheduleCron: '30 7 * * 1-5',
      status: 'paused',
    });
    assert.equal(updated.version, 2);
    assert.equal(updated.scheduleCron, '30 7 * * 1-5');
    assert.equal(updated.status, 'paused');

    await assert.rejects(
      () =>
        repo.update('tenant-a', c1.record.id, {
          expectedVersion: 1,
          status: 'archived',
        }),
      ReportScheduleConflictError,
    );

    // Mint rotated embed token
    const rotated = await repo.mintToken('tenant-a', c1.record.id, 180);
    assert.equal(rotated.record.version, 3);
    assert.notEqual(rotated.embedToken.jti, c1.embedToken.jti);
    assert.equal(rotated.record.lastEmbedTokenJti, rotated.embedToken.jti);
    assert.equal(rotated.record.lastEmbedTokenSha256, rotated.embedToken.tokenSha256);

    // Cross-tenant isolation
    assert.equal(await repo.getById('tenant-b', c1.record.id), null);
    await assert.rejects(
      () => repo.update('tenant-b', c1.record.id, { expectedVersion: 3, status: 'archived' }),
      ReportScheduleNotFoundError,
    );
    await assert.rejects(
      () => repo.mintToken('tenant-b', c1.record.id, 120),
      ReportScheduleNotFoundError,
    );
    await assert.rejects(
      () => repo.softDelete('tenant-b', c1.record.id),
      ReportScheduleNotFoundError,
    );

    // Soft delete
    await repo.softDelete('tenant-a', c1.record.id);
    assert.equal(await repo.getById('tenant-a', c1.record.id), null);
    assert.equal((await repo.list('tenant-a')).length, 0);

    // Immutable usage ledger: create, update, mint_token, delete = 4
    assert.equal(await repo.countUsageEvents('tenant-a'), 4);
    assert.equal(await repo.countUsageEvents('tenant-b'), 0);
  });
});

const schedule = { dashboardSlug: 'synthetic-report', scheduleCron: '0 9 * * 1', allowedFilters: [], embedTtlSeconds: 300 };

it('rolls back a failed usage insert for create, update, rotation metadata, and delete', async () => {
  const db = createDb();
  const repo = new ReportScheduleRepository(db, 'test-fixture-secret');
  const { record } = await repo.create('tenant', schedule);
  db.sqlite.exec("CREATE TRIGGER fail_usage BEFORE INSERT ON f23_bi_usage_ledger BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END");
  await assert.rejects(() => repo.create('tenant', schedule, 'rollback'), /synthetic failure/);
  await assert.rejects(() => repo.update('tenant', record.id, { expectedVersion: 1, scheduleCron: '0 8 * * 1' }), /synthetic failure/);
  await assert.rejects(() => repo.mintToken('tenant', record.id), /synthetic failure/);
  await assert.rejects(() => repo.softDelete('tenant', record.id), /synthetic failure/);
  assert.deepEqual(await repo.list('tenant'), [record]);
  assert.equal(await repo.countUsageEvents('tenant'), 1);
});

it('concurrent exact retries create one schedule and return the embed token only once', async () => {
  const db = createDb();
  const a = new ReportScheduleRepository(db, 'test-fixture-secret');
  const b = new ReportScheduleRepository(db, 'test-fixture-secret');
  const out = await Promise.all([a,b,a,b].map((repo) => repo.create('tenant', schedule, 'same')));
  assert.equal(out.filter((item) => item.embedToken !== null).length, 1);
  assert.equal(new Set(out.map((item) => item.record.id)).size, 1);
  assert.equal(await a.countUsageEvents('tenant'), 1);
  await assert.rejects(() => a.create('tenant', { ...schedule, scheduleCron: '0 8 * * 1' }, 'same'), ReportScheduleConflictError);
  await a.softDelete('tenant', out[0].record.id);
  await assert.rejects(() => b.create('tenant', schedule, 'same'), ReportScheduleConflictError);
  assert.equal(await a.countUsageEvents('tenant'), 2);
});
