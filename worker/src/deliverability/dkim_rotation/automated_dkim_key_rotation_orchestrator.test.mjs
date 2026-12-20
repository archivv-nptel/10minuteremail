import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  DkimRotationConflictError,
  DkimRotationNotFoundError,
  DkimRotationRepository,
} from './automated_dkim_key_rotation_orchestrator_adapter.ts';
import {
  validateCreateDkimRotationInput,
  validateUpdateDkimRotationInput,
} from './automated_dkim_key_rotation_orchestrator_schema.ts';

const TEST_KMS_SECRET = 'test-kms-secret-r25-f48-do-not-use-in-prod';

function createTestD1() {
  const sqlite = new DatabaseSync(':memory:');
  const schemaPath = path.resolve(import.meta.dirname, '../../../../db/schema.sql');
  sqlite.exec(fs.readFileSync(schemaPath, 'utf8'));
  sqlite.exec(`
    CREATE TABLE IF NOT EXISTS prod_r25_f48_dkim_rotations (
      id TEXT NOT NULL,
      tenant_id TEXT NOT NULL,
      idempotency_key TEXT NOT NULL,
      domain TEXT NOT NULL,
      active_selector TEXT NOT NULL,
      next_selector TEXT,
      algorithm TEXT NOT NULL DEFAULT 'ed25519',
      public_key_fingerprint TEXT NOT NULL,
      dns_txt_record TEXT NOT NULL,
      rotation_interval_days INTEGER NOT NULL DEFAULT 90,
      overlap_hours INTEGER NOT NULL DEFAULT 72,
      dual_sign_until TEXT,
      status TEXT NOT NULL DEFAULT 'active',
      version INTEGER NOT NULL DEFAULT 1,
      audit_checksum TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (tenant_id, id),
      UNIQUE (tenant_id, idempotency_key)
    );

    CREATE INDEX IF NOT EXISTS idx_prod_r25_f48_tenant_domain
      ON prod_r25_f48_dkim_rotations (tenant_id, domain, updated_at DESC);

    CREATE TABLE IF NOT EXISTS prod_r25_f48_usage (
      tenant_id TEXT PRIMARY KEY,
      total_keys_managed INTEGER NOT NULL DEFAULT 0,
      total_rotations_completed INTEGER NOT NULL DEFAULT 0,
      updated_at TEXT NOT NULL
    );
  `);
  return {
    prepare(sql) {
      return {
        _params: [],
        bind(...params) {
          this._params = params;
          return this;
        },
        async first() {
          return sqlite.prepare(sql).get(...this._params) ?? null;
        },
        async all() {
          return { results: sqlite.prepare(sql).all(...this._params), success: true };
        },
        async run() {
          const info = sqlite.prepare(sql).run(...this._params);
          return { success: true, meta: { changes: Number(info.changes ?? 0) } };
        },
      };
    },
  };
}

describe('R25-F48 Automated DKIM Key-Rotation Orchestrator', () => {
  it('rejects empty kmsSecret in constructor', () => {
    const db = createTestD1();
    assert.throws(() => new DkimRotationRepository(db, ''), /non-empty kmsSecret/);
    assert.throws(() => new DkimRotationRepository(db, '   '), /non-empty kmsSecret/);
  });

  it('validates create and update payloads strictly', () => {
    assert.equal(validateCreateDkimRotationInput(null).ok, false);
    assert.equal(
      validateCreateDkimRotationInput({
        idempotencyKey: 'ab',
        domain: 'example.com',
        activeSelector: 's1',
      }).ok,
      false,
    );
    assert.equal(
      validateCreateDkimRotationInput({
        idempotencyKey: 'idem-f48-1',
        domain: 'not a domain',
        activeSelector: 's1',
      }).ok,
      false,
    );
    assert.equal(
      validateCreateDkimRotationInput({
        idempotencyKey: 'idem-f48-1',
        domain: 'example.com',
        activeSelector: 's',
      }).ok,
      false,
    );
    assert.equal(
      validateCreateDkimRotationInput({
        idempotencyKey: 'idem-f48-1',
        domain: 'example.com',
        activeSelector: 's1',
        algorithm: 'md5',
      }).ok,
      false,
    );
    assert.equal(
      validateCreateDkimRotationInput({
        idempotencyKey: 'idem-f48-1',
        domain: 'example.com',
        activeSelector: 's1',
        rotationIntervalDays: 3,
      }).ok,
      false,
    );
    assert.equal(
      validateCreateDkimRotationInput({
        idempotencyKey: 'idem-f48-1',
        domain: 'example.com',
        activeSelector: 's1',
        overlapHours: 12,
      }).ok,
      false,
    );

    const valid = validateCreateDkimRotationInput({
      idempotencyKey: 'idem-f48-1',
      domain: 'Example.COM',
      activeSelector: 'mail-2026',
    });
    assert.equal(valid.ok, true);
    if (valid.ok) {
      assert.equal(valid.value.domain, 'example.com');
      assert.equal(valid.value.algorithm, 'ed25519');
      assert.equal(valid.value.rotationIntervalDays, 90);
      assert.equal(valid.value.overlapHours, 72);
    }

    assert.equal(validateUpdateDkimRotationInput({ expectedVersion: 0 }).ok, false);
    assert.equal(validateUpdateDkimRotationInput({ expectedVersion: 1, status: 'invalid' }).ok, false);
    assert.equal(
      validateUpdateDkimRotationInput({ expectedVersion: 1, overlapHours: 96, status: 'rotated' }).ok,
      true,
    );
  });

  it('creates key with valid DNS TXT record, replays idempotently, and isolates tenants', async () => {
    const repo = new DkimRotationRepository(createTestD1(), TEST_KMS_SECRET);
    const first = await repo.create('tenant-a', {
      idempotencyKey: 'idem-dkim-1',
      domain: 'mail.example.com',
      activeSelector: 'sel-2026a',
      algorithm: 'ed25519',
    });
    assert.equal(first.replayed, false);
    assert.equal(first.record.status, 'active');
    assert.equal(first.record.overlapHours, 72);
    assert.match(first.record.dnsTxtRecord, /^v=DKIM1; k=ed25519; p=[A-Za-z0-9+/=]+$/);
    assert.match(first.record.publicKeyFingerprint, /^[0-9a-f]{64}$/);

    const rsa = await repo.create('tenant-a', {
      idempotencyKey: 'idem-dkim-rsa',
      domain: 'rsa.example.com',
      activeSelector: 'sel-rsa1',
      algorithm: 'rsa_2048',
    });
    assert.match(rsa.record.dnsTxtRecord, /^v=DKIM1; k=rsa; p=[A-Za-z0-9+/=]+$/);

    const replay = await repo.create('tenant-a', {
      idempotencyKey: 'idem-dkim-1',
      domain: 'mail.example.com',
      activeSelector: 'sel-2026a',
    });
    assert.equal(replay.replayed, true);
    assert.equal(replay.record.id, first.record.id);

    const otherList = await repo.list('tenant-b');
    assert.equal(otherList.length, 0);
    await assert.rejects(
      () => repo.getById('tenant-b', first.record.id),
      DkimRotationNotFoundError,
    );
  });

  it('triggers 72h dual-signing rotation, enforces optimistic locking, and preserves immutable usage on delete', async () => {
    const fixedNow = Date.parse('2026-12-19T12:00:00.000Z');
    const repo = new DkimRotationRepository(createTestD1(), TEST_KMS_SECRET, () => fixedNow);

    const { record } = await repo.create('tenant-a', {
      idempotencyKey: 'idem-dkim-rot',
      domain: 'ops.example.com',
      activeSelector: 's2026a',
      overlapHours: 72,
    });
    assert.equal(record.version, 1);

    const rotated = await repo.triggerRotation('tenant-a', record.id, 's2026b');
    assert.equal(rotated.status, 'dual_signing');
    assert.equal(rotated.nextSelector, 's2026b');
    assert.equal(rotated.version, 2);
    assert.equal(
      rotated.dualSignUntil,
      new Date(fixedNow + 72 * 3_600_000).toISOString(),
    );
    assert.notEqual(rotated.publicKeyFingerprint, record.publicKeyFingerprint);

    // Optimistic locking conflict with stale version 1
    await assert.rejects(
      () => repo.update('tenant-a', record.id, { expectedVersion: 1, status: 'rotated' }),
      DkimRotationConflictError,
    );

    const updated = await repo.update('tenant-a', record.id, {
      expectedVersion: rotated.version,
      status: 'rotated',
      rotationIntervalDays: 60,
    });
    assert.equal(updated.status, 'rotated');
    assert.equal(updated.rotationIntervalDays, 60);
    assert.equal(updated.version, 3);

    await repo.delete('tenant-a', record.id);
    await assert.rejects(
      () => repo.getById('tenant-a', record.id),
      DkimRotationNotFoundError,
    );

    const usage = await repo.getUsage('tenant-a');
    assert.equal(usage.totalKeysManaged, 1);
    assert.equal(usage.totalRotationsCompleted, 1);
  });
});
