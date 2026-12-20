import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  BurnAliasConflictError,
  BurnAliasNotFoundError,
  BurnAliasRepository,
} from './ephemeral_ttl_one_time_burn_aliases_adapter.ts';
import {
  validateCreateBurnAliasInput,
  validateUpdateBurnAliasInput,
} from './ephemeral_ttl_one_time_burn_aliases_schema.ts';

function createTestD1() {
  const sqlite = new DatabaseSync(':memory:');
  const schemaPath = path.resolve(import.meta.dirname, '../../../../db/schema.sql');
  sqlite.exec(fs.readFileSync(schemaPath, 'utf8'));
  sqlite.exec(`
    CREATE TABLE IF NOT EXISTS prod_r25_f58_burn_aliases (
      id TEXT NOT NULL,
      tenant_id TEXT NOT NULL,
      idempotency_key TEXT NOT NULL,
      alias_address TEXT NOT NULL,
      ttl_seconds INTEGER NOT NULL DEFAULT 600,
      max_messages INTEGER NOT NULL DEFAULT 1,
      received_count INTEGER NOT NULL DEFAULT 0,
      expires_at_ms INTEGER NOT NULL,
      grace_extended_count INTEGER NOT NULL DEFAULT 0,
      status TEXT NOT NULL DEFAULT 'active',
      version INTEGER NOT NULL DEFAULT 1,
      audit_checksum TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (tenant_id, id),
      UNIQUE (tenant_id, idempotency_key)
    );
    CREATE TABLE IF NOT EXISTS prod_r25_f58_usage (
      tenant_id TEXT PRIMARY KEY,
      total_aliases_minted INTEGER NOT NULL DEFAULT 0,
      total_aliases_burned INTEGER NOT NULL DEFAULT 0,
      total_hard_rejects INTEGER NOT NULL DEFAULT 0,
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

describe('R25-F58 Ephemeral TTL & One-Time Burn Aliases', () => {
  it('validates create and update payloads', () => {
    assert.equal(validateCreateBurnAliasInput(null).ok, false);
    assert.equal(validateCreateBurnAliasInput({ idempotencyKey: 'ab', aliasPrefix: 'otp' }).ok, false);
    assert.equal(validateCreateBurnAliasInput({ idempotencyKey: 'idem-1', aliasPrefix: 'x' }).ok, false);
    assert.equal(
      validateCreateBurnAliasInput({ idempotencyKey: 'idem-1', aliasPrefix: 'bad_prefix!' }).ok,
      false,
    );
    assert.equal(
      validateCreateBurnAliasInput({ idempotencyKey: 'idem-1', aliasPrefix: 'otp-login', ttlSeconds: 10 }).ok,
      false,
    );
    assert.equal(
      validateCreateBurnAliasInput({ idempotencyKey: 'idem-1', aliasPrefix: 'otp-login', maxMessages: 99 }).ok,
      false,
    );
    const validCreate = validateCreateBurnAliasInput({
      idempotencyKey: 'idem-burn-1',
      aliasPrefix: 'OTP-Login',
    });
    assert.equal(validCreate.ok, true);
    if (validCreate.ok) {
      assert.equal(validCreate.value.aliasPrefix, 'otp-login');
      assert.equal(validCreate.value.ttlSeconds, 600);
      assert.equal(validCreate.value.maxMessages, 1);
    }
    assert.equal(validateUpdateBurnAliasInput({ expectedVersion: 0 }).ok, false);
    assert.equal(validateUpdateBurnAliasInput({ expectedVersion: 1, extendGraceMinutes: 20 }).ok, false);
    assert.equal(validateUpdateBurnAliasInput({ expectedVersion: 1, extendGraceMinutes: 5 }).ok, true);
    assert.equal(validateUpdateBurnAliasInput({ expectedVersion: 1, status: 'burned' }).ok, true);
  });

  it('auto-burns on maxMessages=1, hard-rejects subsequent messages, and enforces isolation/409/immutable usage', async () => {
    let clock = 1_700_000_000_000;
    const repo = new BurnAliasRepository(createTestD1(), () => clock);

    const created = await repo.create('tenant-a', {
      idempotencyKey: 'idem-otp-1',
      aliasPrefix: 'otp-once',
      ttlSeconds: 600,
      maxMessages: 1,
    });
    assert.equal(created.replayed, false);
    assert.equal(created.record.status, 'active');
    assert.match(created.record.aliasAddress, /^otp-once-[0-9a-f]{8}@burn\.10minuteremail\.local$/);
    assert.match(created.record.auditChecksum, /^[0-9a-f]{64}$/);

    const replay = await repo.create('tenant-a', {
      idempotencyKey: 'idem-otp-1',
      aliasPrefix: 'otp-once',
      ttlSeconds: 600,
      maxMessages: 1,
    });
    assert.equal(replay.replayed, true);
    assert.equal(replay.record.id, created.record.id);

    await assert.rejects(() => repo.getById('tenant-b', created.record.id), BurnAliasNotFoundError);

    const firstConsume = await repo.consumeMessage('tenant-a', created.record.id);
    assert.equal(firstConsume.accepted, true);
    assert.equal(firstConsume.record.receivedCount, 1);
    assert.equal(firstConsume.record.status, 'burned');
    assert.equal(firstConsume.record.version, 2);

    const secondConsume = await repo.consumeMessage('tenant-a', created.record.id);
    assert.equal(secondConsume.accepted, false);
    assert.equal(secondConsume.record.receivedCount, 1);

    await assert.rejects(
      () => repo.update('tenant-a', created.record.id, { expectedVersion: 1, status: 'active' }),
      BurnAliasConflictError,
    );

    const listed = await repo.list('tenant-a');
    assert.equal(listed.length, 1);

    await repo.delete('tenant-a', created.record.id);
    const usage = await repo.getUsage('tenant-a');
    assert.equal(usage.totalAliasesMinted, 1);
    assert.equal(usage.totalAliasesBurned, 1);
    assert.equal(usage.totalHardRejects, 1);
  });

  it('supports 5m grace extension and hard-rejects after TTL expiry', async () => {
    let clock = 1_700_000_000_000;
    const repo = new BurnAliasRepository(createTestD1(), () => clock);

    const created = await repo.create('tenant-a', {
      idempotencyKey: 'idem-ttl-1',
      aliasPrefix: 'otp-grace',
      ttlSeconds: 60,
      maxMessages: 2,
    });
    const originalExpiry = created.record.expiresAtMs;

    const extended = await repo.update('tenant-a', created.record.id, {
      expectedVersion: 1,
      extendGraceMinutes: 5,
    });
    assert.equal(extended.expiresAtMs, originalExpiry + 5 * 60_000);
    assert.equal(extended.graceExtendedCount, 1);
    assert.equal(extended.version, 2);

    // Still active past original 60s TTL thanks to 5m grace extension.
    clock += 120_000;
    const accepted = await repo.consumeMessage('tenant-a', created.record.id);
    assert.equal(accepted.accepted, true);
    assert.equal(accepted.record.receivedCount, 1);
    assert.equal(accepted.record.status, 'active');

    // Advance past extended expiry.
    clock = extended.expiresAtMs + 1;
    const expired = await repo.consumeMessage('tenant-a', created.record.id);
    assert.equal(expired.accepted, false);
    assert.equal(expired.reason, 'ttl_expired');
    assert.equal(expired.record.status, 'expired');

    const usage = await repo.getUsage('tenant-a');
    assert.equal(usage.totalAliasesMinted, 1);
    assert.equal(usage.totalAliasesBurned, 0);
    assert.equal(usage.totalHardRejects, 1);
  });
});
