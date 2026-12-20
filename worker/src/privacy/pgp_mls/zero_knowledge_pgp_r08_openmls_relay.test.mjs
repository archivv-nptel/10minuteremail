import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  PgpMlsRelayConflictError,
  PgpMlsRelayNotFoundError,
  PgpMlsRelayRepository,
} from './zero_knowledge_pgp_r08_openmls_relay_adapter.ts';
import {
  validateCreatePgpMlsRelayInput,
  validateUpdatePgpMlsRelayInput,
} from './zero_knowledge_pgp_r08_openmls_relay_schema.ts';

function createTestD1() {
  const sqlite = new DatabaseSync(':memory:');
  const schemaPath = path.resolve(import.meta.dirname, '../../../../db/schema.sql');
  sqlite.exec(fs.readFileSync(schemaPath, 'utf8'));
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

describe('R25-F50 Zero-Knowledge PGP & R08 OpenMLS Relay', () => {
  it('validates create and update payloads', () => {
    assert.equal(validateCreatePgpMlsRelayInput(null).ok, false);
    assert.equal(validateCreatePgpMlsRelayInput({ idempotencyKey: 'ab', mailboxAddress: 'a@b.com' }).ok, false);
    assert.equal(validateCreatePgpMlsRelayInput({ idempotencyKey: 'idem-f50-1', mailboxAddress: 'bad' }).ok, false);
    assert.equal(
      validateCreatePgpMlsRelayInput({
        idempotencyKey: 'idem-f50-1',
        mailboxAddress: 'vault@example.com',
        protocol: 'openmls',
        publicKeyArmored: '-----BEGIN PGP PUBLIC KEY BLOCK-----ABCDEF1234567890',
      }).ok,
      true,
    );
    assert.equal(validateUpdatePgpMlsRelayInput({ expectedVersion: 0 }).ok, false);
    assert.equal(validateUpdatePgpMlsRelayInput({ expectedVersion: 1, mlsGroupEpoch: 2 }).ok, true);
  });

  it('encrypts on ingress with AES-256-GCM, advances epoch, replays idempotently, and isolates tenants', async () => {
    const repo = new PgpMlsRelayRepository(createTestD1());
    const created = await repo.create('tenant-a', {
      idempotencyKey: 'idem-mls-1',
      mailboxAddress: 'alice@vault.example.com',
      protocol: 'hybrid_pgp_mls',
      publicKeyArmored: '-----BEGIN PGP PUBLIC KEY BLOCK-----MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A',
    });
    assert.equal(created.replayed, false);
    assert.equal(created.record.status, 'active');
    assert.ok(created.record.publicKeyFingerprint && created.record.publicKeyFingerprint.length === 40);

    const replay = await repo.create('tenant-a', {
      idempotencyKey: 'idem-mls-1',
      mailboxAddress: 'alice@vault.example.com',
    });
    assert.equal(replay.replayed, true);
    assert.equal(replay.record.id, created.record.id);

    const encrypted = await repo.encryptOnIngress('tenant-a', created.record.id, 'Top secret message body');
    assert.equal(encrypted.bounced, false);
    assert.ok(encrypted.ivB64 && encrypted.ciphertextB64);
    assert.equal(encrypted.record.mlsGroupEpoch, 2);

    await assert.rejects(() => repo.getById('tenant-b', created.record.id), PgpMlsRelayNotFoundError);
  });

  it('enforces strict bounce on missing pubkey, optimistic locking 409, and immutable usage on delete', async () => {
    const repo = new PgpMlsRelayRepository(createTestD1());
    const { record } = await repo.create('tenant-a', {
      idempotencyKey: 'idem-mls-2',
      mailboxAddress: 'nokey@vault.example.com',
      strictBounceOnMissingKey: true,
    });
    assert.equal(record.status, 'key_missing');

    const bounceRes = await repo.encryptOnIngress('tenant-a', record.id, 'Plaintext attempt');
    assert.equal(bounceRes.bounced, true);
    assert.equal(bounceRes.reason, 'STRICT_BOUNCE_MISSING_PUBLIC_KEY');
    assert.equal(bounceRes.record.status, 'bounced');

    await assert.rejects(
      () => repo.update('tenant-a', record.id, { expectedVersion: 1, status: 'paused' }),
      PgpMlsRelayConflictError,
    );

    const updated = await repo.update('tenant-a', record.id, {
      expectedVersion: bounceRes.record.version,
      status: 'paused',
    });
    assert.equal(updated.status, 'paused');

    await repo.delete('tenant-a', record.id);
    const usage = await repo.getUsage('tenant-a');
    assert.equal(usage.totalRelaysConfigured, 1);
    assert.equal(usage.totalStrictBounces, 1);
  });
});
