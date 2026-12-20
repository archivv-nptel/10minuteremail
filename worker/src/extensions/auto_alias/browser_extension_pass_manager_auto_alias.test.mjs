import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  AutoAliasConflictError,
  AutoAliasNotFoundError,
  AutoAliasRepository,
} from './browser_extension_pass_manager_auto_alias_adapter.ts';
import {
  validateCreateAutoAliasInput,
  validateUpdateAutoAliasInput,
} from './browser_extension_pass_manager_auto_alias_schema.ts';

const R25_F66_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS prod_r25_f66_auto_aliases (
  id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
  site_domain TEXT NOT NULL,
  client TEXT NOT NULL DEFAULT 'chrome_ext',
  generated_alias TEXT NOT NULL,
  pool_domain TEXT NOT NULL,
  fallback_applied INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'active',
  version INTEGER NOT NULL DEFAULT 1,
  audit_checksum TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id, id),
  UNIQUE (tenant_id, idempotency_key)
);

CREATE INDEX IF NOT EXISTS idx_prod_r25_f66_tenant_status
  ON prod_r25_f66_auto_aliases (tenant_id, status, updated_at DESC);

CREATE TABLE IF NOT EXISTS prod_r25_f66_usage (
  tenant_id TEXT PRIMARY KEY,
  total_aliases_generated INTEGER NOT NULL DEFAULT 0,
  total_fallback_pool_used INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
`;

function createTestD1() {
  const sqlite = new DatabaseSync(':memory:');
  const schemaPath = path.resolve(import.meta.dirname, '../../../../db/schema.sql');
  sqlite.exec(fs.readFileSync(schemaPath, 'utf8'));
  sqlite.exec(R25_F66_SCHEMA_SQL);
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

describe('R25-F66 Browser Extension & Pass-Manager Auto-Alias', () => {
  it('validates create and update inputs with defaults', () => {
    const valid = validateCreateAutoAliasInput({
      idempotencyKey: 'idem-alias-1',
      siteDomain: 'Example.COM',
    });
    assert.equal(valid.ok, true);
    if (valid.ok) {
      assert.equal(valid.value.siteDomain, 'example.com');
      assert.equal(valid.value.client, 'chrome_ext');
      assert.equal(valid.value.blocklistedDomain, false);
      assert.equal(valid.value.customDomainPool, 'alias.10minuteremail.local');
    }

    assert.equal(
      validateCreateAutoAliasInput({ idempotencyKey: 'x', siteDomain: 'example.com' }).ok,
      false,
    );
    assert.equal(
      validateCreateAutoAliasInput({ idempotencyKey: 'idem-alias-bad', siteDomain: 'not-a-domain' }).ok,
      false,
    );
    assert.equal(
      validateCreateAutoAliasInput({
        idempotencyKey: 'idem-alias-bad-client',
        siteDomain: 'example.com',
        client: 'opera_ext',
      }).ok,
      false,
    );
    assert.equal(validateUpdateAutoAliasInput({ expectedVersion: 0 }).ok, false);
    assert.equal(
      validateUpdateAutoAliasInput({
        expectedVersion: 1,
        status: 'revoked',
        customDomainPool: 'vault.example.org',
      }).ok,
      true,
    );
  });

  it('generates deterministic masked alias, applies blocklist fallback, replays idempotently, isolates tenants, enforces 409, and preserves immutable usage', async () => {
    const repo = new AutoAliasRepository(createTestD1());

    const standardInput = validateCreateAutoAliasInput({
      idempotencyKey: 'idem-alias-std',
      siteDomain: 'shop.example.com',
      client: '1password',
    });
    assert.equal(standardInput.ok, true);
    const created = await repo.create('tenant-a', standardInput.value);
    assert.equal(created.replayed, false);
    assert.equal(created.record.fallbackApplied, false);
    assert.equal(created.record.status, 'active');
    assert.equal(created.record.poolDomain, 'alias.10minuteremail.local');
    assert.match(
      created.record.generatedAlias,
      /^shop-example-com-[0-9a-f]{8}@alias\.10minuteremail\.local$/,
    );
    assert.match(created.record.auditChecksum, /^[0-9a-f]{64}$/);

    // Idempotency replay returns identical record without bumping usage
    const replay = await repo.create('tenant-a', standardInput.value);
    assert.equal(replay.replayed, true);
    assert.equal(replay.record.id, created.record.id);
    assert.equal(replay.record.generatedAlias, created.record.generatedAlias);

    // Blocklisted domain falls back to default custom pool
    const fallbackDefaultInput = validateCreateAutoAliasInput({
      idempotencyKey: 'idem-alias-blk-default',
      siteDomain: 'news.blocked.test',
      client: 'bitwarden',
      blocklistedDomain: true,
    });
    assert.equal(fallbackDefaultInput.ok, true);
    const fallbackDefault = await repo.create('tenant-a', fallbackDefaultInput.value);
    assert.equal(fallbackDefault.record.fallbackApplied, true);
    assert.equal(fallbackDefault.record.status, 'blocked_fallback');
    assert.equal(fallbackDefault.record.poolDomain, 'custom-pool.10minuteremail.local');
    assert.match(
      fallbackDefault.record.generatedAlias,
      /^news-blocked-test-[0-9a-f]{8}@custom-pool\.10minuteremail\.local$/,
    );

    // Blocklisted domain with explicit custom pool uses that pool
    const fallbackCustomInput = validateCreateAutoAliasInput({
      idempotencyKey: 'idem-alias-blk-custom',
      siteDomain: 'forum.blocked.test',
      client: 'firefox_ext',
      blocklistedDomain: true,
      customDomainPool: 'private-pool.acme.test',
    });
    assert.equal(fallbackCustomInput.ok, true);
    const fallbackCustom = await repo.create('tenant-a', fallbackCustomInput.value);
    assert.equal(fallbackCustom.record.fallbackApplied, true);
    assert.equal(fallbackCustom.record.status, 'blocked_fallback');
    assert.equal(fallbackCustom.record.poolDomain, 'private-pool.acme.test');

    // Tenant isolation
    await assert.rejects(
      () => repo.getById('tenant-b', created.record.id),
      AutoAliasNotFoundError,
    );

    // Optimistic locking update + stale version 409
    const updated = await repo.update('tenant-a', created.record.id, {
      expectedVersion: 1,
      status: 'revoked',
      customDomainPool: 'rotated.example.org',
    });
    assert.equal(updated.version, 2);
    assert.equal(updated.status, 'revoked');
    assert.equal(updated.poolDomain, 'rotated.example.org');
    assert.ok(updated.generatedAlias.endsWith('@rotated.example.org'));

    await assert.rejects(
      () => repo.update('tenant-a', created.record.id, { expectedVersion: 1, status: 'active' }),
      AutoAliasConflictError,
    );

    // Delete leaves immutable usage ledger intact
    await repo.delete('tenant-a', created.record.id);
    const usage = await repo.getUsage('tenant-a');
    assert.equal(usage.totalAliasesGenerated, 3);
    assert.equal(usage.totalFallbackPoolUsed, 2);
  });
});
