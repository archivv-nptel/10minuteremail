import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  TrackerPolicyConflictError,
  TrackerPolicyNotFoundError,
  TrackerProxyRepository,
} from './spy_pixel_tracker_utm_stripping_proxy_adapter.ts';
import {
  DEFAULT_PROXY_BASE_URL,
  validateCreateTrackerPolicyInput,
  validateUpdateTrackerPolicyInput,
} from './spy_pixel_tracker_utm_stripping_proxy_schema.ts';

function createTestD1() {
  const sqlite = new DatabaseSync(':memory:');
  const schemaPath = path.resolve(import.meta.dirname, '../../../../db/schema.sql');
  sqlite.exec(fs.readFileSync(schemaPath, 'utf8'));
  sqlite.exec(`
    CREATE TABLE IF NOT EXISTS prod_r25_f49_tracker_policies (
      id TEXT NOT NULL,
      tenant_id TEXT NOT NULL,
      idempotency_key TEXT NOT NULL,
      policy_name TEXT NOT NULL,
      strip_utm_params INTEGER NOT NULL DEFAULT 1,
      block_one_by_one_pixels INTEGER NOT NULL DEFAULT 1,
      proxy_remote_images INTEGER NOT NULL DEFAULT 1,
      proxy_base_url TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'active',
      version INTEGER NOT NULL DEFAULT 1,
      audit_checksum TEXT NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (tenant_id, id),
      UNIQUE (tenant_id, idempotency_key)
    );
    CREATE TABLE IF NOT EXISTS prod_r25_f49_usage (
      tenant_id TEXT PRIMARY KEY,
      total_emails_sanitized INTEGER NOT NULL DEFAULT 0,
      total_pixels_blocked INTEGER NOT NULL DEFAULT 0,
      total_utm_stripped INTEGER NOT NULL DEFAULT 0,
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

describe('R25-F49 Spy-Pixel, Tracker & UTM Stripping Proxy', () => {
  it('validates create and update payloads strictly', () => {
    assert.equal(validateCreateTrackerPolicyInput(null).ok, false);
    assert.equal(validateCreateTrackerPolicyInput({ idempotencyKey: 'ab', policyName: 'Default' }).ok, false);
    assert.equal(validateCreateTrackerPolicyInput({ idempotencyKey: 'idem-f49-1', policyName: 'x' }).ok, false);
    assert.equal(
      validateCreateTrackerPolicyInput({
        idempotencyKey: 'idem-f49-1',
        policyName: 'Strict Privacy',
        proxyBaseUrl: 'http://insecure.example.com/p',
      }).ok,
      false,
    );

    const valid = validateCreateTrackerPolicyInput({
      idempotencyKey: 'idem-f49-1',
      policyName: 'Strict Privacy',
    });
    assert.equal(valid.ok, true);
    assert.equal(valid.value.stripUtmParams, true);
    assert.equal(valid.value.blockOneByOnePixels, true);
    assert.equal(valid.value.proxyRemoteImages, true);
    assert.equal(valid.value.proxyBaseUrl, DEFAULT_PROXY_BASE_URL);

    assert.equal(validateUpdateTrackerPolicyInput({ expectedVersion: 0 }).ok, false);
    assert.equal(validateUpdateTrackerPolicyInput({ expectedVersion: 1, status: 'invalid' }).ok, false);
    assert.equal(validateUpdateTrackerPolicyInput({ expectedVersion: 1, status: 'paused' }).ok, true);
  });

  it('replays idempotently and isolates tenants', async () => {
    const repo = new TrackerProxyRepository(createTestD1());
    const first = await repo.create('tenant-a', {
      idempotencyKey: 'idem-trp-1',
      policyName: 'Default Stripper',
    });
    assert.equal(first.replayed, false);
    assert.equal(first.record.status, 'active');
    assert.equal(first.record.auditChecksum.length, 64);

    const replay = await repo.create('tenant-a', {
      idempotencyKey: 'idem-trp-1',
      policyName: 'Default Stripper',
    });
    assert.equal(replay.replayed, true);
    assert.equal(replay.record.id, first.record.id);

    const otherList = await repo.list('tenant-b');
    assert.equal(otherList.length, 0);
    await assert.rejects(() => repo.getById('tenant-b', first.record.id), TrackerPolicyNotFoundError);
  });

  it('blocks 1x1 spy pixels, proxies legitimate images, and strips UTM/fbclid params', async () => {
    const repo = new TrackerProxyRepository(createTestD1());
    const { record } = await repo.create('tenant-a', {
      idempotencyKey: 'idem-trp-2',
      policyName: 'Full Sanitizer',
    });

    const rawHtml = [
      '<div>',
      '<img src="https://tracker.example.com/beacon.png" width="1" height="1" />',
      '<img src="https://mail.example.com/open?id=abc" />',
      '<img src="https://cdn.example.com/pixel.gif" />',
      '<img src="https://cdn.example.com/logo.png" alt="Logo" width="120" height="40" />',
      '<a href="https://example.com/offer?id=42&utm_source=newsletter&utm_medium=email&fbclid=xyz123&gclid=g456&mc_eid=mc789">View</a>',
      '</div>',
    ].join('');

    const result = await repo.sanitizeHtml('tenant-a', record.id, rawHtml);
    assert.equal(result.pixelsBlocked, 3);
    assert.equal(result.imagesProxied, 1);
    assert.equal(result.utmParamsStripped, 5);

    assert.ok(!result.sanitizedHtml.includes('tracker.example.com/beacon.png'));
    assert.ok(!result.sanitizedHtml.includes('mail.example.com/open'));
    assert.ok(!result.sanitizedHtml.includes('pixel.gif'));

    const expectedProxied = `${DEFAULT_PROXY_BASE_URL}?u=${encodeURIComponent('https://cdn.example.com/logo.png')}`;
    assert.ok(result.sanitizedHtml.includes(`src="${expectedProxied}"`));

    assert.ok(result.sanitizedHtml.includes('href="https://example.com/offer?id=42"'));
    assert.ok(!result.sanitizedHtml.includes('utm_source'));
    assert.ok(!result.sanitizedHtml.includes('fbclid'));
    assert.ok(!result.sanitizedHtml.includes('gclid'));
    assert.ok(!result.sanitizedHtml.includes('mc_eid'));

    const usage = await repo.getUsage('tenant-a');
    assert.equal(usage.totalEmailsSanitized, 1);
    assert.equal(usage.totalPixelsBlocked, 3);
    assert.equal(usage.totalUtmStripped, 5);
  });

  it('enforces optimistic locking 409 and preserves immutable usage on delete', async () => {
    const repo = new TrackerProxyRepository(createTestD1());
    const { record } = await repo.create('tenant-a', {
      idempotencyKey: 'idem-trp-3',
      policyName: 'Locking Test',
    });

    await repo.sanitizeHtml(
      'tenant-a',
      record.id,
      '<img src="https://t.example.com/track" /><a href="https://example.com/?utm_campaign=spring">Go</a>',
    );

    const updated = await repo.update('tenant-a', record.id, {
      expectedVersion: 1,
      policyName: 'Locking Test v2',
      status: 'paused',
    });
    assert.equal(updated.version, 2);
    assert.equal(updated.status, 'paused');

    await assert.rejects(
      () => repo.update('tenant-a', record.id, { expectedVersion: 1, status: 'active' }),
      TrackerPolicyConflictError,
    );

    await repo.delete('tenant-a', record.id);
    await assert.rejects(() => repo.getById('tenant-a', record.id), TrackerPolicyNotFoundError);

    const usage = await repo.getUsage('tenant-a');
    assert.equal(usage.totalEmailsSanitized, 1);
    assert.equal(usage.totalPixelsBlocked, 1);
    assert.equal(usage.totalUtmStripped, 1);
  });
});
