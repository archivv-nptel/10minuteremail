import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import {
  resolveKeychainBackend,
  validateCreateDesktopClientInput,
  validateUpdateDesktopClientInput,
} from './standalone_desktop_application_schema.ts';
import {
  DesktopClientConflictError,
  DesktopClientNotFoundError,
  DesktopClientRepository,
} from './standalone_desktop_application_adapter.ts';

function createTestDb() {
  const sqlite = new DatabaseSync(':memory:');
  const sql = fs.readFileSync(new URL('../../../../db/migrations/r25-f39_standalone_desktop_application.sql', import.meta.url), 'utf8');
  sqlite.exec(sql);
  return {
    prepare(query) {
      return {
        bind(...args) {
          return {
            async run() {
              const info = sqlite.prepare(query).run(...args);
              return { success: true, meta: { changes: Number(info.changes ?? 0) } };
            },
            async first() {
              return sqlite.prepare(query).get(...args) ?? null;
            },
            async all() {
              return { results: sqlite.prepare(query).all(...args) };
            },
          };
        },
      };
    },
  };
}

test('R25-F39 schema validation and OS keychain backend mapping', () => {
  assert.equal(resolveKeychainBackend('macos'), 'apple_keychain');
  assert.equal(resolveKeychainBackend('windows'), 'windows_credential_manager');
  assert.equal(resolveKeychainBackend('linux'), 'libsecret');

  const goodCreate = validateCreateDesktopClientInput({
    osPlatform: 'macos',
    appVersion: '2.4.1',
    globalHotkey: 'CmdOrCtrl+Shift+Space',
    airgappedMode: true,
    localDeltaCursor: 42,
  });
  assert.equal(goodCreate.ok, true);
  if (goodCreate.ok) {
    assert.equal(goodCreate.value.osPlatform, 'macos');
    assert.equal(goodCreate.value.airgappedMode, true);
    assert.equal(goodCreate.value.localDeltaCursor, 42);
  }

  const badOs = validateCreateDesktopClientInput({
    osPlatform: 'bsd',
    appVersion: '1.0.0',
  });
  assert.equal(badOs.ok, false);

  const badVersion = validateCreateDesktopClientInput({
    osPlatform: 'linux',
    appVersion: 'not-semver',
  });
  assert.equal(badVersion.ok, false);

  const badCursor = validateCreateDesktopClientInput({
    osPlatform: 'windows',
    appVersion: '1.0.0',
    localDeltaCursor: -1,
  });
  assert.equal(badCursor.ok, false);

  const badHotkey = validateCreateDesktopClientInput({
    osPlatform: 'windows',
    appVersion: '1.0.0',
    globalHotkey: '   ',
  });
  assert.equal(badHotkey.ok, false);

  const badAirgapped = validateCreateDesktopClientInput({
    osPlatform: 'linux',
    appVersion: '1.0.0',
    airgappedMode: 'yes',
  });
  assert.equal(badAirgapped.ok, false);

  const goodUpdate = validateUpdateDesktopClientInput({
    expectedVersion: 1,
    status: 'offline_airgapped',
    localDeltaCursor: 100,
    airgappedMode: true,
  });
  assert.equal(goodUpdate.ok, true);

  const badEmptyUpdate = validateUpdateDesktopClientInput({ expectedVersion: 1 });
  assert.equal(badEmptyUpdate.ok, false);

  const badVersionUpdate = validateUpdateDesktopClientInput({ expectedVersion: 0, status: 'revoked' });
  assert.equal(badVersionUpdate.ok, false);

  const badStatusUpdate = validateUpdateDesktopClientInput({ expectedVersion: 1, status: 'unknown' });
  assert.equal(badStatusUpdate.ok, false);

  const badCursorUpdate = validateUpdateDesktopClientInput({ expectedVersion: 1, localDeltaCursor: -5 });
  assert.equal(badCursorUpdate.ok, false);
});

test('R25-F39 repository enforces keychain mapping, air-gapped delta cursor progression, idempotency, tenant isolation, optimistic locking, and immutable ledger', async () => {
  const db = createTestDb();
  const repo = new DesktopClientRepository(db, 'test-desktop-secret-39');

  const first = await repo.create(
    'tenant-a',
    {
      osPlatform: 'windows',
      appVersion: '1.2.0',
      airgappedMode: true,
      localDeltaCursor: 10,
    },
    'idem-f39-1',
  );
  assert.equal(first.replayed, false);
  assert.equal(first.record.keychainBackend, 'windows_credential_manager');
  assert.equal(first.record.status, 'offline_airgapped');
  assert.equal(first.record.airgappedMode, true);
  assert.equal(first.record.localDeltaCursor, 10);
  assert.equal(first.record.auditChecksum.length, 64);
  assert.equal(first.record.clientHmac.length, 64);

  const replay = await repo.create(
    'tenant-a',
    {
      osPlatform: 'windows',
      appVersion: '1.2.0',
      airgappedMode: true,
      localDeltaCursor: 10,
    },
    'idem-f39-1',
  );
  assert.equal(replay.replayed, true);
  assert.equal(replay.record.id, first.record.id);

  assert.equal(await repo.getById('tenant-b', first.record.id), null);
  assert.equal((await repo.list('tenant-b')).length, 0);
  assert.equal((await repo.list('tenant-a')).length, 1);

  const progressed = await repo.update('tenant-a', first.record.id, {
    expectedVersion: 1,
    localDeltaCursor: 25,
    airgappedMode: false,
    status: 'paired',
  });
  assert.equal(progressed.version, 2);
  assert.equal(progressed.localDeltaCursor, 25);
  assert.equal(progressed.airgappedMode, false);
  assert.equal(progressed.status, 'paired');
  assert.notEqual(progressed.auditChecksum, first.record.auditChecksum);
  assert.notEqual(progressed.clientHmac, first.record.clientHmac);

  await assert.rejects(
    () => repo.update('tenant-a', first.record.id, { expectedVersion: 2, localDeltaCursor: 12 }),
    DesktopClientConflictError,
  );

  await assert.rejects(
    () => repo.update('tenant-a', first.record.id, { expectedVersion: 1, status: 'revoked' }),
    DesktopClientConflictError,
  );

  const linuxClient = await repo.create('tenant-b', {
    osPlatform: 'linux',
    appVersion: '1.2.0-beta.1',
  });
  assert.equal(linuxClient.record.keychainBackend, 'libsecret');
  assert.equal(linuxClient.record.status, 'paired');
  assert.equal(linuxClient.record.airgappedMode, false);
  assert.equal(linuxClient.record.localDeltaCursor, 0);

  await repo.softDelete('tenant-a', first.record.id);
  assert.equal(await repo.getById('tenant-a', first.record.id), null);
  await assert.rejects(() => repo.softDelete('tenant-a', first.record.id), DesktopClientNotFoundError);
  assert.equal(await repo.countUsageEvents('tenant-a'), 4);
  assert.equal(await repo.countUsageEvents('tenant-b'), 1);
});
