import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import {
  VoiceSessionConflictError,
  VoiceSessionNotFoundError,
  VoiceSessionRepository,
} from './r02_multilingual_tts_r10_voice_command_mode_adapter.ts';
import {
  detectVadEndpoints,
  validateCreateVoiceSessionInput,
  validateUpdateVoiceSessionInput,
} from './r02_multilingual_tts_r10_voice_command_mode_schema.ts';

function createSqliteD1() {
  const sqlite = new DatabaseSync(':memory:');
  const ddl = fs.readFileSync(new URL('../../../../db/migrations/r25-f29_r02_multilingual_tts_r10_voice_command_mode.sql', import.meta.url), 'utf8');
  sqlite.exec(ddl);
  return {
    prepare(sql) {
      return {
        bind(...args) {
          return {
            async run() {
              const info = sqlite.prepare(sql).run(...args);
              return { success: true, meta: { changes: Number(info.changes ?? 0) } };
            },
            async first() {
              return sqlite.prepare(sql).get(...args) ?? null;
            },
            async all() {
              return { results: sqlite.prepare(sql).all(...args) };
            },
          };
        },
      };
    },
  };
}

test('R25-F29 schema validation accepts valid inputs and rejects invalid inputs', () => {
  const valid = validateCreateVoiceSessionInput({
    locale: 'en-US',
    voiceProfile: 'neural-aria-v2',
    codec: 'opus',
    sampleRateHz: 24000,
    frameEnergies: [0.005, 0.08, 0.12, 0.01],
    vadThreshold: 0.02,
  });
  assert.equal(valid.ok, true);

  assert.equal(
    validateCreateVoiceSessionInput({
      locale: 'INVALID_LOCALE!!',
      voiceProfile: 'neural-aria-v2',
      frameEnergies: [0.1],
    }).ok,
    false,
  );
  assert.equal(
    validateCreateVoiceSessionInput({
      locale: 'en-US',
      voiceProfile: '   ',
      frameEnergies: [0.1],
    }).ok,
    false,
  );
  assert.equal(
    validateCreateVoiceSessionInput({
      locale: 'en-US',
      voiceProfile: 'neural-aria-v2',
      codec: 'mp3',
      frameEnergies: [0.1],
    }).ok,
    false,
  );
  assert.equal(
    validateCreateVoiceSessionInput({
      locale: 'en-US',
      voiceProfile: 'neural-aria-v2',
      sampleRateHz: 12345,
      frameEnergies: [0.1],
    }).ok,
    false,
  );
  assert.equal(
    validateCreateVoiceSessionInput({
      locale: 'en-US',
      voiceProfile: 'neural-aria-v2',
      frameEnergies: [],
    }).ok,
    false,
  );
  assert.equal(
    validateCreateVoiceSessionInput({
      locale: 'en-US',
      voiceProfile: 'neural-aria-v2',
      frameEnergies: [0.05, -0.1],
    }).ok,
    false,
  );
  assert.equal(
    validateCreateVoiceSessionInput({
      locale: 'en-US',
      voiceProfile: 'neural-aria-v2',
      frameEnergies: [0.1],
      vadThreshold: 0,
    }).ok,
    false,
  );

  assert.equal(validateUpdateVoiceSessionInput({ expectedVersion: 1 }).ok, false);
  assert.equal(validateUpdateVoiceSessionInput({ expectedVersion: 0, status: 'completed' }).ok, false);
  assert.equal(validateUpdateVoiceSessionInput({ expectedVersion: 1, status: 'paused' }).ok, false);
  assert.equal(validateUpdateVoiceSessionInput({ expectedVersion: 2, status: 'completed', locale: 'hi-IN' }).ok, true);
});

test('R25-F29 Silero-style VAD endpointing detects speech segments accurately', () => {
  const silent = detectVadEndpoints([0.001, 0.005, 0.01, 0.015], 0.02, 20);
  assert.deepEqual(silent, []);

  const segments = detectVadEndpoints(
    [0.004, 0.03, 0.09, 0.05, 0.008, 0.002, 0.04, 0.12],
    0.02,
    20,
  );
  assert.equal(segments.length, 2);
  assert.deepEqual(segments[0], { startMs: 20, endMs: 80, peakEnergy: 0.09 });
  assert.deepEqual(segments[1], { startMs: 120, endMs: 160, peakEnergy: 0.12 });
});

test('R25-F29 enforces idempotency replay, tenant isolation, optimistic locking, and immutable usage ledger', async () => {
  const db = createSqliteD1();
  const repo = new VoiceSessionRepository(db, 'test-f29-signing-secret-123456');

  const created = await repo.create(
    'tenant-a',
    {
      locale: 'en-US',
      voiceProfile: 'neural-aria-v2',
      codec: 'pcm_s16le',
      sampleRateHz: 16000,
      frameEnergies: [0.005, 0.06, 0.11, 0.003, 0.08, 0.04],
      vadThreshold: 0.02,
    },
    'idem-f29-1',
  );
  assert.equal(created.replayed, false);
  assert.equal(created.record.codec, 'pcm_s16le');
  assert.equal(created.record.sampleRateHz, 16000);
  assert.equal(created.record.chunkCount, 2);
  assert.equal(created.record.status, 'streaming');
  assert.equal(created.record.version, 1);
  assert.equal(created.record.vadSegments.length, 2);
  assert.ok(created.record.auditChecksum.length === 64);
  assert.ok(created.record.sessionHmac.length === 64);

  const replayed = await repo.create(
    'tenant-a',
    {
      locale: 'fr-FR',
      voiceProfile: 'other-profile',
      frameEnergies: [0.001],
    },
    'idem-f29-1',
  );
  assert.equal(replayed.replayed, true);
  assert.equal(replayed.record.id, created.record.id);
  assert.equal(replayed.record.locale, 'en-US');

  assert.equal(await repo.getById('tenant-b', created.record.id), null);
  assert.deepEqual(await repo.list('tenant-b'), []);
  assert.equal((await repo.list('tenant-a')).length, 1);

  const updated = await repo.update('tenant-a', created.record.id, {
    expectedVersion: 1,
    status: 'completed',
    locale: 'hi-IN',
  });
  assert.equal(updated.version, 2);
  assert.equal(updated.status, 'completed');
  assert.equal(updated.locale, 'hi-IN');

  await assert.rejects(
    () => repo.update('tenant-a', created.record.id, { expectedVersion: 1, status: 'archived' }),
    VoiceSessionConflictError,
  );
  await assert.rejects(
    () => repo.update('tenant-b', created.record.id, { expectedVersion: 2, status: 'archived' }),
    VoiceSessionNotFoundError,
  );

  const usageBeforeDelete = await repo.countUsageEvents('tenant-a');
  assert.equal(usageBeforeDelete, 3);
  await repo.softDelete('tenant-a', created.record.id);
  assert.equal(await repo.getById('tenant-a', created.record.id), null);
  assert.equal(await repo.countUsageEvents('tenant-a'), usageBeforeDelete + 1);
  assert.equal(await repo.countUsageEvents('tenant-b'), 0);
  await assert.rejects(() => repo.softDelete('tenant-a', created.record.id), VoiceSessionNotFoundError);
});
