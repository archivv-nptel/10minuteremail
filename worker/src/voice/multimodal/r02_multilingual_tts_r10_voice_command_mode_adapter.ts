import {
  DEFAULT_VAD_THRESHOLD,
  detectVadEndpoints,
  type AudioCodec,
  type CreateVoiceSessionInput,
  type UpdateVoiceSessionInput,
  type VadSegment,
  type VoiceSessionRecord,
  type VoiceSessionStatus,
} from './r02_multilingual_tts_r10_voice_command_mode_schema.ts';

export class VoiceSessionConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'VoiceSessionConflictError';
  }
}

export class VoiceSessionNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'VoiceSessionNotFoundError';
  }
}

interface VoiceSessionRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  locale: string;
  voice_profile: string;
  codec: string;
  sample_rate_hz: number;
  vad_segments_json: string;
  chunk_count: number;
  ttfa_ms: number;
  status: string;
  audit_checksum: string;
  session_hmac: string;
  version: number;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

function toHex(buf: ArrayBuffer): string {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
  return toHex(digest);
}

async function hmacSha256Hex(secret: string, payload: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload));
  return toHex(sig);
}

function mapRow(row: VoiceSessionRow): VoiceSessionRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    locale: row.locale,
    voiceProfile: row.voice_profile,
    codec: row.codec as AudioCodec,
    sampleRateHz: row.sample_rate_hz,
    vadSegments: JSON.parse(row.vad_segments_json) as VadSegment[],
    chunkCount: row.chunk_count,
    ttfaMs: row.ttfa_ms,
    status: row.status as VoiceSessionStatus,
    auditChecksum: row.audit_checksum,
    sessionHmac: row.session_hmac,
    version: row.version,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

const SELECT_COLS = [
  'id',
  'tenant_id',
  'idempotency_key',
  'locale',
  'voice_profile',
  'codec',
  'sample_rate_hz',
  'vad_segments_json',
  'chunk_count',
  'ttfa_ms',
  'status',
  'audit_checksum',
  'session_hmac',
  'version',
  'created_at',
  'updated_at',
  'deleted_at',
].join(', ');

export class VoiceSessionRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    if (!signingSecret || signingSecret.trim().length < 8) {
      throw new Error('VoiceSessionRepository requires a non-empty signing secret (>= 8 chars).');
    }
    this.db = db;
    this.signingSecret = signingSecret;
  }

  private async appendLedger(
    tenantId: string,
    sessionId: string | null,
    action: string,
    latencyMs: number,
  ): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO f29_voice_usage_ledger (id, tenant_id, session_id, action, latency_ms, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        crypto.randomUUID(),
        tenantId,
        sessionId,
        action,
        Math.max(0, Math.round(latencyMs)),
        new Date().toISOString(),
      )
      .run();
  }

  async create(
    tenantId: string,
    input: CreateVoiceSessionInput,
    idempotencyKey?: string,
  ): Promise<{ record: VoiceSessionRecord; replayed: boolean; latencyMs: number }> {
    const startedAt = Date.now();
    const normKey = idempotencyKey && idempotencyKey.trim().length > 0 ? idempotencyKey.trim() : null;

    if (normKey !== null) {
      const existing = await this.db
        .prepare(
          `SELECT ${SELECT_COLS} FROM f29_audio_media_sessions
           WHERE tenant_id = ? AND idempotency_key = ? AND deleted_at IS NULL LIMIT 1`,
        )
        .bind(tenantId, normKey)
        .first<VoiceSessionRow>();
      if (existing) {
        const latencyMs = Math.max(0, Date.now() - startedAt);
        await this.appendLedger(tenantId, existing.id, 'create_replay', latencyMs);
        return { record: mapRow(existing), replayed: true, latencyMs };
      }
    }

    const codec: AudioCodec = input.codec ?? 'opus';
    const sampleRateHz = input.sampleRateHz ?? 24000;
    const threshold = input.vadThreshold ?? DEFAULT_VAD_THRESHOLD;
    const vadSegments = detectVadEndpoints(input.frameEnergies, threshold);
    const vadSegmentsJson = JSON.stringify(vadSegments);
    const chunkCount = vadSegments.length;
    const status: VoiceSessionStatus = chunkCount > 0 ? 'streaming' : 'ready';
    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    const ttfaMs = Math.max(0, Date.now() - startedAt);

    const payload = `${tenantId}:${id}:${input.locale}:${input.voiceProfile}:${codec}:${sampleRateHz}:${vadSegmentsJson}:${chunkCount}:${status}:1`;
    const auditChecksum = await sha256Hex(payload);
    const sessionHmac = await hmacSha256Hex(this.signingSecret, `${payload}:${auditChecksum}`);

    await this.db
      .prepare(
        `INSERT INTO f29_audio_media_sessions (${SELECT_COLS})
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, NULL)`,
      )
      .bind(
        id,
        tenantId,
        normKey,
        input.locale,
        input.voiceProfile,
        codec,
        sampleRateHz,
        vadSegmentsJson,
        chunkCount,
        ttfaMs,
        status,
        auditChecksum,
        sessionHmac,
        nowIso,
        nowIso,
      )
      .run();

    const latencyMs = Math.max(0, Date.now() - startedAt);
    await this.appendLedger(tenantId, id, 'create', latencyMs);
    const created = await this.getById(tenantId, id);
    if (!created) {
      throw new Error('Failed to read back created voice session.');
    }
    return { record: created, replayed: false, latencyMs };
  }

  async list(tenantId: string, limit = 50): Promise<VoiceSessionRecord[]> {
    const safeLimit = Math.max(1, Math.min(200, Math.trunc(limit)));
    const res = await this.db
      .prepare(
        `SELECT ${SELECT_COLS} FROM f29_audio_media_sessions
         WHERE tenant_id = ? AND deleted_at IS NULL
         ORDER BY created_at DESC LIMIT ?`,
      )
      .bind(tenantId, safeLimit)
      .all<VoiceSessionRow>();
    return (res.results ?? []).map(mapRow);
  }

  async getById(tenantId: string, id: string): Promise<VoiceSessionRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT ${SELECT_COLS} FROM f29_audio_media_sessions
         WHERE id = ? AND tenant_id = ? AND deleted_at IS NULL LIMIT 1`,
      )
      .bind(id, tenantId)
      .first<VoiceSessionRow>();
    return row ? mapRow(row) : null;
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateVoiceSessionInput,
  ): Promise<VoiceSessionRecord> {
    const startedAt = Date.now();
    const existing = await this.getById(tenantId, id);
    if (!existing) {
      throw new VoiceSessionNotFoundError(`Voice session ${id} not found for tenant ${tenantId}.`);
    }
    if (existing.version !== input.expectedVersion) {
      throw new VoiceSessionConflictError(
        `Version conflict on voice session ${id}: expected ${input.expectedVersion}, actual ${existing.version}.`,
      );
    }

    const nextLocale = input.locale ?? existing.locale;
    const nextVoiceProfile = input.voiceProfile ?? existing.voiceProfile;
    const nextStatus = input.status ?? existing.status;
    const nextVersion = existing.version + 1;
    const nowIso = new Date().toISOString();
    const vadSegmentsJson = JSON.stringify(existing.vadSegments);

    const payload = `${tenantId}:${id}:${nextLocale}:${nextVoiceProfile}:${existing.codec}:${existing.sampleRateHz}:${vadSegmentsJson}:${existing.chunkCount}:${nextStatus}:${nextVersion}`;
    const auditChecksum = await sha256Hex(payload);
    const sessionHmac = await hmacSha256Hex(this.signingSecret, `${payload}:${auditChecksum}`);

    const res = await this.db
      .prepare(
        `UPDATE f29_audio_media_sessions
         SET locale = ?, voice_profile = ?, status = ?,
             audit_checksum = ?, session_hmac = ?, version = ?, updated_at = ?
         WHERE id = ? AND tenant_id = ? AND version = ? AND deleted_at IS NULL`,
      )
      .bind(
        nextLocale,
        nextVoiceProfile,
        nextStatus,
        auditChecksum,
        sessionHmac,
        nextVersion,
        nowIso,
        id,
        tenantId,
        input.expectedVersion,
      )
      .run();

    const changes = Number((res as unknown as { meta?: { changes?: number } }).meta?.changes ?? 0);
    if (changes === 0) {
      throw new VoiceSessionConflictError(`Concurrent modification detected on voice session ${id}.`);
    }

    await this.appendLedger(tenantId, id, 'update', Date.now() - startedAt);
    const updated = await this.getById(tenantId, id);
    if (!updated) {
      throw new VoiceSessionNotFoundError(`Voice session ${id} disappeared after update.`);
    }
    return updated;
  }

  async softDelete(tenantId: string, id: string): Promise<void> {
    const startedAt = Date.now();
    const nowIso = new Date().toISOString();
    const res = await this.db
      .prepare(
        `UPDATE f29_audio_media_sessions
         SET deleted_at = ?, updated_at = ?
         WHERE id = ? AND tenant_id = ? AND deleted_at IS NULL`,
      )
      .bind(nowIso, nowIso, id, tenantId)
      .run();
    const changes = Number((res as unknown as { meta?: { changes?: number } }).meta?.changes ?? 0);
    if (changes === 0) {
      throw new VoiceSessionNotFoundError(`Voice session ${id} not found for tenant ${tenantId}.`);
    }
    await this.appendLedger(tenantId, id, 'delete', Date.now() - startedAt);
  }

  async countUsageEvents(tenantId: string): Promise<number> {
    const row = await this.db
      .prepare('SELECT COUNT(*) AS cnt FROM f29_voice_usage_ledger WHERE tenant_id = ?')
      .bind(tenantId)
      .first<{ cnt: number }>();
    return Number(row?.cnt ?? 0);
  }
}
