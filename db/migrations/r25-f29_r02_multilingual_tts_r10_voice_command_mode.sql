-- R25-F29: R02 Multilingual TTS & R10 Voice Command Mode (10minuteremail_audio_media_sessions_f29)
CREATE TABLE IF NOT EXISTS f29_audio_media_sessions (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    idempotency_key TEXT,
    locale TEXT NOT NULL DEFAULT 'en-US',
    voice_profile TEXT NOT NULL,
    codec TEXT NOT NULL DEFAULT 'opus',
    sample_rate_hz INTEGER NOT NULL DEFAULT 24000,
    vad_segments_json TEXT NOT NULL,
    chunk_count INTEGER NOT NULL DEFAULT 0,
    ttfa_ms INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'ready',
    audit_checksum TEXT NOT NULL,
    session_hmac TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    deleted_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_f29_voice_tenant_created
    ON f29_audio_media_sessions (tenant_id, deleted_at, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f29_voice_tenant_idempotency
    ON f29_audio_media_sessions (tenant_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS f29_voice_usage_ledger (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL,
    session_id TEXT,
    action TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f29_ledger_tenant
    ON f29_voice_usage_ledger (tenant_id, created_at DESC);
