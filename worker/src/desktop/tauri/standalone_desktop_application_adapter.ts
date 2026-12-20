import {
  resolveKeychainBackend,
  type CreateDesktopClientInput,
  type DesktopClientRecord,
  type DesktopClientStatus,
  type DesktopOsPlatform,
  type KeychainBackend,
  type UpdateDesktopClientInput,
} from './standalone_desktop_application_schema.ts';

export class DesktopClientConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DesktopClientConflictError';
  }
}

export class DesktopClientNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DesktopClientNotFoundError';
  }
}

interface DesktopClientRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  os_platform: string;
  app_version: string;
  keychain_backend: string;
  global_hotkey: string;
  airgapped_mode: number;
  local_delta_cursor: number;
  status: string;
  audit_checksum: string;
  client_hmac: string;
  version: number;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

const DEFAULT_GLOBAL_HOTKEY = 'CmdOrCtrl+Shift+Space';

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

function mapRow(row: DesktopClientRow): DesktopClientRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    osPlatform: row.os_platform as DesktopOsPlatform,
    appVersion: row.app_version,
    keychainBackend: row.keychain_backend as KeychainBackend,
    globalHotkey: row.global_hotkey,
    airgappedMode: Number(row.airgapped_mode) === 1,
    localDeltaCursor: Number(row.local_delta_cursor),
    status: row.status as DesktopClientStatus,
    auditChecksum: row.audit_checksum,
    clientHmac: row.client_hmac,
    version: Number(row.version),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

export class DesktopClientRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    this.db = db;
    this.signingSecret = signingSecret;
  }

  private async logUsage(tenantId: string, resourceId: string, eventType: string, latencyMs: number): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO f39_desktop_usage_ledger (id, tenant_id, resource_id, event_type, latency_ms, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        crypto.randomUUID(),
        tenantId,
        resourceId,
        eventType,
        Math.max(0, Math.round(latencyMs)),
        new Date().toISOString(),
      )
      .run();
  }

  async create(
    tenantId: string,
    input: CreateDesktopClientInput,
    idempotencyKey?: string,
  ): Promise<{ record: DesktopClientRecord; replayed: boolean; latencyMs: number }> {
    const started = Date.now();
    if (idempotencyKey) {
      const existing = await this.db
        .prepare(
          `SELECT * FROM f39_desktop_sync_clients
           WHERE tenant_id = ? AND idempotency_key = ? AND deleted_at IS NULL`,
        )
        .bind(tenantId, idempotencyKey)
        .first<DesktopClientRow>();
      if (existing) {
        const latencyMs = Math.max(0, Date.now() - started);
        await this.logUsage(tenantId, existing.id, 'create_replay', latencyMs);
        return { record: mapRow(existing), replayed: true, latencyMs };
      }
    }

    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    const keychainBackend = resolveKeychainBackend(input.osPlatform);
    const globalHotkey = input.globalHotkey ?? DEFAULT_GLOBAL_HOTKEY;
    const airgappedMode = input.airgappedMode ?? false;
    const localDeltaCursor = input.localDeltaCursor ?? 0;
    const status: DesktopClientStatus = airgappedMode ? 'offline_airgapped' : 'paired';
    const auditChecksum = await sha256Hex(
      JSON.stringify({
        id,
        tenantId,
        osPlatform: input.osPlatform,
        appVersion: input.appVersion,
        keychainBackend,
        globalHotkey,
        airgappedMode,
        localDeltaCursor,
        status,
        version: 1,
      }),
    );
    const clientHmac = await hmacSha256Hex(this.signingSecret, `${tenantId}:${id}:${auditChecksum}`);

    await this.db
      .prepare(
        `INSERT INTO f39_desktop_sync_clients (
          id, tenant_id, idempotency_key, os_platform, app_version,
          keychain_backend, global_hotkey, airgapped_mode, local_delta_cursor,
          status, audit_checksum, client_hmac, version, created_at, updated_at, deleted_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, NULL)`,
      )
      .bind(
        id,
        tenantId,
        idempotencyKey ?? null,
        input.osPlatform,
        input.appVersion,
        keychainBackend,
        globalHotkey,
        airgappedMode ? 1 : 0,
        localDeltaCursor,
        status,
        auditChecksum,
        clientHmac,
        nowIso,
        nowIso,
      )
      .run();

    const latencyMs = Math.max(0, Date.now() - started);
    await this.logUsage(tenantId, id, 'create', latencyMs);

    return {
      record: {
        id,
        tenantId,
        idempotencyKey: idempotencyKey ?? null,
        osPlatform: input.osPlatform,
        appVersion: input.appVersion,
        keychainBackend,
        globalHotkey,
        airgappedMode,
        localDeltaCursor,
        status,
        auditChecksum,
        clientHmac,
        version: 1,
        createdAt: nowIso,
        updatedAt: nowIso,
        deletedAt: null,
      },
      replayed: false,
      latencyMs,
    };
  }

  async list(tenantId: string, limit = 50): Promise<DesktopClientRecord[]> {
    const safeLimit = Math.max(1, Math.min(limit, 200));
    const res = await this.db
      .prepare(
        `SELECT * FROM f39_desktop_sync_clients
         WHERE tenant_id = ? AND deleted_at IS NULL
         ORDER BY created_at DESC LIMIT ?`,
      )
      .bind(tenantId, safeLimit)
      .all<DesktopClientRow>();
    return (res.results ?? []).map(mapRow);
  }

  async getById(tenantId: string, id: string): Promise<DesktopClientRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT * FROM f39_desktop_sync_clients
         WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL`,
      )
      .bind(tenantId, id)
      .first<DesktopClientRow>();
    return row ? mapRow(row) : null;
  }

  async update(tenantId: string, id: string, input: UpdateDesktopClientInput): Promise<DesktopClientRecord> {
    const started = Date.now();
    const existing = await this.getById(tenantId, id);
    if (!existing) {
      throw new DesktopClientNotFoundError(`Desktop client ${id} not found.`);
    }
    if (existing.version !== input.expectedVersion) {
      throw new DesktopClientConflictError(
        `Version conflict for desktop client ${id}: expected ${input.expectedVersion}, actual ${existing.version}.`,
      );
    }

    const nextLocalDeltaCursor = input.localDeltaCursor ?? existing.localDeltaCursor;
    if (nextLocalDeltaCursor < existing.localDeltaCursor) {
      throw new DesktopClientConflictError(
        `Delta cursor regression for desktop client ${id}: ${nextLocalDeltaCursor} < ${existing.localDeltaCursor}.`,
      );
    }

    const nextAirgappedMode = input.airgappedMode ?? existing.airgappedMode;
    const nextStatus = input.status ?? existing.status;
    const nextVersion = existing.version + 1;
    const nowIso = new Date().toISOString();
    const auditChecksum = await sha256Hex(
      JSON.stringify({
        id,
        tenantId,
        osPlatform: existing.osPlatform,
        appVersion: existing.appVersion,
        keychainBackend: existing.keychainBackend,
        globalHotkey: existing.globalHotkey,
        airgappedMode: nextAirgappedMode,
        localDeltaCursor: nextLocalDeltaCursor,
        status: nextStatus,
        version: nextVersion,
      }),
    );
    const clientHmac = await hmacSha256Hex(this.signingSecret, `${tenantId}:${id}:${auditChecksum}`);

    const res = await this.db
      .prepare(
        `UPDATE f39_desktop_sync_clients
         SET airgapped_mode = ?, local_delta_cursor = ?, status = ?,
             audit_checksum = ?, client_hmac = ?, version = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND version = ? AND deleted_at IS NULL`,
      )
      .bind(
        nextAirgappedMode ? 1 : 0,
        nextLocalDeltaCursor,
        nextStatus,
        auditChecksum,
        clientHmac,
        nextVersion,
        nowIso,
        tenantId,
        id,
        input.expectedVersion,
      )
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new DesktopClientConflictError(`Concurrent modification detected for desktop client ${id}.`);
    }

    await this.logUsage(tenantId, id, 'update', Date.now() - started);
    return {
      ...existing,
      airgappedMode: nextAirgappedMode,
      localDeltaCursor: nextLocalDeltaCursor,
      status: nextStatus,
      auditChecksum,
      clientHmac,
      version: nextVersion,
      updatedAt: nowIso,
    };
  }

  async softDelete(tenantId: string, id: string): Promise<void> {
    const started = Date.now();
    const nowIso = new Date().toISOString();
    const res = await this.db
      .prepare(
        `UPDATE f39_desktop_sync_clients
         SET status = 'archived', deleted_at = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL`,
      )
      .bind(nowIso, nowIso, tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new DesktopClientNotFoundError(`Desktop client ${id} not found.`);
    }
    await this.logUsage(tenantId, id, 'delete', Date.now() - started);
  }

  async countUsageEvents(tenantId: string): Promise<number> {
    const row = await this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM f39_desktop_usage_ledger WHERE tenant_id = ?`)
      .bind(tenantId)
      .first<{ cnt: number }>();
    return Number(row?.cnt ?? 0);
  }
}
