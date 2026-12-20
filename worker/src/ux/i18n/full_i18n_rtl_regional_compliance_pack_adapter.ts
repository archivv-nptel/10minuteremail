import {
  detectTextDirection,
  extractIcuPlaceholders,
  type ComplianceRegion,
  type CreateI18nBundleInput,
  type I18nBundleRecord,
  type I18nBundleStatus,
  type TextDirection,
  type UpdateI18nBundleInput,
} from './full_i18n_rtl_regional_compliance_pack_schema.ts';

export const SIZE_SLA_MAX_GZIP_BYTES = 15360;

export class I18nBundleConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'I18nBundleConflictError';
  }
}

export class I18nBundleNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'I18nBundleNotFoundError';
  }
}

interface I18nBundleRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  locale: string;
  text_direction: string;
  compliance_region: string;
  messages_json: string;
  icu_placeholders_json: string;
  estimated_gzip_bytes: number;
  meets_size_sla: number;
  status: string;
  audit_checksum: string;
  bundle_hmac: string;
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

/**
 * Computes the actual gzip-compressed byte size of a JSON string using the
 * standard Web Streams `CompressionStream('gzip')` API.
 */
export async function measureGzipBytes(jsonStr: string): Promise<number> {
  const encoded = new TextEncoder().encode(jsonStr);
  const compressedStream = new Blob([encoded])
    .stream()
    .pipeThrough(new CompressionStream('gzip'));
  const reader = compressedStream.getReader();
  let totalBytes = 0;
  for (;;) {
    const chunk = await reader.read();
    if (chunk.done) {
      break;
    }
    totalBytes += chunk.value.byteLength;
  }
  return totalBytes;
}

/**
 * Backward-compatible alias delegating to real gzip byte measurement.
 */
export async function estimateGzipBytes(messagesJson: string): Promise<number> {
  return measureGzipBytes(messagesJson);
}

function mapRow(row: I18nBundleRow): I18nBundleRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    locale: row.locale,
    textDirection: row.text_direction as TextDirection,
    complianceRegion: row.compliance_region as ComplianceRegion,
    messages: JSON.parse(row.messages_json) as Record<string, string>,
    icuPlaceholders: JSON.parse(row.icu_placeholders_json) as string[],
    estimatedGzipBytes: Number(row.estimated_gzip_bytes),
    meetsSizeSla: Number(row.meets_size_sla) === 1,
    status: row.status as I18nBundleStatus,
    auditChecksum: row.audit_checksum,
    bundleHmac: row.bundle_hmac,
    version: Number(row.version),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

export class I18nBundleRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    this.db = db;
    this.signingSecret = signingSecret;
  }

  private async logUsage(tenantId: string, resourceId: string, eventType: string, latencyMs: number): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO f33_i18n_usage_ledger (id, tenant_id, resource_id, event_type, latency_ms, created_at)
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
    input: CreateI18nBundleInput,
    idempotencyKey?: string,
  ): Promise<{ record: I18nBundleRecord; replayed: boolean; latencyMs: number }> {
    const started = Date.now();
    if (idempotencyKey) {
      const existing = await this.db
        .prepare(
          `SELECT * FROM f33_i18n_override_bundles
           WHERE tenant_id = ? AND idempotency_key = ? AND deleted_at IS NULL`,
        )
        .bind(tenantId, idempotencyKey)
        .first<I18nBundleRow>();
      if (existing) {
        const latencyMs = Math.max(0, Date.now() - started);
        await this.logUsage(tenantId, existing.id, 'create_replay', latencyMs);
        return { record: mapRow(existing), replayed: true, latencyMs };
      }
    }

    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    const textDirection = detectTextDirection(input.locale);
    const messagesCopy: Record<string, string> = { ...input.messages };
    const messagesJson = JSON.stringify(messagesCopy);
    const icuPlaceholders = extractIcuPlaceholders(messagesCopy);
    const icuPlaceholdersJson = JSON.stringify(icuPlaceholders);
    const gzipBytes = await measureGzipBytes(messagesJson);
    const within15KbSla = gzipBytes <= SIZE_SLA_MAX_GZIP_BYTES;
    const status: I18nBundleStatus = 'published';

    const checksumPayload = JSON.stringify({
      id,
      tenantId,
      locale: input.locale,
      textDirection,
      complianceRegion: input.complianceRegion,
      messages: messagesCopy,
      icuPlaceholders,
      estimatedGzipBytes: gzipBytes,
      meetsSizeSla: within15KbSla,
      status,
      version: 1,
    });
    const auditChecksum = await sha256Hex(checksumPayload);
    const bundleHmac = await hmacSha256Hex(this.signingSecret, `${tenantId}:${id}:${auditChecksum}`);

    await this.db
      .prepare(
        `INSERT INTO f33_i18n_override_bundles (
          id, tenant_id, idempotency_key, locale, text_direction, compliance_region,
          messages_json, icu_placeholders_json, estimated_gzip_bytes, meets_size_sla,
          status, audit_checksum, bundle_hmac, version, created_at, updated_at, deleted_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, NULL)`,
      )
      .bind(
        id,
        tenantId,
        idempotencyKey ?? null,
        input.locale,
        textDirection,
        input.complianceRegion,
        messagesJson,
        icuPlaceholdersJson,
        gzipBytes,
        within15KbSla ? 1 : 0,
        status,
        auditChecksum,
        bundleHmac,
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
        locale: input.locale,
        textDirection,
        complianceRegion: input.complianceRegion,
        messages: messagesCopy,
        icuPlaceholders,
        estimatedGzipBytes: gzipBytes,
        meetsSizeSla: within15KbSla,
        status,
        auditChecksum,
        bundleHmac,
        version: 1,
        createdAt: nowIso,
        updatedAt: nowIso,
        deletedAt: null,
      },
      replayed: false,
      latencyMs,
    };
  }

  async list(tenantId: string, limit = 50): Promise<I18nBundleRecord[]> {
    const safeLimit = Math.max(1, Math.min(limit, 200));
    const res = await this.db
      .prepare(
        `SELECT * FROM f33_i18n_override_bundles
         WHERE tenant_id = ? AND deleted_at IS NULL
         ORDER BY created_at DESC LIMIT ?`,
      )
      .bind(tenantId, safeLimit)
      .all<I18nBundleRow>();
    return (res.results ?? []).map(mapRow);
  }

  async getById(tenantId: string, id: string): Promise<I18nBundleRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT * FROM f33_i18n_override_bundles
         WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL`,
      )
      .bind(tenantId, id)
      .first<I18nBundleRow>();
    return row ? mapRow(row) : null;
  }

  async update(tenantId: string, id: string, input: UpdateI18nBundleInput): Promise<I18nBundleRecord> {
    const started = Date.now();
    const existing = await this.getById(tenantId, id);
    if (!existing) {
      throw new I18nBundleNotFoundError(`i18n bundle ${id} not found.`);
    }
    if (existing.version !== input.expectedVersion) {
      throw new I18nBundleConflictError(
        `Version conflict for i18n bundle ${id}: expected ${input.expectedVersion}, actual ${existing.version}.`,
      );
    }

    const nextMessages: Record<string, string> = input.messages
      ? { ...input.messages }
      : { ...existing.messages };
    const nextMessagesJson = JSON.stringify(nextMessages);
    const nextIcuPlaceholders = extractIcuPlaceholders(nextMessages);
    const nextIcuPlaceholdersJson = JSON.stringify(nextIcuPlaceholders);
    const nextGzipBytes = await measureGzipBytes(nextMessagesJson);
    const nextWithin15KbSla = nextGzipBytes <= SIZE_SLA_MAX_GZIP_BYTES;
    const nextStatus = input.status ?? existing.status;
    const nextVersion = existing.version + 1;
    const nowIso = new Date().toISOString();

    const auditChecksum = await sha256Hex(
      JSON.stringify({
        id,
        tenantId,
        locale: existing.locale,
        textDirection: existing.textDirection,
        complianceRegion: existing.complianceRegion,
        messages: nextMessages,
        icuPlaceholders: nextIcuPlaceholders,
        estimatedGzipBytes: nextGzipBytes,
        meetsSizeSla: nextWithin15KbSla,
        status: nextStatus,
        version: nextVersion,
      }),
    );
    const bundleHmac = await hmacSha256Hex(this.signingSecret, `${tenantId}:${id}:${auditChecksum}`);

    const res = await this.db
      .prepare(
        `UPDATE f33_i18n_override_bundles
         SET messages_json = ?, icu_placeholders_json = ?, estimated_gzip_bytes = ?,
             meets_size_sla = ?, status = ?, audit_checksum = ?, bundle_hmac = ?,
             version = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND version = ? AND deleted_at IS NULL`,
      )
      .bind(
        nextMessagesJson,
        nextIcuPlaceholdersJson,
        nextGzipBytes,
        nextWithin15KbSla ? 1 : 0,
        nextStatus,
        auditChecksum,
        bundleHmac,
        nextVersion,
        nowIso,
        tenantId,
        id,
        input.expectedVersion,
      )
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new I18nBundleConflictError(`Concurrent modification detected for i18n bundle ${id}.`);
    }

    await this.logUsage(tenantId, id, 'update', Date.now() - started);
    return {
      ...existing,
      messages: nextMessages,
      icuPlaceholders: nextIcuPlaceholders,
      estimatedGzipBytes: nextGzipBytes,
      meetsSizeSla: nextWithin15KbSla,
      status: nextStatus,
      auditChecksum,
      bundleHmac,
      version: nextVersion,
      updatedAt: nowIso,
    };
  }

  async softDelete(tenantId: string, id: string): Promise<void> {
    const started = Date.now();
    const nowIso = new Date().toISOString();
    const res = await this.db
      .prepare(
        `UPDATE f33_i18n_override_bundles
         SET status = 'archived', deleted_at = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL`,
      )
      .bind(nowIso, nowIso, tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new I18nBundleNotFoundError(`i18n bundle ${id} not found.`);
    }
    await this.logUsage(tenantId, id, 'delete', Date.now() - started);
  }

  async countUsageEvents(tenantId: string): Promise<number> {
    const row = await this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM f33_i18n_usage_ledger WHERE tenant_id = ?`)
      .bind(tenantId)
      .first<{ cnt: number }>();
    return Number(row?.cnt ?? 0);
  }
}
