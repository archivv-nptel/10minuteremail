import {
  verifyStandaloneIndependence,
  type CreatePlatformIntegrationInput,
  type IntegrationStatus,
  type PlatformCode,
  type PlatformIntegrationRecord,
  type UpdatePlatformIntegrationInput,
} from './final_platform_integration_schema.ts';

export class PlatformIntegrationConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PlatformIntegrationConflictError';
  }
}

export class PlatformIntegrationNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PlatformIntegrationNotFoundError';
  }
}

interface PlatformRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  platform_code: string;
  sdk_version: string;
  participating_repos_json: string;
  wired_capabilities_json: string;
  standalone_independent: number;
  status: string;
  audit_checksum: string;
  integration_hmac: string;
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

function mapRow(row: PlatformRow): PlatformIntegrationRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    platformCode: row.platform_code as PlatformCode,
    sdkVersion: row.sdk_version,
    participatingRepos: JSON.parse(row.participating_repos_json) as string[],
    wiredCapabilities: JSON.parse(row.wired_capabilities_json) as string[],
    standaloneIndependent: Number(row.standalone_independent) === 1,
    status: row.status as IntegrationStatus,
    auditChecksum: row.audit_checksum,
    integrationHmac: row.integration_hmac,
    version: Number(row.version),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

export class PlatformIntegrationRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    this.db = db;
    this.signingSecret = signingSecret;
  }

  private async logUsage(tenantId: string, resourceId: string, eventType: string, latencyMs: number): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO f40_platform_usage_ledger (id, tenant_id, resource_id, event_type, latency_ms, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bind(crypto.randomUUID(), tenantId, resourceId, eventType, Math.max(0, Math.round(latencyMs)), new Date().toISOString())
      .run();
  }

  async create(
    tenantId: string,
    input: CreatePlatformIntegrationInput,
    idempotencyKey?: string,
  ): Promise<{ record: PlatformIntegrationRecord; replayed: boolean; latencyMs: number }> {
    const started = Date.now();
    if (idempotencyKey) {
      const existing = await this.db
        .prepare(
          `SELECT * FROM f40_platform_integration_links
           WHERE tenant_id = ? AND idempotency_key = ? AND deleted_at IS NULL`,
        )
        .bind(tenantId, idempotencyKey)
        .first<PlatformRow>();
      if (existing) {
        const latencyMs = Math.max(0, Date.now() - started);
        await this.logUsage(tenantId, existing.id, 'create_replay', latencyMs);
        return { record: mapRow(existing), replayed: true, latencyMs };
      }
    }

    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    const standaloneIndependent = input.standaloneIndependent ?? true;
    const { normalizedRepos } = verifyStandaloneIndependence(input.participatingRepos, standaloneIndependent);
    const status: IntegrationStatus = 'integrated';
    const auditChecksum = await sha256Hex(
      JSON.stringify({
        id,
        tenantId,
        platformCode: input.platformCode,
        sdkVersion: input.sdkVersion,
        participatingRepos: normalizedRepos,
        wiredCapabilities: input.wiredCapabilities,
        standaloneIndependent,
        status,
        version: 1,
      }),
    );
    const integrationHmac = await hmacSha256Hex(this.signingSecret, `${tenantId}:${id}:${auditChecksum}`);

    await this.db
      .prepare(
        `INSERT INTO f40_platform_integration_links (
          id, tenant_id, idempotency_key, platform_code, sdk_version,
          participating_repos_json, wired_capabilities_json, standalone_independent,
          status, audit_checksum, integration_hmac, version, created_at, updated_at, deleted_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, NULL)`,
      )
      .bind(
        id,
        tenantId,
        idempotencyKey ?? null,
        input.platformCode,
        input.sdkVersion,
        JSON.stringify(normalizedRepos),
        JSON.stringify(input.wiredCapabilities),
        standaloneIndependent ? 1 : 0,
        status,
        auditChecksum,
        integrationHmac,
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
        platformCode: input.platformCode,
        sdkVersion: input.sdkVersion,
        participatingRepos: normalizedRepos,
        wiredCapabilities: [...input.wiredCapabilities],
        standaloneIndependent,
        status,
        auditChecksum,
        integrationHmac,
        version: 1,
        createdAt: nowIso,
        updatedAt: nowIso,
        deletedAt: null,
      },
      replayed: false,
      latencyMs,
    };
  }

  async list(tenantId: string, limit = 50): Promise<PlatformIntegrationRecord[]> {
    const safeLimit = Math.max(1, Math.min(limit, 200));
    const res = await this.db
      .prepare(
        `SELECT * FROM f40_platform_integration_links
         WHERE tenant_id = ? AND deleted_at IS NULL
         ORDER BY created_at DESC LIMIT ?`,
      )
      .bind(tenantId, safeLimit)
      .all<PlatformRow>();
    return (res.results ?? []).map(mapRow);
  }

  async getById(tenantId: string, id: string): Promise<PlatformIntegrationRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT * FROM f40_platform_integration_links
         WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL`,
      )
      .bind(tenantId, id)
      .first<PlatformRow>();
    return row ? mapRow(row) : null;
  }

  async update(tenantId: string, id: string, input: UpdatePlatformIntegrationInput): Promise<PlatformIntegrationRecord> {
    const started = Date.now();
    const existing = await this.getById(tenantId, id);
    if (!existing) {
      throw new PlatformIntegrationNotFoundError(`Platform integration ${id} not found.`);
    }
    if (existing.version !== input.expectedVersion) {
      throw new PlatformIntegrationConflictError(
        `Version conflict for platform integration ${id}: expected ${input.expectedVersion}, actual ${existing.version}.`,
      );
    }

    const nextCaps = input.wiredCapabilities ?? existing.wiredCapabilities;
    const nextStatus = input.status ?? existing.status;
    const nextStandalone = input.standaloneIndependent ?? existing.standaloneIndependent;
    const nextVersion = existing.version + 1;
    const nowIso = new Date().toISOString();
    const auditChecksum = await sha256Hex(
      JSON.stringify({
        id,
        tenantId,
        platformCode: existing.platformCode,
        sdkVersion: existing.sdkVersion,
        participatingRepos: existing.participatingRepos,
        wiredCapabilities: nextCaps,
        standaloneIndependent: nextStandalone,
        status: nextStatus,
        version: nextVersion,
      }),
    );
    const integrationHmac = await hmacSha256Hex(this.signingSecret, `${tenantId}:${id}:${auditChecksum}`);

    const res = await this.db
      .prepare(
        `UPDATE f40_platform_integration_links
         SET wired_capabilities_json = ?, standalone_independent = ?, status = ?,
             audit_checksum = ?, integration_hmac = ?, version = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND version = ? AND deleted_at IS NULL`,
      )
      .bind(
        JSON.stringify(nextCaps),
        nextStandalone ? 1 : 0,
        nextStatus,
        auditChecksum,
        integrationHmac,
        nextVersion,
        nowIso,
        tenantId,
        id,
        input.expectedVersion,
      )
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new PlatformIntegrationConflictError(`Concurrent modification detected for platform integration ${id}.`);
    }

    await this.logUsage(tenantId, id, 'update', Date.now() - started);
    return {
      ...existing,
      wiredCapabilities: nextCaps,
      standaloneIndependent: nextStandalone,
      status: nextStatus,
      auditChecksum,
      integrationHmac,
      version: nextVersion,
      updatedAt: nowIso,
    };
  }

  async softDelete(tenantId: string, id: string): Promise<void> {
    const started = Date.now();
    const nowIso = new Date().toISOString();
    const res = await this.db
      .prepare(
        `UPDATE f40_platform_integration_links
         SET status = 'archived', deleted_at = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL`,
      )
      .bind(nowIso, nowIso, tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new PlatformIntegrationNotFoundError(`Platform integration ${id} not found.`);
    }
    await this.logUsage(tenantId, id, 'delete', Date.now() - started);
  }

  async countUsageEvents(tenantId: string): Promise<number> {
    const row = await this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM f40_platform_usage_ledger WHERE tenant_id = ?`)
      .bind(tenantId)
      .first<{ cnt: number }>();
    return Number(row?.cnt ?? 0);
  }
}
