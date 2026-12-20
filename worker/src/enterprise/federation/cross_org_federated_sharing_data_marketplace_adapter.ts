import {
  negotiateCapabilities,
  type CreateFederationLinkInput,
  type FederationCapability,
  type FederationLinkRecord,
  type FederationStatus,
  type UpdateFederationLinkInput,
} from './cross_org_federated_sharing_data_marketplace_schema.ts';

export class FederationLinkConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'FederationLinkConflictError';
  }
}

export class FederationLinkNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'FederationLinkNotFoundError';
  }
}

interface FederationLinkRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  partner_org_id: string;
  partner_domain: string;
  requested_capabilities_json: string;
  negotiated_capabilities_json: string;
  handshake_ms: number;
  status: string;
  audit_checksum: string;
  federation_hmac: string;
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

function mapRow(row: FederationLinkRow): FederationLinkRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    partnerOrgId: row.partner_org_id,
    partnerDomain: row.partner_domain,
    requestedCapabilities: JSON.parse(row.requested_capabilities_json) as FederationCapability[],
    negotiatedCapabilities: JSON.parse(row.negotiated_capabilities_json) as FederationCapability[],
    handshakeMs: Number(row.handshake_ms),
    status: row.status as FederationStatus,
    auditChecksum: row.audit_checksum,
    federationHmac: row.federation_hmac,
    version: Number(row.version),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

export class FederationLinkRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    this.db = db;
    this.signingSecret = signingSecret;
  }

  private async logUsage(
    tenantId: string,
    resourceId: string,
    eventType: string,
    latencyMs: number,
  ): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO f37_federation_usage_ledger (id, tenant_id, resource_id, event_type, latency_ms, created_at)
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
    input: CreateFederationLinkInput,
    idempotencyKey?: string,
  ): Promise<{ record: FederationLinkRecord; replayed: boolean; latencyMs: number }> {
    const started = Date.now();
    if (idempotencyKey) {
      const existing = await this.db
        .prepare(
          `SELECT * FROM f37_ecosystem_federation_links
           WHERE tenant_id = ? AND idempotency_key = ? AND deleted_at IS NULL`,
        )
        .bind(tenantId, idempotencyKey)
        .first<FederationLinkRow>();
      if (existing) {
        const latencyMs = Math.max(0, Date.now() - started);
        await this.logUsage(tenantId, existing.id, 'create_replay', latencyMs);
        return { record: mapRow(existing), replayed: true, latencyMs };
      }
    }

    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    const requestedCapabilities = Array.from(new Set(input.requestedCapabilities)).sort();
    const negotiatedCapabilities = negotiateCapabilities(requestedCapabilities);
    const handshakeMs = Math.max(0, Date.now() - started);
    const status: FederationStatus = 'active';
    const auditChecksum = await sha256Hex(
      JSON.stringify({
        id,
        tenantId,
        partnerOrgId: input.partnerOrgId,
        partnerDomain: input.partnerDomain,
        requestedCapabilities,
        negotiatedCapabilities,
        handshakeMs,
        status,
        version: 1,
      }),
    );
    const federationHmac = await hmacSha256Hex(this.signingSecret, `${tenantId}:${id}:${auditChecksum}`);

    await this.db
      .prepare(
        `INSERT INTO f37_ecosystem_federation_links (
          id, tenant_id, idempotency_key, partner_org_id, partner_domain,
          requested_capabilities_json, negotiated_capabilities_json, handshake_ms,
          status, audit_checksum, federation_hmac, version, created_at, updated_at, deleted_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, NULL)`,
      )
      .bind(
        id,
        tenantId,
        idempotencyKey ?? null,
        input.partnerOrgId,
        input.partnerDomain,
        JSON.stringify(requestedCapabilities),
        JSON.stringify(negotiatedCapabilities),
        handshakeMs,
        status,
        auditChecksum,
        federationHmac,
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
        partnerOrgId: input.partnerOrgId,
        partnerDomain: input.partnerDomain,
        requestedCapabilities,
        negotiatedCapabilities,
        handshakeMs,
        status,
        auditChecksum,
        federationHmac,
        version: 1,
        createdAt: nowIso,
        updatedAt: nowIso,
        deletedAt: null,
      },
      replayed: false,
      latencyMs,
    };
  }

  async list(tenantId: string, limit = 50): Promise<FederationLinkRecord[]> {
    const safeLimit = Math.max(1, Math.min(limit, 200));
    const res = await this.db
      .prepare(
        `SELECT * FROM f37_ecosystem_federation_links
         WHERE tenant_id = ? AND deleted_at IS NULL
         ORDER BY created_at DESC LIMIT ?`,
      )
      .bind(tenantId, safeLimit)
      .all<FederationLinkRow>();
    return (res.results ?? []).map(mapRow);
  }

  async getById(tenantId: string, id: string): Promise<FederationLinkRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT * FROM f37_ecosystem_federation_links
         WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL`,
      )
      .bind(tenantId, id)
      .first<FederationLinkRow>();
    return row ? mapRow(row) : null;
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateFederationLinkInput,
  ): Promise<FederationLinkRecord> {
    const started = Date.now();
    const existing = await this.getById(tenantId, id);
    if (!existing) {
      throw new FederationLinkNotFoundError(`Federation link ${id} not found.`);
    }
    if (existing.version !== input.expectedVersion) {
      throw new FederationLinkConflictError(
        `Version conflict for federation link ${id}: expected ${input.expectedVersion}, actual ${existing.version}.`,
      );
    }

    const nextRequested =
      input.requestedCapabilities !== undefined
        ? Array.from(new Set(input.requestedCapabilities)).sort()
        : existing.requestedCapabilities;
    const nextNegotiated =
      input.requestedCapabilities !== undefined
        ? negotiateCapabilities(nextRequested)
        : existing.negotiatedCapabilities;
    const nextStatus = input.status ?? existing.status;
    const nextVersion = existing.version + 1;
    const nowIso = new Date().toISOString();
    const auditChecksum = await sha256Hex(
      JSON.stringify({
        id,
        tenantId,
        partnerOrgId: existing.partnerOrgId,
        partnerDomain: existing.partnerDomain,
        requestedCapabilities: nextRequested,
        negotiatedCapabilities: nextNegotiated,
        handshakeMs: existing.handshakeMs,
        status: nextStatus,
        version: nextVersion,
      }),
    );
    const federationHmac = await hmacSha256Hex(this.signingSecret, `${tenantId}:${id}:${auditChecksum}`);

    const res = await this.db
      .prepare(
        `UPDATE f37_ecosystem_federation_links
         SET requested_capabilities_json = ?, negotiated_capabilities_json = ?, status = ?,
             audit_checksum = ?, federation_hmac = ?, version = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND version = ? AND deleted_at IS NULL`,
      )
      .bind(
        JSON.stringify(nextRequested),
        JSON.stringify(nextNegotiated),
        nextStatus,
        auditChecksum,
        federationHmac,
        nextVersion,
        nowIso,
        tenantId,
        id,
        input.expectedVersion,
      )
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new FederationLinkConflictError(`Concurrent modification detected for federation link ${id}.`);
    }

    await this.logUsage(tenantId, id, 'update', Date.now() - started);
    return {
      ...existing,
      requestedCapabilities: nextRequested,
      negotiatedCapabilities: nextNegotiated,
      status: nextStatus,
      auditChecksum,
      federationHmac,
      version: nextVersion,
      updatedAt: nowIso,
    };
  }

  async softDelete(tenantId: string, id: string): Promise<void> {
    const started = Date.now();
    const nowIso = new Date().toISOString();
    const res = await this.db
      .prepare(
        `UPDATE f37_ecosystem_federation_links
         SET status = 'archived', deleted_at = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL`,
      )
      .bind(nowIso, nowIso, tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new FederationLinkNotFoundError(`Federation link ${id} not found.`);
    }
    await this.logUsage(tenantId, id, 'delete', Date.now() - started);
  }

  async countUsageEvents(tenantId: string): Promise<number> {
    const row = await this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM f37_federation_usage_ledger WHERE tenant_id = ?`)
      .bind(tenantId)
      .first<{ cnt: number }>();
    return Number(row?.cnt ?? 0);
  }
}
