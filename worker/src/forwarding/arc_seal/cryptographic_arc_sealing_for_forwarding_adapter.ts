import {
  type ArcChainValidation,
  type ArcSealRecord,
  type ArcSealStatus,
  type ArcSealUsageSummary,
  type ArcUpstreamAuthStatus,
  type CreateArcSealInput,
  type UpdateArcSealInput,
} from './cryptographic_arc_sealing_for_forwarding_schema.ts';

export class ArcSealNotFoundError extends Error {
  constructor(id: string) {
    super(`ARC seal record not found: ${id}`);
    this.name = 'ArcSealNotFoundError';
  }
}

export class ArcSealConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ArcSealConflictError';
  }
}

interface ArcSealRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  message_id: string;
  arc_domain: string;
  selector: string;
  instance_index: number;
  chain_validation: string;
  upstream_auth_status: string;
  arc_seal_signature: string;
  arc_message_signature: string;
  status: string;
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

async function sha256Hex(payload: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(payload));
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function hmacSha256Hex(secret: string, payload: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload));
  return Array.from(new Uint8Array(sig)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

function rowToRecord(row: ArcSealRow): ArcSealRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    messageId: row.message_id,
    arcDomain: row.arc_domain,
    selector: row.selector,
    instanceIndex: Number(row.instance_index),
    chainValidation: row.chain_validation as ArcChainValidation,
    upstreamAuthStatus: row.upstream_auth_status as ArcUpstreamAuthStatus,
    arcSealSignature: row.arc_seal_signature,
    arcMessageSignature: row.arc_message_signature,
    status: row.status as ArcSealStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class ArcSealRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    this.db = db;
    this.signingSecret = signingSecret;
  }

  async create(tenantId: string, input: CreateArcSealInput): Promise<{ record: ArcSealRecord; idempotentReplay: boolean }> {
    const existing = await this.db
      .prepare('SELECT * FROM prod_r25_f71_arc_seals WHERE tenant_id = ? AND idempotency_key = ? LIMIT 1')
      .bind(tenantId, input.idempotencyKey)
      .first<ArcSealRow>();
    if (existing) {
      return { record: rowToRecord(existing), idempotentReplay: true };
    }

    const now = new Date().toISOString();
    const id = `arc_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
    const selector = input.selector ?? 'arc1';
    const instanceIndex = input.instanceIndex ?? 1;
    const upstreamAuthStatus = input.upstreamAuthStatus ?? 'pass';
    const chainValidation: ArcChainValidation =
      upstreamAuthStatus === 'fail' ? 'fail' : (input.chainValidation ?? 'none');
    const status: ArcSealStatus = upstreamAuthStatus === 'fail' ? 'upstream_failed' : 'sealed';

    const secret = input.signingSecret || this.signingSecret;
    const canonical = `i=${instanceIndex};a=hmac-sha256;d=${input.arcDomain};s=${selector};cv=${chainValidation};m=${input.messageId}`;
    const arcMessageSignature = await hmacSha256Hex(secret, `${canonical}|bh=${input.headersDigest ?? 'empty'}`);
    const arcSealSignature = await hmacSha256Hex(secret, `${canonical}|ams=${arcMessageSignature}`);
    const auditChecksum = await sha256Hex(`${tenantId}|${id}|${arcSealSignature}|1`);

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f71_arc_seals (
          id, tenant_id, idempotency_key, message_id, arc_domain, selector,
          instance_index, chain_validation, upstream_auth_status, arc_seal_signature,
          arc_message_signature, status, version, audit_checksum, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)`
      )
      .bind(
        id, tenantId, input.idempotencyKey, input.messageId, input.arcDomain, selector,
        instanceIndex, chainValidation, upstreamAuthStatus, arcSealSignature,
        arcMessageSignature, status, auditChecksum, now, now
      )
      .run();

    const failInc = upstreamAuthStatus === 'fail' ? 1 : 0;
    await this.db
      .prepare(
        `INSERT INTO prod_r25_f71_usage (tenant_id, total_seals_issued, total_upstream_failures_logged, updated_at)
         VALUES (?, 1, ?, ?)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_seals_issued = total_seals_issued + 1,
           total_upstream_failures_logged = total_upstream_failures_logged + excluded.total_upstream_failures_logged,
           updated_at = excluded.updated_at`
      )
      .bind(tenantId, failInc, now)
      .run();

    const created = await this.getById(tenantId, id);
    if (!created) throw new ArcSealNotFoundError(id);
    return { record: created, idempotentReplay: false };
  }

  async list(tenantId: string, limit = 50): Promise<ArcSealRecord[]> {
    const res = await this.db
      .prepare('SELECT * FROM prod_r25_f71_arc_seals WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?')
      .bind(tenantId, Math.max(1, Math.min(200, limit)))
      .all<ArcSealRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<ArcSealRecord | null> {
    const row = await this.db
      .prepare('SELECT * FROM prod_r25_f71_arc_seals WHERE tenant_id = ? AND id = ? LIMIT 1')
      .bind(tenantId, id)
      .first<ArcSealRow>();
    return row ? rowToRecord(row) : null;
  }

  async update(tenantId: string, id: string, input: UpdateArcSealInput): Promise<ArcSealRecord> {
    const current = await this.getById(tenantId, id);
    if (!current) throw new ArcSealNotFoundError(id);
    if (current.version !== input.expectedVersion) {
      throw new ArcSealConflictError(`Version conflict: expected ${input.expectedVersion}, actual ${current.version}`);
    }
    const nextVersion = current.version + 1;
    const nextStatus = input.status ?? current.status;
    const nextCv = input.chainValidation ?? current.chainValidation;
    const now = new Date().toISOString();
    const auditChecksum = await sha256Hex(`${tenantId}|${id}|${nextStatus}|${nextCv}|${nextVersion}`);

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f71_arc_seals
         SET status = ?, chain_validation = ?, version = ?, audit_checksum = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND version = ?`
      )
      .bind(nextStatus, nextCv, nextVersion, auditChecksum, now, tenantId, id, input.expectedVersion)
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new ArcSealConflictError('Concurrent modification detected');
    }
    const updated = await this.getById(tenantId, id);
    if (!updated) throw new ArcSealNotFoundError(id);
    return updated;
  }

  async delete(tenantId: string, id: string): Promise<boolean> {
    const res = await this.db
      .prepare('DELETE FROM prod_r25_f71_arc_seals WHERE tenant_id = ? AND id = ?')
      .bind(tenantId, id)
      .run();
    return (res.meta?.changes ?? 0) > 0;
  }

  async getUsage(tenantId: string): Promise<ArcSealUsageSummary> {
    const row = await this.db
      .prepare('SELECT * FROM prod_r25_f71_usage WHERE tenant_id = ? LIMIT 1')
      .bind(tenantId)
      .first<{ tenant_id: string; total_seals_issued: number; total_upstream_failures_logged: number; updated_at: string }>();
    if (!row) {
      return { tenantId, totalSealsIssued: 0, totalUpstreamFailuresLogged: 0, updatedAt: new Date(0).toISOString() };
    }
    return {
      tenantId: row.tenant_id,
      totalSealsIssued: Number(row.total_seals_issued),
      totalUpstreamFailuresLogged: Number(row.total_upstream_failures_logged),
      updatedAt: row.updated_at,
    };
  }
}
