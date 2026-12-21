import {
  type CreateReportScheduleInput,
  type ReportScheduleRecord,
  type ReportScheduleStatus,
  type UpdateReportScheduleInput,
} from './r37_embedded_analytics_executive_dashboards_schema.ts';

export class ReportScheduleConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ReportScheduleConflictError';
  }
}

export class ReportScheduleNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ReportScheduleNotFoundError';
  }
}

export interface EmbedJwtPayload {
  jti: string;
  iat: number;
  exp: number;
  tenant_id: string;
  dashboard_slug: string;
  filters: string[];
}

export interface MintedEmbedToken {
  token: string;
  jti: string;
  expiresAt: string;
  tokenSha256: string;
}

export type VerifyEmbedJwtResult =
  | { valid: true; payload: EmbedJwtPayload }
  | { valid: false; reason: string };

interface ReportScheduleRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  dashboard_slug: string;
  schedule_cron: string;
  embed_ttl_seconds: number;
  allowed_filters_json: string;
  last_embed_token_jti: string;
  last_embed_token_sha256: string;
  render_p95_ms: number;
  status: string;
  audit_checksum: string;
  schedule_hmac: string;
  version: number;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

interface CountRow {
  cnt: number;
}

const SELECT_COLS = [
  'id',
  'tenant_id',
  'idempotency_key',
  'dashboard_slug',
  'schedule_cron',
  'embed_ttl_seconds',
  'allowed_filters_json',
  'last_embed_token_jti',
  'last_embed_token_sha256',
  'render_p95_ms',
  'status',
  'audit_checksum',
  'schedule_hmac',
  'version',
  'created_at',
  'updated_at',
  'deleted_at',
].join(', ');

function toHex(buf: ArrayBuffer): string {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function base64UrlEncodeBytes(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64UrlEncodeString(input: string): string {
  return base64UrlEncodeBytes(new TextEncoder().encode(input));
}

function base64UrlDecodeString(input: string): string {
  const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (normalized.length % 4)) % 4;
  const binary = atob(normalized + '='.repeat(padLen));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder().decode(bytes);
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
  return toHex(digest);
}

async function importHmacKey(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
}

async function hmacSha256Hex(secret: string, payload: string): Promise<string> {
  const key = await importHmacKey(secret);
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload));
  return toHex(sig);
}

async function hmacSha256Base64Url(secret: string, payload: string): Promise<string> {
  const key = await importHmacKey(secret);
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload));
  return base64UrlEncodeBytes(new Uint8Array(sig));
}

function parseAllowedFiltersJson(jsonStr: string): string[] {
  try {
    const parsed: unknown = JSON.parse(jsonStr);
    if (Array.isArray(parsed) && parsed.every((item) => typeof item === 'string')) {
      return parsed;
    }
    return [];
  } catch {
    return [];
  }
}

function mapRow(row: ReportScheduleRow): ReportScheduleRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    dashboardSlug: row.dashboard_slug,
    scheduleCron: row.schedule_cron,
    embedTtlSeconds: row.embed_ttl_seconds,
    allowedFilters: parseAllowedFiltersJson(row.allowed_filters_json),
    lastEmbedTokenJti: row.last_embed_token_jti,
    lastEmbedTokenSha256: row.last_embed_token_sha256,
    renderP95Ms: row.render_p95_ms,
    status: row.status as ReportScheduleStatus,
    auditChecksum: row.audit_checksum,
    scheduleHmac: row.schedule_hmac,
    version: row.version,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

export async function mintShortLivedEmbedJwt(params: {
  tenantId: string;
  dashboardSlug: string;
  allowedFilters: string[];
  ttlSeconds: number;
  signingSecret: string;
  nowSeconds?: number;
}): Promise<MintedEmbedToken> {
  if (!params.signingSecret || params.signingSecret.trim().length === 0) {
    throw new Error('signingSecret is required.');
  }
  const safeTtl = Math.trunc(params.ttlSeconds);
  if (safeTtl < 30 || safeTtl > 3600) {
    throw new Error('ttlSeconds must be between 30 and 3600.');
  }

  const iat = params.nowSeconds ?? Math.floor(Date.now() / 1000);
  const exp = iat + safeTtl;
  const jti = crypto.randomUUID();

  const header = { alg: 'HS256', typ: 'JWT' };
  const payload: EmbedJwtPayload = {
    jti,
    iat,
    exp,
    tenant_id: params.tenantId,
    dashboard_slug: params.dashboardSlug,
    filters: [...params.allowedFilters],
  };

  const signingInput = `${base64UrlEncodeString(JSON.stringify(header))}.${base64UrlEncodeString(JSON.stringify(payload))}`;
  const signature = await hmacSha256Base64Url(params.signingSecret, signingInput);
  const token = `${signingInput}.${signature}`;
  const tokenSha256 = await sha256Hex(token);

  return {
    token,
    jti,
    expiresAt: new Date(exp * 1000).toISOString(),
    tokenSha256,
  };
}

export async function verifyShortLivedEmbedJwt(
  token: string,
  signingSecret: string,
  nowSeconds?: number,
): Promise<VerifyEmbedJwtResult> {
  if (!token || typeof token !== 'string') {
    return { valid: false, reason: 'Token must be a non-empty string.' };
  }
  if (!signingSecret || signingSecret.trim().length === 0) {
    return { valid: false, reason: 'signingSecret is required.' };
  }

  const parts = token.split('.');
  if (parts.length !== 3) {
    return { valid: false, reason: 'Malformed JWT structure.' };
  }
  const [encodedHeader, encodedPayload, encodedSig] = parts;
  if (!encodedHeader || !encodedPayload || !encodedSig) {
    return { valid: false, reason: 'JWT contains empty segments.' };
  }

  const signingInput = `${encodedHeader}.${encodedPayload}`;
  const expectedSig = await hmacSha256Base64Url(signingSecret, signingInput);
  if (!constantTimeEqual(encodedSig, expectedSig)) {
    return { valid: false, reason: 'Invalid JWT HMAC-SHA256 signature.' };
  }

  let header: unknown;
  let payload: unknown;
  try {
    header = JSON.parse(base64UrlDecodeString(encodedHeader));
    payload = JSON.parse(base64UrlDecodeString(encodedPayload));
  } catch {
    return { valid: false, reason: 'JWT header or payload is not valid base64url JSON.' };
  }

  if (!header || typeof header !== 'object' || Array.isArray(header)) {
    return { valid: false, reason: 'Invalid JWT header object.' };
  }
  const headerObj = header as Record<string, unknown>;
  if (headerObj.alg !== 'HS256' || headerObj.typ !== 'JWT') {
    return { valid: false, reason: 'Unsupported JWT algorithm or type.' };
  }

  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
    return { valid: false, reason: 'Invalid JWT payload object.' };
  }
  const p = payload as Record<string, unknown>;
  if (
    typeof p.jti !== 'string' ||
    p.jti.length === 0 ||
    typeof p.iat !== 'number' ||
    !Number.isFinite(p.iat) ||
    typeof p.exp !== 'number' ||
    !Number.isFinite(p.exp) ||
    typeof p.tenant_id !== 'string' ||
    p.tenant_id.length === 0 ||
    typeof p.dashboard_slug !== 'string' ||
    p.dashboard_slug.length === 0 ||
    !Array.isArray(p.filters) ||
    !p.filters.every((f) => typeof f === 'string')
  ) {
    return { valid: false, reason: 'JWT payload is missing required claims.' };
  }

  const nowSec = nowSeconds ?? Math.floor(Date.now() / 1000);
  if (nowSec >= p.exp) {
    return { valid: false, reason: 'Embed JWT has expired.' };
  }

  return {
    valid: true,
    payload: {
      jti: p.jti,
      iat: p.iat,
      exp: p.exp,
      tenant_id: p.tenant_id,
      dashboard_slug: p.dashboard_slug,
      filters: p.filters,
    },
  };
}

export class ReportScheduleRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    if (!signingSecret || signingSecret.trim().length === 0) {
      throw new Error('signingSecret is required.');
    }
    this.db = db;
    this.signingSecret = signingSecret;
  }

  private ledgerForChange(
    tenantId: string,
    scheduleId: string,
    action: string,
    latencyMs: number,
    createdAt: string,
  ): D1PreparedStatement {
    return this.db
      .prepare(
        `INSERT INTO f23_bi_usage_ledger (id, tenant_id, schedule_id, action, latency_ms, created_at)
         SELECT ?, ?, ?, ?, ?, ? WHERE changes() = 1`,
      )
      .bind(crypto.randomUUID(), tenantId, scheduleId, action, latencyMs, createdAt);
  }

  private async computeIntegrity(
    tenantId: string,
    id: string,
    version: number,
    canonicalPayload: Record<string, unknown>,
  ): Promise<{ auditChecksum: string; scheduleHmac: string }> {
    const canonical = JSON.stringify(canonicalPayload);
    const [auditChecksum, scheduleHmac] = await Promise.all([
      sha256Hex(canonical),
      hmacSha256Hex(this.signingSecret, `${tenantId}:${id}:${version}:${canonical}`),
    ]);
    return { auditChecksum, scheduleHmac };
  }

  async create(
    tenantId: string,
    input: CreateReportScheduleInput,
    idempotencyKey?: string,
  ): Promise<{ record: ReportScheduleRecord; embedToken: MintedEmbedToken | null; deduplicated: boolean }> {
    const startedAt = Date.now();
    const normKey = idempotencyKey && idempotencyKey.trim().length > 0 ? idempotencyKey.trim() : null;

    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    const renderP95Ms = input.renderP95Ms ?? 110.0;
    const allowedFilters = [...input.allowedFilters];
    const allowedFiltersJson = JSON.stringify(allowedFilters);

    const embedToken = await mintShortLivedEmbedJwt({
      tenantId,
      dashboardSlug: input.dashboardSlug,
      allowedFilters,
      ttlSeconds: input.embedTtlSeconds,
      signingSecret: this.signingSecret,
    });

    const { auditChecksum, scheduleHmac } = await this.computeIntegrity(tenantId, id, 1, {
      id,
      tenantId,
      dashboardSlug: input.dashboardSlug,
      scheduleCron: input.scheduleCron,
      embedTtlSeconds: input.embedTtlSeconds,
      allowedFilters,
      lastEmbedTokenJti: embedToken.jti,
      lastEmbedTokenSha256: embedToken.tokenSha256,
      renderP95Ms,
      status: 'active',
      version: 1,
    });

    const insert = this.db
      .prepare(
        `INSERT INTO f23_report_schedules (${SELECT_COLS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)
         ON CONFLICT (tenant_id, idempotency_key) WHERE idempotency_key IS NOT NULL DO NOTHING`,
      )
      .bind(
        id,
        tenantId,
        normKey,
        input.dashboardSlug,
        input.scheduleCron,
        input.embedTtlSeconds,
        allowedFiltersJson,
        embedToken.jti,
        embedToken.tokenSha256,
        renderP95Ms,
        'active',
        auditChecksum,
        scheduleHmac,
        1,
        nowIso,
        nowIso,
      );
    const [result] = await this.db.batch([
      insert,
      this.ledgerForChange(tenantId, id, 'create', Math.max(0, Date.now() - startedAt), nowIso),
    ]);
    if (result.meta.changes === 0) {
      const existing = await this.db
        .prepare(
          `SELECT ${SELECT_COLS} FROM f23_report_schedules WHERE tenant_id = ? AND idempotency_key = ? LIMIT 1`,
        )
        .bind(tenantId, normKey)
        .first<ReportScheduleRow>();
      if (
        !existing || existing.deleted_at !== null || existing.version !== 1 ||
        existing.dashboard_slug !== input.dashboardSlug || existing.schedule_cron !== input.scheduleCron ||
        existing.embed_ttl_seconds !== input.embedTtlSeconds || existing.allowed_filters_json !== allowedFiltersJson ||
        existing.render_p95_ms !== renderP95Ms
      ) {
        throw new ReportScheduleConflictError('Idempotency key already used for a different or superseded schedule.');
      }
      return { record: mapRow(existing), embedToken: null, deduplicated: true };
    }

    return {
      record: {
        id,
        tenantId,
        idempotencyKey: normKey,
        dashboardSlug: input.dashboardSlug,
        scheduleCron: input.scheduleCron,
        embedTtlSeconds: input.embedTtlSeconds,
        allowedFilters,
        lastEmbedTokenJti: embedToken.jti,
        lastEmbedTokenSha256: embedToken.tokenSha256,
        renderP95Ms,
        status: 'active',
        auditChecksum,
        scheduleHmac,
        version: 1,
        createdAt: nowIso,
        updatedAt: nowIso,
        deletedAt: null,
      },
      embedToken,
      deduplicated: false,
    };
  }

  async list(tenantId: string, limit = 50): Promise<ReportScheduleRecord[]> {
    const safeLimit = Math.max(1, Math.min(200, Math.trunc(limit)));
    const res = await this.db
      .prepare(
        `SELECT ${SELECT_COLS} FROM f23_report_schedules WHERE tenant_id = ? AND deleted_at IS NULL ORDER BY created_at DESC LIMIT ?`,
      )
      .bind(tenantId, safeLimit)
      .all<ReportScheduleRow>();
    return (res.results ?? []).map(mapRow);
  }

  async getById(tenantId: string, id: string): Promise<ReportScheduleRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT ${SELECT_COLS} FROM f23_report_schedules WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL LIMIT 1`,
      )
      .bind(tenantId, id)
      .first<ReportScheduleRow>();
    return row ? mapRow(row) : null;
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateReportScheduleInput,
  ): Promise<ReportScheduleRecord> {
    const startedAt = Date.now();
    const existing = await this.getById(tenantId, id);
    if (!existing) {
      throw new ReportScheduleNotFoundError(`Report schedule '${id}' not found.`);
    }
    if (existing.version !== input.expectedVersion) {
      throw new ReportScheduleConflictError(
        `Version conflict for '${id}': expected ${input.expectedVersion}, actual ${existing.version}.`,
      );
    }

    const nextCron = input.scheduleCron ?? existing.scheduleCron;
    const nextTtl = input.embedTtlSeconds ?? existing.embedTtlSeconds;
    const nextFilters = input.allowedFilters ? [...input.allowedFilters] : existing.allowedFilters;
    const nextFiltersJson = JSON.stringify(nextFilters);
    const nextRenderP95Ms = input.renderP95Ms ?? existing.renderP95Ms;
    const nextStatus = input.status ?? existing.status;
    const nextVersion = existing.version + 1;
    const nowIso = new Date().toISOString();

    const { auditChecksum, scheduleHmac } = await this.computeIntegrity(tenantId, id, nextVersion, {
      id,
      tenantId,
      dashboardSlug: existing.dashboardSlug,
      scheduleCron: nextCron,
      embedTtlSeconds: nextTtl,
      allowedFilters: nextFilters,
      lastEmbedTokenJti: existing.lastEmbedTokenJti,
      lastEmbedTokenSha256: existing.lastEmbedTokenSha256,
      renderP95Ms: nextRenderP95Ms,
      status: nextStatus,
      version: nextVersion,
    });

    const mutation = this.db
      .prepare(
        `UPDATE f23_report_schedules
         SET schedule_cron = ?, embed_ttl_seconds = ?, allowed_filters_json = ?,
             render_p95_ms = ?, status = ?, audit_checksum = ?, schedule_hmac = ?,
             version = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND version = ? AND deleted_at IS NULL`,
      )
      .bind(
        nextCron,
        nextTtl,
        nextFiltersJson,
        nextRenderP95Ms,
        nextStatus,
        auditChecksum,
        scheduleHmac,
        nextVersion,
        nowIso,
        tenantId,
        id,
        input.expectedVersion,
      );
    const [res] = await this.db.batch([
      mutation,
      this.ledgerForChange(tenantId, id, 'update', Math.max(0, Date.now() - startedAt), nowIso),
    ]);

    if (res.meta.changes === 0) {
      throw new ReportScheduleConflictError(`Concurrent modification detected for '${id}'.`);
    }


    return {
      ...existing,
      scheduleCron: nextCron,
      embedTtlSeconds: nextTtl,
      allowedFilters: nextFilters,
      renderP95Ms: nextRenderP95Ms,
      status: nextStatus,
      auditChecksum,
      scheduleHmac,
      version: nextVersion,
      updatedAt: nowIso,
    };
  }

  async mintToken(
    tenantId: string,
    id: string,
    ttlSeconds?: number,
  ): Promise<{ record: ReportScheduleRecord; embedToken: MintedEmbedToken }> {
    const startedAt = Date.now();
    const existing = await this.getById(tenantId, id);
    if (!existing) {
      throw new ReportScheduleNotFoundError(`Report schedule '${id}' not found.`);
    }

    const effectiveTtl = ttlSeconds ?? existing.embedTtlSeconds;
    const embedToken = await mintShortLivedEmbedJwt({
      tenantId,
      dashboardSlug: existing.dashboardSlug,
      allowedFilters: existing.allowedFilters,
      ttlSeconds: effectiveTtl,
      signingSecret: this.signingSecret,
    });

    const nextVersion = existing.version + 1;
    const nowIso = new Date().toISOString();
    const { auditChecksum, scheduleHmac } = await this.computeIntegrity(tenantId, id, nextVersion, {
      id,
      tenantId,
      dashboardSlug: existing.dashboardSlug,
      scheduleCron: existing.scheduleCron,
      embedTtlSeconds: existing.embedTtlSeconds,
      allowedFilters: existing.allowedFilters,
      lastEmbedTokenJti: embedToken.jti,
      lastEmbedTokenSha256: embedToken.tokenSha256,
      renderP95Ms: existing.renderP95Ms,
      status: existing.status,
      version: nextVersion,
    });

    const mutation = this.db
      .prepare(
        `UPDATE f23_report_schedules
         SET last_embed_token_jti = ?, last_embed_token_sha256 = ?,
             audit_checksum = ?, schedule_hmac = ?, version = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND version = ? AND deleted_at IS NULL`,
      )
      .bind(
        embedToken.jti,
        embedToken.tokenSha256,
        auditChecksum,
        scheduleHmac,
        nextVersion,
        nowIso,
        tenantId,
        id,
        existing.version,
      );
    const [res] = await this.db.batch([
      mutation,
      this.ledgerForChange(tenantId, id, 'mint_token', Math.max(0, Date.now() - startedAt), nowIso),
    ]);

    if (res.meta.changes === 0) {
      throw new ReportScheduleConflictError(`Concurrent modification detected while minting token for '${id}'.`);
    }


    return {
      record: {
        ...existing,
        lastEmbedTokenJti: embedToken.jti,
        lastEmbedTokenSha256: embedToken.tokenSha256,
        auditChecksum,
        scheduleHmac,
        version: nextVersion,
        updatedAt: nowIso,
      },
      embedToken,
    };
  }

  async softDelete(tenantId: string, id: string): Promise<void> {
    const startedAt = Date.now();
    const nowIso = new Date().toISOString();
    const mutation = this.db
      .prepare(
        'UPDATE f23_report_schedules SET deleted_at = ?, updated_at = ? WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL',
      )
      .bind(nowIso, nowIso, tenantId, id);
    const [res] = await this.db.batch([
      mutation,
      this.ledgerForChange(tenantId, id, 'delete', Math.max(0, Date.now() - startedAt), nowIso),
    ]);
    if (res.meta.changes === 0) {
      throw new ReportScheduleNotFoundError(`Report schedule '${id}' not found.`);
    }
  }

  async countUsageEvents(tenantId: string): Promise<number> {
    const row = await this.db
      .prepare('SELECT COUNT(*) AS cnt FROM f23_bi_usage_ledger WHERE tenant_id = ?')
      .bind(tenantId)
      .first<CountRow>();
    return Number(row?.cnt ?? 0);
  }
}
