import {
  type CreateOtpExtractionInput,
  type ExtractorMode,
  type OtpExtractionRecord,
  type OtpExtractionStatus,
  type OtpExtractorUsageSummary,
  type UpdateOtpExtractionInput,
} from './structured_otp_magic_link_extractor_schema.ts';

export class OtpExtractionNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'OtpExtractionNotFoundError';
  }
}

export class OtpExtractionConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'OtpExtractionConflictError';
  }
}

interface OtpExtractionRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  mailbox_address: string;
  otp_code: string | null;
  magic_link_url: string | null;
  confidence_bps: number;
  extractor_mode: string;
  ttl_seconds: number;
  expires_at: string;
  status: string;
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

interface UsageRow {
  tenant_id: string;
  total_extractions: number;
  total_otps_found: number;
  updated_at: string;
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

const LABELED_OTP_RE =
  /\b(?:otp|one[- ]time\s+(?:password|code)|verification\s+code|security\s+code|passcode|pin|code)\b[\s:=#-]{0,12}(\d{4,8})\b/i;
const FALLBACK_OTP_RE = /\b(\d{4,8})\b/g;
const HTTPS_URL_RE = /https:\/\/[^\s"'<>()]+/gi;
const MAGIC_LINK_KEYWORD_RE = /(?:token|verify|magic|auth|login|confirm)/i;

function extractOtpAndMagicLink(
  rawText: string,
  extractorMode: ExtractorMode,
): { otpCode: string | null; magicLinkUrl: string | null; confidenceBps: number } {
  let otpCode: string | null = null;
  let otpLabeled = false;

  const labeledMatch = LABELED_OTP_RE.exec(rawText);
  if (labeledMatch?.[1]) {
    otpCode = labeledMatch[1];
    otpLabeled = true;
  } else {
    const candidates = rawText.matchAll(FALLBACK_OTP_RE);
    for (const match of candidates) {
      const value = match[1];
      if (!value) continue;
      if (value.length === 4) {
        const yearNum = Number(value);
        if (yearNum >= 1990 && yearNum <= 2035) {
          continue;
        }
      }
      otpCode = value;
      break;
    }
  }

  let magicLinkUrl: string | null = null;
  const urls = rawText.matchAll(HTTPS_URL_RE);
  for (const match of urls) {
    const cleaned = match[0].replace(/[.,;:!?]+$/, '');
    try {
      const parsed = new URL(cleaned);
      if (
        parsed.protocol === 'https:' &&
        MAGIC_LINK_KEYWORD_RE.test(`${parsed.pathname}${parsed.search}`)
      ) {
        magicLinkUrl = cleaned;
        break;
      }
    } catch {
      // Ignore malformed URLs
    }
  }

  let confidenceBps = 0;
  if (otpCode && magicLinkUrl) {
    confidenceBps = otpLabeled ? 9800 : 9400;
  } else if (otpCode) {
    confidenceBps = otpLabeled ? 9200 : 7200;
  } else if (magicLinkUrl) {
    confidenceBps = 8800;
  }

  if (extractorMode === 'regex_fallback' && confidenceBps > 0) {
    confidenceBps = Math.max(5000, confidenceBps - 300);
  } else if (extractorMode === 'ai_hint' && confidenceBps > 0) {
    confidenceBps = Math.min(10000, confidenceBps + 100);
  }

  return { otpCode, magicLinkUrl, confidenceBps };
}

function mapRow(row: OtpExtractionRow): OtpExtractionRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    mailboxAddress: row.mailbox_address,
    otpCode: row.otp_code,
    magicLinkUrl: row.magic_link_url,
    confidenceBps: Number(row.confidence_bps),
    extractorMode: row.extractor_mode as ExtractorMode,
    ttlSeconds: Number(row.ttl_seconds),
    expiresAt: row.expires_at,
    status: row.status as OtpExtractionStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class OtpExtractorRepository {
  private readonly db: D1Database;
  private readonly now: () => number;

  constructor(db: D1Database, now: () => number = () => Date.now()) {
    this.db = db;
    this.now = now;
  }

  private async incrementUsage(
    tenantId: string,
    otpFound: boolean,
    nowIso: string,
  ): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO prod_r25_f44_usage (tenant_id, total_extractions, total_otps_found, updated_at)
         VALUES (?, 1, ?, ?)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_extractions = total_extractions + 1,
           total_otps_found = total_otps_found + excluded.total_otps_found,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, otpFound ? 1 : 0, nowIso)
      .run();
  }

  async create(
    tenantId: string,
    input: CreateOtpExtractionInput,
  ): Promise<{ record: OtpExtractionRecord; replayed: boolean }> {
    const existing = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f44_otp_extractions
         WHERE tenant_id = ? AND idempotency_key = ?`,
      )
      .bind(tenantId, input.idempotencyKey)
      .first<OtpExtractionRow>();
    if (existing) {
      return { record: mapRow(existing), replayed: true };
    }

    const id = crypto.randomUUID();
    const nowMs = this.now();
    const nowIso = new Date(nowMs).toISOString();
    const expiresAt = new Date(nowMs + input.ttlSeconds * 1000).toISOString();
    const status: OtpExtractionStatus = 'extracted';
    const { otpCode, magicLinkUrl, confidenceBps } = extractOtpAndMagicLink(
      input.rawText,
      input.extractorMode,
    );

    const auditChecksum = await sha256Hex(
      JSON.stringify({
        id,
        tenantId,
        idempotencyKey: input.idempotencyKey,
        mailboxAddress: input.mailboxAddress,
        otpCode,
        magicLinkUrl,
        confidenceBps,
        extractorMode: input.extractorMode,
        ttlSeconds: input.ttlSeconds,
        expiresAt,
        status,
        version: 1,
      }),
    );

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f44_otp_extractions (
          id, tenant_id, idempotency_key, mailbox_address, otp_code, magic_link_url,
          confidence_bps, extractor_mode, ttl_seconds, expires_at, status, version,
          audit_checksum, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)`,
      )
      .bind(
        id,
        tenantId,
        input.idempotencyKey,
        input.mailboxAddress,
        otpCode,
        magicLinkUrl,
        confidenceBps,
        input.extractorMode,
        input.ttlSeconds,
        expiresAt,
        status,
        auditChecksum,
        nowIso,
        nowIso,
      )
      .run();

    await this.incrementUsage(tenantId, otpCode !== null, nowIso);

    return {
      record: {
        id,
        tenantId,
        idempotencyKey: input.idempotencyKey,
        mailboxAddress: input.mailboxAddress,
        otpCode,
        magicLinkUrl,
        confidenceBps,
        extractorMode: input.extractorMode,
        ttlSeconds: input.ttlSeconds,
        expiresAt,
        status,
        version: 1,
        auditChecksum,
        createdAt: nowIso,
        updatedAt: nowIso,
      },
      replayed: false,
    };
  }

  async list(tenantId: string, limit = 50): Promise<OtpExtractionRecord[]> {
    const safeLimit = Math.max(1, Math.min(limit, 200));
    const res = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f44_otp_extractions
         WHERE tenant_id = ?
         ORDER BY updated_at DESC LIMIT ?`,
      )
      .bind(tenantId, safeLimit)
      .all<OtpExtractionRow>();
    return (res.results ?? []).map(mapRow);
  }

  async getById(tenantId: string, id: string): Promise<OtpExtractionRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f44_otp_extractions
         WHERE tenant_id = ? AND id = ?`,
      )
      .bind(tenantId, id)
      .first<OtpExtractionRow>();
    return row ? mapRow(row) : null;
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateOtpExtractionInput,
  ): Promise<OtpExtractionRecord> {
    const existing = await this.getById(tenantId, id);
    if (!existing) {
      throw new OtpExtractionNotFoundError(`OTP extraction ${id} not found.`);
    }
    if (existing.version !== input.expectedVersion) {
      throw new OtpExtractionConflictError(
        `Version conflict for OTP extraction ${id}: expected ${input.expectedVersion}, actual ${existing.version}.`,
      );
    }

    const nextOtpCode = input.otpCode !== undefined ? input.otpCode : existing.otpCode;
    const nextMagicLinkUrl =
      input.magicLinkUrl !== undefined ? input.magicLinkUrl : existing.magicLinkUrl;
    const nextStatus = input.status ?? existing.status;
    const nextVersion = existing.version + 1;
    const nowIso = new Date(this.now()).toISOString();

    const auditChecksum = await sha256Hex(
      JSON.stringify({
        id,
        tenantId,
        idempotencyKey: existing.idempotencyKey,
        mailboxAddress: existing.mailboxAddress,
        otpCode: nextOtpCode,
        magicLinkUrl: nextMagicLinkUrl,
        confidenceBps: existing.confidenceBps,
        extractorMode: existing.extractorMode,
        ttlSeconds: existing.ttlSeconds,
        expiresAt: existing.expiresAt,
        status: nextStatus,
        version: nextVersion,
      }),
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f44_otp_extractions
         SET otp_code = ?, magic_link_url = ?, status = ?, version = ?,
             audit_checksum = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND version = ?`,
      )
      .bind(
        nextOtpCode,
        nextMagicLinkUrl,
        nextStatus,
        nextVersion,
        auditChecksum,
        nowIso,
        tenantId,
        id,
        input.expectedVersion,
      )
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new OtpExtractionConflictError(
        `Concurrent modification detected for OTP extraction ${id}.`,
      );
    }

    return {
      ...existing,
      otpCode: nextOtpCode,
      magicLinkUrl: nextMagicLinkUrl,
      status: nextStatus,
      version: nextVersion,
      auditChecksum,
      updatedAt: nowIso,
    };
  }

  async delete(tenantId: string, id: string): Promise<void> {
    const res = await this.db
      .prepare(`DELETE FROM prod_r25_f44_otp_extractions WHERE tenant_id = ? AND id = ?`)
      .bind(tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new OtpExtractionNotFoundError(`OTP extraction ${id} not found.`);
    }
  }

  async getUsage(tenantId: string): Promise<OtpExtractorUsageSummary> {
    const row = await this.db
      .prepare(`SELECT * FROM prod_r25_f44_usage WHERE tenant_id = ?`)
      .bind(tenantId)
      .first<UsageRow>();
    if (!row) {
      return {
        tenantId,
        totalExtractions: 0,
        totalOtpsFound: 0,
        updatedAt: null,
      };
    }
    return {
      tenantId: row.tenant_id,
      totalExtractions: Number(row.total_extractions),
      totalOtpsFound: Number(row.total_otps_found),
      updatedAt: row.updated_at,
    };
  }
}
