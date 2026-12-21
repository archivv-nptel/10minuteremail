/**
 * Feature R25-F03: R38 Structured OTP/Invoice Extraction
 * Layer 1 & 2: Deterministic invoice extraction, WebCrypto HMAC-SHA256 audit seals,
 * SHA-256 payload digests, Lamport clock ordering, D1 persistence, and per-tenant degraded isolation.
 */
import {
  constantTimeEqualStrings,
  sha256Hex,
} from '../../auth/prod_auth_guard.ts';
import type {
  CreateExtractionRequest,
  ExtractionRecord,
  ExtractionStorageMode,
  UpdateExtractionRequest,
} from './r38_otp_invoice_extraction_schema.ts';

export interface ParsedInvoiceResult {
  invoiceNumber: string | null;
  invoiceTotalCents: number | null;
  currency: string | null;
  invoiceConfidence: number;
}

export interface RepositoryCreateResult {
  record: ExtractionRecord;
  idempotentReplay: boolean;
  totalExtractions: number;
  storageMode: ExtractionStorageMode;
  serverLatencyMs: number;
}

export interface RepositoryListResult {
  items: ExtractionRecord[];
  totalExtractions: number;
  storageMode: ExtractionStorageMode;
  serverLatencyMs: number;
}

export type RepositoryUpdateResult =
  | {
      ok: true;
      record: ExtractionRecord;
      totalExtractions: number;
      storageMode: ExtractionStorageMode;
      serverLatencyMs: number;
    }
  | {
      ok: false;
      status: 404;
      code: 'NOT_FOUND';
      message: string;
      serverLatencyMs: number;
    }
  | {
      ok: false;
      status: 409;
      code: 'VERSION_CONFLICT';
      message: string;
      currentVersion: number;
      serverLatencyMs: number;
    };

export type RepositoryDeleteResult =
  | {
      ok: true;
      id: string;
      totalExtractions: number;
      storageMode: ExtractionStorageMode;
      serverLatencyMs: number;
    }
  | {
      ok: false;
      status: 404;
      code: 'NOT_FOUND';
      message: string;
      serverLatencyMs: number;
    };

export interface RepositoryHealthResult {
  status: 'healthy' | 'degraded';
  storageMode: ExtractionStorageMode;
  totalExtractions: number;
  serverLatencyMs: number;
}

export interface OtpInvoiceExtractionRepositoryOptions {
  db?: D1Database;
  auditSecret: string;
  nowIso?: () => string;
}

interface D1ExtractionRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  mailbox_id: string;
  otp_code: string | null;
  invoice_number: string | null;
  invoice_total_cents: number | null;
  currency: string | null;
  lamport_clock: number;
  confidence: number;
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

interface D1UsageRow {
  total_extractions: number;
  updated_at: string;
}

export function hasExtractionAuditSecret(value: unknown): value is string {
  return typeof value === 'string' && value.length >= 32 && value.trim() === value;
}

function requireExtractionAuditSecret(value: unknown): string {
  if (!hasExtractionAuditSecret(value)) throw new Error('R25_F03_AUDIT_SECRET_UNAVAILABLE');
  return value;
}

const CURRENCY_SYMBOL_MAP: Readonly<Record<string, string>> = {
  $: 'USD',
  '€': 'EUR',
  '£': 'GBP',
  '₹': 'INR',
  '¥': 'JPY',
};

const KNOWN_CURRENCIES = new Set([
  'USD',
  'EUR',
  'GBP',
  'INR',
  'CAD',
  'AUD',
  'JPY',
  'CHF',
  'SGD',
]);

const TOTAL_KEYWORDS = [
  'grand total',
  'total due',
  'amount due',
  'invoice total',
  'balance due',
  'total amount',
  'amount paid',
  'total',
  'subtotal',
] as const;

function measureLatencyMs(startMs: number): number {
  const elapsed = Math.max(0, performance.now() - startMs);
  return Math.round(elapsed * 1000) / 1000;
}

function bytesToHex(bytes: Uint8Array): string {
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

async function importAuditHmacKey(secret: string): Promise<CryptoKey> {
  return await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(requireExtractionAuditSecret(secret)),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify'],
  );
}

function canonicalAuditPayload(record: {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  mailboxId: string;
  otpCode: string | null;
  invoiceNumber: string | null;
  invoiceTotalCents: number | null;
  currency: string | null;
  lamportClock: number;
  confidence: number;
  version: number;
}): string {
  return JSON.stringify({
    id: record.id,
    tenantId: record.tenantId,
    idempotencyKey: record.idempotencyKey,
    mailboxId: record.mailboxId,
    otpCode: record.otpCode,
    invoiceNumber: record.invoiceNumber,
    invoiceTotalCents: record.invoiceTotalCents,
    currency: record.currency,
    lamportClock: record.lamportClock,
    confidence: record.confidence,
    version: record.version,
  });
}

export async function computeAuditSealHmacSha256(
  record: {
    id: string;
    tenantId: string;
    idempotencyKey: string;
    mailboxId: string;
    otpCode: string | null;
    invoiceNumber: string | null;
    invoiceTotalCents: number | null;
    currency: string | null;
    lamportClock: number;
    confidence: number;
    version: number;
  },
  secret: string,
): Promise<string> {
  const key = await importAuditHmacKey(secret);
  const sig = await crypto.subtle.sign(
    'HMAC',
    key,
    new TextEncoder().encode(canonicalAuditPayload(record)),
  );
  return bytesToHex(new Uint8Array(sig));
}

export async function verifyAuditSealHmacSha256(
  record: Pick<
    ExtractionRecord,
    | 'id'
    | 'tenantId'
    | 'idempotencyKey'
    | 'mailboxId'
    | 'otpCode'
    | 'invoiceNumber'
    | 'invoiceTotalCents'
    | 'currency'
    | 'lamportClock'
    | 'confidence'
    | 'version'
    | 'auditChecksum'
  >,
  secret: string,
): Promise<boolean> {
  if (!record.auditChecksum || record.auditChecksum.length !== 64) {
    return false;
  }
  const expected = await computeAuditSealHmacSha256(record, secret);
  return constantTimeEqualStrings(record.auditChecksum, expected);
}

export function advanceLamportClock(
  currentClock: number,
  incomingClock?: number,
): number {
  const safeCurrent = Math.max(0, Math.floor(currentClock));
  const safeIncoming =
    incomingClock !== undefined && Number.isFinite(incomingClock)
      ? Math.max(0, Math.floor(incomingClock))
      : 0;
  return Math.max(safeCurrent, safeIncoming) + 1;
}

function parseAmountToCents(rawAmount: string): number | null {
  const cleaned = rawAmount.replace(/,/g, '').trim();
  const parts = cleaned.split('.');
  if (parts.length > 2) {
    return null;
  }
  const majorStr = parts[0];
  const minorStr = parts.length === 2 ? parts[1] : '00';
  if (!/^\d+$/.test(majorStr) || !/^\d{1,2}$/.test(minorStr)) {
    return null;
  }
  const major = Number.parseInt(majorStr, 10);
  const paddedMinor = minorStr.length === 1 ? `${minorStr}0` : minorStr;
  const minor = Number.parseInt(paddedMinor, 10);
  const total = major * 100 + minor;
  if (!Number.isSafeInteger(total) || total < 0) {
    return null;
  }
  return total;
}

export function extractInvoiceDeterministically(
  subject: string,
  bodyText: string,
): ParsedInvoiceResult {
  const combined = `${subject}\n${bodyText}`;

  let invoiceNumber: string | null = null;
  const labeledInvoiceRe =
    /\b(?:invoice|inv)\s*(?:number|no\.?|id|#)?\s*[:#-]?\s*([A-Z0-9][A-Z0-9-]{2,31})\b/i;
  const labeledMatch = labeledInvoiceRe.exec(combined);
  if (labeledMatch && /\d/.test(labeledMatch[1])) {
    invoiceNumber = labeledMatch[1].toUpperCase();
  } else {
    const prefixedInvRe = /\b(INV-[A-Z0-9][A-Z0-9-]{1,27})\b/i;
    const prefixedMatch = prefixedInvRe.exec(combined);
    if (prefixedMatch) {
      invoiceNumber = prefixedMatch[1].toUpperCase();
    }
  }

  // Extract currency and amount, preferring values near total keywords
  const amountRe =
    /(?:([$€£₹¥])\s*([0-9]{1,3}(?:,[0-9]{3})*(?:\.[0-9]{2})|[0-9]+(?:\.[0-9]{2}))|\b(USD|EUR|GBP|INR|CAD|AUD|JPY|CHF|SGD)\s*([0-9]{1,3}(?:,[0-9]{3})*(?:\.[0-9]{2})?|[0-9]+(?:\.[0-9]{2})?)\b|\b([0-9]{1,3}(?:,[0-9]{3})*(?:\.[0-9]{2}))\s*(USD|EUR|GBP|INR|CAD|AUD|JPY|CHF|SGD)\b)/g;

  let bestCurrency: string | null = null;
  let bestCents: number | null = null;
  let bestAmountScore = 0;

  let amountMatch = amountRe.exec(combined);
  while (amountMatch !== null) {
    let currency: string | null = null;
    let rawAmount: string | null = null;

    if (amountMatch[1] && amountMatch[2]) {
      currency = CURRENCY_SYMBOL_MAP[amountMatch[1]] ?? null;
      rawAmount = amountMatch[2];
    } else if (amountMatch[3] && amountMatch[4]) {
      const code = amountMatch[3].toUpperCase();
      currency = KNOWN_CURRENCIES.has(code) ? code : null;
      rawAmount = amountMatch[4];
    } else if (amountMatch[5] && amountMatch[6]) {
      const code = amountMatch[6].toUpperCase();
      currency = KNOWN_CURRENCIES.has(code) ? code : null;
      rawAmount = amountMatch[5];
    }

    if (currency && rawAmount) {
      const cents = parseAmountToCents(rawAmount);
      if (cents !== null) {
        const before = combined
          .slice(Math.max(0, amountMatch.index - 48), amountMatch.index)
          .toLowerCase();
        let score = 20;
        for (let i = 0; i < TOTAL_KEYWORDS.length; i += 1) {
          if (before.includes(TOTAL_KEYWORDS[i])) {
            score = 90 - i * 5;
            break;
          }
        }
        if (score > bestAmountScore) {
          bestAmountScore = score;
          bestCurrency = currency;
          bestCents = cents;
        }
      }
    }

    amountMatch = amountRe.exec(combined);
  }

  let invoiceConfidence = 0;
  if (invoiceNumber && bestCents !== null && bestCurrency) {
    invoiceConfidence = 0.95;
  } else if (invoiceNumber) {
    invoiceConfidence = 0.7;
  } else if (bestCents !== null && bestCurrency && bestAmountScore >= 50) {
    invoiceConfidence = 0.65;
  }

  return {
    invoiceNumber,
    invoiceTotalCents: bestCents,
    currency: bestCurrency,
    invoiceConfidence,
  };
}

export class OtpInvoiceExtractionRepository {
  private readonly db: D1Database | undefined;
  private readonly auditSecret: string;
  private readonly nowIso: () => string;

  // Per-tenant isolated degraded-mode tracker
  private readonly degradedTenants = new Set<string>();

  // Composite keys: `${tenantId}\u0000${extractionId}`
  private readonly records = new Map<string, ExtractionRecord>();

  // Composite keys: `${tenantId}\u0000${idempotencyKey}` -> extractionId
  private readonly idempotencyIndex = new Map<string, string>();

  // Tombstones for deleted `${tenantId}\u0000${extractionId}` to prevent resurrection
  private readonly deletedRecordKeys = new Set<string>();

  // Immutable per-tenant extraction counters (DELETE never decrements)
  private readonly usageByTenant = new Map<
    string,
    { totalExtractions: number; updatedAt: string }
  >();

  // Monotonic per-tenant Lamport clock
  private readonly lamportByTenant = new Map<string, number>();

  constructor(options: OtpInvoiceExtractionRepositoryOptions) {
    this.auditSecret = requireExtractionAuditSecret(options?.auditSecret);
    this.db = options.db;
    this.nowIso = options.nowIso ?? (() => new Date().toISOString());
  }

  private compositeRecordKey(tenantId: string, extractionId: string): string {
    return `${tenantId}\u0000${extractionId}`;
  }

  private compositeIdempotencyKey(tenantId: string, idempotencyKey: string): string {
    return `${tenantId}\u0000${idempotencyKey}`;
  }

  public isTenantDegraded(tenantId: string): boolean {
    return this.degradedTenants.has(tenantId);
  }

  public markTenantDegraded(tenantId: string): void {
    this.degradedTenants.add(tenantId);
  }

  public clearTenantDegraded(tenantId: string): void {
    this.degradedTenants.delete(tenantId);
  }

  private getStorageModeForTenant(tenantId: string): ExtractionStorageMode {
    if (!this.db || this.degradedTenants.has(tenantId)) {
      return 'local_fallback';
    }
    return 'd1';
  }

  private mapD1Row(row: D1ExtractionRow): ExtractionRecord {
    return {
      id: row.id,
      tenantId: row.tenant_id,
      idempotencyKey: row.idempotency_key,
      mailboxId: row.mailbox_id,
      otpCode: row.otp_code,
      invoiceNumber: row.invoice_number,
      invoiceTotalCents: row.invoice_total_cents,
      currency: row.currency,
      lamportClock: row.lamport_clock,
      confidence: row.confidence,
      version: row.version,
      auditChecksum: row.audit_checksum,
      payloadDigest: '',
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  private async getUsageCount(tenantId: string): Promise<number> {
    const localCount = this.usageByTenant.get(tenantId)?.totalExtractions ?? 0;
    if (this.db && !this.degradedTenants.has(tenantId)) {
      try {
        const row = await this.db
          .prepare(
            'SELECT total_extractions, updated_at FROM prod_r25_f03_usage WHERE tenant_id = ?',
          )
          .bind(tenantId)
          .first<D1UsageRow>();
        if (row) {
          const synced = Math.max(localCount, Number(row.total_extractions));
          this.usageByTenant.set(tenantId, {
            totalExtractions: synced,
            updatedAt: row.updated_at,
          });
          return synced;
        }
      } catch {
        this.degradedTenants.add(tenantId);
      }
    }
    return localCount;
  }

  public async getHealth(tenantId: string): Promise<RepositoryHealthResult> {
    const startMs = performance.now();
    const totalExtractions = await this.getUsageCount(tenantId);
    let storageMode = this.getStorageModeForTenant(tenantId);
    if (this.db && storageMode === 'd1') {
      try {
        await this.db.prepare(
          'SELECT id FROM prod_r25_f03_extractions WHERE tenant_id = ? LIMIT 1',
        ).bind(tenantId).first();
      } catch {
        storageMode = 'local_fallback';
      }
    }
    return {
      status: storageMode === 'd1' ? 'healthy' : 'degraded',
      storageMode,
      totalExtractions,
      serverLatencyMs: measureLatencyMs(startMs),
    };
  }

  public async listExtractions(
    tenantId: string,
    mailboxId?: string,
  ): Promise<RepositoryListResult> {
    const startMs = performance.now();
    let items: ExtractionRecord[] = [];

    if (this.db && !this.degradedTenants.has(tenantId)) {
      try {
        const stmt = mailboxId
          ? this.db
              .prepare(
                `SELECT id, tenant_id, idempotency_key, mailbox_id, otp_code, invoice_number,
                        invoice_total_cents, currency, lamport_clock, confidence, version,
                        audit_checksum, created_at, updated_at
                 FROM prod_r25_f03_extractions
                 WHERE tenant_id = ? AND mailbox_id = ?
                 ORDER BY lamport_clock DESC, created_at DESC`,
              )
              .bind(tenantId, mailboxId)
          : this.db
              .prepare(
                `SELECT id, tenant_id, idempotency_key, mailbox_id, otp_code, invoice_number,
                        invoice_total_cents, currency, lamport_clock, confidence, version,
                        audit_checksum, created_at, updated_at
                 FROM prod_r25_f03_extractions
                 WHERE tenant_id = ?
                 ORDER BY lamport_clock DESC, created_at DESC`,
              )
              .bind(tenantId);

        const result = await stmt.all<D1ExtractionRow>();
        const rows = result.results ?? [];
        items = rows
          .map((row) => {
            const mapped = this.mapD1Row(row);
            const cached = this.records.get(
              this.compositeRecordKey(tenantId, mapped.id),
            );
            if (cached?.payloadDigest) {
              mapped.payloadDigest = cached.payloadDigest;
            }
            return mapped;
          })
          .filter(
            (rec) =>
              !this.deletedRecordKeys.has(
                this.compositeRecordKey(tenantId, rec.id),
              ),
          );
      } catch {
        this.degradedTenants.add(tenantId);
      }
    }

    if (this.getStorageModeForTenant(tenantId) === 'local_fallback') {
      items = [];
      for (const rec of this.records.values()) {
        if (rec.tenantId !== tenantId) {
          continue;
        }
        if (mailboxId && rec.mailboxId !== mailboxId) {
          continue;
        }
        if (
          this.deletedRecordKeys.has(this.compositeRecordKey(tenantId, rec.id))
        ) {
          continue;
        }
        items.push({ ...rec });
      }
      items.sort(
        (a, b) =>
          b.lamportClock - a.lamportClock ||
          b.createdAt.localeCompare(a.createdAt),
      );
    }

    const totalExtractions = await this.getUsageCount(tenantId);
    return {
      items,
      totalExtractions,
      storageMode: this.getStorageModeForTenant(tenantId),
      serverLatencyMs: measureLatencyMs(startMs),
    };
  }

  public async createExtraction(
    tenantId: string,
    request: CreateExtractionRequest,
  ): Promise<RepositoryCreateResult> {
    const startMs = performance.now();
    const idemKey = this.compositeIdempotencyKey(tenantId, request.idempotencyKey);

    // 1. Check in-memory idempotency cache first
    const existingId = this.idempotencyIndex.get(idemKey);
    if (existingId) {
      const existingKey = this.compositeRecordKey(tenantId, existingId);
      const existing = this.records.get(existingKey);
      if (existing && !this.deletedRecordKeys.has(existingKey)) {
        const totalExtractions = await this.getUsageCount(tenantId);
        return {
          record: { ...existing },
          idempotentReplay: true,
          totalExtractions,
          storageMode: this.getStorageModeForTenant(tenantId),
          serverLatencyMs: measureLatencyMs(startMs),
        };
      }
    }

    // 2. Check D1 for idempotency replay if D1 is active for this tenant
    if (this.db && !this.degradedTenants.has(tenantId)) {
      try {
        const existingRow = await this.db
          .prepare(
            `SELECT id, tenant_id, idempotency_key, mailbox_id, otp_code, invoice_number,
                    invoice_total_cents, currency, lamport_clock, confidence, version,
                    audit_checksum, created_at, updated_at
             FROM prod_r25_f03_extractions
             WHERE tenant_id = ? AND idempotency_key = ?`,
          )
          .bind(tenantId, request.idempotencyKey)
          .first<D1ExtractionRow>();

        if (
          existingRow &&
          !this.deletedRecordKeys.has(
            this.compositeRecordKey(tenantId, existingRow.id),
          )
        ) {
          const mapped = this.mapD1Row(existingRow);
          this.records.set(this.compositeRecordKey(tenantId, mapped.id), mapped);
          this.idempotencyIndex.set(idemKey, mapped.id);
          const totalExtractions = await this.getUsageCount(tenantId);
          return {
            record: { ...mapped },
            idempotentReplay: true,
            totalExtractions,
            storageMode: this.getStorageModeForTenant(tenantId),
            serverLatencyMs: measureLatencyMs(startMs),
          };
        }
      } catch {
        this.degradedTenants.add(tenantId);
      }
    }

    // 3. Deterministic extraction + monotonic Lamport clock + WebCrypto digests/seals
    const extracted = extractInvoiceDeterministically(
      request.subject,
      request.bodyText,
    );
    const currentClock = this.lamportByTenant.get(tenantId) ?? 0;
    const nextClock = advanceLamportClock(currentClock, request.lamportClock);
    this.lamportByTenant.set(tenantId, nextClock);

    const now = this.nowIso();
    const id = `ext_${crypto.randomUUID().replace(/-/g, '')}`;
    // Fingerprint only the saved invoice fields, never the source message.
    const payloadDigest = await sha256Hex(JSON.stringify({
      tenantId,
      mailboxId: request.mailboxId,
      invoiceNumber: extracted.invoiceNumber,
      invoiceTotalCents: extracted.invoiceTotalCents,
      currency: extracted.currency,
    }));

    const unsignedRecord = {
      id,
      tenantId,
      idempotencyKey: request.idempotencyKey,
      mailboxId: request.mailboxId,
      otpCode: null,
      invoiceNumber: extracted.invoiceNumber,
      invoiceTotalCents: extracted.invoiceTotalCents,
      currency: extracted.currency,
      lamportClock: nextClock,
      confidence: extracted.invoiceConfidence,
      version: 1,
    };

    const auditChecksum = await computeAuditSealHmacSha256(
      unsignedRecord,
      this.auditSecret,
    );

    const record: ExtractionRecord = {
      ...unsignedRecord,
      auditChecksum,
      payloadDigest,
      createdAt: now,
      updatedAt: now,
    };

    // 4. Persist to D1 if available and healthy for this tenant
    if (this.db && !this.degradedTenants.has(tenantId)) {
      try {
        await this.db
          .prepare(
            `INSERT INTO prod_r25_f03_extractions (
               id, tenant_id, idempotency_key, mailbox_id, otp_code, invoice_number,
               invoice_total_cents, currency, lamport_clock, confidence, version,
               audit_checksum, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          )
          .bind(
            record.id,
            record.tenantId,
            record.idempotencyKey,
            record.mailboxId,
            record.otpCode,
            record.invoiceNumber,
            record.invoiceTotalCents,
            record.currency,
            record.lamportClock,
            record.confidence,
            record.version,
            record.auditChecksum,
            record.createdAt,
            record.updatedAt,
          )
          .run();

        await this.db
          .prepare(
            `INSERT INTO prod_r25_f03_usage (tenant_id, total_extractions, updated_at)
             VALUES (?, 1, ?)
             ON CONFLICT(tenant_id) DO UPDATE SET
               total_extractions = total_extractions + 1,
               updated_at = excluded.updated_at`,
          )
          .bind(tenantId, now)
          .run();
      } catch {
        this.degradedTenants.add(tenantId);
      }
    }

    // 5. Update isolated tenant local state & immutable usage counter
    this.records.set(this.compositeRecordKey(tenantId, record.id), record);
    this.idempotencyIndex.set(idemKey, record.id);
    const prevUsage = this.usageByTenant.get(tenantId)?.totalExtractions ?? 0;
    const nextUsage = prevUsage + 1;
    this.usageByTenant.set(tenantId, {
      totalExtractions: nextUsage,
      updatedAt: now,
    });

    return {
      record: { ...record },
      idempotentReplay: false,
      totalExtractions: nextUsage,
      storageMode: this.getStorageModeForTenant(tenantId),
      serverLatencyMs: measureLatencyMs(startMs),
    };
  }

  public async updateExtraction(
    tenantId: string,
    extractionId: string,
    patch: UpdateExtractionRequest,
  ): Promise<RepositoryUpdateResult> {
    const startMs = performance.now();
    const recordKey = this.compositeRecordKey(tenantId, extractionId);

    if (this.deletedRecordKeys.has(recordKey)) {
      return {
        ok: false,
        status: 404,
        code: 'NOT_FOUND',
        message: 'Extraction record not found.',
        serverLatencyMs: measureLatencyMs(startMs),
      };
    }

    let existing = this.records.get(recordKey);
    if (!existing && this.db && !this.degradedTenants.has(tenantId)) {
      try {
        const row = await this.db
          .prepare(
            `SELECT id, tenant_id, idempotency_key, mailbox_id, otp_code, invoice_number,
                    invoice_total_cents, currency, lamport_clock, confidence, version,
                    audit_checksum, created_at, updated_at
             FROM prod_r25_f03_extractions
             WHERE tenant_id = ? AND id = ?`,
          )
          .bind(tenantId, extractionId)
          .first<D1ExtractionRow>();
        if (row) {
          existing = this.mapD1Row(row);
          this.records.set(recordKey, existing);
        }
      } catch {
        this.degradedTenants.add(tenantId);
      }
    }

    if (!existing) {
      return {
        ok: false,
        status: 404,
        code: 'NOT_FOUND',
        message: 'Extraction record not found.',
        serverLatencyMs: measureLatencyMs(startMs),
      };
    }

    if (existing.version !== patch.expectedVersion) {
      return {
        ok: false,
        status: 409,
        code: 'VERSION_CONFLICT',
        message: `Version mismatch: expected ${patch.expectedVersion}, current is ${existing.version}.`,
        currentVersion: existing.version,
        serverLatencyMs: measureLatencyMs(startMs),
      };
    }

    const currentClock = Math.max(
      this.lamportByTenant.get(tenantId) ?? 0,
      existing.lamportClock,
    );
    const nextClock = advanceLamportClock(currentClock, patch.lamportClock);
    this.lamportByTenant.set(tenantId, nextClock);

    const now = this.nowIso();
    const nextVersion = existing.version + 1;

    const updatedUnsigned = {
      id: existing.id,
      tenantId: existing.tenantId,
      idempotencyKey: existing.idempotencyKey,
      mailboxId: existing.mailboxId,
      otpCode: null,
      invoiceNumber:
        patch.invoiceNumber !== undefined
          ? patch.invoiceNumber
          : existing.invoiceNumber,
      invoiceTotalCents:
        patch.invoiceTotalCents !== undefined
          ? patch.invoiceTotalCents
          : existing.invoiceTotalCents,
      currency: patch.currency !== undefined ? patch.currency : existing.currency,
      lamportClock: nextClock,
      confidence: existing.confidence,
      version: nextVersion,
    };

    const auditChecksum = await computeAuditSealHmacSha256(
      updatedUnsigned,
      this.auditSecret,
    );

    const updatedRecord: ExtractionRecord = {
      ...updatedUnsigned,
      auditChecksum,
      payloadDigest: existing.payloadDigest,
      createdAt: existing.createdAt,
      updatedAt: now,
    };

    if (this.db && !this.degradedTenants.has(tenantId)) {
      try {
        const res = await this.db
          .prepare(
            `UPDATE prod_r25_f03_extractions
             SET otp_code = ?, invoice_number = ?, invoice_total_cents = ?, currency = ?,
                 lamport_clock = ?, version = ?, audit_checksum = ?, updated_at = ?
             WHERE tenant_id = ? AND id = ? AND version = ?`,
          )
          .bind(
            updatedRecord.otpCode,
            updatedRecord.invoiceNumber,
            updatedRecord.invoiceTotalCents,
            updatedRecord.currency,
            updatedRecord.lamportClock,
            updatedRecord.version,
            updatedRecord.auditChecksum,
            updatedRecord.updatedAt,
            tenantId,
            extractionId,
            patch.expectedVersion,
          )
          .run();

        if (res.meta && typeof res.meta.changes === 'number' && res.meta.changes === 0) {
          return {
            ok: false,
            status: 409,
            code: 'VERSION_CONFLICT',
            message: 'Concurrent modification detected.',
            currentVersion: existing.version,
            serverLatencyMs: measureLatencyMs(startMs),
          };
        }
      } catch {
        this.degradedTenants.add(tenantId);
      }
    }

    this.records.set(recordKey, updatedRecord);
    const totalExtractions = await this.getUsageCount(tenantId);

    return {
      ok: true,
      record: { ...updatedRecord },
      totalExtractions,
      storageMode: this.getStorageModeForTenant(tenantId),
      serverLatencyMs: measureLatencyMs(startMs),
    };
  }

  public async deleteExtraction(
    tenantId: string,
    extractionId: string,
  ): Promise<RepositoryDeleteResult> {
    const startMs = performance.now();
    const recordKey = this.compositeRecordKey(tenantId, extractionId);

    if (this.deletedRecordKeys.has(recordKey)) {
      return {
        ok: false,
        status: 404,
        code: 'NOT_FOUND',
        message: 'Extraction record not found.',
        serverLatencyMs: measureLatencyMs(startMs),
      };
    }

    let existing = this.records.get(recordKey);
    let existedInD1 = false;

    if (this.db && !this.degradedTenants.has(tenantId)) {
      try {
        const res = await this.db
          .prepare(
            'DELETE FROM prod_r25_f03_extractions WHERE tenant_id = ? AND id = ?',
          )
          .bind(tenantId, extractionId)
          .run();
        if (res.meta && typeof res.meta.changes === 'number' && res.meta.changes > 0) {
          existedInD1 = true;
        }
      } catch {
        this.degradedTenants.add(tenantId);
      }
    }

    if (!existing && !existedInD1) {
      return {
        ok: false,
        status: 404,
        code: 'NOT_FOUND',
        message: 'Extraction record not found.',
        serverLatencyMs: measureLatencyMs(startMs),
      };
    }

    // Cascading delete across local record map, idempotency index, and tombstone set
    if (existing) {
      this.idempotencyIndex.delete(
        this.compositeIdempotencyKey(tenantId, existing.idempotencyKey),
      );
      existing = undefined;
    }
    this.records.delete(recordKey);
    this.deletedRecordKeys.add(recordKey);

    // Immutable usage accounting: DELETE NEVER decrements prod_r25_f03_usage.total_extractions
    const totalExtractions = await this.getUsageCount(tenantId);

    return {
      ok: true,
      id: extractionId,
      totalExtractions,
      storageMode: this.getStorageModeForTenant(tenantId),
      serverLatencyMs: measureLatencyMs(startMs),
    };
  }
}
