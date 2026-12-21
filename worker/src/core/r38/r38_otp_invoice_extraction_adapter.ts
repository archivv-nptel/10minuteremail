/**
 * Feature R25-F03: R38 Structured OTP/Invoice Extraction
 * Layer 1 & 2: Deterministic OTP/Invoice extraction, WebCrypto HMAC-SHA256 audit seals,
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

export interface ParsedOtpResult {
  otpCode: string | null;
  otpConfidence: number;
}

export interface ParsedInvoiceResult {
  invoiceNumber: string | null;
  invoiceTotalCents: number | null;
  currency: string | null;
  invoiceConfidence: number;
}

export interface StructuredExtractionOutcome {
  otpCode: string | null;
  invoiceNumber: string | null;
  invoiceTotalCents: number | null;
  currency: string | null;
  confidence: number;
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

const OTP_STRONG_KEYWORDS = [
  'otp',
  'one-time',
  'one time',
  'verification code',
  'security code',
  'passcode',
  'login code',
  'auth code',
  '2fa',
  'mfa',
  'confirmation code',
  'verify',
  'pin',
] as const;

const OTP_WEAK_KEYWORDS = ['code', 'token', 'confirm', 'sign-in', 'signin'] as const;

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

export async function computePayloadDigestSha256(payload: {
  tenantId: string;
  mailboxId: string;
  subject: string;
  bodyText: string;
}): Promise<string> {
  const canonical = JSON.stringify({
    tenantId: payload.tenantId,
    mailboxId: payload.mailboxId,
    subject: payload.subject,
    bodyText: payload.bodyText,
  });
  return await sha256Hex(canonical);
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

function isLikelyYearToken(token: string, before: string, after: string): boolean {
  if (!/^(?:19|20)\d{2}$/.test(token)) {
    return false;
  }
  const nearby = `${before.slice(-24)} ${after.slice(0, 24)}`.toLowerCase();
  if (
    /©|copyright|jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec|date|year|expires|issued|inv-/.test(
      nearby,
    )
  ) {
    return true;
  }
  if (/[-/]$/.test(before.trimEnd()) || /^[-/]/.test(after.trimStart())) {
    return true;
  }
  // Treat standalone 4-digit year (1900-2099) as year unless directly prefixed by explicit OTP label
  const explicitOtpPrefix = /(?:otp|passcode|pin|code)\s*(?:is|:|#)?\s*$/i;
  return !explicitOtpPrefix.test(before);
}

function isLikelyPriceToken(before: string, after: string): boolean {
  const prevChar = before.slice(-1);
  const nextChar = after.slice(0, 1);
  if (prevChar === '$' || prevChar === '€' || prevChar === '£' || prevChar === '₹' || prevChar === '¥') {
    return true;
  }
  if (nextChar === '.' && /^\.\d{2}\b/.test(after)) {
    return true;
  }
  if (prevChar === '.' || prevChar === ',' || nextChar === ',') {
    return true;
  }
  if (/(?:USD|EUR|GBP|INR|CAD|AUD|JPY|CHF|SGD)\s*$/i.test(before)) {
    return true;
  }
  if (/^\s*(?:USD|EUR|GBP|INR|CAD|AUD|JPY|CHF|SGD)\b/i.test(after)) {
    return true;
  }
  return false;
}

function isPartOfInvoiceIdentifier(before: string, after: string): boolean {
  if (/(?:inv|invoice|order|ref)[-#\s]*$/i.test(before)) {
    return true;
  }
  if (before.endsWith('-') || after.startsWith('-')) {
    return true;
  }
  return false;
}

export function extractOtpDeterministically(
  subject: string,
  bodyText: string,
): ParsedOtpResult {
  const combined = `${subject}\n${bodyText}`;
  const candidateRe = /\b([A-Z0-9]{4,8})\b/g;

  let bestCode: string | null = null;
  let bestScore = 0;

  let match = candidateRe.exec(combined);
  while (match !== null) {
    const token = match[1];
    const startIdx = match.index;
    const endIdx = startIdx + token.length;
    const before = combined.slice(Math.max(0, startIdx - 56), startIdx);
    const after = combined.slice(endIdx, Math.min(combined.length, endIdx + 40));

    const hasDigit = /\d/.test(token);
    const isAllDigits = /^\d{4,8}$/.test(token);
    const isMixedAlnum =
      !isAllDigits &&
      /^[A-Z0-9]{6,8}$/.test(token) &&
      /[A-Z]/.test(token) &&
      /\d/.test(token);

    if (
      hasDigit &&
      (isAllDigits || isMixedAlnum) &&
      !isLikelyYearToken(token, before, after) &&
      !isLikelyPriceToken(before, after) &&
      !isPartOfInvoiceIdentifier(before, after)
    ) {
      const windowLower = `${before} ${after}`.toLowerCase();
      let score = 0;

      for (const kw of OTP_STRONG_KEYWORDS) {
        if (windowLower.includes(kw)) {
          score += 45;
          break;
        }
      }
      if (score === 0) {
        for (const kw of OTP_WEAK_KEYWORDS) {
          if (windowLower.includes(kw)) {
            score += 25;
            break;
          }
        }
      }

      if (/(?:otp|passcode|code|pin)\s*(?:is|:|#)?\s*$/i.test(before)) {
        score += 30;
      }
      if (isAllDigits && token.length === 6) {
        score += 15;
      } else if (isAllDigits && (token.length === 4 || token.length === 8)) {
        score += 10;
      } else if (isMixedAlnum && score >= 45) {
        score += 10;
      }

      // Require contextual evidence so random numbers in non-OTP emails are not misclassified
      if (score >= 40 && score > bestScore) {
        bestScore = score;
        bestCode = token;
      }
    }

    match = candidateRe.exec(combined);
  }

  if (!bestCode) {
    return { otpCode: null, otpConfidence: 0 };
  }

  const normalizedConfidence = Math.min(0.99, Math.round((bestScore / 100) * 1000) / 1000);
  return { otpCode: bestCode, otpConfidence: normalizedConfidence };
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

export function extractStructuredOtpAndInvoice(
  subject: string,
  bodyText: string,
): StructuredExtractionOutcome {
  const otp = extractOtpDeterministically(subject, bodyText);
  const invoice = extractInvoiceDeterministically(subject, bodyText);

  const scores: number[] = [];
  if (otp.otpConfidence > 0) {
    scores.push(otp.otpConfidence);
  }
  if (invoice.invoiceConfidence > 0) {
    scores.push(invoice.invoiceConfidence);
  }

  const confidence =
    scores.length === 0
      ? 0
      : Math.round((scores.reduce((acc, s) => acc + s, 0) / scores.length) * 10000) /
        10000;

  return {
    otpCode: otp.otpCode,
    invoiceNumber: invoice.invoiceNumber,
    invoiceTotalCents: invoice.invoiceTotalCents,
    currency: invoice.currency,
    confidence,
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
    const extracted = extractStructuredOtpAndInvoice(
      request.subject,
      request.bodyText,
    );
    const currentClock = this.lamportByTenant.get(tenantId) ?? 0;
    const nextClock = advanceLamportClock(currentClock, request.lamportClock);
    this.lamportByTenant.set(tenantId, nextClock);

    const now = this.nowIso();
    const id = `ext_${crypto.randomUUID().replace(/-/g, '')}`;
    const payloadDigest = await computePayloadDigestSha256({
      tenantId,
      mailboxId: request.mailboxId,
      subject: request.subject,
      bodyText: request.bodyText,
    });

    const unsignedRecord = {
      id,
      tenantId,
      idempotencyKey: request.idempotencyKey,
      mailboxId: request.mailboxId,
      otpCode: extracted.otpCode,
      invoiceNumber: extracted.invoiceNumber,
      invoiceTotalCents: extracted.invoiceTotalCents,
      currency: extracted.currency,
      lamportClock: nextClock,
      confidence: extracted.confidence,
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
      otpCode: patch.otpCode !== undefined ? patch.otpCode : existing.otpCode,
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
