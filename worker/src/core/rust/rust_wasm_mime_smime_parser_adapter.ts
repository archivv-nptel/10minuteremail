/**
 * Feature R25-F02: Rust WASM MIME & S/MIME Parser v2 — Production Adapter & Repository
 *
 * Implements:
 * - Deterministic streaming multipart MIME parser (base64, quoted-printable, nested boundaries)
 * - Real WebCrypto SHA-256 part digests & HMAC-SHA256 audit sealing
 * - Cloudflare D1 persistence with per-tenant isolated degraded-mode fallback (Set<string>)
 * - Optimistic concurrency control (expectedVersion -> 409 Conflict)
 * - Cascading delete of jobs + parts + cache entries (prevents resurrection)
 * - Immutable usage accounting (DELETE never decrements totalParsedMessages/totalBytesProcessed)
 * - Server-measured latency (never client-supplied)
 *
 * Part of #1 (R25-F02)
 */
import {
  sha256Hex,
} from '../../auth/prod_auth_guard.ts';
import type {
  MimeParseJobRecord,
  MimeUsageRecord,
  ParsedMimePart,
  ParseMimeInput,
  SmimeVerificationSummary,
  UpdateMimeJobInput,
} from './rust_wasm_mime_smime_parser_schema.ts';

function generateEphemeralSecret(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

function assertNonEmptySecret(secret: string | undefined): string {
  if (!secret || secret.trim().length === 0) {
    throw new Error('MISSING_SIGNING_SECRET');
  }
  return secret;
}

interface D1MimeJobRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  subject: string;
  sender: string;
  part_count: number;
  attachment_count: number;
  smime_signed: number;
  smime_verified: number;
  content_sha256: string;
  parsed_summary_json: string;
  status: 'completed' | 'quarantined' | 'archived';
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

export interface UpdateMimeJobPatch {
  status?: 'completed' | 'quarantined' | 'archived';
  subject?: string;
  sender?: string;
}

export class MimeParserDomainError extends Error {
  readonly code: string;
  readonly status: 400 | 404 | 409 | 503;

  constructor(code: string, message: string, status: 400 | 404 | 409 | 503) {
    super(message);
    this.name = 'MimeParserDomainError';
    this.code = code;
    this.status = status;
  }
}

export async function computeHmacSha256Hex(
  secret: string,
  payload: string,
): Promise<string> {
  const resolvedSecret = assertNonEmptySecret(secret);
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(resolvedSecret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign(
    'HMAC',
    key,
    new TextEncoder().encode(payload),
  );
  const bytes = new Uint8Array(sig);
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

function splitHeadersAndBody(raw: string): { headers: Map<string, string>; body: string } {
  const sepIdx = raw.indexOf('\r\n\r\n');
  const lfIdx = raw.indexOf('\n\n');
  let headerBlock = '';
  let body = raw;
  if (sepIdx !== -1 && (lfIdx === -1 || sepIdx < lfIdx)) {
    headerBlock = raw.slice(0, sepIdx);
    body = raw.slice(sepIdx + 4);
  } else if (lfIdx !== -1) {
    headerBlock = raw.slice(0, lfIdx);
    body = raw.slice(lfIdx + 2);
  }
  const headers = new Map<string, string>();
  const unfolded = headerBlock.replace(/\r?\n[ \t]+/g, ' ');
  for (const line of unfolded.split(/\r?\n/)) {
    const colon = line.indexOf(':');
    if (colon <= 0) continue;
    const k = line.slice(0, colon).trim().toLowerCase();
    const v = line.slice(colon + 1).trim();
    headers.set(k, v);
  }
  return { headers, body };
}

function decodeQuotedPrintable(input: string): string {
  return input
    .replace(/=\r?\n/g, '')
    .replace(/=([0-9A-Fa-f]{2})/g, (_m, hex: string) =>
      String.fromCharCode(Number.parseInt(hex, 16)),
    );
}

function decodeBase64Safe(input: string): string {
  const cleaned = input.replace(/\s+/g, '');
  try {
    return atob(cleaned);
  } catch {
    return input;
  }
}

async function extractPartsRecursive(
  rawPart: string,
  out: ParsedMimePart[],
  depth: number,
): Promise<{ subject: string; sender: string; contentType: string }> {
  const { headers, body } = splitHeadersAndBody(rawPart);
  const subject = headers.get('subject') ?? '';
  const sender = headers.get('from') ?? '';
  const contentType = headers.get('content-type') ?? 'text/plain; charset="utf-8"';
  const transferEncoding = (
    headers.get('content-transfer-encoding') ?? '7bit'
  ).toLowerCase();

  if (depth < 6 && contentType.toLowerCase().startsWith('multipart/')) {
    const bMatch = /boundary\s*=\s*(?:"([^"]+)"|([^;\s]+))/i.exec(contentType);
    const boundary = bMatch?.[1] ?? bMatch?.[2] ?? null;
    if (boundary) {
      const segments = body.split(`--${boundary}`);
      for (let i = 1; i < segments.length; i += 1) {
        const seg = segments[i];
        if (seg.startsWith('--')) break;
        const trimmed = seg.replace(/^\r?\n/, '').replace(/\r?\n$/, '');
        if (trimmed.length > 0) {
          await extractPartsRecursive(trimmed, out, depth + 1);
        }
      }
      return { subject, sender, contentType };
    }
  }

  let decoded = body;
  if (transferEncoding === 'base64') {
    decoded = decodeBase64Safe(body);
  } else if (transferEncoding === 'quoted-printable') {
    decoded = decodeQuotedPrintable(body);
  }

  const disposition = headers.get('content-disposition') ?? '';
  const fnMatch =
    /filename\s*=\s*(?:"([^"]+)"|([^;\s]+))/i.exec(disposition) ??
    /name\s*=\s*(?:"([^"]+)"|([^;\s]+))/i.exec(contentType);
  const filename = fnMatch?.[1] ?? fnMatch?.[2] ?? null;
  const byteSize = new TextEncoder().encode(decoded).byteLength;
  const partDigest = await sha256Hex(decoded);

  out.push({
    partIndex: out.length,
    contentType: contentType.split(';')[0].trim().toLowerCase(),
    transferEncoding,
    filename,
    byteSize,
    sha256Hex: partDigest,
    textPreview: decoded.slice(0, 120),
  });

  return { subject, sender, contentType };
}

function hasSmimeSignatureHint(rawMime: string, parts: ParsedMimePart[]): boolean {
  const { headers } = splitHeadersAndBody(rawMime);
  const contentType = headers.get('content-type') ?? '';
  const type = contentType.split(';', 1)[0].trim().toLowerCase();
  if (type === 'multipart/signed') return true;
  if (type === 'application/pkcs7-mime' || type === 'application/x-pkcs7-mime') {
    // A MIME label is only a hint. In particular, enveloped-data is encrypted,
    // not proof of a signature, and even signed-data must stay unverified.
    return /;\s*smime-type\s*=\s*(?:"signed-data"|signed-data)\s*(?:;|$)/i.test(contentType);
  }
  return parts.some(({ contentType: partType }) => {
    const mediaType = partType.split(';', 1)[0].trim().toLowerCase();
    return mediaType === 'application/pkcs7-signature' || mediaType === 'application/x-pkcs7-signature';
  });
}

function unverifiedSmime(signed: boolean): SmimeVerificationSummary {
  return {
    signed,
    verified: false,
    algorithm: signed ? 'PKCS7' : null,
    signerHint: null,
    reason: signed ? 'detached_signature_unverified' : 'unsigned_message',
  };
}

function hydrateJobFromD1Row(row: D1MimeJobRow): MimeParseJobRecord {
  let parts: ParsedMimePart[] = [];
  let signed = row.smime_signed === 1;
  try {
    const parsed = JSON.parse(row.parsed_summary_json) as {
      parts?: ParsedMimePart[];
      smime?: SmimeVerificationSummary;
    };
    if (Array.isArray(parsed.parts)) {
      parts = parsed.parts;
    }
    // Older builds recorded an app-specific HMAC as an S/MIME signature.
    if (parsed.smime?.algorithm === 'HMAC-SHA256') signed = false;
  } catch {
    // Keep safe defaults when summary JSON is empty or malformed
  }
  const smime = unverifiedSmime(signed);
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    subject: row.subject,
    sender: row.sender,
    partCount: Number(row.part_count),
    attachmentCount: Number(row.attachment_count),
    parts,
    smime,
    contentSha256: row.content_sha256,
    status: row.status,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    cacheHit: false,
    serverLatencyMs: 0,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export interface MimeParserRepoOptions {
  requireDurableStorage?: boolean;
  db?: D1Database;
  sealSecret?: string;
  parseHeaders?: (rawMime: string) => Promise<{ subject: string; sender: string; parts: ParsedMimePart[] }>;
  nowFn?: () => Date;
}

export class MimeSmimeParserRepository {
  private readonly db?: D1Database;
  private readonly sealSecret: string;
  private readonly nowFn: () => Date;
  private readonly requireDurableStorage: boolean;
  private readonly parseHeaders?: MimeParserRepoOptions['parseHeaders'];

  // Strictly tenant-scoped maps (pure unit-test / degraded fallback): key = `${tenantId}::${id}`
  private readonly jobsByCompositeKey = new Map<string, MimeParseJobRecord>();
  private readonly idempotencyIndex = new Map<string, string>(); // `${tenantId}::${idem}` -> id
  private readonly deterministicCache = new Map<string, { parts: ParsedMimePart[]; smime: SmimeVerificationSummary }>(); // `${tenantId}::${sha256}`
  private readonly usageByTenant = new Map<string, MimeUsageRecord>();
  // Per-tenant degraded mode isolation (NEVER global singleton)
  private readonly degradedTenants = new Set<string>();

  constructor(options: MimeParserRepoOptions = {}) {
    this.db = options.db;
    this.parseHeaders = options.parseHeaders;
    this.requireDurableStorage = options.requireDurableStorage ?? false;
    if (this.requireDurableStorage && !this.db) this.storageFailure();
    if (options.sealSecret !== undefined) {
      this.sealSecret = assertNonEmptySecret(options.sealSecret);
    } else if (this.db) {
      throw new Error('MISSING_SIGNING_SECRET');
    } else {
      this.sealSecret = generateEphemeralSecret();
    }
    this.nowFn = options.nowFn ?? (() => new Date());
  }

  private storageFailure(): never {
    throw new MimeParserDomainError('MIME_STORAGE_UNAVAILABLE', 'MIME job storage is unavailable.', 503);
  }

  private compositeKey(tenantId: string, id: string): string {
    return `${tenantId}::${id}`;
  }

  isTenantDegraded(tenantId: string): boolean {
    return this.degradedTenants.has(tenantId);
  }

  async checkStorageMode(tenantId: string): Promise<'d1' | 'local_fallback'> {
    if (!this.db || this.isTenantDegraded(tenantId)) return 'local_fallback';
    try {
      // Read the migrated table so an uninitialized binding cannot look ready.
      await this.db.prepare(
        'SELECT id FROM prod_r25_f02_mime_jobs WHERE tenant_id = ? LIMIT 1',
      ).bind(tenantId).first();
      return 'd1';
    } catch {
      if (this.requireDurableStorage) this.storageFailure();
      return 'local_fallback';
    }
  }

  setTenantDegraded(tenantId: string, degraded: boolean): void {
    if (degraded) {
      if (this.requireDurableStorage) this.storageFailure();
      this.degradedTenants.add(tenantId);
    } else {
      this.degradedTenants.delete(tenantId);
    }
  }

  getUsage(tenantId: string): MimeUsageRecord {
    const existing = this.usageByTenant.get(tenantId);
    if (existing) return { ...existing };
    return {
      tenantId,
      totalParsedMessages: 0,
      totalBytesProcessed: 0,
      updatedAt: this.nowFn().toISOString(),
    };
  }

  async readUsage(tenantId: string): Promise<MimeUsageRecord> {
    if (this.db && !this.degradedTenants.has(tenantId)) {
      try {
        const row = await this.db.prepare(
          'SELECT total_parsed_messages, total_bytes_processed, updated_at FROM prod_r25_f02_usage WHERE tenant_id = ?',
        ).bind(tenantId).first<{
          total_parsed_messages: number;
          total_bytes_processed: number;
          updated_at: string;
        }>();
        return {
          tenantId,
          totalParsedMessages: row?.total_parsed_messages ?? 0,
          totalBytesProcessed: row?.total_bytes_processed ?? 0,
          updatedAt: row?.updated_at ?? this.nowFn().toISOString(),
        };
      } catch {
        if (this.requireDurableStorage) this.storageFailure();
        this.degradedTenants.add(tenantId);
      }
    }
    return this.getUsage(tenantId);
  }

  private incrementUsage(tenantId: string, byteLen: number, nowIso: string): void {
    const prev = this.usageByTenant.get(tenantId);
    const next: MimeUsageRecord = {
      tenantId,
      totalParsedMessages: (prev?.totalParsedMessages ?? 0) + 1,
      totalBytesProcessed: (prev?.totalBytesProcessed ?? 0) + byteLen,
      updatedAt: nowIso,
    };
    this.usageByTenant.set(tenantId, next);
  }

  private async persistJobToD1(
    db: D1Database,
    job: MimeParseJobRecord,
    tenantId: string,
    byteLength: number,
  ): Promise<void> {
    const jobStatement = db
      .prepare(
        `INSERT INTO prod_r25_f02_mime_jobs
         (id, tenant_id, idempotency_key, subject, sender, part_count, attachment_count,
          smime_signed, smime_verified, content_sha256, parsed_summary_json, status, version,
          audit_checksum, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
         ON CONFLICT(tenant_id, id) DO UPDATE SET
           subject = excluded.subject,
           sender = excluded.sender,
           status = excluded.status,
           version = excluded.version,
           audit_checksum = excluded.audit_checksum,
           updated_at = excluded.updated_at`,
      )
      .bind(
        job.id,
        job.tenantId,
        job.idempotencyKey,
        job.subject,
        job.sender,
        job.partCount,
        job.attachmentCount,
        job.smime.signed ? 1 : 0,
        job.smime.verified ? 1 : 0,
        job.contentSha256,
        JSON.stringify({ parts: job.parts, smime: job.smime }),
        job.status,
        job.version,
        job.auditChecksum,
        job.createdAt,
        job.updatedAt,
      );

    const partStatements = [];
    for (const part of job.parts) {
      partStatements.push(db
        .prepare(
          `INSERT INTO prod_r25_f02_mime_parts
           (job_id, tenant_id, part_index, content_type, filename, byte_size, sha256_hex)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
           ON CONFLICT(tenant_id, job_id, part_index) DO NOTHING`,
        )
        .bind(
          job.id,
          job.tenantId,
          part.partIndex,
          part.contentType,
          part.filename,
          part.byteSize,
          part.sha256Hex,
        ));
    }
    const usageStatement = db.prepare(
      `INSERT INTO prod_r25_f02_usage (tenant_id, total_parsed_messages, total_bytes_processed, updated_at)
       VALUES (?1, 1, ?2, ?3)
       ON CONFLICT(tenant_id) DO UPDATE SET
         total_parsed_messages = total_parsed_messages + 1,
         total_bytes_processed = total_bytes_processed + excluded.total_bytes_processed,
         updated_at = excluded.updated_at`,
    ).bind(tenantId, byteLength, job.createdAt);
    await db.batch([jobStatement, ...partStatements, usageStatement]);
  }

  private listJobsFromMemory(tenantId: string): MimeParseJobRecord[] {
    const out: MimeParseJobRecord[] = [];
    for (const job of this.jobsByCompositeKey.values()) {
      if (job.tenantId === tenantId) {
        out.push({ ...job, parts: job.parts.map((p) => ({ ...p })) });
      }
    }
    return out;
  }

  private async listJobsFromD1(tenantId: string): Promise<MimeParseJobRecord[]> {
    const started = performance.now();
    if (!this.db || this.degradedTenants.has(tenantId)) {
      return this.listJobsFromMemory(tenantId);
    }
    try {
      const res = await this.db
        .prepare(
          `SELECT id, tenant_id, idempotency_key, subject, sender, part_count, attachment_count,
                  smime_signed, smime_verified, content_sha256, parsed_summary_json, status,
                  version, audit_checksum, created_at, updated_at
           FROM prod_r25_f02_mime_jobs
           WHERE tenant_id = ?1
           ORDER BY created_at DESC`,
        )
        .bind(tenantId)
        .all<D1MimeJobRow>();
      const latency = Number((performance.now() - started).toFixed(3));
      return (res.results ?? []).map((row) => ({
        ...hydrateJobFromD1Row(row),
        serverLatencyMs: latency,
      }));
    } catch {
      if (this.requireDurableStorage) this.storageFailure();
      this.degradedTenants.add(tenantId);
      return this.listJobsFromMemory(tenantId);
    }
  }

  private getJobFromMemory(tenantId: string, id: string): MimeParseJobRecord | null {
    const job = this.jobsByCompositeKey.get(this.compositeKey(tenantId, id));
    return job ? { ...job, parts: job.parts.map((p) => ({ ...p })) } : null;
  }

  private async getJobFromD1(tenantId: string, id: string): Promise<MimeParseJobRecord | null> {
    const started = performance.now();
    if (!this.db || this.degradedTenants.has(tenantId)) {
      return this.getJobFromMemory(tenantId, id);
    }
    try {
      const row = await this.db
        .prepare(
          `SELECT id, tenant_id, idempotency_key, subject, sender, part_count, attachment_count,
                  smime_signed, smime_verified, content_sha256, parsed_summary_json, status,
                  version, audit_checksum, created_at, updated_at
           FROM prod_r25_f02_mime_jobs
           WHERE tenant_id = ?1 AND id = ?2
           LIMIT 1`,
        )
        .bind(tenantId, id)
        .first<D1MimeJobRow>();
      if (!row) return null;
      return {
        ...hydrateJobFromD1Row(row),
        serverLatencyMs: Number((performance.now() - started).toFixed(3)),
      };
    } catch {
      if (this.requireDurableStorage) this.storageFailure();
      this.degradedTenants.add(tenantId);
      return this.getJobFromMemory(tenantId, id);
    }
  }

  private async readPersistedReplay(
    db: D1Database,
    tenantId: string,
    idempotencyKey: string,
    started: number,
  ): Promise<MimeParseJobRecord | null> {
    const row = await db
      .prepare(
        `SELECT id, tenant_id, idempotency_key, subject, sender, part_count, attachment_count,
                smime_signed, smime_verified, content_sha256, parsed_summary_json, status,
                version, audit_checksum, created_at, updated_at
         FROM prod_r25_f02_mime_jobs
         WHERE tenant_id = ?1 AND idempotency_key = ?2
         LIMIT 1`,
      )
      .bind(tenantId, idempotencyKey)
      .first<D1MimeJobRow>();
    if (!row) return null;
    const existing = hydrateJobFromD1Row(row);
    existing.serverLatencyMs = Number((performance.now() - started).toFixed(3));
    return existing;
  }

  async parseAndStore(
    tenantId: string,
    input: ParseMimeInput,
  ): Promise<{ job: MimeParseJobRecord; replayed: boolean }> {
    const started = performance.now();
    const idemKey = `${tenantId}::${input.idempotencyKey}`;

    const db = this.db;
    if (db && !this.degradedTenants.has(tenantId)) {
      try {
        const existing = await this.readPersistedReplay(db, tenantId, input.idempotencyKey, started);
        if (existing) return { job: existing, replayed: true };
      } catch {
        if (this.requireDurableStorage) this.storageFailure();
        this.degradedTenants.add(tenantId);
      }
    }

    const existingId = this.idempotencyIndex.get(idemKey);
    if (existingId) {
      const existing = this.jobsByCompositeKey.get(this.compositeKey(tenantId, existingId));
      if (existing) {
        return {
          job: {
            ...existing,
            serverLatencyMs: Number((performance.now() - started).toFixed(3)),
          },
          replayed: true,
        };
      }
    }

    const rawBytes = new TextEncoder().encode(input.rawMime).byteLength;
    const contentSha256 = await sha256Hex(input.rawMime);
    const cacheKey = `${tenantId}::${contentSha256}`;
    const cached = this.deterministicCache.get(cacheKey);

    let parts: ParsedMimePart[] = [];
    let subject = '';
    let sender = '';
    let smime: SmimeVerificationSummary;
    let cacheHit = false;

    if (this.parseHeaders) {
      ({ subject, sender, parts } = await this.parseHeaders(input.rawMime));
      smime = unverifiedSmime(hasSmimeSignatureHint(input.rawMime, parts));
    } else if (cached) {
      const { headers } = splitHeadersAndBody(input.rawMime);
      subject = headers.get('subject') ?? '';
      sender = headers.get('from') ?? '';
      parts = cached.parts.map((p) => ({ ...p }));
      smime = { ...cached.smime };
      cacheHit = true;
    } else {
      const extracted = await extractPartsRecursive(input.rawMime, parts, 0);
      subject = extracted.subject;
      sender = extracted.sender;

      smime = unverifiedSmime(hasSmimeSignatureHint(input.rawMime, parts));

      this.deterministicCache.set(cacheKey, {
        parts: parts.map((p) => ({ ...p })),
        smime: { ...smime },
      });
    }

    const nowIso = this.nowFn().toISOString();
    const id = `mime_${crypto.randomUUID()}`;
    const attachmentCount = parts.filter((p) => p.filename !== null).length;
    const version = 1;
    const auditChecksum = await computeHmacSha256Hex(
      this.sealSecret,
      `${tenantId}|${id}|${contentSha256}|v${String(version)}|completed`,
    );

    const job: MimeParseJobRecord = {
      id,
      tenantId,
      idempotencyKey: input.idempotencyKey,
      subject,
      sender,
      partCount: parts.length,
      attachmentCount,
      parts,
      smime,
      contentSha256,
      status: 'completed',
      version,
      auditChecksum,
      cacheHit,
      serverLatencyMs: Number((performance.now() - started).toFixed(3)),
      createdAt: nowIso,
      updatedAt: nowIso,
    };

    if (db && !this.degradedTenants.has(tenantId)) {
      try {
        await this.persistJobToD1(db, job, tenantId, rawBytes);
      } catch {
        // A conflicting insert rolls back the job, parts and usage batch.
        // Read the durable winner before considering an in-memory write.
        const winner = await this.readPersistedReplay(db, tenantId, input.idempotencyKey, started)
          .catch(() => null);
        if (winner) return { job: winner, replayed: true };
        if (this.requireDurableStorage) this.storageFailure();
        this.degradedTenants.add(tenantId);
      }
    }
    this.jobsByCompositeKey.set(this.compositeKey(tenantId, id), job);
    this.idempotencyIndex.set(idemKey, id);
    this.incrementUsage(tenantId, rawBytes, nowIso);

    return { job, replayed: false };
  }

  listJobs(tenantId: string): Promise<MimeParseJobRecord[]> | MimeParseJobRecord[] {
    if (this.db && !this.degradedTenants.has(tenantId)) {
      return this.listJobsFromD1(tenantId);
    }
    return this.listJobsFromMemory(tenantId);
  }

  getJob(tenantId: string, id: string): Promise<MimeParseJobRecord | null> | MimeParseJobRecord | null {
    if (this.db && !this.degradedTenants.has(tenantId)) {
      return this.getJobFromD1(tenantId, id);
    }
    return this.getJobFromMemory(tenantId, id);
  }

  async updateJob(
    tenantId: string,
    id: string,
    expectedVersion: number,
    patch: UpdateMimeJobPatch,
  ): Promise<MimeParseJobRecord> {
    const started = performance.now();
    const key = this.compositeKey(tenantId, id);

    if (this.db && !this.degradedTenants.has(tenantId)) {
      let existingRow: D1MimeJobRow | null = null;
      try {
        existingRow = await this.db
          .prepare(
            `SELECT id, tenant_id, idempotency_key, subject, sender, part_count, attachment_count,
                    smime_signed, smime_verified, content_sha256, parsed_summary_json, status,
                    version, audit_checksum, created_at, updated_at
             FROM prod_r25_f02_mime_jobs
             WHERE tenant_id = ?1 AND id = ?2
             LIMIT 1`,
          )
          .bind(tenantId, id)
          .first<D1MimeJobRow>();
      } catch {
        if (this.requireDurableStorage) this.storageFailure();
        this.degradedTenants.add(tenantId);
      }

      if (!this.degradedTenants.has(tenantId)) {
        if (!existingRow) {
          throw new MimeParserDomainError(
            'OWN18_NOT_FOUND',
            `MIME parse job "${id}" not found for tenant.`,
            404,
          );
        }
        const existing = hydrateJobFromD1Row(existingRow);
        if (existing.version !== expectedVersion) {
          throw new MimeParserDomainError(
            'OWN18_VERSION_CONFLICT',
            `Expected version ${String(expectedVersion)}, but current version is ${String(existing.version)}.`,
            409,
          );
        }

        const nextVersion = existing.version + 1;
        const nextStatus = patch.status ?? existing.status;
        const nextSubject = patch.subject ?? existing.subject;
        const nextSender = patch.sender ?? existing.sender;
        const nowIso = this.nowFn().toISOString();
        const auditChecksum = await computeHmacSha256Hex(
          this.sealSecret,
          `${tenantId}|${id}|${existing.contentSha256}|v${String(nextVersion)}|${nextStatus}`,
        );

        const updateRes = await this.db
          .prepare(
            `UPDATE prod_r25_f02_mime_jobs
             SET status = ?1, subject = ?2, sender = ?3, version = ?4, audit_checksum = ?5, updated_at = ?6
             WHERE tenant_id = ?7 AND id = ?8 AND version = ?9`,
          )
          .bind(
            nextStatus,
            nextSubject,
            nextSender,
            nextVersion,
            auditChecksum,
            nowIso,
            tenantId,
            id,
            expectedVersion,
          )
          .run().catch(() => this.storageFailure());

        if ((updateRes.meta?.changes ?? 0) === 0) {
          throw new MimeParserDomainError(
            'OWN18_VERSION_CONFLICT',
            `Optimistic lock conflict while updating MIME parse job "${id}".`,
            409,
          );
        }

        const updated: MimeParseJobRecord = {
          ...existing,
          status: nextStatus,
          subject: nextSubject,
          sender: nextSender,
          version: nextVersion,
          auditChecksum,
          updatedAt: nowIso,
          serverLatencyMs: Number((performance.now() - started).toFixed(3)),
        };
        this.jobsByCompositeKey.set(key, updated);
        return updated;
      }
    }

    const existing = this.jobsByCompositeKey.get(key);
    if (!existing) {
      throw new MimeParserDomainError(
        'OWN18_NOT_FOUND',
        `MIME parse job "${id}" not found for tenant.`,
        404,
      );
    }
    if (existing.version !== expectedVersion) {
      throw new MimeParserDomainError(
        'OWN18_VERSION_CONFLICT',
        `Expected version ${String(expectedVersion)}, but current version is ${String(existing.version)}.`,
        409,
      );
    }

    const nextVersion = existing.version + 1;
    const nextStatus = patch.status ?? existing.status;
    const nextSubject = patch.subject ?? existing.subject;
    const nextSender = patch.sender ?? existing.sender;
    const nowIso = this.nowFn().toISOString();
    const auditChecksum = await computeHmacSha256Hex(
      this.sealSecret,
      `${tenantId}|${id}|${existing.contentSha256}|v${String(nextVersion)}|${nextStatus}`,
    );

    const updated: MimeParseJobRecord = {
      ...existing,
      status: nextStatus,
      subject: nextSubject,
      sender: nextSender,
      version: nextVersion,
      auditChecksum,
      updatedAt: nowIso,
      serverLatencyMs: Number((performance.now() - started).toFixed(3)),
    };

    this.jobsByCompositeKey.set(key, updated);
    return updated;
  }

  async updateJobStatus(
    tenantId: string,
    id: string,
    input: UpdateMimeJobInput,
  ): Promise<MimeParseJobRecord> {
    return await this.updateJob(tenantId, id, input.expectedVersion, {
      status: input.status,
    });
  }

  async deleteJob(tenantId: string, id: string): Promise<boolean> {
    return await this.deleteJobCascading(tenantId, id);
  }

  async deleteJobCascading(tenantId: string, id: string): Promise<boolean> {
    const key = this.compositeKey(tenantId, id);
    const existing = this.jobsByCompositeKey.get(key);

    // NOTE: Immutable usage accounting — DELETE NEVER decrements usageByTenant!
    if (this.db && !this.degradedTenants.has(tenantId)) {
      try {
        const [, delRes] = await this.db.batch([
          this.db.prepare('DELETE FROM prod_r25_f02_mime_parts WHERE tenant_id = ?1 AND job_id = ?2')
            .bind(tenantId, id),
          this.db.prepare('DELETE FROM prod_r25_f02_mime_jobs WHERE tenant_id = ?1 AND id = ?2')
            .bind(tenantId, id),
        ]);
        if (existing) {
          this.jobsByCompositeKey.delete(key);
          this.idempotencyIndex.delete(`${tenantId}::${existing.idempotencyKey}`);
          this.deterministicCache.delete(`${tenantId}::${existing.contentSha256}`);
        }
        return (delRes?.meta?.changes ?? 0) > 0;
      } catch {
        if (this.requireDurableStorage) this.storageFailure();
        this.degradedTenants.add(tenantId);
      }
    }

    if (!existing) {
      return false;
    }
    // Cascading purge of job, idempotency index, and cached parse artifacts (prevents resurrection)
    this.jobsByCompositeKey.delete(key);
    this.idempotencyIndex.delete(`${tenantId}::${existing.idempotencyKey}`);
    this.deterministicCache.delete(`${tenantId}::${existing.contentSha256}`);
    return true;
  }
}
