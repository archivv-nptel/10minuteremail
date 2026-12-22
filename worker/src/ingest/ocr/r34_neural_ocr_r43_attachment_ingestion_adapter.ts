import {
  selectConfidenceRoutedEngine,
  type CreateOcrExtractionInput,
  type OcrEngine,
  type OcrExtractionRecord,
  type OcrJobStatus,
  type UpdateOcrExtractionInput,
  type WordBoundingBox,
} from './r34_neural_ocr_r43_attachment_ingestion_schema.ts';

export class OcrExtractionConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'OcrExtractionConflictError';
  }
}

export class OcrExtractionNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'OcrExtractionNotFoundError';
  }
}

interface OcrRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  filename: string;
  mime_type: string;
  page_count: number;
  routed_engine: string;
  confidence_score: number;
  word_boxes_json: string;
  markdown_tables: string;
  per_page_ms: number;
  status: string;
  audit_checksum: string;
  ocr_hmac: string;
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

export function extractWordBoxesAndMarkdownTables(
  lines: readonly string[],
  confidence: number,
): { wordBoxes: WordBoundingBox[]; markdownTables: string } {
  const wordBoxes: WordBoundingBox[] = [];
  const tableRows: string[][] = [];

  lines.forEach((rawLine, lineIdx) => {
    const trimmed = rawLine.trim();
    if (!trimmed) return;
    const words = trimmed.split(/\s+/);
    let xCursor = 16;
    for (const word of words) {
      const width = Math.max(8, word.length * 7);
      wordBoxes.push({
        word,
        page: 1,
        x: xCursor,
        y: 20 + lineIdx * 18,
        w: width,
        h: 14,
        confidence: Number(confidence.toFixed(4)),
      });
      xCursor += width + 6;
    }
    if (trimmed.includes('|')) {
      const cells = trimmed
        .split('|')
        .map((c) => c.trim())
        .filter((c) => c.length > 0);
      if (cells.length >= 2) {
        tableRows.push(cells);
      }
    }
  });

  if (tableRows.length === 0) {
    return { wordBoxes, markdownTables: '' };
  }

  const colCount = Math.max(...tableRows.map((r) => r.length));
  const normalizeRow = (row: string[]): string => {
    const padded = Array.from({ length: colCount }, (_, idx) => (row[idx] ?? '').replace(/\|/g, '\\|'));
    return `| ${padded.join(' | ')} |`;
  };
  const header = normalizeRow(tableRows[0]);
  const sep = `| ${Array.from({ length: colCount }, () => '---').join(' | ')} |`;
  const body = tableRows.slice(1).map(normalizeRow);
  return {
    wordBoxes,
    markdownTables: [header, sep, ...body].join('\n'),
  };
}

function mapRow(row: OcrRow): OcrExtractionRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    filename: row.filename,
    mimeType: row.mime_type,
    pageCount: row.page_count,
    routedEngine: row.routed_engine as OcrEngine,
    confidenceScore: row.confidence_score,
    wordBoxes: JSON.parse(row.word_boxes_json) as WordBoundingBox[],
    markdownTables: row.markdown_tables,
    perPageMs: row.per_page_ms,
    status: row.status as OcrJobStatus,
    auditChecksum: row.audit_checksum,
    ocrHmac: row.ocr_hmac,
    version: row.version,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

const SELECT_COLS = [
  'id',
  'tenant_id',
  'idempotency_key',
  'filename',
  'mime_type',
  'page_count',
  'routed_engine',
  'confidence_score',
  'word_boxes_json',
  'markdown_tables',
  'per_page_ms',
  'status',
  'audit_checksum',
  'ocr_hmac',
  'version',
  'created_at',
  'updated_at',
  'deleted_at',
].join(', ');

export class OcrExtractionRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    if (!signingSecret || signingSecret.trim().length < 8) {
      throw new Error('OcrExtractionRepository requires a non-empty signing secret (>= 8 chars).');
    }
    this.db = db;
    this.signingSecret = signingSecret;
  }

  private async appendLedger(
    tenantId: string,
    jobId: string | null,
    action: string,
    latencyMs: number,
  ): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO f30_ocr_usage_ledger (id, tenant_id, job_id, action, latency_ms, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        crypto.randomUUID(),
        tenantId,
        jobId,
        action,
        Math.max(0, Math.round(latencyMs)),
        new Date().toISOString(),
      )
      .run();
  }

  async create(
    tenantId: string,
    input: CreateOcrExtractionInput,
    idempotencyKey?: string,
  ): Promise<{ record: OcrExtractionRecord; replayed: boolean; latencyMs: number }> {
    const startedAt = Date.now();
    const normKey = idempotencyKey && idempotencyKey.trim().length > 0 ? idempotencyKey.trim() : null;
    if (normKey !== null) {
      const existing = await this.db
        .prepare(
          `SELECT ${SELECT_COLS} FROM f30_ocr_extraction_jobs
           WHERE tenant_id = ? AND idempotency_key = ? AND deleted_at IS NULL LIMIT 1`,
        )
        .bind(tenantId, normKey)
        .first<OcrRow>();
      if (existing) {
        const latencyMs = Math.max(0, Date.now() - startedAt);
        await this.appendLedger(tenantId, existing.id, 'create_replay', latencyMs);
        return { record: mapRow(existing), replayed: true, latencyMs };
      }
    }

    const routedEngine = selectConfidenceRoutedEngine(input.estimatedConfidence);
    const { wordBoxes, markdownTables } = extractWordBoxesAndMarkdownTables(
      input.rawTextLines,
      input.estimatedConfidence,
    );
    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    const status: OcrJobStatus = input.estimatedConfidence < 0.6 ? 'needs_review' : 'completed';
    const elapsedMs = Math.max(1, Date.now() - startedAt);
    const perPageMs = Number((elapsedMs / Math.max(1, input.pageCount)).toFixed(2));
    const wordBoxesJson = JSON.stringify(wordBoxes);

    const payload = `${tenantId}:${id}:${input.filename}:${input.mimeType}:${routedEngine}:${input.estimatedConfidence}:${wordBoxesJson}:${markdownTables}:${status}:1`;
    const auditChecksum = await sha256Hex(payload);
    const ocrHmac = await hmacSha256Hex(this.signingSecret, `${payload}:${auditChecksum}`);

    await this.db
      .prepare(
        `INSERT INTO f30_ocr_extraction_jobs (${SELECT_COLS})
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, NULL)`,
      )
      .bind(
        id,
        tenantId,
        normKey,
        input.filename,
        input.mimeType,
        input.pageCount,
        routedEngine,
        input.estimatedConfidence,
        wordBoxesJson,
        markdownTables,
        perPageMs,
        status,
        auditChecksum,
        ocrHmac,
        nowIso,
        nowIso,
      )
      .run();

    const latencyMs = Math.max(0, Date.now() - startedAt);
    await this.appendLedger(tenantId, id, 'create', latencyMs);
    const created = await this.getById(tenantId, id);
    if (!created) {
      throw new Error('Failed to read back created OCR job.');
    }
    return { record: created, replayed: false, latencyMs };
  }

  async list(tenantId: string, limit = 50): Promise<OcrExtractionRecord[]> {
    const safeLimit = Math.max(1, Math.min(200, Math.trunc(limit)));
    const res = await this.db
      .prepare(
        `SELECT ${SELECT_COLS} FROM f30_ocr_extraction_jobs
         WHERE tenant_id = ? AND deleted_at IS NULL
         ORDER BY created_at DESC LIMIT ?`,
      )
      .bind(tenantId, safeLimit)
      .all<OcrRow>();
    return (res.results ?? []).map(mapRow);
  }

  async getById(tenantId: string, id: string): Promise<OcrExtractionRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT ${SELECT_COLS} FROM f30_ocr_extraction_jobs
         WHERE id = ? AND tenant_id = ? AND deleted_at IS NULL LIMIT 1`,
      )
      .bind(id, tenantId)
      .first<OcrRow>();
    return row ? mapRow(row) : null;
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateOcrExtractionInput,
  ): Promise<OcrExtractionRecord> {
    const startedAt = Date.now();
    const existing = await this.getById(tenantId, id);
    if (!existing) {
      throw new OcrExtractionNotFoundError(`OCR job ${id} not found for tenant ${tenantId}.`);
    }
    if (existing.version !== input.expectedVersion) {
      throw new OcrExtractionConflictError(
        `Version conflict on OCR job ${id}: expected ${input.expectedVersion}, actual ${existing.version}.`,
      );
    }

    const nextConfidence = input.estimatedConfidence ?? existing.confidenceScore;
    const nextEngine = selectConfidenceRoutedEngine(nextConfidence);
    const nextStatus = input.status ?? existing.status;
    const nextVersion = existing.version + 1;
    const nowIso = new Date().toISOString();
    const wordBoxesJson = JSON.stringify(existing.wordBoxes);
    const payload = `${tenantId}:${id}:${existing.filename}:${existing.mimeType}:${nextEngine}:${nextConfidence}:${wordBoxesJson}:${existing.markdownTables}:${nextStatus}:${nextVersion}`;
    const auditChecksum = await sha256Hex(payload);
    const ocrHmac = await hmacSha256Hex(this.signingSecret, `${payload}:${auditChecksum}`);

    const res = await this.db
      .prepare(
        `UPDATE f30_ocr_extraction_jobs
         SET routed_engine = ?, confidence_score = ?, status = ?,
             audit_checksum = ?, ocr_hmac = ?, version = ?, updated_at = ?
         WHERE id = ? AND tenant_id = ? AND version = ? AND deleted_at IS NULL`,
      )
      .bind(
        nextEngine,
        nextConfidence,
        nextStatus,
        auditChecksum,
        ocrHmac,
        nextVersion,
        nowIso,
        id,
        tenantId,
        input.expectedVersion,
      )
      .run();

    const changes = Number((res as unknown as { meta?: { changes?: number } }).meta?.changes ?? 0);
    if (changes === 0) {
      throw new OcrExtractionConflictError(`Concurrent modification detected on OCR job ${id}.`);
    }
    await this.appendLedger(tenantId, id, 'update', Date.now() - startedAt);
    const updated = await this.getById(tenantId, id);
    if (!updated) {
      throw new OcrExtractionNotFoundError(`OCR job ${id} disappeared after update.`);
    }
    return updated;
  }

  async softDelete(tenantId: string, id: string): Promise<void> {
    const startedAt = Date.now();
    const nowIso = new Date().toISOString();
    const res = await this.db
      .prepare(
        `UPDATE f30_ocr_extraction_jobs
         SET deleted_at = ?, updated_at = ?
         WHERE id = ? AND tenant_id = ? AND deleted_at IS NULL`,
      )
      .bind(nowIso, nowIso, id, tenantId)
      .run();
    const changes = Number((res as unknown as { meta?: { changes?: number } }).meta?.changes ?? 0);
    if (changes === 0) {
      throw new OcrExtractionNotFoundError(`OCR job ${id} not found for tenant ${tenantId}.`);
    }
    await this.appendLedger(tenantId, id, 'delete', Date.now() - startedAt);
  }

  async countUsageEvents(tenantId: string): Promise<number> {
    const row = await this.db
      .prepare('SELECT COUNT(*) AS cnt FROM f30_ocr_usage_ledger WHERE tenant_id = ?')
      .bind(tenantId)
      .first<{ cnt: number }>();
    return Number(row?.cnt ?? 0);
  }
}
