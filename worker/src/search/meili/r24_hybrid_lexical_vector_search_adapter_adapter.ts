import {
  F14_SCHEMA_STATEMENTS,
  MAX_BODY_TEXT_BYTES,
  F14_SEARCH_SYNC_CHECKPOINTS_DDL,
  F14_SEARCH_USAGE_LEDGER_DDL,
  SYNC_STATES,
  normalizeUnitVector,
  quantizeVectorInt8,
  quantizedCosineSimilarity,
  rankHybridDocuments,
  tokenizeText,
  validateHybridSearchInput,
  validateIndexDocumentInput,
  validateUpdateCheckpointInput,
} from "./r24_hybrid_lexical_vector_search_adapter_schema.ts";
import type {
  HybridRankableDocument,
  HybridRankedDocument,
  HybridSearchInput,
  IndexDocumentInput,
  RankHybridOptions,
  SearchSyncCheckpointRecord,
  SearchSyncCheckpointRow,
  SearchUsageAction,
  SearchUsageLedgerRecord,
  SearchUsageLedgerRow,
  SyncState,
  UpdateCheckpointInput,
  ValidationFailure,
  ValidationResult,
  ValidationSuccess,
} from "./r24_hybrid_lexical_vector_search_adapter_schema.ts";

export {
  F14_SCHEMA_STATEMENTS,
  F14_SEARCH_SYNC_CHECKPOINTS_DDL,
  F14_SEARCH_USAGE_LEDGER_DDL,
  SYNC_STATES,
  normalizeUnitVector,
  quantizeVectorInt8,
  quantizedCosineSimilarity,
  rankHybridDocuments,
  tokenizeText,
  validateHybridSearchInput,
  validateIndexDocumentInput,
  validateUpdateCheckpointInput,
};

export type {
  HybridRankableDocument,
  HybridRankedDocument,
  HybridSearchInput,
  IndexDocumentInput,
  RankHybridOptions,
  SearchSyncCheckpointRecord,
  SearchSyncCheckpointRow,
  SearchUsageAction,
  SearchUsageLedgerRecord,
  SearchUsageLedgerRow,
  SyncState,
  UpdateCheckpointInput,
  ValidationFailure,
  ValidationResult,
  ValidationSuccess,
};

export class HybridSearchInputError extends Error {
  readonly status = 400;

  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "HybridSearchInputError";
    this.code = code;
  }
}

export class HybridSearchCapacityError extends Error {
  readonly code = "LOCAL_CORPUS_LIMIT";
  readonly status = 503;

  constructor() {
    super("The local search corpus exceeds its budget; narrow the index or use a configured search backend.");
    this.name = "HybridSearchCapacityError";
  }
}

export class HybridSearchBusyError extends Error {
  readonly code = "CHECKPOINT_RETRY_LIMIT";
  readonly status = 503;

  constructor() {
    super("Checkpoint indexing is busy; retry with the same idempotency key.");
    this.name = "HybridSearchBusyError";
  }
}

export class HybridSearchConflictError extends Error {
  readonly code: string;
  readonly status: number;
  readonly checkpointId: string;
  readonly expectedVersion: number;
  readonly actualVersion: number | null;

  constructor(
    checkpointId: string,
    expectedVersion: number,
    actualVersion: number | null,
    message?: string,
  ) {
    super(
      message ??
        `Optimistic lock conflict for checkpoint ${checkpointId}: expected version ${expectedVersion}, actual version ${actualVersion ?? "unknown"}`,
    );
    this.name = "HybridSearchConflictError";
    this.code = "HYBRID_SEARCH_CONFLICT";
    this.status = 409;
    this.checkpointId = checkpointId;
    this.expectedVersion = expectedVersion;
    this.actualVersion = actualVersion;
  }
}

export class HybridSearchNotFoundError extends Error {
  readonly code: string;
  readonly status: number;
  readonly checkpointId: string;

  constructor(checkpointId: string, message?: string) {
    super(message ?? `Search sync checkpoint not found: ${checkpointId}`);
    this.name = "HybridSearchNotFoundError";
    this.code = "HYBRID_SEARCH_NOT_FOUND";
    this.status = 404;
    this.checkpointId = checkpointId;
  }
}

export interface IndexDocumentResult {
  record: SearchSyncCheckpointRecord;
  replayed: boolean;
  latencyMs: number;
}

export interface DeleteCheckpointResult {
  deleted: true;
  id: string;
  deletedAt: string;
}

export interface HybridSearchResult {
  tenantId: string;
  queryText: string;
  totalCandidates: number;
  results: HybridRankedDocument[];
  latencyMs: number;
}

function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

export async function computeSha256Hex(payload: string): Promise<string> {
  const encoded = new TextEncoder().encode(payload);
  const digest = await crypto.subtle.digest("SHA-256", encoded);
  return bytesToHex(new Uint8Array(digest));
}

export async function computeHmacSha256Hex(
  secret: string,
  payload: string,
): Promise<string> {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(payload));
  return bytesToHex(new Uint8Array(signature));
}

function buildAuditPayload(params: {
  tenantId: string;
  indexName: string;
  documentId: string;
  title: string;
  bodyText: string;
  vectorJson: string;
  syncState: SyncState;
  checkpointSeq: number;
  version: number;
}): string {
  return JSON.stringify([
    params.tenantId,
    params.indexName,
    params.documentId,
    params.title,
    params.bodyText,
    params.vectorJson,
    params.syncState,
    params.checkpointSeq,
    params.version,
  ]);
}

function buildIndexHmacPayload(params: {
  id: string;
  tenantId: string;
  indexName: string;
  documentId: string;
  auditChecksum: string;
  version: number;
}): string {
  return [
    params.id,
    params.tenantId,
    params.indexName,
    params.documentId,
    params.auditChecksum,
    String(params.version),
  ].join("|");
}

export async function verifyCheckpointIntegrity(
  record: SearchSyncCheckpointRecord,
  signingSecret: string,
): Promise<boolean> {
  const expectedChecksum = await computeSha256Hex(
    buildAuditPayload({
      tenantId: record.tenantId,
      indexName: record.indexName,
      documentId: record.documentId,
      title: record.title,
      bodyText: record.bodyText,
      vectorJson: JSON.stringify(record.vector),
      syncState: record.syncState,
      checkpointSeq: record.checkpointSeq,
      version: record.version,
    }),
  );
  if (expectedChecksum !== record.auditChecksum) {
    return false;
  }
  const expectedHmac = await computeHmacSha256Hex(
    signingSecret,
    buildIndexHmacPayload({
      id: record.id,
      tenantId: record.tenantId,
      indexName: record.indexName,
      documentId: record.documentId,
      auditChecksum: expectedChecksum,
      version: record.version,
    }),
  );
  return expectedHmac === record.indexHmac;
}

function parseVectorJson(vectorJson: string): number[] {
  const parsed: unknown = JSON.parse(vectorJson);
  if (!Array.isArray(parsed)) {
    return [];
  }
  const out: number[] = [];
  for (let i = 0; i < parsed.length; i += 1) {
    const item = parsed[i];
    if (typeof item === "number" && Number.isFinite(item)) {
      out.push(item);
    }
  }
  return out;
}

function mapCheckpointRow(
  row: SearchSyncCheckpointRow,
): SearchSyncCheckpointRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    indexName: row.index_name,
    documentId: row.document_id,
    title: row.title,
    bodyText: row.body_text,
    vector: parseVectorJson(row.vector_json),
    syncState: row.sync_state,
    checkpointSeq: Number(row.checkpoint_seq),
    auditChecksum: row.audit_checksum,
    indexHmac: row.index_hmac,
    version: Number(row.version),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

function mapUsageLedgerRow(row: SearchUsageLedgerRow): SearchUsageLedgerRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    checkpointId: row.checkpoint_id,
    action: row.action,
    latencyMs: Number(row.latency_ms),
    createdAt: row.created_at,
  };
}

function assertNonEmptyId(value: string, label: string): string {
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    throw new Error(`${label} must be a non-empty string`);
  }
  return trimmed;
}

interface MaxSeqRow {
  max_seq: number | null;
}

export class HybridSearchAdapterRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    if (typeof signingSecret !== "string" || signingSecret.trim().length === 0) {
      throw new Error("signingSecret must be a non-empty string");
    }
    this.db = db;
    this.signingSecret = signingSecret;
  }

  async ensureSchema(): Promise<void> {
    for (let i = 0; i < F14_SCHEMA_STATEMENTS.length; i += 1) {
      await this.db.prepare(F14_SCHEMA_STATEMENTS[i]).run();
    }
  }

  private usageStatement(
    tenantId: string,
    checkpointId: string | null,
    action: SearchUsageAction,
    latencyMs: number,
    createdAt: string,
    onlyAfterMutation = false,
  ): D1PreparedStatement {
    const ledgerId = crypto.randomUUID();
    return this.db
      .prepare(
        `INSERT INTO f14_search_usage_ledger (
          id, tenant_id, checkpoint_id, action, latency_ms, created_at
        ) SELECT ?, ?, ?, ?, ?, ? ${onlyAfterMutation ? "WHERE changes() = 1" : ""}`,
      )
      .bind(
        ledgerId,
        tenantId,
        checkpointId,
        action,
        Math.max(0, Math.round(latencyMs)),
        createdAt,
      );
  }

  async indexDocument(
    tenantId: string,
    actorId: string,
    input: IndexDocumentInput,
    idempotencyKey?: string,
  ): Promise<IndexDocumentResult> {
    const validated = validateIndexDocumentInput(input);
    if (!validated.ok) throw new HybridSearchInputError(validated.code, validated.message);
    input = { ...validated.value, vector: input.vector };
    const startedAt = Date.now();
    const scopedTenantId = assertNonEmptyId(tenantId, "tenantId");
    assertNonEmptyId(actorId, "actorId");

    const normalizedKey =
      typeof idempotencyKey === "string" && idempotencyKey.trim().length > 0
        ? idempotencyKey.trim()
        : null;

    const normalizedVector = normalizeUnitVector(input.vector);
    if (normalizedVector === null) {
      throw new Error("vector must be a non-zero finite vector");
    }

    const vectorJson = JSON.stringify(normalizedVector);
    // SQLite compares and inserts in one statement; a stale sequence never becomes a row.
    for (let attempt = 0; attempt < 8; attempt += 1) {
      const seqRow = await this.db
        .prepare(
          `SELECT COALESCE(MAX(checkpoint_seq), 0) AS max_seq
           FROM f14_search_sync_checkpoints
           WHERE tenant_id = ?`,
        )
        .bind(scopedTenantId)
        .first<MaxSeqRow>();

      const checkpointSeq = Number(seqRow?.max_seq ?? 0) + 1;
      const id = crypto.randomUUID();
      const now = new Date().toISOString();
      const syncState: SyncState = "indexed";
      const version = 1;

      const auditChecksum = await computeSha256Hex(
        buildAuditPayload({
          tenantId: scopedTenantId,
          indexName: input.indexName,
          documentId: input.documentId,
          title: input.title,
          bodyText: input.bodyText,
          vectorJson,
          syncState,
          checkpointSeq,
          version,
        }),
      );

      const indexHmac = await computeHmacSha256Hex(
        this.signingSecret,
        buildIndexHmacPayload({
          id,
          tenantId: scopedTenantId,
          indexName: input.indexName,
          documentId: input.documentId,
          auditChecksum,
          version,
        }),
      );

      const insert = this.db
        .prepare(
          `INSERT INTO f14_search_sync_checkpoints (
            id, tenant_id, idempotency_key, index_name, document_id, title, body_text,
            vector_json, sync_state, checkpoint_seq, audit_checksum, index_hmac,
            version, created_at, updated_at, deleted_at
          ) SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL
          WHERE (SELECT COALESCE(MAX(checkpoint_seq), 0)
                 FROM f14_search_sync_checkpoints WHERE tenant_id = ?) = ?
          ON CONFLICT (tenant_id, idempotency_key) WHERE idempotency_key IS NOT NULL DO NOTHING`,
        )
        .bind(
          id,
          scopedTenantId,
          normalizedKey,
          input.indexName,
          input.documentId,
          input.title,
          input.bodyText,
          vectorJson,
          syncState,
          checkpointSeq,
          auditChecksum,
          indexHmac,
          version,
          now,
          now,
          scopedTenantId,
          checkpointSeq - 1,
        );
      const latencyMs = Math.max(0, Date.now() - startedAt);
      const [inserted] = await this.db.batch([
        insert, this.usageStatement(scopedTenantId, id, "index", latencyMs, now, true),
      ]);
      if (inserted.meta.changes === 0) {
        if (normalizedKey === null) continue;
        const existing = await this.db
          .prepare(
            `SELECT id, tenant_id, idempotency_key, index_name, document_id, title, body_text,
                    vector_json, sync_state, checkpoint_seq, audit_checksum, index_hmac,
                    version, created_at, updated_at, deleted_at
             FROM f14_search_sync_checkpoints
             WHERE tenant_id = ? AND idempotency_key = ?
             LIMIT 1`,
          )
          .bind(scopedTenantId, normalizedKey)
          .first<SearchSyncCheckpointRow>();

        if (!existing) continue;
        if (
          existing.deleted_at !== null || existing.version !== 1 ||
          existing.index_name !== input.indexName || existing.document_id !== input.documentId ||
          existing.title !== input.title || existing.body_text !== input.bodyText ||
          existing.vector_json !== vectorJson
        ) {
          throw new HybridSearchConflictError(existing.id, 1, existing.version,
            "Idempotency key has already been used for a different or superseded checkpoint.");
        }
        return { record: mapCheckpointRow(existing), replayed: true, latencyMs: Math.max(0, Date.now() - startedAt) };
      }

      return {
        record: {
          id,
          tenantId: scopedTenantId,
          idempotencyKey: normalizedKey,
          indexName: input.indexName,
          documentId: input.documentId,
          title: input.title,
          bodyText: input.bodyText,
          vector: normalizedVector,
          syncState,
          checkpointSeq,
          auditChecksum,
          indexHmac,
          version,
          createdAt: now,
          updatedAt: now,
          deletedAt: null,
        },
        replayed: false,
        latencyMs,
      };
    }
    throw new HybridSearchBusyError();
  }

  async listCheckpoints(
    tenantId: string,
    limit = 50,
  ): Promise<SearchSyncCheckpointRecord[]> {
    const scopedTenantId = assertNonEmptyId(tenantId, "tenantId");
    const safeLimit = Number.isInteger(limit)
      ? Math.max(1, Math.min(200, limit))
      : 50;

    const result = await this.db
      .prepare(
        `SELECT id, tenant_id, idempotency_key, index_name, document_id, title, body_text,
                vector_json, sync_state, checkpoint_seq, audit_checksum, index_hmac,
                version, created_at, updated_at, deleted_at
         FROM f14_search_sync_checkpoints
         WHERE tenant_id = ? AND deleted_at IS NULL
         ORDER BY checkpoint_seq DESC
         LIMIT ?`,
      )
      .bind(scopedTenantId, safeLimit)
      .all<SearchSyncCheckpointRow>();

    return result.results.map(mapCheckpointRow);
  }

  async getCheckpoint(
    tenantId: string,
    id: string,
  ): Promise<SearchSyncCheckpointRecord | null> {
    const scopedTenantId = assertNonEmptyId(tenantId, "tenantId");
    const checkpointId = assertNonEmptyId(id, "id");

    const row = await this.db
      .prepare(
        `SELECT id, tenant_id, idempotency_key, index_name, document_id, title, body_text,
                vector_json, sync_state, checkpoint_seq, audit_checksum, index_hmac,
                version, created_at, updated_at, deleted_at
         FROM f14_search_sync_checkpoints
         WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL
         LIMIT 1`,
      )
      .bind(scopedTenantId, checkpointId)
      .first<SearchSyncCheckpointRow>();

    return row !== null ? mapCheckpointRow(row) : null;
  }

  async updateCheckpoint(
    tenantId: string,
    actorId: string,
    id: string,
    input: UpdateCheckpointInput,
  ): Promise<SearchSyncCheckpointRecord> {
    const validated = validateUpdateCheckpointInput(input);
    if (!validated.ok) throw new HybridSearchInputError(validated.code, validated.message);
    input = validated.value;
    const startedAt = Date.now();
    const scopedTenantId = assertNonEmptyId(tenantId, "tenantId");
    assertNonEmptyId(actorId, "actorId");
    const checkpointId = assertNonEmptyId(id, "id");

    const existing = await this.getCheckpoint(scopedTenantId, checkpointId);
    if (existing === null) {
      throw new HybridSearchNotFoundError(checkpointId);
    }

    if (existing.version !== input.expectedVersion) {
      throw new HybridSearchConflictError(
        checkpointId,
        input.expectedVersion,
        existing.version,
      );
    }

    const nextTitle = input.title ?? existing.title;
    const nextBodyText = input.bodyText ?? existing.bodyText;
    const nextSyncState = input.syncState ?? existing.syncState;
    const nextVersion = existing.version + 1;
    const now = new Date().toISOString();
    const vectorJson = JSON.stringify(existing.vector);

    const auditChecksum = await computeSha256Hex(
      buildAuditPayload({
        tenantId: scopedTenantId,
        indexName: existing.indexName,
        documentId: existing.documentId,
        title: nextTitle,
        bodyText: nextBodyText,
        vectorJson,
        syncState: nextSyncState,
        checkpointSeq: existing.checkpointSeq,
        version: nextVersion,
      }),
    );

    const indexHmac = await computeHmacSha256Hex(
      this.signingSecret,
      buildIndexHmacPayload({
        id: existing.id,
        tenantId: scopedTenantId,
        indexName: existing.indexName,
        documentId: existing.documentId,
        auditChecksum,
        version: nextVersion,
      }),
    );

    const mutation = this.db
      .prepare(
        `UPDATE f14_search_sync_checkpoints
         SET title = ?, body_text = ?, sync_state = ?, audit_checksum = ?,
             index_hmac = ?, version = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND version = ? AND deleted_at IS NULL`,
      )
      .bind(
        nextTitle,
        nextBodyText,
        nextSyncState,
        auditChecksum,
        indexHmac,
        nextVersion,
        now,
        scopedTenantId,
        checkpointId,
        input.expectedVersion,
      );
    const [updateResult] = await this.db.batch([
      mutation,
      this.usageStatement(scopedTenantId, checkpointId, "update", Math.max(0, Date.now() - startedAt), now, true),
    ]);

    const changed = Number(updateResult.meta?.changes ?? 0);
    if (changed === 0) {
      throw new HybridSearchConflictError(
        checkpointId,
        input.expectedVersion,
        null,
      );
    }

    return {
      ...existing,
      title: nextTitle,
      bodyText: nextBodyText,
      syncState: nextSyncState,
      auditChecksum,
      indexHmac,
      version: nextVersion,
      updatedAt: now,
    };
  }

  async deleteCheckpoint(
    tenantId: string,
    actorId: string,
    id: string,
  ): Promise<DeleteCheckpointResult> {
    const startedAt = Date.now();
    const scopedTenantId = assertNonEmptyId(tenantId, "tenantId");
    assertNonEmptyId(actorId, "actorId");
    const checkpointId = assertNonEmptyId(id, "id");

    const existing = await this.getCheckpoint(scopedTenantId, checkpointId);
    if (existing === null) {
      throw new HybridSearchNotFoundError(checkpointId);
    }

    const now = new Date().toISOString();
    const mutation = this.db
      .prepare(
        `UPDATE f14_search_sync_checkpoints
         SET deleted_at = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL`,
      )
      .bind(now, now, scopedTenantId, checkpointId);
    const [deleteResult] = await this.db.batch([
      mutation,
      this.usageStatement(scopedTenantId, checkpointId, "delete", Math.max(0, Date.now() - startedAt), now, true),
    ]);

    const changed = Number(deleteResult.meta?.changes ?? 0);
    if (changed === 0) {
      throw new HybridSearchNotFoundError(checkpointId);
    }

    return {
      deleted: true,
      id: checkpointId,
      deletedAt: now,
    };
  }

  async hybridSearch(
    tenantId: string,
    input: HybridSearchInput,
  ): Promise<HybridSearchResult> {
    const validated = validateHybridSearchInput(input);
    if (!validated.ok) throw new HybridSearchInputError(validated.code, validated.message);
    input = { ...validated.value, queryVector: input.queryVector };
    const startedAt = Date.now();
    const scopedTenantId = assertNonEmptyId(tenantId, "tenantId");

    const maxCandidates = 128;
    const maxCorpusChars = 524_288;
    type LocalRow = Pick<SearchSyncCheckpointRow, "id" | "index_name" | "document_id"> & {
      title: string | null;
      body_text: string | null;
      vector_json: string | null;
    };
    const indexFilter = input.indexName === undefined ? "" : " AND index_name = ?";
    const bindings = input.indexName === undefined
      ? [scopedTenantId, maxCandidates + 1]
      : [scopedTenantId, input.indexName, maxCandidates + 1];
    // Pick the newest checkpoint before applying its tombstone, so deleted documents never fall back.
    const result = await this.db.prepare(
      `SELECT id, index_name, document_id,
              CASE WHEN length(CAST(title AS BLOB)) <= 2048 THEN title END AS title,
              CASE WHEN length(CAST(body_text AS BLOB)) <= ${MAX_BODY_TEXT_BYTES} THEN body_text END AS body_text,
              CASE WHEN length(CAST(vector_json AS BLOB)) <= 4096 THEN vector_json END AS vector_json
       FROM f14_search_sync_checkpoints AS current_checkpoint
       WHERE tenant_id = ?${indexFilter} AND deleted_at IS NULL
         AND id = (
           SELECT latest.id FROM f14_search_sync_checkpoints AS latest
           WHERE latest.tenant_id = current_checkpoint.tenant_id
             AND latest.index_name = current_checkpoint.index_name
             AND latest.document_id = current_checkpoint.document_id
           ORDER BY latest.checkpoint_seq DESC, latest.created_at DESC, latest.id DESC
           LIMIT 1
         )
       LIMIT ?`,
    ).bind(...bindings).all<LocalRow>();
    if (!result.success) throw new Error("Local search storage is unavailable.");
    const rows = result.results;
    const limitError = () => new HybridSearchCapacityError();
    // Never rank an arbitrary prefix: BM25 statistics and ranks depend on the
    // complete corpus. Oversized or incomplete inputs fail explicitly.
    if (rows.length > maxCandidates) throw limitError();

    let corpusChars = 0;
    const candidates: HybridRankableDocument[] = rows.map((row) => {
      if (row.title == null || row.body_text == null || row.vector_json == null) throw limitError();
      corpusChars += row.title.length + row.body_text.length + row.vector_json.length;
      if (corpusChars > maxCorpusChars) throw limitError();
      return {
        id: row.id,
        indexName: row.index_name,
        documentId: row.document_id,
        title: row.title,
        bodyText: row.body_text,
        vector: parseVectorJson(row.vector_json),
      };
    });

    const ranked = rankHybridDocuments(candidates, {
      queryText: input.queryText,
      queryVector: input.queryVector,
      topK: input.topK,
      rrfK: input.rrfK,
    });

    const latencyMs = Math.max(0, Date.now() - startedAt);
    const now = new Date().toISOString();
    await this.usageStatement(scopedTenantId, null, "search", latencyMs, now).run();

    return {
      tenantId: scopedTenantId,
      queryText: input.queryText,
      totalCandidates: candidates.length,
      results: ranked,
      latencyMs,
    };
  }

  async listUsageLedger(
    tenantId: string,
    limit = 100,
  ): Promise<SearchUsageLedgerRecord[]> {
    const scopedTenantId = assertNonEmptyId(tenantId, "tenantId");
    const safeLimit = Number.isInteger(limit)
      ? Math.max(1, Math.min(500, limit))
      : 100;

    const result = await this.db
      .prepare(
        `SELECT id, tenant_id, checkpoint_id, action, latency_ms, created_at
         FROM f14_search_usage_ledger
         WHERE tenant_id = ?
         ORDER BY created_at DESC
         LIMIT ?`,
      )
      .bind(scopedTenantId, safeLimit)
      .all<SearchUsageLedgerRow>();

    return result.results.map(mapUsageLedgerRow);
  }
}
