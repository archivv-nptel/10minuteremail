export type SyncState = "indexed" | "reindexing" | "stale";

export const SYNC_STATES: readonly SyncState[] = [
  "indexed",
  "reindexing",
  "stale",
] as const;

export type SearchUsageAction = "index" | "update" | "delete" | "search";

export interface ValidationSuccess<T> {
  ok: true;
  value: T;
}

export interface ValidationFailure {
  ok: false;
  code: string;
  message: string;
}

export type ValidationResult<T> = ValidationSuccess<T> | ValidationFailure;

export interface IndexDocumentInput {
  indexName: string;
  documentId: string;
  title: string;
  bodyText: string;
  vector: number[];
}

export interface UpdateCheckpointInput {
  expectedVersion: number;
  syncState?: SyncState;
  title?: string;
  bodyText?: string;
}

export interface HybridSearchInput {
  queryText: string;
  queryVector?: number[];
  indexName?: string;
  topK: number;
  rrfK: number;
}

export interface SearchSyncCheckpointRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  index_name: string;
  document_id: string;
  title: string;
  body_text: string;
  vector_json: string;
  sync_state: SyncState;
  checkpoint_seq: number;
  audit_checksum: string;
  index_hmac: string;
  version: number;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

export interface SearchSyncCheckpointRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  indexName: string;
  documentId: string;
  title: string;
  bodyText: string;
  vector: number[];
  syncState: SyncState;
  checkpointSeq: number;
  auditChecksum: string;
  indexHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export interface SearchUsageLedgerRow {
  id: string;
  tenant_id: string;
  checkpoint_id: string | null;
  action: SearchUsageAction;
  latency_ms: number;
  created_at: string;
}

export interface SearchUsageLedgerRecord {
  id: string;
  tenantId: string;
  checkpointId: string | null;
  action: SearchUsageAction;
  latencyMs: number;
  createdAt: string;
}

export interface HybridRankableDocument {
  id: string;
  indexName: string;
  documentId: string;
  title: string;
  bodyText: string;
  vector: readonly number[];
}

export interface RankHybridOptions {
  queryText: string;
  queryVector?: readonly number[];
  topK?: number;
  rrfK?: number;
}

export interface HybridRankedDocument {
  id: string;
  indexName: string;
  documentId: string;
  title: string;
  bodyText: string;
  bm25Score: number;
  vectorScore: number;
  lexicalRank: number;
  vectorRank: number;
  rrfScore: number;
}

export const F14_SEARCH_SYNC_CHECKPOINTS_DDL = `
CREATE TABLE IF NOT EXISTS f14_search_sync_checkpoints (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT,
  index_name TEXT NOT NULL,
  document_id TEXT NOT NULL,
  title TEXT NOT NULL,
  body_text TEXT NOT NULL,
  vector_json TEXT NOT NULL,
  sync_state TEXT NOT NULL,
  checkpoint_seq INTEGER NOT NULL,
  audit_checksum TEXT NOT NULL,
  index_hmac TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  deleted_at TEXT
);
`.trim();

export const F14_SEARCH_USAGE_LEDGER_DDL = `
CREATE TABLE IF NOT EXISTS f14_search_usage_ledger (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  checkpoint_id TEXT,
  action TEXT NOT NULL,
  latency_ms INTEGER NOT NULL,
  created_at TEXT NOT NULL
);
`.trim();

export const F14_SCHEMA_STATEMENTS: readonly string[] = [
  F14_SEARCH_SYNC_CHECKPOINTS_DDL,
  F14_SEARCH_USAGE_LEDGER_DDL,
  "CREATE UNIQUE INDEX IF NOT EXISTS idx_f14_checkpoints_tenant_idem ON f14_search_sync_checkpoints (tenant_id, idempotency_key) WHERE idempotency_key IS NOT NULL;",
  "CREATE INDEX IF NOT EXISTS idx_f14_checkpoints_tenant_active ON f14_search_sync_checkpoints (tenant_id, deleted_at, checkpoint_seq DESC);",
  "CREATE INDEX IF NOT EXISTS idx_f14_search_tenant_seq ON f14_search_sync_checkpoints (tenant_id, checkpoint_seq DESC);",
  "CREATE INDEX IF NOT EXISTS idx_f14_search_document_latest ON f14_search_sync_checkpoints (tenant_id, index_name, document_id, checkpoint_seq DESC, created_at DESC, id DESC);",
  "CREATE INDEX IF NOT EXISTS idx_f14_usage_ledger_tenant ON f14_search_usage_ledger (tenant_id, created_at DESC);",
] as const;

const SLUG_PATTERN = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const MIN_VECTOR_DIM = 4;
const MAX_VECTOR_DIM = 64;
export const MAX_BODY_TEXT_BYTES = 131_072;
const bodyEncoder = new TextEncoder();
const DEFAULT_TOP_K = 10;
const MAX_TOP_K = 50;
const DEFAULT_RRF_K = 60;
const MAX_RRF_K = 1000;
const BM25_K1 = 1.5;
const BM25_B = 0.75;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function fail(code: string, message: string): ValidationFailure {
  return { ok: false, code, message };
}

export function normalizeUnitVector(vector: readonly number[]): number[] | null {
  if (vector.length === 0) {
    return null;
  }
  let sumSquares = 0;
  for (let i = 0; i < vector.length; i += 1) {
    const v = vector[i];
    if (typeof v !== "number" || !Number.isFinite(v)) {
      return null;
    }
    sumSquares += v * v;
  }
  const norm = Math.sqrt(sumSquares);
  if (!Number.isFinite(norm) || norm <= 0) {
    return null;
  }
  const normalized: number[] = new Array<number>(vector.length);
  for (let i = 0; i < vector.length; i += 1) {
    normalized[i] = vector[i] / norm;
  }
  return normalized;
}

export function quantizeVectorInt8(unitVector: readonly number[]): Int8Array {
  const quantized = new Int8Array(unitVector.length);
  for (let i = 0; i < unitVector.length; i += 1) {
    const clamped = Math.max(-1, Math.min(1, unitVector[i]));
    quantized[i] = Math.round(clamped * 127);
  }
  return quantized;
}

export function quantizedCosineSimilarity(
  a: readonly number[],
  b: readonly number[],
): number {
  if (a.length === 0 || a.length !== b.length) {
    return 0;
  }
  const normA = normalizeUnitVector(a);
  const normB = normalizeUnitVector(b);
  if (normA === null || normB === null) {
    return 0;
  }
  const qA = quantizeVectorInt8(normA);
  const qB = quantizeVectorInt8(normB);

  let dot = 0;
  let magA = 0;
  let magB = 0;
  for (let i = 0; i < qA.length; i += 1) {
    const va = qA[i];
    const vb = qB[i];
    dot += va * vb;
    magA += va * va;
    magB += vb * vb;
  }
  const denom = Math.sqrt(magA) * Math.sqrt(magB);
  if (!Number.isFinite(denom) || denom <= 0) {
    return 0;
  }
  const similarity = dot / denom;
  return Math.max(-1, Math.min(1, similarity));
}

function validateVectorArray(
  raw: unknown,
  fieldName: string,
): ValidationResult<number[]> {
  if (!Array.isArray(raw)) {
    return fail("INVALID_VECTOR", `${fieldName} must be an array of numbers`);
  }
  if (raw.length < MIN_VECTOR_DIM || raw.length > MAX_VECTOR_DIM) {
    return fail(
      "INVALID_VECTOR_LENGTH",
      `${fieldName} length must be between ${MIN_VECTOR_DIM} and ${MAX_VECTOR_DIM}`,
    );
  }
  const values: number[] = [];
  for (let i = 0; i < raw.length; i += 1) {
    const item = raw[i];
    if (typeof item !== "number" || !Number.isFinite(item)) {
      return fail(
        "INVALID_VECTOR_VALUE",
        `${fieldName}[${i}] must be a finite number`,
      );
    }
    values.push(item);
  }
  const normalized = normalizeUnitVector(values);
  if (normalized === null) {
    return fail(
      "ZERO_NORM_VECTOR",
      `${fieldName} must have a non-zero Euclidean norm`,
    );
  }
  return { ok: true, value: normalized };
}

export function validateIndexDocumentInput(
  raw: unknown,
): ValidationResult<IndexDocumentInput> {
  if (!isRecord(raw)) {
    return fail("INVALID_PAYLOAD", "Index document input must be an object");
  }

  if (typeof raw.indexName !== "string") {
    return fail("INVALID_INDEX_NAME", "indexName must be a string");
  }
  const indexName = raw.indexName.trim();
  if (!SLUG_PATTERN.test(indexName)) {
    return fail(
      "INVALID_INDEX_NAME",
      "indexName must be a non-empty lowercase slug (a-z, 0-9, _, -)",
    );
  }

  if (typeof raw.documentId !== "string" || raw.documentId.trim().length === 0) {
    return fail("INVALID_DOCUMENT_ID", "documentId must be a non-empty string");
  }
  const documentId = raw.documentId.trim();
  if (documentId.length > 256) {
    return fail("INVALID_DOCUMENT_ID", "documentId exceeds 256 characters");
  }

  if (typeof raw.title !== "string" || raw.title.trim().length === 0) {
    return fail("INVALID_TITLE", "title must be a non-empty string");
  }
  const title = raw.title.trim();
  if (title.length > 512) {
    return fail("INVALID_TITLE", "title exceeds 512 characters");
  }

  if (typeof raw.bodyText !== "string" || raw.bodyText.trim().length === 0) {
    return fail("INVALID_BODY_TEXT", "bodyText must be a non-empty string");
  }
  const bodyText = raw.bodyText.trim();
  if (bodyText.length > 65536) {
    return fail("INVALID_BODY_TEXT", "bodyText exceeds 65536 characters");
  }
  if (bodyEncoder.encode(bodyText).byteLength > MAX_BODY_TEXT_BYTES) {
    return fail("INVALID_BODY_TEXT", "bodyText exceeds 128 KiB of UTF-8 text");
  }

  const vectorCheck = validateVectorArray(raw.vector, "vector");
  if (!vectorCheck.ok) {
    return vectorCheck;
  }

  return {
    ok: true,
    value: {
      indexName,
      documentId,
      title,
      bodyText,
      vector: vectorCheck.value,
    },
  };
}

export function validateUpdateCheckpointInput(
  raw: unknown,
): ValidationResult<UpdateCheckpointInput> {
  if (!isRecord(raw)) {
    return fail("INVALID_PAYLOAD", "Update checkpoint input must be an object");
  }

  if (
    typeof raw.expectedVersion !== "number" ||
    !Number.isInteger(raw.expectedVersion) ||
    raw.expectedVersion < 1
  ) {
    return fail(
      "INVALID_EXPECTED_VERSION",
      "expectedVersion must be an integer >= 1",
    );
  }

  const result: UpdateCheckpointInput = {
    expectedVersion: raw.expectedVersion,
  };
  let hasField = false;

  if (raw.syncState !== undefined) {
    if (
      typeof raw.syncState !== "string" ||
      !SYNC_STATES.includes(raw.syncState as SyncState)
    ) {
      return fail(
        "INVALID_SYNC_STATE",
        "syncState must be one of indexed, reindexing, or stale",
      );
    }
    result.syncState = raw.syncState as SyncState;
    hasField = true;
  }

  if (raw.title !== undefined) {
    if (typeof raw.title !== "string" || raw.title.trim().length === 0) {
      return fail("INVALID_TITLE", "title must be a non-empty string");
    }
    const trimmedTitle = raw.title.trim();
    if (trimmedTitle.length > 512) {
      return fail("INVALID_TITLE", "title exceeds 512 characters");
    }
    result.title = trimmedTitle;
    hasField = true;
  }

  if (raw.bodyText !== undefined) {
    if (typeof raw.bodyText !== "string" || raw.bodyText.trim().length === 0) {
      return fail("INVALID_BODY_TEXT", "bodyText must be a non-empty string");
    }
    const trimmedBody = raw.bodyText.trim();
    if (trimmedBody.length > 65536) {
      return fail("INVALID_BODY_TEXT", "bodyText exceeds 65536 characters");
    }
    if (bodyEncoder.encode(trimmedBody).byteLength > MAX_BODY_TEXT_BYTES) {
      return fail("INVALID_BODY_TEXT", "bodyText exceeds 128 KiB of UTF-8 text");
    }
    result.bodyText = trimmedBody;
    hasField = true;
  }

  if (!hasField) {
    return fail(
      "EMPTY_UPDATE",
      "At least one of syncState, title, or bodyText must be provided",
    );
  }

  return { ok: true, value: result };
}

export function validateHybridSearchInput(
  raw: unknown,
): ValidationResult<HybridSearchInput> {
  if (!isRecord(raw)) {
    return fail("INVALID_PAYLOAD", "Hybrid search input must be an object");
  }

  if (typeof raw.queryText !== "string" || raw.queryText.trim().length === 0) {
    return fail("INVALID_QUERY_TEXT", "queryText must be a non-empty string");
  }
  const queryText = raw.queryText.trim();
  if (queryText.length > 2048) {
    return fail("INVALID_QUERY_TEXT", "queryText exceeds 2048 characters");
  }

  let queryVector: number[] | undefined;
  if (raw.queryVector !== undefined) {
    const vectorCheck = validateVectorArray(raw.queryVector, "queryVector");
    if (!vectorCheck.ok) {
      return vectorCheck;
    }
    queryVector = vectorCheck.value;
  }

  let indexName: string | undefined;
  if (raw.indexName !== undefined) {
    if (typeof raw.indexName !== "string") {
      return fail("INVALID_INDEX_NAME", "indexName must be a string");
    }
    const trimmedIndex = raw.indexName.trim();
    if (!SLUG_PATTERN.test(trimmedIndex)) {
      return fail(
        "INVALID_INDEX_NAME",
        "indexName must be a non-empty lowercase slug (a-z, 0-9, _, -)",
      );
    }
    indexName = trimmedIndex;
  }

  let topK = DEFAULT_TOP_K;
  if (raw.topK !== undefined) {
    if (
      typeof raw.topK !== "number" ||
      !Number.isInteger(raw.topK) ||
      raw.topK < 1 ||
      raw.topK > MAX_TOP_K
    ) {
      return fail(
        "INVALID_TOP_K",
        `topK must be an integer between 1 and ${MAX_TOP_K}`,
      );
    }
    topK = raw.topK;
  }

  let rrfK = DEFAULT_RRF_K;
  if (raw.rrfK !== undefined) {
    if (
      typeof raw.rrfK !== "number" ||
      !Number.isInteger(raw.rrfK) ||
      raw.rrfK < 1 ||
      raw.rrfK > MAX_RRF_K
    ) {
      return fail(
        "INVALID_RRF_K",
        `rrfK must be an integer between 1 and ${MAX_RRF_K}`,
      );
    }
    rrfK = raw.rrfK;
  }

  const value: HybridSearchInput = {
    queryText,
    topK,
    rrfK,
  };
  if (queryVector !== undefined) {
    value.queryVector = queryVector;
  }
  if (indexName !== undefined) {
    value.indexName = indexName;
  }

  return { ok: true, value };
}

export function tokenizeText(text: string): string[] {
  return text
    .normalize("NFC")
    .toLowerCase()
    .split(/[^\p{L}\p{M}\p{N}]+/u)
    .filter((token) => token.length > 0);
}

interface ScoredCandidate {
  doc: HybridRankableDocument;
  bm25Score: number;
  vectorScore: number;
  lexicalRank: number;
  vectorRank: number;
  rrfScore: number;
}

export function rankHybridDocuments(
  documents: readonly HybridRankableDocument[],
  options: RankHybridOptions,
): HybridRankedDocument[] {
  if (documents.length === 0) {
    return [];
  }

  const topK =
    options.topK !== undefined && Number.isInteger(options.topK) && options.topK > 0
      ? Math.min(options.topK, MAX_TOP_K)
      : DEFAULT_TOP_K;
  const rrfK =
    options.rrfK !== undefined && Number.isInteger(options.rrfK) && options.rrfK > 0
      ? options.rrfK
      : DEFAULT_RRF_K;

  const queryTokens = Array.from(new Set(tokenizeText(options.queryText)));
  const normalizedQueryVector =
    options.queryVector !== undefined
      ? normalizeUnitVector(options.queryVector)
      : null;

  const docTermFreqs: Map<string, number>[] = [];
  const docLengths: number[] = [];
  const docFreq = new Map<string, number>();
  let totalDocLength = 0;

  for (let i = 0; i < documents.length; i += 1) {
    const doc = documents[i];
    const titleTokens = tokenizeText(doc.title);
    const bodyTokens = tokenizeText(doc.bodyText);
    const combinedTokens = [...titleTokens, ...titleTokens, ...bodyTokens];

    const tfMap = new Map<string, number>();
    for (let j = 0; j < combinedTokens.length; j += 1) {
      const token = combinedTokens[j];
      tfMap.set(token, (tfMap.get(token) ?? 0) + 1);
    }

    for (const uniqueTerm of tfMap.keys()) {
      docFreq.set(uniqueTerm, (docFreq.get(uniqueTerm) ?? 0) + 1);
    }

    docTermFreqs.push(tfMap);
    docLengths.push(combinedTokens.length);
    totalDocLength += combinedTokens.length;
  }

  const corpusSize = documents.length;
  const avgDocLength = totalDocLength > 0 ? totalDocLength / corpusSize : 1;

  const candidates: ScoredCandidate[] = documents.map((doc, idx) => {
    const tfMap = docTermFreqs[idx];
    const dl = docLengths[idx];
    let bm25Score = 0;

    for (let q = 0; q < queryTokens.length; q += 1) {
      const term = queryTokens[q];
      const tf = tfMap.get(term) ?? 0;
      if (tf === 0) {
        continue;
      }
      const df = docFreq.get(term) ?? 0;
      const idf = Math.log((corpusSize - df + 0.5) / (df + 0.5) + 1);
      const numerator = tf * (BM25_K1 + 1);
      const denominator =
        tf + BM25_K1 * (1 - BM25_B + BM25_B * (dl / avgDocLength));
      bm25Score += idf * (numerator / denominator);
    }

    const vectorScore =
      normalizedQueryVector !== null
        ? quantizedCosineSimilarity(doc.vector, normalizedQueryVector)
        : 0;

    return {
      doc,
      bm25Score,
      vectorScore,
      lexicalRank: 0,
      vectorRank: 0,
      rrfScore: 0,
    };
  });

  const lexicalSorted = candidates.filter((item) => item.bm25Score > 0).sort((a, b) => {
    if (b.bm25Score !== a.bm25Score) {
      return b.bm25Score - a.bm25Score;
    }
    return a.doc.id.localeCompare(b.doc.id);
  });
  for (let i = 0; i < lexicalSorted.length; i += 1) {
    lexicalSorted[i].lexicalRank = i + 1;
  }

  if (normalizedQueryVector !== null) {
    const vectorSorted = candidates.filter((item) => item.vectorScore > 0).sort((a, b) => {
      if (b.vectorScore !== a.vectorScore) {
        return b.vectorScore - a.vectorScore;
      }
      if (b.bm25Score !== a.bm25Score) {
        return b.bm25Score - a.bm25Score;
      }
      return a.doc.id.localeCompare(b.doc.id);
    });
    for (let i = 0; i < vectorSorted.length; i += 1) {
      vectorSorted[i].vectorRank = i + 1;
    }
  }

  for (let i = 0; i < candidates.length; i += 1) {
    const candidate = candidates[i];
    candidate.rrfScore =
      (candidate.lexicalRank > 0 ? 1 / (rrfK + candidate.lexicalRank) : 0)
      + (candidate.vectorRank > 0 ? 1 / (rrfK + candidate.vectorRank) : 0);
  }

  candidates.sort((a, b) => {
    if (b.rrfScore !== a.rrfScore) {
      return b.rrfScore - a.rrfScore;
    }
    if (b.bm25Score !== a.bm25Score) {
      return b.bm25Score - a.bm25Score;
    }
    if (b.vectorScore !== a.vectorScore) {
      return b.vectorScore - a.vectorScore;
    }
    return a.doc.id.localeCompare(b.doc.id);
  });

  return candidates.filter((candidate) => candidate.rrfScore > 0).slice(0, topK).map((candidate) => ({
    id: candidate.doc.id,
    indexName: candidate.doc.indexName,
    documentId: candidate.doc.documentId,
    title: candidate.doc.title,
    bodyText: candidate.doc.bodyText,
    bm25Score: candidate.bm25Score,
    vectorScore: candidate.vectorScore,
    lexicalRank: candidate.lexicalRank,
    vectorRank: candidate.vectorRank,
    rrfScore: candidate.rrfScore,
  }));
}
