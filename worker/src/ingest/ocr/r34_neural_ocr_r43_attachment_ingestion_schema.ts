export type OcrEngine = 'tesseract_fast' | 'surya_layout' | 'paddle_ocr' | 'minicpm_v_fallback';
export type OcrJobStatus = 'queued' | 'completed' | 'needs_review' | 'archived';

export interface WordBoundingBox {
  word: string;
  page: number;
  x: number;
  y: number;
  w: number;
  h: number;
  confidence: number;
}

export interface CreateOcrExtractionInput {
  filename: string;
  mimeType: string;
  pageCount: number;
  rawTextLines: string[];
  estimatedConfidence: number;
}

export interface UpdateOcrExtractionInput {
  expectedVersion: number;
  status?: OcrJobStatus;
  estimatedConfidence?: number;
}

export interface OcrExtractionRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  filename: string;
  mimeType: string;
  pageCount: number;
  routedEngine: OcrEngine;
  confidenceScore: number;
  wordBoxes: WordBoundingBox[];
  markdownTables: string;
  perPageMs: number;
  status: OcrJobStatus;
  auditChecksum: string;
  ocrHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const ALLOWED_MIME_TYPES: readonly string[] = [
  'application/pdf',
  'image/png',
  'image/jpeg',
  'image/webp',
  'image/tiff',
];
const OCR_STATUSES: readonly OcrJobStatus[] = ['queued', 'completed', 'needs_review', 'archived'];

export function selectConfidenceRoutedEngine(confidence: number): OcrEngine {
  if (confidence >= 0.9) return 'tesseract_fast';
  if (confidence >= 0.78) return 'surya_layout';
  if (confidence >= 0.6) return 'paddle_ocr';
  return 'minicpm_v_fallback';
}

export function validateCreateOcrExtractionInput(raw: unknown): ValidationResult<CreateOcrExtractionInput> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'Request body must be a JSON object.' };
  }
  const obj = raw as Record<string, unknown>;
  const filename = typeof obj.filename === 'string' ? obj.filename.trim() : '';
  if (!filename || filename.length > 180 || filename.includes('..') || filename.includes('/') || filename.includes('\\')) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'filename must be a safe basename (1..180 chars).' };
  }
  const mimeType = typeof obj.mimeType === 'string' ? obj.mimeType.trim().toLowerCase() : '';
  if (!ALLOWED_MIME_TYPES.includes(mimeType)) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: `mimeType must be one of: ${ALLOWED_MIME_TYPES.join(', ')}.`,
    };
  }
  const pageCount = obj.pageCount === undefined ? 1 : obj.pageCount;
  if (typeof pageCount !== 'number' || !Number.isInteger(pageCount) || pageCount < 1 || pageCount > 500) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'pageCount must be an integer between 1 and 500.' };
  }
  if (!Array.isArray(obj.rawTextLines) || obj.rawTextLines.length === 0 || obj.rawTextLines.length > 200) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'rawTextLines must be a non-empty string array (<= 200 lines).' };
  }
  const rawTextLines: string[] = [];
  for (const line of obj.rawTextLines) {
    if (typeof line !== 'string' || line.length > 1000) {
      return { ok: false, code: 'VALIDATION_ERROR', message: 'Each line in rawTextLines must be a string <= 1000 chars.' };
    }
    rawTextLines.push(line);
  }
  const estimatedConfidence = obj.estimatedConfidence === undefined ? 0.92 : obj.estimatedConfidence;
  if (
    typeof estimatedConfidence !== 'number' ||
    !Number.isFinite(estimatedConfidence) ||
    estimatedConfidence < 0 ||
    estimatedConfidence > 1
  ) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'estimatedConfidence must be a number in [0, 1].' };
  }

  return {
    ok: true,
    value: {
      filename,
      mimeType,
      pageCount,
      rawTextLines,
      estimatedConfidence,
    },
  };
}

export function validateUpdateOcrExtractionInput(raw: unknown): ValidationResult<UpdateOcrExtractionInput> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'Request body must be a JSON object.' };
  }
  const obj = raw as Record<string, unknown>;
  if (
    typeof obj.expectedVersion !== 'number' ||
    !Number.isInteger(obj.expectedVersion) ||
    obj.expectedVersion < 1
  ) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'expectedVersion must be a positive integer.' };
  }
  const out: UpdateOcrExtractionInput = { expectedVersion: obj.expectedVersion };
  if (obj.status !== undefined) {
    const status = typeof obj.status === 'string' ? obj.status.trim() : '';
    if (!OCR_STATUSES.includes(status as OcrJobStatus)) {
      return { ok: false, code: 'VALIDATION_ERROR', message: 'status must be queued, completed, needs_review, or archived.' };
    }
    out.status = status as OcrJobStatus;
  }
  if (obj.estimatedConfidence !== undefined) {
    if (
      typeof obj.estimatedConfidence !== 'number' ||
      !Number.isFinite(obj.estimatedConfidence) ||
      obj.estimatedConfidence < 0 ||
      obj.estimatedConfidence > 1
    ) {
      return { ok: false, code: 'VALIDATION_ERROR', message: 'estimatedConfidence must be a number in [0, 1].' };
    }
    out.estimatedConfidence = obj.estimatedConfidence;
  }
  if (out.status === undefined && out.estimatedConfidence === undefined) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'At least one updatable field is required.' };
  }
  return { ok: true, value: out };
}
