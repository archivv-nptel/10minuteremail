export type PdfProfile = 'PDF/A-1b' | 'PDF/A-2b' | 'PDF/UA-1';
export type ExportJobStatus = 'queued' | 'archived';

export interface ReportSection {
  heading: string;
  body: string;
}

export interface CreateDocumentExportInput {
  templateName: string;
  brandTitle: string;
  pdfProfile: PdfProfile;
  sections: ReportSection[];
}

export interface UpdateDocumentExportInput {
  expectedVersion: number;
  brandTitle?: string;
  pdfProfile?: PdfProfile;
  sections?: ReportSection[];
  status?: ExportJobStatus;
}

export interface DocumentExportRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  templateName: string;
  brandTitle: string;
  pdfProfile: PdfProfile;
  artifactKind: 'html+ast';
  pdfReady: false;
  serializedHtml: string;
  astManifestJson: string;
  /** Digest of the HTML and AST, never of PDF bytes. */
  outputSha256: string;
  renderDurationMs: number;
  status: ExportJobStatus;
  auditChecksum: string;
  exportHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const PDF_PROFILES: readonly PdfProfile[] = ['PDF/A-1b', 'PDF/A-2b', 'PDF/UA-1'];
const EXPORT_JOB_STATUSES: readonly ExportJobStatus[] = ['queued', 'archived'];
const TEMPLATE_NAME_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9._-]*$/;

function validateSections(raw: unknown): ValidationResult<ReportSection[]> {
  if (!Array.isArray(raw) || raw.length === 0 || raw.length > 100) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'sections must be a non-empty array with at most 100 items.',
    };
  }
  const normalized: ReportSection[] = [];
  const encoder = new TextEncoder();
  let sourceBytes = 0;
  for (let i = 0; i < raw.length; i += 1) {
    const item = raw[i];
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: `sections[${i}] must be an object with heading and body.`,
      };
    }
    const obj = item as Record<string, unknown>;
    const heading = typeof obj.heading === 'string' ? obj.heading.trim() : '';
    if (heading.length === 0 || heading.length > 200) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: `sections[${i}].heading must be a non-empty string <= 200 chars.`,
      };
    }
    const body = typeof obj.body === 'string' ? obj.body.trim() : '';
    if (body.length === 0 || body.length > 20_000) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: `sections[${i}].body must be a non-empty string <= 20000 chars.`,
      };
    }
    sourceBytes += encoder.encode(heading).byteLength + encoder.encode(body).byteLength;
    if (sourceBytes > 256 * 1024) {
      return { ok: false, code: 'VALIDATION_ERROR', message: 'Sections must fit in 256 KiB of UTF-8 source text.' };
    }
    normalized.push({ heading, body });
  }
  return { ok: true, value: normalized };
}

export function validateCreateDocumentExportInput(
  raw: unknown,
): ValidationResult<CreateDocumentExportInput> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'Request body must be a JSON object.' };
  }
  const obj = raw as Record<string, unknown>;

  const templateName = typeof obj.templateName === 'string' ? obj.templateName.trim() : '';
  if (
    templateName.length === 0 ||
    templateName.length > 128 ||
    !TEMPLATE_NAME_REGEX.test(templateName)
  ) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'templateName must be 1-128 chars matching /^[a-zA-Z0-9][a-zA-Z0-9._-]*$/.',
    };
  }

  const brandTitle = typeof obj.brandTitle === 'string' ? obj.brandTitle.trim() : '';
  if (brandTitle.length === 0 || brandTitle.length > 200) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'brandTitle must be a non-empty string <= 200 chars.',
    };
  }

  const rawProfile = obj.pdfProfile === undefined ? 'PDF/A-1b' : obj.pdfProfile;
  if (typeof rawProfile !== 'string' || !PDF_PROFILES.includes(rawProfile as PdfProfile)) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'pdfProfile must be PDF/A-1b, PDF/A-2b, or PDF/UA-1.',
    };
  }

  const sectionsResult = validateSections(obj.sections);
  if (!sectionsResult.ok) {
    return sectionsResult;
  }

  return {
    ok: true,
    value: {
      templateName,
      brandTitle,
      pdfProfile: rawProfile as PdfProfile,
      sections: sectionsResult.value,
    },
  };
}

export function validateUpdateDocumentExportInput(
  raw: unknown,
): ValidationResult<UpdateDocumentExportInput> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'Update body must be a JSON object.' };
  }
  const obj = raw as Record<string, unknown>;

  if (
    typeof obj.expectedVersion !== 'number' ||
    !Number.isInteger(obj.expectedVersion) ||
    obj.expectedVersion < 1
  ) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'expectedVersion must be an integer >= 1.',
    };
  }

  const result: UpdateDocumentExportInput = { expectedVersion: obj.expectedVersion };
  let hasField = false;

  if (obj.brandTitle !== undefined) {
    const brandTitle = typeof obj.brandTitle === 'string' ? obj.brandTitle.trim() : '';
    if (brandTitle.length === 0 || brandTitle.length > 200) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: 'brandTitle must be a non-empty string <= 200 chars.',
      };
    }
    result.brandTitle = brandTitle;
    hasField = true;
  }

  if (obj.pdfProfile !== undefined) {
    if (
      typeof obj.pdfProfile !== 'string' ||
      !PDF_PROFILES.includes(obj.pdfProfile as PdfProfile)
    ) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: 'pdfProfile must be PDF/A-1b, PDF/A-2b, or PDF/UA-1.',
      };
    }
    result.pdfProfile = obj.pdfProfile as PdfProfile;
    hasField = true;
  }

  if (obj.sections !== undefined) {
    const sectionsResult = validateSections(obj.sections);
    if (!sectionsResult.ok) {
      return sectionsResult;
    }
    result.sections = sectionsResult.value;
    hasField = true;
  }

  if (obj.status !== undefined) {
    if (
      typeof obj.status !== 'string' ||
      !EXPORT_JOB_STATUSES.includes(obj.status as ExportJobStatus)
    ) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: 'status must be queued or archived.',
      };
    }
    result.status = obj.status as ExportJobStatus;
    hasField = true;
  }

  if (!hasField) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'At least one of brandTitle, pdfProfile, sections, or status is required.',
    };
  }

  return { ok: true, value: result };
}
