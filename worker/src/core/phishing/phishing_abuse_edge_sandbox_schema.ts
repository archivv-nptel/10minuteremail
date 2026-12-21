/**
 * Feature R25-F06: Phishing & Abuse Edge Sandbox — Schema & Validators
 *
 * Defines domain types, table row contracts, and strict runtime validators
 * for scanning inbound emails and updating analyst verdicts.
 */

export const R25_F06_FEATURE_ID = 'R25-F06' as const;
export const R25_F06_ROUTE_BASE =
  '/api/v2/10minuteremail/f06-phishing-abuse-edge-sandbox' as const;
export const R25_F06_CLOUDEVENT_TYPE =
  'com.aether.r25.f06_phishing_abuse_edge_sandbox.v1' as const;

export type PhishingVerdict = 'allow' | 'quarantine' | 'block';
export type PhishingRunStatus = 'completed' | 'reviewed' | 'deleted';
export type PhishingSignalCategory = 'homoglyph' | 'url' | 'credential' | 'attachment';
export type PhishingSignalSeverity = 'low' | 'medium' | 'high' | 'critical';
export type PhishingLedgerAction = 'scan' | 'verdict_update' | 'soft_delete';

export interface AttachmentMetadata {
  filename: string;
  contentType: string;
  sizeBytes: number;
}

export interface ScanEmailInput {
  senderEmail: string;
  subject: string;
  bodyText: string;
  urls: string[];
  attachments: AttachmentMetadata[];
}

export interface UpdateVerdictInput {
  verdict: PhishingVerdict;
  expectedVersion: number;
  analystNote?: string;
}

export interface PhishingSignal {
  code: string;
  category: PhishingSignalCategory;
  severity: PhishingSignalSeverity;
  rank: number;
  scoreContribution: number;
  detail: string;
}

export interface PhishingEvaluationResult {
  riskScore: number;
  verdict: PhishingVerdict;
  signals: PhishingSignal[];
  auditChecksum: string;
  quarantineHmac: string;
}

export interface PhishingSandboxRunRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  senderEmail: string;
  subject: string;
  /** Deduplicated HTTP(S) origins only; never navigate to them automatically. */
  urls: string[];
  riskScore: number;
  verdict: PhishingVerdict;
  signals: PhishingSignal[];
  auditChecksum: string;
  quarantineHmac: string;
  status: PhishingRunStatus;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export interface PhishingUsageLedgerRecord {
  id: string;
  tenantId: string;
  runId: string;
  action: PhishingLedgerAction;
  latencyMs: number;
  createdAt: string;
}

export type PhishingValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const VALID_VERDICTS = new Set<string>(['allow', 'quarantine', 'block']);
const MAX_URLS = 100;
const MAX_URL_LENGTH = 2048;
const MAX_ATTACHMENTS = 50;
const MAX_BODY_LENGTH = 200_000;
const MAX_SUBJECT_LENGTH = 500;
const MAX_ANALYST_NOTE_LENGTH = 1000;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export function validateScanEmailInput(
  input: unknown,
): PhishingValidationResult<ScanEmailInput> {
  if (!isPlainObject(input)) {
    return {
      ok: false,
      code: 'F06_INVALID_INPUT',
      message: 'Request body must be a JSON object.',
    };
  }

  const senderEmail =
    typeof input.senderEmail === 'string' ? input.senderEmail.trim() : '';
  if (
    senderEmail.length < 3 ||
    senderEmail.length > 320 ||
    !EMAIL_PATTERN.test(senderEmail)
  ) {
    return {
      ok: false,
      code: 'F06_INVALID_SENDER_EMAIL',
      message: 'senderEmail must be a valid email address (3-320 characters).',
    };
  }

  const subject = typeof input.subject === 'string' ? input.subject.trim() : '';
  if (subject.length === 0 || subject.length > MAX_SUBJECT_LENGTH) {
    return {
      ok: false,
      code: 'F06_INVALID_SUBJECT',
      message: `subject must be a non-empty string up to ${String(MAX_SUBJECT_LENGTH)} characters.`,
    };
  }

  const bodyText = typeof input.bodyText === 'string' ? input.bodyText : '';
  if (bodyText.length === 0 || bodyText.length > MAX_BODY_LENGTH) {
    return {
      ok: false,
      code: 'F06_INVALID_BODY',
      message: `bodyText must be between 1 and ${String(MAX_BODY_LENGTH)} characters.`,
    };
  }

  const urls: string[] = [];
  if (input.urls !== undefined) {
    if (!Array.isArray(input.urls)) {
      return {
        ok: false,
        code: 'F06_INVALID_URLS',
        message: 'urls must be an array of strings when provided.',
      };
    }
    if (input.urls.length > MAX_URLS) {
      return {
        ok: false,
        code: 'F06_TOO_MANY_URLS',
        message: `urls may contain at most ${String(MAX_URLS)} entries.`,
      };
    }
    for (let i = 0; i < input.urls.length; i += 1) {
      const rawUrl = input.urls[i];
      if (typeof rawUrl !== 'string') {
        return {
          ok: false,
          code: 'F06_INVALID_URLS',
          message: `urls[${String(i)}] must be a string.`,
        };
      }
      const trimmed = rawUrl.trim();
      if (trimmed.length === 0 || trimmed.length > MAX_URL_LENGTH) {
        return {
          ok: false,
          code: 'F06_INVALID_URLS',
          message: `urls[${String(i)}] must be 1-${String(MAX_URL_LENGTH)} characters.`,
        };
      }
      urls.push(trimmed);
    }
  }

  const attachments: AttachmentMetadata[] = [];
  if (input.attachments !== undefined) {
    if (!Array.isArray(input.attachments)) {
      return {
        ok: false,
        code: 'F06_INVALID_ATTACHMENTS',
        message: 'attachments must be an array of attachment metadata objects.',
      };
    }
    if (input.attachments.length > MAX_ATTACHMENTS) {
      return {
        ok: false,
        code: 'F06_TOO_MANY_ATTACHMENTS',
        message: `attachments may contain at most ${String(MAX_ATTACHMENTS)} entries.`,
      };
    }
    for (let i = 0; i < input.attachments.length; i += 1) {
      const item = input.attachments[i];
      if (!isPlainObject(item)) {
        return {
          ok: false,
          code: 'F06_INVALID_ATTACHMENTS',
          message: `attachments[${String(i)}] must be an object.`,
        };
      }
      const filename =
        typeof item.filename === 'string' ? item.filename.trim() : '';
      const contentType =
        typeof item.contentType === 'string' ? item.contentType.trim() : '';
      const sizeBytes = item.sizeBytes;

      if (filename.length === 0 || filename.length > 255) {
        return {
          ok: false,
          code: 'F06_INVALID_ATTACHMENT_FILENAME',
          message: `attachments[${String(i)}].filename must be 1-255 characters.`,
        };
      }
      if (contentType.length === 0 || contentType.length > 128) {
        return {
          ok: false,
          code: 'F06_INVALID_ATTACHMENT_CONTENT_TYPE',
          message: `attachments[${String(i)}].contentType must be 1-128 characters.`,
        };
      }
      if (
        typeof sizeBytes !== 'number' ||
        !Number.isInteger(sizeBytes) ||
        sizeBytes < 0
      ) {
        return {
          ok: false,
          code: 'F06_INVALID_ATTACHMENT_SIZE',
          message: `attachments[${String(i)}].sizeBytes must be a non-negative integer.`,
        };
      }

      attachments.push({ filename, contentType, sizeBytes });
    }
  }

  return {
    ok: true,
    value: {
      senderEmail,
      subject,
      bodyText,
      urls,
      attachments,
    },
  };
}

export function validateUpdateVerdictInput(
  input: unknown,
): PhishingValidationResult<UpdateVerdictInput> {
  if (!isPlainObject(input)) {
    return {
      ok: false,
      code: 'F06_INVALID_INPUT',
      message: 'Request body must be a JSON object.',
    };
  }

  const verdict = typeof input.verdict === 'string' ? input.verdict.trim() : '';
  if (!VALID_VERDICTS.has(verdict)) {
    return {
      ok: false,
      code: 'F06_INVALID_VERDICT',
      message: 'verdict must be one of allow, quarantine, or block.',
    };
  }

  const expectedVersion = input.expectedVersion;
  if (
    typeof expectedVersion !== 'number' ||
    !Number.isInteger(expectedVersion) ||
    expectedVersion < 1
  ) {
    return {
      ok: false,
      code: 'F06_INVALID_VERSION',
      message: 'expectedVersion must be a positive integer.',
    };
  }

  let analystNote: string | undefined;
  if (input.analystNote !== undefined) {
    if (typeof input.analystNote !== 'string') {
      return {
        ok: false,
        code: 'F06_INVALID_ANALYST_NOTE',
        message: 'analystNote must be a string when provided.',
      };
    }
    const trimmedNote = input.analystNote.trim();
    if (trimmedNote.length > MAX_ANALYST_NOTE_LENGTH) {
      return {
        ok: false,
        code: 'F06_INVALID_ANALYST_NOTE',
        message: `analystNote must be at most ${String(MAX_ANALYST_NOTE_LENGTH)} characters.`,
      };
    }
    if (trimmedNote.length > 0) {
      analystNote = trimmedNote;
    }
  }

  return {
    ok: true,
    value: {
      verdict: verdict as PhishingVerdict,
      expectedVersion,
      ...(analystNote !== undefined ? { analystNote } : {}),
    },
  };
}
