/**
 * Feature R25-F07: Transactional Template & Batch API — Schema & Validators
 *
 * Strict TypeScript & Node --experimental-strip-types compatible.
 * Zero `any`, zero unused variables.
 */

export const R25_F07_FEATURE_ID = 'R25-F07' as const;
export const R25_F07_ROUTE_BASE =
  '/api/v2/10minuteremail/transactional-template-batch-api' as const;
export const R25_F07_CLOUDEVENT_TYPE =
  'com.aether.r25.transactional_template_batch_api.v1' as const;

export const MAX_BATCH_RECIPIENTS = 500 as const;
export const MIN_MAX_RETRIES = 1 as const;
export const MAX_MAX_RETRIES = 8 as const;

export type TransactionalBatchStatus =
  | 'queued'
  | 'dispatched'
  | 'paused'
  | 'cancelled';

export interface TransactionalRecipient {
  email: string;
  variables?: Record<string, string>;
}

export interface CreateBatchInput {
  templateName: string;
  subjectTemplate: string;
  htmlTemplate: string;
  recipients: TransactionalRecipient[];
  maxRetries?: number;
}

export interface UpdateBatchInput {
  status: TransactionalBatchStatus;
  expectedVersion: number;
  subjectTemplate?: string;
}

export interface TransactionalBatchRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  templateName: string;
  subjectTemplate: string;
  htmlTemplate: string;
  recipients: TransactionalRecipient[];
  renderedCount: number;
  status: TransactionalBatchStatus;
  backoffScheduleMs: number[];
  auditChecksum: string;
  webhookHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export interface TransactionalUsageLedgerEntry {
  id: string;
  tenantId: string;
  batchId: string;
  action: string;
  recipientCount: number;
  latencyMs: number;
  createdAt: string;
}

export type TransactionalValidation<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const VALID_BATCH_STATUSES = new Set<string>([
  'queued',
  'dispatched',
  'paused',
  'cancelled',
]);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

export function validateCreateBatchInput(
  input: unknown,
): TransactionalValidation<CreateBatchInput> {
  if (!isPlainObject(input)) {
    return {
      ok: false,
      code: 'R25_F07_INVALID_INPUT',
      message: 'Body must be a JSON object.',
    };
  }

  const templateName =
    typeof input.templateName === 'string' ? input.templateName.trim() : '';
  if (templateName.length < 1 || templateName.length > 128) {
    return {
      ok: false,
      code: 'R25_F07_INVALID_TEMPLATE_NAME',
      message: 'templateName must be 1-128 characters.',
    };
  }

  const subjectTemplate =
    typeof input.subjectTemplate === 'string' ? input.subjectTemplate.trim() : '';
  if (subjectTemplate.length < 1 || subjectTemplate.length > 512) {
    return {
      ok: false,
      code: 'R25_F07_INVALID_SUBJECT_TEMPLATE',
      message: 'subjectTemplate must be 1-512 characters.',
    };
  }

  const htmlTemplate =
    typeof input.htmlTemplate === 'string' ? input.htmlTemplate : '';
  if (htmlTemplate.trim().length === 0 || htmlTemplate.length > 262_144) {
    return {
      ok: false,
      code: 'R25_F07_INVALID_HTML_TEMPLATE',
      message: 'htmlTemplate must be 1-262144 characters.',
    };
  }

  if (
    !Array.isArray(input.recipients) ||
    input.recipients.length === 0 ||
    input.recipients.length > MAX_BATCH_RECIPIENTS
  ) {
    return {
      ok: false,
      code: 'R25_F07_INVALID_RECIPIENTS',
      message: `recipients must be a non-empty array of at most ${String(MAX_BATCH_RECIPIENTS)} entries.`,
    };
  }

  const normalizedRecipients: TransactionalRecipient[] = [];
  for (let i = 0; i < input.recipients.length; i += 1) {
    const rawRecipient = input.recipients[i];
    if (!isPlainObject(rawRecipient)) {
      return {
        ok: false,
        code: 'R25_F07_INVALID_RECIPIENT',
        message: `recipients[${String(i)}] must be an object.`,
      };
    }

    const email =
      typeof rawRecipient.email === 'string' ? rawRecipient.email.trim() : '';
    if (email.length === 0 || email.length > 320 || !EMAIL_PATTERN.test(email)) {
      return {
        ok: false,
        code: 'R25_F07_INVALID_RECIPIENT_EMAIL',
        message: `recipients[${String(i)}].email must be a valid email address.`,
      };
    }

    if (rawRecipient.variables !== undefined) {
      if (!isPlainObject(rawRecipient.variables)) {
        return {
          ok: false,
          code: 'R25_F07_INVALID_RECIPIENT_VARIABLES',
          message: `recipients[${String(i)}].variables must be a string map.`,
        };
      }
      const cleanVars: Record<string, string> = {};
      for (const [k, v] of Object.entries(rawRecipient.variables)) {
        if (typeof v !== 'string') {
          return {
            ok: false,
            code: 'R25_F07_INVALID_RECIPIENT_VARIABLES',
            message: `recipients[${String(i)}].variables.${k} must be a string.`,
          };
        }
        cleanVars[k] = v;
      }
      normalizedRecipients.push({ email, variables: cleanVars });
    } else {
      normalizedRecipients.push({ email });
    }
  }

  let maxRetries: number | undefined;
  if (input.maxRetries !== undefined) {
    if (
      typeof input.maxRetries !== 'number' ||
      !Number.isInteger(input.maxRetries) ||
      input.maxRetries < MIN_MAX_RETRIES ||
      input.maxRetries > MAX_MAX_RETRIES
    ) {
      return {
        ok: false,
        code: 'R25_F07_INVALID_MAX_RETRIES',
        message: `maxRetries must be an integer between ${String(MIN_MAX_RETRIES)} and ${String(MAX_MAX_RETRIES)}.`,
      };
    }
    maxRetries = input.maxRetries;
  }

  const value: CreateBatchInput = {
    templateName,
    subjectTemplate,
    htmlTemplate,
    recipients: normalizedRecipients,
    ...(maxRetries !== undefined ? { maxRetries } : {}),
  };

  return { ok: true, value };
}

export function validateUpdateBatchInput(
  input: unknown,
): TransactionalValidation<UpdateBatchInput> {
  if (!isPlainObject(input)) {
    return {
      ok: false,
      code: 'R25_F07_INVALID_INPUT',
      message: 'Body must be a JSON object.',
    };
  }

  const status = typeof input.status === 'string' ? input.status : '';
  if (!VALID_BATCH_STATUSES.has(status)) {
    return {
      ok: false,
      code: 'R25_F07_INVALID_STATUS',
      message: 'status must be queued, dispatched, paused, or cancelled.',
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
      code: 'R25_F07_INVALID_VERSION',
      message: 'expectedVersion must be a positive integer.',
    };
  }

  let subjectTemplate: string | undefined;
  if (input.subjectTemplate !== undefined) {
    if (typeof input.subjectTemplate !== 'string') {
      return {
        ok: false,
        code: 'R25_F07_INVALID_SUBJECT_TEMPLATE',
        message: 'subjectTemplate must be a string.',
      };
    }
    const trimmed = input.subjectTemplate.trim();
    if (trimmed.length < 1 || trimmed.length > 512) {
      return {
        ok: false,
        code: 'R25_F07_INVALID_SUBJECT_TEMPLATE',
        message: 'subjectTemplate must be 1-512 characters.',
      };
    }
    subjectTemplate = trimmed;
  }

  const value: UpdateBatchInput = {
    status: status as TransactionalBatchStatus,
    expectedVersion,
    ...(subjectTemplate !== undefined ? { subjectTemplate } : {}),
  };

  return { ok: true, value };
}
