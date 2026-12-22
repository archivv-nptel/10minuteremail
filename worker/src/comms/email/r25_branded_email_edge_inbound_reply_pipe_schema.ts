export type MtaStsMode = 'enforce' | 'testing' | 'none';
export type DeliveryStatus = 'queued' | 'dispatched' | 'bounced' | 'archived';

export interface CreateBrandedEmailInput {
  brandedDomain: string;
  fromAddress: string;
  toAddress: string;
  subject: string;
  dkimSelector: string;
  mtaStsMode: MtaStsMode;
}

export interface UpdateBrandedEmailInput {
  expectedVersion: number;
  status?: DeliveryStatus;
  mtaStsMode?: MtaStsMode;
  subject?: string;
}

export interface BrandedEmailRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  brandedDomain: string;
  fromAddress: string;
  toAddress: string;
  subject: string;
  dkimSelector: string;
  mtaStsMode: MtaStsMode;
  replyPipeToken: string;
  enqueueLatencyMs: number;
  status: DeliveryStatus;
  auditChecksum: string;
  deliveryHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const MTA_STS_MODES: readonly MtaStsMode[] = ['enforce', 'testing', 'none'];
const DELIVERY_STATUSES: readonly DeliveryStatus[] = ['queued', 'dispatched', 'bounced', 'archived'];

const DOMAIN_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const DKIM_SELECTOR_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const HEADER_CRLF_RE = /[\r\n]/;

function isValidEmail(email: string): boolean {
  return email.length >= 5 && email.length <= 254 && !HEADER_CRLF_RE.test(email) && EMAIL_RE.test(email);
}

export function validateCreateBrandedEmailInput(raw: unknown): ValidationResult<CreateBrandedEmailInput> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'Request body must be a JSON object.' };
  }
  const obj = raw as Record<string, unknown>;

  const brandedDomain = typeof obj.brandedDomain === 'string' ? obj.brandedDomain.trim().toLowerCase() : '';
  if (!brandedDomain || brandedDomain.length > 253 || !DOMAIN_RE.test(brandedDomain)) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'brandedDomain must be a valid DNS domain name (3..253 chars).',
    };
  }

  const fromAddress = typeof obj.fromAddress === 'string' ? obj.fromAddress.trim().toLowerCase() : '';
  if (!isValidEmail(fromAddress)) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'fromAddress must be a valid email address.',
    };
  }
  const fromDomain = fromAddress.slice(fromAddress.lastIndexOf('@') + 1);
  if (fromDomain !== brandedDomain && !fromDomain.endsWith(`.${brandedDomain}`)) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'fromAddress domain must match brandedDomain or one of its subdomains.',
    };
  }

  const toAddress = typeof obj.toAddress === 'string' ? obj.toAddress.trim().toLowerCase() : '';
  if (!isValidEmail(toAddress)) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'toAddress must be a valid email address.',
    };
  }

  const subject = typeof obj.subject === 'string' ? obj.subject.trim() : '';
  if (!subject || subject.length > 240 || HEADER_CRLF_RE.test(subject)) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'subject must be a non-empty single-line string (1..240 chars).',
    };
  }

  const dkimSelector =
    obj.dkimSelector === undefined
      ? 's1'
      : typeof obj.dkimSelector === 'string'
        ? obj.dkimSelector.trim().toLowerCase()
        : '';
  if (!dkimSelector || dkimSelector.length > 63 || !DKIM_SELECTOR_RE.test(dkimSelector)) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'dkimSelector must be a valid DNS label (1..63 chars).',
    };
  }

  const mtaStsModeRaw =
    obj.mtaStsMode === undefined
      ? 'enforce'
      : typeof obj.mtaStsMode === 'string'
        ? obj.mtaStsMode.trim().toLowerCase()
        : '';
  if (!MTA_STS_MODES.includes(mtaStsModeRaw as MtaStsMode)) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: `mtaStsMode must be one of: ${MTA_STS_MODES.join(', ')}.`,
    };
  }

  return {
    ok: true,
    value: {
      brandedDomain,
      fromAddress,
      toAddress,
      subject,
      dkimSelector,
      mtaStsMode: mtaStsModeRaw as MtaStsMode,
    },
  };
}

export function validateUpdateBrandedEmailInput(raw: unknown): ValidationResult<UpdateBrandedEmailInput> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'Request body must be a JSON object.' };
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
      message: 'expectedVersion must be a positive integer.',
    };
  }

  const out: UpdateBrandedEmailInput = { expectedVersion: obj.expectedVersion };

  if (obj.status !== undefined) {
    const status = typeof obj.status === 'string' ? obj.status.trim().toLowerCase() : '';
    if (!DELIVERY_STATUSES.includes(status as DeliveryStatus)) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: `status must be one of: ${DELIVERY_STATUSES.join(', ')}.`,
      };
    }
    out.status = status as DeliveryStatus;
  }

  if (obj.mtaStsMode !== undefined) {
    const mtaStsMode = typeof obj.mtaStsMode === 'string' ? obj.mtaStsMode.trim().toLowerCase() : '';
    if (!MTA_STS_MODES.includes(mtaStsMode as MtaStsMode)) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: `mtaStsMode must be one of: ${MTA_STS_MODES.join(', ')}.`,
      };
    }
    out.mtaStsMode = mtaStsMode as MtaStsMode;
  }

  if (obj.subject !== undefined) {
    const subject = typeof obj.subject === 'string' ? obj.subject.trim() : '';
    if (!subject || subject.length > 240 || HEADER_CRLF_RE.test(subject)) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: 'subject must be a non-empty single-line string (1..240 chars).',
      };
    }
    out.subject = subject;
  }

  if (out.status === undefined && out.mtaStsMode === undefined && out.subject === undefined) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'At least one updatable field is required.',
    };
  }

  return { ok: true, value: out };
}
