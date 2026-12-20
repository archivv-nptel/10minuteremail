export type ProviderDialect = 'resend' | 'postmark';
export type ApiDispatchStatus = 'accepted' | 'delivered' | 'bounced' | 'cancelled';

export interface EmailApiDispatchRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  providerDialect: ProviderDialect;
  fromAddress: string;
  toAddresses: string[];
  subject: string;
  compatWarnings: string[];
  status: ApiDispatchStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateEmailApiDispatchInput {
  idempotencyKey: string;
  providerDialect: ProviderDialect;
  fromAddress: string;
  toAddresses: string[];
  subject: string;
  compatWarnings: string[];
}

export interface UpdateEmailApiDispatchInput {
  status?: ApiDispatchStatus;
  expectedVersion: number;
}

export interface EmailApiDispatchUsageSummary {
  tenantId: string;
  totalDispatches: number;
  totalResendCalls: number;
  totalPostmarkCalls: number;
  updatedAt: string | null;
}

export type ValidationOutcome<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const VALID_STATUSES = new Set<ApiDispatchStatus>(['accepted', 'delivered', 'bounced', 'cancelled']);

function extractEmail(raw: string): string {
  const m = raw.match(/<([^>]+)>/);
  return (m ? m[1] : raw).trim();
}

export function validateCreateEmailApiDispatchInput(
  input: unknown,
): ValidationOutcome<CreateEmailApiDispatchInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;
  const idempotencyKey = typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 4 || idempotencyKey.length > 128) {
    return { ok: false, code: 'INVALID_IDEMPOTENCY_KEY', message: 'idempotencyKey must be 4-128 characters.' };
  }

  // Auto-detect or validate dialect (Resend uses lowercase from/to/subject; Postmark uses PascalCase From/To/Subject)
  const rawDialect = typeof obj.providerDialect === 'string' ? obj.providerDialect.trim().toLowerCase() : '';
  const isPostmarkShape = typeof obj.From === 'string' || typeof obj.To === 'string' || typeof obj.HtmlBody === 'string';
  const providerDialect: ProviderDialect =
    rawDialect === 'postmark' || (!rawDialect && isPostmarkShape) ? 'postmark' : 'resend';

  const rawFrom =
    typeof obj.fromAddress === 'string'
      ? obj.fromAddress
      : typeof obj.from === 'string'
        ? obj.from
        : typeof obj.From === 'string'
          ? obj.From
          : '';
  const fromAddress = extractEmail(rawFrom);
  if (!EMAIL_RE.test(fromAddress)) {
    return { ok: false, code: 'INVALID_FROM', message: 'A valid from/From email address is required.' };
  }

  const rawTo = obj.toAddresses ?? obj.to ?? obj.To;
  let toList: string[] = [];
  if (typeof rawTo === 'string') {
    toList = rawTo.split(',').map((s) => extractEmail(s)).filter(Boolean);
  } else if (Array.isArray(rawTo)) {
    toList = rawTo.filter((x): x is string => typeof x === 'string').map((s) => extractEmail(s)).filter(Boolean);
  }
  if (toList.length === 0 || toList.some((addr) => !EMAIL_RE.test(addr))) {
    return { ok: false, code: 'INVALID_TO', message: 'At least one valid to/To email address is required.' };
  }

  const rawSubject =
    typeof obj.subject === 'string' ? obj.subject : typeof obj.Subject === 'string' ? obj.Subject : '';
  const subject = rawSubject.trim();
  if (subject.length < 1 || subject.length > 255) {
    return { ok: false, code: 'INVALID_SUBJECT', message: 'subject/Subject must be 1-255 characters.' };
  }

  const compatWarnings: string[] = [];
  if (providerDialect === 'resend' && obj.scheduled_at !== undefined) {
    compatWarnings.push('RESEND_SCHEDULED_AT_EMULATED_AS_IMMEDIATE');
  }
  if (providerDialect === 'postmark' && obj.TrackLinks !== undefined) {
    compatWarnings.push('POSTMARK_TRACK_LINKS_OVERRIDDEN_BY_PRIVACY_POLICY');
  }
  if (obj.bcc !== undefined || obj.Bcc !== undefined) {
    compatWarnings.push('BCC_HEADERS_NORMALIZED');
  }

  return {
    ok: true,
    value: {
      idempotencyKey,
      providerDialect,
      fromAddress,
      toAddresses: toList,
      subject,
      compatWarnings,
    },
  };
}

export function validateUpdateEmailApiDispatchInput(
  input: unknown,
): ValidationOutcome<UpdateEmailApiDispatchInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;
  const expectedVersion = obj.expectedVersion;
  if (typeof expectedVersion !== 'number' || !Number.isInteger(expectedVersion) || expectedVersion < 1) {
    return { ok: false, code: 'INVALID_VERSION', message: 'expectedVersion must be a positive integer.' };
  }
  const out: UpdateEmailApiDispatchInput = { expectedVersion };
  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.has(obj.status as ApiDispatchStatus)) {
      return { ok: false, code: 'INVALID_STATUS', message: 'status must be accepted, delivered, bounced, or cancelled.' };
    }
    out.status = obj.status as ApiDispatchStatus;
  }
  return { ok: true, value: out };
}
