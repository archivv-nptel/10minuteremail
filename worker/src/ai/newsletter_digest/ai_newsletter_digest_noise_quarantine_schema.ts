export type NewsletterDigestStatus = 'quarantined' | 'delivered' | 'bypassed_urgent';

export interface NewsletterDigestRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  digestTitle: string;
  sourceAlias: string;
  optInEnabled: boolean;
  urgentReceiptBypass: boolean;
  itemCount: number;
  noiseReductionPct: number;
  summaryBullets: string[];
  status: NewsletterDigestStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateNewsletterDigestInput {
  idempotencyKey: string;
  digestTitle: string;
  sourceAlias: string;
  optInEnabled: boolean;
  items: string[];
  containsUrgentReceipt: boolean;
}

export interface UpdateNewsletterDigestInput {
  status?: NewsletterDigestStatus;
  urgentReceiptBypass?: boolean;
  expectedVersion: number;
}

export interface NewsletterDigestUsageSummary {
  tenantId: string;
  totalDigestsCreated: number;
  totalItemsRolledUp: number;
  totalUrgentBypasses: number;
  updatedAt: string | null;
}

export type ValidationOutcome<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const VALID_STATUSES = new Set<NewsletterDigestStatus>([
  'quarantined',
  'delivered',
  'bypassed_urgent',
]);

export function validateCreateNewsletterDigestInput(
  input: unknown,
): ValidationOutcome<CreateNewsletterDigestInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;
  const idempotencyKey = typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 4 || idempotencyKey.length > 128) {
    return { ok: false, code: 'INVALID_IDEMPOTENCY_KEY', message: 'idempotencyKey must be 4-128 characters.' };
  }

  const digestTitle = typeof obj.digestTitle === 'string' ? obj.digestTitle.trim() : '';
  if (digestTitle.length < 2 || digestTitle.length > 160) {
    return { ok: false, code: 'INVALID_TITLE', message: 'digestTitle must be 2-160 characters.' };
  }

  const sourceAlias = typeof obj.sourceAlias === 'string' ? obj.sourceAlias.trim().toLowerCase() : '';
  if (!sourceAlias.includes('@') || sourceAlias.length < 5 || sourceAlias.length > 254) {
    return { ok: false, code: 'INVALID_ALIAS', message: 'sourceAlias must be a valid email address.' };
  }

  const optInEnabled = obj.optInEnabled === undefined ? true : Boolean(obj.optInEnabled);
  if (!optInEnabled) {
    return {
      ok: false,
      code: 'OPT_IN_REQUIRED',
      message: 'AI newsletter digesting is strictly opt-in and never enabled for zero-storage relays.',
    };
  }

  const rawItems = Array.isArray(obj.items) ? obj.items : [];
  const items = rawItems
    .filter((entry): entry is string => typeof entry === 'string' && entry.trim().length > 0)
    .map((entry) => entry.trim())
    .slice(0, 100);

  const urgentSignal = /\b(receipt|invoice|otp|verification code|security alert|password reset)\b/i;
  const detectedUrgent =
    Boolean(obj.containsUrgentReceipt) || items.some((line) => urgentSignal.test(line));

  return {
    ok: true,
    value: {
      idempotencyKey,
      digestTitle,
      sourceAlias,
      optInEnabled,
      items,
      containsUrgentReceipt: detectedUrgent,
    },
  };
}

export function validateUpdateNewsletterDigestInput(
  input: unknown,
): ValidationOutcome<UpdateNewsletterDigestInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;
  const expectedVersion = obj.expectedVersion;
  if (typeof expectedVersion !== 'number' || !Number.isInteger(expectedVersion) || expectedVersion < 1) {
    return { ok: false, code: 'INVALID_VERSION', message: 'expectedVersion must be a positive integer.' };
  }
  const out: UpdateNewsletterDigestInput = { expectedVersion };
  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.has(obj.status as NewsletterDigestStatus)) {
      return { ok: false, code: 'INVALID_STATUS', message: 'status must be quarantined, delivered, or bypassed_urgent.' };
    }
    out.status = obj.status as NewsletterDigestStatus;
  }
  if (obj.urgentReceiptBypass !== undefined) {
    out.urgentReceiptBypass = Boolean(obj.urgentReceiptBypass);
  }
  return { ok: true, value: out };
}
