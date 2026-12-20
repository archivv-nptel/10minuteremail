export type MimeWebhookStatus = 'active' | 'paused' | 'failed';

export interface MimeWebhookRouteRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  routeName: string;
  targetUrl: string;
  stripQuotedReplies: boolean;
  requireSpfDkimPass: boolean;
  lastSignatureHmac: string | null;
  dispatchCount: number;
  status: MimeWebhookStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateMimeWebhookRouteInput {
  idempotencyKey: string;
  routeName: string;
  targetUrl: string;
  stripQuotedReplies?: boolean;
  requireSpfDkimPass?: boolean;
}

export interface UpdateMimeWebhookRouteInput {
  targetUrl?: string;
  stripQuotedReplies?: boolean;
  requireSpfDkimPass?: boolean;
  status?: MimeWebhookStatus;
  expectedVersion: number;
}

export interface ParsedMimePayload {
  from: string;
  to: string;
  subject: string;
  body: string;
  spfPass: boolean;
  dkimPass: boolean;
  quotedRepliesStripped: boolean;
}

export interface ParsedMimeDispatchResult {
  dispatched: boolean;
  reason?: string;
  from: string;
  to: string;
  subject: string;
  body: string;
  spfPass: boolean;
  dkimPass: boolean;
  payload: ParsedMimePayload;
  canonicalPayloadJson: string;
  signatureHmac: string;
  latencyMs: number;
  record: MimeWebhookRouteRecord;
}

export interface MimeWebhookUsageSummary {
  tenantId: string;
  totalRoutesCreated: number;
  totalWebhooksDispatched: number;
  updatedAt: string | null;
}

export type ValidationOutcome<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const VALID_STATUSES = new Set<MimeWebhookStatus>(['active', 'paused', 'failed']);

function isValidHttpsUrl(raw: string): boolean {
  try {
    const parsed = new URL(raw);
    return parsed.protocol === 'https:' && parsed.hostname.length > 0;
  } catch {
    return false;
  }
}

export function validateCreateMimeWebhookRouteInput(
  input: unknown,
): ValidationOutcome<CreateMimeWebhookRouteInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;

  const idempotencyKey = typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 4 || idempotencyKey.length > 128) {
    return {
      ok: false,
      code: 'INVALID_IDEMPOTENCY_KEY',
      message: 'idempotencyKey must be 4-128 characters.',
    };
  }

  const routeName = typeof obj.routeName === 'string' ? obj.routeName.trim() : '';
  if (routeName.length < 2 || routeName.length > 128) {
    return {
      ok: false,
      code: 'INVALID_ROUTE_NAME',
      message: 'routeName must be 2-128 characters.',
    };
  }

  const targetUrl = typeof obj.targetUrl === 'string' ? obj.targetUrl.trim() : '';
  if (!isValidHttpsUrl(targetUrl)) {
    return {
      ok: false,
      code: 'INVALID_TARGET_URL',
      message: 'targetUrl must be a valid https:// URL.',
    };
  }

  const stripQuotedReplies =
    obj.stripQuotedReplies === undefined ? true : Boolean(obj.stripQuotedReplies);
  const requireSpfDkimPass =
    obj.requireSpfDkimPass === undefined ? true : Boolean(obj.requireSpfDkimPass);

  return {
    ok: true,
    value: {
      idempotencyKey,
      routeName,
      targetUrl,
      stripQuotedReplies,
      requireSpfDkimPass,
    },
  };
}

export function validateUpdateMimeWebhookRouteInput(
  input: unknown,
): ValidationOutcome<UpdateMimeWebhookRouteInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;

  const expectedVersion = obj.expectedVersion;
  if (typeof expectedVersion !== 'number' || !Number.isInteger(expectedVersion) || expectedVersion < 1) {
    return {
      ok: false,
      code: 'INVALID_VERSION',
      message: 'expectedVersion must be a positive integer.',
    };
  }

  const out: UpdateMimeWebhookRouteInput = { expectedVersion };

  if (obj.targetUrl !== undefined) {
    if (typeof obj.targetUrl !== 'string' || !isValidHttpsUrl(obj.targetUrl.trim())) {
      return {
        ok: false,
        code: 'INVALID_TARGET_URL',
        message: 'targetUrl must be a valid https:// URL.',
      };
    }
    out.targetUrl = obj.targetUrl.trim();
  }

  if (obj.stripQuotedReplies !== undefined) {
    out.stripQuotedReplies = Boolean(obj.stripQuotedReplies);
  }

  if (obj.requireSpfDkimPass !== undefined) {
    out.requireSpfDkimPass = Boolean(obj.requireSpfDkimPass);
  }

  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.has(obj.status as MimeWebhookStatus)) {
      return {
        ok: false,
        code: 'INVALID_STATUS',
        message: 'status must be active, paused, or failed.',
      };
    }
    out.status = obj.status as MimeWebhookStatus;
  }

  return { ok: true, value: out };
}
