export type QuarantineAction = 'allow' | 'soft_tag' | 'quarantine' | 'reject';
export type BecScanStatus = 'clean' | 'soft_tagged' | 'quarantined' | 'released';

export interface BecQuarantineRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  senderDomain: string;
  protectedBrandDomain: string;
  homoglyphDetected: boolean;
  levenshteinDistance: number;
  becIntentScoreBps: number;
  dmarcAligned: boolean;
  quarantineAction: QuarantineAction;
  status: BecScanStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateBecScanInput {
  idempotencyKey: string;
  senderDomain: string;
  protectedBrandDomain: string;
  subjectHint?: string;
  dmarcAligned?: boolean;
}

export interface UpdateBecScanInput {
  quarantineAction?: QuarantineAction;
  status?: BecScanStatus;
  expectedVersion: number;
}

export interface BecQuarantineUsageSummary {
  tenantId: string;
  totalScans: number;
  totalQuarantined: number;
  updatedAt: string | null;
}

export type ValidationOutcome<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const DOMAIN_RE = /^[a-z0-9.-]+\.[a-z]{2,}$/i;
const VALID_ACTIONS = new Set<QuarantineAction>(['allow', 'soft_tag', 'quarantine', 'reject']);
const VALID_STATUSES = new Set<BecScanStatus>(['clean', 'soft_tagged', 'quarantined', 'released']);

export function validateCreateBecScanInput(input: unknown): ValidationOutcome<CreateBecScanInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;
  const idempotencyKey = typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 4 || idempotencyKey.length > 128) {
    return { ok: false, code: 'INVALID_IDEMPOTENCY_KEY', message: 'idempotencyKey must be 4-128 characters.' };
  }
  const senderDomain = typeof obj.senderDomain === 'string' ? obj.senderDomain.trim().toLowerCase() : '';
  if (!senderDomain || senderDomain.length > 253 || (!DOMAIN_RE.test(senderDomain) && !senderDomain.includes('xn--'))) {
    return { ok: false, code: 'INVALID_SENDER_DOMAIN', message: 'senderDomain must be a valid domain or punycode domain.' };
  }
  const protectedBrandDomain =
    typeof obj.protectedBrandDomain === 'string' ? obj.protectedBrandDomain.trim().toLowerCase() : '';
  if (!DOMAIN_RE.test(protectedBrandDomain)) {
    return { ok: false, code: 'INVALID_BRAND_DOMAIN', message: 'protectedBrandDomain must be a valid domain.' };
  }
  const subjectHint = typeof obj.subjectHint === 'string' ? obj.subjectHint.trim().slice(0, 300) : '';
  const dmarcAligned = obj.dmarcAligned === undefined ? true : Boolean(obj.dmarcAligned);

  return {
    ok: true,
    value: {
      idempotencyKey,
      senderDomain,
      protectedBrandDomain,
      subjectHint,
      dmarcAligned,
    },
  };
}

export function validateUpdateBecScanInput(input: unknown): ValidationOutcome<UpdateBecScanInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;
  const expectedVersion = obj.expectedVersion;
  if (typeof expectedVersion !== 'number' || !Number.isInteger(expectedVersion) || expectedVersion < 1) {
    return { ok: false, code: 'INVALID_VERSION', message: 'expectedVersion must be a positive integer.' };
  }
  const out: UpdateBecScanInput = { expectedVersion };
  if (obj.quarantineAction !== undefined) {
    if (typeof obj.quarantineAction !== 'string' || !VALID_ACTIONS.has(obj.quarantineAction as QuarantineAction)) {
      return { ok: false, code: 'INVALID_ACTION', message: 'quarantineAction must be allow, soft_tag, quarantine, or reject.' };
    }
    out.quarantineAction = obj.quarantineAction as QuarantineAction;
  }
  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.has(obj.status as BecScanStatus)) {
      return { ok: false, code: 'INVALID_STATUS', message: 'status must be clean, soft_tagged, quarantined, or released.' };
    }
    out.status = obj.status as BecScanStatus;
  }
  return { ok: true, value: out };
}
