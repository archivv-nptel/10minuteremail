export type PreSendVerdict = 'pass' | 'warn' | 'block' | 'override_allow';

export interface PreSendGateRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  templateName: string;
  senderDomain: string;
  spamScore: number;
  blockThreshold: number;
  triggeredRules: string[];
  allowlistOverride: boolean;
  verdict: PreSendVerdict;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreatePreSendGateInput {
  idempotencyKey: string;
  templateName: string;
  subject: string;
  bodyText: string;
  senderDomain: string;
  blockThreshold: number;
}

export interface UpdatePreSendGateInput {
  allowlistOverride?: boolean;
  verdict?: PreSendVerdict;
  expectedVersion: number;
}

export interface PreSendGateUsageSummary {
  tenantId: string;
  totalChecksRun: number;
  totalBlocked: number;
  totalOverrides: number;
  updatedAt: string | null;
}

export type ValidationOutcome<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const VALID_VERDICTS = new Set<PreSendVerdict>(['pass', 'warn', 'block', 'override_allow']);

export function validateCreatePreSendGateInput(
  input: unknown,
): ValidationOutcome<CreatePreSendGateInput> {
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

  const templateName = typeof obj.templateName === 'string' ? obj.templateName.trim() : '';
  if (templateName.length < 2 || templateName.length > 128) {
    return {
      ok: false,
      code: 'INVALID_TEMPLATE_NAME',
      message: 'templateName must be 2-128 characters.',
    };
  }

  const subject = typeof obj.subject === 'string' ? obj.subject.trim() : '';
  if (subject.length < 1 || subject.length > 255) {
    return {
      ok: false,
      code: 'INVALID_SUBJECT',
      message: 'subject must be 1-255 characters.',
    };
  }

  const bodyText = typeof obj.bodyText === 'string' ? obj.bodyText.trim() : '';
  if (bodyText.length < 1 || bodyText.length > 50000) {
    return {
      ok: false,
      code: 'INVALID_BODY_TEXT',
      message: 'bodyText must be 1-50000 characters.',
    };
  }

  const senderDomain = typeof obj.senderDomain === 'string' ? obj.senderDomain.trim().toLowerCase() : '';
  if (!DOMAIN_RE.test(senderDomain)) {
    return {
      ok: false,
      code: 'INVALID_SENDER_DOMAIN',
      message: 'senderDomain must be a valid domain name.',
    };
  }

  let blockThreshold = 60;
  if (obj.blockThreshold !== undefined) {
    if (
      typeof obj.blockThreshold !== 'number' ||
      !Number.isFinite(obj.blockThreshold) ||
      obj.blockThreshold < 1 ||
      obj.blockThreshold > 100
    ) {
      return {
        ok: false,
        code: 'INVALID_BLOCK_THRESHOLD',
        message: 'blockThreshold must be a number between 1 and 100.',
      };
    }
    blockThreshold = obj.blockThreshold;
  }

  return {
    ok: true,
    value: {
      idempotencyKey,
      templateName,
      subject,
      bodyText,
      senderDomain,
      blockThreshold,
    },
  };
}

export function validateUpdatePreSendGateInput(
  input: unknown,
): ValidationOutcome<UpdatePreSendGateInput> {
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

  const out: UpdatePreSendGateInput = { expectedVersion };

  if (obj.allowlistOverride !== undefined) {
    if (typeof obj.allowlistOverride !== 'boolean') {
      return {
        ok: false,
        code: 'INVALID_ALLOWLIST_OVERRIDE',
        message: 'allowlistOverride must be a boolean.',
      };
    }
    out.allowlistOverride = obj.allowlistOverride;
  }

  if (obj.verdict !== undefined) {
    if (typeof obj.verdict !== 'string' || !VALID_VERDICTS.has(obj.verdict as PreSendVerdict)) {
      return {
        ok: false,
        code: 'INVALID_VERDICT',
        message: 'verdict must be pass, warn, block, or override_allow.',
      };
    }
    out.verdict = obj.verdict as PreSendVerdict;
  }

  return { ok: true, value: out };
}
