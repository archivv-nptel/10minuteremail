export type ReverseAliasStatus = 'active' | 'revoked' | 'expired';
export type DmarcArcPolicy = 'strict' | 'relaxed';

export interface CreateReverseAliasInput {
  idempotencyKey: string;
  aliasAddress: string;
  targetRecipient: string;
  preserveMessageId: boolean;
  stripReceivedHeaders: boolean;
  dmarcArcPolicy: DmarcArcPolicy;
}

export interface UpdateReverseAliasInput {
  expectedVersion: number;
  preserveMessageId?: boolean;
  stripReceivedHeaders?: boolean;
  dmarcArcPolicy?: DmarcArcPolicy;
  status?: ReverseAliasStatus;
}

export interface ReverseAliasRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  aliasAddress: string;
  targetRecipient: string;
  reverseTokenHmac: string;
  preserveMessageId: boolean;
  stripReceivedHeaders: boolean;
  dmarcArcPolicy: DmarcArcPolicy;
  status: ReverseAliasStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface ReverseAliasUsageSummary {
  tenantId: string;
  totalMaskedReplies: number;
  totalHeadersStripped: number;
  updatedAt: string | null;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; errors: string[] };

const VALID_STATUSES: readonly ReverseAliasStatus[] = ['active', 'revoked', 'expired'];
const VALID_DMARC_ARC_POLICIES: readonly DmarcArcPolicy[] = ['strict', 'relaxed'];
const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isValidEmail(value: unknown): value is string {
  if (typeof value !== 'string') {
    return false;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 && trimmed.length <= 254 && EMAIL_REGEX.test(trimmed);
}

export function validateCreateReverseAliasInput(
  input: unknown,
): ValidationResult<CreateReverseAliasInput> {
  if (!isPlainRecord(input)) {
    return { ok: false, errors: ['Request body must be a JSON object.'] };
  }
  const errors: string[] = [];

  let idempotencyKey = '';
  if (typeof input.idempotencyKey !== 'string') {
    errors.push('idempotencyKey must be a string between 4 and 128 characters.');
  } else {
    idempotencyKey = input.idempotencyKey.trim();
    if (idempotencyKey.length < 4 || idempotencyKey.length > 128) {
      errors.push('idempotencyKey must be between 4 and 128 characters.');
    }
  }

  let aliasAddress = '';
  if (!isValidEmail(input.aliasAddress)) {
    errors.push('aliasAddress must be a valid email address.');
  } else {
    aliasAddress = input.aliasAddress.trim().toLowerCase();
  }

  let targetRecipient = '';
  if (!isValidEmail(input.targetRecipient)) {
    errors.push('targetRecipient must be a valid email address.');
  } else {
    targetRecipient = input.targetRecipient.trim().toLowerCase();
  }

  let preserveMessageId = true;
  if (input.preserveMessageId !== undefined) {
    if (typeof input.preserveMessageId !== 'boolean') {
      errors.push('preserveMessageId must be a boolean.');
    } else {
      preserveMessageId = input.preserveMessageId;
    }
  }

  let stripReceivedHeaders = true;
  if (input.stripReceivedHeaders !== undefined) {
    if (typeof input.stripReceivedHeaders !== 'boolean') {
      errors.push('stripReceivedHeaders must be a boolean.');
    } else {
      stripReceivedHeaders = input.stripReceivedHeaders;
    }
  }

  let dmarcArcPolicy: DmarcArcPolicy = 'strict';
  if (input.dmarcArcPolicy !== undefined) {
    if (
      typeof input.dmarcArcPolicy !== 'string' ||
      !VALID_DMARC_ARC_POLICIES.includes(input.dmarcArcPolicy as DmarcArcPolicy)
    ) {
      errors.push(`dmarcArcPolicy must be one of: ${VALID_DMARC_ARC_POLICIES.join(', ')}.`);
    } else {
      dmarcArcPolicy = input.dmarcArcPolicy as DmarcArcPolicy;
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: {
      idempotencyKey,
      aliasAddress,
      targetRecipient,
      preserveMessageId,
      stripReceivedHeaders,
      dmarcArcPolicy,
    },
  };
}

export function validateUpdateReverseAliasInput(
  input: unknown,
): ValidationResult<UpdateReverseAliasInput> {
  if (!isPlainRecord(input)) {
    return { ok: false, errors: ['Request body must be a JSON object.'] };
  }
  const errors: string[] = [];

  if (
    typeof input.expectedVersion !== 'number' ||
    !Number.isInteger(input.expectedVersion) ||
    input.expectedVersion < 1
  ) {
    errors.push('expectedVersion must be a positive integer.');
  }

  let preserveMessageId: boolean | undefined;
  if (input.preserveMessageId !== undefined) {
    if (typeof input.preserveMessageId !== 'boolean') {
      errors.push('preserveMessageId must be a boolean.');
    } else {
      preserveMessageId = input.preserveMessageId;
    }
  }

  let stripReceivedHeaders: boolean | undefined;
  if (input.stripReceivedHeaders !== undefined) {
    if (typeof input.stripReceivedHeaders !== 'boolean') {
      errors.push('stripReceivedHeaders must be a boolean.');
    } else {
      stripReceivedHeaders = input.stripReceivedHeaders;
    }
  }

  let dmarcArcPolicy: DmarcArcPolicy | undefined;
  if (input.dmarcArcPolicy !== undefined) {
    if (
      typeof input.dmarcArcPolicy !== 'string' ||
      !VALID_DMARC_ARC_POLICIES.includes(input.dmarcArcPolicy as DmarcArcPolicy)
    ) {
      errors.push(`dmarcArcPolicy must be one of: ${VALID_DMARC_ARC_POLICIES.join(', ')}.`);
    } else {
      dmarcArcPolicy = input.dmarcArcPolicy as DmarcArcPolicy;
    }
  }

  let status: ReverseAliasStatus | undefined;
  if (input.status !== undefined) {
    if (
      typeof input.status !== 'string' ||
      !VALID_STATUSES.includes(input.status as ReverseAliasStatus)
    ) {
      errors.push(`status must be one of: ${VALID_STATUSES.join(', ')}.`);
    } else {
      status = input.status as ReverseAliasStatus;
    }
  }

  if (
    preserveMessageId === undefined &&
    stripReceivedHeaders === undefined &&
    dmarcArcPolicy === undefined &&
    status === undefined
  ) {
    errors.push('At least one mutable field must be provided.');
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: {
      expectedVersion: input.expectedVersion as number,
      ...(preserveMessageId !== undefined ? { preserveMessageId } : {}),
      ...(stripReceivedHeaders !== undefined ? { stripReceivedHeaders } : {}),
      ...(dmarcArcPolicy !== undefined ? { dmarcArcPolicy } : {}),
      ...(status !== undefined ? { status } : {}),
    },
  };
}
