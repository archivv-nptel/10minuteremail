/**
 * Feature R25-F04: R08 Zero-Knowledge E2EE Mailbox Vault — Schema & Validators
 * Part of #1 (R25-F04)
 */

export const R25_F04_FEATURE_ID = 'R25-F04' as const;
export const R25_F04_ROUTE_BASE =
  '/api/v2/10minuteremail/r08-zero-knowledge-e2ee-mailbox-vault' as const;
export const R25_F04_CLOUDEVENT_TYPE =
  'com.aether.r25.r08_zero_knowledge_e2ee_mailbox_vault.v1' as const;

export interface VaultEntryRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  mailboxId: string;
  keyId: string;
  ivB64: string;
  ciphertextB64: string;
  aadSha256: string;
  status: 'sealed' | 'rotated' | 'locked';
  version: number;
  auditChecksum: string;
  serverLatencyMs: number;
  createdAt: string;
  updatedAt: string;
}

export interface VaultUsageRecord {
  tenantId: string;
  totalSealedItems: number;
  updatedAt: string;
}

export interface SealVaultEntryInput {
  idempotencyKey: string;
  mailboxId: string;
  keyId: string;
  plaintext: string;
}

export interface RotateVaultEntryInput {
  expectedVersion: number;
  newKeyId: string;
  status?: 'sealed' | 'rotated' | 'locked';
}

export type VaultValidation<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const KEY_ID_PATTERN = /^[a-zA-Z0-9._-]{3,64}$/;
const VALID_VAULT_STATUS = new Set<string>(['sealed', 'rotated', 'locked']);

export function validateSealVaultInput(
  input: unknown,
): VaultValidation<SealVaultEntryInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'OWN18_INVALID_INPUT', message: 'Body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;
  const idempotencyKey =
    typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  const mailboxId = typeof obj.mailboxId === 'string' ? obj.mailboxId.trim() : '';
  const keyId = typeof obj.keyId === 'string' ? obj.keyId.trim() : '';
  const plaintext = typeof obj.plaintext === 'string' ? obj.plaintext : '';

  if (idempotencyKey.length < 4 || idempotencyKey.length > 128) {
    return {
      ok: false,
      code: 'OWN18_INVALID_IDEMPOTENCY_KEY',
      message: 'idempotencyKey must be 4-128 characters.',
    };
  }
  if (mailboxId.length < 2 || mailboxId.length > 128) {
    return {
      ok: false,
      code: 'OWN18_INVALID_MAILBOX',
      message: 'mailboxId is required (2-128 chars).',
    };
  }
  if (!KEY_ID_PATTERN.test(keyId)) {
    return {
      ok: false,
      code: 'OWN18_INVALID_KEY_ID',
      message: 'keyId must match /^[a-zA-Z0-9._-]{3,64}$/.',
    };
  }
  if (plaintext.length === 0 || plaintext.length > 262_144) {
    return {
      ok: false,
      code: 'OWN18_INVALID_PLAINTEXT',
      message: 'plaintext must be between 1 and 262144 characters.',
    };
  }
  return {
    ok: true,
    value: { idempotencyKey, mailboxId, keyId, plaintext },
  };
}

export function validateRotateVaultInput(
  input: unknown,
): VaultValidation<RotateVaultEntryInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'OWN18_INVALID_INPUT', message: 'Body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;
  const expectedVersion = obj.expectedVersion;
  if (
    typeof expectedVersion !== 'number' ||
    !Number.isInteger(expectedVersion) ||
    expectedVersion < 1
  ) {
    return {
      ok: false,
      code: 'OWN18_INVALID_VERSION',
      message: 'expectedVersion must be a positive integer.',
    };
  }
  const newKeyId = typeof obj.newKeyId === 'string' ? obj.newKeyId.trim() : '';
  if (!KEY_ID_PATTERN.test(newKeyId)) {
    return {
      ok: false,
      code: 'OWN18_INVALID_KEY_ID',
      message: 'newKeyId must match /^[a-zA-Z0-9._-]{3,64}$/.',
    };
  }
  const status = typeof obj.status === 'string' ? obj.status : 'rotated';
  if (!VALID_VAULT_STATUS.has(status)) {
    return {
      ok: false,
      code: 'OWN18_INVALID_STATUS',
      message: 'status must be sealed, rotated, or locked.',
    };
  }
  return {
    ok: true,
    value: {
      expectedVersion,
      newKeyId,
      status: status as 'sealed' | 'rotated' | 'locked',
    },
  };
}
