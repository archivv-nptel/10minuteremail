export type RelayCryptoProtocol = 'openmls' | 'sequoia_pgp' | 'hybrid_pgp_mls';
export type PgpMlsRelayStatus = 'active' | 'key_missing' | 'bounced' | 'paused';

export interface PgpMlsRelayRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  mailboxAddress: string;
  protocol: RelayCryptoProtocol;
  publicKeyArmored: string | null;
  publicKeyFingerprint: string | null;
  strictBounceOnMissingKey: boolean;
  mlsGroupEpoch: number;
  lastEncryptedIvB64: string | null;
  lastEncryptedCiphertextB64: string | null;
  status: PgpMlsRelayStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreatePgpMlsRelayInput {
  idempotencyKey: string;
  mailboxAddress: string;
  protocol?: RelayCryptoProtocol;
  publicKeyArmored?: string | null;
  strictBounceOnMissingKey?: boolean;
}

export interface UpdatePgpMlsRelayInput {
  protocol?: RelayCryptoProtocol;
  publicKeyArmored?: string | null;
  strictBounceOnMissingKey?: boolean;
  mlsGroupEpoch?: number;
  status?: PgpMlsRelayStatus;
  expectedVersion: number;
}

export interface EncryptIngressResult {
  bounced: boolean;
  reason?: string;
  ivB64?: string;
  ciphertextB64?: string;
  latencyMs: number;
  record: PgpMlsRelayRecord;
}

export interface PgpMlsUsageSummary {
  tenantId: string;
  totalRelaysConfigured: number;
  totalMessagesEncrypted: number;
  totalStrictBounces: number;
  updatedAt: string | null;
}

export type ValidationOutcome<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const VALID_PROTOCOLS = new Set<RelayCryptoProtocol>(['openmls', 'sequoia_pgp', 'hybrid_pgp_mls']);
const VALID_STATUSES = new Set<PgpMlsRelayStatus>(['active', 'key_missing', 'bounced', 'paused']);
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

export function validateCreatePgpMlsRelayInput(input: unknown): ValidationOutcome<CreatePgpMlsRelayInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;
  const idempotencyKey = typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 4 || idempotencyKey.length > 128) {
    return { ok: false, code: 'INVALID_IDEMPOTENCY_KEY', message: 'idempotencyKey must be 4-128 characters.' };
  }
  const mailboxAddress = typeof obj.mailboxAddress === 'string' ? obj.mailboxAddress.trim().toLowerCase() : '';
  if (!EMAIL_RE.test(mailboxAddress)) {
    return { ok: false, code: 'INVALID_MAILBOX', message: 'mailboxAddress must be a valid email address.' };
  }
  const rawProtocol = typeof obj.protocol === 'string' ? obj.protocol.trim() : 'openmls';
  if (!VALID_PROTOCOLS.has(rawProtocol as RelayCryptoProtocol)) {
    return { ok: false, code: 'INVALID_PROTOCOL', message: 'protocol must be openmls, sequoia_pgp, or hybrid_pgp_mls.' };
  }
  let publicKeyArmored: string | null = null;
  if (obj.publicKeyArmored !== undefined && obj.publicKeyArmored !== null && obj.publicKeyArmored !== '') {
    if (typeof obj.publicKeyArmored !== 'string' || obj.publicKeyArmored.trim().length < 16) {
      return { ok: false, code: 'INVALID_PUBLIC_KEY', message: 'publicKeyArmored must be at least 16 characters when provided.' };
    }
    publicKeyArmored = obj.publicKeyArmored.trim().slice(0, 16384);
  }
  const strictBounceOnMissingKey =
    obj.strictBounceOnMissingKey === undefined ? true : Boolean(obj.strictBounceOnMissingKey);

  return {
    ok: true,
    value: {
      idempotencyKey,
      mailboxAddress,
      protocol: rawProtocol as RelayCryptoProtocol,
      publicKeyArmored,
      strictBounceOnMissingKey,
    },
  };
}

export function validateUpdatePgpMlsRelayInput(input: unknown): ValidationOutcome<UpdatePgpMlsRelayInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;
  const expectedVersion = obj.expectedVersion;
  if (typeof expectedVersion !== 'number' || !Number.isInteger(expectedVersion) || expectedVersion < 1) {
    return { ok: false, code: 'INVALID_VERSION', message: 'expectedVersion must be a positive integer.' };
  }
  const out: UpdatePgpMlsRelayInput = { expectedVersion };
  if (obj.protocol !== undefined) {
    if (typeof obj.protocol !== 'string' || !VALID_PROTOCOLS.has(obj.protocol as RelayCryptoProtocol)) {
      return { ok: false, code: 'INVALID_PROTOCOL', message: 'protocol must be openmls, sequoia_pgp, or hybrid_pgp_mls.' };
    }
    out.protocol = obj.protocol as RelayCryptoProtocol;
  }
  if (obj.publicKeyArmored !== undefined) {
    if (obj.publicKeyArmored === null || obj.publicKeyArmored === '') {
      out.publicKeyArmored = null;
    } else if (typeof obj.publicKeyArmored === 'string' && obj.publicKeyArmored.trim().length >= 16) {
      out.publicKeyArmored = obj.publicKeyArmored.trim().slice(0, 16384);
    } else {
      return { ok: false, code: 'INVALID_PUBLIC_KEY', message: 'publicKeyArmored must be null or >= 16 characters.' };
    }
  }
  if (obj.strictBounceOnMissingKey !== undefined) {
    out.strictBounceOnMissingKey = Boolean(obj.strictBounceOnMissingKey);
  }
  if (obj.mlsGroupEpoch !== undefined) {
    if (typeof obj.mlsGroupEpoch !== 'number' || !Number.isInteger(obj.mlsGroupEpoch) || obj.mlsGroupEpoch < 1) {
      return { ok: false, code: 'INVALID_EPOCH', message: 'mlsGroupEpoch must be a positive integer.' };
    }
    out.mlsGroupEpoch = obj.mlsGroupEpoch;
  }
  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.has(obj.status as PgpMlsRelayStatus)) {
      return { ok: false, code: 'INVALID_STATUS', message: 'status must be active, key_missing, bounced, or paused.' };
    }
    out.status = obj.status as PgpMlsRelayStatus;
  }
  return { ok: true, value: out };
}
