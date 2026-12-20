export type SensitivityTier = 'confidential' | 'restricted' | 'top_secret';
export type VaultState = 'sealed' | 'quarantined' | 'shredded';
export type CustodianRole = 'owner' | 'custodian' | 'auditor';
export type VaultAccessAction = 'read' | 'decrypt' | 'admin';

export type CustodianEntry = {
  actorId: string;
  role: CustodianRole;
};

export interface CreateVaultEntryInput {
  vaultLabel: string;
  plaintextSecret: string;
  sensitivityTier?: SensitivityTier;
  custodians?: CustodianEntry[];
}

export interface UpdateVaultEntryInput {
  expectedVersion: number;
  vaultState?: VaultState;
  custodians?: CustodianEntry[];
}

export interface SensitiveVaultRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  vaultLabel: string;
  sensitivityTier: SensitivityTier;
  ciphertextB64: string;
  ivB64: string;
  aadSha256: string;
  custodians: CustodianEntry[];
  vaultState: VaultState;
  auditChecksum: string;
  entryHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; errors: string[] };

const VALID_SENSITIVITY_TIERS: ReadonlySet<string> = new Set([
  'confidential',
  'restricted',
  'top_secret',
]);

const VALID_VAULT_STATES: ReadonlySet<string> = new Set([
  'sealed',
  'quarantined',
  'shredded',
]);

const VALID_CUSTODIAN_ROLES: ReadonlySet<string> = new Set([
  'owner',
  'custodian',
  'auditor',
]);

const ROLE_WEIGHT: Readonly<Record<CustodianRole, number>> = {
  auditor: 1,
  custodian: 2,
  owner: 3,
};

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function validateCustodiansArray(
  rawCustodians: unknown,
  errors: string[],
): CustodianEntry[] {
  if (!Array.isArray(rawCustodians)) {
    errors.push('custodians must be an array');
    return [];
  }

  if (rawCustodians.length > 64) {
    errors.push('custodians must contain at most 64 entries');
    return [];
  }

  const deduped = new Map<string, CustodianRole>();

  for (let i = 0; i < rawCustodians.length; i += 1) {
    const item: unknown = rawCustodians[i];
    if (!isPlainRecord(item)) {
      errors.push(`custodians[${i}] must be an object`);
      continue;
    }

    const rawActorId = item.actorId;
    const rawRole = item.role;

    if (typeof rawActorId !== 'string' || rawActorId.trim().length === 0) {
      errors.push(`custodians[${i}].actorId must be a non-empty string`);
      continue;
    }

    const actorId = rawActorId.trim();
    if (actorId.length > 128) {
      errors.push(`custodians[${i}].actorId must be at most 128 characters`);
      continue;
    }

    if (typeof rawRole !== 'string' || !VALID_CUSTODIAN_ROLES.has(rawRole)) {
      errors.push(
        `custodians[${i}].role must be one of: owner, custodian, auditor`,
      );
      continue;
    }

    const role = rawRole as CustodianRole;
    const existing = deduped.get(actorId);
    if (!existing || ROLE_WEIGHT[role] > ROLE_WEIGHT[existing]) {
      deduped.set(actorId, role);
    }
  }

  return Array.from(deduped.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([actorId, role]) => ({ actorId, role }));
}

export function validateCreateVaultEntryInput(
  raw: unknown,
): ValidationResult<CreateVaultEntryInput> {
  if (!isPlainRecord(raw)) {
    return { ok: false, errors: ['Input must be a JSON object'] };
  }

  const errors: string[] = [];

  let vaultLabel = '';
  if (typeof raw.vaultLabel !== 'string' || raw.vaultLabel.trim().length === 0) {
    errors.push('vaultLabel must be a non-empty string');
  } else {
    vaultLabel = raw.vaultLabel.trim();
    if (vaultLabel.length > 128) {
      errors.push('vaultLabel must be at most 128 characters');
    }
  }

  let plaintextSecret = '';
  if (
    typeof raw.plaintextSecret !== 'string' ||
    raw.plaintextSecret.length === 0
  ) {
    errors.push('plaintextSecret must be a non-empty string');
  } else if (raw.plaintextSecret.length > 65536) {
    errors.push('plaintextSecret must be at most 65536 characters');
  } else {
    plaintextSecret = raw.plaintextSecret;
  }

  let sensitivityTier: SensitivityTier = 'restricted';
  if (raw.sensitivityTier !== undefined) {
    if (
      typeof raw.sensitivityTier !== 'string' ||
      !VALID_SENSITIVITY_TIERS.has(raw.sensitivityTier)
    ) {
      errors.push(
        'sensitivityTier must be one of: confidential, restricted, top_secret',
      );
    } else {
      sensitivityTier = raw.sensitivityTier as SensitivityTier;
    }
  }

  let custodians: CustodianEntry[] = [];
  if (raw.custodians !== undefined) {
    custodians = validateCustodiansArray(raw.custodians, errors);
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: {
      vaultLabel,
      plaintextSecret,
      sensitivityTier,
      custodians,
    },
  };
}

export function validateUpdateVaultEntryInput(
  raw: unknown,
): ValidationResult<UpdateVaultEntryInput> {
  if (!isPlainRecord(raw)) {
    return { ok: false, errors: ['Input must be a JSON object'] };
  }

  const errors: string[] = [];

  let expectedVersion = 0;
  if (
    typeof raw.expectedVersion !== 'number' ||
    !Number.isInteger(raw.expectedVersion) ||
    raw.expectedVersion < 1
  ) {
    errors.push('expectedVersion must be a positive integer');
  } else {
    expectedVersion = raw.expectedVersion;
  }

  let vaultState: VaultState | undefined;
  if (raw.vaultState !== undefined) {
    if (
      typeof raw.vaultState !== 'string' ||
      !VALID_VAULT_STATES.has(raw.vaultState)
    ) {
      errors.push('vaultState must be one of: sealed, quarantined, shredded');
    } else {
      vaultState = raw.vaultState as VaultState;
    }
  }

  let custodians: CustodianEntry[] | undefined;
  if (raw.custodians !== undefined) {
    custodians = validateCustodiansArray(raw.custodians, errors);
    if (custodians.length === 0 && errors.length === 0) {
      errors.push('custodians must contain at least one entry when provided');
    }
  }

  if (vaultState === undefined && custodians === undefined) {
    errors.push('At least one of vaultState or custodians must be provided');
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  const value: UpdateVaultEntryInput = { expectedVersion };
  if (vaultState !== undefined) {
    value.vaultState = vaultState;
  }
  if (custodians !== undefined) {
    value.custodians = custodians;
  }

  return { ok: true, value };
}

export function evaluateZanzibarVaultAccess(
  custodians: readonly CustodianEntry[],
  actorId: string,
  requiredAction: VaultAccessAction,
): boolean {
  const normalizedActorId = actorId.trim();
  if (normalizedActorId.length === 0) {
    return false;
  }

  for (let i = 0; i < custodians.length; i += 1) {
    const entry = custodians[i];
    if (entry.actorId !== normalizedActorId) {
      continue;
    }

    if (entry.role === 'owner') {
      return true;
    }

    if (entry.role === 'custodian') {
      if (requiredAction === 'read' || requiredAction === 'decrypt') {
        return true;
      }
    }

    if (entry.role === 'auditor') {
      if (requiredAction === 'read') {
        return true;
      }
    }
  }

  return false;
}
