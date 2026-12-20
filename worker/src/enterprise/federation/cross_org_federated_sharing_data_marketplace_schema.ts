export type FederationStatus = 'active' | 'suspended' | 'revoked' | 'archived';

export type FederationCapability =
  | 'mailbox:share'
  | 'dataset:read'
  | 'audit:attest'
  | 'e2ee:relay';

export interface CreateFederationLinkInput {
  partnerOrgId: string;
  partnerDomain: string;
  requestedCapabilities: FederationCapability[];
}

export interface UpdateFederationLinkInput {
  expectedVersion: number;
  status?: FederationStatus;
  requestedCapabilities?: FederationCapability[];
}

export interface FederationLinkRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  partnerOrgId: string;
  partnerDomain: string;
  requestedCapabilities: FederationCapability[];
  negotiatedCapabilities: FederationCapability[];
  handshakeMs: number;
  status: FederationStatus;
  auditChecksum: string;
  federationHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; errors: string[] };

const VALID_STATUSES: readonly FederationStatus[] = [
  'active',
  'suspended',
  'revoked',
  'archived',
];

const SUPPORTED_CAPABILITIES: readonly FederationCapability[] = [
  'audit:attest',
  'dataset:read',
  'e2ee:relay',
  'mailbox:share',
];

const ORG_ID_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{1,63}$/;
const DOMAIN_REGEX = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

export function negotiateCapabilities(
  requested: readonly FederationCapability[],
  supported: readonly FederationCapability[] = SUPPORTED_CAPABILITIES,
): FederationCapability[] {
  const supportedSet = new Set<FederationCapability>(supported);
  const intersected = new Set<FederationCapability>();
  for (const cap of requested) {
    if (supportedSet.has(cap)) {
      intersected.add(cap);
    }
  }
  return Array.from(intersected).sort();
}

export function validateCreateFederationLinkInput(
  raw: unknown,
): ValidationResult<CreateFederationLinkInput> {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return { ok: false, errors: ['Request body must be a JSON object.'] };
  }
  const obj = raw as Record<string, unknown>;
  const errors: string[] = [];

  const partnerOrgId = typeof obj.partnerOrgId === 'string' ? obj.partnerOrgId.trim() : '';
  if (!ORG_ID_REGEX.test(partnerOrgId)) {
    errors.push(
      'partnerOrgId must be 2-64 characters matching [a-zA-Z0-9._:-] and start with an alphanumeric character.',
    );
  }

  const partnerDomain =
    typeof obj.partnerDomain === 'string' ? obj.partnerDomain.trim().toLowerCase() : '';
  if (!DOMAIN_REGEX.test(partnerDomain)) {
    errors.push('partnerDomain must be a valid fully qualified domain name (e.g. partner.example.com).');
  }

  const requestedCapabilities: FederationCapability[] = [];
  if (
    !Array.isArray(obj.requestedCapabilities) ||
    obj.requestedCapabilities.length === 0 ||
    obj.requestedCapabilities.length > SUPPORTED_CAPABILITIES.length * 2
  ) {
    errors.push(
      `requestedCapabilities must be a non-empty array containing values from: ${SUPPORTED_CAPABILITIES.join(', ')}.`,
    );
  } else {
    for (const cap of obj.requestedCapabilities) {
      if (
        typeof cap !== 'string' ||
        !SUPPORTED_CAPABILITIES.includes(cap as FederationCapability)
      ) {
        errors.push(`Invalid federation capability: ${String(cap)}`);
      } else {
        requestedCapabilities.push(cap as FederationCapability);
      }
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: {
      partnerOrgId,
      partnerDomain,
      requestedCapabilities: Array.from(new Set(requestedCapabilities)).sort(),
    },
  };
}

export function validateUpdateFederationLinkInput(
  raw: unknown,
): ValidationResult<UpdateFederationLinkInput> {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return { ok: false, errors: ['Request body must be a JSON object.'] };
  }
  const obj = raw as Record<string, unknown>;
  const errors: string[] = [];

  if (
    typeof obj.expectedVersion !== 'number' ||
    !Number.isInteger(obj.expectedVersion) ||
    obj.expectedVersion < 1
  ) {
    errors.push('expectedVersion must be a positive integer.');
  }

  let status: FederationStatus | undefined;
  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.includes(obj.status as FederationStatus)) {
      errors.push(`status must be one of: ${VALID_STATUSES.join(', ')}.`);
    } else {
      status = obj.status as FederationStatus;
    }
  }

  let requestedCapabilities: FederationCapability[] | undefined;
  if (obj.requestedCapabilities !== undefined) {
    if (
      !Array.isArray(obj.requestedCapabilities) ||
      obj.requestedCapabilities.length === 0 ||
      obj.requestedCapabilities.length > SUPPORTED_CAPABILITIES.length * 2
    ) {
      errors.push(
        `requestedCapabilities must be a non-empty array containing values from: ${SUPPORTED_CAPABILITIES.join(', ')}.`,
      );
    } else {
      requestedCapabilities = [];
      for (const cap of obj.requestedCapabilities) {
        if (
          typeof cap !== 'string' ||
          !SUPPORTED_CAPABILITIES.includes(cap as FederationCapability)
        ) {
          errors.push(`Invalid federation capability: ${String(cap)}`);
        } else {
          requestedCapabilities.push(cap as FederationCapability);
        }
      }
    }
  }

  if (status === undefined && requestedCapabilities === undefined) {
    errors.push('At least one mutable field (status or requestedCapabilities) must be provided.');
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: {
      expectedVersion: obj.expectedVersion as number,
      ...(status !== undefined ? { status } : {}),
      ...(requestedCapabilities !== undefined
        ? { requestedCapabilities: Array.from(new Set(requestedCapabilities)).sort() }
        : {}),
    },
  };
}
