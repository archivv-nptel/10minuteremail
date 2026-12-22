export type IdpProtocol = 'saml' | 'oidc';
export type ScimSyncStatus = 'synced' | 'suspended' | 'deprovisioned';

export interface RebacTuple {
  object: string;
  relation: string;
  subject: string;
}

export interface CreateScimSyncInput {
  idpProtocol: IdpProtocol;
  idpIssuer: string;
  scimExternalId: string;
  scimGroups: string[];
}

export interface UpdateScimSyncInput {
  expectedVersion: number;
  status?: ScimSyncStatus;
  scimGroups?: string[];
}

export interface ScimSyncRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  idpProtocol: IdpProtocol;
  idpIssuer: string;
  scimExternalId: string;
  scimGroups: string[];
  mappedRebacTuples: RebacTuple[];
  previousChecksum: string;
  propagationMs: number;
  status: ScimSyncStatus;
  auditChecksum: string;
  syncHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const IDP_PROTOCOLS: readonly IdpProtocol[] = ['saml', 'oidc'];
const SCIM_STATUSES: readonly ScimSyncStatus[] = ['synced', 'suspended', 'deprovisioned'];

function normalizeGroupSlug(group: string): string {
  return group
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
}

function resolveGroupRelation(slug: string): string {
  if (slug.includes('superadmin') || slug.includes('owner') || slug.includes('admin')) {
    return 'admin';
  }
  if (slug.includes('security') || slug.includes('compliance') || slug.includes('auditor')) {
    return 'auditor';
  }
  if (slug.includes('engineer') || slug.includes('editor') || slug.includes('writer') || slug.includes('ops')) {
    return 'editor';
  }
  return 'viewer';
}

export function mapScimGroupsToRebacTuples(
  tenantId: string,
  scimExternalId: string,
  groups: readonly string[],
): RebacTuple[] {
  const uniqueSlugs = Array.from(
    new Set(groups.map(normalizeGroupSlug).filter((slug) => slug.length > 0)),
  ).sort();

  const subject = `user:${scimExternalId.trim()}`;
  return uniqueSlugs.map((slug) => ({
    object: `tenant:${tenantId.trim()}/group/${slug}`,
    relation: resolveGroupRelation(slug),
    subject,
  }));
}

function isValidIssuerUrl(raw: string): boolean {
  try {
    const parsed = new URL(raw);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

export function validateCreateScimSyncInput(raw: unknown): ValidationResult<CreateScimSyncInput> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'Request body must be a JSON object.' };
  }
  const obj = raw as Record<string, unknown>;

  const idpProtocol = typeof obj.idpProtocol === 'string' ? obj.idpProtocol.trim().toLowerCase() : '';
  if (!IDP_PROTOCOLS.includes(idpProtocol as IdpProtocol)) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: `idpProtocol must be one of: ${IDP_PROTOCOLS.join(', ')}.`,
    };
  }

  const idpIssuer = typeof obj.idpIssuer === 'string' ? obj.idpIssuer.trim() : '';
  if (!idpIssuer || idpIssuer.length > 512 || !isValidIssuerUrl(idpIssuer)) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'idpIssuer must be a valid HTTP(S) URL (<= 512 chars).',
    };
  }

  const scimExternalId = typeof obj.scimExternalId === 'string' ? obj.scimExternalId.trim() : '';
  if (!scimExternalId || scimExternalId.length > 180) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'scimExternalId must be a non-empty string (<= 180 chars).',
    };
  }

  if (!Array.isArray(obj.scimGroups) || obj.scimGroups.length === 0 || obj.scimGroups.length > 100) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'scimGroups must be a non-empty string array (<= 100 groups).',
    };
  }
  const scimGroups: string[] = [];
  for (const entry of obj.scimGroups) {
    if (typeof entry !== 'string' || entry.trim().length === 0 || entry.trim().length > 120) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: 'Each entry in scimGroups must be a non-empty string (<= 120 chars).',
      };
    }
    scimGroups.push(entry.trim());
  }

  return {
    ok: true,
    value: {
      idpProtocol: idpProtocol as IdpProtocol,
      idpIssuer,
      scimExternalId,
      scimGroups,
    },
  };
}

export function validateUpdateScimSyncInput(raw: unknown): ValidationResult<UpdateScimSyncInput> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'Request body must be a JSON object.' };
  }
  const obj = raw as Record<string, unknown>;

  if (
    typeof obj.expectedVersion !== 'number' ||
    !Number.isInteger(obj.expectedVersion) ||
    obj.expectedVersion < 1
  ) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'expectedVersion must be a positive integer.' };
  }

  const out: UpdateScimSyncInput = { expectedVersion: obj.expectedVersion };

  if (obj.status !== undefined) {
    const status = typeof obj.status === 'string' ? obj.status.trim().toLowerCase() : '';
    if (!SCIM_STATUSES.includes(status as ScimSyncStatus)) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: `status must be one of: ${SCIM_STATUSES.join(', ')}.`,
      };
    }
    out.status = status as ScimSyncStatus;
  }

  if (obj.scimGroups !== undefined) {
    if (!Array.isArray(obj.scimGroups) || obj.scimGroups.length === 0 || obj.scimGroups.length > 100) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: 'scimGroups must be a non-empty string array (<= 100 groups).',
      };
    }
    const scimGroups: string[] = [];
    for (const entry of obj.scimGroups) {
      if (typeof entry !== 'string' || entry.trim().length === 0 || entry.trim().length > 120) {
        return {
          ok: false,
          code: 'VALIDATION_ERROR',
          message: 'Each entry in scimGroups must be a non-empty string (<= 120 chars).',
        };
      }
      scimGroups.push(entry.trim());
    }
    out.scimGroups = scimGroups;
  }

  if (out.status === undefined && out.scimGroups === undefined) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'At least one updatable field is required.' };
  }

  return { ok: true, value: out };
}
