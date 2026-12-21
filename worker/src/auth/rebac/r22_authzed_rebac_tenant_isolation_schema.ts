/**
 * Feature R25-F09: R22 Authzed ReBAC & Tenant Isolation — Schema, Validators & Graph Evaluator
 *
 * Implements:
 * - Strict runtime input validation for tuple creation, optimistic-locked updates, and permission checks
 * - Tenant-scoped ReBAC permission graph evaluator (`evaluateRebacPermission`)
 * - Role hierarchy (`owner` > `editor` > `viewer`), explicit deny override, and bounded group traversal
 *   (max depth 5 with visited-set cycle guard)
 *
 * Part of #1 (R25-F09)
 */

export const R25_F09_FEATURE_ID = 'R25-F09' as const;
export const R25_F09_ROUTE_BASE =
  '/api/v2/10minuteremail/r22-authzed-rebac-tenant-isolation' as const;
export const R25_F09_CLOUDEVENT_TYPE =
  'com.aether.r25.r22_authzed_rebac_tenant_isolation.v1' as const;
export const MAX_REBAC_TRAVERSAL_DEPTH = 5 as const;

export type RebacRelation = 'owner' | 'editor' | 'viewer' | 'member' | 'parent';
export type RebacSubjectType = 'user' | 'group' | 'service_account';
export type RebacEffect = 'allow' | 'deny';
export type RebacStatus = 'active' | 'revoked';
export type RebacPermission = 'read' | 'write' | 'admin';
export type RebacIncidentSeverity = 'low' | 'medium' | 'high' | 'critical';

export interface RebacTupleRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  objectType: string;
  objectId: string;
  relation: RebacRelation;
  subjectType: RebacSubjectType;
  subjectId: string;
  effect: RebacEffect;
  status: RebacStatus;
  auditChecksum: string;
  tupleHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export interface RebacIncidentRecord {
  id: string;
  tenantId: string;
  incidentType: string;
  severity: RebacIncidentSeverity;
  detailsJson: string;
  resolvedAt: string | null;
  createdAt: string;
}

export interface RebacUsageLedgerRecord {
  id: string;
  tenantId: string;
  tupleId: string | null;
  action: string;
  latencyMs: number;
  createdAt: string;
}

export interface CreateTupleInput {
  objectType: string;
  objectId: string;
  relation: RebacRelation;
  subjectType: RebacSubjectType;
  subjectId: string;
  effect?: RebacEffect;
}

export interface UpdateTupleInput {
  expectedVersion: number;
  relation?: RebacRelation;
  effect?: RebacEffect;
  status?: RebacStatus;
}

export interface CheckPermissionInput {
  objectType: string;
  objectId: string;
  permission: RebacPermission;
  subjectType: RebacSubjectType;
  subjectId: string;
}

export interface RebacEvaluationResult {
  allowed: boolean;
  effect: 'allow' | 'deny' | 'none';
  matchedTupleIds: string[];
  reason: string;
  depthReached: number;
  cycleDetected: boolean;
  tenantId: string;
}

export type RebacValidation<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const OBJECT_TYPE_PATTERN = /^[a-z][a-z0-9_-]{1,63}$/;
const ENTITY_ID_PATTERN = /^[a-zA-Z0-9._:@/-]{1,128}$/;

const VALID_RELATIONS = new Set<string>([
  'owner',
  'editor',
  'viewer',
  'member',
  'parent',
]);

const VALID_SUBJECT_TYPES = new Set<string>([
  'user',
  'group',
  'service_account',
]);

const VALID_EFFECTS = new Set<string>(['allow', 'deny']);
const VALID_STATUSES = new Set<string>(['active', 'revoked']);
const VALID_PERMISSIONS = new Set<string>(['read', 'write', 'admin']);

const ROLE_PERMISSIONS: Readonly<Record<RebacRelation, ReadonlySet<RebacPermission>>> = {
  owner: new Set<RebacPermission>(['admin', 'write', 'read']),
  editor: new Set<RebacPermission>(['write', 'read']),
  viewer: new Set<RebacPermission>(['read']),
  member: new Set<RebacPermission>(),
  parent: new Set<RebacPermission>(),
};

export function validateCreateTupleInput(
  input: unknown,
): RebacValidation<CreateTupleInput & { effect: RebacEffect }> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return {
      ok: false,
      code: 'R25_F09_INVALID_INPUT',
      message: 'Body must be a JSON object.',
    };
  }
  const obj = input as Record<string, unknown>;
  const objectType = typeof obj.objectType === 'string' ? obj.objectType.trim() : '';
  const objectId = typeof obj.objectId === 'string' ? obj.objectId.trim() : '';
  const relation = typeof obj.relation === 'string' ? obj.relation.trim() : '';
  const subjectType =
    typeof obj.subjectType === 'string' ? obj.subjectType.trim() : '';
  const subjectId = typeof obj.subjectId === 'string' ? obj.subjectId.trim() : '';
  const rawEffect = obj.effect === undefined ? 'allow' : obj.effect;
  const effect = typeof rawEffect === 'string' ? rawEffect.trim() : '';

  if (!OBJECT_TYPE_PATTERN.test(objectType)) {
    return {
      ok: false,
      code: 'R25_F09_INVALID_OBJECT_TYPE',
      message: 'objectType must match /^[a-z][a-z0-9_-]{1,63}$/.',
    };
  }
  if (!ENTITY_ID_PATTERN.test(objectId)) {
    return {
      ok: false,
      code: 'R25_F09_INVALID_OBJECT_ID',
      message: 'objectId must be 1-128 valid identifier characters.',
    };
  }
  if (!VALID_RELATIONS.has(relation)) {
    return {
      ok: false,
      code: 'R25_F09_INVALID_RELATION',
      message: 'relation must be one of owner, editor, viewer, member, or parent.',
    };
  }
  if (!VALID_SUBJECT_TYPES.has(subjectType)) {
    return {
      ok: false,
      code: 'R25_F09_INVALID_SUBJECT_TYPE',
      message: 'subjectType must be one of user, group, or service_account.',
    };
  }
  if (!ENTITY_ID_PATTERN.test(subjectId)) {
    return {
      ok: false,
      code: 'R25_F09_INVALID_SUBJECT_ID',
      message: 'subjectId must be 1-128 valid identifier characters.',
    };
  }
  if (!VALID_EFFECTS.has(effect)) {
    return {
      ok: false,
      code: 'R25_F09_INVALID_EFFECT',
      message: 'effect must be allow or deny.',
    };
  }

  return {
    ok: true,
    value: {
      objectType,
      objectId,
      relation: relation as RebacRelation,
      subjectType: subjectType as RebacSubjectType,
      subjectId,
      effect: effect as RebacEffect,
    },
  };
}

export function validateUpdateTupleInput(
  input: unknown,
): RebacValidation<UpdateTupleInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return {
      ok: false,
      code: 'R25_F09_INVALID_INPUT',
      message: 'Body must be a JSON object.',
    };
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
      code: 'R25_F09_INVALID_VERSION',
      message: 'expectedVersion must be a positive integer.',
    };
  }

  const out: UpdateTupleInput = { expectedVersion };
  let hasMutation = false;

  if (obj.relation !== undefined) {
    const relation = typeof obj.relation === 'string' ? obj.relation.trim() : '';
    if (!VALID_RELATIONS.has(relation)) {
      return {
        ok: false,
        code: 'R25_F09_INVALID_RELATION',
        message: 'relation must be one of owner, editor, viewer, member, or parent.',
      };
    }
    out.relation = relation as RebacRelation;
    hasMutation = true;
  }

  if (obj.effect !== undefined) {
    const effect = typeof obj.effect === 'string' ? obj.effect.trim() : '';
    if (!VALID_EFFECTS.has(effect)) {
      return {
        ok: false,
        code: 'R25_F09_INVALID_EFFECT',
        message: 'effect must be allow or deny.',
      };
    }
    out.effect = effect as RebacEffect;
    hasMutation = true;
  }

  if (obj.status !== undefined) {
    const status = typeof obj.status === 'string' ? obj.status.trim() : '';
    if (!VALID_STATUSES.has(status)) {
      return {
        ok: false,
        code: 'R25_F09_INVALID_STATUS',
        message: 'status must be active or revoked.',
      };
    }
    out.status = status as RebacStatus;
    hasMutation = true;
  }

  if (!hasMutation) {
    return {
      ok: false,
      code: 'R25_F09_EMPTY_UPDATE',
      message: 'At least one of relation, effect, or status must be provided.',
    };
  }

  return { ok: true, value: out };
}

export function validateCheckPermissionInput(
  input: unknown,
): RebacValidation<CheckPermissionInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return {
      ok: false,
      code: 'R25_F09_INVALID_INPUT',
      message: 'Body must be a JSON object.',
    };
  }
  const obj = input as Record<string, unknown>;
  const objectType = typeof obj.objectType === 'string' ? obj.objectType.trim() : '';
  const objectId = typeof obj.objectId === 'string' ? obj.objectId.trim() : '';
  const permission =
    typeof obj.permission === 'string' ? obj.permission.trim() : '';
  const subjectType =
    typeof obj.subjectType === 'string' ? obj.subjectType.trim() : '';
  const subjectId = typeof obj.subjectId === 'string' ? obj.subjectId.trim() : '';

  if (!OBJECT_TYPE_PATTERN.test(objectType)) {
    return {
      ok: false,
      code: 'R25_F09_INVALID_OBJECT_TYPE',
      message: 'objectType must match /^[a-z][a-z0-9_-]{1,63}$/.',
    };
  }
  if (!ENTITY_ID_PATTERN.test(objectId)) {
    return {
      ok: false,
      code: 'R25_F09_INVALID_OBJECT_ID',
      message: 'objectId must be 1-128 valid identifier characters.',
    };
  }
  if (!VALID_PERMISSIONS.has(permission)) {
    return {
      ok: false,
      code: 'R25_F09_INVALID_PERMISSION',
      message: 'permission must be one of read, write, or admin.',
    };
  }
  if (!VALID_SUBJECT_TYPES.has(subjectType)) {
    return {
      ok: false,
      code: 'R25_F09_INVALID_SUBJECT_TYPE',
      message: 'subjectType must be one of user, group, or service_account.',
    };
  }
  if (!ENTITY_ID_PATTERN.test(subjectId)) {
    return {
      ok: false,
      code: 'R25_F09_INVALID_SUBJECT_ID',
      message: 'subjectId must be 1-128 valid identifier characters.',
    };
  }

  return {
    ok: true,
    value: {
      objectType,
      objectId,
      permission: permission as RebacPermission,
      subjectType: subjectType as RebacSubjectType,
      subjectId,
    },
  };
}

function relationImpliesPermission(
  relation: RebacRelation,
  permission: RebacPermission,
): boolean {
  return ROLE_PERMISSIONS[relation]?.has(permission) === true;
}

function subjectKey(subjectType: RebacSubjectType, subjectId: string): string {
  return `${subjectType}:${subjectId}`;
}

/**
 * Evaluates a ReBAC permission check strictly scoped to `tenantId`.
 *
 * Invariants:
 * - Cross-tenant, revoked, or soft-deleted tuples are never considered.
 * - Role hierarchy: `owner` -> admin/write/read; `editor` -> write/read; `viewer` -> read.
 * - Transitive group membership (`objectType='group'`, `relation='member'`) is traversed via BFS
 *   up to `maxDepth` (default 5) with a visited-set cycle guard.
 * - Explicit `effect === 'deny'` overrides any `effect === 'allow'` (fail-closed).
 */
export function evaluateRebacPermission(
  tenantId: string,
  tuples: ReadonlyArray<RebacTupleRecord>,
  input: CheckPermissionInput,
  maxDepth: number = MAX_REBAC_TRAVERSAL_DEPTH,
): RebacEvaluationResult {
  const effectiveMaxDepth = Math.max(0, Math.min(Math.trunc(maxDepth), MAX_REBAC_TRAVERSAL_DEPTH));

  // Strictly scope to single tenant and active non-deleted tuples.
  const activeTuples: RebacTupleRecord[] = [];
  for (const tuple of tuples) {
    if (
      tuple.tenantId === tenantId &&
      tuple.status === 'active' &&
      tuple.deletedAt === null
    ) {
      activeTuples.push(tuple);
    }
  }

  // Index group membership edges: subjectKey -> groupId -> { hasAllow, hasDeny }
  const membershipEdges = new Map<
    string,
    Map<string, { hasAllow: boolean; hasDeny: boolean }>
  >();
  for (const tuple of activeTuples) {
    if (tuple.objectType === 'group' && tuple.relation === 'member') {
      const sKey = subjectKey(tuple.subjectType, tuple.subjectId);
      let groups = membershipEdges.get(sKey);
      if (!groups) {
        groups = new Map<string, { hasAllow: boolean; hasDeny: boolean }>();
        membershipEdges.set(sKey, groups);
      }
      const existing = groups.get(tuple.objectId) ?? {
        hasAllow: false,
        hasDeny: false,
      };
      if (tuple.effect === 'deny') {
        existing.hasDeny = true;
      } else if (tuple.effect === 'allow') {
        existing.hasAllow = true;
      }
      groups.set(tuple.objectId, existing);
    }
  }

  // BFS from starting subject across group memberships up to effectiveMaxDepth.
  const startKey = subjectKey(input.subjectType, input.subjectId);
  const visited = new Set<string>([startKey]);
  const queue: Array<{ key: string; depth: number }> = [
    { key: startKey, depth: 0 },
  ];
  let depthReached = 0;
  let cycleDetected = false;

  let incomplete = false;
  for (let position = 0; position < queue.length; position += 1) {
    const current = queue[position];

    const groups = membershipEdges.get(current.key);
    if (!groups) continue;

    for (const [groupId, edge] of groups.entries()) {
      // Deny on group membership overrides allow.
      if (edge.hasDeny || !edge.hasAllow) {
        continue;
      }
      const nextKey = subjectKey('group', groupId);
      if (visited.has(nextKey)) {
        cycleDetected = true;
        continue;
      }
      const nextDepth = current.depth + 1;
      if (nextDepth > effectiveMaxDepth) {
        incomplete = true;
        continue;
      }
      visited.add(nextKey);
      if (nextDepth > depthReached) {
        depthReached = nextDepth;
      }
      queue.push({ key: nextKey, depth: nextDepth });
    }
  }

  // Evaluate direct & group-inherited tuples targeting (objectType, objectId).
  const matchedDenyIds: string[] = [];
  const matchedAllowIds: string[] = [];

  for (const tuple of activeTuples) {
    if (
      tuple.objectType !== input.objectType ||
      tuple.objectId !== input.objectId
    ) {
      continue;
    }
    const sKey = subjectKey(tuple.subjectType, tuple.subjectId);
    if (!visited.has(sKey)) {
      continue;
    }
    if (!relationImpliesPermission(tuple.relation, input.permission)) {
      continue;
    }
    if (tuple.effect !== 'allow') {
      matchedDenyIds.push(tuple.id);
    } else {
      matchedAllowIds.push(tuple.id);
    }
  }

  if (matchedDenyIds.length > 0) {
    return {
      allowed: false,
      effect: 'deny',
      matchedTupleIds: matchedDenyIds,
      reason: 'EXPLICIT_DENY_OVERRIDE',
      depthReached,
      cycleDetected,
      tenantId,
    };
  }

  if (incomplete) {
    return { allowed: false, effect: 'none', matchedTupleIds: [], reason: 'TRAVERSAL_LIMIT', depthReached, cycleDetected, tenantId };
  }

  if (matchedAllowIds.length > 0) {
    return {
      allowed: true,
      effect: 'allow',
      matchedTupleIds: matchedAllowIds,
      reason: 'GRANTED',
      depthReached,
      cycleDetected,
      tenantId,
    };
  }

  return {
    allowed: false,
    effect: 'none',
    matchedTupleIds: [],
    reason: 'NO_MATCHING_TUPLE',
    depthReached,
    cycleDetected,
    tenantId,
  };
}
