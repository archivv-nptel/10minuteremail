export type CrdtStatus = 'active' | 'locked' | 'archived';

export interface PresenceEditor {
  editorId: string;
  cursorPos: number;
  lastSeenAt: string;
}

export interface CreateCrdtSnapshotInput {
  documentKey: string;
  stateVector?: Record<string, number>;
  snapshotPayload?: Record<string, string>;
  presenceRoster?: PresenceEditor[];
  propagationP95Ms?: number;
}

export interface UpdateCrdtSnapshotInput {
  expectedVersion: number;
  deltaStateVector?: Record<string, number>;
  deltaPayload?: Record<string, string>;
  presenceRoster?: PresenceEditor[];
  propagationP95Ms?: number;
  status?: CrdtStatus;
}

export interface CrdtSnapshotRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  documentKey: string;
  stateVector: Record<string, number>;
  snapshotPayload: Record<string, string>;
  presenceRoster: PresenceEditor[];
  activeEditorCount: number;
  propagationP95Ms: number;
  status: CrdtStatus;
  auditChecksum: string;
  snapshotHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const MAX_REPLICAS = 128;
const MAX_FIELDS = 128;
const MAX_SNAPSHOT_BYTES = 128 * 1024;
const MAX_EDITORS = 64;
const encoder = new TextEncoder();

const CRDT_STATUSES: readonly CrdtStatus[] = ['active', 'locked', 'archived'];

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function validateStateVector(
  raw: unknown,
  fieldName: string,
): ValidationResult<Record<string, number>> {
  if (!isPlainObject(raw)) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: `${fieldName} must be an object mapping replica IDs to non-negative integers.`,
    };
  }
  const entries = Object.entries(raw);
  if (entries.length > MAX_REPLICAS) {
    return { ok: false, code: 'VALIDATION_ERROR', message: `${fieldName} supports at most ${MAX_REPLICAS} replicas.` };
  }
  const pairs: [string, number][] = [];
  for (const [key, val] of entries) {
    if (key.trim().length === 0 || key.length > 128) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: `${fieldName} keys must be non-empty strings <= 128 chars.`,
      };
    }
    if (typeof val !== 'number' || !Number.isSafeInteger(val) || val < 0) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: `${fieldName}.${key} must be a non-negative safe integer.`,
      };
    }
    pairs.push([key, val]);
  }
  return { ok: true, value: Object.fromEntries(pairs) };
}

function validatePayload(
  raw: unknown,
  fieldName: string,
): ValidationResult<Record<string, string>> {
  if (!isPlainObject(raw)) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: `${fieldName} must be an object mapping field keys to string values.`,
    };
  }
  const entries = Object.entries(raw);
  if (entries.length > MAX_FIELDS) {
    return { ok: false, code: 'VALIDATION_ERROR', message: `${fieldName} supports at most ${MAX_FIELDS} fields.` };
  }
  const pairs: [string, string][] = [];
  let serializedBytes = 2;
  for (const [key, val] of entries) {
    if (key.trim().length === 0 || key.length > 256) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: `${fieldName} keys must be non-empty strings <= 256 chars.`,
      };
    }
    if (typeof val !== 'string') {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: `${fieldName}.${key} must be a string.`,
      };
    }
    const tooLarge: ValidationResult<never> = {
      ok: false, code: 'VALIDATION_ERROR', message: `${fieldName} must fit in 128 KiB of JSON.`,
    };
    if (val.length > MAX_SNAPSHOT_BYTES) return tooLarge;
    serializedBytes += (pairs.length ? 1 : 0)
      + encoder.encode(JSON.stringify(key) + ':' + JSON.stringify(val)).byteLength;
    if (serializedBytes > MAX_SNAPSHOT_BYTES) return tooLarge;
    pairs.push([key, val]);
  }
  return { ok: true, value: Object.fromEntries(pairs) };
}

function validatePresenceRoster(raw: unknown): ValidationResult<PresenceEditor[]> {
  if (!Array.isArray(raw)) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'presenceRoster must be an array of PresenceEditor objects.',
    };
  }
  if (raw.length > MAX_EDITORS) {
    return { ok: false, code: 'VALIDATION_ERROR', message: `presenceRoster supports at most ${MAX_EDITORS} editors.` };
  }
  const seen = new Set<string>();
  const roster: PresenceEditor[] = [];
  for (let i = 0; i < raw.length; i += 1) {
    const item = raw[i];
    if (!isPlainObject(item)) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: `presenceRoster[${i}] must be an object.`,
      };
    }
    const editorId = typeof item.editorId === 'string' ? item.editorId.trim() : '';
    if (editorId.length === 0 || editorId.length > 128) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: `presenceRoster[${i}].editorId must be a non-empty string <= 128 chars.`,
      };
    }
    if (seen.has(editorId)) {
      return { ok: false, code: 'VALIDATION_ERROR', message: 'presenceRoster must have unique editorIds.' };
    }
    seen.add(editorId);
    if (
      typeof item.cursorPos !== 'number' ||
      !Number.isSafeInteger(item.cursorPos) ||
      item.cursorPos < 0
    ) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: `presenceRoster[${i}].cursorPos must be a non-negative integer.`,
      };
    }
    const lastSeenAt = typeof item.lastSeenAt === 'string' ? item.lastSeenAt.trim() : '';
    if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/.test(lastSeenAt) || !Number.isFinite(Date.parse(lastSeenAt))) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: `presenceRoster[${i}].lastSeenAt must be an ISO UTC timestamp.`,
      };
    }
    roster.push({ editorId, cursorPos: item.cursorPos, lastSeenAt });
  }
  return { ok: true, value: roster };
}

export function mergeStateVectors(
  base: Record<string, number>,
  delta: Record<string, number>,
): Record<string, number> {
  const merged = new Map(Object.entries(base));
  for (const [replicaId, clock] of Object.entries(delta)) {
    const prev = merged.get(replicaId);
    merged.set(replicaId, prev === undefined ? clock : Math.max(prev, clock));
  }
  return Object.fromEntries(merged);
}

export function validateCreateCrdtSnapshotInput(
  raw: unknown,
): ValidationResult<CreateCrdtSnapshotInput> {
  if (!isPlainObject(raw)) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'Request body must be a JSON object.',
    };
  }

  const documentKey = typeof raw.documentKey === 'string' ? raw.documentKey.trim() : '';
  if (documentKey.length === 0 || documentKey.length > 128) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'documentKey must be a non-empty string <= 128 chars.',
    };
  }

  const result: CreateCrdtSnapshotInput = { documentKey };

  if (raw.stateVector !== undefined) {
    const sv = validateStateVector(raw.stateVector, 'stateVector');
    if (!sv.ok) return sv;
    result.stateVector = sv.value;
  }

  if (raw.snapshotPayload !== undefined) {
    const payload = validatePayload(raw.snapshotPayload, 'snapshotPayload');
    if (!payload.ok) return payload;
    result.snapshotPayload = payload.value;
  }

  if (raw.presenceRoster !== undefined) {
    const roster = validatePresenceRoster(raw.presenceRoster);
    if (!roster.ok) return roster;
    result.presenceRoster = roster.value;
  }

  if (raw.propagationP95Ms !== undefined) {
    if (
      typeof raw.propagationP95Ms !== 'number' ||
      !Number.isFinite(raw.propagationP95Ms) ||
      raw.propagationP95Ms < 0
    ) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: 'propagationP95Ms must be a non-negative finite number.',
      };
    }
    result.propagationP95Ms = raw.propagationP95Ms;
  }

  return { ok: true, value: result };
}

export function validateUpdateCrdtSnapshotInput(
  raw: unknown,
): ValidationResult<UpdateCrdtSnapshotInput> {
  if (!isPlainObject(raw)) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'Update body must be a JSON object.',
    };
  }

  if (
    typeof raw.expectedVersion !== 'number' ||
    !Number.isInteger(raw.expectedVersion) ||
    raw.expectedVersion < 1
  ) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'expectedVersion must be an integer >= 1.',
    };
  }

  const result: UpdateCrdtSnapshotInput = { expectedVersion: raw.expectedVersion };
  let hasField = false;

  if (raw.deltaStateVector !== undefined) {
    const sv = validateStateVector(raw.deltaStateVector, 'deltaStateVector');
    if (!sv.ok) return sv;
    result.deltaStateVector = sv.value;
    hasField = true;
  }

  if (raw.deltaPayload !== undefined) {
    const payload = validatePayload(raw.deltaPayload, 'deltaPayload');
    if (!payload.ok) return payload;
    result.deltaPayload = payload.value;
    hasField = true;
  }

  if (raw.presenceRoster !== undefined) {
    const roster = validatePresenceRoster(raw.presenceRoster);
    if (!roster.ok) return roster;
    result.presenceRoster = roster.value;
    hasField = true;
  }

  if (raw.propagationP95Ms !== undefined) {
    if (
      typeof raw.propagationP95Ms !== 'number' ||
      !Number.isFinite(raw.propagationP95Ms) ||
      raw.propagationP95Ms < 0
    ) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: 'propagationP95Ms must be a non-negative finite number.',
      };
    }
    result.propagationP95Ms = raw.propagationP95Ms;
    hasField = true;
  }

  if (raw.status !== undefined) {
    if (typeof raw.status !== 'string' || !CRDT_STATUSES.includes(raw.status as CrdtStatus)) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: 'status must be active, locked, or archived.',
      };
    }
    result.status = raw.status as CrdtStatus;
    hasField = true;
  }

  if (!hasField) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message:
        'At least one of deltaStateVector, deltaPayload, presenceRoster, propagationP95Ms, or status is required.',
    };
  }

  return { ok: true, value: result };
}
