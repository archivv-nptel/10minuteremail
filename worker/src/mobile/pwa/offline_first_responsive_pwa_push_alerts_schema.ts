export type SyncCursorStatus = 'synced' | 'offline_queued' | 'conflict' | 'archived';

export type OfflineMutationOp = 'archive' | 'mark_read' | 'star' | 'delete';

export interface OfflineMutation {
  mutationId: string;
  op: OfflineMutationOp;
  targetId: string;
  clientTs: number;
}

export interface CreatePwaSyncCursorInput {
  deviceId: string;
  syncCursor?: number;
  pendingMutations: OfflineMutation[];
  pushEndpointUrl: string;
  lighthousePwaScore?: number;
}

export interface UpdatePwaSyncCursorInput {
  expectedVersion: number;
  syncCursor?: number;
  pendingMutations?: OfflineMutation[];
  status?: SyncCursorStatus;
}

export interface PwaSyncCursorRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  deviceId: string;
  syncCursor: number;
  pendingMutations: OfflineMutation[];
  pushEndpointHash: string;
  lighthousePwaScore: number;
  status: SyncCursorStatus;
  auditChecksum: string;
  cursorHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; errors: string[] };

const VALID_STATUSES: readonly SyncCursorStatus[] = [
  'synced',
  'offline_queued',
  'conflict',
  'archived',
];

const VALID_OPS: readonly OfflineMutationOp[] = [
  'archive',
  'mark_read',
  'star',
  'delete',
];

const DEVICE_ID_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9_.:-]{2,127}$/;
const MAX_MUTATIONS = 500;

export function mergeOfflineMutations(
  existing: readonly OfflineMutation[],
  incoming: readonly OfflineMutation[],
): OfflineMutation[] {
  const byId = new Map<string, OfflineMutation>();
  for (const mutation of existing) {
    byId.set(mutation.mutationId, { ...mutation });
  }
  for (const mutation of incoming) {
    byId.set(mutation.mutationId, { ...mutation });
  }
  return Array.from(byId.values()).sort((a, b) => {
    if (a.clientTs !== b.clientTs) {
      return a.clientTs - b.clientTs;
    }
    return a.mutationId.localeCompare(b.mutationId);
  });
}

function validateMutationArray(
  raw: unknown,
  fieldName: string,
  errors: string[],
): OfflineMutation[] | undefined {
  if (!Array.isArray(raw) || raw.length > MAX_MUTATIONS) {
    errors.push(`${fieldName} must be an array of up to ${MAX_MUTATIONS} offline mutations.`);
    return undefined;
  }

  const parsed: OfflineMutation[] = [];
  for (let i = 0; i < raw.length; i += 1) {
    const item = raw[i];
    if (typeof item !== 'object' || item === null || Array.isArray(item)) {
      errors.push(`${fieldName}[${i}] must be an object.`);
      continue;
    }
    const m = item as Record<string, unknown>;
    const mutationId = typeof m.mutationId === 'string' ? m.mutationId.trim() : '';
    const op = m.op;
    const targetId = typeof m.targetId === 'string' ? m.targetId.trim() : '';
    const clientTs = m.clientTs;

    if (mutationId.length === 0 || mutationId.length > 128) {
      errors.push(`${fieldName}[${i}].mutationId must be a non-empty string up to 128 characters.`);
    }
    if (typeof op !== 'string' || !VALID_OPS.includes(op as OfflineMutationOp)) {
      errors.push(`${fieldName}[${i}].op must be one of: ${VALID_OPS.join(', ')}.`);
    }
    if (targetId.length === 0 || targetId.length > 128) {
      errors.push(`${fieldName}[${i}].targetId must be a non-empty string up to 128 characters.`);
    }
    if (
      typeof clientTs !== 'number' ||
      !Number.isFinite(clientTs) ||
      !Number.isInteger(clientTs) ||
      clientTs < 0
    ) {
      errors.push(`${fieldName}[${i}].clientTs must be a non-negative integer.`);
    }

    if (
      mutationId.length > 0 &&
      mutationId.length <= 128 &&
      typeof op === 'string' &&
      VALID_OPS.includes(op as OfflineMutationOp) &&
      targetId.length > 0 &&
      targetId.length <= 128 &&
      typeof clientTs === 'number' &&
      Number.isInteger(clientTs) &&
      clientTs >= 0
    ) {
      parsed.push({
        mutationId,
        op: op as OfflineMutationOp,
        targetId,
        clientTs,
      });
    }
  }

  return parsed;
}

export function validateCreatePwaSyncCursorInput(
  raw: unknown,
): ValidationResult<CreatePwaSyncCursorInput> {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return { ok: false, errors: ['Request body must be a JSON object.'] };
  }
  const obj = raw as Record<string, unknown>;
  const errors: string[] = [];

  const deviceId = typeof obj.deviceId === 'string' ? obj.deviceId.trim() : '';
  if (!DEVICE_ID_REGEX.test(deviceId)) {
    errors.push('deviceId must be 3 to 128 characters using letters, numbers, "_", "-", ".", or ":".');
  }

  let syncCursor = 0;
  if (obj.syncCursor !== undefined) {
    if (
      typeof obj.syncCursor !== 'number' ||
      !Number.isInteger(obj.syncCursor) ||
      obj.syncCursor < 0
    ) {
      errors.push('syncCursor must be a non-negative integer.');
    } else {
      syncCursor = obj.syncCursor;
    }
  }

  const parsedMutations = validateMutationArray(obj.pendingMutations, 'pendingMutations', errors);

  const pushEndpointUrl = typeof obj.pushEndpointUrl === 'string' ? obj.pushEndpointUrl.trim() : '';
  if (pushEndpointUrl.length === 0 || pushEndpointUrl.length > 2048) {
    errors.push('pushEndpointUrl must be a valid HTTPS URL up to 2048 characters.');
  } else {
    try {
      const parsedUrl = new URL(pushEndpointUrl);
      if (parsedUrl.protocol !== 'https:') {
        errors.push('pushEndpointUrl must use the https: protocol.');
      }
    } catch {
      errors.push('pushEndpointUrl must be a valid URL.');
    }
  }

  let lighthousePwaScore = 98;
  if (obj.lighthousePwaScore !== undefined) {
    if (
      typeof obj.lighthousePwaScore !== 'number' ||
      !Number.isInteger(obj.lighthousePwaScore) ||
      obj.lighthousePwaScore < 0 ||
      obj.lighthousePwaScore > 100
    ) {
      errors.push('lighthousePwaScore must be an integer between 0 and 100.');
    } else {
      lighthousePwaScore = obj.lighthousePwaScore;
    }
  }

  if (errors.length > 0 || parsedMutations === undefined) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: {
      deviceId,
      syncCursor,
      pendingMutations: mergeOfflineMutations([], parsedMutations),
      pushEndpointUrl,
      lighthousePwaScore,
    },
  };
}

export function validateUpdatePwaSyncCursorInput(
  raw: unknown,
): ValidationResult<UpdatePwaSyncCursorInput> {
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

  let syncCursor: number | undefined;
  if (obj.syncCursor !== undefined) {
    if (
      typeof obj.syncCursor !== 'number' ||
      !Number.isInteger(obj.syncCursor) ||
      obj.syncCursor < 0
    ) {
      errors.push('syncCursor must be a non-negative integer.');
    } else {
      syncCursor = obj.syncCursor;
    }
  }

  let pendingMutations: OfflineMutation[] | undefined;
  if (obj.pendingMutations !== undefined) {
    pendingMutations = validateMutationArray(obj.pendingMutations, 'pendingMutations', errors);
  }

  let status: SyncCursorStatus | undefined;
  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.includes(obj.status as SyncCursorStatus)) {
      errors.push(`status must be one of: ${VALID_STATUSES.join(', ')}.`);
    } else {
      status = obj.status as SyncCursorStatus;
    }
  }

  if (syncCursor === undefined && pendingMutations === undefined && status === undefined) {
    errors.push('At least one of syncCursor, pendingMutations, or status must be provided.');
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: {
      expectedVersion: obj.expectedVersion as number,
      ...(syncCursor !== undefined ? { syncCursor } : {}),
      ...(pendingMutations !== undefined ? { pendingMutations } : {}),
      ...(status !== undefined ? { status } : {}),
    },
  };
}
