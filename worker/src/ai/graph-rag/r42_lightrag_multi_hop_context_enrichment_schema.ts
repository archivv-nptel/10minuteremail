export type GraphStatus = 'indexed' | 'stale' | 'archived';

export interface GraphEntity {
  id: string;
  label: string;
  type: string;
}

export interface GraphEdge {
  source: string;
  target: string;
  relation: string;
  weight: number;
}

export interface CreateGraphIndexInput {
  corpusKey: string;
  entities: GraphEntity[];
  edges: GraphEdge[];
}

export interface UpdateGraphIndexInput {
  expectedVersion: number;
  status?: GraphStatus;
  entities?: GraphEntity[];
  edges?: GraphEdge[];
}

export interface QueryTwoHopInput {
  seedEntityId: string;
  maxHops?: number;
}

export interface GraphIndexRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  corpusKey: string;
  entities: GraphEntity[];
  edges: GraphEdge[];
  entityCount: number;
  edgeCount: number;
  queryP95Ms: number;
  status: GraphStatus;
  auditChecksum: string;
  graphHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const GRAPH_STATUSES: readonly GraphStatus[] = ['indexed', 'stale', 'archived'];
const MAX_ENTITIES = 500;
const MAX_EDGES = 2000;
const MAX_ID_LENGTH = 128;
const MAX_LABEL_LENGTH = 200;
const MAX_TYPE_LENGTH = 64;
const MAX_CORPUS_KEY_LENGTH = 160;
const MAX_EDGE_WEIGHT = 1000;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function validateNonEmptyString(
  raw: unknown,
  field: string,
  maxLength: number,
): ValidationResult<string> {
  const value = typeof raw === 'string' ? raw.trim() : '';
  if (!value || value.length > maxLength) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: `${field} must be a non-empty string (<= ${maxLength} chars).`,
    };
  }
  return { ok: true, value };
}

function validateEntities(raw: unknown, allowEmpty: boolean): ValidationResult<GraphEntity[]> {
  if (!Array.isArray(raw)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'entities must be an array.' };
  }
  if (!allowEmpty && raw.length === 0) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'entities must be a non-empty array.' };
  }
  if (raw.length > MAX_ENTITIES) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: `entities must contain at most ${MAX_ENTITIES} items.`,
    };
  }

  const entities: GraphEntity[] = [];
  for (let i = 0; i < raw.length; i += 1) {
    const item = raw[i];
    if (!isRecord(item)) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: `entities[${i}] must be an object.`,
      };
    }
    const idRes = validateNonEmptyString(item.id, `entities[${i}].id`, MAX_ID_LENGTH);
    if (!idRes.ok) return idRes;
    const labelRes = validateNonEmptyString(item.label, `entities[${i}].label`, MAX_LABEL_LENGTH);
    if (!labelRes.ok) return labelRes;
    const typeRes = validateNonEmptyString(item.type, `entities[${i}].type`, MAX_TYPE_LENGTH);
    if (!typeRes.ok) return typeRes;

    entities.push({
      id: idRes.value,
      label: labelRes.value,
      type: typeRes.value,
    });
  }
  return { ok: true, value: entities };
}

function validateEdges(raw: unknown): ValidationResult<GraphEdge[]> {
  if (!Array.isArray(raw)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'edges must be an array.' };
  }
  if (raw.length > MAX_EDGES) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: `edges must contain at most ${MAX_EDGES} items.`,
    };
  }

  const edges: GraphEdge[] = [];
  for (let i = 0; i < raw.length; i += 1) {
    const item = raw[i];
    if (!isRecord(item)) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: `edges[${i}] must be an object.`,
      };
    }
    const sourceRes = validateNonEmptyString(item.source, `edges[${i}].source`, MAX_ID_LENGTH);
    if (!sourceRes.ok) return sourceRes;
    const targetRes = validateNonEmptyString(item.target, `edges[${i}].target`, MAX_ID_LENGTH);
    if (!targetRes.ok) return targetRes;
    const relationRes = validateNonEmptyString(
      item.relation,
      `edges[${i}].relation`,
      MAX_ID_LENGTH,
    );
    if (!relationRes.ok) return relationRes;

    const weight = item.weight;
    if (
      typeof weight !== 'number' ||
      !Number.isFinite(weight) ||
      weight <= 0 ||
      weight > MAX_EDGE_WEIGHT
    ) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: `edges[${i}].weight must be a finite number in (0, ${MAX_EDGE_WEIGHT}].`,
      };
    }

    edges.push({
      source: sourceRes.value,
      target: targetRes.value,
      relation: relationRes.value,
      weight,
    });
  }
  return { ok: true, value: edges };
}

export function validateCreateGraphIndexInput(
  raw: unknown,
): ValidationResult<CreateGraphIndexInput> {
  if (!isRecord(raw)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'Request body must be a JSON object.' };
  }
  const corpusKeyRes = validateNonEmptyString(raw.corpusKey, 'corpusKey', MAX_CORPUS_KEY_LENGTH);
  if (!corpusKeyRes.ok) return corpusKeyRes;

  const entitiesRes = validateEntities(raw.entities, false);
  if (!entitiesRes.ok) return entitiesRes;

  const edgesRes = validateEdges(raw.edges === undefined ? [] : raw.edges);
  if (!edgesRes.ok) return edgesRes;

  return {
    ok: true,
    value: {
      corpusKey: corpusKeyRes.value,
      entities: entitiesRes.value,
      edges: edgesRes.value,
    },
  };
}

export function validateUpdateGraphIndexInput(
  raw: unknown,
): ValidationResult<UpdateGraphIndexInput> {
  if (!isRecord(raw)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'Request body must be a JSON object.' };
  }
  if (
    typeof raw.expectedVersion !== 'number' ||
    !Number.isInteger(raw.expectedVersion) ||
    raw.expectedVersion < 1
  ) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'expectedVersion must be a positive integer.',
    };
  }

  const out: UpdateGraphIndexInput = { expectedVersion: raw.expectedVersion };

  if (raw.status !== undefined) {
    const status = typeof raw.status === 'string' ? raw.status.trim() : '';
    if (!GRAPH_STATUSES.includes(status as GraphStatus)) {
      return {
        ok: false,
        code: 'VALIDATION_ERROR',
        message: 'status must be indexed, stale, or archived.',
      };
    }
    out.status = status as GraphStatus;
  }

  if (raw.entities !== undefined) {
    const entitiesRes = validateEntities(raw.entities, true);
    if (!entitiesRes.ok) return entitiesRes;
    out.entities = entitiesRes.value;
  }

  if (raw.edges !== undefined) {
    const edgesRes = validateEdges(raw.edges);
    if (!edgesRes.ok) return edgesRes;
    out.edges = edgesRes.value;
  }

  if (out.status === undefined && out.entities === undefined && out.edges === undefined) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'At least one updatable field is required.',
    };
  }

  return { ok: true, value: out };
}

export function validateQueryTwoHopInput(raw: unknown): ValidationResult<QueryTwoHopInput> {
  if (!isRecord(raw)) {
    return { ok: false, code: 'VALIDATION_ERROR', message: 'Request body must be a JSON object.' };
  }
  const seedRes = validateNonEmptyString(raw.seedEntityId, 'seedEntityId', MAX_ID_LENGTH);
  if (!seedRes.ok) return seedRes;

  const maxHops = raw.maxHops === undefined ? 2 : raw.maxHops;
  if (typeof maxHops !== 'number' || !Number.isInteger(maxHops) || maxHops < 1 || maxHops > 2) {
    return {
      ok: false,
      code: 'VALIDATION_ERROR',
      message: 'maxHops must be an integer between 1 and 2.',
    };
  }

  return {
    ok: true,
    value: {
      seedEntityId: seedRes.value,
      maxHops,
    },
  };
}
