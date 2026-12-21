/**
 * Layer 1 & 2 Schema, Types, DAG Acyclicity Validator (Kahn's Algorithm), and Request Validators
 * Feature R25-F01: Multi-Domain Inbound/Outbound Router
 */

export const R25_F01_FEATURE_ID = 'R25-F01' as const;
export const R25_F01_ROUTE_BASE =
  '/api/v2/10minuteremail/multi-domain-inbound-outbound-router' as const;
export const R25_F01_CLOUDEVENT_TYPE =
  'com.aether.r25.multi_domain_inbound_outbound_router.v1' as const;

export type RouteDirection = 'inbound' | 'outbound' | 'bidirectional';
export type RouteStatus = 'active' | 'paused' | 'draining';
export type DagNodeType =
  | 'ingress'
  | 'filter'
  | 'rewrite'
  | 'pool_dispatch'
  | 'egress';

export interface DagNode {
  id: string;
  type: DagNodeType;
  label?: string;
  config?: Record<string, string | number | boolean>;
}

export interface DagEdge {
  from: string;
  to: string;
  condition?: string;
  priority?: number;
}

export interface DagRulesGraph {
  nodes: DagNode[];
  edges: DagEdge[];
}

export interface CreateRouteInput {
  domain: string;
  direction: RouteDirection;
  targetPool: string;
  dagRules: DagRulesGraph;
  status?: RouteStatus;
  idempotencyKey?: string;
  tenantId?: string;
}

export interface NormalizedCreateRouteInput {
  domain: string;
  direction: RouteDirection;
  targetPool: string;
  dagRules: DagRulesGraph;
  status: RouteStatus;
  idempotencyKey: string;
}

export interface UpdateRouteInput {
  expectedVersion: number;
  domain?: string;
  direction?: RouteDirection;
  targetPool?: string;
  dagRules?: DagRulesGraph;
  status?: RouteStatus;
  tenantId?: string;
}

export interface NormalizedUpdateRouteInput {
  expectedVersion: number;
  domain?: string;
  direction?: RouteDirection;
  targetPool?: string;
  dagRules?: DagRulesGraph;
  status?: RouteStatus;
}

export interface RouteRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  domain: string;
  direction: RouteDirection;
  targetPool: string;
  dagRules: DagRulesGraph;
  status: RouteStatus;
  version: number;
  auditChecksum: string;
  checkpointSignature: string;
  createdAt: string;
  updatedAt: string;
}

export interface UsageMetrics {
  tenantId: string;
  totalDispatches: number;
  updatedAt: string;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const VALID_DIRECTIONS: ReadonlySet<string> = new Set([
  'inbound',
  'outbound',
  'bidirectional',
]);

const VALID_STATUSES: ReadonlySet<string> = new Set([
  'active',
  'paused',
  'draining',
]);

const VALID_NODE_TYPES: ReadonlySet<string> = new Set([
  'ingress',
  'filter',
  'rewrite',
  'pool_dispatch',
  'egress',
]);

const DOMAIN_REGEX =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

const TARGET_POOL_REGEX = /^[a-zA-Z0-9._:-]{2,128}$/;
const NODE_ID_REGEX = /^[a-zA-Z0-9._:-]{1,64}$/;
const IDEMPOTENCY_KEY_REGEX = /^[a-zA-Z0-9._:-]{4,128}$/;

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export function validateDomainName(raw: unknown): ValidationResult<string> {
  if (typeof raw !== 'string') {
    return {
      ok: false,
      code: 'INVALID_DOMAIN',
      message: 'Domain must be a non-empty string.',
    };
  }
  const normalized = raw.trim().toLowerCase();
  if (!DOMAIN_REGEX.test(normalized)) {
    return {
      ok: false,
      code: 'INVALID_DOMAIN',
      message: `Domain "${raw}" is not a valid fully qualified domain name.`,
    };
  }
  return { ok: true, value: normalized };
}

export function validateDagAcyclic(
  nodes: ReadonlyArray<DagNode>,
  edges: ReadonlyArray<DagEdge>,
): ValidationResult<{ topologicalOrder: string[] }> {
  if (!Array.isArray(nodes) || nodes.length === 0) {
    return {
      ok: false,
      code: 'INVALID_DAG_NODES',
      message: 'Routing DAG must contain at least one node.',
    };
  }
  if (!Array.isArray(edges)) {
    return {
      ok: false,
      code: 'INVALID_DAG_EDGES',
      message: 'Routing DAG edges must be an array.',
    };
  }

  const inDegree = new Map<string, number>();
  const adjacency = new Map<string, string[]>();

  for (const node of nodes) {
    if (
      !isPlainObject(node) ||
      typeof node.id !== 'string' ||
      !NODE_ID_REGEX.test(node.id.trim())
    ) {
      return {
        ok: false,
        code: 'INVALID_DAG_NODE',
        message: 'Every DAG node must have a valid non-empty id.',
      };
    }
    if (typeof node.type !== 'string' || !VALID_NODE_TYPES.has(node.type)) {
      return {
        ok: false,
        code: 'INVALID_DAG_NODE_TYPE',
        message: `Unsupported DAG node type "${String(node.type)}".`,
      };
    }
    const id = node.id.trim();
    if (inDegree.has(id)) {
      return {
        ok: false,
        code: 'DUPLICATE_DAG_NODE',
        message: `Duplicate DAG node id "${id}".`,
      };
    }
    inDegree.set(id, 0);
    adjacency.set(id, []);
  }

  for (const edge of edges) {
    if (
      !isPlainObject(edge) ||
      typeof edge.from !== 'string' ||
      typeof edge.to !== 'string'
    ) {
      return {
        ok: false,
        code: 'INVALID_DAG_EDGE',
        message: 'Every DAG edge must specify string "from" and "to" node ids.',
      };
    }
    const from = edge.from.trim();
    const to = edge.to.trim();
    if (!inDegree.has(from) || !inDegree.has(to)) {
      return {
        ok: false,
        code: 'UNKNOWN_DAG_EDGE_NODE',
        message: `Edge "${from} -> ${to}" references an undefined node.`,
      };
    }
    if (from === to) {
      return {
        ok: false,
        code: 'CYCLIC_ROUTING_DAG',
        message: `Self-loop detected on DAG node "${from}".`,
      };
    }
    const neighbors = adjacency.get(from);
    if (neighbors) {
      neighbors.push(to);
    }
    inDegree.set(to, (inDegree.get(to) ?? 0) + 1);
  }

  // Kahn's topological sort
  const queue: string[] = [];
  for (const [nodeId, degree] of inDegree.entries()) {
    if (degree === 0) {
      queue.push(nodeId);
    }
  }

  const topologicalOrder: string[] = [];
  let head = 0;
  while (head < queue.length) {
    const current = queue[head];
    head += 1;
    topologicalOrder.push(current);

    const neighbors = adjacency.get(current) ?? [];
    for (const next of neighbors) {
      const nextDeg = (inDegree.get(next) ?? 0) - 1;
      inDegree.set(next, nextDeg);
      if (nextDeg === 0) {
        queue.push(next);
      }
    }
  }

  if (topologicalOrder.length !== inDegree.size) {
    return {
      ok: false,
      code: 'CYCLIC_ROUTING_DAG',
      message: 'Routing DAG contains a cycle and cannot be scheduled safely.',
    };
  }

  return { ok: true, value: { topologicalOrder } };
}

function normalizeDagGraph(raw: unknown): ValidationResult<DagRulesGraph> {
  if (!isPlainObject(raw)) {
    return {
      ok: false,
      code: 'INVALID_DAG_RULES',
      message: 'dagRules must be an object with nodes and edges arrays.',
    };
  }
  const rawNodes = raw.nodes;
  const rawEdges = raw.edges;
  if (!Array.isArray(rawNodes) || !Array.isArray(rawEdges)) {
    return {
      ok: false,
      code: 'INVALID_DAG_RULES',
      message: 'dagRules must contain "nodes" and "edges" arrays.',
    };
  }

  const nodes: DagNode[] = [];
  for (const item of rawNodes) {
    if (!isPlainObject(item)) {
      return {
        ok: false,
        code: 'INVALID_DAG_NODE',
        message: 'Each DAG node must be an object.',
      };
    }
    const id = typeof item.id === 'string' ? item.id.trim() : '';
    const type = typeof item.type === 'string' ? item.type : '';
    if (!NODE_ID_REGEX.test(id) || !VALID_NODE_TYPES.has(type)) {
      return {
        ok: false,
        code: 'INVALID_DAG_NODE',
        message: `Invalid DAG node definition for id "${id}".`,
      };
    }
    const normalizedNode: DagNode = {
      id,
      type: type as DagNodeType,
    };
    if (typeof item.label === 'string' && item.label.trim().length > 0) {
      normalizedNode.label = item.label.trim();
    }
    if (isPlainObject(item.config)) {
      const cleanConfig: Record<string, string | number | boolean> = {};
      for (const [k, v] of Object.entries(item.config)) {
        if (
          typeof v === 'string' ||
          typeof v === 'number' ||
          typeof v === 'boolean'
        ) {
          cleanConfig[k] = v;
        }
      }
      normalizedNode.config = cleanConfig;
    }
    nodes.push(normalizedNode);
  }

  const edges: DagEdge[] = [];
  for (const item of rawEdges) {
    if (!isPlainObject(item)) {
      return {
        ok: false,
        code: 'INVALID_DAG_EDGE',
        message: 'Each DAG edge must be an object.',
      };
    }
    const from = typeof item.from === 'string' ? item.from.trim() : '';
    const to = typeof item.to === 'string' ? item.to.trim() : '';
    const normalizedEdge: DagEdge = { from, to };
    if (typeof item.condition === 'string' && item.condition.trim().length > 0) {
      normalizedEdge.condition = item.condition.trim();
    }
    if (typeof item.priority === 'number' && Number.isFinite(item.priority)) {
      normalizedEdge.priority = Math.trunc(item.priority);
    }
    edges.push(normalizedEdge);
  }

  const acyclic = validateDagAcyclic(nodes, edges);
  if (!acyclic.ok) {
    return acyclic;
  }

  return { ok: true, value: { nodes, edges } };
}

export function validateCreateRouteInput(
  raw: unknown,
  headerIdempotencyKey?: string | null,
): ValidationResult<NormalizedCreateRouteInput> {
  if (!isPlainObject(raw)) {
    return {
      ok: false,
      code: 'INVALID_BODY',
      message: 'Request body must be a JSON object.',
    };
  }

  const domainRes = validateDomainName(raw.domain);
  if (!domainRes.ok) {
    return domainRes;
  }

  if (
    typeof raw.direction !== 'string' ||
    !VALID_DIRECTIONS.has(raw.direction)
  ) {
    return {
      ok: false,
      code: 'INVALID_DIRECTION',
      message: 'direction must be one of "inbound", "outbound", or "bidirectional".',
    };
  }

  const targetPool =
    typeof raw.targetPool === 'string' ? raw.targetPool.trim() : '';
  if (!TARGET_POOL_REGEX.test(targetPool)) {
    return {
      ok: false,
      code: 'INVALID_TARGET_POOL',
      message: 'targetPool must be 2-128 characters of alphanumeric, dot, dash, underscore, or colon.',
    };
  }

  const statusRaw = raw.status ?? 'active';
  if (typeof statusRaw !== 'string' || !VALID_STATUSES.has(statusRaw)) {
    return {
      ok: false,
      code: 'INVALID_STATUS',
      message: 'status must be one of "active", "paused", or "draining".',
    };
  }

  const idempotencySource =
    (typeof headerIdempotencyKey === 'string' && headerIdempotencyKey.trim().length > 0
      ? headerIdempotencyKey.trim()
      : typeof raw.idempotencyKey === 'string'
        ? raw.idempotencyKey.trim()
        : '');

  if (!IDEMPOTENCY_KEY_REGEX.test(idempotencySource)) {
    return {
      ok: false,
      code: 'MISSING_IDEMPOTENCY_KEY',
      message:
        'A valid Idempotency-Key header or idempotencyKey body field (4-128 safe characters) is required.',
    };
  }

  const dagRes = normalizeDagGraph(raw.dagRules);
  if (!dagRes.ok) {
    return dagRes;
  }

  return {
    ok: true,
    value: {
      domain: domainRes.value,
      direction: raw.direction as RouteDirection,
      targetPool,
      dagRules: dagRes.value,
      status: statusRaw as RouteStatus,
      idempotencyKey: idempotencySource,
    },
  };
}

export function validateUpdateRouteInput(
  raw: unknown,
): ValidationResult<NormalizedUpdateRouteInput> {
  if (!isPlainObject(raw)) {
    return {
      ok: false,
      code: 'INVALID_BODY',
      message: 'Request body must be a JSON object.',
    };
  }

  if (
    typeof raw.expectedVersion !== 'number' ||
    !Number.isInteger(raw.expectedVersion) ||
    raw.expectedVersion < 1
  ) {
    return {
      ok: false,
      code: 'INVALID_EXPECTED_VERSION',
      message: 'expectedVersion must be a positive integer.',
    };
  }

  const normalized: NormalizedUpdateRouteInput = {
    expectedVersion: raw.expectedVersion,
  };
  let hasMutationField = false;

  if (raw.domain !== undefined) {
    const domainRes = validateDomainName(raw.domain);
    if (!domainRes.ok) {
      return domainRes;
    }
    normalized.domain = domainRes.value;
    hasMutationField = true;
  }

  if (raw.direction !== undefined) {
    if (
      typeof raw.direction !== 'string' ||
      !VALID_DIRECTIONS.has(raw.direction)
    ) {
      return {
        ok: false,
        code: 'INVALID_DIRECTION',
        message: 'direction must be one of "inbound", "outbound", or "bidirectional".',
      };
    }
    normalized.direction = raw.direction as RouteDirection;
    hasMutationField = true;
  }

  if (raw.targetPool !== undefined) {
    const targetPool =
      typeof raw.targetPool === 'string' ? raw.targetPool.trim() : '';
    if (!TARGET_POOL_REGEX.test(targetPool)) {
      return {
        ok: false,
        code: 'INVALID_TARGET_POOL',
        message: 'targetPool must be 2-128 safe characters.',
      };
    }
    normalized.targetPool = targetPool;
    hasMutationField = true;
  }

  if (raw.status !== undefined) {
    if (typeof raw.status !== 'string' || !VALID_STATUSES.has(raw.status)) {
      return {
        ok: false,
        code: 'INVALID_STATUS',
        message: 'status must be one of "active", "paused", or "draining".',
      };
    }
    normalized.status = raw.status as RouteStatus;
    hasMutationField = true;
  }

  if (raw.dagRules !== undefined) {
    const dagRes = normalizeDagGraph(raw.dagRules);
    if (!dagRes.ok) {
      return dagRes;
    }
    normalized.dagRules = dagRes.value;
    hasMutationField = true;
  }

  if (!hasMutationField) {
    return {
      ok: false,
      code: 'EMPTY_UPDATE',
      message: 'At least one mutable route field must be provided.',
    };
  }

  return { ok: true, value: normalized };
}
