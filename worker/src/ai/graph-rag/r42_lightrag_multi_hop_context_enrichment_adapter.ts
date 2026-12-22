import {
  type CreateGraphIndexInput,
  type GraphEdge,
  type GraphEntity,
  type GraphIndexRecord,
  type GraphStatus,
  type QueryTwoHopInput,
  type UpdateGraphIndexInput,
} from './r42_lightrag_multi_hop_context_enrichment_schema.ts';

export class GraphIndexConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'GraphIndexConflictError';
  }
}

export class GraphIndexNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'GraphIndexNotFoundError';
  }
}

export interface TwoHopQueryResult {
  seedEntityId: string;
  reachedEntityIds: string[];
  traversedEdges: GraphEdge[];
  score: number;
}

interface GraphRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  corpus_key: string;
  entities_json: string;
  edges_json: string;
  entity_count: number;
  edge_count: number;
  query_p95_ms: number;
  status: string;
  audit_checksum: string;
  graph_hmac: string;
  version: number;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

function toHex(buf: ArrayBuffer): string {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
  return toHex(digest);
}

async function hmacSha256Hex(secret: string, payload: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload));
  return toHex(sig);
}

function edgeKey(edge: GraphEdge): string {
  return `${edge.source}\0${edge.target}\0${edge.relation}`;
}

function mergeEntities(
  existing: readonly GraphEntity[],
  incoming: readonly GraphEntity[],
): GraphEntity[] {
  const map = new Map<string, GraphEntity>();
  for (const entity of existing) {
    map.set(entity.id, { id: entity.id, label: entity.label, type: entity.type });
  }
  for (const entity of incoming) {
    map.set(entity.id, { id: entity.id, label: entity.label, type: entity.type });
  }
  return Array.from(map.values());
}

function mergeEdges(existing: readonly GraphEdge[], incoming: readonly GraphEdge[]): GraphEdge[] {
  const map = new Map<string, GraphEdge>();
  for (const edge of existing) {
    map.set(edgeKey(edge), {
      source: edge.source,
      target: edge.target,
      relation: edge.relation,
      weight: edge.weight,
    });
  }
  for (const edge of incoming) {
    map.set(edgeKey(edge), {
      source: edge.source,
      target: edge.target,
      relation: edge.relation,
      weight: edge.weight,
    });
  }
  return Array.from(map.values());
}

function compareStrings(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

export function queryTwoHopContext(
  record: GraphIndexRecord,
  seedEntityId: string,
  maxHops = 2,
): TwoHopQueryResult {
  const hopLimit = Math.max(1, Math.min(2, Math.trunc(maxHops)));
  const entityIds = new Set(record.entities.map((e) => e.id));
  const adjacency = new Map<string, Array<{ neighbor: string; edge: GraphEdge }>>();

  const sortedEdges = [...record.edges].sort((a, b) => {
    const srcCmp = compareStrings(a.source, b.source);
    if (srcCmp !== 0) return srcCmp;
    const tgtCmp = compareStrings(a.target, b.target);
    if (tgtCmp !== 0) return tgtCmp;
    return compareStrings(a.relation, b.relation);
  });

  const addLink = (from: string, neighbor: string, edge: GraphEdge): void => {
    let list = adjacency.get(from);
    if (!list) {
      list = [];
      adjacency.set(from, list);
    }
    list.push({ neighbor, edge });
  };

  for (const edge of sortedEdges) {
    addLink(edge.source, edge.target, edge);
    if (edge.target !== edge.source) {
      addLink(edge.target, edge.source, edge);
    }
  }

  for (const list of adjacency.values()) {
    list.sort((a, b) => {
      const nCmp = compareStrings(a.neighbor, b.neighbor);
      if (nCmp !== 0) return nCmp;
      const rCmp = compareStrings(a.edge.relation, b.edge.relation);
      if (rCmp !== 0) return rCmp;
      return compareStrings(a.edge.source, b.edge.source);
    });
  }

  if (!entityIds.has(seedEntityId) && !adjacency.has(seedEntityId)) {
    return {
      seedEntityId,
      reachedEntityIds: [],
      traversedEdges: [],
      score: 0,
    };
  }

  const visited = new Set<string>([seedEntityId]);
  const reachedEntityIds: string[] = [seedEntityId];
  const traversedEdgeKeys = new Set<string>();
  const traversedEdges: GraphEdge[] = [];
  const queue: Array<{ nodeId: string; depth: number }> = [{ nodeId: seedEntityId, depth: 0 }];
  let rawScore = 0;

  while (queue.length > 0) {
    const current = queue.shift();
    if (!current || current.depth >= hopLimit) continue;

    const neighbors = adjacency.get(current.nodeId) ?? [];
    const nextDepth = current.depth + 1;
    const hopFactor = nextDepth === 1 ? 1 : 0.5;

    for (const entry of neighbors) {
      const key = edgeKey(entry.edge);
      if (!traversedEdgeKeys.has(key)) {
        traversedEdgeKeys.add(key);
        traversedEdges.push(entry.edge);
        rawScore += entry.edge.weight * hopFactor;
      }
      if (!visited.has(entry.neighbor)) {
        visited.add(entry.neighbor);
        reachedEntityIds.push(entry.neighbor);
        if (nextDepth < hopLimit) {
          queue.push({ nodeId: entry.neighbor, depth: nextDepth });
        }
      }
    }
  }

  return {
    seedEntityId,
    reachedEntityIds,
    traversedEdges,
    score: Number(rawScore.toFixed(4)),
  };
}

function mapRow(row: GraphRow): GraphIndexRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    corpusKey: row.corpus_key,
    entities: JSON.parse(row.entities_json) as GraphEntity[],
    edges: JSON.parse(row.edges_json) as GraphEdge[],
    entityCount: row.entity_count,
    edgeCount: row.edge_count,
    queryP95Ms: row.query_p95_ms,
    status: row.status as GraphStatus,
    auditChecksum: row.audit_checksum,
    graphHmac: row.graph_hmac,
    version: row.version,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

const SELECT_COLS = [
  'id',
  'tenant_id',
  'idempotency_key',
  'corpus_key',
  'entities_json',
  'edges_json',
  'entity_count',
  'edge_count',
  'query_p95_ms',
  'status',
  'audit_checksum',
  'graph_hmac',
  'version',
  'created_at',
  'updated_at',
  'deleted_at',
].join(', ');

export class GraphIndexRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    if (!signingSecret || signingSecret.trim().length < 8) {
      throw new Error('GraphIndexRepository requires a non-empty signing secret (>= 8 chars).');
    }
    this.db = db;
    this.signingSecret = signingSecret;
  }

  private async appendLedger(
    tenantId: string,
    graphId: string | null,
    action: string,
    latencyMs: number,
  ): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO f28_graph_usage_ledger (id, tenant_id, graph_id, action, latency_ms, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        crypto.randomUUID(),
        tenantId,
        graphId,
        action,
        Math.max(0, Math.round(latencyMs)),
        new Date().toISOString(),
      )
      .run();
  }

  async create(
    tenantId: string,
    input: CreateGraphIndexInput,
    idempotencyKey?: string,
  ): Promise<{ record: GraphIndexRecord; replayed: boolean; latencyMs: number }> {
    const startedAt = Date.now();
    const normKey = idempotencyKey && idempotencyKey.trim().length > 0 ? idempotencyKey.trim() : null;
    if (normKey !== null) {
      const existing = await this.db
        .prepare(
          `SELECT ${SELECT_COLS} FROM f28_graph_sync_entities
           WHERE tenant_id = ? AND idempotency_key = ? AND deleted_at IS NULL LIMIT 1`,
        )
        .bind(tenantId, normKey)
        .first<GraphRow>();
      if (existing) {
        const latencyMs = Math.max(0, Date.now() - startedAt);
        await this.appendLedger(tenantId, existing.id, 'create_replay', latencyMs);
        return { record: mapRow(existing), replayed: true, latencyMs };
      }
    }

    const entities = mergeEntities([], input.entities);
    const edges = mergeEdges([], input.edges);
    const entitiesJson = JSON.stringify(entities);
    const edgesJson = JSON.stringify(edges);
    const entityCount = entities.length;
    const edgeCount = edges.length;
    const status: GraphStatus = 'indexed';
    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    const elapsedMs = Math.max(1, Date.now() - startedAt);
    const queryP95Ms = Number(Math.max(1, elapsedMs).toFixed(2));

    const payload = `${tenantId}:${id}:${input.corpusKey}:${entitiesJson}:${edgesJson}:${entityCount}:${edgeCount}:${status}:1`;
    const auditChecksum = await sha256Hex(payload);
    const graphHmac = await hmacSha256Hex(this.signingSecret, `${payload}:${auditChecksum}`);

    await this.db
      .prepare(
        `INSERT INTO f28_graph_sync_entities (${SELECT_COLS})
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, NULL)`,
      )
      .bind(
        id,
        tenantId,
        normKey,
        input.corpusKey,
        entitiesJson,
        edgesJson,
        entityCount,
        edgeCount,
        queryP95Ms,
        status,
        auditChecksum,
        graphHmac,
        nowIso,
        nowIso,
      )
      .run();

    const latencyMs = Math.max(0, Date.now() - startedAt);
    await this.appendLedger(tenantId, id, 'create', latencyMs);
    const created = await this.getById(tenantId, id);
    if (!created) {
      throw new Error('Failed to read back created graph index.');
    }
    return { record: created, replayed: false, latencyMs };
  }

  async list(tenantId: string, limit = 50): Promise<GraphIndexRecord[]> {
    const safeLimit = Math.max(1, Math.min(200, Math.trunc(limit)));
    const res = await this.db
      .prepare(
        `SELECT ${SELECT_COLS} FROM f28_graph_sync_entities
         WHERE tenant_id = ? AND deleted_at IS NULL
         ORDER BY created_at DESC LIMIT ?`,
      )
      .bind(tenantId, safeLimit)
      .all<GraphRow>();
    return (res.results ?? []).map(mapRow);
  }

  async getById(tenantId: string, id: string): Promise<GraphIndexRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT ${SELECT_COLS} FROM f28_graph_sync_entities
         WHERE id = ? AND tenant_id = ? AND deleted_at IS NULL LIMIT 1`,
      )
      .bind(id, tenantId)
      .first<GraphRow>();
    return row ? mapRow(row) : null;
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateGraphIndexInput,
  ): Promise<GraphIndexRecord> {
    const startedAt = Date.now();
    const existing = await this.getById(tenantId, id);
    if (!existing) {
      throw new GraphIndexNotFoundError(`Graph index ${id} not found for tenant ${tenantId}.`);
    }
    if (existing.version !== input.expectedVersion) {
      throw new GraphIndexConflictError(
        `Version conflict on graph index ${id}: expected ${input.expectedVersion}, actual ${existing.version}.`,
      );
    }

    const nextEntities = input.entities
      ? mergeEntities(existing.entities, input.entities)
      : existing.entities;
    const nextEdges = input.edges ? mergeEdges(existing.edges, input.edges) : existing.edges;
    const entitiesJson = JSON.stringify(nextEntities);
    const edgesJson = JSON.stringify(nextEdges);
    const entityCount = nextEntities.length;
    const edgeCount = nextEdges.length;
    const nextStatus = input.status ?? existing.status;
    const nextVersion = existing.version + 1;
    const nowIso = new Date().toISOString();

    const payload = `${tenantId}:${id}:${existing.corpusKey}:${entitiesJson}:${edgesJson}:${entityCount}:${edgeCount}:${nextStatus}:${nextVersion}`;
    const auditChecksum = await sha256Hex(payload);
    const graphHmac = await hmacSha256Hex(this.signingSecret, `${payload}:${auditChecksum}`);

    const res = await this.db
      .prepare(
        `UPDATE f28_graph_sync_entities
         SET entities_json = ?, edges_json = ?, entity_count = ?, edge_count = ?,
             status = ?, audit_checksum = ?, graph_hmac = ?, version = ?, updated_at = ?
         WHERE id = ? AND tenant_id = ? AND version = ? AND deleted_at IS NULL`,
      )
      .bind(
        entitiesJson,
        edgesJson,
        entityCount,
        edgeCount,
        nextStatus,
        auditChecksum,
        graphHmac,
        nextVersion,
        nowIso,
        id,
        tenantId,
        input.expectedVersion,
      )
      .run();

    const changes = Number((res as unknown as { meta?: { changes?: number } }).meta?.changes ?? 0);
    if (changes === 0) {
      throw new GraphIndexConflictError(`Concurrent modification detected on graph index ${id}.`);
    }
    await this.appendLedger(tenantId, id, 'update', Date.now() - startedAt);
    const updated = await this.getById(tenantId, id);
    if (!updated) {
      throw new GraphIndexNotFoundError(`Graph index ${id} disappeared after update.`);
    }
    return updated;
  }

  async queryHops(
    tenantId: string,
    id: string,
    input: QueryTwoHopInput,
  ): Promise<TwoHopQueryResult> {
    const startedAt = Date.now();
    const record = await this.getById(tenantId, id);
    if (!record) {
      throw new GraphIndexNotFoundError(`Graph index ${id} not found for tenant ${tenantId}.`);
    }
    const result = queryTwoHopContext(record, input.seedEntityId, input.maxHops);
    await this.appendLedger(tenantId, id, 'query_hops', Date.now() - startedAt);
    return result;
  }

  async softDelete(tenantId: string, id: string): Promise<void> {
    const startedAt = Date.now();
    const nowIso = new Date().toISOString();
    const res = await this.db
      .prepare(
        `UPDATE f28_graph_sync_entities
         SET deleted_at = ?, updated_at = ?
         WHERE id = ? AND tenant_id = ? AND deleted_at IS NULL`,
      )
      .bind(nowIso, nowIso, id, tenantId)
      .run();
    const changes = Number((res as unknown as { meta?: { changes?: number } }).meta?.changes ?? 0);
    if (changes === 0) {
      throw new GraphIndexNotFoundError(`Graph index ${id} not found for tenant ${tenantId}.`);
    }
    await this.appendLedger(tenantId, id, 'delete', Date.now() - startedAt);
  }

  async countUsageEvents(tenantId: string): Promise<number> {
    const row = await this.db
      .prepare('SELECT COUNT(*) AS cnt FROM f28_graph_usage_ledger WHERE tenant_id = ?')
      .bind(tenantId)
      .first<{ cnt: number }>();
    return Number(row?.cnt ?? 0);
  }
}
