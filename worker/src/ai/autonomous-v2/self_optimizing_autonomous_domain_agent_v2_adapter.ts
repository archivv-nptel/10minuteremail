import {
  buildBoundedReactGraph,
  type AgentPlanNode,
  type AgentRunRecord,
  type AgentRunStatus,
  type CreateAgentRunInput,
  type UpdateAgentRunInput,
} from './self_optimizing_autonomous_domain_agent_v2_schema.ts';

export class AgentRunConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AgentRunConflictError';
  }
}

export class AgentRunNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AgentRunNotFoundError';
  }
}

interface AgentRunRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  objective: string;
  max_steps: number;
  allowed_tools_json: string;
  state_graph_json: string;
  spinup_ms: number;
  status: string;
  audit_checksum: string;
  run_hmac: string;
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

function mapRow(row: AgentRunRow): AgentRunRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    objective: row.objective,
    maxSteps: Number(row.max_steps),
    allowedTools: JSON.parse(row.allowed_tools_json) as string[],
    stateGraph: JSON.parse(row.state_graph_json) as AgentPlanNode[],
    spinupMs: Number(row.spinup_ms),
    status: row.status as AgentRunStatus,
    auditChecksum: row.audit_checksum,
    runHmac: row.run_hmac,
    version: Number(row.version),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

export class AgentRunRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    this.db = db;
    this.signingSecret = signingSecret;
  }

  private async logUsage(tenantId: string, resourceId: string, eventType: string, latencyMs: number): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO f35_agent_usage_ledger (id, tenant_id, resource_id, event_type, latency_ms, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bind(crypto.randomUUID(), tenantId, resourceId, eventType, Math.max(0, Math.round(latencyMs)), new Date().toISOString())
      .run();
  }

  async create(
    tenantId: string,
    input: CreateAgentRunInput,
    idempotencyKey?: string,
  ): Promise<{ record: AgentRunRecord; replayed: boolean; latencyMs: number }> {
    const started = Date.now();
    if (idempotencyKey) {
      const existing = await this.db
        .prepare(
          `SELECT * FROM f35_autonomous_agent_runs
           WHERE tenant_id = ? AND idempotency_key = ? AND deleted_at IS NULL`,
        )
        .bind(tenantId, idempotencyKey)
        .first<AgentRunRow>();
      if (existing) {
        const latencyMs = Math.max(0, Date.now() - started);
        await this.logUsage(tenantId, existing.id, 'create_replay', latencyMs);
        return { record: mapRow(existing), replayed: true, latencyMs };
      }
    }

    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    const maxSteps = input.maxSteps ?? 6;
    const stateGraph = buildBoundedReactGraph(input.objective, input.allowedTools, maxSteps);
    const allowedToolsJson = JSON.stringify(input.allowedTools);
    const stateGraphJson = JSON.stringify(stateGraph);
    const spinupMs = Math.max(1, Date.now() - started);
    const status: AgentRunStatus = 'planned';
    const checksumPayload = JSON.stringify({
      id,
      tenantId,
      objective: input.objective,
      maxSteps,
      allowedTools: input.allowedTools,
      stateGraph,
      status,
      version: 1,
    });
    const auditChecksum = await sha256Hex(checksumPayload);
    const runHmac = await hmacSha256Hex(this.signingSecret, `${tenantId}:${id}:${auditChecksum}`);

    await this.db
      .prepare(
        `INSERT INTO f35_autonomous_agent_runs (
          id, tenant_id, idempotency_key, objective, max_steps, allowed_tools_json,
          state_graph_json, spinup_ms, status, audit_checksum, run_hmac, version,
          created_at, updated_at, deleted_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, NULL)`,
      )
      .bind(
        id,
        tenantId,
        idempotencyKey ?? null,
        input.objective,
        maxSteps,
        allowedToolsJson,
        stateGraphJson,
        spinupMs,
        status,
        auditChecksum,
        runHmac,
        nowIso,
        nowIso,
      )
      .run();

    const latencyMs = Math.max(0, Date.now() - started);
    await this.logUsage(tenantId, id, 'create', latencyMs);

    return {
      record: {
        id,
        tenantId,
        idempotencyKey: idempotencyKey ?? null,
        objective: input.objective,
        maxSteps,
        allowedTools: [...input.allowedTools],
        stateGraph,
        spinupMs,
        status,
        auditChecksum,
        runHmac,
        version: 1,
        createdAt: nowIso,
        updatedAt: nowIso,
        deletedAt: null,
      },
      replayed: false,
      latencyMs,
    };
  }

  async list(tenantId: string, limit = 50): Promise<AgentRunRecord[]> {
    const safeLimit = Math.max(1, Math.min(limit, 200));
    const res = await this.db
      .prepare(
        `SELECT * FROM f35_autonomous_agent_runs
         WHERE tenant_id = ? AND deleted_at IS NULL
         ORDER BY created_at DESC LIMIT ?`,
      )
      .bind(tenantId, safeLimit)
      .all<AgentRunRow>();
    return (res.results ?? []).map(mapRow);
  }

  async getById(tenantId: string, id: string): Promise<AgentRunRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT * FROM f35_autonomous_agent_runs
         WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL`,
      )
      .bind(tenantId, id)
      .first<AgentRunRow>();
    return row ? mapRow(row) : null;
  }

  async update(tenantId: string, id: string, input: UpdateAgentRunInput): Promise<AgentRunRecord> {
    const started = Date.now();
    const existing = await this.getById(tenantId, id);
    if (!existing) {
      throw new AgentRunNotFoundError(`Agent run ${id} not found.`);
    }
    if (existing.version !== input.expectedVersion) {
      throw new AgentRunConflictError(
        `Version conflict for agent run ${id}: expected ${input.expectedVersion}, actual ${existing.version}.`,
      );
    }

    const nextTools = input.additionalTools
      ? Array.from(new Set([...existing.allowedTools, ...input.additionalTools]))
      : existing.allowedTools;
    const nextGraph = buildBoundedReactGraph(existing.objective, nextTools, existing.maxSteps);
    const nextStatus = input.status ?? existing.status;
    const nextVersion = existing.version + 1;
    const nowIso = new Date().toISOString();
    const auditChecksum = await sha256Hex(
      JSON.stringify({
        id,
        tenantId,
        objective: existing.objective,
        maxSteps: existing.maxSteps,
        allowedTools: nextTools,
        stateGraph: nextGraph,
        status: nextStatus,
        version: nextVersion,
      }),
    );
    const runHmac = await hmacSha256Hex(this.signingSecret, `${tenantId}:${id}:${auditChecksum}`);

    const res = await this.db
      .prepare(
        `UPDATE f35_autonomous_agent_runs
         SET allowed_tools_json = ?, state_graph_json = ?, status = ?,
             audit_checksum = ?, run_hmac = ?, version = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND version = ? AND deleted_at IS NULL`,
      )
      .bind(
        JSON.stringify(nextTools),
        JSON.stringify(nextGraph),
        nextStatus,
        auditChecksum,
        runHmac,
        nextVersion,
        nowIso,
        tenantId,
        id,
        input.expectedVersion,
      )
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new AgentRunConflictError(`Concurrent modification detected for agent run ${id}.`);
    }

    await this.logUsage(tenantId, id, 'update', Date.now() - started);
    return {
      ...existing,
      allowedTools: nextTools,
      stateGraph: nextGraph,
      status: nextStatus,
      auditChecksum,
      runHmac,
      version: nextVersion,
      updatedAt: nowIso,
    };
  }

  async softDelete(tenantId: string, id: string): Promise<void> {
    const started = Date.now();
    const nowIso = new Date().toISOString();
    const res = await this.db
      .prepare(
        `UPDATE f35_autonomous_agent_runs
         SET status = 'archived', deleted_at = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL`,
      )
      .bind(nowIso, nowIso, tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new AgentRunNotFoundError(`Agent run ${id} not found.`);
    }
    await this.logUsage(tenantId, id, 'delete', Date.now() - started);
  }

  async countUsageEvents(tenantId: string): Promise<number> {
    const row = await this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM f35_agent_usage_ledger WHERE tenant_id = ?`)
      .bind(tenantId)
      .first<{ cnt: number }>();
    return Number(row?.cnt ?? 0);
  }
}
