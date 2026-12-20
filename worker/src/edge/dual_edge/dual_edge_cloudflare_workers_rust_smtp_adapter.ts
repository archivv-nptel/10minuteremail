import type {
  CreateDualEdgeRouteInput,
  DualEdgeRouteRecord,
  DualEdgeRouteStatus,
  DualEdgeUsageSummary,
  PrimaryEdge,
  TlsMode,
  UpdateDualEdgeRouteInput,
} from './dual_edge_cloudflare_workers_rust_smtp_schema.ts';

export class DualEdgeRouteNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DualEdgeRouteNotFoundError';
  }
}

export class DualEdgeRouteConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DualEdgeRouteConflictError';
  }
}

export interface FailoverProbeResult {
  routeId: string;
  primaryEdge: PrimaryEdge;
  selectedEdge: PrimaryEdge;
  fallbackSmtpHost: string;
  observedLatencyMs: number;
  maxLatencyMs: number;
  failoverTriggered: boolean;
  status: DualEdgeRouteStatus;
  checkedAt: string;
}

interface DualEdgeRouteRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  route_name: string;
  primary_edge: string;
  fallback_smtp_host: string;
  tls_mode: string;
  mtasts_enforced: number;
  max_latency_ms: number;
  target_rps: number;
  status: string;
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

interface DualEdgeUsageRow {
  tenant_id: string;
  total_requests: number;
  total_failovers: number;
  updated_at: string;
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

function mapRow(row: DualEdgeRouteRow): DualEdgeRouteRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    routeName: row.route_name,
    primaryEdge: row.primary_edge as PrimaryEdge,
    fallbackSmtpHost: row.fallback_smtp_host,
    tlsMode: row.tls_mode as TlsMode,
    mtastsEnforced: Number(row.mtasts_enforced) === 1,
    maxLatencyMs: Number(row.max_latency_ms),
    targetRps: Number(row.target_rps),
    status: row.status as DualEdgeRouteStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class DualEdgeRouteRepository {
  private readonly db: D1Database;
  private readonly now: () => number;

  constructor(db: D1Database, now: () => number = () => Date.now()) {
    this.db = db;
    this.now = now;
  }

  private nowIso(): string {
    return new Date(this.now()).toISOString();
  }

  private async incrementUsage(
    tenantId: string,
    requestDelta: number,
    failoverDelta: number,
    timestampIso: string,
  ): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO prod_r25_f41_usage (tenant_id, total_requests, total_failovers, updated_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_requests = total_requests + excluded.total_requests,
           total_failovers = total_failovers + excluded.total_failovers,
           updated_at = excluded.updated_at`,
      )
      .bind(
        tenantId,
        Math.max(0, Math.round(requestDelta)),
        Math.max(0, Math.round(failoverDelta)),
        timestampIso,
      )
      .run();
  }

  async create(
    tenantId: string,
    input: CreateDualEdgeRouteInput,
  ): Promise<{ record: DualEdgeRouteRecord; replayed: boolean }> {
    const nowIso = this.nowIso();

    const existing = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f41_edge_routes
         WHERE tenant_id = ? AND idempotency_key = ?`,
      )
      .bind(tenantId, input.idempotencyKey)
      .first<DualEdgeRouteRow>();

    if (existing) {
      await this.incrementUsage(tenantId, 1, 0, nowIso);
      return { record: mapRow(existing), replayed: true };
    }

    const id = crypto.randomUUID();
    const status: DualEdgeRouteStatus = 'active';
    const version = 1;

    const auditChecksum = await sha256Hex(
      JSON.stringify({
        id,
        tenantId,
        idempotencyKey: input.idempotencyKey,
        routeName: input.routeName,
        primaryEdge: input.primaryEdge,
        fallbackSmtpHost: input.fallbackSmtpHost,
        tlsMode: input.tlsMode,
        mtastsEnforced: input.mtastsEnforced,
        maxLatencyMs: input.maxLatencyMs,
        targetRps: input.targetRps,
        status,
        version,
      }),
    );

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f41_edge_routes (
          id, tenant_id, idempotency_key, route_name, primary_edge, fallback_smtp_host,
          tls_mode, mtasts_enforced, max_latency_ms, target_rps, status, version,
          audit_checksum, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        tenantId,
        input.idempotencyKey,
        input.routeName,
        input.primaryEdge,
        input.fallbackSmtpHost,
        input.tlsMode,
        input.mtastsEnforced ? 1 : 0,
        input.maxLatencyMs,
        input.targetRps,
        status,
        version,
        auditChecksum,
        nowIso,
        nowIso,
      )
      .run();

    await this.incrementUsage(tenantId, 1, 0, nowIso);

    return {
      record: {
        id,
        tenantId,
        idempotencyKey: input.idempotencyKey,
        routeName: input.routeName,
        primaryEdge: input.primaryEdge,
        fallbackSmtpHost: input.fallbackSmtpHost,
        tlsMode: input.tlsMode,
        mtastsEnforced: input.mtastsEnforced,
        maxLatencyMs: input.maxLatencyMs,
        targetRps: input.targetRps,
        status,
        version,
        auditChecksum,
        createdAt: nowIso,
        updatedAt: nowIso,
      },
      replayed: false,
    };
  }

  async list(tenantId: string, limit = 50): Promise<DualEdgeRouteRecord[]> {
    const safeLimit = Math.max(1, Math.min(Math.floor(limit), 200));
    const res = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f41_edge_routes
         WHERE tenant_id = ?
         ORDER BY updated_at DESC, created_at DESC LIMIT ?`,
      )
      .bind(tenantId, safeLimit)
      .all<DualEdgeRouteRow>();
    return (res.results ?? []).map(mapRow);
  }

  async getById(tenantId: string, id: string): Promise<DualEdgeRouteRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f41_edge_routes
         WHERE tenant_id = ? AND id = ?`,
      )
      .bind(tenantId, id)
      .first<DualEdgeRouteRow>();
    return row ? mapRow(row) : null;
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateDualEdgeRouteInput,
  ): Promise<DualEdgeRouteRecord> {
    const existing = await this.getById(tenantId, id);
    if (!existing) {
      throw new DualEdgeRouteNotFoundError(`Dual-edge route ${id} not found.`);
    }
    if (existing.version !== input.expectedVersion) {
      throw new DualEdgeRouteConflictError(
        `Version conflict for dual-edge route ${id}: expected ${input.expectedVersion}, actual ${existing.version}.`,
      );
    }

    const nextRouteName = input.routeName ?? existing.routeName;
    const nextPrimaryEdge = input.primaryEdge ?? existing.primaryEdge;
    const nextFallbackSmtpHost = input.fallbackSmtpHost ?? existing.fallbackSmtpHost;
    const nextTlsMode = input.tlsMode ?? existing.tlsMode;
    const nextMtastsEnforced = input.mtastsEnforced ?? existing.mtastsEnforced;
    const nextMaxLatencyMs = input.maxLatencyMs ?? existing.maxLatencyMs;
    const nextTargetRps = input.targetRps ?? existing.targetRps;
    const nextStatus = input.status ?? existing.status;
    const nextVersion = existing.version + 1;
    const nowIso = this.nowIso();

    const auditChecksum = await sha256Hex(
      JSON.stringify({
        id,
        tenantId,
        idempotencyKey: existing.idempotencyKey,
        routeName: nextRouteName,
        primaryEdge: nextPrimaryEdge,
        fallbackSmtpHost: nextFallbackSmtpHost,
        tlsMode: nextTlsMode,
        mtastsEnforced: nextMtastsEnforced,
        maxLatencyMs: nextMaxLatencyMs,
        targetRps: nextTargetRps,
        status: nextStatus,
        version: nextVersion,
      }),
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f41_edge_routes
         SET route_name = ?, primary_edge = ?, fallback_smtp_host = ?, tls_mode = ?,
             mtasts_enforced = ?, max_latency_ms = ?, target_rps = ?, status = ?,
             audit_checksum = ?, version = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND version = ?`,
      )
      .bind(
        nextRouteName,
        nextPrimaryEdge,
        nextFallbackSmtpHost,
        nextTlsMode,
        nextMtastsEnforced ? 1 : 0,
        nextMaxLatencyMs,
        nextTargetRps,
        nextStatus,
        auditChecksum,
        nextVersion,
        nowIso,
        tenantId,
        id,
        input.expectedVersion,
      )
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new DualEdgeRouteConflictError(
        `Concurrent modification detected for dual-edge route ${id}.`,
      );
    }

    await this.incrementUsage(tenantId, 1, 0, nowIso);

    return {
      ...existing,
      routeName: nextRouteName,
      primaryEdge: nextPrimaryEdge,
      fallbackSmtpHost: nextFallbackSmtpHost,
      tlsMode: nextTlsMode,
      mtastsEnforced: nextMtastsEnforced,
      maxLatencyMs: nextMaxLatencyMs,
      targetRps: nextTargetRps,
      status: nextStatus,
      auditChecksum,
      version: nextVersion,
      updatedAt: nowIso,
    };
  }

  async delete(tenantId: string, id: string): Promise<void> {
    const res = await this.db
      .prepare(
        `DELETE FROM prod_r25_f41_edge_routes
         WHERE tenant_id = ? AND id = ?`,
      )
      .bind(tenantId, id)
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new DualEdgeRouteNotFoundError(`Dual-edge route ${id} not found.`);
    }
    // Immutable usage ledger: never decrement prod_r25_f41_usage on delete.
  }

  async probeFailover(
    tenantId: string,
    id: string,
    simulatedLatencyMs?: number,
  ): Promise<FailoverProbeResult> {
    const route = await this.getById(tenantId, id);
    if (!route) {
      throw new DualEdgeRouteNotFoundError(`Dual-edge route ${id} not found.`);
    }

    const nowIso = this.nowIso();
    const observedLatencyMs =
      simulatedLatencyMs !== undefined
        ? Math.max(0, Math.round(simulatedLatencyMs))
        : Math.max(1, Math.min(route.maxLatencyMs, 25));

    const failoverTriggered = observedLatencyMs > route.maxLatencyMs;
    const selectedEdge: PrimaryEdge = failoverTriggered
      ? route.primaryEdge === 'cf_worker'
        ? 'rust_smtp'
        : 'cf_worker'
      : route.primaryEdge;
    const nextStatus: DualEdgeRouteStatus = failoverTriggered ? 'failover' : 'active';

    await this.incrementUsage(tenantId, 1, failoverTriggered ? 1 : 0, nowIso);

    return {
      routeId: route.id,
      primaryEdge: route.primaryEdge,
      selectedEdge,
      fallbackSmtpHost: route.fallbackSmtpHost,
      observedLatencyMs,
      maxLatencyMs: route.maxLatencyMs,
      failoverTriggered,
      status: nextStatus,
      checkedAt: nowIso,
    };
  }

  async getUsage(tenantId: string): Promise<DualEdgeUsageSummary> {
    const row = await this.db
      .prepare(
        `SELECT tenant_id, total_requests, total_failovers, updated_at
         FROM prod_r25_f41_usage
         WHERE tenant_id = ?`,
      )
      .bind(tenantId)
      .first<DualEdgeUsageRow>();

    if (!row) {
      return {
        tenantId,
        totalRequests: 0,
        totalFailovers: 0,
        updatedAt: null,
      };
    }

    return {
      tenantId: row.tenant_id,
      totalRequests: Number(row.total_requests),
      totalFailovers: Number(row.total_failovers),
      updatedAt: row.updated_at,
    };
  }
}
