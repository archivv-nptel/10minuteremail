/**
 * Layer 1 & 2 Persistence Adapter, WebCrypto HMAC-SHA256 / SHA-256 Checkpoints,
 * Per-Tenant Degraded-Mode Isolation, Optimistic Locking, Cascading Deletes, and Immutable Usage.
 * Feature R25-F01: Multi-Domain Inbound/Outbound Router
 */
import { constantTimeEqualStrings } from '../../auth/prod_auth_guard.ts';
import type {
  DagRulesGraph,
  NormalizedCreateRouteInput,
  NormalizedUpdateRouteInput,
  RouteDirection,
  RouteRecord,
  RouteStatus,
  UsageMetrics,
} from './multi_domain_router_schema.ts';

function generateEphemeralSecret(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return bytesToHex(bytes);
}

function assertNonEmptySigningKey(signingKey: string | undefined): string {
  if (!signingKey || signingKey.trim().length === 0) {
    throw new Error('MISSING_SIGNING_SECRET');
  }
  return signingKey;
}

export class ConflictError extends Error {
  public readonly status = 409 as const;
  public readonly code = 'VERSION_CONFLICT' as const;

  public constructor(message: string) {
    super(message);
    this.name = 'ConflictError';
  }
}

export class NotFoundError extends Error {
  public readonly status = 404 as const;
  public readonly code = 'ROUTE_NOT_FOUND' as const;

  public constructor(message: string) {
    super(message);
    this.name = 'NotFoundError';
  }
}

interface ChildRuleRow {
  id: string;
  tenantId: string;
  routeId: string;
  fromNodeId: string;
  toNodeId: string;
  conditionExpr: string;
  priority: number;
  createdAt: string;
}

interface D1DomainRouteRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  domain: string;
  direction: RouteDirection;
  target_pool: string;
  dag_rules_json: string;
  status: RouteStatus;
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

interface D1UsageRow {
  tenant_id: string;
  total_dispatches: number;
  updated_at: string;
}

export class RouteStorageUnavailableError extends Error {}

export interface MultiDomainRouterRepositoryOptions {
  requireDurableStorage?: boolean;
  db?: D1Database | null;
  checkpointSigningKey?: string;
  now?: () => Date;
}

export interface TenantHealthSnapshot {
  tenantId: string;
  status: 'healthy' | 'degraded';
  storageMode: 'd1' | 'local_fallback';
  serverLatencyMs: number;
}

export interface CreateRouteOutcome {
  route: RouteRecord;
  idempotentReplay: boolean;
  usage: UsageMetrics;
  storageMode: 'd1' | 'local_fallback';
  serverLatencyMs: number;
}

export interface UpdateRouteOutcome {
  route: RouteRecord;
  storageMode: 'd1' | 'local_fallback';
  serverLatencyMs: number;
}

export interface ListRoutesOutcome {
  routes: RouteRecord[];
  usage: UsageMetrics;
  storageMode: 'd1' | 'local_fallback';
  status: 'healthy' | 'degraded';
  serverLatencyMs: number;
}

export interface DeleteRouteOutcome {
  deleted: true;
  routeId: string;
  usage: UsageMetrics;
  storageMode: 'd1' | 'local_fallback';
  serverLatencyMs: number;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(',')}]`;
  }
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  const serialized = entries.map(
    ([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`,
  );
  return `{${serialized.join(',')}}`;
}

export async function computeSha256AuditDigest(payload: unknown): Promise<string> {
  const canonical = canonicalJson(payload);
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(canonical),
  );
  return bytesToHex(new Uint8Array(digest));
}

async function importCheckpointHmacKey(signingKey: string): Promise<CryptoKey> {
  return await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(signingKey),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify'],
  );
}

export async function signRouteCheckpoint(
  payload: unknown,
  signingKey?: string,
): Promise<string> {
  const resolvedKey = assertNonEmptySigningKey(signingKey);
  const canonical = canonicalJson(payload);
  const key = await importCheckpointHmacKey(resolvedKey);
  const signature = await crypto.subtle.sign(
    'HMAC',
    key,
    new TextEncoder().encode(canonical),
  );
  return bytesToHex(new Uint8Array(signature));
}

export async function verifyRouteCheckpoint(
  payload: unknown,
  signatureHex: string,
  signingKey?: string,
): Promise<boolean> {
  const resolvedKey = assertNonEmptySigningKey(signingKey);
  if (!/^[a-f0-9]{64}$/i.test(signatureHex)) {
    return false;
  }
  const expected = await signRouteCheckpoint(payload, resolvedKey);
  return constantTimeEqualStrings(expected.toLowerCase(), signatureHex.toLowerCase());
}

export function buildRouteCheckpointPayload(route: {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  domain: string;
  direction: RouteDirection;
  targetPool: string;
  dagRules: DagRulesGraph;
  status: RouteStatus;
  version: number;
}): Record<string, unknown> {
  return {
    id: route.id,
    tenantId: route.tenantId,
    idempotencyKey: route.idempotencyKey,
    domain: route.domain,
    direction: route.direction,
    targetPool: route.targetPool,
    dagRules: route.dagRules,
    status: route.status,
    version: route.version,
  };
}

function measureLatencyMs(startMs: number): number {
  const elapsed = performance.now() - startMs;
  return Math.max(0, Math.round(elapsed * 1000) / 1000);
}

function compositeRouteKey(tenantId: string, routeId: string): string {
  return `${tenantId}::${routeId}`;
}

function compositeIdempotencyKey(tenantId: string, idempotencyKey: string): string {
  return `${tenantId}::${idempotencyKey}`;
}

export class MultiDomainRouterRepository {
  private readonly db: D1Database | null;
  private readonly checkpointSigningKey: string;
  private readonly nowFn: () => Date;
  private readonly requireDurableStorage: boolean;

  // Per-tenant degraded mode isolation — NEVER a global boolean
  private readonly degradedTenants: Set<string> = new Set();

  // Per-tenant isolated local fallback stores keyed by composite keys
  private readonly routesByCompositeKey: Map<string, RouteRecord> = new Map();
  private readonly childRulesByCompositeKey: Map<string, ChildRuleRow[]> = new Map();
  private readonly routeIdByIdempotencyKey: Map<string, string> = new Map();
  private readonly deletedRouteKeys: Set<string> = new Set();
  private readonly usageByTenant: Map<string, UsageMetrics> = new Map();

  public constructor(options: MultiDomainRouterRepositoryOptions = {}) {
    this.db = options.db ?? null;
    this.requireDurableStorage = options.requireDurableStorage ?? false;
    if (this.requireDurableStorage && !this.db) {
      throw new RouteStorageUnavailableError();
    }
    if (options.checkpointSigningKey !== undefined) {
      this.checkpointSigningKey = assertNonEmptySigningKey(options.checkpointSigningKey);
    } else if (this.db) {
      throw new Error('MISSING_SIGNING_SECRET');
    } else {
      this.checkpointSigningKey = generateEphemeralSecret();
    }
    this.nowFn = options.now ?? (() => new Date());
  }

  private handleStorageFailure(tenantId: string): void {
    if (this.requireDurableStorage) throw new RouteStorageUnavailableError();
    this.degradedTenants.add(tenantId);
  }

  public isTenantDegraded(tenantId: string): boolean {
    return this.degradedTenants.has(tenantId);
  }

  public markTenantDegraded(tenantId: string): void {
    this.degradedTenants.add(tenantId);
  }

  public clearTenantDegraded(tenantId: string): void {
    this.degradedTenants.delete(tenantId);
  }

  public getChildRuleCountForRoute(tenantId: string, routeId: string): number {
    return this.childRulesByCompositeKey.get(compositeRouteKey(tenantId, routeId))?.length ?? 0;
  }

  private getStorageMode(tenantId: string): 'd1' | 'local_fallback' {
    if (!this.db || this.degradedTenants.has(tenantId)) {
      return 'local_fallback';
    }
    return 'd1';
  }

  private buildChildRules(
    tenantId: string,
    routeId: string,
    dagRules: DagRulesGraph,
    createdAt: string,
  ): ChildRuleRow[] {
    return dagRules.edges.map((edge, idx) => ({
      id: `${routeId}:rule:${idx}:${edge.from}->${edge.to}`,
      tenantId,
      routeId,
      fromNodeId: edge.from,
      toNodeId: edge.to,
      conditionExpr: edge.condition ?? '',
      priority: edge.priority ?? idx,
      createdAt,
    }));
  }

  private async hydrateRecordFromD1(row: D1DomainRouteRow): Promise<RouteRecord> {
    const dagRules = JSON.parse(row.dag_rules_json) as DagRulesGraph;
    const payload = buildRouteCheckpointPayload({
      id: row.id,
      tenantId: row.tenant_id,
      idempotencyKey: row.idempotency_key,
      domain: row.domain,
      direction: row.direction,
      targetPool: row.target_pool,
      dagRules,
      status: row.status,
      version: row.version,
    });
    const checkpointSignature = await signRouteCheckpoint(
      payload,
      this.checkpointSigningKey,
    );
    return {
      id: row.id,
      tenantId: row.tenant_id,
      idempotencyKey: row.idempotency_key,
      domain: row.domain,
      direction: row.direction,
      targetPool: row.target_pool,
      dagRules,
      status: row.status,
      version: row.version,
      auditChecksum: row.audit_checksum,
      checkpointSignature,
      createdAt: row.created_at,
      updatedAt: row.updated_at,
    };
  }

  private getOrInitMemoryUsage(tenantId: string, nowIso: string): UsageMetrics {
    const existing = this.usageByTenant.get(tenantId);
    if (existing) {
      return { ...existing };
    }
    const created: UsageMetrics = {
      tenantId,
      totalDispatches: 0,
      updatedAt: nowIso,
    };
    this.usageByTenant.set(tenantId, created);
    return { ...created };
  }

  private incrementMemoryUsage(tenantId: string, nowIso: string): UsageMetrics {
    const current = this.getOrInitMemoryUsage(tenantId, nowIso);
    const updated: UsageMetrics = {
      tenantId,
      totalDispatches: current.totalDispatches + 1,
      updatedAt: nowIso,
    };
    this.usageByTenant.set(tenantId, updated);
    return { ...updated };
  }

  public async checkTenantHealth(tenantId: string): Promise<TenantHealthSnapshot> {
    const startMs = performance.now();
    if (this.db && !this.degradedTenants.has(tenantId)) {
      try {
        await this.db
          .prepare('SELECT tenant_id FROM prod_r25_f01_route_usage WHERE tenant_id = ? LIMIT 1')
          .bind(tenantId)
          .first();
      } catch {
        this.handleStorageFailure(tenantId);
      }
    }
    const storageMode = this.getStorageMode(tenantId);
    return {
      tenantId,
      status: storageMode === 'd1' ? 'healthy' : 'degraded',
      storageMode,
      serverLatencyMs: measureLatencyMs(startMs),
    };
  }

  public async listRoutes(tenantId: string): Promise<ListRoutesOutcome> {
    const startMs = performance.now();
    const nowIso = this.nowFn().toISOString();

    if (this.db && !this.degradedTenants.has(tenantId)) {
      try {
        const routesRes = await this.db
          .prepare(
            'SELECT id, tenant_id, idempotency_key, domain, direction, target_pool, dag_rules_json, status, version, audit_checksum, created_at, updated_at FROM prod_r25_f01_domain_routes WHERE tenant_id = ? ORDER BY created_at DESC',
          )
          .bind(tenantId)
          .all<D1DomainRouteRow>();
        const usageRow = await this.db
          .prepare(
            'SELECT tenant_id, total_dispatches, updated_at FROM prod_r25_f01_route_usage WHERE tenant_id = ?',
          )
          .bind(tenantId)
          .first<D1UsageRow>();

        const routes: RouteRecord[] = [];
        for (const row of routesRes.results ?? []) {
          routes.push(await this.hydrateRecordFromD1(row));
        }

        const usage: UsageMetrics = usageRow
          ? {
              tenantId: usageRow.tenant_id,
              totalDispatches: Number(usageRow.total_dispatches),
              updatedAt: usageRow.updated_at,
            }
          : { tenantId, totalDispatches: 0, updatedAt: nowIso };

        return {
          routes,
          usage,
          storageMode: 'd1',
          status: 'healthy',
          serverLatencyMs: measureLatencyMs(startMs),
        };
      } catch {
        this.handleStorageFailure(tenantId);
      }
    }

    const prefix = `${tenantId}::`;
    const routes: RouteRecord[] = [];
    for (const [key, rec] of this.routesByCompositeKey.entries()) {
      if (key.startsWith(prefix) && !this.deletedRouteKeys.has(key)) {
        routes.push(structuredClone(rec));
      }
    }
    routes.sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1));
    const usage = this.getOrInitMemoryUsage(tenantId, nowIso);
    const degraded = this.degradedTenants.has(tenantId);

    return {
      routes,
      usage,
      storageMode: 'local_fallback',
      status: degraded ? 'degraded' : 'healthy',
      serverLatencyMs: measureLatencyMs(startMs),
    };
  }

  public async createRoute(
    tenantId: string,
    input: NormalizedCreateRouteInput,
  ): Promise<CreateRouteOutcome> {
    const startMs = performance.now();
    const nowIso = this.nowFn().toISOString();
    const idemKey = compositeIdempotencyKey(tenantId, input.idempotencyKey);

    const db = this.db;
    if (db && !this.degradedTenants.has(tenantId)) {
      const readReplay = async (): Promise<CreateRouteOutcome | null> => {
        const existingRow = await db
          .prepare(
            'SELECT id, tenant_id, idempotency_key, domain, direction, target_pool, dag_rules_json, status, version, audit_checksum, created_at, updated_at FROM prod_r25_f01_domain_routes WHERE tenant_id = ? AND idempotency_key = ? LIMIT 1',
          )
          .bind(tenantId, input.idempotencyKey)
          .first<D1DomainRouteRow>();

        if (!existingRow) return null;
        const existingRoute = await this.hydrateRecordFromD1(existingRow);
        const usageRow = await db
          .prepare(
            'SELECT tenant_id, total_dispatches, updated_at FROM prod_r25_f01_route_usage WHERE tenant_id = ?',
          )
          .bind(tenantId)
          .first<D1UsageRow>();
        const usage: UsageMetrics = usageRow
          ? {
              tenantId: usageRow.tenant_id,
              totalDispatches: Number(usageRow.total_dispatches),
              updatedAt: usageRow.updated_at,
            }
          : { tenantId, totalDispatches: 0, updatedAt: nowIso };
        return {
          route: existingRoute,
          idempotentReplay: true,
          usage,
          storageMode: 'd1',
          serverLatencyMs: measureLatencyMs(startMs),
        };
      };
      try {
        const replay = await readReplay();
        if (replay) return replay;

        const routeId = `rt_${crypto.randomUUID()}`;
        const checkpointPayload = buildRouteCheckpointPayload({
          id: routeId,
          tenantId,
          idempotencyKey: input.idempotencyKey,
          domain: input.domain,
          direction: input.direction,
          targetPool: input.targetPool,
          dagRules: input.dagRules,
          status: input.status,
          version: 1,
        });
        const auditChecksum = await computeSha256AuditDigest(checkpointPayload);
        const checkpointSignature = await signRouteCheckpoint(
          checkpointPayload,
          this.checkpointSigningKey,
        );
        const dagRulesJson = canonicalJson(input.dagRules);

        const createStatement = db
          .prepare(
            'INSERT INTO prod_r25_f01_domain_routes (id, tenant_id, idempotency_key, domain, direction, target_pool, dag_rules_json, status, version, audit_checksum, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)',
          )
          .bind(
            routeId,
            tenantId,
            input.idempotencyKey,
            input.domain,
            input.direction,
            input.targetPool,
            dagRulesJson,
            input.status,
            auditChecksum,
            nowIso,
            nowIso,
          );

        const childRules = this.buildChildRules(
          tenantId,
          routeId,
          input.dagRules,
          nowIso,
        );
        const ruleStatements = childRules.map((rule) =>
          db
            .prepare(
              'INSERT INTO prod_r25_f01_route_rules (id, tenant_id, route_id, from_node_id, to_node_id, condition_expr, priority, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
            )
            .bind(
              rule.id,
              rule.tenantId,
              rule.routeId,
              rule.fromNodeId,
              rule.toNodeId,
              rule.conditionExpr,
              rule.priority,
              rule.createdAt,
            ),
        );

        const usageStatement = db
          .prepare(
            'INSERT INTO prod_r25_f01_route_usage (tenant_id, total_dispatches, updated_at) VALUES (?, 1, ?) ON CONFLICT(tenant_id) DO UPDATE SET total_dispatches = total_dispatches + 1, updated_at = excluded.updated_at',
          )
          .bind(tenantId, nowIso);

        try {
          await db.batch([createStatement, ...ruleStatements, usageStatement]);
        } catch (error) {
          // A competing request can commit after our first read. Its unique
          // key rolls back this entire batch, so return the persisted winner.
          const winner = await readReplay();
          if (winner) return winner;
          throw error;
        }

        const usageRow = await db
          .prepare(
            'SELECT tenant_id, total_dispatches, updated_at FROM prod_r25_f01_route_usage WHERE tenant_id = ?',
          )
          .bind(tenantId)
          .first<D1UsageRow>();

        const usage: UsageMetrics = usageRow
          ? {
              tenantId: usageRow.tenant_id,
              totalDispatches: Number(usageRow.total_dispatches),
              updatedAt: usageRow.updated_at,
            }
          : { tenantId, totalDispatches: 1, updatedAt: nowIso };

        const record: RouteRecord = {
          id: routeId,
          tenantId,
          idempotencyKey: input.idempotencyKey,
          domain: input.domain,
          direction: input.direction,
          targetPool: input.targetPool,
          dagRules: structuredClone(input.dagRules),
          status: input.status,
          version: 1,
          auditChecksum,
          checkpointSignature,
          createdAt: nowIso,
          updatedAt: nowIso,
        };

        return {
          route: record,
          idempotentReplay: false,
          usage,
          storageMode: 'd1',
          serverLatencyMs: measureLatencyMs(startMs),
        };
      } catch {
        this.handleStorageFailure(tenantId);
      }
    }

    // Per-tenant isolated local fallback
    const existingId = this.routeIdByIdempotencyKey.get(idemKey);
    if (existingId) {
      const existingCompKey = compositeRouteKey(tenantId, existingId);
      const existingRec = this.routesByCompositeKey.get(existingCompKey);
      if (existingRec && !this.deletedRouteKeys.has(existingCompKey)) {
        return {
          route: structuredClone(existingRec),
          idempotentReplay: true,
          usage: this.getOrInitMemoryUsage(tenantId, nowIso),
          storageMode: 'local_fallback',
          serverLatencyMs: measureLatencyMs(startMs),
        };
      }
    }

    const routeId = `rt_${crypto.randomUUID()}`;
    const checkpointPayload = buildRouteCheckpointPayload({
      id: routeId,
      tenantId,
      idempotencyKey: input.idempotencyKey,
      domain: input.domain,
      direction: input.direction,
      targetPool: input.targetPool,
      dagRules: input.dagRules,
      status: input.status,
      version: 1,
    });
    const auditChecksum = await computeSha256AuditDigest(checkpointPayload);
    const checkpointSignature = await signRouteCheckpoint(
      checkpointPayload,
      this.checkpointSigningKey,
    );

    const record: RouteRecord = {
      id: routeId,
      tenantId,
      idempotencyKey: input.idempotencyKey,
      domain: input.domain,
      direction: input.direction,
      targetPool: input.targetPool,
      dagRules: structuredClone(input.dagRules),
      status: input.status,
      version: 1,
      auditChecksum,
      checkpointSignature,
      createdAt: nowIso,
      updatedAt: nowIso,
    };

    const compKey = compositeRouteKey(tenantId, routeId);
    this.routesByCompositeKey.set(compKey, structuredClone(record));
    this.childRulesByCompositeKey.set(
      compKey,
      this.buildChildRules(tenantId, routeId, input.dagRules, nowIso),
    );
    this.routeIdByIdempotencyKey.set(idemKey, routeId);
    const usage = this.incrementMemoryUsage(tenantId, nowIso);

    return {
      route: record,
      idempotentReplay: false,
      usage,
      storageMode: 'local_fallback',
      serverLatencyMs: measureLatencyMs(startMs),
    };
  }

  public async updateRoute(
    tenantId: string,
    routeId: string,
    input: NormalizedUpdateRouteInput,
  ): Promise<UpdateRouteOutcome> {
    const startMs = performance.now();
    const nowIso = this.nowFn().toISOString();
    const compKey = compositeRouteKey(tenantId, routeId);

    if (this.deletedRouteKeys.has(compKey)) {
      throw new NotFoundError(`Route "${routeId}" not found for tenant.`);
    }

    if (this.db && !this.degradedTenants.has(tenantId)) {
      try {
        const existingRow = await this.db
          .prepare(
            'SELECT id, tenant_id, idempotency_key, domain, direction, target_pool, dag_rules_json, status, version, audit_checksum, created_at, updated_at FROM prod_r25_f01_domain_routes WHERE tenant_id = ? AND id = ? LIMIT 1',
          )
          .bind(tenantId, routeId)
          .first<D1DomainRouteRow>();

        if (!existingRow) {
          throw new NotFoundError(`Route "${routeId}" not found for tenant.`);
        }
        if (existingRow.version !== input.expectedVersion) {
          throw new ConflictError(
            `Optimistic lock conflict: expected version ${input.expectedVersion}, actual version ${existingRow.version}.`,
          );
        }

        const nextVersion = existingRow.version + 1;
        const nextDomain = input.domain ?? existingRow.domain;
        const nextDirection = input.direction ?? existingRow.direction;
        const nextTargetPool = input.targetPool ?? existingRow.target_pool;
        const nextStatus = input.status ?? existingRow.status;
        const nextDagRules =
          input.dagRules ?? (JSON.parse(existingRow.dag_rules_json) as DagRulesGraph);

        const checkpointPayload = buildRouteCheckpointPayload({
          id: routeId,
          tenantId,
          idempotencyKey: existingRow.idempotency_key,
          domain: nextDomain,
          direction: nextDirection,
          targetPool: nextTargetPool,
          dagRules: nextDagRules,
          status: nextStatus,
          version: nextVersion,
        });
        const auditChecksum = await computeSha256AuditDigest(checkpointPayload);
        const checkpointSignature = await signRouteCheckpoint(
          checkpointPayload,
          this.checkpointSigningKey,
        );

        const db = this.db;
        const updateStatement = db
          .prepare(
            'UPDATE prod_r25_f01_domain_routes SET domain = ?, direction = ?, target_pool = ?, dag_rules_json = ?, status = ?, version = ?, audit_checksum = ?, updated_at = ? WHERE tenant_id = ? AND id = ? AND version = ?',
          )
          .bind(
            nextDomain,
            nextDirection,
            nextTargetPool,
            canonicalJson(nextDagRules),
            nextStatus,
            nextVersion,
            auditChecksum,
            nowIso,
            tenantId,
            routeId,
            input.expectedVersion,
          );

        // Replace children only if the parent still has the expected version.
        // Apply the parent update last so every statement uses the same guard.
        const statements: D1PreparedStatement[] = [];
        if (input.dagRules) {
          const versionGuard =
            'EXISTS (SELECT 1 FROM prod_r25_f01_domain_routes WHERE tenant_id = ? AND id = ? AND version = ?)';
          statements.push(db.prepare(
            `DELETE FROM prod_r25_f01_route_rules WHERE tenant_id = ? AND route_id = ? AND ${versionGuard}`,
          ).bind(tenantId, routeId, tenantId, routeId, input.expectedVersion));
          for (const rule of this.buildChildRules(tenantId, routeId, nextDagRules, nowIso)) {
            statements.push(db.prepare(
              `INSERT INTO prod_r25_f01_route_rules (id, tenant_id, route_id, from_node_id, to_node_id, condition_expr, priority, created_at)
               SELECT ?, ?, ?, ?, ?, ?, ?, ? WHERE ${versionGuard}`,
            ).bind(rule.id, rule.tenantId, rule.routeId, rule.fromNodeId, rule.toNodeId,
              rule.conditionExpr, rule.priority, rule.createdAt, tenantId, routeId, input.expectedVersion));
          }
        }
        const results = await db.batch([...statements, updateStatement]);
        if ((results.at(-1)?.meta?.changes ?? 0) === 0) {
          throw new ConflictError(
            `Optimistic lock conflict while updating route "${routeId}".`,
          );
        }

        return {
          route: {
            id: routeId,
            tenantId,
            idempotencyKey: existingRow.idempotency_key,
            domain: nextDomain,
            direction: nextDirection,
            targetPool: nextTargetPool,
            dagRules: structuredClone(nextDagRules),
            status: nextStatus,
            version: nextVersion,
            auditChecksum,
            checkpointSignature,
            createdAt: existingRow.created_at,
            updatedAt: nowIso,
          },
          storageMode: 'd1',
          serverLatencyMs: measureLatencyMs(startMs),
        };
      } catch (err) {
        if (err instanceof ConflictError || err instanceof NotFoundError) {
          throw err;
        }
        this.handleStorageFailure(tenantId);
      }
    }

    const existing = this.routesByCompositeKey.get(compKey);
    if (!existing || this.deletedRouteKeys.has(compKey)) {
      throw new NotFoundError(`Route "${routeId}" not found for tenant.`);
    }
    if (existing.version !== input.expectedVersion) {
      throw new ConflictError(
        `Optimistic lock conflict: expected version ${input.expectedVersion}, actual version ${existing.version}.`,
      );
    }

    const nextVersion = existing.version + 1;
    const nextDomain = input.domain ?? existing.domain;
    const nextDirection = input.direction ?? existing.direction;
    const nextTargetPool = input.targetPool ?? existing.targetPool;
    const nextStatus = input.status ?? existing.status;
    const nextDagRules = input.dagRules ?? existing.dagRules;

    const checkpointPayload = buildRouteCheckpointPayload({
      id: routeId,
      tenantId,
      idempotencyKey: existing.idempotencyKey,
      domain: nextDomain,
      direction: nextDirection,
      targetPool: nextTargetPool,
      dagRules: nextDagRules,
      status: nextStatus,
      version: nextVersion,
    });
    const auditChecksum = await computeSha256AuditDigest(checkpointPayload);
    const checkpointSignature = await signRouteCheckpoint(
      checkpointPayload,
      this.checkpointSigningKey,
    );

    const updated: RouteRecord = {
      id: routeId,
      tenantId,
      idempotencyKey: existing.idempotencyKey,
      domain: nextDomain,
      direction: nextDirection,
      targetPool: nextTargetPool,
      dagRules: structuredClone(nextDagRules),
      status: nextStatus,
      version: nextVersion,
      auditChecksum,
      checkpointSignature,
      createdAt: existing.createdAt,
      updatedAt: nowIso,
    };

    this.routesByCompositeKey.set(compKey, structuredClone(updated));
    if (input.dagRules) {
      this.childRulesByCompositeKey.set(
        compKey,
        this.buildChildRules(tenantId, routeId, nextDagRules, nowIso),
      );
    }

    return {
      route: updated,
      storageMode: 'local_fallback',
      serverLatencyMs: measureLatencyMs(startMs),
    };
  }

  public async deleteRoute(
    tenantId: string,
    routeId: string,
  ): Promise<DeleteRouteOutcome> {
    const startMs = performance.now();
    const nowIso = this.nowFn().toISOString();
    const compKey = compositeRouteKey(tenantId, routeId);

    if (this.deletedRouteKeys.has(compKey)) {
      throw new NotFoundError(`Route "${routeId}" not found for tenant.`);
    }

    if (this.db && !this.degradedTenants.has(tenantId)) {
      try {
        const existingRow = await this.db
          .prepare(
            'SELECT id, idempotency_key FROM prod_r25_f01_domain_routes WHERE tenant_id = ? AND id = ? LIMIT 1',
          )
          .bind(tenantId, routeId)
          .first<{ id: string; idempotency_key: string }>();

        if (!existingRow) {
          throw new NotFoundError(`Route "${routeId}" not found for tenant.`);
        }

        // Commit the two deletions together; usage remains immutable.
        const [, deleted] = await this.db.batch([
          this.db.prepare(
            'DELETE FROM prod_r25_f01_route_rules WHERE tenant_id = ? AND route_id = ?',
          ).bind(tenantId, routeId),
          this.db.prepare(
            'DELETE FROM prod_r25_f01_domain_routes WHERE tenant_id = ? AND id = ?',
          ).bind(tenantId, routeId),
        ]);
        if ((deleted?.meta?.changes ?? 0) === 0) {
          throw new NotFoundError(`Route "${routeId}" not found for tenant.`);
        }

        this.deletedRouteKeys.add(compKey);
        this.routesByCompositeKey.delete(compKey);
        this.childRulesByCompositeKey.delete(compKey);
        this.routeIdByIdempotencyKey.delete(
          compositeIdempotencyKey(tenantId, existingRow.idempotency_key),
        );

        const usageRow = await this.db
          .prepare(
            'SELECT tenant_id, total_dispatches, updated_at FROM prod_r25_f01_route_usage WHERE tenant_id = ?',
          )
          .bind(tenantId)
          .first<D1UsageRow>();

        const usage: UsageMetrics = usageRow
          ? {
              tenantId: usageRow.tenant_id,
              totalDispatches: Number(usageRow.total_dispatches),
              updatedAt: usageRow.updated_at,
            }
          : { tenantId, totalDispatches: 0, updatedAt: nowIso };

        return {
          deleted: true,
          routeId,
          usage,
          storageMode: 'd1',
          serverLatencyMs: measureLatencyMs(startMs),
        };
      } catch (err) {
        if (err instanceof NotFoundError) {
          throw err;
        }
        this.handleStorageFailure(tenantId);
      }
    }

    const existing = this.routesByCompositeKey.get(compKey);
    if (!existing) {
      throw new NotFoundError(`Route "${routeId}" not found for tenant.`);
    }

    // Cascading delete in local fallback + tombstone to prevent resurrection
    this.routesByCompositeKey.delete(compKey);
    this.childRulesByCompositeKey.delete(compKey);
    this.routeIdByIdempotencyKey.delete(
      compositeIdempotencyKey(tenantId, existing.idempotencyKey),
    );
    this.deletedRouteKeys.add(compKey);

    // Immutable usage accounting: DELETE NEVER decrements totalDispatches
    const usage = this.getOrInitMemoryUsage(tenantId, nowIso);

    return {
      deleted: true,
      routeId,
      usage,
      storageMode: 'local_fallback',
      serverLatencyMs: measureLatencyMs(startMs),
    };
  }
}
