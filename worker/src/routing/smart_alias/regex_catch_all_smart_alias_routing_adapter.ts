import type {
  CreateSmartAliasRuleInput,
  EvaluateAliasResult,
  SmartAliasAction,
  SmartAliasRuleRecord,
  SmartAliasStatus,
  SmartAliasUsageSummary,
  UpdateSmartAliasRuleInput,
} from './regex_catch_all_smart_alias_routing_schema.ts';

export class SmartAliasNotFoundError extends Error {
  constructor(id: string) {
    super(`Smart alias rule not found: ${id}`);
    this.name = 'SmartAliasNotFoundError';
  }
}

export class SmartAliasConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SmartAliasConflictError';
  }
}

interface SmartAliasRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  rule_name: string;
  match_pattern: string;
  cidr_allowlist: string;
  action: string;
  destination: string;
  rate_limit_per_min: number;
  match_count: number;
  status: string;
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

async function sha256Hex(payload: string): Promise<string> {
  const bytes = new TextEncoder().encode(payload);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function rowToRecord(row: SmartAliasRow): SmartAliasRuleRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    ruleName: row.rule_name,
    matchPattern: row.match_pattern,
    cidrAllowlist: row.cidr_allowlist,
    action: row.action as SmartAliasAction,
    destination: row.destination,
    rateLimitPerMin: Number(row.rate_limit_per_min),
    matchCount: Number(row.match_count),
    status: row.status as SmartAliasStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class SmartAliasRoutingRepository {
  private readonly db: D1Database;
  private readonly now: () => number;

  constructor(db: D1Database, now: () => number = () => Date.now()) {
    this.db = db;
    this.now = now;
  }

  async create(
    tenantId: string,
    input: CreateSmartAliasRuleInput,
  ): Promise<{ record: SmartAliasRuleRecord; replayed: boolean }> {
    const existing = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f57_smart_aliases
          WHERE tenant_id = ?1 AND idempotency_key = ?2`,
      )
      .bind(tenantId, input.idempotencyKey)
      .first<SmartAliasRow>();
    if (existing) {
      return { record: rowToRecord(existing), replayed: true };
    }

    const id = `alias_${crypto.randomUUID()}`;
    const ts = new Date(this.now()).toISOString();
    const cidrAllowlist = input.cidrAllowlist ?? '0.0.0.0/0';
    const action: SmartAliasAction = input.action ?? 'forward';
    const rateLimitPerMin = input.rateLimitPerMin ?? 120;
    const status: SmartAliasStatus = 'active';
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${input.idempotencyKey}|${input.ruleName}|${input.matchPattern}|${cidrAllowlist}|${action}|${input.destination}|${rateLimitPerMin}|${status}|1`,
    );

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f57_smart_aliases
           (id, tenant_id, idempotency_key, rule_name, match_pattern, cidr_allowlist,
            action, destination, rate_limit_per_min, match_count, status, version,
            audit_checksum, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, ?10, 1, ?11, ?12, ?12)`,
      )
      .bind(
        id,
        tenantId,
        input.idempotencyKey,
        input.ruleName,
        input.matchPattern,
        cidrAllowlist,
        action,
        input.destination,
        rateLimitPerMin,
        status,
        checksum,
        ts,
      )
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f57_usage
           (tenant_id, total_rules_created, total_evaluations, total_matches, updated_at)
         VALUES (?1, 1, 0, 0, ?2)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_rules_created = total_rules_created + 1,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, ts)
      .run();

    return { record: await this.getById(tenantId, id), replayed: false };
  }

  async list(tenantId: string, limit = 50): Promise<SmartAliasRuleRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 200);
    const res = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f57_smart_aliases
          WHERE tenant_id = ?1
          ORDER BY updated_at DESC
          LIMIT ?2`,
      )
      .bind(tenantId, safeLimit)
      .all<SmartAliasRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<SmartAliasRuleRecord> {
    const row = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f57_smart_aliases
          WHERE tenant_id = ?1 AND id = ?2`,
      )
      .bind(tenantId, id)
      .first<SmartAliasRow>();
    if (!row) throw new SmartAliasNotFoundError(id);
    return rowToRecord(row);
  }

  async evaluateAddress(
    tenantId: string,
    id: string,
    recipientAddress: string,
  ): Promise<EvaluateAliasResult> {
    const rule = await this.getById(tenantId, id);
    const ts = new Date(this.now()).toISOString();
    const matched =
      rule.status === 'active' && new RegExp(rule.matchPattern, 'i').test(recipientAddress.trim());

    let nextMatchCount = rule.matchCount;
    if (matched) {
      nextMatchCount = rule.matchCount + 1;
      await this.db
        .prepare(
          `UPDATE prod_r25_f57_smart_aliases
              SET match_count = match_count + 1,
                  updated_at = ?1
            WHERE tenant_id = ?2 AND id = ?3`,
        )
        .bind(ts, tenantId, id)
        .run();
    }

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f57_usage
           (tenant_id, total_rules_created, total_evaluations, total_matches, updated_at)
         VALUES (?1, 0, 1, ?2, ?3)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_evaluations = total_evaluations + 1,
           total_matches = total_matches + excluded.total_matches,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, matched ? 1 : 0, ts)
      .run();

    return {
      ruleId: rule.id,
      recipientAddress,
      matched,
      action: matched ? rule.action : null,
      destination: matched ? rule.destination : null,
      matchCount: nextMatchCount,
      status: rule.status,
    };
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateSmartAliasRuleInput,
  ): Promise<SmartAliasRuleRecord> {
    const existing = await this.getById(tenantId, id);
    if (existing.version !== input.expectedVersion) {
      throw new SmartAliasConflictError(
        `Version conflict for smart alias rule ${id}: expected ${input.expectedVersion}, actual ${existing.version}`,
      );
    }

    const nextDestination = input.destination ?? existing.destination;
    const nextRateLimitPerMin = input.rateLimitPerMin ?? existing.rateLimitPerMin;
    const nextStatus = input.status ?? existing.status;
    const nextVersion = existing.version + 1;
    const ts = new Date(this.now()).toISOString();
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${existing.ruleName}|${existing.matchPattern}|${existing.cidrAllowlist}|${existing.action}|${nextDestination}|${nextRateLimitPerMin}|${nextStatus}|${nextVersion}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f57_smart_aliases
            SET destination = ?1,
                rate_limit_per_min = ?2,
                status = ?3,
                version = ?4,
                audit_checksum = ?5,
                updated_at = ?6
          WHERE tenant_id = ?7 AND id = ?8 AND version = ?9`,
      )
      .bind(
        nextDestination,
        nextRateLimitPerMin,
        nextStatus,
        nextVersion,
        checksum,
        ts,
        tenantId,
        id,
        input.expectedVersion,
      )
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new SmartAliasConflictError(`Concurrent modification detected for smart alias rule ${id}.`);
    }
    return this.getById(tenantId, id);
  }

  async delete(tenantId: string, id: string): Promise<void> {
    const res = await this.db
      .prepare(`DELETE FROM prod_r25_f57_smart_aliases WHERE tenant_id = ?1 AND id = ?2`)
      .bind(tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new SmartAliasNotFoundError(id);
    }
  }

  async getUsage(tenantId: string): Promise<SmartAliasUsageSummary> {
    const row = await this.db
      .prepare(
        `SELECT tenant_id, total_rules_created, total_evaluations, total_matches, updated_at
           FROM prod_r25_f57_usage
          WHERE tenant_id = ?1`,
      )
      .bind(tenantId)
      .first<{
        tenant_id: string;
        total_rules_created: number;
        total_evaluations: number;
        total_matches: number;
        updated_at: string;
      }>();
    return {
      tenantId,
      totalRulesCreated: Number(row?.total_rules_created ?? 0),
      totalEvaluations: Number(row?.total_evaluations ?? 0),
      totalMatches: Number(row?.total_matches ?? 0),
      updatedAt: row?.updated_at ?? null,
    };
  }
}
