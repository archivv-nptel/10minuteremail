import {
  DEFAULT_ALIAS_POOL_DOMAIN,
  DEFAULT_FALLBACK_POOL_DOMAIN,
  type AutoAliasRecord,
  type AutoAliasStatus,
  type AutoAliasUsageSummary,
  type CreateAutoAliasInput,
  type PassManagerClient,
  type UpdateAutoAliasInput,
} from './browser_extension_pass_manager_auto_alias_schema.ts';

export class AutoAliasNotFoundError extends Error {
  constructor(id: string) {
    super(`Auto-alias record not found: ${id}`);
    this.name = 'AutoAliasNotFoundError';
  }
}

export class AutoAliasConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AutoAliasConflictError';
  }
}

interface AutoAliasRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  site_domain: string;
  client: string;
  generated_alias: string;
  pool_domain: string;
  fallback_applied: number;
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

function toSiteSlug(siteDomain: string): string {
  const cleaned = siteDomain
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 32)
    .replace(/-+$/g, '');
  return cleaned || 'site';
}

function rowToRecord(row: AutoAliasRow): AutoAliasRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    siteDomain: row.site_domain,
    client: row.client as PassManagerClient,
    generatedAlias: row.generated_alias,
    poolDomain: row.pool_domain,
    fallbackApplied: Boolean(row.fallback_applied),
    status: row.status as AutoAliasStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class AutoAliasRepository {
  private readonly db: D1Database;
  private readonly now: () => number;

  constructor(db: D1Database, now: () => number = () => Date.now()) {
    this.db = db;
    this.now = now;
  }

  async create(
    tenantId: string,
    input: CreateAutoAliasInput,
  ): Promise<{ record: AutoAliasRecord; replayed: boolean }> {
    const existing = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f66_auto_aliases
          WHERE tenant_id = ?1 AND idempotency_key = ?2`,
      )
      .bind(tenantId, input.idempotencyKey)
      .first<AutoAliasRow>();
    if (existing) {
      return { record: rowToRecord(existing), replayed: true };
    }

    const siteDomain = input.siteDomain.trim().toLowerCase();
    const fallbackApplied = Boolean(input.blocklistedDomain);
    const requestedPool = (input.customDomainPool ?? '').trim().toLowerCase();
    const poolDomain = fallbackApplied
      ? requestedPool && requestedPool !== DEFAULT_ALIAS_POOL_DOMAIN
        ? requestedPool
        : DEFAULT_FALLBACK_POOL_DOMAIN
      : requestedPool || DEFAULT_ALIAS_POOL_DOMAIN;
    const status: AutoAliasStatus = fallbackApplied ? 'blocked_fallback' : 'active';

    const aliasDigest = await sha256Hex(
      `${tenantId}|${siteDomain}|${input.client}|${input.idempotencyKey}`,
    );
    const aliasSuffix = aliasDigest.slice(0, 8);
    const siteSlug = toSiteSlug(siteDomain);
    const generatedAlias = `${siteSlug}-${aliasSuffix}@${poolDomain}`;

    const id = `alias_${crypto.randomUUID()}`;
    const ts = new Date(this.now()).toISOString();
    const auditChecksum = await sha256Hex(
      `${tenantId}|${id}|${input.idempotencyKey}|${siteDomain}|${input.client}|${generatedAlias}|${poolDomain}|${fallbackApplied ? 1 : 0}|${status}|1`,
    );

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f66_auto_aliases
           (id, tenant_id, idempotency_key, site_domain, client, generated_alias,
            pool_domain, fallback_applied, status, version, audit_checksum,
            created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 1, ?10, ?11, ?11)`,
      )
      .bind(
        id,
        tenantId,
        input.idempotencyKey,
        siteDomain,
        input.client,
        generatedAlias,
        poolDomain,
        fallbackApplied ? 1 : 0,
        status,
        auditChecksum,
        ts,
      )
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f66_usage
           (tenant_id, total_aliases_generated, total_fallback_pool_used, updated_at)
         VALUES (?1, 1, ?2, ?3)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_aliases_generated = total_aliases_generated + 1,
           total_fallback_pool_used = total_fallback_pool_used + excluded.total_fallback_pool_used,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, fallbackApplied ? 1 : 0, ts)
      .run();

    const record = await this.getById(tenantId, id);
    return { record, replayed: false };
  }

  async list(tenantId: string, limit = 50): Promise<AutoAliasRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 200);
    const res = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f66_auto_aliases
          WHERE tenant_id = ?1
          ORDER BY updated_at DESC
          LIMIT ?2`,
      )
      .bind(tenantId, safeLimit)
      .all<AutoAliasRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<AutoAliasRecord> {
    const row = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f66_auto_aliases
          WHERE tenant_id = ?1 AND id = ?2`,
      )
      .bind(tenantId, id)
      .first<AutoAliasRow>();
    if (!row) throw new AutoAliasNotFoundError(id);
    return rowToRecord(row);
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateAutoAliasInput,
  ): Promise<AutoAliasRecord> {
    const existing = await this.getById(tenantId, id);
    if (existing.version !== input.expectedVersion) {
      throw new AutoAliasConflictError(
        `Version conflict for auto-alias ${id}: expected ${input.expectedVersion}, actual ${existing.version}`,
      );
    }

    const nextStatus = input.status ?? existing.status;
    const nextPoolDomain = input.customDomainPool
      ? input.customDomainPool.trim().toLowerCase()
      : existing.poolDomain;
    const localPart = existing.generatedAlias.split('@')[0];
    const nextGeneratedAlias = `${localPart}@${nextPoolDomain}`;
    const nextVersion = existing.version + 1;
    const ts = new Date(this.now()).toISOString();
    const auditChecksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${existing.siteDomain}|${existing.client}|${nextGeneratedAlias}|${nextPoolDomain}|${existing.fallbackApplied ? 1 : 0}|${nextStatus}|${nextVersion}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f66_auto_aliases
            SET status = ?1,
                pool_domain = ?2,
                generated_alias = ?3,
                version = ?4,
                audit_checksum = ?5,
                updated_at = ?6
          WHERE tenant_id = ?7 AND id = ?8 AND version = ?9`,
      )
      .bind(
        nextStatus,
        nextPoolDomain,
        nextGeneratedAlias,
        nextVersion,
        auditChecksum,
        ts,
        tenantId,
        id,
        input.expectedVersion,
      )
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new AutoAliasConflictError(`Concurrent modification detected for auto-alias ${id}.`);
    }

    return this.getById(tenantId, id);
  }

  async delete(tenantId: string, id: string): Promise<void> {
    const res = await this.db
      .prepare(`DELETE FROM prod_r25_f66_auto_aliases WHERE tenant_id = ?1 AND id = ?2`)
      .bind(tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new AutoAliasNotFoundError(id);
    }
  }

  async getUsage(tenantId: string): Promise<AutoAliasUsageSummary> {
    const row = await this.db
      .prepare(
        `SELECT tenant_id, total_aliases_generated, total_fallback_pool_used, updated_at
           FROM prod_r25_f66_usage
          WHERE tenant_id = ?1`,
      )
      .bind(tenantId)
      .first<{
        tenant_id: string;
        total_aliases_generated: number;
        total_fallback_pool_used: number;
        updated_at: string;
      }>();
    return {
      tenantId,
      totalAliasesGenerated: Number(row?.total_aliases_generated ?? 0),
      totalFallbackPoolUsed: Number(row?.total_fallback_pool_used ?? 0),
      updatedAt: row?.updated_at ?? null,
    };
  }
}
