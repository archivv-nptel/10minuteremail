import {
  evaluateCapabilitySandbox,
  type CreateInstalledPluginInput,
  type InstalledPluginRecord,
  type PluginCapability,
  type PluginStatus,
  type SandboxPolicy,
  type UpdateInstalledPluginInput,
} from './sandboxed_plugin_marketplace_hook_runtime_schema.ts';

export class InstalledPluginConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InstalledPluginConflictError';
  }
}

export class InstalledPluginNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InstalledPluginNotFoundError';
  }
}

interface InstalledPluginRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  plugin_slug: string;
  plugin_version: string;
  hook_event: string;
  capabilities_json: string;
  sandbox_policy_json: string;
  cold_start_budget_ms: number;
  status: string;
  audit_checksum: string;
  plugin_hmac: string;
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

function mapRow(row: InstalledPluginRow): InstalledPluginRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    pluginSlug: row.plugin_slug,
    pluginVersion: row.plugin_version,
    hookEvent: row.hook_event,
    capabilities: JSON.parse(row.capabilities_json) as PluginCapability[],
    sandboxPolicy: JSON.parse(row.sandbox_policy_json) as SandboxPolicy,
    coldStartBudgetMs: Number(row.cold_start_budget_ms),
    status: row.status as PluginStatus,
    auditChecksum: row.audit_checksum,
    pluginHmac: row.plugin_hmac,
    version: Number(row.version),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

export class InstalledPluginRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    this.db = db;
    this.signingSecret = signingSecret;
  }

  private async logUsage(
    tenantId: string,
    resourceId: string,
    eventType: string,
    latencyMs: number,
  ): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO f32_plugin_usage_ledger (id, tenant_id, resource_id, event_type, latency_ms, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        crypto.randomUUID(),
        tenantId,
        resourceId,
        eventType,
        Math.max(0, Math.round(latencyMs)),
        new Date().toISOString(),
      )
      .run();
  }

  async create(
    tenantId: string,
    input: CreateInstalledPluginInput,
    idempotencyKey?: string,
  ): Promise<{ record: InstalledPluginRecord; replayed: boolean; latencyMs: number }> {
    const started = Date.now();
    if (idempotencyKey) {
      const existing = await this.db
        .prepare(
          `SELECT * FROM f32_installed_extensions
           WHERE tenant_id = ? AND idempotency_key = ? AND deleted_at IS NULL`,
        )
        .bind(tenantId, idempotencyKey)
        .first<InstalledPluginRow>();
      if (existing) {
        const latencyMs = Math.max(0, Date.now() - started);
        await this.logUsage(tenantId, existing.id, 'create_replay', latencyMs);
        return { record: mapRow(existing), replayed: true, latencyMs };
      }
    }

    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    const sandboxPolicy = evaluateCapabilitySandbox(input.capabilities);
    const capabilities = [...sandboxPolicy.allowedCapabilities];
    const coldStartBudgetMs = input.coldStartBudgetMs ?? 50;
    const status: PluginStatus = 'enabled';
    const capabilitiesJson = JSON.stringify(capabilities);
    const sandboxPolicyJson = JSON.stringify(sandboxPolicy);
    const checksumPayload = JSON.stringify({
      id,
      tenantId,
      pluginSlug: input.pluginSlug,
      pluginVersion: input.pluginVersion,
      hookEvent: input.hookEvent,
      capabilities,
      sandboxPolicy,
      coldStartBudgetMs,
      status,
      version: 1,
    });
    const auditChecksum = await sha256Hex(checksumPayload);
    const pluginHmac = await hmacSha256Hex(this.signingSecret, `${tenantId}:${id}:${auditChecksum}`);

    await this.db
      .prepare(
        `INSERT INTO f32_installed_extensions (
          id, tenant_id, idempotency_key, plugin_slug, plugin_version, hook_event,
          capabilities_json, sandbox_policy_json, cold_start_budget_ms, status,
          audit_checksum, plugin_hmac, version, created_at, updated_at, deleted_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, NULL)`,
      )
      .bind(
        id,
        tenantId,
        idempotencyKey ?? null,
        input.pluginSlug,
        input.pluginVersion,
        input.hookEvent,
        capabilitiesJson,
        sandboxPolicyJson,
        coldStartBudgetMs,
        status,
        auditChecksum,
        pluginHmac,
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
        pluginSlug: input.pluginSlug,
        pluginVersion: input.pluginVersion,
        hookEvent: input.hookEvent,
        capabilities,
        sandboxPolicy,
        coldStartBudgetMs,
        status,
        auditChecksum,
        pluginHmac,
        version: 1,
        createdAt: nowIso,
        updatedAt: nowIso,
        deletedAt: null,
      },
      replayed: false,
      latencyMs,
    };
  }

  async list(tenantId: string, limit = 50): Promise<InstalledPluginRecord[]> {
    const safeLimit = Math.max(1, Math.min(limit, 200));
    const res = await this.db
      .prepare(
        `SELECT * FROM f32_installed_extensions
         WHERE tenant_id = ? AND deleted_at IS NULL
         ORDER BY created_at DESC LIMIT ?`,
      )
      .bind(tenantId, safeLimit)
      .all<InstalledPluginRow>();
    return (res.results ?? []).map(mapRow);
  }

  async getById(tenantId: string, id: string): Promise<InstalledPluginRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT * FROM f32_installed_extensions
         WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL`,
      )
      .bind(tenantId, id)
      .first<InstalledPluginRow>();
    return row ? mapRow(row) : null;
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateInstalledPluginInput,
  ): Promise<InstalledPluginRecord> {
    const started = Date.now();
    const existing = await this.getById(tenantId, id);
    if (!existing) {
      throw new InstalledPluginNotFoundError(`Installed plugin ${id} not found.`);
    }
    if (existing.version !== input.expectedVersion) {
      throw new InstalledPluginConflictError(
        `Version conflict for installed plugin ${id}: expected ${input.expectedVersion}, actual ${existing.version}.`,
      );
    }

    const nextSandboxPolicy = input.capabilities
      ? evaluateCapabilitySandbox(input.capabilities)
      : existing.sandboxPolicy;
    const nextCapabilities = input.capabilities
      ? [...nextSandboxPolicy.allowedCapabilities]
      : existing.capabilities;
    const nextStatus = input.status ?? existing.status;
    const nextVersion = existing.version + 1;
    const nowIso = new Date().toISOString();
    const auditChecksum = await sha256Hex(
      JSON.stringify({
        id,
        tenantId,
        pluginSlug: existing.pluginSlug,
        pluginVersion: existing.pluginVersion,
        hookEvent: existing.hookEvent,
        capabilities: nextCapabilities,
        sandboxPolicy: nextSandboxPolicy,
        coldStartBudgetMs: existing.coldStartBudgetMs,
        status: nextStatus,
        version: nextVersion,
      }),
    );
    const pluginHmac = await hmacSha256Hex(this.signingSecret, `${tenantId}:${id}:${auditChecksum}`);

    const res = await this.db
      .prepare(
        `UPDATE f32_installed_extensions
         SET capabilities_json = ?, sandbox_policy_json = ?, status = ?,
             audit_checksum = ?, plugin_hmac = ?, version = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND version = ? AND deleted_at IS NULL`,
      )
      .bind(
        JSON.stringify(nextCapabilities),
        JSON.stringify(nextSandboxPolicy),
        nextStatus,
        auditChecksum,
        pluginHmac,
        nextVersion,
        nowIso,
        tenantId,
        id,
        input.expectedVersion,
      )
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new InstalledPluginConflictError(`Concurrent modification detected for installed plugin ${id}.`);
    }

    await this.logUsage(tenantId, id, 'update', Date.now() - started);
    return {
      ...existing,
      capabilities: nextCapabilities,
      sandboxPolicy: nextSandboxPolicy,
      status: nextStatus,
      auditChecksum,
      pluginHmac,
      version: nextVersion,
      updatedAt: nowIso,
    };
  }

  async softDelete(tenantId: string, id: string): Promise<void> {
    const started = Date.now();
    const nowIso = new Date().toISOString();
    const res = await this.db
      .prepare(
        `UPDATE f32_installed_extensions
         SET status = 'archived', deleted_at = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL`,
      )
      .bind(nowIso, nowIso, tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new InstalledPluginNotFoundError(`Installed plugin ${id} not found.`);
    }
    await this.logUsage(tenantId, id, 'delete', Date.now() - started);
  }

  async countUsageEvents(tenantId: string): Promise<number> {
    const row = await this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM f32_plugin_usage_ledger WHERE tenant_id = ?`)
      .bind(tenantId)
      .first<{ cnt: number }>();
    return Number(row?.cnt ?? 0);
  }
}
