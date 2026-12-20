import {
  buildDefaultOnboardingChecklist,
  type CreateWebWorkspaceInput,
  type OnboardingStep,
  type StandaloneWebRoute,
  type UpdateWebWorkspaceInput,
  type WebWorkspaceRecord,
  type WebWorkspaceStatus,
} from './standalone_web_application_schema.ts';

export class WebWorkspaceConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'WebWorkspaceConflictError';
  }
}

export class WebWorkspaceNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'WebWorkspaceNotFoundError';
  }
}

interface WebWorkspaceRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  workspace_slug: string;
  enabled_routes_json: string;
  command_palette_enabled: number;
  wcag_aa_verified: number;
  onboarding_checklist_json: string;
  status: string;
  audit_checksum: string;
  workspace_hmac: string;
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

function mapRow(row: WebWorkspaceRow): WebWorkspaceRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    workspaceSlug: row.workspace_slug,
    enabledRoutes: JSON.parse(row.enabled_routes_json) as StandaloneWebRoute[],
    commandPaletteEnabled: Number(row.command_palette_enabled) === 1,
    wcagAaVerified: Number(row.wcag_aa_verified) === 1,
    onboardingChecklist: JSON.parse(row.onboarding_checklist_json) as OnboardingStep[],
    status: row.status as WebWorkspaceStatus,
    auditChecksum: row.audit_checksum,
    workspaceHmac: row.workspace_hmac,
    version: Number(row.version),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

export class WebWorkspaceRepository {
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
        `INSERT INTO f38_webapp_usage_ledger (id, tenant_id, resource_id, event_type, latency_ms, created_at)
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
    input: CreateWebWorkspaceInput,
    idempotencyKey?: string,
  ): Promise<{ record: WebWorkspaceRecord; replayed: boolean; latencyMs: number }> {
    const started = Date.now();
    if (idempotencyKey) {
      const existing = await this.db
        .prepare(
          `SELECT * FROM f38_standalone_web_workspaces
           WHERE tenant_id = ? AND idempotency_key = ? AND deleted_at IS NULL`,
        )
        .bind(tenantId, idempotencyKey)
        .first<WebWorkspaceRow>();
      if (existing) {
        const latencyMs = Math.max(0, Date.now() - started);
        await this.logUsage(tenantId, existing.id, 'create_replay', latencyMs);
        return { record: mapRow(existing), replayed: true, latencyMs };
      }
    }

    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    const enabledRoutes = Array.from(new Set(input.enabledRoutes));
    const commandPaletteEnabled = input.commandPaletteEnabled ?? true;
    const wcagAaVerified = input.wcagAaVerified ?? true;
    const onboardingChecklist = buildDefaultOnboardingChecklist();
    const status: WebWorkspaceStatus = 'active';

    const auditChecksum = await sha256Hex(
      JSON.stringify({
        id,
        tenantId,
        workspaceSlug: input.workspaceSlug,
        enabledRoutes,
        commandPaletteEnabled,
        wcagAaVerified,
        onboardingChecklist,
        status,
        version: 1,
      }),
    );
    const workspaceHmac = await hmacSha256Hex(
      this.signingSecret,
      `${tenantId}:${id}:${auditChecksum}`,
    );

    await this.db
      .prepare(
        `INSERT INTO f38_standalone_web_workspaces (
          id, tenant_id, idempotency_key, workspace_slug, enabled_routes_json,
          command_palette_enabled, wcag_aa_verified, onboarding_checklist_json,
          status, audit_checksum, workspace_hmac, version, created_at, updated_at, deleted_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, NULL)`,
      )
      .bind(
        id,
        tenantId,
        idempotencyKey ?? null,
        input.workspaceSlug,
        JSON.stringify(enabledRoutes),
        commandPaletteEnabled ? 1 : 0,
        wcagAaVerified ? 1 : 0,
        JSON.stringify(onboardingChecklist),
        status,
        auditChecksum,
        workspaceHmac,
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
        workspaceSlug: input.workspaceSlug,
        enabledRoutes,
        commandPaletteEnabled,
        wcagAaVerified,
        onboardingChecklist,
        status,
        auditChecksum,
        workspaceHmac,
        version: 1,
        createdAt: nowIso,
        updatedAt: nowIso,
        deletedAt: null,
      },
      replayed: false,
      latencyMs,
    };
  }

  async list(tenantId: string, limit = 50): Promise<WebWorkspaceRecord[]> {
    const safeLimit = Math.max(1, Math.min(limit, 200));
    const res = await this.db
      .prepare(
        `SELECT * FROM f38_standalone_web_workspaces
         WHERE tenant_id = ? AND deleted_at IS NULL
         ORDER BY created_at DESC LIMIT ?`,
      )
      .bind(tenantId, safeLimit)
      .all<WebWorkspaceRow>();
    return (res.results ?? []).map(mapRow);
  }

  async getById(tenantId: string, id: string): Promise<WebWorkspaceRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT * FROM f38_standalone_web_workspaces
         WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL`,
      )
      .bind(tenantId, id)
      .first<WebWorkspaceRow>();
    return row ? mapRow(row) : null;
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateWebWorkspaceInput,
  ): Promise<WebWorkspaceRecord> {
    const started = Date.now();
    const existing = await this.getById(tenantId, id);
    if (!existing) {
      throw new WebWorkspaceNotFoundError(`Web workspace ${id} not found.`);
    }
    if (existing.version !== input.expectedVersion) {
      throw new WebWorkspaceConflictError(
        `Version conflict for web workspace ${id}: expected ${input.expectedVersion}, actual ${existing.version}.`,
      );
    }

    const nextStatus = input.status ?? existing.status;
    const nextRoutes = input.enabledRoutes
      ? Array.from(new Set(input.enabledRoutes))
      : existing.enabledRoutes;
    const completedSet = new Set(input.completedStepKeys ?? []);
    const nextChecklist = existing.onboardingChecklist.map((step) => ({
      key: step.key,
      completed: step.completed || completedSet.has(step.key),
    }));
    const nextVersion = existing.version + 1;
    const nowIso = new Date().toISOString();

    const auditChecksum = await sha256Hex(
      JSON.stringify({
        id,
        tenantId,
        workspaceSlug: existing.workspaceSlug,
        enabledRoutes: nextRoutes,
        commandPaletteEnabled: existing.commandPaletteEnabled,
        wcagAaVerified: existing.wcagAaVerified,
        onboardingChecklist: nextChecklist,
        status: nextStatus,
        version: nextVersion,
      }),
    );
    const workspaceHmac = await hmacSha256Hex(
      this.signingSecret,
      `${tenantId}:${id}:${auditChecksum}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE f38_standalone_web_workspaces
         SET enabled_routes_json = ?, onboarding_checklist_json = ?, status = ?,
             audit_checksum = ?, workspace_hmac = ?, version = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND version = ? AND deleted_at IS NULL`,
      )
      .bind(
        JSON.stringify(nextRoutes),
        JSON.stringify(nextChecklist),
        nextStatus,
        auditChecksum,
        workspaceHmac,
        nextVersion,
        nowIso,
        tenantId,
        id,
        input.expectedVersion,
      )
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new WebWorkspaceConflictError(
        `Concurrent modification detected for web workspace ${id}.`,
      );
    }

    await this.logUsage(tenantId, id, 'update', Date.now() - started);

    return {
      ...existing,
      enabledRoutes: nextRoutes,
      onboardingChecklist: nextChecklist,
      status: nextStatus,
      auditChecksum,
      workspaceHmac,
      version: nextVersion,
      updatedAt: nowIso,
    };
  }

  async softDelete(tenantId: string, id: string): Promise<void> {
    const started = Date.now();
    const nowIso = new Date().toISOString();
    const res = await this.db
      .prepare(
        `UPDATE f38_standalone_web_workspaces
         SET status = 'archived', deleted_at = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL`,
      )
      .bind(nowIso, nowIso, tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new WebWorkspaceNotFoundError(`Web workspace ${id} not found.`);
    }
    await this.logUsage(tenantId, id, 'delete', Date.now() - started);
  }

  async countUsageEvents(tenantId: string): Promise<number> {
    const row = await this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM f38_webapp_usage_ledger WHERE tenant_id = ?`)
      .bind(tenantId)
      .first<{ cnt: number }>();
    return Number(row?.cnt ?? 0);
  }
}
