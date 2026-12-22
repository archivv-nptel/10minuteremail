import {
  reconcileGitOpsManifest,
  type CreateSovereignReleaseInput,
  type GitOpsManifest,
  type ReleaseStatus,
  type SovereignReleaseRecord,
  type UpdateSovereignReleaseInput,
} from './air_gapped_sovereign_docker_helm_bundle_schema.ts';

export class SovereignReleaseConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SovereignReleaseConflictError';
  }
}

export class SovereignReleaseNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SovereignReleaseNotFoundError';
  }
}

interface SovereignReleaseRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  release_name: string;
  chart_version: string;
  airgap_registry: string;
  replicas: number;
  gitops_manifest_json: string;
  gitops_digest_sha256: string;
  boot_estimate_seconds: number;
  status: string;
  audit_checksum: string;
  release_hmac: string;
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

function mapRow(row: SovereignReleaseRow): SovereignReleaseRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    releaseName: row.release_name,
    chartVersion: row.chart_version,
    airgapRegistry: row.airgap_registry,
    replicas: Number(row.replicas),
    gitopsManifest: JSON.parse(row.gitops_manifest_json) as GitOpsManifest,
    gitopsDigestSha256: row.gitops_digest_sha256,
    bootEstimateSeconds: Number(row.boot_estimate_seconds),
    status: row.status as ReleaseStatus,
    auditChecksum: row.audit_checksum,
    releaseHmac: row.release_hmac,
    version: Number(row.version),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

export class SovereignReleaseRepository {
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
        `INSERT INTO f31_deploy_usage_ledger (id, tenant_id, resource_id, event_type, latency_ms, created_at)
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
    input: CreateSovereignReleaseInput,
    idempotencyKey?: string,
  ): Promise<{ record: SovereignReleaseRecord; replayed: boolean; latencyMs: number }> {
    const started = Date.now();
    if (idempotencyKey) {
      const existing = await this.db
        .prepare(
          `SELECT * FROM f31_deployment_release_meta
           WHERE tenant_id = ? AND idempotency_key = ? AND deleted_at IS NULL`,
        )
        .bind(tenantId, idempotencyKey)
        .first<SovereignReleaseRow>();
      if (existing) {
        const latencyMs = Math.max(0, Date.now() - started);
        await this.logUsage(tenantId, existing.id, 'create_replay', latencyMs);
        return { record: mapRow(existing), replayed: true, latencyMs };
      }
    }

    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    const { manifest, bootEstimateSeconds } = reconcileGitOpsManifest(input);
    const gitopsManifestJson = JSON.stringify(manifest);
    const gitopsDigestSha256 = await sha256Hex(gitopsManifestJson);
    const status: ReleaseStatus = 'reconciled';
    const checksumPayload = JSON.stringify({
      id,
      tenantId,
      releaseName: manifest.releaseName,
      chartVersion: manifest.chartVersion,
      airgapRegistry: manifest.airgapRegistry,
      replicas: manifest.replicas,
      gitopsDigestSha256,
      bootEstimateSeconds,
      status,
      version: 1,
    });
    const auditChecksum = await sha256Hex(checksumPayload);
    const releaseHmac = await hmacSha256Hex(this.signingSecret, `${tenantId}:${id}:${auditChecksum}`);

    await this.db
      .prepare(
        `INSERT INTO f31_deployment_release_meta (
          id, tenant_id, idempotency_key, release_name, chart_version, airgap_registry,
          replicas, gitops_manifest_json, gitops_digest_sha256, boot_estimate_seconds,
          status, audit_checksum, release_hmac, version, created_at, updated_at, deleted_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, NULL)`,
      )
      .bind(
        id,
        tenantId,
        idempotencyKey ?? null,
        manifest.releaseName,
        manifest.chartVersion,
        manifest.airgapRegistry,
        manifest.replicas,
        gitopsManifestJson,
        gitopsDigestSha256,
        bootEstimateSeconds,
        status,
        auditChecksum,
        releaseHmac,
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
        releaseName: manifest.releaseName,
        chartVersion: manifest.chartVersion,
        airgapRegistry: manifest.airgapRegistry,
        replicas: manifest.replicas,
        gitopsManifest: manifest,
        gitopsDigestSha256,
        bootEstimateSeconds,
        status,
        auditChecksum,
        releaseHmac,
        version: 1,
        createdAt: nowIso,
        updatedAt: nowIso,
        deletedAt: null,
      },
      replayed: false,
      latencyMs,
    };
  }

  async list(tenantId: string, limit = 50): Promise<SovereignReleaseRecord[]> {
    const safeLimit = Math.max(1, Math.min(limit, 200));
    const res = await this.db
      .prepare(
        `SELECT * FROM f31_deployment_release_meta
         WHERE tenant_id = ? AND deleted_at IS NULL
         ORDER BY created_at DESC LIMIT ?`,
      )
      .bind(tenantId, safeLimit)
      .all<SovereignReleaseRow>();
    return (res.results ?? []).map(mapRow);
  }

  async getById(tenantId: string, id: string): Promise<SovereignReleaseRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT * FROM f31_deployment_release_meta
         WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL`,
      )
      .bind(tenantId, id)
      .first<SovereignReleaseRow>();
    return row ? mapRow(row) : null;
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateSovereignReleaseInput,
  ): Promise<SovereignReleaseRecord> {
    const started = Date.now();
    const existing = await this.getById(tenantId, id);
    if (!existing) {
      throw new SovereignReleaseNotFoundError(`Sovereign release ${id} not found.`);
    }
    if (existing.version !== input.expectedVersion) {
      throw new SovereignReleaseConflictError(
        `Version conflict for sovereign release ${id}: expected ${input.expectedVersion}, actual ${existing.version}.`,
      );
    }

    const nextChartVersion = input.chartVersion ?? existing.chartVersion;
    const nextReplicas = input.replicas ?? existing.replicas;
    const { manifest: nextManifest, bootEstimateSeconds: nextBootEstimate } = reconcileGitOpsManifest({
      releaseName: existing.releaseName,
      chartVersion: nextChartVersion,
      airgapRegistry: existing.airgapRegistry,
      replicas: nextReplicas,
    });
    const nextManifestJson = JSON.stringify(nextManifest);
    const nextDigest = await sha256Hex(nextManifestJson);
    const nextStatus = input.status ?? existing.status;
    const nextVersion = existing.version + 1;
    const nowIso = new Date().toISOString();
    const auditChecksum = await sha256Hex(
      JSON.stringify({
        id,
        tenantId,
        releaseName: nextManifest.releaseName,
        chartVersion: nextManifest.chartVersion,
        airgapRegistry: nextManifest.airgapRegistry,
        replicas: nextManifest.replicas,
        gitopsDigestSha256: nextDigest,
        bootEstimateSeconds: nextBootEstimate,
        status: nextStatus,
        version: nextVersion,
      }),
    );
    const releaseHmac = await hmacSha256Hex(this.signingSecret, `${tenantId}:${id}:${auditChecksum}`);

    const res = await this.db
      .prepare(
        `UPDATE f31_deployment_release_meta
         SET chart_version = ?, replicas = ?, gitops_manifest_json = ?,
             gitops_digest_sha256 = ?, boot_estimate_seconds = ?, status = ?,
             audit_checksum = ?, release_hmac = ?, version = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND version = ? AND deleted_at IS NULL`,
      )
      .bind(
        nextManifest.chartVersion,
        nextManifest.replicas,
        nextManifestJson,
        nextDigest,
        nextBootEstimate,
        nextStatus,
        auditChecksum,
        releaseHmac,
        nextVersion,
        nowIso,
        tenantId,
        id,
        input.expectedVersion,
      )
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new SovereignReleaseConflictError(
        `Concurrent modification detected for sovereign release ${id}.`,
      );
    }

    await this.logUsage(tenantId, id, 'update', Date.now() - started);
    return {
      ...existing,
      chartVersion: nextManifest.chartVersion,
      replicas: nextManifest.replicas,
      gitopsManifest: nextManifest,
      gitopsDigestSha256: nextDigest,
      bootEstimateSeconds: nextBootEstimate,
      status: nextStatus,
      auditChecksum,
      releaseHmac,
      version: nextVersion,
      updatedAt: nowIso,
    };
  }

  async softDelete(tenantId: string, id: string): Promise<void> {
    const started = Date.now();
    const nowIso = new Date().toISOString();
    const res = await this.db
      .prepare(
        `UPDATE f31_deployment_release_meta
         SET status = 'archived', deleted_at = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL`,
      )
      .bind(nowIso, nowIso, tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new SovereignReleaseNotFoundError(`Sovereign release ${id} not found.`);
    }
    await this.logUsage(tenantId, id, 'delete', Date.now() - started);
  }

  async countUsageEvents(tenantId: string): Promise<number> {
    const row = await this.db
      .prepare(`SELECT COUNT(*) AS cnt FROM f31_deploy_usage_ledger WHERE tenant_id = ?`)
      .bind(tenantId)
      .first<{ cnt: number }>();
    return Number(row?.cnt ?? 0);
  }
}
