/**
 * Feature R25-F06: Phishing & Abuse Edge Sandbox — Live D1 Repository Adapter
 *
 * Implements:
 * - Tenant-scoped CRUD over `f06_phishing_sandbox_runs`
 * - Idempotency-key replay detection
 * - Optimistic concurrency control (`expectedVersion` -> 409 Conflict)
 * - Soft-delete (`deleted_at`) while preserving immutable `f06_phishing_usage_ledger`
 * - WebCrypto SHA-256 `audit_checksum` recalculation and HMAC-SHA256 `quarantine_hmac`
 */
import type {
  PhishingLedgerAction,
  PhishingRunStatus,
  PhishingSandboxRunRecord,
  PhishingSignal,
  PhishingUsageLedgerRecord,
  PhishingVerdict,
  ScanEmailInput,
  UpdateVerdictInput,
} from './phishing_abuse_edge_sandbox_schema.ts';
import {
  buildAuditChecksumPayload,
  buildQuarantineHmacPayload,
  evaluatePhishingRisk,
  hmacSha256Hex,
  sha256Hex,
} from './phishing_abuse_edge_sandbox_service.ts';

export class PhishingSandboxConflictError extends Error {
  readonly code = 'F06_VERSION_CONFLICT' as const;
  readonly status = 409 as const;
  readonly runId: string;
  readonly expectedVersion: number;
  readonly actualVersion: number;

  constructor(runId: string, expectedVersion: number, actualVersion: number) {
    super(
      `Version conflict on phishing run ${runId}: expected version ${String(expectedVersion)}, current version is ${String(actualVersion)}.`,
    );
    this.name = 'PhishingSandboxConflictError';
    this.runId = runId;
    this.expectedVersion = expectedVersion;
    this.actualVersion = actualVersion;
  }
}

export class PhishingSandboxNotFoundError extends Error {
  readonly code = 'F06_NOT_FOUND' as const;
  readonly status = 404 as const;
  readonly runId: string;

  constructor(runId: string) {
    super(`Phishing sandbox run not found: ${runId}.`);
    this.name = 'PhishingSandboxNotFoundError';
    this.runId = runId;
  }
}

interface PhishingRunDbRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  sender_email: string;
  subject: string;
  urls_json: string;
  risk_score: number;
  verdict: string;
  signals_json: string;
  audit_checksum: string;
  quarantine_hmac: string;
  status: string;
  version: number;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

interface PhishingLedgerDbRow {
  id: string;
  tenant_id: string;
  run_id: string;
  action: string;
  latency_ms: number;
  created_at: string;
}

export interface CreateScanResult {
  run: PhishingSandboxRunRecord;
  replayed: boolean;
  latencyMs: number;
}

export interface DeleteScanResult {
  deleted: true;
  id: string;
  deletedAt: string;
}

function parseJsonArray<T>(raw: string): T[] {
  try {
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as T[]) : [];
  } catch {
    return [];
  }
}

// Keep only origins after offline analysis. Userinfo, paths and URL parameters
// can contain private mailbox links and are not needed in persisted reports.
function reportUrlOrigins(values: readonly unknown[]): string[] {
  const origins = new Set<string>();
  for (const value of values) {
    if (typeof value !== 'string') continue;
    try {
      const url = new URL(value);
      if (url.protocol === 'https:' || url.protocol === 'http:') origins.add(url.origin);
    } catch {
      // A malformed URL is not useful as retained report data.
    }
  }
  return [...origins];
}

function mapRunRow(row: PhishingRunDbRow): PhishingSandboxRunRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    senderEmail: row.sender_email,
    subject: row.subject,
    urls: reportUrlOrigins(parseJsonArray<unknown>(row.urls_json)),
    riskScore: Number(row.risk_score),
    verdict: row.verdict as PhishingVerdict,
    signals: parseJsonArray<PhishingSignal>(row.signals_json),
    auditChecksum: row.audit_checksum,
    quarantineHmac: row.quarantine_hmac,
    status: row.status as PhishingRunStatus,
    version: Number(row.version),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

function mapLedgerRow(row: PhishingLedgerDbRow): PhishingUsageLedgerRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    runId: row.run_id,
    action: row.action as PhishingLedgerAction,
    latencyMs: Number(row.latency_ms),
    createdAt: row.created_at,
  };
}

function normalizeNonEmpty(value: string, fieldName: string): string {
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    throw new Error(`${fieldName} must be a non-empty string.`);
  }
  return trimmed;
}

export class PhishingSandboxRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;
  private readonly nowFn: () => Date;

  constructor(
    db: D1Database,
    signingSecret: string,
    nowFn?: () => Date,
  ) {
    if (!signingSecret || signingSecret.trim().length === 0) {
      throw new Error('signingSecret must be a non-empty string.');
    }
    this.db = db;
    this.signingSecret = signingSecret;
    this.nowFn = nowFn ?? (() => new Date());
  }

  private async appendUsageLedger(
    tenantId: string,
    runId: string,
    action: PhishingLedgerAction,
    latencyMs: number,
    createdAt: string,
  ): Promise<void> {
    const ledgerId = `f06_led_${crypto.randomUUID()}`;
    await this.db
      .prepare(
        `INSERT INTO f06_phishing_usage_ledger
         (id, tenant_id, run_id, action, latency_ms, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)`,
      )
      .bind(ledgerId, tenantId, runId, action, latencyMs, createdAt)
      .run();
  }

  async createScan(
    tenantId: string,
    actorId: string,
    input: ScanEmailInput,
    idempotencyKey?: string,
  ): Promise<CreateScanResult> {
    const started = performance.now();
    const safeTenantId = normalizeNonEmpty(tenantId, 'tenantId');
    normalizeNonEmpty(actorId, 'actorId');
    const normalizedIdemKey =
      typeof idempotencyKey === 'string' && idempotencyKey.trim().length > 0
        ? idempotencyKey.trim()
        : null;

    if (normalizedIdemKey !== null) {
      const existing = await this.db
        .prepare(
          `SELECT id, tenant_id, idempotency_key, sender_email, subject, urls_json,
                  risk_score, verdict, signals_json, audit_checksum, quarantine_hmac,
                  status, version, created_at, updated_at, deleted_at
           FROM f06_phishing_sandbox_runs
           WHERE tenant_id = ?1 AND idempotency_key = ?2 AND deleted_at IS NULL
           LIMIT 1`,
        )
        .bind(safeTenantId, normalizedIdemKey)
        .first<PhishingRunDbRow>();

      if (existing) {
        const latencyMs = Number((performance.now() - started).toFixed(3));
        return {
          run: mapRunRow(existing),
          replayed: true,
          latencyMs,
        };
      }
    }

    const runId = `f06_${crypto.randomUUID()}`;
    const version = 1;
    const evaluation = await evaluatePhishingRisk(input, {
      signingSecret: this.signingSecret,
      tenantId: safeTenantId,
      runId,
      version,
    });

    const nowIso = this.nowFn().toISOString();
    const status: PhishingRunStatus = 'completed';
    const retainedUrls = reportUrlOrigins(input.urls);
    const urlsJson = JSON.stringify(retainedUrls);
    const signalsJson = JSON.stringify(evaluation.signals);

    await this.db
      .prepare(
        `INSERT INTO f06_phishing_sandbox_runs
         (id, tenant_id, idempotency_key, sender_email, subject, urls_json,
          risk_score, verdict, signals_json, audit_checksum, quarantine_hmac,
          status, version, created_at, updated_at, deleted_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, NULL)`,
      )
      .bind(
        runId,
        safeTenantId,
        normalizedIdemKey,
        input.senderEmail,
        input.subject,
        urlsJson,
        evaluation.riskScore,
        evaluation.verdict,
        signalsJson,
        evaluation.auditChecksum,
        evaluation.quarantineHmac,
        status,
        version,
        nowIso,
        nowIso,
      )
      .run();

    const latencyMs = Number((performance.now() - started).toFixed(3));
    await this.appendUsageLedger(safeTenantId, runId, 'scan', latencyMs, nowIso);

    const run: PhishingSandboxRunRecord = {
      id: runId,
      tenantId: safeTenantId,
      idempotencyKey: normalizedIdemKey,
      senderEmail: input.senderEmail,
      subject: input.subject,
      urls: retainedUrls,
      riskScore: evaluation.riskScore,
      verdict: evaluation.verdict,
      signals: evaluation.signals,
      auditChecksum: evaluation.auditChecksum,
      quarantineHmac: evaluation.quarantineHmac,
      status,
      version,
      createdAt: nowIso,
      updatedAt: nowIso,
      deletedAt: null,
    };

    return {
      run,
      replayed: false,
      latencyMs,
    };
  }

  async listScans(
    tenantId: string,
    limit = 50,
  ): Promise<PhishingSandboxRunRecord[]> {
    const safeTenantId = normalizeNonEmpty(tenantId, 'tenantId');
    const safeLimit = Math.min(200, Math.max(1, Math.trunc(limit)));

    const result = await this.db
      .prepare(
        `SELECT id, tenant_id, idempotency_key, sender_email, subject, urls_json,
                risk_score, verdict, signals_json, audit_checksum, quarantine_hmac,
                status, version, created_at, updated_at, deleted_at
         FROM f06_phishing_sandbox_runs
         WHERE tenant_id = ?1 AND deleted_at IS NULL
         ORDER BY created_at DESC
         LIMIT ?2`,
      )
      .bind(safeTenantId, safeLimit)
      .all<PhishingRunDbRow>();

    return (result.results ?? []).map(mapRunRow);
  }

  async getScan(
    tenantId: string,
    id: string,
  ): Promise<PhishingSandboxRunRecord | null> {
    const safeTenantId = normalizeNonEmpty(tenantId, 'tenantId');
    const safeId = normalizeNonEmpty(id, 'id');

    const row = await this.db
      .prepare(
        `SELECT id, tenant_id, idempotency_key, sender_email, subject, urls_json,
                risk_score, verdict, signals_json, audit_checksum, quarantine_hmac,
                status, version, created_at, updated_at, deleted_at
         FROM f06_phishing_sandbox_runs
         WHERE tenant_id = ?1 AND id = ?2 AND deleted_at IS NULL
         LIMIT 1`,
      )
      .bind(safeTenantId, safeId)
      .first<PhishingRunDbRow>();

    return row ? mapRunRow(row) : null;
  }

  async updateVerdict(
    tenantId: string,
    actorId: string,
    id: string,
    input: UpdateVerdictInput,
  ): Promise<PhishingSandboxRunRecord> {
    const started = performance.now();
    const safeTenantId = normalizeNonEmpty(tenantId, 'tenantId');
    normalizeNonEmpty(actorId, 'actorId');
    const safeId = normalizeNonEmpty(id, 'id');

    const existing = await this.getScan(safeTenantId, safeId);
    if (!existing) {
      throw new PhishingSandboxNotFoundError(safeId);
    }
    if (existing.version !== input.expectedVersion) {
      throw new PhishingSandboxConflictError(
        safeId,
        input.expectedVersion,
        existing.version,
      );
    }

    const nextVersion = existing.version + 1;
    const nextStatus: PhishingRunStatus = 'reviewed';
    const nowIso = this.nowFn().toISOString();
    const signalsHash = await sha256Hex(JSON.stringify(existing.signals));

    const nextAuditChecksum = await sha256Hex(
      buildAuditChecksumPayload({
        tenantId: safeTenantId,
        runId: safeId,
        senderEmail: existing.senderEmail,
        subject: existing.subject,
        riskScore: existing.riskScore,
        verdict: input.verdict,
        version: nextVersion,
        signalsHash,
      }),
    );

    const nextQuarantineHmac = await hmacSha256Hex(
      this.signingSecret,
      buildQuarantineHmacPayload({
        tenantId: safeTenantId,
        runId: safeId,
        senderEmail: existing.senderEmail,
        riskScore: existing.riskScore,
        verdict: input.verdict,
      }),
    );

    const updateResult = await this.db
      .prepare(
        `UPDATE f06_phishing_sandbox_runs
         SET verdict = ?1,
             audit_checksum = ?2,
             quarantine_hmac = ?3,
             status = ?4,
             version = ?5,
             updated_at = ?6
         WHERE tenant_id = ?7 AND id = ?8 AND version = ?9 AND deleted_at IS NULL`,
      )
      .bind(
        input.verdict,
        nextAuditChecksum,
        nextQuarantineHmac,
        nextStatus,
        nextVersion,
        nowIso,
        safeTenantId,
        safeId,
        input.expectedVersion,
      )
      .run();

    const changes = updateResult.meta?.changes ?? 0;
    if (changes === 0) {
      throw new PhishingSandboxConflictError(
        safeId,
        input.expectedVersion,
        existing.version,
      );
    }

    const latencyMs = Number((performance.now() - started).toFixed(3));
    await this.appendUsageLedger(
      safeTenantId,
      safeId,
      'verdict_update',
      latencyMs,
      nowIso,
    );

    return {
      ...existing,
      verdict: input.verdict,
      auditChecksum: nextAuditChecksum,
      quarantineHmac: nextQuarantineHmac,
      status: nextStatus,
      version: nextVersion,
      updatedAt: nowIso,
    };
  }

  async deleteScan(
    tenantId: string,
    actorId: string,
    id: string,
  ): Promise<DeleteScanResult> {
    const started = performance.now();
    const safeTenantId = normalizeNonEmpty(tenantId, 'tenantId');
    normalizeNonEmpty(actorId, 'actorId');
    const safeId = normalizeNonEmpty(id, 'id');

    const existing = await this.getScan(safeTenantId, safeId);
    if (!existing) {
      throw new PhishingSandboxNotFoundError(safeId);
    }

    const nowIso = this.nowFn().toISOString();
    const deleteResult = await this.db
      .prepare(
        `UPDATE f06_phishing_sandbox_runs
         SET deleted_at = ?1,
             status = 'deleted',
             updated_at = ?1
         WHERE tenant_id = ?2 AND id = ?3 AND deleted_at IS NULL`,
      )
      .bind(nowIso, safeTenantId, safeId)
      .run();

    const changes = deleteResult.meta?.changes ?? 0;
    if (changes === 0) {
      throw new PhishingSandboxNotFoundError(safeId);
    }

    const latencyMs = Number((performance.now() - started).toFixed(3));
    // Immutable usage ledger: soft-delete never removes prior ledger entries
    await this.appendUsageLedger(
      safeTenantId,
      safeId,
      'soft_delete',
      latencyMs,
      nowIso,
    );

    return {
      deleted: true,
      id: safeId,
      deletedAt: nowIso,
    };
  }

  async listUsageLedger(
    tenantId: string,
    limit = 100,
  ): Promise<PhishingUsageLedgerRecord[]> {
    const safeTenantId = normalizeNonEmpty(tenantId, 'tenantId');
    const safeLimit = Math.min(500, Math.max(1, Math.trunc(limit)));

    const result = await this.db
      .prepare(
        `SELECT id, tenant_id, run_id, action, latency_ms, created_at
         FROM f06_phishing_usage_ledger
         WHERE tenant_id = ?1
         ORDER BY created_at DESC
         LIMIT ?2`,
      )
      .bind(safeTenantId, safeLimit)
      .all<PhishingLedgerDbRow>();

    return (result.results ?? []).map(mapLedgerRow);
  }
}
