import type {
  CreateOnboardingInput,
  OnboardingProgressRecord,
  OnboardingStage,
  OnboardingStatus,
  StarterTemplateId,
  UpdateOnboardingInput,
} from './zero_friction_importer_interactive_templates_schema.ts';
import {
  isValidStageTransition,
  parseAliasImport,
  validateCreateOnboardingInput,
} from './zero_friction_importer_interactive_templates_schema.ts';

export class OnboardingConflictError extends Error {
  readonly statusCode: number;

  constructor(message: string) {
    super(message);
    this.name = 'OnboardingConflictError';
    this.statusCode = 409;
  }
}

export class OnboardingNotFoundError extends Error {
  readonly statusCode: number;

  constructor(message: string) {
    super(message);
    this.name = 'OnboardingNotFoundError';
    this.statusCode = 404;
  }
}

export class OnboardingTransitionError extends Error {
  readonly statusCode: number;

  constructor(message: string) {
    super(message);
    this.name = 'OnboardingTransitionError';
    this.statusCode = 422;
  }
}

interface OnboardingProgressRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  workspace_name: string;
  stage: string;
  template_id: string;
  imported_count: number;
  invalid_count: number;
  imported_aliases_json: string;
  status: string;
  audit_checksum: string;
  progress_hmac: string;
  version: number;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

interface IntegrityPayload {
  id: string;
  tenantId: string;
  workspaceName: string;
  stage: OnboardingStage;
  templateId: StarterTemplateId;
  importedCount: number;
  invalidCount: number;
  importedAliases: string[];
  status: OnboardingStatus;
  version: number;
  updatedAt: string;
  deletedAt: string | null;
}

const textEncoder = new TextEncoder();

function bytesToHex(bytes: Uint8Array): string {
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

async function sha256Hex(payload: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    'SHA-256',
    textEncoder.encode(payload),
  );
  return bytesToHex(new Uint8Array(digest));
}

async function hmacSha256Hex(secret: string, payload: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    textEncoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const signature = await crypto.subtle.sign(
    'HMAC',
    key,
    textEncoder.encode(payload),
  );
  return bytesToHex(new Uint8Array(signature));
}

function buildCanonicalIntegrityJson(payload: IntegrityPayload): string {
  return JSON.stringify({
    id: payload.id,
    tenantId: payload.tenantId,
    workspaceName: payload.workspaceName,
    stage: payload.stage,
    templateId: payload.templateId,
    importedCount: payload.importedCount,
    invalidCount: payload.invalidCount,
    importedAliases: payload.importedAliases,
    status: payload.status,
    version: payload.version,
    updatedAt: payload.updatedAt,
    deletedAt: payload.deletedAt,
  });
}

function mapRowToRecord(row: OnboardingProgressRow): OnboardingProgressRecord {
  let parsedAliases: string[] = [];
  try {
    const raw = JSON.parse(row.imported_aliases_json);
    if (Array.isArray(raw)) {
      parsedAliases = raw.filter(
        (item): item is string => typeof item === 'string',
      );
    }
  } catch {
    parsedAliases = [];
  }

  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    workspaceName: row.workspace_name,
    stage: row.stage as OnboardingStage,
    templateId: row.template_id as StarterTemplateId,
    importedCount: Number(row.imported_count),
    invalidCount: Number(row.invalid_count),
    importedAliases: parsedAliases,
    status: row.status as OnboardingStatus,
    auditChecksum: row.audit_checksum,
    progressHmac: row.progress_hmac,
    version: Number(row.version),
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

export class OnboardingImporterRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    if (!signingSecret || signingSecret.trim().length === 0) {
      throw new Error('signingSecret must be a non-empty string.');
    }
    this.db = db;
    this.signingSecret = signingSecret;
  }

  private async computeIntegrity(
    payload: IntegrityPayload,
  ): Promise<{ auditChecksum: string; progressHmac: string }> {
    const canonical = buildCanonicalIntegrityJson(payload);
    const auditChecksum = await sha256Hex(canonical);
    const progressHmac = await hmacSha256Hex(
      this.signingSecret,
      `${auditChecksum}:${payload.id}:${payload.tenantId}:${payload.version}`,
    );
    return { auditChecksum, progressHmac };
  }

  private async appendUsageLedger(
    tenantId: string,
    progressId: string | null,
    action: string,
    startedAtMs: number,
  ): Promise<void> {
    const latencyMs = Math.max(0, Date.now() - startedAtMs);
    const createdAt = new Date().toISOString();
    await this.db
      .prepare(
        `INSERT INTO f19_onboarding_usage_ledger
          (id, tenant_id, progress_id, action, latency_ms, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        crypto.randomUUID(),
        tenantId,
        progressId,
        action,
        latencyMs,
        createdAt,
      )
      .run();
  }

  async verifyIntegrity(record: OnboardingProgressRecord): Promise<boolean> {
    const expected = await this.computeIntegrity({
      id: record.id,
      tenantId: record.tenantId,
      workspaceName: record.workspaceName,
      stage: record.stage,
      templateId: record.templateId,
      importedCount: record.importedCount,
      invalidCount: record.invalidCount,
      importedAliases: record.importedAliases,
      status: record.status,
      version: record.version,
      updatedAt: record.updatedAt,
      deletedAt: record.deletedAt,
    });
    return (
      expected.auditChecksum === record.auditChecksum &&
      expected.progressHmac === record.progressHmac
    );
  }

  async createProgress(
    tenantId: string,
    actorId: string,
    request: CreateOnboardingInput,
    idempotencyKey?: string,
  ): Promise<OnboardingProgressRecord> {
    const startedAtMs = Date.now();
    if (!tenantId || tenantId.trim().length === 0) {
      throw new Error('tenantId must be a non-empty string.');
    }
    if (!actorId || actorId.trim().length === 0) {
      throw new Error('actorId must be a non-empty string.');
    }

    const validation = validateCreateOnboardingInput(request);
    if (!validation.ok) throw new Error(validation.error);
    const input = validation.value;
    const parsed =
      input.rawImportText !== undefined && input.rawImportText.trim().length > 0
        ? parseAliasImport(input.rawImportText, input.importFormat ?? 'csv')
        : { validAliases: [], invalidCount: 0 };

    const normalizedIdempotencyKey =
      idempotencyKey && idempotencyKey.trim().length > 0
        ? idempotencyKey.trim()
        : null;

    if (normalizedIdempotencyKey !== null) {
      const existingRow = await this.db
        .prepare(
          `SELECT * FROM f19_onboarding_progress
           WHERE tenant_id = ? AND idempotency_key = ?
           LIMIT 1`,
        )
        .bind(tenantId, normalizedIdempotencyKey)
        .first<OnboardingProgressRow>();

      if (existingRow) {
        if (existingRow.deleted_at !== null) {
          throw new OnboardingConflictError('Idempotency key belongs to a deleted import.');
        }
        const replayed = mapRowToRecord(existingRow);
        await this.appendUsageLedger(
          tenantId,
          replayed.id,
          `create_idempotent_replay:${actorId}`,
          startedAtMs,
        );
        return replayed;
      }
    }

    const stage: OnboardingStage =
      parsed.validAliases.length > 0 ? 'import_parsed' : 'started';
    const status: OnboardingStatus = 'in_progress';
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    const version = 1;

    const { auditChecksum, progressHmac } = await this.computeIntegrity({
      id,
      tenantId,
      workspaceName: input.workspaceName,
      stage,
      templateId: input.templateId,
      importedCount: parsed.validAliases.length,
      invalidCount: parsed.invalidCount,
      importedAliases: parsed.validAliases,
      status,
      version,
      updatedAt: now,
      deletedAt: null,
    });

    await this.db
      .prepare(
        `INSERT INTO f19_onboarding_progress (
          id,
          tenant_id,
          idempotency_key,
          workspace_name,
          stage,
          template_id,
          imported_count,
          invalid_count,
          imported_aliases_json,
          status,
          audit_checksum,
          progress_hmac,
          version,
          created_at,
          updated_at,
          deleted_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
      )
      .bind(
        id,
        tenantId,
        normalizedIdempotencyKey,
        input.workspaceName,
        stage,
        input.templateId,
        parsed.validAliases.length,
        parsed.invalidCount,
        JSON.stringify(parsed.validAliases),
        status,
        auditChecksum,
        progressHmac,
        version,
        now,
        now,
      )
      .run();

    await this.appendUsageLedger(
      tenantId,
      id,
      `create_progress:${actorId}`,
      startedAtMs,
    );

    return {
      id,
      tenantId,
      idempotencyKey: normalizedIdempotencyKey,
      workspaceName: input.workspaceName,
      stage,
      templateId: input.templateId,
      importedCount: parsed.validAliases.length,
      invalidCount: parsed.invalidCount,
      importedAliases: parsed.validAliases,
      status,
      auditChecksum,
      progressHmac,
      version,
      createdAt: now,
      updatedAt: now,
      deletedAt: null,
    };
  }

  async listProgress(
    tenantId: string,
    limit = 50,
  ): Promise<OnboardingProgressRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit) || 50, 1), 200);
    const result = await this.db
      .prepare(
        `SELECT * FROM f19_onboarding_progress
         WHERE tenant_id = ? AND deleted_at IS NULL
         ORDER BY created_at DESC
         LIMIT ?`,
      )
      .bind(tenantId, safeLimit)
      .all<OnboardingProgressRow>();

    return (result.results ?? []).map(mapRowToRecord);
  }

  async getProgress(
    tenantId: string,
    id: string,
  ): Promise<OnboardingProgressRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT * FROM f19_onboarding_progress
         WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL
         LIMIT 1`,
      )
      .bind(tenantId, id)
      .first<OnboardingProgressRow>();

    return row ? mapRowToRecord(row) : null;
  }

  async updateProgress(
    tenantId: string,
    actorId: string,
    id: string,
    input: UpdateOnboardingInput,
  ): Promise<OnboardingProgressRecord> {
    const startedAtMs = Date.now();
    if (!actorId || actorId.trim().length === 0) {
      throw new Error('actorId must be a non-empty string.');
    }

    const existing = await this.getProgress(tenantId, id);
    if (!existing) {
      throw new OnboardingNotFoundError(
        `Onboarding progress "${id}" was not found for tenant "${tenantId}".`,
      );
    }

    if (existing.version !== input.expectedVersion) {
      throw new OnboardingConflictError(
        `Version conflict for onboarding progress "${id}": expected ${input.expectedVersion}, found ${existing.version}.`,
      );
    }

    const nextStage: OnboardingStage = input.stage ?? existing.stage;
    if (
      nextStage !== existing.stage &&
      !isValidStageTransition(existing.stage, nextStage)
    ) {
      throw new OnboardingTransitionError(
        `Invalid onboarding stage transition from "${existing.stage}" to "${nextStage}".`,
      );
    }

    const nextTemplateId: StarterTemplateId =
      input.templateId ?? existing.templateId;
    const nextStatus: OnboardingStatus =
      nextStage === 'completed'
        ? 'completed'
        : (input.status ?? existing.status);
    const nextVersion = existing.version + 1;
    const updatedAt = new Date().toISOString();

    const { auditChecksum, progressHmac } = await this.computeIntegrity({
      id: existing.id,
      tenantId: existing.tenantId,
      workspaceName: existing.workspaceName,
      stage: nextStage,
      templateId: nextTemplateId,
      importedCount: existing.importedCount,
      invalidCount: existing.invalidCount,
      importedAliases: existing.importedAliases,
      status: nextStatus,
      version: nextVersion,
      updatedAt,
      deletedAt: null,
    });

    const updateResult = await this.db
      .prepare(
        `UPDATE f19_onboarding_progress
         SET stage = ?,
             template_id = ?,
             status = ?,
             audit_checksum = ?,
             progress_hmac = ?,
             version = ?,
             updated_at = ?
         WHERE tenant_id = ?
           AND id = ?
           AND version = ?
           AND deleted_at IS NULL`,
      )
      .bind(
        nextStage,
        nextTemplateId,
        nextStatus,
        auditChecksum,
        progressHmac,
        nextVersion,
        updatedAt,
        tenantId,
        id,
        input.expectedVersion,
      )
      .run();

    const changes = updateResult.meta?.changes ?? 0;
    if (changes === 0) {
      throw new OnboardingConflictError(
        `Concurrent modification detected for onboarding progress "${id}".`,
      );
    }

    await this.appendUsageLedger(
      tenantId,
      id,
      `update_progress:${nextStage}:${actorId}`,
      startedAtMs,
    );

    return {
      ...existing,
      stage: nextStage,
      templateId: nextTemplateId,
      status: nextStatus,
      auditChecksum,
      progressHmac,
      version: nextVersion,
      updatedAt,
    };
  }

  async deleteProgress(
    tenantId: string,
    actorId: string,
    id: string,
  ): Promise<void> {
    const startedAtMs = Date.now();
    if (!actorId || actorId.trim().length === 0) {
      throw new Error('actorId must be a non-empty string.');
    }

    const existing = await this.getProgress(tenantId, id);
    if (!existing) {
      throw new OnboardingNotFoundError(
        `Onboarding progress "${id}" was not found for tenant "${tenantId}".`,
      );
    }

    const deletedAt = new Date().toISOString();
    const nextVersion = existing.version + 1;

    const { auditChecksum, progressHmac } = await this.computeIntegrity({
      id: existing.id,
      tenantId: existing.tenantId,
      workspaceName: existing.workspaceName,
      stage: existing.stage,
      templateId: existing.templateId,
      importedCount: existing.importedCount,
      invalidCount: existing.invalidCount,
      importedAliases: existing.importedAliases,
      status: existing.status,
      version: nextVersion,
      updatedAt: deletedAt,
      deletedAt,
    });

    await this.db
      .prepare(
        `UPDATE f19_onboarding_progress
         SET deleted_at = ?,
             updated_at = ?,
             version = ?,
             audit_checksum = ?,
             progress_hmac = ?
         WHERE tenant_id = ?
           AND id = ?
           AND deleted_at IS NULL`,
      )
      .bind(
        deletedAt,
        deletedAt,
        nextVersion,
        auditChecksum,
        progressHmac,
        tenantId,
        id,
      )
      .run();

    await this.appendUsageLedger(
      tenantId,
      id,
      `delete_progress:${actorId}`,
      startedAtMs,
    );
  }
}
