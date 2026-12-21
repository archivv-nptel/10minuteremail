import {
  synthesizeTypedSdkManifest,
  type ApiKeyGrantRecord,
  type CreateApiKeyGrantInput,
  type GrantStatus,
  type SdkTarget,
  type TypedSdkManifest,
  type UpdateApiKeyGrantInput,
} from './frozen_v1_0_openapi_grpc_typed_client_sdks_schema.ts';

export class SdkGrantConflictError extends Error {
  readonly statusCode: number;

  constructor(message: string) {
    super(message);
    this.name = 'SdkGrantConflictError';
    this.statusCode = 409;
  }
}

export class SdkGrantNotFoundError extends Error {
  readonly statusCode: number;

  constructor(message: string) {
    super(message);
    this.name = 'SdkGrantNotFoundError';
    this.statusCode = 404;
  }
}

export interface CreateApiKeyGrantResult {
  grant: ApiKeyGrantRecord;
  rawKey: string | null;
  manifest: TypedSdkManifest;
  replayed: boolean;
}

interface ApiKeyGrantRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  grant_name: string;
  sdk_target: string;
  contract_version: string;
  scopes_json: string;
  key_prefix: string;
  key_hash_sha256: string;
  generated_artifact_sha256: string;
  status: string;
  expires_at: string | null;
  audit_checksum: string;
  grant_hmac: string;
  version: number;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

interface GrantSigningFields {
  id: string;
  tenantId: string;
  grantName: string;
  sdkTarget: SdkTarget;
  contractVersion: string;
  scopesJson: string;
  keyPrefix: string;
  keyHashSha256: string;
  generatedArtifactSha256: string;
  status: GrantStatus;
  expiresAt: string | null;
  auditChecksum: string;
  version: number;
}

const TEXT_ENCODER = new TextEncoder();

function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

async function sha256Hex(payload: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', TEXT_ENCODER.encode(payload));
  return bytesToHex(new Uint8Array(digest));
}

async function hmacSha256Hex(secret: string, payload: string): Promise<string> {
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    TEXT_ENCODER.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const signature = await crypto.subtle.sign(
    'HMAC',
    cryptoKey,
    TEXT_ENCODER.encode(payload),
  );
  return bytesToHex(new Uint8Array(signature));
}

function constantTimeEqual(a: string, b: string): boolean {
  const aBytes = TEXT_ENCODER.encode(a);
  const bBytes = TEXT_ENCODER.encode(b);
  if (aBytes.length !== bBytes.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < aBytes.length; i += 1) {
    diff |= aBytes[i] ^ bBytes[i];
  }
  return diff === 0;
}

function generateRawApiKey(): { rawKey: string; keyPrefix: string } {
  const randomBytes = new Uint8Array(32);
  crypto.getRandomValues(randomBytes);
  const rawKey = `tmr_v1_${bytesToHex(randomBytes)}`;
  const keyPrefix = rawKey.slice(0, 15);
  return { rawKey, keyPrefix };
}

function buildSigningPayload(fields: GrantSigningFields): string {
  return JSON.stringify({
    id: fields.id,
    tenantId: fields.tenantId,
    grantName: fields.grantName,
    sdkTarget: fields.sdkTarget,
    contractVersion: fields.contractVersion,
    scopesJson: fields.scopesJson,
    keyPrefix: fields.keyPrefix,
    keyHashSha256: fields.keyHashSha256,
    generatedArtifactSha256: fields.generatedArtifactSha256,
    status: fields.status,
    expiresAt: fields.expiresAt,
    auditChecksum: fields.auditChecksum,
    version: fields.version,
  });
}

function mapRowToRecord(row: ApiKeyGrantRow): ApiKeyGrantRecord {
  const parsedScopes: unknown = JSON.parse(row.scopes_json);
  const scopes = Array.isArray(parsedScopes)
    ? parsedScopes.filter((item): item is string => typeof item === 'string')
    : [];

  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    grantName: row.grant_name,
    sdkTarget: row.sdk_target as SdkTarget,
    contractVersion: row.contract_version,
    scopes,
    keyPrefix: row.key_prefix,
    keyHashSha256: row.key_hash_sha256,
    generatedArtifactSha256: row.generated_artifact_sha256,
    status: row.status as GrantStatus,
    expiresAt: row.expires_at,
    auditChecksum: row.audit_checksum,
    grantHmac: row.grant_hmac,
    version: row.version,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

export class SdkGrantRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    if (signingSecret.trim().length === 0) {
      throw new Error('signingSecret must be a non-empty string');
    }
    this.db = db;
    this.signingSecret = signingSecret;
  }

  private async appendUsageLedger(
    tenantId: string,
    grantId: string | null,
    action: string,
    startedAtMs: number,
  ): Promise<void> {
    const ledgerId = crypto.randomUUID();
    const latencyMs = Math.max(0, Date.now() - startedAtMs);
    const createdAt = new Date().toISOString();

    await this.db
      .prepare(
        `INSERT INTO f16_sdk_usage_ledger (
          id, tenant_id, grant_id, action, latency_ms, created_at
        ) VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bind(ledgerId, tenantId, grantId, action, latencyMs, createdAt)
      .run();
  }

  async verifyGrantHmac(record: ApiKeyGrantRecord): Promise<boolean> {
    const scopesJson = JSON.stringify(record.scopes);
    const expectedHmac = await hmacSha256Hex(
      this.signingSecret,
      buildSigningPayload({
        id: record.id,
        tenantId: record.tenantId,
        grantName: record.grantName,
        sdkTarget: record.sdkTarget,
        contractVersion: record.contractVersion,
        scopesJson,
        keyPrefix: record.keyPrefix,
        keyHashSha256: record.keyHashSha256,
        generatedArtifactSha256: record.generatedArtifactSha256,
        status: record.status,
        expiresAt: record.expiresAt,
        auditChecksum: record.auditChecksum,
        version: record.version,
      }),
    );
    return constantTimeEqual(record.grantHmac, expectedHmac);
  }

  async createGrant(
    tenantId: string,
    actorId: string,
    input: CreateApiKeyGrantInput,
    idempotencyKey?: string,
  ): Promise<CreateApiKeyGrantResult> {
    const startedAtMs = Date.now();
    const normalizedIdempotencyKey =
      idempotencyKey !== undefined && idempotencyKey.trim().length > 0
        ? idempotencyKey.trim()
        : null;

    const contractVersion = input.contractVersion ?? 'v1.0';
    const canonicalScopes = Array.from(new Set(input.scopes)).sort();
    const expiresAt = input.expiresAt ?? null;

    if (normalizedIdempotencyKey !== null) {
      const existingRow = await this.db
        .prepare(
          `SELECT id, tenant_id, idempotency_key, grant_name, sdk_target,
                  contract_version, scopes_json, key_prefix, key_hash_sha256,
                  generated_artifact_sha256, status, expires_at, audit_checksum,
                  grant_hmac, version, created_at, updated_at, deleted_at
             FROM f16_api_key_grants
            WHERE tenant_id = ? AND idempotency_key = ?
            LIMIT 1`,
        )
        .bind(tenantId, normalizedIdempotencyKey)
        .first<ApiKeyGrantRow>();

      if (existingRow !== null) {
        const grant = mapRowToRecord(existingRow);
        if (grant.deletedAt !== null || grant.status !== 'active' ||
            (grant.expiresAt !== null && !(Date.parse(grant.expiresAt) > startedAtMs)) ||
            grant.grantName !== input.grantName || grant.sdkTarget !== input.sdkTarget ||
            grant.contractVersion !== contractVersion || grant.expiresAt !== expiresAt ||
            JSON.stringify(grant.scopes) !== JSON.stringify(canonicalScopes) ||
            !(await this.verifyGrantHmac(grant))) {
          throw new SdkGrantConflictError('Idempotency key belongs to a different or inactive SDK grant.');
        }
        const manifest = synthesizeTypedSdkManifest(
          grant.sdkTarget,
          grant.contractVersion,
          grant.scopes,
        );
        await this.appendUsageLedger(
          tenantId,
          grant.id,
          'grant.create.replay',
          startedAtMs,
        );
        return { grant, rawKey: null, manifest, replayed: true };
      }
    }

    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    const scopesJson = JSON.stringify(canonicalScopes);
    const status: GrantStatus = 'active';
    const version = 1;

    const manifest = synthesizeTypedSdkManifest(
      input.sdkTarget,
      contractVersion,
      canonicalScopes,
    );
    const generatedArtifactSha256 = await sha256Hex(JSON.stringify(manifest));

    const { rawKey, keyPrefix } = generateRawApiKey();
    const keyHashSha256 = await sha256Hex(rawKey);

    const auditChecksum = await sha256Hex(
      JSON.stringify({
        action: 'grant.create',
        actorId,
        tenantId,
        id,
        grantName: input.grantName,
        sdkTarget: input.sdkTarget,
        contractVersion,
        scopesJson,
        keyPrefix,
        keyHashSha256,
        generatedArtifactSha256,
        status,
        expiresAt,
        version,
        timestamp: now,
      }),
    );

    const grantHmac = await hmacSha256Hex(
      this.signingSecret,
      buildSigningPayload({
        id,
        tenantId,
        grantName: input.grantName,
        sdkTarget: input.sdkTarget,
        contractVersion,
        scopesJson,
        keyPrefix,
        keyHashSha256,
        generatedArtifactSha256,
        status,
        expiresAt,
        auditChecksum,
        version,
      }),
    );

    await this.db
      .prepare(
        `INSERT INTO f16_api_key_grants (
          id, tenant_id, idempotency_key, grant_name, sdk_target,
          contract_version, scopes_json, key_prefix, key_hash_sha256,
          generated_artifact_sha256, status, expires_at, audit_checksum,
          grant_hmac, version, created_at, updated_at, deleted_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
      )
      .bind(
        id,
        tenantId,
        normalizedIdempotencyKey,
        input.grantName,
        input.sdkTarget,
        contractVersion,
        scopesJson,
        keyPrefix,
        keyHashSha256,
        generatedArtifactSha256,
        status,
        expiresAt,
        auditChecksum,
        grantHmac,
        version,
        now,
        now,
      )
      .run();

    await this.appendUsageLedger(tenantId, id, 'grant.create', startedAtMs);

    const grant: ApiKeyGrantRecord = {
      id,
      tenantId,
      idempotencyKey: normalizedIdempotencyKey,
      grantName: input.grantName,
      sdkTarget: input.sdkTarget,
      contractVersion,
      scopes: canonicalScopes,
      keyPrefix,
      keyHashSha256,
      generatedArtifactSha256,
      status,
      expiresAt,
      auditChecksum,
      grantHmac,
      version,
      createdAt: now,
      updatedAt: now,
      deletedAt: null,
    };

    return { grant, rawKey, manifest, replayed: false };
  }

  async listGrants(tenantId: string, limit = 50): Promise<ApiKeyGrantRecord[]> {
    const safeLimit = Math.min(Math.max(1, Math.trunc(limit)), 200);
    const result = await this.db
      .prepare(
        `SELECT id, tenant_id, idempotency_key, grant_name, sdk_target,
                contract_version, scopes_json, key_prefix, key_hash_sha256,
                generated_artifact_sha256, status, expires_at, audit_checksum,
                grant_hmac, version, created_at, updated_at, deleted_at
           FROM f16_api_key_grants
          WHERE tenant_id = ? AND deleted_at IS NULL
          ORDER BY created_at DESC
          LIMIT ?`,
      )
      .bind(tenantId, safeLimit)
      .all<ApiKeyGrantRow>();

    return result.results.map(mapRowToRecord);
  }

  async getGrant(
    tenantId: string,
    id: string,
  ): Promise<ApiKeyGrantRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT id, tenant_id, idempotency_key, grant_name, sdk_target,
                contract_version, scopes_json, key_prefix, key_hash_sha256,
                generated_artifact_sha256, status, expires_at, audit_checksum,
                grant_hmac, version, created_at, updated_at, deleted_at
           FROM f16_api_key_grants
          WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL
          LIMIT 1`,
      )
      .bind(tenantId, id)
      .first<ApiKeyGrantRow>();

    return row !== null ? mapRowToRecord(row) : null;
  }

  async updateGrant(
    tenantId: string,
    actorId: string,
    id: string,
    input: UpdateApiKeyGrantInput,
  ): Promise<ApiKeyGrantRecord> {
    const startedAtMs = Date.now();
    const existing = await this.getGrant(tenantId, id);
    if (existing === null) {
      throw new SdkGrantNotFoundError(`API key grant not found: ${id}`);
    }
    if (existing.version !== input.expectedVersion) {
      throw new SdkGrantConflictError(
        `Version conflict for grant ${id}: expected ${input.expectedVersion}, actual ${existing.version}`,
      );
    }

    if (!(await this.verifyGrantHmac(existing))) {
      throw new SdkGrantConflictError('Stored SDK grant failed integrity verification.');
    }
    if (existing.status === 'revoked' || (existing.status === 'rotated' && input.status === 'active')) {
      throw new SdkGrantConflictError('A retired SDK grant cannot be reactivated.');
    }
    if (existing.expiresAt !== null && !(Date.parse(existing.expiresAt) > startedAtMs) &&
        (input.status ?? existing.status) === 'active') {
      throw new SdkGrantConflictError('An expired SDK grant cannot be extended or reactivated.');
    }

    const nextStatus = input.status ?? existing.status;
    const nextScopes =
      input.scopes !== undefined
        ? Array.from(new Set(input.scopes)).sort()
        : existing.scopes;
    const nextScopesJson = JSON.stringify(nextScopes);
    const nextExpiresAt =
      input.expiresAt !== undefined ? input.expiresAt : existing.expiresAt;
    const nextVersion = existing.version + 1;
    const now = new Date().toISOString();

    const manifest = synthesizeTypedSdkManifest(
      existing.sdkTarget,
      existing.contractVersion,
      nextScopes,
    );
    const nextArtifactSha256 = await sha256Hex(JSON.stringify(manifest));

    const nextAuditChecksum = await sha256Hex(
      JSON.stringify({
        action: 'grant.update',
        actorId,
        tenantId,
        id: existing.id,
        grantName: existing.grantName,
        sdkTarget: existing.sdkTarget,
        contractVersion: existing.contractVersion,
        scopesJson: nextScopesJson,
        keyPrefix: existing.keyPrefix,
        keyHashSha256: existing.keyHashSha256,
        generatedArtifactSha256: nextArtifactSha256,
        status: nextStatus,
        expiresAt: nextExpiresAt,
        version: nextVersion,
        timestamp: now,
      }),
    );

    const nextGrantHmac = await hmacSha256Hex(
      this.signingSecret,
      buildSigningPayload({
        id: existing.id,
        tenantId: existing.tenantId,
        grantName: existing.grantName,
        sdkTarget: existing.sdkTarget,
        contractVersion: existing.contractVersion,
        scopesJson: nextScopesJson,
        keyPrefix: existing.keyPrefix,
        keyHashSha256: existing.keyHashSha256,
        generatedArtifactSha256: nextArtifactSha256,
        status: nextStatus,
        expiresAt: nextExpiresAt,
        auditChecksum: nextAuditChecksum,
        version: nextVersion,
      }),
    );

    const updateResult = await this.db
      .prepare(
        `UPDATE f16_api_key_grants
            SET scopes_json = ?,
                generated_artifact_sha256 = ?,
                status = ?,
                expires_at = ?,
                audit_checksum = ?,
                grant_hmac = ?,
                version = ?,
                updated_at = ?
          WHERE tenant_id = ? AND id = ? AND version = ? AND deleted_at IS NULL`,
      )
      .bind(
        nextScopesJson,
        nextArtifactSha256,
        nextStatus,
        nextExpiresAt,
        nextAuditChecksum,
        nextGrantHmac,
        nextVersion,
        now,
        tenantId,
        id,
        input.expectedVersion,
      )
      .run();

    if (updateResult.meta.changes === 0) {
      throw new SdkGrantConflictError(
        `Concurrent modification detected for grant ${id}`,
      );
    }

    await this.appendUsageLedger(tenantId, id, 'grant.update', startedAtMs);

    return {
      ...existing,
      scopes: nextScopes,
      generatedArtifactSha256: nextArtifactSha256,
      status: nextStatus,
      expiresAt: nextExpiresAt,
      auditChecksum: nextAuditChecksum,
      grantHmac: nextGrantHmac,
      version: nextVersion,
      updatedAt: now,
    };
  }

  async deleteGrant(
    tenantId: string,
    actorId: string,
    id: string,
  ): Promise<ApiKeyGrantRecord> {
    const startedAtMs = Date.now();
    const existing = await this.getGrant(tenantId, id);
    if (existing === null) {
      throw new SdkGrantNotFoundError(`API key grant not found: ${id}`);
    }

    const now = new Date().toISOString();
    const nextStatus: GrantStatus = 'revoked';
    const nextVersion = existing.version + 1;
    const scopesJson = JSON.stringify(existing.scopes);

    const nextAuditChecksum = await sha256Hex(
      JSON.stringify({
        action: 'grant.delete',
        actorId,
        tenantId,
        id: existing.id,
        grantName: existing.grantName,
        sdkTarget: existing.sdkTarget,
        contractVersion: existing.contractVersion,
        scopesJson,
        keyPrefix: existing.keyPrefix,
        keyHashSha256: existing.keyHashSha256,
        generatedArtifactSha256: existing.generatedArtifactSha256,
        status: nextStatus,
        expiresAt: existing.expiresAt,
        version: nextVersion,
        deletedAt: now,
      }),
    );

    const nextGrantHmac = await hmacSha256Hex(
      this.signingSecret,
      buildSigningPayload({
        id: existing.id,
        tenantId: existing.tenantId,
        grantName: existing.grantName,
        sdkTarget: existing.sdkTarget,
        contractVersion: existing.contractVersion,
        scopesJson,
        keyPrefix: existing.keyPrefix,
        keyHashSha256: existing.keyHashSha256,
        generatedArtifactSha256: existing.generatedArtifactSha256,
        status: nextStatus,
        expiresAt: existing.expiresAt,
        auditChecksum: nextAuditChecksum,
        version: nextVersion,
      }),
    );

    const deleteResult = await this.db
      .prepare(
        `UPDATE f16_api_key_grants
            SET status = ?,
                audit_checksum = ?,
                grant_hmac = ?,
                version = ?,
                updated_at = ?,
                deleted_at = ?
          WHERE tenant_id = ? AND id = ? AND version = ? AND deleted_at IS NULL`,
      )
      .bind(
        nextStatus,
        nextAuditChecksum,
        nextGrantHmac,
        nextVersion,
        now,
        now,
        tenantId,
        id,
        existing.version,
      )
      .run();

    if (deleteResult.meta.changes === 0) {
      throw new SdkGrantConflictError(
        `Concurrent modification detected while deleting grant ${id}`,
      );
    }

    await this.appendUsageLedger(tenantId, id, 'grant.delete', startedAtMs);

    return {
      ...existing,
      status: nextStatus,
      auditChecksum: nextAuditChecksum,
      grantHmac: nextGrantHmac,
      version: nextVersion,
      updatedAt: now,
      deletedAt: now,
    };
  }
}
