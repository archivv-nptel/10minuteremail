import type {
  CreateVaultEntryInput,
  CustodianEntry,
  CustodianRole,
  SensitiveVaultRecord,
  SensitivityTier,
  UpdateVaultEntryInput,
  VaultState,
} from './r08_zero_knowledge_e2ee_sensitive_vault_mode_schema.ts';
import {
  evaluateZanzibarVaultAccess,
  validateCreateVaultEntryInput,
  validateUpdateVaultEntryInput,
} from './r08_zero_knowledge_e2ee_sensitive_vault_mode_schema.ts';

export class SensitiveVaultConflictError extends Error {
  readonly statusCode: number;

  constructor(message: string) {
    super(message);
    this.name = 'SensitiveVaultConflictError';
    this.statusCode = 409;
  }
}

export class SensitiveVaultNotFoundError extends Error {
  readonly statusCode: number;

  constructor(message: string) {
    super(message);
    this.name = 'SensitiveVaultNotFoundError';
    this.statusCode = 404;
  }
}

export class SensitiveVaultAccessDeniedError extends Error {
  readonly statusCode: number;

  constructor(message: string) {
    super(message);
    this.name = 'SensitiveVaultAccessDeniedError';
    this.statusCode = 403;
  }
}

export interface UnsealedVaultEntry {
  record: SensitiveVaultRecord;
  plaintextSecret: string;
}

interface VaultLedgerRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  vault_label: string;
  sensitivity_tier: string;
  ciphertext_b64: string;
  iv_b64: string;
  aad_sha256: string;
  custodian_acl_json: string;
  vault_state: string;
  audit_checksum: string;
  entry_hmac: string;
  version: number;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

const ROLE_WEIGHT: Readonly<Record<CustodianRole, number>> = {
  auditor: 1,
  custodian: 2,
  owner: 3,
};

function utf8ToBytes(value: string): Uint8Array<ArrayBuffer> {
  const encoded = new TextEncoder().encode(value);
  const buffer = new ArrayBuffer(encoded.byteLength);
  const view = new Uint8Array(buffer);
  view.set(encoded);
  return view;
}

function bytesToHex(bytes: Uint8Array): string {
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function base64ToBytes(b64: string): Uint8Array<ArrayBuffer> {
  const binary = atob(b64);
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

async function sha256Hex(data: Uint8Array<ArrayBuffer>): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', data);
  return bytesToHex(new Uint8Array(digest));
}

function mergeOwnerIntoCustodians(
  custodians: readonly CustodianEntry[],
  ownerActorId: string,
): CustodianEntry[] {
  const byActor = new Map<string, CustodianRole>();
  for (let i = 0; i < custodians.length; i += 1) {
    const entry = custodians[i];
    const existing = byActor.get(entry.actorId);
    if (!existing || ROLE_WEIGHT[entry.role] > ROLE_WEIGHT[existing]) {
      byActor.set(entry.actorId, entry.role);
    }
  }
  byActor.set(ownerActorId, 'owner');
  return Array.from(byActor.entries())
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([actorId, role]) => ({ actorId, role }));
}

function parseCustodianAcl(json: string): CustodianEntry[] {
  const parsed: unknown = JSON.parse(json);
  if (!Array.isArray(parsed)) {
    return [];
  }
  const result: CustodianEntry[] = [];
  for (let i = 0; i < parsed.length; i += 1) {
    const item: unknown = parsed[i];
    if (
      typeof item === 'object' &&
      item !== null &&
      'actorId' in item &&
      'role' in item &&
      typeof item.actorId === 'string' &&
      (item.role === 'owner' ||
        item.role === 'custodian' ||
        item.role === 'auditor')
    ) {
      result.push({ actorId: item.actorId, role: item.role });
    }
  }
  return result;
}

function buildCanonicalAuditPayload(fields: {
  id: string;
  tenantId: string;
  vaultLabel: string;
  sensitivityTier: SensitivityTier;
  ciphertextB64: string;
  ivB64: string;
  aadSha256: string;
  custodianAclJson: string;
  vaultState: VaultState;
  version: number;
  updatedAt: string;
  deletedAt: string | null;
}): string {
  return JSON.stringify([
    fields.id,
    fields.tenantId,
    fields.vaultLabel,
    fields.sensitivityTier,
    fields.ciphertextB64,
    fields.ivB64,
    fields.aadSha256,
    fields.custodianAclJson,
    fields.vaultState,
    fields.version,
    fields.updatedAt,
    fields.deletedAt,
  ]);
}

function mapRowToRecord(row: VaultLedgerRow): SensitiveVaultRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    vaultLabel: row.vault_label,
    sensitivityTier: row.sensitivity_tier as SensitivityTier,
    ciphertextB64: row.ciphertext_b64,
    ivB64: row.iv_b64,
    aadSha256: row.aad_sha256,
    custodians: parseCustodianAcl(row.custodian_acl_json),
    vaultState: row.vault_state as VaultState,
    auditChecksum: row.audit_checksum,
    entryHmac: row.entry_hmac,
    version: row.version,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

function requireNonEmptyString(value: string, fieldName: string): string {
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    throw new Error(`${fieldName} must be a non-empty string`);
  }
  return trimmed;
}

export class SensitiveVaultRepository {
  private readonly db: D1Database;
  private readonly masterSecret: string;
  private aesKeyPromise: Promise<CryptoKey> | null;
  private hmacKeyPromise: Promise<CryptoKey> | null;

  constructor(db: D1Database, masterSecret: string) {
    if (typeof masterSecret !== 'string' || masterSecret.trim().length === 0) {
      throw new Error('masterSecret must be a non-empty string');
    }
    this.db = db;
    this.masterSecret = masterSecret;
    this.aesKeyPromise = null;
    this.hmacKeyPromise = null;
  }

  private getAesKey(): Promise<CryptoKey> {
    if (this.aesKeyPromise === null) {
      this.aesKeyPromise = (async () => {
        const keyMaterial = await crypto.subtle.digest(
          'SHA-256',
          utf8ToBytes(this.masterSecret),
        );
        return crypto.subtle.importKey(
          'raw',
          keyMaterial,
          { name: 'AES-GCM' },
          false,
          ['encrypt', 'decrypt'],
        );
      })();
    }
    return this.aesKeyPromise;
  }

  private getHmacKey(): Promise<CryptoKey> {
    if (this.hmacKeyPromise === null) {
      this.hmacKeyPromise = (async () => {
        const keyMaterial = await crypto.subtle.digest(
          'SHA-256',
          utf8ToBytes(`hmac:${this.masterSecret}`),
        );
        return crypto.subtle.importKey(
          'raw',
          keyMaterial,
          { name: 'HMAC', hash: 'SHA-256' },
          false,
          ['sign', 'verify'],
        );
      })();
    }
    return this.hmacKeyPromise;
  }

  private async computeEntryHmac(payload: string): Promise<string> {
    const hmacKey = await this.getHmacKey();
    const signature = await crypto.subtle.sign(
      'HMAC',
      hmacKey,
      utf8ToBytes(payload),
    );
    return bytesToHex(new Uint8Array(signature));
  }

  private async requireStoredIntegrity(row: VaultLedgerRow): Promise<void> {
    // Authenticate the original serialized ACL and state before trusting them.
    const data = utf8ToBytes(buildCanonicalAuditPayload({
      id: row.id,
      tenantId: row.tenant_id,
      vaultLabel: row.vault_label,
      sensitivityTier: row.sensitivity_tier as SensitivityTier,
      ciphertextB64: row.ciphertext_b64,
      ivB64: row.iv_b64,
      aadSha256: row.aad_sha256,
      custodianAclJson: row.custodian_acl_json,
      vaultState: row.vault_state as VaultState,
      version: row.version,
      updatedAt: row.updated_at,
      deletedAt: row.deleted_at,
    }));
    if (!/^[0-9a-f]{64}$/.test(row.entry_hmac)) {
      throw new SensitiveVaultAccessDeniedError('Vault record integrity verification failed');
    }
    const signature = new Uint8Array(new ArrayBuffer(32));
    for (let j = 0; j < signature.length; j += 1) {
      signature[j] = Number.parseInt(row.entry_hmac.slice(j * 2, j * 2 + 2), 16);
    }
    if (!(await crypto.subtle.verify('HMAC', await this.getHmacKey(), signature, data))) {
      throw new SensitiveVaultAccessDeniedError('Vault record integrity verification failed');
    }
  }

  private async recordUsage(
    tenantId: string,
    vaultId: string | null,
    action: string,
    startMs: number,
  ): Promise<void> {
    const latencyMs = Math.max(0, Date.now() - startMs);
    const createdAt = new Date().toISOString();
    await this.db
      .prepare(
        `INSERT INTO f18_vault_usage_ledger (id, tenant_id, vault_id, action, latency_ms, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        crypto.randomUUID(),
        tenantId,
        vaultId,
        action,
        latencyMs,
        createdAt,
      )
      .run();
  }

  async sealEntry(
    tenantId: string,
    actorId: string,
    input: CreateVaultEntryInput,
    idempotencyKey?: string,
  ): Promise<SensitiveVaultRecord> {
    const startMs = Date.now();
    const normalizedTenantId = requireNonEmptyString(tenantId, 'tenantId');
    const normalizedActorId = requireNonEmptyString(actorId, 'actorId');

    const validation = validateCreateVaultEntryInput(input);
    if (!validation.ok) {
      throw new Error(`Invalid vault entry input: ${validation.errors.join('; ')}`);
    }

    const normalizedIdempotencyKey =
      idempotencyKey !== undefined && idempotencyKey.trim().length > 0
        ? idempotencyKey.trim()
        : null;

    if (normalizedIdempotencyKey !== null) {
      const existing = await this.db
        .prepare(
          `SELECT * FROM f18_security_audit_ledger
           WHERE tenant_id = ? AND idempotency_key = ?
           LIMIT 1`,
        )
        .bind(normalizedTenantId, normalizedIdempotencyKey)
        .first<VaultLedgerRow>();

      if (existing) {
        await this.requireStoredIntegrity(existing);
        const record = mapRowToRecord(existing);
        if (record.deletedAt !== null || record.vaultState !== 'sealed' ||
            !evaluateZanzibarVaultAccess(record.custodians, normalizedActorId, 'decrypt')) {
          throw new SensitiveVaultAccessDeniedError('Existing vault entry cannot be replayed');
        }
        await this.recordUsage(
          normalizedTenantId,
          record.id,
          'seal_replay',
          startMs,
        );
        return record;
      }
    }

    const validated = validation.value;
    const sensitivityTier: SensitivityTier =
      validated.sensitivityTier ?? 'restricted';
    const custodians = mergeOwnerIntoCustodians(
      validated.custodians ?? [],
      normalizedActorId,
    );
    const custodianAclJson = JSON.stringify(custodians);

    const aadText = `${normalizedTenantId}:${validated.vaultLabel}`;
    const aadBytes = utf8ToBytes(aadText);
    const aadSha256 = await sha256Hex(aadBytes);

    const iv = crypto.getRandomValues(new Uint8Array(new ArrayBuffer(12)));
    const aesKey = await this.getAesKey();
    const ciphertextBuf = await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv,
        additionalData: aadBytes,
      },
      aesKey,
      utf8ToBytes(validated.plaintextSecret),
    );

    const ciphertextB64 = bytesToBase64(new Uint8Array(ciphertextBuf));
    const ivB64 = bytesToBase64(iv);

    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    const vaultState: VaultState = 'sealed';
    const version = 1;

    const canonicalPayload = buildCanonicalAuditPayload({
      id,
      tenantId: normalizedTenantId,
      vaultLabel: validated.vaultLabel,
      sensitivityTier,
      ciphertextB64,
      ivB64,
      aadSha256,
      custodianAclJson,
      vaultState,
      version,
      updatedAt: now,
      deletedAt: null,
    });
    const auditChecksum = await sha256Hex(utf8ToBytes(canonicalPayload));
    const entryHmac = await this.computeEntryHmac(canonicalPayload);

    await this.db
      .prepare(
        `INSERT INTO f18_security_audit_ledger (
          id, tenant_id, idempotency_key, vault_label, sensitivity_tier,
          ciphertext_b64, iv_b64, aad_sha256, custodian_acl_json,
          vault_state, audit_checksum, entry_hmac, version,
          created_at, updated_at, deleted_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        normalizedTenantId,
        normalizedIdempotencyKey,
        validated.vaultLabel,
        sensitivityTier,
        ciphertextB64,
        ivB64,
        aadSha256,
        custodianAclJson,
        vaultState,
        auditChecksum,
        entryHmac,
        version,
        now,
        now,
        null,
      )
      .run();

    await this.recordUsage(normalizedTenantId, id, 'seal', startMs);

    return {
      id,
      tenantId: normalizedTenantId,
      idempotencyKey: normalizedIdempotencyKey,
      vaultLabel: validated.vaultLabel,
      sensitivityTier,
      ciphertextB64,
      ivB64,
      aadSha256,
      custodians,
      vaultState,
      auditChecksum,
      entryHmac,
      version,
      createdAt: now,
      updatedAt: now,
      deletedAt: null,
    };
  }

  async unsealEntry(
    tenantId: string,
    actorId: string,
    id: string,
  ): Promise<UnsealedVaultEntry> {
    const startMs = Date.now();
    const normalizedTenantId = requireNonEmptyString(tenantId, 'tenantId');
    const normalizedActorId = requireNonEmptyString(actorId, 'actorId');
    const normalizedId = requireNonEmptyString(id, 'id');

    const row = await this.db
      .prepare(
        `SELECT * FROM f18_security_audit_ledger
         WHERE id = ? AND tenant_id = ? AND deleted_at IS NULL
         LIMIT 1`,
      )
      .bind(normalizedId, normalizedTenantId)
      .first<VaultLedgerRow>();

    if (!row) {
      throw new SensitiveVaultNotFoundError(
        `Vault entry "${normalizedId}" not found`,
      );
    }

    await this.requireStoredIntegrity(row);
    const record = mapRowToRecord(row);

    if (
      !evaluateZanzibarVaultAccess(
        record.custodians,
        normalizedActorId,
        'decrypt',
      )
    ) {
      await this.recordUsage(
        normalizedTenantId,
        record.id,
        'unseal_denied',
        startMs,
      );
      throw new SensitiveVaultAccessDeniedError(
        `Actor "${normalizedActorId}" is not authorized to decrypt vault entry "${normalizedId}"`,
      );
    }

    if (record.vaultState !== 'sealed') {
      await this.recordUsage(
        normalizedTenantId,
        record.id,
        'unseal_denied',
        startMs,
      );
      throw new SensitiveVaultAccessDeniedError(
        `Vault entry "${normalizedId}" is not available for unsealing`,
      );
    }

    const aadText = `${record.tenantId}:${record.vaultLabel}`;
    const aadBytes = utf8ToBytes(aadText);
    const expectedAadSha256 = await sha256Hex(aadBytes);
    if (expectedAadSha256 !== record.aadSha256) {
      throw new Error('Vault AAD integrity verification failed');
    }

    const iv = base64ToBytes(record.ivB64);
    const ciphertext = base64ToBytes(record.ciphertextB64);
    const aesKey = await this.getAesKey();

    const plaintextBuf = await crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv,
        additionalData: aadBytes,
      },
      aesKey,
      ciphertext,
    );

    const plaintextSecret = new TextDecoder().decode(plaintextBuf);
    await this.recordUsage(normalizedTenantId, record.id, 'unseal', startMs);

    return { record, plaintextSecret };
  }

  async listEntries(
    tenantId: string,
    limit = 50,
  ): Promise<SensitiveVaultRecord[]> {
    const normalizedTenantId = requireNonEmptyString(tenantId, 'tenantId');
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 200);

    const response = await this.db
      .prepare(
        `SELECT * FROM f18_security_audit_ledger
         WHERE tenant_id = ? AND deleted_at IS NULL
         ORDER BY created_at DESC
         LIMIT ?`,
      )
      .bind(normalizedTenantId, safeLimit)
      .all<VaultLedgerRow>();

    return (response.results ?? []).map(mapRowToRecord);
  }

  async getEntry(
    tenantId: string,
    id: string,
  ): Promise<SensitiveVaultRecord | null> {
    const normalizedTenantId = requireNonEmptyString(tenantId, 'tenantId');
    const normalizedId = requireNonEmptyString(id, 'id');

    const row = await this.db
      .prepare(
        `SELECT * FROM f18_security_audit_ledger
         WHERE id = ? AND tenant_id = ? AND deleted_at IS NULL
         LIMIT 1`,
      )
      .bind(normalizedId, normalizedTenantId)
      .first<VaultLedgerRow>();

    return row ? mapRowToRecord(row) : null;
  }

  async updateEntry(
    tenantId: string,
    actorId: string,
    id: string,
    input: UpdateVaultEntryInput,
  ): Promise<SensitiveVaultRecord> {
    const startMs = Date.now();
    const normalizedTenantId = requireNonEmptyString(tenantId, 'tenantId');
    const normalizedActorId = requireNonEmptyString(actorId, 'actorId');
    const normalizedId = requireNonEmptyString(id, 'id');

    const validation = validateUpdateVaultEntryInput(input);
    if (!validation.ok) {
      throw new Error(
        `Invalid vault update input: ${validation.errors.join('; ')}`,
      );
    }

    const row = await this.db
      .prepare(
        `SELECT * FROM f18_security_audit_ledger
         WHERE id = ? AND tenant_id = ? AND deleted_at IS NULL
         LIMIT 1`,
      )
      .bind(normalizedId, normalizedTenantId)
      .first<VaultLedgerRow>();

    if (!row) {
      throw new SensitiveVaultNotFoundError(
        `Vault entry "${normalizedId}" not found`,
      );
    }

    await this.requireStoredIntegrity(row);
    const existing = mapRowToRecord(row);

    if (
      !evaluateZanzibarVaultAccess(
        existing.custodians,
        normalizedActorId,
        'admin',
      )
    ) {
      await this.recordUsage(
        normalizedTenantId,
        existing.id,
        'update_denied',
        startMs,
      );
      throw new SensitiveVaultAccessDeniedError(
        `Actor "${normalizedActorId}" is not authorized to administer vault entry "${normalizedId}"`,
      );
    }

    const validated = validation.value;
    if (existing.version !== validated.expectedVersion) {
      throw new SensitiveVaultConflictError(
        `Version conflict for vault entry "${normalizedId}": expected ${validated.expectedVersion}, found ${existing.version}`,
      );
    }

    if (existing.vaultState === 'shredded') {
      throw new SensitiveVaultAccessDeniedError('A retired vault entry cannot be edited');
    }
    const nextVaultState: VaultState =
      validated.vaultState ?? existing.vaultState;
    const nextCustodians: CustodianEntry[] =
      validated.custodians !== undefined
        ? validated.custodians
        : existing.custodians;
    const nextCustodianAclJson = JSON.stringify(nextCustodians);
    const nextVersion = existing.version + 1;
    const now = new Date().toISOString();

    const canonicalPayload = buildCanonicalAuditPayload({
      id: existing.id,
      tenantId: existing.tenantId,
      vaultLabel: existing.vaultLabel,
      sensitivityTier: existing.sensitivityTier,
      ciphertextB64: existing.ciphertextB64,
      ivB64: existing.ivB64,
      aadSha256: existing.aadSha256,
      custodianAclJson: nextCustodianAclJson,
      vaultState: nextVaultState,
      version: nextVersion,
      updatedAt: now,
      deletedAt: null,
    });
    const auditChecksum = await sha256Hex(utf8ToBytes(canonicalPayload));
    const entryHmac = await this.computeEntryHmac(canonicalPayload);

    const result = await this.db
      .prepare(
        `UPDATE f18_security_audit_ledger
         SET vault_state = ?,
             custodian_acl_json = ?,
             audit_checksum = ?,
             entry_hmac = ?,
             version = ?,
             updated_at = ?
         WHERE id = ? AND tenant_id = ? AND version = ? AND deleted_at IS NULL`,
      )
      .bind(
        nextVaultState,
        nextCustodianAclJson,
        auditChecksum,
        entryHmac,
        nextVersion,
        now,
        existing.id,
        normalizedTenantId,
        validated.expectedVersion,
      )
      .run();

    if ((result.meta?.changes ?? 0) === 0) {
      throw new SensitiveVaultConflictError(
        `Concurrent modification detected for vault entry "${normalizedId}"`,
      );
    }

    await this.recordUsage(normalizedTenantId, existing.id, 'update', startMs);

    return {
      ...existing,
      custodians: nextCustodians,
      vaultState: nextVaultState,
      auditChecksum,
      entryHmac,
      version: nextVersion,
      updatedAt: now,
    };
  }

  async deleteEntry(
    tenantId: string,
    actorId: string,
    id: string,
  ): Promise<SensitiveVaultRecord> {
    const startMs = Date.now();
    const normalizedTenantId = requireNonEmptyString(tenantId, 'tenantId');
    const normalizedActorId = requireNonEmptyString(actorId, 'actorId');
    const normalizedId = requireNonEmptyString(id, 'id');

    const row = await this.db
      .prepare(
        `SELECT * FROM f18_security_audit_ledger
         WHERE id = ? AND tenant_id = ? AND deleted_at IS NULL
         LIMIT 1`,
      )
      .bind(normalizedId, normalizedTenantId)
      .first<VaultLedgerRow>();

    if (!row) {
      throw new SensitiveVaultNotFoundError(
        `Vault entry "${normalizedId}" not found`,
      );
    }

    await this.requireStoredIntegrity(row);
    const existing = mapRowToRecord(row);

    if (
      !evaluateZanzibarVaultAccess(
        existing.custodians,
        normalizedActorId,
        'admin',
      )
    ) {
      await this.recordUsage(
        normalizedTenantId,
        existing.id,
        'delete_denied',
        startMs,
      );
      throw new SensitiveVaultAccessDeniedError(
        `Actor "${normalizedActorId}" is not authorized to delete vault entry "${normalizedId}"`,
      );
    }

    const now = new Date().toISOString();
    const nextVersion = existing.version + 1;
    const nextVaultState: VaultState = 'shredded';
    const custodianAclJson = JSON.stringify(existing.custodians);

    const canonicalPayload = buildCanonicalAuditPayload({
      id: existing.id,
      tenantId: existing.tenantId,
      vaultLabel: existing.vaultLabel,
      sensitivityTier: existing.sensitivityTier,
      ciphertextB64: existing.ciphertextB64,
      ivB64: existing.ivB64,
      aadSha256: existing.aadSha256,
      custodianAclJson,
      vaultState: nextVaultState,
      version: nextVersion,
      updatedAt: now,
      deletedAt: now,
    });
    const auditChecksum = await sha256Hex(utf8ToBytes(canonicalPayload));
    const entryHmac = await this.computeEntryHmac(canonicalPayload);

    const result = await this.db
      .prepare(
        `UPDATE f18_security_audit_ledger
         SET vault_state = ?,
             audit_checksum = ?,
             entry_hmac = ?,
             version = ?,
             updated_at = ?,
             deleted_at = ?
         WHERE id = ? AND tenant_id = ? AND version = ? AND deleted_at IS NULL`,
      )
      .bind(
        nextVaultState,
        auditChecksum,
        entryHmac,
        nextVersion,
        now,
        now,
        existing.id,
        normalizedTenantId,
        existing.version,
      )
      .run();

    if ((result.meta?.changes ?? 0) === 0) {
      throw new SensitiveVaultConflictError(
        `Concurrent modification detected while deleting vault entry "${normalizedId}"`,
      );
    }

    await this.recordUsage(normalizedTenantId, existing.id, 'delete', startMs);

    return {
      ...existing,
      vaultState: nextVaultState,
      auditChecksum,
      entryHmac,
      version: nextVersion,
      updatedAt: now,
      deletedAt: now,
    };
  }
}
