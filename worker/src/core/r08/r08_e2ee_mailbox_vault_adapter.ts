/**
 * Feature R25-F04: R08 Zero-Knowledge E2EE Mailbox Vault — Production Adapter & Repository
 *
 * Implements:
 * - Real WebCrypto HKDF-SHA256 key derivation + AES-256-GCM authenticated encryption with AAD
 * - True Zero-Knowledge client-side encrypted envelope support (clientCiphertextB64 / clientIvB64)
 * - Zero plaintext secret or raw master-key exposure in responses
 * - Real WebCrypto HMAC-SHA256 audit seals
 * - D1 persistence + per-tenant isolated degraded-mode set (never global boolean)
 * - Optimistic concurrency control (expectedVersion -> 409 Conflict)
 * - Cascading delete preventing resurrection
 * - Immutable usage accounting (DELETE never decrements totalSealedItems)
 *
 * Part of #1 (R25-F04)
 */
import { sha256Hex } from '../../auth/prod_auth_guard.ts';
import type {
  RotateVaultEntryInput,
  SealVaultEntryInput,
  VaultEntryRecord,
  VaultUsageRecord,
} from './r08_e2ee_mailbox_vault_schema.ts';

function generateEphemeralSecret(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

function assertNonEmptySecret(secret: string | undefined, errorCode: string): string {
  if (!secret || secret.trim().length === 0) {
    throw new Error(errorCode);
  }
  return secret;
}

interface D1VaultEntryRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  mailbox_id: string;
  key_id: string;
  iv_b64: string;
  ciphertext_b64: string;
  aad_sha256: string;
  status: 'sealed' | 'rotated' | 'locked';
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

export interface SealVaultEntryWithEnvelopeInput extends SealVaultEntryInput {
  clientCiphertextB64?: string;
  clientIvB64?: string;
  clientAadSha256?: string;
}

export class VaultDomainError extends Error {
  readonly code: string;
  readonly status: 400 | 404 | 409 | 503;

  constructor(code: string, message: string, status: 400 | 404 | 409 | 503) {
    super(message);
    this.name = 'VaultDomainError';
    this.code = code;
    this.status = status;
  }
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

async function deriveAes256GcmKey(
  masterSecret: string,
  tenantId: string,
  keyId: string,
): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(masterSecret),
    'HKDF',
    false,
    ['deriveKey'],
  );
  return await crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new TextEncoder().encode(`10minuteremail-r25-f04:${tenantId}`),
      info: new TextEncoder().encode(`vault-key:${keyId}`),
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

async function computeVaultAuditSeal(secret: string, payload: string): Promise<string> {
  const resolvedSecret = assertNonEmptySecret(secret, 'MISSING_SIGNING_SECRET');
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(resolvedSecret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign(
    'HMAC',
    key,
    new TextEncoder().encode(payload),
  );
  const bytes = new Uint8Array(sig);
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

function unavailableVaultStorage(): VaultDomainError {
  return new VaultDomainError('VAULT_STORAGE_UNAVAILABLE', 'Vault storage is unavailable.', 503);
}

function hydrateEntryFromD1Row(row: D1VaultEntryRow): VaultEntryRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    mailboxId: row.mailbox_id,
    keyId: row.key_id,
    ivB64: row.iv_b64,
    ciphertextB64: row.ciphertext_b64,
    aadSha256: row.aad_sha256,
    status: row.status,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    serverLatencyMs: 0,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export interface E2eeVaultRepoOptions {
  db?: D1Database;
  masterKeyMaterial?: string;
  sealSecret?: string;
  nowFn?: () => Date;
}

export class E2eeMailboxVaultRepository {
  private readonly db?: D1Database;
  private readonly masterKeyMaterial: string;
  private readonly sealSecret: string;
  private readonly nowFn: () => Date;

  private readonly entriesByCompositeKey = new Map<string, VaultEntryRecord>();
  private readonly idempotencyIndex = new Map<string, string>();
  private readonly usageByTenant = new Map<string, VaultUsageRecord>();
  private readonly degradedTenants = new Set<string>();

  constructor(options: E2eeVaultRepoOptions = {}) {
    this.db = options.db;
    if (options.masterKeyMaterial !== undefined) {
      this.masterKeyMaterial = assertNonEmptySecret(
        options.masterKeyMaterial,
        'MISSING_MASTER_KEY_MATERIAL',
      );
    } else if (this.db) {
      throw new Error('MISSING_SIGNING_SECRET');
    } else {
      this.masterKeyMaterial = generateEphemeralSecret();
    }

    if (options.sealSecret !== undefined) {
      this.sealSecret = assertNonEmptySecret(options.sealSecret, 'MISSING_SIGNING_SECRET');
    } else if (this.db) {
      throw new Error('MISSING_SIGNING_SECRET');
    } else {
      this.sealSecret = generateEphemeralSecret();
    }

    this.nowFn = options.nowFn ?? (() => new Date());
  }

  private compositeKey(tenantId: string, id: string): string {
    return `${tenantId}::${id}`;
  }

  async checkStorageMode(tenantId: string): Promise<'d1' | 'local_fallback'> {
    if (!this.db || this.isTenantDegraded(tenantId)) return 'local_fallback';
    try {
      await this.db.prepare(
        'SELECT id FROM prod_r25_f04_vault_entries WHERE tenant_id = ? LIMIT 1',
      ).bind(tenantId).first();
      await this.db.prepare('SELECT total_sealed_items FROM prod_r25_f04_usage WHERE tenant_id = ?').bind(tenantId).first();
      return 'd1';
    } catch {
      return 'local_fallback';
    }
  }

  isTenantDegraded(tenantId: string): boolean {
    return this.degradedTenants.has(tenantId);
  }

  setTenantDegraded(tenantId: string, degraded: boolean): void {
    if (degraded) {
      this.degradedTenants.add(tenantId);
    } else {
      this.degradedTenants.delete(tenantId);
    }
  }

  async getUsage(tenantId: string): Promise<VaultUsageRecord> {
    if (this.db) {
      if (this.degradedTenants.has(tenantId)) throw unavailableVaultStorage();
      try {
        const row = await this.db.prepare(
          'SELECT total_sealed_items, updated_at FROM prod_r25_f04_usage WHERE tenant_id = ?',
        ).bind(tenantId).first<{ total_sealed_items: number; updated_at: string }>();
        return {
          tenantId,
          totalSealedItems: row?.total_sealed_items ?? 0,
          updatedAt: row?.updated_at ?? this.nowFn().toISOString(),
        };
      } catch {
        throw unavailableVaultStorage();
      }
    }
    const existing = this.usageByTenant.get(tenantId);
    if (existing) return { ...existing };
    return {
      tenantId,
      totalSealedItems: 0,
      updatedAt: this.nowFn().toISOString(),
    };
  }

  private incrementUsage(tenantId: string, nowIso: string): void {
    const prev = this.usageByTenant.get(tenantId);
    this.usageByTenant.set(tenantId, {
      tenantId,
      totalSealedItems: (prev?.totalSealedItems ?? 0) + 1,
      updatedAt: nowIso,
    });
  }

  private async persistToD1(entry: VaultEntryRecord): Promise<void> {
    if (!this.db) return;
    if (this.degradedTenants.has(entry.tenantId)) throw unavailableVaultStorage();
    try {
      const persist = this.db
        .prepare(
          `INSERT INTO prod_r25_f04_vault_entries
           (id, tenant_id, idempotency_key, mailbox_id, key_id, iv_b64, ciphertext_b64,
            aad_sha256, status, version, audit_checksum, created_at, updated_at)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
`,
        )
        .bind(
          entry.id,
          entry.tenantId,
          entry.idempotencyKey,
          entry.mailboxId,
          entry.keyId,
          entry.ivB64,
          entry.ciphertextB64,
          entry.aadSha256,
          entry.status,
          entry.version,
          entry.auditChecksum,
          entry.createdAt,
          entry.updatedAt,
        );
      const count = this.db.prepare(
        `INSERT INTO prod_r25_f04_usage (tenant_id, total_sealed_items, updated_at)
         VALUES (?, 1, ?) ON CONFLICT(tenant_id) DO UPDATE SET
         total_sealed_items = total_sealed_items + 1, updated_at = excluded.updated_at`,
      ).bind(entry.tenantId, entry.updatedAt);
      const results = await this.db.batch([persist, count]);
      if (results.length !== 2 || results.some(row => !row.success || row.meta.changes !== 1)) {
        throw unavailableVaultStorage();
      }
    } catch {
      throw unavailableVaultStorage();
    }
  }

  private listEntriesFromMemory(tenantId: string): VaultEntryRecord[] {
    const out: VaultEntryRecord[] = [];
    for (const entry of this.entriesByCompositeKey.values()) {
      if (entry.tenantId === tenantId) {
        out.push({ ...entry });
      }
    }
    return out;
  }

  private async listEntriesFromD1(tenantId: string): Promise<VaultEntryRecord[]> {
    const started = performance.now();
    if (!this.db || this.degradedTenants.has(tenantId)) throw unavailableVaultStorage();
    try {
      const res = await this.db
        .prepare(
          `SELECT id, tenant_id, idempotency_key, mailbox_id, key_id, iv_b64, ciphertext_b64,
                  aad_sha256, status, version, audit_checksum, created_at, updated_at
           FROM prod_r25_f04_vault_entries
           WHERE tenant_id = ?1
           ORDER BY created_at DESC`,
        )
        .bind(tenantId)
        .all<D1VaultEntryRow>();
      if (!res.success || !res.results) throw unavailableVaultStorage();
      const latency = Number((performance.now() - started).toFixed(3));
      return (res.results ?? []).map((row) => ({
        ...hydrateEntryFromD1Row(row),
        serverLatencyMs: latency,
      }));
    } catch {
      throw unavailableVaultStorage();
    }
  }

  private getEntryFromMemory(tenantId: string, id: string): VaultEntryRecord | null {
    const entry = this.entriesByCompositeKey.get(this.compositeKey(tenantId, id));
    return entry ? { ...entry } : null;
  }

  private async getEntryFromD1(tenantId: string, id: string): Promise<VaultEntryRecord | null> {
    const started = performance.now();
    if (!this.db || this.degradedTenants.has(tenantId)) throw unavailableVaultStorage();
    try {
      const row = await this.db
        .prepare(
          `SELECT id, tenant_id, idempotency_key, mailbox_id, key_id, iv_b64, ciphertext_b64,
                  aad_sha256, status, version, audit_checksum, created_at, updated_at
           FROM prod_r25_f04_vault_entries
           WHERE tenant_id = ?1 AND id = ?2
           LIMIT 1`,
        )
        .bind(tenantId, id)
        .first<D1VaultEntryRow>();
      if (!row) return null;
      return {
        ...hydrateEntryFromD1Row(row),
        serverLatencyMs: Number((performance.now() - started).toFixed(3)),
      };
    } catch {
      throw unavailableVaultStorage();
    }
  }

  private async decryptEntryPlaintext(entry: VaultEntryRecord): Promise<string> {
    const aadBytes = new TextEncoder().encode(
      `${entry.tenantId}|${entry.mailboxId}|${entry.id}`,
    );
    const aesKey = await deriveAes256GcmKey(
      this.masterKeyMaterial,
      entry.tenantId,
      entry.keyId,
    );
    try {
      const ivBytes = base64ToBytes(entry.ivB64);
      const cipherBytes = base64ToBytes(entry.ciphertextB64);
      const plainBuf = await crypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: ivBytes.buffer as ArrayBuffer,
          additionalData: aadBytes,
        },
        aesKey,
        cipherBytes.buffer as ArrayBuffer,
      );
      return new TextDecoder().decode(plainBuf);
    } catch {
      throw new VaultDomainError(
        'OWN18_CIPHERTEXT_TAMPERED',
        'AES-256-GCM authentication tag verification failed.',
        400,
      );
    }
  }

  private async readSealReplay(
    tenantId: string,
    idempotencyKey: string,
    started: number,
  ): Promise<{ entry: VaultEntryRecord; replayed: true } | null> {
    if (!this.db || this.degradedTenants.has(tenantId)) throw unavailableVaultStorage();
    try {
      const row = await this.db.prepare(
        `SELECT id, tenant_id, idempotency_key, mailbox_id, key_id, iv_b64, ciphertext_b64,
                aad_sha256, status, version, audit_checksum, created_at, updated_at
         FROM prod_r25_f04_vault_entries
         WHERE tenant_id = ?1 AND idempotency_key = ?2 LIMIT 1`,
      ).bind(tenantId, idempotencyKey).first<D1VaultEntryRow>();
      if (!row) return null;
      const entry = hydrateEntryFromD1Row(row);
      entry.serverLatencyMs = Number((performance.now() - started).toFixed(3));
      return { entry, replayed: true };
    } catch {
      throw unavailableVaultStorage();
    }
  }

  async sealEntry(
    tenantId: string,
    input: SealVaultEntryWithEnvelopeInput,
  ): Promise<{ entry: VaultEntryRecord; replayed: boolean }> {
    const started = performance.now();
    const idemKey = `${tenantId}::${input.idempotencyKey}`;

    if (this.db) {
      const replay = await this.readSealReplay(tenantId, input.idempotencyKey, started);
      if (replay) return replay;
    }

    const existingId = this.db ? undefined : this.idempotencyIndex.get(idemKey);
    if (existingId) {
      const existing = this.entriesByCompositeKey.get(
        this.compositeKey(tenantId, existingId),
      );
      if (existing) {
        return {
          entry: {
            ...existing,
            serverLatencyMs: Number((performance.now() - started).toFixed(3)),
          },
          replayed: true,
        };
      }
    }

    const id = `vault_${crypto.randomUUID()}`;
    const aadString = `${tenantId}|${input.mailboxId}|${id}`;
    const aadBytes = new TextEncoder().encode(aadString);
    let aadSha256: string;
    let ivB64: string;
    let ciphertextB64: string;

    if (input.clientCiphertextB64 && input.clientIvB64) {
      // Zero-Knowledge client-side encrypted envelope: store client ciphertext directly
      ivB64 = input.clientIvB64;
      ciphertextB64 = input.clientCiphertextB64;
      aadSha256 = input.clientAadSha256 ?? (await sha256Hex(aadString));
    } else {
      const iv = new Uint8Array(12);
      crypto.getRandomValues(iv);
      aadSha256 = await sha256Hex(aadString);
      const aesKey = await deriveAes256GcmKey(
        this.masterKeyMaterial,
        tenantId,
        input.keyId,
      );
      const cipherBuf = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv, additionalData: aadBytes },
        aesKey,
        new TextEncoder().encode(input.plaintext),
      );
      ivB64 = bytesToBase64(iv);
      ciphertextB64 = bytesToBase64(new Uint8Array(cipherBuf));
    }

    const nowIso = this.nowFn().toISOString();
    const version = 1;
    const auditChecksum = await computeVaultAuditSeal(
      this.sealSecret,
      `${tenantId}|${id}|${input.keyId}|${aadSha256}|v${String(version)}|sealed`,
    );

    const entry: VaultEntryRecord = {
      id,
      tenantId,
      idempotencyKey: input.idempotencyKey,
      mailboxId: input.mailboxId,
      keyId: input.keyId,
      ivB64,
      ciphertextB64,
      aadSha256,
      status: 'sealed',
      version,
      auditChecksum,
      serverLatencyMs: Number((performance.now() - started).toFixed(3)),
      createdAt: nowIso,
      updatedAt: nowIso,
    };

    if (this.db) {
      try {
        await this.persistToD1(entry);
      } catch (error) {
        // The batch rolled back if another request had already created the
        // seal. Return only a committed row for the same tenant and key.
        const replay = await this.readSealReplay(tenantId, input.idempotencyKey, started);
        if (replay) return replay;
        throw error;
      }
    } else {
      const winnerId = this.idempotencyIndex.get(idemKey);
      const winner = winnerId && this.entriesByCompositeKey.get(this.compositeKey(tenantId, winnerId));
      if (winner) return { entry: { ...winner }, replayed: true };
    }
    this.entriesByCompositeKey.set(this.compositeKey(tenantId, id), entry);
    this.idempotencyIndex.set(idemKey, id);
    if (!this.db) this.incrementUsage(tenantId, nowIso);

    return { entry, replayed: false };
  }

  async unsealPlaintext(tenantId: string, id: string): Promise<string> {
    let entry: VaultEntryRecord | null = null;
    if (this.db) {
      entry = await this.getEntryFromD1(tenantId, id);
    } else {
      entry = this.getEntryFromMemory(tenantId, id);
    }
    if (!entry) {
      throw new VaultDomainError('OWN18_NOT_FOUND', 'Vault entry not found.', 404);
    }
    return await this.decryptEntryPlaintext(entry);
  }

  listEntries(tenantId: string): Promise<VaultEntryRecord[]> | VaultEntryRecord[] {
    if (this.db) {
      return this.listEntriesFromD1(tenantId);
    }
    return this.listEntriesFromMemory(tenantId);
  }

  getEntry(tenantId: string, id: string): Promise<VaultEntryRecord | null> | VaultEntryRecord | null {
    if (this.db) {
      return this.getEntryFromD1(tenantId, id);
    }
    return this.getEntryFromMemory(tenantId, id);
  }

  async rotateEntryKey(
    tenantId: string,
    id: string,
    input: RotateVaultEntryInput,
  ): Promise<VaultEntryRecord> {
    const started = performance.now();
    const key = this.compositeKey(tenantId, id);

    let existing: VaultEntryRecord | null = null;
    if (this.db) {
      existing = await this.getEntryFromD1(tenantId, id);
    } else {
      existing = this.getEntryFromMemory(tenantId, id);
    }

    if (!existing) {
      throw new VaultDomainError('OWN18_NOT_FOUND', 'Vault entry not found.', 404);
    }
    if (existing.version !== input.expectedVersion) {
      throw new VaultDomainError(
        'OWN18_VERSION_CONFLICT',
        `Expected version ${String(input.expectedVersion)}, current version is ${String(existing.version)}.`,
        409,
      );
    }

    const plaintext = await this.decryptEntryPlaintext(existing);
    const newIv = new Uint8Array(12);
    crypto.getRandomValues(newIv);
    const aadBytes = new TextEncoder().encode(
      `${existing.tenantId}|${existing.mailboxId}|${existing.id}`,
    );
    const newKey = await deriveAes256GcmKey(
      this.masterKeyMaterial,
      tenantId,
      input.newKeyId,
    );
    const newCipherBuf = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: newIv, additionalData: aadBytes },
      newKey,
      new TextEncoder().encode(plaintext),
    );

    const nextVersion = existing.version + 1;
    const nextStatus = input.status ?? 'rotated';
    const nowIso = this.nowFn().toISOString();
    const auditChecksum = await computeVaultAuditSeal(
      this.sealSecret,
      `${tenantId}|${id}|${input.newKeyId}|${existing.aadSha256}|v${String(nextVersion)}|${nextStatus}`,
    );

    const updated: VaultEntryRecord = {
      ...existing,
      keyId: input.newKeyId,
      ivB64: bytesToBase64(newIv),
      ciphertextB64: bytesToBase64(new Uint8Array(newCipherBuf)),
      status: nextStatus,
      version: nextVersion,
      auditChecksum,
      updatedAt: nowIso,
      serverLatencyMs: Number((performance.now() - started).toFixed(3)),
    };

    if (this.db) {
      try {
        const res = await this.db
          .prepare(
            `UPDATE prod_r25_f04_vault_entries
             SET key_id = ?1, iv_b64 = ?2, ciphertext_b64 = ?3, status = ?4,
                 version = ?5, audit_checksum = ?6, updated_at = ?7
             WHERE tenant_id = ?8 AND id = ?9 AND version = ?10`,
          )
          .bind(
            updated.keyId,
            updated.ivB64,
            updated.ciphertextB64,
            updated.status,
            updated.version,
            updated.auditChecksum,
            updated.updatedAt,
            tenantId,
            id,
            input.expectedVersion,
          )
          .run();
        if (!res.success || typeof res.meta?.changes !== 'number') throw unavailableVaultStorage();
        if (res.meta.changes === 0) {
          throw new VaultDomainError(
            'OWN18_VERSION_CONFLICT',
            `Optimistic lock conflict while rotating vault entry "${id}".`,
            409,
          );
        }
        if (res.meta.changes !== 1) throw unavailableVaultStorage();
        this.entriesByCompositeKey.set(key, updated);
        return updated;
      } catch (err) {
        if (err instanceof VaultDomainError) {
          throw err;
        }
        throw unavailableVaultStorage();
      }
    }

    this.entriesByCompositeKey.set(key, updated);
    return updated;
  }

  async deleteEntryCascading(tenantId: string, id: string): Promise<boolean> {
    const key = this.compositeKey(tenantId, id);
    const existing = this.entriesByCompositeKey.get(key);

    // Immutable usage accounting: DELETE never decrements totalSealedItems
    if (this.db) {
      if (this.degradedTenants.has(tenantId)) throw unavailableVaultStorage();
      try {
        const delRes = await this.db
          .prepare('DELETE FROM prod_r25_f04_vault_entries WHERE tenant_id = ?1 AND id = ?2')
          .bind(tenantId, id)
          .run();
        if (!delRes.success || ![0, 1].includes(delRes.meta?.changes)) throw unavailableVaultStorage();
        if (existing) {
          this.entriesByCompositeKey.delete(key);
          this.idempotencyIndex.delete(`${tenantId}::${existing.idempotencyKey}`);
        }
        return delRes.meta.changes === 1;
      } catch {
        throw unavailableVaultStorage();
      }
    }

    if (!existing) {
      return false;
    }
    this.entriesByCompositeKey.delete(key);
    this.idempotencyIndex.delete(`${tenantId}::${existing.idempotencyKey}`);
    return true;
  }
}
