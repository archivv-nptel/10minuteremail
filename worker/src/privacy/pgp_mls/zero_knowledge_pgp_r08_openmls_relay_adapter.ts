import type {
  CreatePgpMlsRelayInput,
  EncryptIngressResult,
  PgpMlsRelayRecord,
  PgpMlsRelayStatus,
  PgpMlsUsageSummary,
  RelayCryptoProtocol,
  UpdatePgpMlsRelayInput,
} from './zero_knowledge_pgp_r08_openmls_relay_schema.ts';

export class PgpMlsRelayNotFoundError extends Error {
  constructor(id: string) {
    super(`PGP/OpenMLS relay not found: ${id}`);
    this.name = 'PgpMlsRelayNotFoundError';
  }
}

export class PgpMlsRelayConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PgpMlsRelayConflictError';
  }
}

interface PgpMlsRelayRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  mailbox_address: string;
  protocol: string;
  public_key_armored: string | null;
  public_key_fingerprint: string | null;
  strict_bounce_on_missing_key: number;
  mls_group_epoch: number;
  last_encrypted_iv_b64: string | null;
  last_encrypted_ciphertext_b64: string | null;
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

function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

async function encryptIngressEnvelopeAesGcm(
  publicKeyMaterial: string,
  aad: string,
  plaintext: string,
): Promise<{ ivB64: string; ciphertextB64: string }> {
  const keyHash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(publicKeyMaterial));
  const aesKey = await crypto.subtle.importKey('raw', keyHash, { name: 'AES-GCM' }, false, ['encrypt']);
  const iv = new Uint8Array(12);
  crypto.getRandomValues(iv);
  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: new TextEncoder().encode(aad) },
    aesKey,
    new TextEncoder().encode(plaintext),
  );
  return {
    ivB64: bytesToBase64(iv),
    ciphertextB64: bytesToBase64(new Uint8Array(encrypted)),
  };
}

function rowToRecord(row: PgpMlsRelayRow): PgpMlsRelayRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    mailboxAddress: row.mailbox_address,
    protocol: row.protocol as RelayCryptoProtocol,
    publicKeyArmored: row.public_key_armored,
    publicKeyFingerprint: row.public_key_fingerprint,
    strictBounceOnMissingKey: Boolean(row.strict_bounce_on_missing_key),
    mlsGroupEpoch: Number(row.mls_group_epoch),
    lastEncryptedIvB64: row.last_encrypted_iv_b64,
    lastEncryptedCiphertextB64: row.last_encrypted_ciphertext_b64,
    status: row.status as PgpMlsRelayStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class PgpMlsRelayRepository {
  private readonly db: D1Database;
  private readonly now: () => number;

  constructor(db: D1Database, now: () => number = () => Date.now()) {
    this.db = db;
    this.now = now;
  }

  async create(
    tenantId: string,
    input: CreatePgpMlsRelayInput,
  ): Promise<{ record: PgpMlsRelayRecord; replayed: boolean }> {
    const existing = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f50_pgp_mls_relays
          WHERE tenant_id = ?1 AND idempotency_key = ?2`,
      )
      .bind(tenantId, input.idempotencyKey)
      .first<PgpMlsRelayRow>();
    if (existing) {
      return { record: rowToRecord(existing), replayed: true };
    }

    const id = `mls_${crypto.randomUUID()}`;
    const ts = new Date(this.now()).toISOString();
    const protocol: RelayCryptoProtocol = input.protocol ?? 'openmls';
    const pubKey = input.publicKeyArmored ?? null;
    const fingerprint = pubKey ? (await sha256Hex(pubKey)).slice(0, 40).toUpperCase() : null;
    const strictBounce = input.strictBounceOnMissingKey === undefined ? 1 : input.strictBounceOnMissingKey ? 1 : 0;
    const status: PgpMlsRelayStatus = pubKey ? 'active' : 'key_missing';
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${input.idempotencyKey}|${input.mailboxAddress}|${protocol}|${fingerprint ?? 'none'}|${status}|1`,
    );

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f50_pgp_mls_relays
           (id, tenant_id, idempotency_key, mailbox_address, protocol, public_key_armored,
            public_key_fingerprint, strict_bounce_on_missing_key, mls_group_epoch,
            last_encrypted_iv_b64, last_encrypted_ciphertext_b64, status, version,
            audit_checksum, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 1, NULL, NULL, ?9, 1, ?10, ?11, ?11)`,
      )
      .bind(
        id,
        tenantId,
        input.idempotencyKey,
        input.mailboxAddress,
        protocol,
        pubKey,
        fingerprint,
        strictBounce,
        status,
        checksum,
        ts,
      )
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f50_usage (tenant_id, total_relays_configured, total_messages_encrypted, total_strict_bounces, updated_at)
         VALUES (?1, 1, 0, 0, ?2)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_relays_configured = total_relays_configured + 1,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, ts)
      .run();

    return { record: await this.getById(tenantId, id), replayed: false };
  }

  async list(tenantId: string, limit = 50): Promise<PgpMlsRelayRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 200);
    const res = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f50_pgp_mls_relays
          WHERE tenant_id = ?1
          ORDER BY updated_at DESC
          LIMIT ?2`,
      )
      .bind(tenantId, safeLimit)
      .all<PgpMlsRelayRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<PgpMlsRelayRecord> {
    const row = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f50_pgp_mls_relays
          WHERE tenant_id = ?1 AND id = ?2`,
      )
      .bind(tenantId, id)
      .first<PgpMlsRelayRow>();
    if (!row) throw new PgpMlsRelayNotFoundError(id);
    return rowToRecord(row);
  }

  async update(tenantId: string, id: string, input: UpdatePgpMlsRelayInput): Promise<PgpMlsRelayRecord> {
    const existing = await this.getById(tenantId, id);
    if (existing.version !== input.expectedVersion) {
      throw new PgpMlsRelayConflictError(
        `Version conflict for PGP/MLS relay ${id}: expected ${input.expectedVersion}, actual ${existing.version}`,
      );
    }

    const nextProtocol = input.protocol ?? existing.protocol;
    const nextPubKey = input.publicKeyArmored !== undefined ? input.publicKeyArmored : existing.publicKeyArmored;
    const nextFingerprint = nextPubKey ? (await sha256Hex(nextPubKey)).slice(0, 40).toUpperCase() : null;
    const nextStrict =
      input.strictBounceOnMissingKey !== undefined ? input.strictBounceOnMissingKey : existing.strictBounceOnMissingKey;
    const nextEpoch = input.mlsGroupEpoch ?? existing.mlsGroupEpoch;
    const nextStatus = input.status ?? (nextPubKey ? 'active' : 'key_missing');
    const nextVersion = existing.version + 1;
    const ts = new Date(this.now()).toISOString();
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${existing.mailboxAddress}|${nextProtocol}|${nextFingerprint ?? 'none'}|${nextStatus}|${nextVersion}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f50_pgp_mls_relays
            SET protocol = ?1,
                public_key_armored = ?2,
                public_key_fingerprint = ?3,
                strict_bounce_on_missing_key = ?4,
                mls_group_epoch = ?5,
                status = ?6,
                version = ?7,
                audit_checksum = ?8,
                updated_at = ?9
          WHERE tenant_id = ?10 AND id = ?11 AND version = ?12`,
      )
      .bind(
        nextProtocol,
        nextPubKey,
        nextFingerprint,
        nextStrict ? 1 : 0,
        nextEpoch,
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
      throw new PgpMlsRelayConflictError(`Concurrent modification detected for PGP/MLS relay ${id}.`);
    }
    return this.getById(tenantId, id);
  }

  async encryptOnIngress(
    tenantId: string,
    id: string,
    plaintextBody: string,
  ): Promise<EncryptIngressResult> {
    const start = this.now();
    const existing = await this.getById(tenantId, id);
    const ts = new Date(this.now()).toISOString();

    if (!existing.publicKeyArmored) {
      if (existing.strictBounceOnMissingKey) {
        const nextVersion = existing.version + 1;
        const checksum = await sha256Hex(
          `${tenantId}|${id}|${existing.idempotencyKey}|${existing.mailboxAddress}|bounced|${nextVersion}`,
        );
        await this.db
          .prepare(
            `UPDATE prod_r25_f50_pgp_mls_relays
                SET status = 'bounced', version = ?1, audit_checksum = ?2, updated_at = ?3
              WHERE tenant_id = ?4 AND id = ?5`,
          )
          .bind(nextVersion, checksum, ts, tenantId, id)
          .run();

        await this.db
          .prepare(
            `INSERT INTO prod_r25_f50_usage (tenant_id, total_relays_configured, total_messages_encrypted, total_strict_bounces, updated_at)
             VALUES (?1, 0, 0, 1, ?2)
             ON CONFLICT(tenant_id) DO UPDATE SET
               total_strict_bounces = total_strict_bounces + 1,
               updated_at = excluded.updated_at`,
          )
          .bind(tenantId, ts)
          .run();

        return {
          bounced: true,
          reason: 'STRICT_BOUNCE_MISSING_PUBLIC_KEY',
          latencyMs: Math.max(0, this.now() - start),
          record: await this.getById(tenantId, id),
        };
      }
      return {
        bounced: false,
        reason: 'NO_PUBLIC_KEY_PASSTHROUGH_DISABLED',
        latencyMs: Math.max(0, this.now() - start),
        record: existing,
      };
    }

    const aad = `${tenantId}:${existing.mailboxAddress}:epoch:${existing.mlsGroupEpoch}`;
    const sealed = await encryptIngressEnvelopeAesGcm(existing.publicKeyArmored, aad, plaintextBody);
    const nextEpoch = existing.mlsGroupEpoch + 1;
    const nextVersion = existing.version + 1;
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${existing.mailboxAddress}|encrypted|${nextEpoch}|${nextVersion}`,
    );

    await this.db
      .prepare(
        `UPDATE prod_r25_f50_pgp_mls_relays
            SET mls_group_epoch = ?1,
                last_encrypted_iv_b64 = ?2,
                last_encrypted_ciphertext_b64 = ?3,
                status = 'active',
                version = ?4,
                audit_checksum = ?5,
                updated_at = ?6
          WHERE tenant_id = ?7 AND id = ?8`,
      )
      .bind(nextEpoch, sealed.ivB64, sealed.ciphertextB64, nextVersion, checksum, ts, tenantId, id)
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f50_usage (tenant_id, total_relays_configured, total_messages_encrypted, total_strict_bounces, updated_at)
         VALUES (?1, 0, 1, 0, ?2)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_messages_encrypted = total_messages_encrypted + 1,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, ts)
      .run();

    return {
      bounced: false,
      ivB64: sealed.ivB64,
      ciphertextB64: sealed.ciphertextB64,
      latencyMs: Math.max(0, this.now() - start),
      record: await this.getById(tenantId, id),
    };
  }

  async delete(tenantId: string, id: string): Promise<void> {
    const res = await this.db
      .prepare(`DELETE FROM prod_r25_f50_pgp_mls_relays WHERE tenant_id = ?1 AND id = ?2`)
      .bind(tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new PgpMlsRelayNotFoundError(id);
    }
  }

  async getUsage(tenantId: string): Promise<PgpMlsUsageSummary> {
    const row = await this.db
      .prepare(
        `SELECT tenant_id, total_relays_configured, total_messages_encrypted, total_strict_bounces, updated_at
           FROM prod_r25_f50_usage
          WHERE tenant_id = ?1`,
      )
      .bind(tenantId)
      .first<{
        tenant_id: string;
        total_relays_configured: number;
        total_messages_encrypted: number;
        total_strict_bounces: number;
        updated_at: string;
      }>();
    return {
      tenantId,
      totalRelaysConfigured: Number(row?.total_relays_configured ?? 0),
      totalMessagesEncrypted: Number(row?.total_messages_encrypted ?? 0),
      totalStrictBounces: Number(row?.total_strict_bounces ?? 0),
      updatedAt: row?.updated_at ?? null,
    };
  }
}
