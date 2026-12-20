import type {
  CreateDkimRotationInput,
  DkimAlgorithm,
  DkimRotationRecord,
  DkimRotationStatus,
  DkimRotationUsageSummary,
  UpdateDkimRotationInput,
} from './automated_dkim_key_rotation_orchestrator_schema.ts';
import { isValidDkimSelector } from './automated_dkim_key_rotation_orchestrator_schema.ts';

export class DkimRotationNotFoundError extends Error {
  constructor(id: string) {
    super(`DKIM rotation record not found: ${id}`);
    this.name = 'DkimRotationNotFoundError';
  }
}

export class DkimRotationConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DkimRotationConflictError';
  }
}

interface DkimRotationRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  domain: string;
  active_selector: string;
  next_selector: string | null;
  algorithm: string;
  public_key_fingerprint: string;
  dns_txt_record: string;
  rotation_interval_days: number;
  overlap_hours: number;
  dual_sign_until: string | null;
  status: string;
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

async function sha256Hex(payload: string): Promise<string> {
  const bytes = new TextEncoder().encode(payload);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return bytesToHex(new Uint8Array(digest));
}

async function hmacSha256(secret: string, payload: string): Promise<Uint8Array> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(payload));
  return new Uint8Array(sig);
}

async function deriveDkimKeyMaterial(
  kmsSecret: string,
  tenantId: string,
  domain: string,
  selector: string,
  algorithm: DkimAlgorithm,
): Promise<{ publicKeyFingerprint: string; dnsTxtRecord: string }> {
  const material = await hmacSha256(kmsSecret, `dkim|${tenantId}|${domain}|${selector}|${algorithm}`);
  const publicKeyFingerprint = bytesToHex(material);
  const b64Key = bytesToBase64(material);
  const keyType = algorithm === 'rsa_2048' ? 'rsa' : 'ed25519';
  const dnsTxtRecord = `v=DKIM1; k=${keyType}; p=${b64Key}`;
  return { publicKeyFingerprint, dnsTxtRecord };
}

function rowToRecord(row: DkimRotationRow): DkimRotationRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    domain: row.domain,
    activeSelector: row.active_selector,
    nextSelector: row.next_selector,
    algorithm: row.algorithm as DkimAlgorithm,
    publicKeyFingerprint: row.public_key_fingerprint,
    dnsTxtRecord: row.dns_txt_record,
    rotationIntervalDays: Number(row.rotation_interval_days),
    overlapHours: Number(row.overlap_hours),
    dualSignUntil: row.dual_sign_until,
    status: row.status as DkimRotationStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class DkimRotationRepository {
  private readonly db: D1Database;
  private readonly kmsSecret: string;
  private readonly now: () => number;

  constructor(db: D1Database, kmsSecret: string, now: () => number = () => Date.now()) {
    if (typeof kmsSecret !== 'string' || kmsSecret.trim().length === 0) {
      throw new Error('DkimRotationRepository requires a non-empty kmsSecret.');
    }
    this.db = db;
    this.kmsSecret = kmsSecret;
    this.now = now;
  }

  async create(
    tenantId: string,
    input: CreateDkimRotationInput,
  ): Promise<{ record: DkimRotationRecord; replayed: boolean }> {
    const existing = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f48_dkim_rotations
          WHERE tenant_id = ?1 AND idempotency_key = ?2`,
      )
      .bind(tenantId, input.idempotencyKey)
      .first<DkimRotationRow>();
    if (existing) {
      return { record: rowToRecord(existing), replayed: true };
    }

    const id = `dkim_${crypto.randomUUID()}`;
    const ts = new Date(this.now()).toISOString();
    const algorithm: DkimAlgorithm = input.algorithm ?? 'ed25519';
    const rotationIntervalDays = input.rotationIntervalDays ?? 90;
    const overlapHours = input.overlapHours ?? 72;
    const status: DkimRotationStatus = 'active';
    const { publicKeyFingerprint, dnsTxtRecord } = await deriveDkimKeyMaterial(
      this.kmsSecret,
      tenantId,
      input.domain,
      input.activeSelector,
      algorithm,
    );
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${input.idempotencyKey}|${input.domain}|${input.activeSelector}|${publicKeyFingerprint}|${status}|1`,
    );

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f48_dkim_rotations
           (id, tenant_id, idempotency_key, domain, active_selector, next_selector,
            algorithm, public_key_fingerprint, dns_txt_record, rotation_interval_days,
            overlap_hours, dual_sign_until, status, version, audit_checksum,
            created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, ?7, ?8, ?9, ?10, NULL, ?11, 1, ?12, ?13, ?13)`,
      )
      .bind(
        id,
        tenantId,
        input.idempotencyKey,
        input.domain,
        input.activeSelector,
        algorithm,
        publicKeyFingerprint,
        dnsTxtRecord,
        rotationIntervalDays,
        overlapHours,
        status,
        checksum,
        ts,
      )
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f48_usage (tenant_id, total_keys_managed, total_rotations_completed, updated_at)
         VALUES (?1, 1, 0, ?2)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_keys_managed = total_keys_managed + 1,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, ts)
      .run();

    const created = await this.getById(tenantId, id);
    return { record: created, replayed: false };
  }

  async list(tenantId: string, limit = 50): Promise<DkimRotationRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 200);
    const res = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f48_dkim_rotations
          WHERE tenant_id = ?1
          ORDER BY updated_at DESC
          LIMIT ?2`,
      )
      .bind(tenantId, safeLimit)
      .all<DkimRotationRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<DkimRotationRecord> {
    const row = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f48_dkim_rotations
          WHERE tenant_id = ?1 AND id = ?2`,
      )
      .bind(tenantId, id)
      .first<DkimRotationRow>();
    if (!row) throw new DkimRotationNotFoundError(id);
    return rowToRecord(row);
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateDkimRotationInput,
  ): Promise<DkimRotationRecord> {
    const existing = await this.getById(tenantId, id);
    if (existing.version !== input.expectedVersion) {
      throw new DkimRotationConflictError(
        `Version conflict for DKIM rotation ${id}: expected ${input.expectedVersion}, actual ${existing.version}`,
      );
    }

    const nextInterval =
      input.rotationIntervalDays !== undefined
        ? input.rotationIntervalDays
        : existing.rotationIntervalDays;
    const nextOverlap =
      input.overlapHours !== undefined ? input.overlapHours : existing.overlapHours;
    const nextStatus = input.status !== undefined ? input.status : existing.status;
    const nextVersion = existing.version + 1;
    const ts = new Date(this.now()).toISOString();
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${existing.domain}|${existing.activeSelector}|${existing.publicKeyFingerprint}|${nextStatus}|${nextVersion}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f48_dkim_rotations
            SET rotation_interval_days = ?1,
                overlap_hours = ?2,
                status = ?3,
                version = ?4,
                audit_checksum = ?5,
                updated_at = ?6
          WHERE tenant_id = ?7 AND id = ?8 AND version = ?9`,
      )
      .bind(
        nextInterval,
        nextOverlap,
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
      throw new DkimRotationConflictError(
        `Concurrent modification detected for DKIM rotation ${id}.`,
      );
    }
    return this.getById(tenantId, id);
  }

  async triggerRotation(
    tenantId: string,
    id: string,
    nextSelector: string,
  ): Promise<DkimRotationRecord> {
    const normalizedSelector = nextSelector.trim().toLowerCase();
    if (!isValidDkimSelector(normalizedSelector)) {
      throw new Error('nextSelector must be 2-63 alphanumeric or dash characters.');
    }

    const existing = await this.getById(tenantId, id);
    if (normalizedSelector === existing.activeSelector) {
      throw new DkimRotationConflictError(
        `nextSelector must differ from activeSelector (${existing.activeSelector}).`,
      );
    }

    const nowMs = this.now();
    const ts = new Date(nowMs).toISOString();
    const dualSignUntil = new Date(nowMs + existing.overlapHours * 3_600_000).toISOString();
    const { publicKeyFingerprint, dnsTxtRecord } = await deriveDkimKeyMaterial(
      this.kmsSecret,
      tenantId,
      existing.domain,
      normalizedSelector,
      existing.algorithm,
    );
    const nextVersion = existing.version + 1;
    const status: DkimRotationStatus = 'dual_signing';
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${existing.domain}|${normalizedSelector}|${publicKeyFingerprint}|${status}|${nextVersion}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f48_dkim_rotations
            SET next_selector = ?1,
                public_key_fingerprint = ?2,
                dns_txt_record = ?3,
                dual_sign_until = ?4,
                status = ?5,
                version = ?6,
                audit_checksum = ?7,
                updated_at = ?8
          WHERE tenant_id = ?9 AND id = ?10 AND version = ?11`,
      )
      .bind(
        normalizedSelector,
        publicKeyFingerprint,
        dnsTxtRecord,
        dualSignUntil,
        status,
        nextVersion,
        checksum,
        ts,
        tenantId,
        id,
        existing.version,
      )
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new DkimRotationConflictError(
        `Concurrent modification detected for DKIM rotation ${id}.`,
      );
    }

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f48_usage (tenant_id, total_keys_managed, total_rotations_completed, updated_at)
         VALUES (?1, 0, 1, ?2)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_rotations_completed = total_rotations_completed + 1,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, ts)
      .run();

    return this.getById(tenantId, id);
  }

  async delete(tenantId: string, id: string): Promise<void> {
    const res = await this.db
      .prepare(`DELETE FROM prod_r25_f48_dkim_rotations WHERE tenant_id = ?1 AND id = ?2`)
      .bind(tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new DkimRotationNotFoundError(id);
    }
  }

  async getUsage(tenantId: string): Promise<DkimRotationUsageSummary> {
    const row = await this.db
      .prepare(
        `SELECT tenant_id, total_keys_managed, total_rotations_completed, updated_at
           FROM prod_r25_f48_usage
          WHERE tenant_id = ?1`,
      )
      .bind(tenantId)
      .first<{
        tenant_id: string;
        total_keys_managed: number;
        total_rotations_completed: number;
        updated_at: string;
      }>();
    return {
      tenantId,
      totalKeysManaged: Number(row?.total_keys_managed ?? 0),
      totalRotationsCompleted: Number(row?.total_rotations_completed ?? 0),
      updatedAt: row?.updated_at ?? null,
    };
  }
}
