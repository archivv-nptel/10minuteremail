import type {
  BurnAliasRecord,
  BurnAliasStatus,
  BurnAliasUsageSummary,
  ConsumeBurnAliasResult,
  CreateBurnAliasInput,
  UpdateBurnAliasInput,
} from './ephemeral_ttl_one_time_burn_aliases_schema.ts';

export class BurnAliasNotFoundError extends Error {
  constructor(id: string) {
    super(`Burn alias not found: ${id}`);
    this.name = 'BurnAliasNotFoundError';
  }
}

export class BurnAliasConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'BurnAliasConflictError';
  }
}

interface BurnAliasRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  alias_address: string;
  ttl_seconds: number;
  max_messages: number;
  received_count: number;
  expires_at_ms: number;
  grace_extended_count: number;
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

function randomHex8(): string {
  const bytes = new Uint8Array(4);
  crypto.getRandomValues(bytes);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function rowToRecord(row: BurnAliasRow): BurnAliasRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    aliasAddress: row.alias_address,
    ttlSeconds: Number(row.ttl_seconds),
    maxMessages: Number(row.max_messages),
    receivedCount: Number(row.received_count),
    expiresAtMs: Number(row.expires_at_ms),
    graceExtendedCount: Number(row.grace_extended_count),
    status: row.status as BurnAliasStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class BurnAliasRepository {
  private readonly db: D1Database;
  private readonly now: () => number;

  constructor(db: D1Database, now: () => number = () => Date.now()) {
    this.db = db;
    this.now = now;
  }

  private async incrementUsage(
    tenantId: string,
    mintedDelta: number,
    burnedDelta: number,
    hardRejectDelta: number,
    ts: string,
  ): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO prod_r25_f58_usage
           (tenant_id, total_aliases_minted, total_aliases_burned, total_hard_rejects, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_aliases_minted = total_aliases_minted + excluded.total_aliases_minted,
           total_aliases_burned = total_aliases_burned + excluded.total_aliases_burned,
           total_hard_rejects = total_hard_rejects + excluded.total_hard_rejects,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, mintedDelta, burnedDelta, hardRejectDelta, ts)
      .run();
  }

  async create(
    tenantId: string,
    input: CreateBurnAliasInput,
  ): Promise<{ record: BurnAliasRecord; replayed: boolean }> {
    const existing = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f58_burn_aliases
          WHERE tenant_id = ?1 AND idempotency_key = ?2`,
      )
      .bind(tenantId, input.idempotencyKey)
      .first<BurnAliasRow>();
    if (existing) {
      return { record: rowToRecord(existing), replayed: true };
    }

    const id = `bal_${crypto.randomUUID()}`;
    const nowMs = this.now();
    const ts = new Date(nowMs).toISOString();
    const ttlSeconds = input.ttlSeconds ?? 600;
    const maxMessages = input.maxMessages ?? 1;
    const expiresAtMs = nowMs + ttlSeconds * 1000;
    const aliasAddress = `${input.aliasPrefix.toLowerCase()}-${randomHex8()}@burn.10minuteremail.local`;
    const status: BurnAliasStatus = 'active';
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${input.idempotencyKey}|${aliasAddress}|${ttlSeconds}|${maxMessages}|0|${expiresAtMs}|0|${status}|1`,
    );

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f58_burn_aliases
           (id, tenant_id, idempotency_key, alias_address, ttl_seconds, max_messages,
            received_count, expires_at_ms, grace_extended_count, status, version,
            audit_checksum, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, ?7, 0, ?8, 1, ?9, ?10, ?10)`,
      )
      .bind(id, tenantId, input.idempotencyKey, aliasAddress, ttlSeconds, maxMessages, expiresAtMs, status, checksum, ts)
      .run();

    await this.incrementUsage(tenantId, 1, 0, 0, ts);

    return { record: await this.getById(tenantId, id), replayed: false };
  }

  async list(tenantId: string, limit = 50): Promise<BurnAliasRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 200);
    const res = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f58_burn_aliases
          WHERE tenant_id = ?1
          ORDER BY updated_at DESC
          LIMIT ?2`,
      )
      .bind(tenantId, safeLimit)
      .all<BurnAliasRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<BurnAliasRecord> {
    const row = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f58_burn_aliases
          WHERE tenant_id = ?1 AND id = ?2`,
      )
      .bind(tenantId, id)
      .first<BurnAliasRow>();
    if (!row) throw new BurnAliasNotFoundError(id);
    return rowToRecord(row);
  }

  async consumeMessage(tenantId: string, id: string): Promise<ConsumeBurnAliasResult> {
    const existing = await this.getById(tenantId, id);
    const nowMs = this.now();
    const ts = new Date(nowMs).toISOString();

    if (nowMs > existing.expiresAtMs) {
      let current = existing;
      if (existing.status !== 'expired') {
        const nextVersion = existing.version + 1;
        const nextStatus: BurnAliasStatus = 'expired';
        const checksum = await sha256Hex(
          `${tenantId}|${id}|${existing.idempotencyKey}|${existing.aliasAddress}|${existing.ttlSeconds}|${existing.maxMessages}|${existing.receivedCount}|${existing.expiresAtMs}|${existing.graceExtendedCount}|${nextStatus}|${nextVersion}`,
        );
        const res = await this.db
          .prepare(
            `UPDATE prod_r25_f58_burn_aliases
                SET status = ?1,
                    version = ?2,
                    audit_checksum = ?3,
                    updated_at = ?4
              WHERE tenant_id = ?5 AND id = ?6 AND version = ?7`,
          )
          .bind(nextStatus, nextVersion, checksum, ts, tenantId, id, existing.version)
          .run();
        if ((res.meta?.changes ?? 0) === 0) {
          throw new BurnAliasConflictError(`Concurrent modification detected for burn alias ${id}.`);
        }
        current = await this.getById(tenantId, id);
      }
      await this.incrementUsage(tenantId, 0, 0, 1, ts);
      return { accepted: false, reason: 'ttl_expired', record: current };
    }

    if (existing.status !== 'active') {
      await this.incrementUsage(tenantId, 0, 0, 1, ts);
      return { accepted: false, reason: `alias_${existing.status}`, record: existing };
    }

    if (existing.receivedCount >= existing.maxMessages) {
      await this.incrementUsage(tenantId, 0, 0, 1, ts);
      return { accepted: false, reason: 'max_messages_reached', record: existing };
    }

    const nextReceived = existing.receivedCount + 1;
    const shouldBurn = nextReceived >= existing.maxMessages;
    const nextStatus: BurnAliasStatus = shouldBurn ? 'burned' : 'active';
    const nextVersion = existing.version + 1;
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${existing.aliasAddress}|${existing.ttlSeconds}|${existing.maxMessages}|${nextReceived}|${existing.expiresAtMs}|${existing.graceExtendedCount}|${nextStatus}|${nextVersion}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f58_burn_aliases
            SET received_count = ?1,
                status = ?2,
                version = ?3,
                audit_checksum = ?4,
                updated_at = ?5
          WHERE tenant_id = ?6 AND id = ?7 AND version = ?8`,
      )
      .bind(nextReceived, nextStatus, nextVersion, checksum, ts, tenantId, id, existing.version)
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new BurnAliasConflictError(`Concurrent modification detected for burn alias ${id}.`);
    }

    if (shouldBurn) {
      await this.incrementUsage(tenantId, 0, 1, 0, ts);
    }

    const updated = await this.getById(tenantId, id);
    return {
      accepted: true,
      reason: shouldBurn ? 'accepted_and_burned' : 'accepted',
      record: updated,
    };
  }

  async update(tenantId: string, id: string, input: UpdateBurnAliasInput): Promise<BurnAliasRecord> {
    const existing = await this.getById(tenantId, id);
    if (existing.version !== input.expectedVersion) {
      throw new BurnAliasConflictError(
        `Version conflict for burn alias ${id}: expected ${input.expectedVersion}, actual ${existing.version}`,
      );
    }

    const nextExpiresAtMs =
      input.extendGraceMinutes !== undefined
        ? existing.expiresAtMs + input.extendGraceMinutes * 60_000
        : existing.expiresAtMs;
    const nextGraceExtendedCount =
      input.extendGraceMinutes !== undefined ? existing.graceExtendedCount + 1 : existing.graceExtendedCount;
    const nextStatus = input.status ?? existing.status;
    const nextVersion = existing.version + 1;
    const ts = new Date(this.now()).toISOString();
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${existing.aliasAddress}|${existing.ttlSeconds}|${existing.maxMessages}|${existing.receivedCount}|${nextExpiresAtMs}|${nextGraceExtendedCount}|${nextStatus}|${nextVersion}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f58_burn_aliases
            SET expires_at_ms = ?1,
                grace_extended_count = ?2,
                status = ?3,
                version = ?4,
                audit_checksum = ?5,
                updated_at = ?6
          WHERE tenant_id = ?7 AND id = ?8 AND version = ?9`,
      )
      .bind(nextExpiresAtMs, nextGraceExtendedCount, nextStatus, nextVersion, checksum, ts, tenantId, id, input.expectedVersion)
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new BurnAliasConflictError(`Concurrent modification detected for burn alias ${id}.`);
    }
    return this.getById(tenantId, id);
  }

  async delete(tenantId: string, id: string): Promise<void> {
    const res = await this.db
      .prepare(`DELETE FROM prod_r25_f58_burn_aliases WHERE tenant_id = ?1 AND id = ?2`)
      .bind(tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new BurnAliasNotFoundError(id);
    }
  }

  async getUsage(tenantId: string): Promise<BurnAliasUsageSummary> {
    const row = await this.db
      .prepare(
        `SELECT tenant_id, total_aliases_minted, total_aliases_burned, total_hard_rejects, updated_at
           FROM prod_r25_f58_usage
          WHERE tenant_id = ?1`,
      )
      .bind(tenantId)
      .first<{
        tenant_id: string;
        total_aliases_minted: number;
        total_aliases_burned: number;
        total_hard_rejects: number;
        updated_at: string;
      }>();
    return {
      tenantId,
      totalAliasesMinted: Number(row?.total_aliases_minted ?? 0),
      totalAliasesBurned: Number(row?.total_aliases_burned ?? 0),
      totalHardRejects: Number(row?.total_hard_rejects ?? 0),
      updatedAt: row?.updated_at ?? null,
    };
  }
}
