import type {
  CreateStatelessRelayInput,
  RelayForwardOutcome,
  StatelessRelayRecord,
  StatelessRelayStatus,
  StatelessRelayUsageSummary,
  UpdateStatelessRelayInput,
} from './zero_storage_stateless_pass_through_relay_schema.ts';

export class StatelessRelayNotFoundError extends Error {
  constructor(id: string) {
    super(`Stateless relay not found: ${id}`);
    this.name = 'StatelessRelayNotFoundError';
  }
}

export class StatelessRelayConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'StatelessRelayConflictError';
  }
}

interface StatelessRelayRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  relay_name: string;
  upstream_mx_host: string;
  upstream_port: number;
  tls_required: number;
  persisted_body_bytes: number;
  forwarded_count: number;
  transient_451_count: number;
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

function rowToRecord(row: StatelessRelayRow): StatelessRelayRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    relayName: row.relay_name,
    upstreamMxHost: row.upstream_mx_host,
    upstreamPort: Number(row.upstream_port),
    tlsRequired: Boolean(row.tls_required),
    persistedBodyBytes: 0,
    forwardedCount: Number(row.forwarded_count),
    transient451Count: Number(row.transient_451_count),
    status: row.status as StatelessRelayStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class StatelessRelayRepository {
  private readonly db: D1Database;
  private readonly now: () => number;

  constructor(db: D1Database, now: () => number = () => Date.now()) {
    this.db = db;
    this.now = now;
  }

  async create(
    tenantId: string,
    input: CreateStatelessRelayInput,
  ): Promise<{ record: StatelessRelayRecord; replayed: boolean }> {
    const existing = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f61_stateless_relays
          WHERE tenant_id = ?1 AND idempotency_key = ?2`,
      )
      .bind(tenantId, input.idempotencyKey)
      .first<StatelessRelayRow>();
    if (existing) {
      return { record: rowToRecord(existing), replayed: true };
    }

    const id = `rly_${crypto.randomUUID()}`;
    const ts = new Date(this.now()).toISOString();
    const tlsFlag = input.tlsRequired ? 1 : 0;
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${input.idempotencyKey}|${input.relayName}|${input.upstreamMxHost}|${input.upstreamPort}|${tlsFlag}|0|active|1`,
    );

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f61_stateless_relays
           (id, tenant_id, idempotency_key, relay_name, upstream_mx_host, upstream_port,
            tls_required, persisted_body_bytes, forwarded_count, transient_451_count,
            status, version, audit_checksum, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, 0, 0, 'active', 1, ?8, ?9, ?9)`,
      )
      .bind(
        id,
        tenantId,
        input.idempotencyKey,
        input.relayName,
        input.upstreamMxHost,
        input.upstreamPort,
        tlsFlag,
        checksum,
        ts,
      )
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f61_usage
           (tenant_id, total_relays_configured, total_messages_forwarded, total_transient_451, updated_at)
         VALUES (?1, 1, 0, 0, ?2)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_relays_configured = total_relays_configured + 1,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, ts)
      .run();

    const record = await this.getById(tenantId, id);
    return { record, replayed: false };
  }

  async simulateForward(
    tenantId: string,
    id: string,
    upstreamHealthy: boolean,
  ): Promise<RelayForwardOutcome> {
    const relay = await this.getById(tenantId, id);
    const ts = new Date(this.now()).toISOString();

    if (!upstreamHealthy || relay.status === 'degraded_451') {
      await this.db
        .prepare(
          `UPDATE prod_r25_f61_stateless_relays
              SET transient_451_count = transient_451_count + 1,
                  persisted_body_bytes = 0,
                  updated_at = ?1
            WHERE tenant_id = ?2 AND id = ?3`,
        )
        .bind(ts, tenantId, id)
        .run();

      await this.db
        .prepare(
          `INSERT INTO prod_r25_f61_usage
             (tenant_id, total_relays_configured, total_messages_forwarded, total_transient_451, updated_at)
           VALUES (?1, 0, 0, 1, ?2)
           ON CONFLICT(tenant_id) DO UPDATE SET
             total_transient_451 = total_transient_451 + 1,
             updated_at = excluded.updated_at`,
        )
        .bind(tenantId, ts)
        .run();

      return {
        smtpCode: 451,
        persistedBodyBytes: 0,
        message: 'Upstream unavailable; transient SMTP 451 returned without disk buffering.',
      };
    }

    await this.db
      .prepare(
        `UPDATE prod_r25_f61_stateless_relays
            SET forwarded_count = forwarded_count + 1,
                persisted_body_bytes = 0,
                updated_at = ?1
          WHERE tenant_id = ?2 AND id = ?3`,
      )
      .bind(ts, tenantId, id)
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f61_usage
           (tenant_id, total_relays_configured, total_messages_forwarded, total_transient_451, updated_at)
         VALUES (?1, 0, 1, 0, ?2)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_messages_forwarded = total_messages_forwarded + 1,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, ts)
      .run();

    return {
      smtpCode: 250,
      persistedBodyBytes: 0,
      message: 'Forwarded in RAM with 0 bytes persisted.',
    };
  }

  async list(tenantId: string, limit = 50): Promise<StatelessRelayRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 200);
    const res = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f61_stateless_relays
          WHERE tenant_id = ?1
          ORDER BY updated_at DESC
          LIMIT ?2`,
      )
      .bind(tenantId, safeLimit)
      .all<StatelessRelayRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<StatelessRelayRecord> {
    const row = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f61_stateless_relays
          WHERE tenant_id = ?1 AND id = ?2`,
      )
      .bind(tenantId, id)
      .first<StatelessRelayRow>();
    if (!row) throw new StatelessRelayNotFoundError(id);
    return rowToRecord(row);
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateStatelessRelayInput,
  ): Promise<StatelessRelayRecord> {
    const existing = await this.getById(tenantId, id);
    if (existing.version !== input.expectedVersion) {
      throw new StatelessRelayConflictError(
        `Version conflict for stateless relay ${id}: expected ${input.expectedVersion}, actual ${existing.version}`,
      );
    }

    const nextHost = input.upstreamMxHost ?? existing.upstreamMxHost;
    const nextPort = input.upstreamPort ?? existing.upstreamPort;
    const nextStatus = input.status ?? existing.status;
    const nextVersion = existing.version + 1;
    const ts = new Date(this.now()).toISOString();
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${existing.relayName}|${nextHost}|${nextPort}|${existing.tlsRequired ? 1 : 0}|0|${nextStatus}|${nextVersion}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f61_stateless_relays
            SET upstream_mx_host = ?1,
                upstream_port = ?2,
                persisted_body_bytes = 0,
                status = ?3,
                version = ?4,
                audit_checksum = ?5,
                updated_at = ?6
          WHERE tenant_id = ?7 AND id = ?8 AND version = ?9`,
      )
      .bind(nextHost, nextPort, nextStatus, nextVersion, checksum, ts, tenantId, id, input.expectedVersion)
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new StatelessRelayConflictError(`Concurrent modification detected for stateless relay ${id}.`);
    }
    return this.getById(tenantId, id);
  }

  async delete(tenantId: string, id: string): Promise<void> {
    const res = await this.db
      .prepare(`DELETE FROM prod_r25_f61_stateless_relays WHERE tenant_id = ?1 AND id = ?2`)
      .bind(tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new StatelessRelayNotFoundError(id);
    }
  }

  async getUsage(tenantId: string): Promise<StatelessRelayUsageSummary> {
    const row = await this.db
      .prepare(
        `SELECT tenant_id, total_relays_configured, total_messages_forwarded, total_transient_451, updated_at
           FROM prod_r25_f61_usage
          WHERE tenant_id = ?1`,
      )
      .bind(tenantId)
      .first<{
        tenant_id: string;
        total_relays_configured: number;
        total_messages_forwarded: number;
        total_transient_451: number;
        updated_at: string;
      }>();
    return {
      tenantId,
      totalRelaysConfigured: Number(row?.total_relays_configured ?? 0),
      totalMessagesForwarded: Number(row?.total_messages_forwarded ?? 0),
      totalTransient451: Number(row?.total_transient_451 ?? 0),
      updatedAt: row?.updated_at ?? null,
    };
  }
}
