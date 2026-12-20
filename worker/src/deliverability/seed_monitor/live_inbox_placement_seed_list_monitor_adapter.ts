import type {
  CreateSeedMonitorInput,
  PlacementBucket,
  SeedMonitorRecord,
  SeedMonitorStatus,
  SeedMonitorUsageSummary,
  UpdateSeedMonitorInput,
} from './live_inbox_placement_seed_list_monitor_schema.ts';

export class SeedMonitorNotFoundError extends Error {
  constructor(id: string) {
    super(`Seed monitor not found: ${id}`);
    this.name = 'SeedMonitorNotFoundError';
  }
}

export class SeedMonitorConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SeedMonitorConflictError';
  }
}

interface SeedMonitorRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  campaign_name: string;
  sender_domain: string;
  seed_pool_id: string;
  gmail_placement: string;
  o365_placement: string;
  yahoo_placement: string;
  inbox_rate_pct: number;
  seed_rotated: number;
  status: string;
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

const SEED_POOL_SEQUENCE = ['pool-alpha', 'pool-beta', 'pool-gamma'] as const;

function nextSeedPoolId(currentPoolId: string): string {
  const idx = SEED_POOL_SEQUENCE.indexOf(currentPoolId as (typeof SEED_POOL_SEQUENCE)[number]);
  if (idx === -1) return 'pool-beta';
  return SEED_POOL_SEQUENCE[(idx + 1) % SEED_POOL_SEQUENCE.length];
}

function computeInboxRatePct(
  gmail: PlacementBucket,
  o365: PlacementBucket,
  yahoo: PlacementBucket,
): number {
  const inboxCount =
    (gmail === 'inbox' ? 1 : 0) +
    (o365 === 'inbox' ? 1 : 0) +
    (yahoo === 'inbox' ? 1 : 0);
  return Math.round((inboxCount / 3) * 100);
}

async function sha256Hex(payload: string): Promise<string> {
  const bytes = new TextEncoder().encode(payload);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function rowToRecord(row: SeedMonitorRow): SeedMonitorRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    campaignName: row.campaign_name,
    senderDomain: row.sender_domain,
    seedPoolId: row.seed_pool_id,
    gmailPlacement: row.gmail_placement as PlacementBucket,
    o365Placement: row.o365_placement as PlacementBucket,
    yahooPlacement: row.yahoo_placement as PlacementBucket,
    inboxRatePct: Number(row.inbox_rate_pct),
    seedRotated: Boolean(row.seed_rotated),
    status: row.status as SeedMonitorStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class InboxPlacementSeedRepository {
  private readonly db: D1Database;
  private readonly now: () => number;

  constructor(db: D1Database, now: () => number = () => Date.now()) {
    this.db = db;
    this.now = now;
  }

  async create(
    tenantId: string,
    input: CreateSeedMonitorInput,
  ): Promise<{ record: SeedMonitorRecord; replayed: boolean }> {
    const existing = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f68_seed_monitors
          WHERE tenant_id = ?1 AND idempotency_key = ?2`,
      )
      .bind(tenantId, input.idempotencyKey)
      .first<SeedMonitorRow>();
    if (existing) {
      return { record: rowToRecord(existing), replayed: true };
    }

    const id = `seedmon_${crypto.randomUUID()}`;
    const ts = new Date(this.now()).toISOString();
    const shouldRotate = Boolean(input.seedBurned);
    const seedPoolId = shouldRotate ? nextSeedPoolId(input.seedPoolId) : input.seedPoolId;
    const seedRotated = shouldRotate ? 1 : 0;
    const status: SeedMonitorStatus = shouldRotate ? 'rotated' : 'pending';
    const gmailPlacement: PlacementBucket = 'missing';
    const o365Placement: PlacementBucket = 'missing';
    const yahooPlacement: PlacementBucket = 'missing';
    const inboxRatePct = computeInboxRatePct(gmailPlacement, o365Placement, yahooPlacement);
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${input.idempotencyKey}|${input.campaignName}|${input.senderDomain}|${seedPoolId}|${gmailPlacement}|${o365Placement}|${yahooPlacement}|${inboxRatePct}|${seedRotated}|${status}|1`,
    );

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f68_seed_monitors
           (id, tenant_id, idempotency_key, campaign_name, sender_domain, seed_pool_id,
            gmail_placement, o365_placement, yahoo_placement, inbox_rate_pct, seed_rotated,
            status, version, audit_checksum, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 1, ?13, ?14, ?14)`,
      )
      .bind(
        id,
        tenantId,
        input.idempotencyKey,
        input.campaignName,
        input.senderDomain,
        seedPoolId,
        gmailPlacement,
        o365Placement,
        yahooPlacement,
        inboxRatePct,
        seedRotated,
        status,
        checksum,
        ts,
      )
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f68_usage (tenant_id, total_probes_run, total_seed_rotations, updated_at)
         VALUES (?1, 1, ?2, ?3)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_probes_run = total_probes_run + 1,
           total_seed_rotations = total_seed_rotations + excluded.total_seed_rotations,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, seedRotated, ts)
      .run();

    const record = await this.getById(tenantId, id);
    return { record, replayed: false };
  }

  async list(tenantId: string, limit = 50): Promise<SeedMonitorRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 200);
    const res = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f68_seed_monitors
          WHERE tenant_id = ?1
          ORDER BY updated_at DESC
          LIMIT ?2`,
      )
      .bind(tenantId, safeLimit)
      .all<SeedMonitorRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<SeedMonitorRecord> {
    const row = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f68_seed_monitors
          WHERE tenant_id = ?1 AND id = ?2`,
      )
      .bind(tenantId, id)
      .first<SeedMonitorRow>();
    if (!row) throw new SeedMonitorNotFoundError(id);
    return rowToRecord(row);
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateSeedMonitorInput,
  ): Promise<SeedMonitorRecord> {
    const existing = await this.getById(tenantId, id);
    if (existing.version !== input.expectedVersion) {
      throw new SeedMonitorConflictError(
        `Version conflict for seed monitor ${id}: expected ${input.expectedVersion}, actual ${existing.version}`,
      );
    }

    const nextGmail = input.gmailPlacement ?? existing.gmailPlacement;
    const nextO365 = input.o365Placement ?? existing.o365Placement;
    const nextYahoo = input.yahooPlacement ?? existing.yahooPlacement;
    const nextInboxRatePct = computeInboxRatePct(nextGmail, nextO365, nextYahoo);

    const shouldRotate = Boolean(input.rotateSeedPool);
    const nextPoolId = shouldRotate ? nextSeedPoolId(existing.seedPoolId) : existing.seedPoolId;
    const nextSeedRotated = shouldRotate || existing.seedRotated ? 1 : 0;
    const nextStatus: SeedMonitorStatus = shouldRotate
      ? 'rotated'
      : (input.status ?? existing.status);
    const nextVersion = existing.version + 1;
    const ts = new Date(this.now()).toISOString();
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${existing.campaignName}|${existing.senderDomain}|${nextPoolId}|${nextGmail}|${nextO365}|${nextYahoo}|${nextInboxRatePct}|${nextSeedRotated}|${nextStatus}|${nextVersion}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f68_seed_monitors
            SET seed_pool_id = ?1,
                gmail_placement = ?2,
                o365_placement = ?3,
                yahoo_placement = ?4,
                inbox_rate_pct = ?5,
                seed_rotated = ?6,
                status = ?7,
                version = ?8,
                audit_checksum = ?9,
                updated_at = ?10
          WHERE tenant_id = ?11 AND id = ?12 AND version = ?13`,
      )
      .bind(
        nextPoolId,
        nextGmail,
        nextO365,
        nextYahoo,
        nextInboxRatePct,
        nextSeedRotated,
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
      throw new SeedMonitorConflictError(`Concurrent modification detected for seed monitor ${id}.`);
    }

    if (shouldRotate) {
      await this.db
        .prepare(
          `INSERT INTO prod_r25_f68_usage (tenant_id, total_probes_run, total_seed_rotations, updated_at)
           VALUES (?1, 0, 1, ?2)
           ON CONFLICT(tenant_id) DO UPDATE SET
             total_seed_rotations = total_seed_rotations + 1,
             updated_at = excluded.updated_at`,
        )
        .bind(tenantId, ts)
        .run();
    }

    return this.getById(tenantId, id);
  }

  async delete(tenantId: string, id: string): Promise<void> {
    const res = await this.db
      .prepare(`DELETE FROM prod_r25_f68_seed_monitors WHERE tenant_id = ?1 AND id = ?2`)
      .bind(tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new SeedMonitorNotFoundError(id);
    }
  }

  async getUsage(tenantId: string): Promise<SeedMonitorUsageSummary> {
    const row = await this.db
      .prepare(
        `SELECT tenant_id, total_probes_run, total_seed_rotations, updated_at
           FROM prod_r25_f68_usage
          WHERE tenant_id = ?1`,
      )
      .bind(tenantId)
      .first<{
        tenant_id: string;
        total_probes_run: number;
        total_seed_rotations: number;
        updated_at: string;
      }>();
    return {
      tenantId,
      totalProbesRun: Number(row?.total_probes_run ?? 0),
      totalSeedRotations: Number(row?.total_seed_rotations ?? 0),
      updatedAt: row?.updated_at ?? null,
    };
  }
}
