import type {
  CreateSovereignPinInput,
  SovereignPinRecord,
  SovereignPinStatus,
  SovereignPinUsageSummary,
  SovereignRegion,
  UpdateSovereignPinInput,
} from './sovereign_regional_mx_webhook_pinning_schema.ts';

export class SovereignPinNotFoundError extends Error {
  constructor(id: string) {
    super(`Sovereign pin not found: ${id}`);
    this.name = 'SovereignPinNotFoundError';
  }
}

export class SovereignPinConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'SovereignPinConflictError';
  }
}

interface SovereignPinRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  domain_name: string;
  region: string;
  pinned_mx_host: string;
  compliance_regime: string;
  webhook_url: string;
  cross_border_hops: number;
  status: string;
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

const REGION_POLICY: Record<SovereignRegion, { mxHost: string; complianceRegime: string }> = {
  EU: {
    mxHost: 'mx.eu-central.10minuteremail.local',
    complianceRegime: 'GDPR',
  },
  IN: {
    mxHost: 'mx.ap-south-in.10minuteremail.local',
    complianceRegime: 'DPDP',
  },
  US: {
    mxHost: 'mx.us-east.10minuteremail.local',
    complianceRegime: 'CCPA_SOC2',
  },
};

async function sha256Hex(payload: string): Promise<string> {
  const bytes = new TextEncoder().encode(payload);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function rowToRecord(row: SovereignPinRow): SovereignPinRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    domainName: row.domain_name,
    region: row.region as SovereignRegion,
    pinnedMxHost: row.pinned_mx_host,
    complianceRegime: row.compliance_regime,
    webhookUrl: row.webhook_url,
    crossBorderHops: Number(row.cross_border_hops),
    status: row.status as SovereignPinStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class SovereignRegionalPinRepository {
  private readonly db: D1Database;
  private readonly now: () => number;

  constructor(db: D1Database, now: () => number = () => Date.now()) {
    this.db = db;
    this.now = now;
  }

  async create(
    tenantId: string,
    input: CreateSovereignPinInput,
  ): Promise<{ record: SovereignPinRecord; replayed: boolean }> {
    const existing = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f69_sovereign_pins
          WHERE tenant_id = ?1 AND idempotency_key = ?2`,
      )
      .bind(tenantId, input.idempotencyKey)
      .first<SovereignPinRow>();
    if (existing) {
      return { record: rowToRecord(existing), replayed: true };
    }

    const id = `spin_${crypto.randomUUID()}`;
    const policy = REGION_POLICY[input.region];
    const status: SovereignPinStatus = input.externalSenderFallback ? 'external_redirect' : 'pinned';
    const crossBorderHops = 0;
    const ts = new Date(this.now()).toISOString();
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${input.idempotencyKey}|${input.domainName}|${input.region}|${policy.mxHost}|${policy.complianceRegime}|${input.webhookUrl}|${crossBorderHops}|${status}|1`,
    );

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f69_sovereign_pins
           (id, tenant_id, idempotency_key, domain_name, region, pinned_mx_host,
            compliance_regime, webhook_url, cross_border_hops, status, version,
            audit_checksum, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 1, ?11, ?12, ?12)`,
      )
      .bind(
        id,
        tenantId,
        input.idempotencyKey,
        input.domainName,
        input.region,
        policy.mxHost,
        policy.complianceRegime,
        input.webhookUrl,
        crossBorderHops,
        status,
        checksum,
        ts,
      )
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f69_usage (tenant_id, total_pins_configured, total_cross_border_blocked, updated_at)
         VALUES (?1, 1, 0, ?2)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_pins_configured = total_pins_configured + 1,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, ts)
      .run();

    const record = await this.getById(tenantId, id);
    return { record, replayed: false };
  }

  async list(tenantId: string, limit = 50): Promise<SovereignPinRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 200);
    const res = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f69_sovereign_pins
          WHERE tenant_id = ?1
          ORDER BY updated_at DESC
          LIMIT ?2`,
      )
      .bind(tenantId, safeLimit)
      .all<SovereignPinRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<SovereignPinRecord> {
    const row = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f69_sovereign_pins
          WHERE tenant_id = ?1 AND id = ?2`,
      )
      .bind(tenantId, id)
      .first<SovereignPinRow>();
    if (!row) throw new SovereignPinNotFoundError(id);
    return rowToRecord(row);
  }

  async checkHopPolicy(
    tenantId: string,
    id: string,
    targetRegion: SovereignRegion,
  ): Promise<{
    allowed: boolean;
    pinnedRegion: SovereignRegion;
    targetRegion: SovereignRegion;
    reason: string;
  }> {
    const record = await this.getById(tenantId, id);
    if (targetRegion !== record.region) {
      const ts = new Date(this.now()).toISOString();
      await this.db
        .prepare(
          `INSERT INTO prod_r25_f69_usage (tenant_id, total_pins_configured, total_cross_border_blocked, updated_at)
           VALUES (?1, 0, 1, ?2)
           ON CONFLICT(tenant_id) DO UPDATE SET
             total_cross_border_blocked = total_cross_border_blocked + 1,
             updated_at = excluded.updated_at`,
        )
        .bind(tenantId, ts)
        .run();

      return {
        allowed: false,
        pinnedRegion: record.region,
        targetRegion,
        reason: `Cross-border hop blocked: pinned to ${record.region} (${record.complianceRegime}), target ${targetRegion} denied.`,
      };
    }

    return {
      allowed: true,
      pinnedRegion: record.region,
      targetRegion,
      reason: `In-region hop allowed within ${record.region} (${record.complianceRegime}).`,
    };
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateSovereignPinInput,
  ): Promise<SovereignPinRecord> {
    const existing = await this.getById(tenantId, id);
    if (existing.version !== input.expectedVersion) {
      throw new SovereignPinConflictError(
        `Version conflict for sovereign pin ${id}: expected ${input.expectedVersion}, actual ${existing.version}`,
      );
    }

    const nextRegion = input.region ?? existing.region;
    const policy = REGION_POLICY[nextRegion];
    const nextWebhookUrl = input.webhookUrl ?? existing.webhookUrl;
    const nextStatus = input.status ?? existing.status;
    const crossBorderHops = 0;
    const nextVersion = existing.version + 1;
    const ts = new Date(this.now()).toISOString();
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${existing.domainName}|${nextRegion}|${policy.mxHost}|${policy.complianceRegime}|${nextWebhookUrl}|${crossBorderHops}|${nextStatus}|${nextVersion}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f69_sovereign_pins
            SET region = ?1,
                pinned_mx_host = ?2,
                compliance_regime = ?3,
                webhook_url = ?4,
                cross_border_hops = ?5,
                status = ?6,
                version = ?7,
                audit_checksum = ?8,
                updated_at = ?9
          WHERE tenant_id = ?10 AND id = ?11 AND version = ?12`,
      )
      .bind(
        nextRegion,
        policy.mxHost,
        policy.complianceRegime,
        nextWebhookUrl,
        crossBorderHops,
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
      throw new SovereignPinConflictError(`Concurrent modification detected for sovereign pin ${id}.`);
    }

    return this.getById(tenantId, id);
  }

  async delete(tenantId: string, id: string): Promise<void> {
    const res = await this.db
      .prepare(`DELETE FROM prod_r25_f69_sovereign_pins WHERE tenant_id = ?1 AND id = ?2`)
      .bind(tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new SovereignPinNotFoundError(id);
    }
  }

  async getUsage(tenantId: string): Promise<SovereignPinUsageSummary> {
    const row = await this.db
      .prepare(
        `SELECT tenant_id, total_pins_configured, total_cross_border_blocked, updated_at
           FROM prod_r25_f69_usage
          WHERE tenant_id = ?1`,
      )
      .bind(tenantId)
      .first<{
        tenant_id: string;
        total_pins_configured: number;
        total_cross_border_blocked: number;
        updated_at: string;
      }>();
    return {
      tenantId,
      totalPinsConfigured: Number(row?.total_pins_configured ?? 0),
      totalCrossBorderBlocked: Number(row?.total_cross_border_blocked ?? 0),
      updatedAt: row?.updated_at ?? null,
    };
  }
}
