import type {
  CreateTlsBimiCheckInput,
  MtaStsMode,
  TlsBimiCheckRecord,
  TlsBimiStatus,
  TlsBimiUsageSummary,
  UpdateTlsBimiCheckInput,
} from './mta_sts_dane_tlsa_bimi_auto_verifier_schema.ts';

export class TlsBimiCheckNotFoundError extends Error {
  constructor(id: string) {
    super(`TLS/BIMI check not found: ${id}`);
    this.name = 'TlsBimiCheckNotFoundError';
  }
}

export class TlsBimiCheckConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TlsBimiCheckConflictError';
  }
}

interface TlsBimiCheckRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  domain: string;
  mta_sts_mode: string;
  mta_sts_valid: number;
  dane_tlsa_valid: number;
  bimi_svg_tiny_ps_valid: number;
  vmc_days_until_expiry: number;
  renewal_alert: number;
  status: string;
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

const TLSA_RECORD_RE = /^(?:3 1 1|3 1 2|2 1 1) [0-9a-fA-F]+$/;

async function sha256Hex(payload: string): Promise<string> {
  const bytes = new TextEncoder().encode(payload);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function evaluateMtaStsPolicy(policyText: string): { mode: MtaStsMode; valid: boolean } {
  const hasVersion = /^version:\s*STSv1\s*$/im.test(policyText);
  const modeMatch = policyText.match(/^mode:\s*(enforce|testing|none)\s*$/im);
  const mode = (modeMatch ? modeMatch[1].toLowerCase() : 'none') as MtaStsMode;
  const hasEnforceOrTesting = mode === 'enforce' || mode === 'testing';
  const hasMx = /^mx:\s*\S+/im.test(policyText);
  const hasMaxAge = /^max_age:\s*\d+\s*$/im.test(policyText);
  return {
    mode,
    valid: hasVersion && hasEnforceOrTesting && hasMx && hasMaxAge,
  };
}

function evaluateDaneTlsaRecord(record: string | null | undefined): boolean {
  if (!record) return false;
  return TLSA_RECORD_RE.test(record.trim());
}

function evaluateBimiSvgTinyPs(svgText: string | null | undefined): boolean {
  if (!svgText) return false;
  const trimmed = svgText.trim();
  const hasSvg = /<svg[\s>]/i.test(trimmed);
  const hasTinyPs = /baseProfile\s*=\s*"tiny-ps"/i.test(trimmed);
  const hasScript = /<script\b/i.test(trimmed);
  return hasSvg && hasTinyPs && !hasScript;
}

function rowToRecord(row: TlsBimiCheckRow): TlsBimiCheckRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    domain: row.domain,
    mtaStsMode: row.mta_sts_mode as MtaStsMode,
    mtaStsValid: Boolean(row.mta_sts_valid),
    daneTlsaValid: Boolean(row.dane_tlsa_valid),
    bimiSvgTinyPsValid: Boolean(row.bimi_svg_tiny_ps_valid),
    vmcDaysUntilExpiry: Number(row.vmc_days_until_expiry),
    renewalAlert: Boolean(row.renewal_alert),
    status: row.status as TlsBimiStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class TlsBimiVerifierRepository {
  private readonly db: D1Database;
  private readonly now: () => number;

  constructor(db: D1Database, now: () => number = () => Date.now()) {
    this.db = db;
    this.now = now;
  }

  async create(
    tenantId: string,
    input: CreateTlsBimiCheckInput,
  ): Promise<{ record: TlsBimiCheckRecord; replayed: boolean }> {
    const existing = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f53_tls_bimi_checks
          WHERE tenant_id = ?1 AND idempotency_key = ?2`,
      )
      .bind(tenantId, input.idempotencyKey)
      .first<TlsBimiCheckRow>();
    if (existing) {
      return { record: rowToRecord(existing), replayed: true };
    }

    const id = `tbimi_${crypto.randomUUID()}`;
    const ts = new Date(this.now()).toISOString();
    const mtaSts = evaluateMtaStsPolicy(input.mtaStsPolicyText);
    const daneTlsaValid = evaluateDaneTlsaRecord(input.daneTlsaRecord);
    const bimiSvgTinyPsValid = evaluateBimiSvgTinyPs(input.bimiSvgText);
    const vmcDaysUntilExpiry = input.vmcDaysUntilExpiry ?? 90;
    const renewalAlert = vmcDaysUntilExpiry <= 30;
    const status: TlsBimiStatus = !mtaSts.valid
      ? 'invalid'
      : renewalAlert
        ? 'expiring_soon'
        : 'verified';

    const checksum = await sha256Hex(
      `${tenantId}|${id}|${input.idempotencyKey}|${input.domain}|${mtaSts.mode}|${mtaSts.valid}|${daneTlsaValid}|${bimiSvgTinyPsValid}|${vmcDaysUntilExpiry}|${renewalAlert}|${status}|1`,
    );

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f53_tls_bimi_checks
           (id, tenant_id, idempotency_key, domain, mta_sts_mode, mta_sts_valid,
            dane_tlsa_valid, bimi_svg_tiny_ps_valid, vmc_days_until_expiry,
            renewal_alert, status, version, audit_checksum, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 1, ?12, ?13, ?13)`,
      )
      .bind(
        id,
        tenantId,
        input.idempotencyKey,
        input.domain,
        mtaSts.mode,
        mtaSts.valid ? 1 : 0,
        daneTlsaValid ? 1 : 0,
        bimiSvgTinyPsValid ? 1 : 0,
        vmcDaysUntilExpiry,
        renewalAlert ? 1 : 0,
        status,
        checksum,
        ts,
      )
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f53_usage (tenant_id, total_verifications, total_renewal_alerts, updated_at)
         VALUES (?1, 1, ?2, ?3)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_verifications = total_verifications + 1,
           total_renewal_alerts = total_renewal_alerts + excluded.total_renewal_alerts,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, renewalAlert ? 1 : 0, ts)
      .run();

    return { record: await this.getById(tenantId, id), replayed: false };
  }

  async list(tenantId: string, limit = 50): Promise<TlsBimiCheckRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 200);
    const res = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f53_tls_bimi_checks
          WHERE tenant_id = ?1
          ORDER BY updated_at DESC
          LIMIT ?2`,
      )
      .bind(tenantId, safeLimit)
      .all<TlsBimiCheckRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<TlsBimiCheckRecord> {
    const row = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f53_tls_bimi_checks
          WHERE tenant_id = ?1 AND id = ?2`,
      )
      .bind(tenantId, id)
      .first<TlsBimiCheckRow>();
    if (!row) throw new TlsBimiCheckNotFoundError(id);
    return rowToRecord(row);
  }

  async update(tenantId: string, id: string, input: UpdateTlsBimiCheckInput): Promise<TlsBimiCheckRecord> {
    const existing = await this.getById(tenantId, id);
    if (existing.version !== input.expectedVersion) {
      throw new TlsBimiCheckConflictError(
        `Version conflict for TLS/BIMI check ${id}: expected ${input.expectedVersion}, actual ${existing.version}`,
      );
    }

    const nextVmcDays =
      input.vmcDaysUntilExpiry !== undefined ? input.vmcDaysUntilExpiry : existing.vmcDaysUntilExpiry;
    const nextRenewalAlert = nextVmcDays <= 30;
    const nextStatus: TlsBimiStatus =
      input.status ??
      (!existing.mtaStsValid ? 'invalid' : nextRenewalAlert ? 'expiring_soon' : 'verified');
    const nextVersion = existing.version + 1;
    const ts = new Date(this.now()).toISOString();
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${existing.domain}|${existing.mtaStsMode}|${existing.mtaStsValid}|${existing.daneTlsaValid}|${existing.bimiSvgTinyPsValid}|${nextVmcDays}|${nextRenewalAlert}|${nextStatus}|${nextVersion}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f53_tls_bimi_checks
            SET vmc_days_until_expiry = ?1,
                renewal_alert = ?2,
                status = ?3,
                version = ?4,
                audit_checksum = ?5,
                updated_at = ?6
          WHERE tenant_id = ?7 AND id = ?8 AND version = ?9`,
      )
      .bind(
        nextVmcDays,
        nextRenewalAlert ? 1 : 0,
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
      throw new TlsBimiCheckConflictError(`Concurrent modification detected for TLS/BIMI check ${id}.`);
    }

    if (!existing.renewalAlert && nextRenewalAlert) {
      await this.db
        .prepare(
          `INSERT INTO prod_r25_f53_usage (tenant_id, total_verifications, total_renewal_alerts, updated_at)
           VALUES (?1, 0, 1, ?2)
           ON CONFLICT(tenant_id) DO UPDATE SET
             total_renewal_alerts = total_renewal_alerts + 1,
             updated_at = excluded.updated_at`,
        )
        .bind(tenantId, ts)
        .run();
    }

    return this.getById(tenantId, id);
  }

  async delete(tenantId: string, id: string): Promise<void> {
    const res = await this.db
      .prepare(`DELETE FROM prod_r25_f53_tls_bimi_checks WHERE tenant_id = ?1 AND id = ?2`)
      .bind(tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new TlsBimiCheckNotFoundError(id);
    }
  }

  async getUsage(tenantId: string): Promise<TlsBimiUsageSummary> {
    const row = await this.db
      .prepare(
        `SELECT tenant_id, total_verifications, total_renewal_alerts, updated_at
           FROM prod_r25_f53_usage
          WHERE tenant_id = ?1`,
      )
      .bind(tenantId)
      .first<{
        tenant_id: string;
        total_verifications: number;
        total_renewal_alerts: number;
        updated_at: string;
      }>();
    return {
      tenantId,
      totalVerifications: Number(row?.total_verifications ?? 0),
      totalRenewalAlerts: Number(row?.total_renewal_alerts ?? 0),
      updatedAt: row?.updated_at ?? null,
    };
  }
}
