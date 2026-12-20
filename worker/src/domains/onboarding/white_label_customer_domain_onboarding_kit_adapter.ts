import type {
  CreateDomainOnboardingInput,
  DomainOnboardingRecord,
  DomainOnboardingStatus,
  DomainOnboardingUsageSummary,
  UpdateDomainOnboardingInput,
} from './white_label_customer_domain_onboarding_kit_schema.ts';

export class DomainOnboardingNotFoundError extends Error {
  constructor(id: string) {
    super(`Domain onboarding record not found: ${id}`);
    this.name = 'DomainOnboardingNotFoundError';
  }
}

export class DomainOnboardingConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DomainOnboardingConflictError';
  }
}

interface DomainOnboardingRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  customer_domain: string;
  dkim_selector: string;
  dkim_public_key_hint: string;
  domain_connect_provider: string;
  propagation_webhook_url: string | null;
  spf_verified: number;
  dkim_verified: number;
  dmarc_verified: number;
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

function rowToRecord(row: DomainOnboardingRow): DomainOnboardingRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    customerDomain: row.customer_domain,
    dkimSelector: row.dkim_selector,
    dkimPublicKeyHint: row.dkim_public_key_hint,
    domainConnectProvider: row.domain_connect_provider,
    propagationWebhookUrl: row.propagation_webhook_url ?? null,
    spfVerified: Number(row.spf_verified) === 1,
    dkimVerified: Number(row.dkim_verified) === 1,
    dmarcVerified: Number(row.dmarc_verified) === 1,
    status: row.status as DomainOnboardingStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class DomainOnboardingRepository {
  private readonly db: D1Database;
  private readonly now: () => number;

  constructor(db: D1Database, now: () => number = () => Date.now()) {
    this.db = db;
    this.now = now;
  }

  async create(
    tenantId: string,
    input: CreateDomainOnboardingInput,
  ): Promise<{ record: DomainOnboardingRecord; replayed: boolean }> {
    const existing = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f64_domain_onboarding
          WHERE tenant_id = ?1 AND idempotency_key = ?2`,
      )
      .bind(tenantId, input.idempotencyKey)
      .first<DomainOnboardingRow>();
    if (existing) {
      return { record: rowToRecord(existing), replayed: true };
    }

    const id = `dom_${crypto.randomUUID()}`;
    const ts = new Date(this.now()).toISOString();
    const dkimSelector = input.dkimSelector || 'remail1';
    const domainConnectProvider = input.domainConnectProvider || 'auto';
    const propagationWebhookUrl = input.propagationWebhookUrl ?? null;

    const dkimDigest = await sha256Hex(`${tenantId}|${input.customerDomain}|${dkimSelector}|dkim`);
    const dkimPublicKeyHint = `v=DKIM1; k=rsa; p=${dkimDigest.slice(0, 32)}`;

    const checksum = await sha256Hex(
      `${tenantId}|${id}|${input.idempotencyKey}|${input.customerDomain}|${dkimSelector}|${dkimPublicKeyHint}|${domainConnectProvider}|${propagationWebhookUrl ?? ''}|pending_dns|1`,
    );

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f64_domain_onboarding
           (id, tenant_id, idempotency_key, customer_domain, dkim_selector, dkim_public_key_hint,
            domain_connect_provider, propagation_webhook_url, spf_verified, dkim_verified, dmarc_verified,
            status, version, audit_checksum, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, 0, 0, 'pending_dns', 1, ?9, ?10, ?10)`,
      )
      .bind(
        id,
        tenantId,
        input.idempotencyKey,
        input.customerDomain,
        dkimSelector,
        dkimPublicKeyHint,
        domainConnectProvider,
        propagationWebhookUrl,
        checksum,
        ts,
      )
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f64_usage (tenant_id, total_domains_started, total_domains_verified, updated_at)
         VALUES (?1, 1, 0, ?2)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_domains_started = total_domains_started + 1,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, ts)
      .run();

    const record = await this.getById(tenantId, id);
    return { record, replayed: false };
  }

  async list(tenantId: string, limit = 50): Promise<DomainOnboardingRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 200);
    const res = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f64_domain_onboarding
          WHERE tenant_id = ?1
          ORDER BY updated_at DESC
          LIMIT ?2`,
      )
      .bind(tenantId, safeLimit)
      .all<DomainOnboardingRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<DomainOnboardingRecord> {
    const row = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f64_domain_onboarding
          WHERE tenant_id = ?1 AND id = ?2`,
      )
      .bind(tenantId, id)
      .first<DomainOnboardingRow>();
    if (!row) throw new DomainOnboardingNotFoundError(id);
    return rowToRecord(row);
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateDomainOnboardingInput,
  ): Promise<DomainOnboardingRecord> {
    const existing = await this.getById(tenantId, id);
    if (existing.version !== input.expectedVersion) {
      throw new DomainOnboardingConflictError(
        `Version conflict for domain onboarding ${id}: expected ${input.expectedVersion}, actual ${existing.version}`,
      );
    }

    const nextSpf = input.spfVerified ?? existing.spfVerified;
    const nextDkim = input.dkimVerified ?? existing.dkimVerified;
    const nextDmarc = input.dmarcVerified ?? existing.dmarcVerified;
    const allDnsVerified = nextSpf && nextDkim && nextDmarc;

    const nextStatus: DomainOnboardingStatus = allDnsVerified
      ? 'verified'
      : (input.status ?? existing.status);

    const promotedToVerified = existing.status !== 'verified' && nextStatus === 'verified';
    const nextVersion = existing.version + 1;
    const ts = new Date(this.now()).toISOString();
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${existing.customerDomain}|${nextSpf}|${nextDkim}|${nextDmarc}|${nextStatus}|${nextVersion}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f64_domain_onboarding
            SET spf_verified = ?1,
                dkim_verified = ?2,
                dmarc_verified = ?3,
                status = ?4,
                version = ?5,
                audit_checksum = ?6,
                updated_at = ?7
          WHERE tenant_id = ?8 AND id = ?9 AND version = ?10`,
      )
      .bind(
        nextSpf ? 1 : 0,
        nextDkim ? 1 : 0,
        nextDmarc ? 1 : 0,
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
      throw new DomainOnboardingConflictError(
        `Concurrent modification detected for domain onboarding ${id}.`,
      );
    }

    if (promotedToVerified) {
      await this.db
        .prepare(
          `INSERT INTO prod_r25_f64_usage (tenant_id, total_domains_started, total_domains_verified, updated_at)
           VALUES (?1, 0, 1, ?2)
           ON CONFLICT(tenant_id) DO UPDATE SET
             total_domains_verified = total_domains_verified + 1,
             updated_at = excluded.updated_at`,
        )
        .bind(tenantId, ts)
        .run();
    }

    return this.getById(tenantId, id);
  }

  async delete(tenantId: string, id: string): Promise<void> {
    const res = await this.db
      .prepare(`DELETE FROM prod_r25_f64_domain_onboarding WHERE tenant_id = ?1 AND id = ?2`)
      .bind(tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new DomainOnboardingNotFoundError(id);
    }
  }

  async getUsage(tenantId: string): Promise<DomainOnboardingUsageSummary> {
    const row = await this.db
      .prepare(
        `SELECT tenant_id, total_domains_started, total_domains_verified, updated_at
           FROM prod_r25_f64_usage
          WHERE tenant_id = ?1`,
      )
      .bind(tenantId)
      .first<{
        tenant_id: string;
        total_domains_started: number;
        total_domains_verified: number;
        updated_at: string;
      }>();
    return {
      tenantId,
      totalDomainsStarted: Number(row?.total_domains_started ?? 0),
      totalDomainsVerified: Number(row?.total_domains_verified ?? 0),
      updatedAt: row?.updated_at ?? null,
    };
  }
}
