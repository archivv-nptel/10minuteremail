/**
 * Feature R25-F05: Automated DNSSEC/DKIM/DMARC Setup
 * Layer 1 & Layer 2 cryptographic engine, DNS record synthesizer, and tenant-isolated repository.
 */
import { constantTimeEqualStrings } from '../../auth/prod_auth_guard.ts';
import {
  R25_F05_FEATURE_ID,
  stripPemEnvelope,
  type DmarcPolicyLevel,
  type DnsAuthPolicyRecord,
  type DnsAuthUsageSummary,
  type StorageMode,
  type SynthesizedDnsRecords,
  type ValidatedCreateDnsPolicyInput,
  type ValidatedUpdateDnsPolicyInput,
  type VerificationStatus,
} from './automated_dnssec_dkim_dmarc_schema.ts';

export interface D1LikePreparedStatement {
  bind(...values: unknown[]): D1LikePreparedStatement;
  first<T = Record<string, unknown>>(): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<{ results: T[] }>;
  run(): Promise<{ success: boolean; meta?: { changes?: number } }>;
}

export interface D1LikeDatabase {
  prepare(query: string): D1LikePreparedStatement;
}

export interface DnsAuthPolicyRepositoryOptions {
  db?: D1LikeDatabase | null;
  auditSecret: string;
  now?: () => Date;
}

export interface HealthOutcome {
  featureId: string;
  status: 'healthy' | 'degraded';
  storageMode: StorageMode;
  degraded: boolean;
  policyCount: number;
  totalVerifications: number;
  serverLatencyMs: number;
}

export interface ListPoliciesOutcome {
  policies: DnsAuthPolicyRecord[];
  usage: DnsAuthUsageSummary;
  storageMode: StorageMode;
  degraded: boolean;
  serverLatencyMs: number;
}

export type CreatePolicyOutcome =
  | {
      ok: true;
      replayed: boolean;
      policy: DnsAuthPolicyRecord;
      usage: DnsAuthUsageSummary;
      storageMode: StorageMode;
      degraded: boolean;
      serverLatencyMs: number;
    }
  | {
      ok: false;
      status: 400;
      code: string;
      message: string;
      serverLatencyMs: number;
    };

export type UpdatePolicyOutcome =
  | {
      ok: true;
      policy: DnsAuthPolicyRecord;
      usage: DnsAuthUsageSummary;
      storageMode: StorageMode;
      degraded: boolean;
      serverLatencyMs: number;
    }
  | {
      ok: false;
      status: 400 | 404 | 409;
      code: string;
      message: string;
      currentVersion?: number;
      serverLatencyMs: number;
    };

export type DeletePolicyOutcome =
  | {
      ok: true;
      deletedPolicyId: string;
      usage: DnsAuthUsageSummary;
      storageMode: StorageMode;
      degraded: boolean;
      serverLatencyMs: number;
    }
  | {
      ok: false;
      status: 404;
      code: string;
      message: string;
      serverLatencyMs: number;
    };

export interface AuditCanonicalFields {
  tenantId: string;
  id: string;
  domain: string;
  dkimSelector: string;
  dmarcPolicy: DmarcPolicyLevel;
  dnssecDsDigest: string;
  verificationStatus: VerificationStatus;
  version: number;
  previousChecksum: string;
}

interface SqlPolicyRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  domain: string;
  dkim_selector: string;
  dkim_public_key_pem: string;
  dmarc_policy: DmarcPolicyLevel;
  dnssec_ds_digest: string;
  verification_status: VerificationStatus;
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

interface SqlUsageRow {
  tenant_id: string;
  total_verifications: number;
  updated_at: string;
}

export function hasDnsAuditSecret(value: unknown): value is string {
  return typeof value === 'string' && value.length >= 32 && value.trim() === value;
}

function requireDnsAuditSecret(value: unknown): string {
  if (!hasDnsAuditSecret(value)) throw new Error('R25_F05_AUDIT_SECRET_UNAVAILABLE');
  return value;
}

const AUDIT_GENESIS_CHECKSUM = 'GENESIS';

function bytesToHex(bytes: Uint8Array, upper: boolean): string {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return upper ? out.toUpperCase() : out;
}

function measureLatencyMs(startMs: number): number {
  const elapsed = Date.now() - startMs;
  return elapsed < 0 ? 0 : elapsed;
}

function compositePolicyKey(tenantId: string, policyId: string): string {
  return `${tenantId}::${policyId}`;
}

function compositeIdempotencyKey(tenantId: string, idempotencyKey: string): string {
  return `${tenantId}::${idempotencyKey}`;
}

export async function computeDnssecDsDigestSha256(
  domain: string,
  dkimSelector: string,
  publicKeyPem: string,
): Promise<string> {
  const canonicalKeyMaterial = `${domain.trim().toLowerCase()}|${dkimSelector.trim().toLowerCase()}|${stripPemEnvelope(publicKeyPem)}`;
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(canonicalKeyMaterial),
  );
  return bytesToHex(new Uint8Array(digest), true);
}

export function buildAuditCanonicalPayload(fields: AuditCanonicalFields): string {
  return [
    R25_F05_FEATURE_ID,
    fields.tenantId,
    fields.id,
    fields.domain,
    fields.dkimSelector,
    fields.dmarcPolicy,
    fields.dnssecDsDigest,
    fields.verificationStatus,
    String(fields.version),
    fields.previousChecksum,
  ].join('|');
}

export async function computeAuditHmacSha256(
  secret: string,
  canonicalPayload: string,
): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(requireDnsAuditSecret(secret)),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign(
    'HMAC',
    key,
    new TextEncoder().encode(canonicalPayload),
  );
  return bytesToHex(new Uint8Array(sig), false);
}

export async function verifyAuditHmacSha256(
  secret: string,
  canonicalPayload: string,
  expectedHex: string,
): Promise<boolean> {
  if (expectedHex.length !== 64) {
    return false;
  }
  const computed = await computeAuditHmacSha256(secret, canonicalPayload);
  return constantTimeEqualStrings(computed, expectedHex.toLowerCase());
}

export function synthesizeDnsRecords(params: {
  domain: string;
  dkimSelector: string;
  dkimPublicKeyPem: string;
  dmarcPolicy: DmarcPolicyLevel;
  dnssecDsDigest: string;
  dmarcRua?: string;
  spfInclude?: string;
}): SynthesizedDnsRecords {
  const keyBody = stripPemEnvelope(params.dkimPublicKeyPem);
  const keyTag = parseInt(params.dnssecDsDigest.slice(0, 4), 16) || 1;
  const rua = params.dmarcRua ?? `mailto:dmarc@${params.domain}`;
  const spfValue = params.spfInclude
    ? `v=spf1 include:${params.spfInclude} -all`
    : 'v=spf1 mx -all';

  return {
    spfTxt: {
      name: params.domain,
      type: 'TXT',
      value: spfValue,
      ttl: 3600,
    },
    dkimTxt: {
      name: `${params.dkimSelector}._domainkey.${params.domain}`,
      type: 'TXT',
      value: `v=DKIM1; k=rsa; p=${keyBody}`,
      ttl: 3600,
    },
    dmarcTxt: {
      name: `_dmarc.${params.domain}`,
      type: 'TXT',
      value: `v=DMARC1; p=${params.dmarcPolicy}; sp=${params.dmarcPolicy}; adkim=s; aspf=s; pct=100; rua=${rua}`,
      ttl: 3600,
    },
    dnssecDs: {
      name: params.domain,
      type: 'DS',
      keyTag,
      algorithm: 13,
      digestType: 2,
      digest: params.dnssecDsDigest,
      value: `${keyTag} 13 2 ${params.dnssecDsDigest}`,
      ttl: 3600,
    },
  };
}

export function evaluateDnsPolicyVerification(params: {
  dmarcPolicy: DmarcPolicyLevel;
  enforceStrict: boolean;
  dkimPublicKeyPem: string;
  dnssecDsDigest: string;
}): { ok: boolean; status: VerificationStatus; code?: string; reason?: string } {
  if (params.enforceStrict && params.dmarcPolicy === 'none') {
    return {
      ok: false,
      status: 'failed',
      code: 'WEAK_DMARC_POLICY',
      reason:
        'Fail-closed policy verification rejected DMARC p=none under enforceStrict mode.',
    };
  }
  if (stripPemEnvelope(params.dkimPublicKeyPem).length < 24) {
    return {
      ok: false,
      status: 'failed',
      code: 'INVALID_DKIM_PUBLIC_KEY',
      reason: 'DKIM public key material failed minimum length verification.',
    };
  }
  if (!/^[A-F0-9]{64}$/.test(params.dnssecDsDigest)) {
    return {
      ok: false,
      status: 'failed',
      code: 'INVALID_DNSSEC_DIGEST',
      reason: 'DNSSEC DS SHA-256 digest verification failed.',
    };
  }
  return { ok: true, status: 'verified' };
}

function hydrateRow(row: SqlPolicyRow): DnsAuthPolicyRecord {
  const records = synthesizeDnsRecords({
    domain: row.domain,
    dkimSelector: row.dkim_selector,
    dkimPublicKeyPem: row.dkim_public_key_pem,
    dmarcPolicy: row.dmarc_policy,
    dnssecDsDigest: row.dnssec_ds_digest,
  });
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    domain: row.domain,
    dkimSelector: row.dkim_selector,
    dkimPublicKeyPem: row.dkim_public_key_pem,
    dmarcPolicy: row.dmarc_policy,
    enforceStrict: row.dmarc_policy !== 'none',
    dnssecDsDigest: row.dnssec_ds_digest,
    verificationStatus: row.verification_status,
    records,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class DnsAuthPolicyRepository {
  private readonly db: D1LikeDatabase | null;
  private readonly auditSecret: string;
  private readonly now: () => Date;
  private readonly memoryPolicies = new Map<string, DnsAuthPolicyRecord>();
  private readonly idempotencyIndex = new Map<string, string>();
  private readonly deletedPolicyKeys = new Set<string>();
  private readonly usageByTenant = new Map<string, DnsAuthUsageSummary>();
  private readonly degradedTenants = new Set<string>();
  private readonly auditChainTips = new Map<string, string>();

  constructor(options: DnsAuthPolicyRepositoryOptions) {
    this.auditSecret = requireDnsAuditSecret(options?.auditSecret);
    this.db = options.db ?? null;
    this.now = options.now ?? (() => new Date());
  }

  public isTenantDegraded(tenantId: string): boolean {
    return this.degradedTenants.has(tenantId);
  }

  private resolveStorageMode(tenantId: string): StorageMode {
    if (!this.db || this.degradedTenants.has(tenantId)) {
      return 'local_fallback';
    }
    return 'd1';
  }

  private getOrInitLocalUsage(tenantId: string, timestamp: string): DnsAuthUsageSummary {
    const existing = this.usageByTenant.get(tenantId);
    if (existing) {
      return { ...existing };
    }
    const created: DnsAuthUsageSummary = {
      tenantId,
      totalVerifications: 0,
      updatedAt: timestamp,
    };
    this.usageByTenant.set(tenantId, created);
    return { ...created };
  }

  private incrementLocalUsage(tenantId: string, timestamp: string): DnsAuthUsageSummary {
    const current = this.getOrInitLocalUsage(tenantId, timestamp);
    const updated: DnsAuthUsageSummary = {
      tenantId,
      totalVerifications: current.totalVerifications + 1,
      updatedAt: timestamp,
    };
    this.usageByTenant.set(tenantId, updated);
    return { ...updated };
  }

  private async readUsageFromD1(
    tenantId: string,
    fallbackTimestamp: string,
  ): Promise<DnsAuthUsageSummary> {
    if (!this.db || this.degradedTenants.has(tenantId)) {
      return this.getOrInitLocalUsage(tenantId, fallbackTimestamp);
    }
    const row = await this.db
      .prepare(
        'SELECT tenant_id, total_verifications, updated_at FROM prod_r25_f05_usage WHERE tenant_id = ?',
      )
      .bind(tenantId)
      .first<SqlUsageRow>();
    if (!row) {
      return this.getOrInitLocalUsage(tenantId, fallbackTimestamp);
    }
    const summary: DnsAuthUsageSummary = {
      tenantId: row.tenant_id,
      totalVerifications: Number(row.total_verifications),
      updatedAt: row.updated_at,
    };
    this.usageByTenant.set(tenantId, summary);
    return { ...summary };
  }

  private async incrementUsage(
    tenantId: string,
    timestamp: string,
  ): Promise<DnsAuthUsageSummary> {
    if (this.db && !this.degradedTenants.has(tenantId)) {
      try {
        await this.db
          .prepare(
            `INSERT INTO prod_r25_f05_usage (tenant_id, total_verifications, updated_at)
             VALUES (?, 1, ?)
             ON CONFLICT(tenant_id) DO UPDATE SET
               total_verifications = total_verifications + 1,
               updated_at = excluded.updated_at`,
          )
          .bind(tenantId, timestamp)
          .run();
        return await this.readUsageFromD1(tenantId, timestamp);
      } catch {
        this.degradedTenants.add(tenantId);
      }
    }
    return this.incrementLocalUsage(tenantId, timestamp);
  }

  public async getHealth(tenantId: string): Promise<HealthOutcome> {
    const startMs = Date.now();
    const nowIso = this.now().toISOString();
    let policyCount = 0;
    let usage = this.getOrInitLocalUsage(tenantId, nowIso);

    if (this.db && !this.degradedTenants.has(tenantId)) {
      try {
        const listRes = await this.db
          .prepare(
            'SELECT COUNT(1) AS cnt FROM prod_r25_f05_dns_policies WHERE tenant_id = ?',
          )
          .bind(tenantId)
          .first<{ cnt: number }>();
        policyCount = Number(listRes?.cnt ?? 0);
        usage = await this.readUsageFromD1(tenantId, nowIso);
      } catch {
        this.degradedTenants.add(tenantId);
        policyCount = this.countLocalPolicies(tenantId);
        usage = this.getOrInitLocalUsage(tenantId, nowIso);
      }
    } else {
      policyCount = this.countLocalPolicies(tenantId);
    }

    const storageMode = this.resolveStorageMode(tenantId);
    const degraded = storageMode !== 'd1';
    return {
      featureId: R25_F05_FEATURE_ID,
      status: degraded ? 'degraded' : 'healthy',
      storageMode,
      degraded,
      policyCount,
      totalVerifications: usage.totalVerifications,
      serverLatencyMs: measureLatencyMs(startMs),
    };
  }

  private countLocalPolicies(tenantId: string): number {
    let count = 0;
    for (const rec of this.memoryPolicies.values()) {
      if (rec.tenantId === tenantId) {
        count += 1;
      }
    }
    return count;
  }

  private listLocalPolicies(tenantId: string): DnsAuthPolicyRecord[] {
    const items: DnsAuthPolicyRecord[] = [];
    for (const rec of this.memoryPolicies.values()) {
      if (rec.tenantId === tenantId) {
        items.push({ ...rec });
      }
    }
    items.sort((a, b) => b.updatedAt.localeCompare(a.updatedAt));
    return items;
  }

  public async listPolicies(tenantId: string): Promise<ListPoliciesOutcome> {
    const startMs = Date.now();
    const nowIso = this.now().toISOString();
    let policies: DnsAuthPolicyRecord[] = [];
    let usage = this.getOrInitLocalUsage(tenantId, nowIso);

    if (this.db && !this.degradedTenants.has(tenantId)) {
      try {
        const res = await this.db
          .prepare(
            `SELECT id, tenant_id, idempotency_key, domain, dkim_selector,
                    dkim_public_key_pem, dmarc_policy, dnssec_ds_digest,
                    verification_status, version, audit_checksum, created_at, updated_at
             FROM prod_r25_f05_dns_policies
             WHERE tenant_id = ?
             ORDER BY updated_at DESC`,
          )
          .bind(tenantId)
          .all<SqlPolicyRow>();
        policies = res.results.map(hydrateRow);
        usage = await this.readUsageFromD1(tenantId, nowIso);
      } catch {
        this.degradedTenants.add(tenantId);
        policies = this.listLocalPolicies(tenantId);
        usage = this.getOrInitLocalUsage(tenantId, nowIso);
      }
    } else {
      policies = this.listLocalPolicies(tenantId);
    }

    const degraded = this.degradedTenants.has(tenantId);
    return {
      policies,
      usage,
      storageMode: this.resolveStorageMode(tenantId),
      degraded,
      serverLatencyMs: measureLatencyMs(startMs),
    };
  }

  private async findByIdempotencyKey(
    tenantId: string,
    idempotencyKey: string,
  ): Promise<DnsAuthPolicyRecord | null> {
    const idemKey = compositeIdempotencyKey(tenantId, idempotencyKey);
    const mappedCompositeKey = this.idempotencyIndex.get(idemKey);
    if (mappedCompositeKey && !this.deletedPolicyKeys.has(mappedCompositeKey)) {
      const local = this.memoryPolicies.get(mappedCompositeKey);
      if (local) {
        return { ...local };
      }
    }

    if (this.db && !this.degradedTenants.has(tenantId)) {
      try {
        const row = await this.db
          .prepare(
            `SELECT id, tenant_id, idempotency_key, domain, dkim_selector,
                    dkim_public_key_pem, dmarc_policy, dnssec_ds_digest,
                    verification_status, version, audit_checksum, created_at, updated_at
             FROM prod_r25_f05_dns_policies
             WHERE tenant_id = ? AND idempotency_key = ?`,
          )
          .bind(tenantId, idempotencyKey)
          .first<SqlPolicyRow>();
        if (row) {
          const compKey = compositePolicyKey(tenantId, row.id);
          if (!this.deletedPolicyKeys.has(compKey)) {
            const hydrated = hydrateRow(row);
            this.memoryPolicies.set(compKey, hydrated);
            this.idempotencyIndex.set(idemKey, compKey);
            return { ...hydrated };
          }
        }
      } catch {
        this.degradedTenants.add(tenantId);
      }
    }

    return null;
  }

  private async findByCompositeId(
    tenantId: string,
    policyId: string,
  ): Promise<DnsAuthPolicyRecord | null> {
    const compKey = compositePolicyKey(tenantId, policyId);
    if (this.deletedPolicyKeys.has(compKey)) {
      return null;
    }

    if (this.db && !this.degradedTenants.has(tenantId)) {
      try {
        const row = await this.db
          .prepare(
            `SELECT id, tenant_id, idempotency_key, domain, dkim_selector,
                    dkim_public_key_pem, dmarc_policy, dnssec_ds_digest,
                    verification_status, version, audit_checksum, created_at, updated_at
             FROM prod_r25_f05_dns_policies
             WHERE tenant_id = ? AND id = ?`,
          )
          .bind(tenantId, policyId)
          .first<SqlPolicyRow>();
        if (row) {
          const hydrated = hydrateRow(row);
          const localCached = this.memoryPolicies.get(compKey);
          if (localCached) {
            hydrated.enforceStrict = localCached.enforceStrict;
            hydrated.dmarcRua = localCached.dmarcRua;
            hydrated.spfInclude = localCached.spfInclude;
          }
          this.memoryPolicies.set(compKey, hydrated);
          return { ...hydrated };
        }
        return null;
      } catch {
        this.degradedTenants.add(tenantId);
      }
    }

    const local = this.memoryPolicies.get(compKey);
    return local ? { ...local } : null;
  }

  public async createPolicy(
    tenantId: string,
    input: ValidatedCreateDnsPolicyInput,
    idempotencyKey: string,
  ): Promise<CreatePolicyOutcome> {
    const startMs = Date.now();
    const nowIso = this.now().toISOString();

    const existing = await this.findByIdempotencyKey(tenantId, idempotencyKey);
    if (existing) {
      const usage = await this.readUsageFromD1(tenantId, nowIso);
      const degraded = this.degradedTenants.has(tenantId);
      return {
        ok: true,
        replayed: true,
        policy: existing,
        usage,
        storageMode: this.resolveStorageMode(tenantId),
        degraded,
        serverLatencyMs: measureLatencyMs(startMs),
      };
    }

    const dnssecDsDigest = await computeDnssecDsDigestSha256(
      input.domain,
      input.dkimSelector,
      input.dkimPublicKeyPem,
    );

    const verification = evaluateDnsPolicyVerification({
      dmarcPolicy: input.dmarcPolicy,
      enforceStrict: input.enforceStrict,
      dkimPublicKeyPem: input.dkimPublicKeyPem,
      dnssecDsDigest,
    });

    if (!verification.ok) {
      return {
        ok: false,
        status: 400,
        code: verification.code ?? 'POLICY_VERIFICATION_FAILED',
        message: verification.reason ?? 'DNS authentication policy verification failed.',
        serverLatencyMs: measureLatencyMs(startMs),
      };
    }

    const policyId = `dnspol_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
    const previousChecksum =
      this.auditChainTips.get(tenantId) ?? AUDIT_GENESIS_CHECKSUM;
    const canonical = buildAuditCanonicalPayload({
      tenantId,
      id: policyId,
      domain: input.domain,
      dkimSelector: input.dkimSelector,
      dmarcPolicy: input.dmarcPolicy,
      dnssecDsDigest,
      verificationStatus: verification.status,
      version: 1,
      previousChecksum,
    });
    const auditChecksum = await computeAuditHmacSha256(this.auditSecret, canonical);

    const records = synthesizeDnsRecords({
      domain: input.domain,
      dkimSelector: input.dkimSelector,
      dkimPublicKeyPem: input.dkimPublicKeyPem,
      dmarcPolicy: input.dmarcPolicy,
      dnssecDsDigest,
      dmarcRua: input.dmarcRua,
      spfInclude: input.spfInclude,
    });

    const record: DnsAuthPolicyRecord = {
      id: policyId,
      tenantId,
      idempotencyKey,
      domain: input.domain,
      dkimSelector: input.dkimSelector,
      dkimPublicKeyPem: input.dkimPublicKeyPem,
      dmarcPolicy: input.dmarcPolicy,
      dmarcRua: input.dmarcRua,
      spfInclude: input.spfInclude,
      enforceStrict: input.enforceStrict,
      dnssecDsDigest,
      verificationStatus: verification.status,
      records,
      version: 1,
      auditChecksum,
      createdAt: nowIso,
      updatedAt: nowIso,
    };

    if (this.db && !this.degradedTenants.has(tenantId)) {
      try {
        await this.db
          .prepare(
            `INSERT INTO prod_r25_f05_dns_policies (
               id, tenant_id, idempotency_key, domain, dkim_selector,
               dkim_public_key_pem, dmarc_policy, dnssec_ds_digest,
               verification_status, version, audit_checksum, created_at, updated_at
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
          )
          .bind(
            record.id,
            record.tenantId,
            record.idempotencyKey,
            record.domain,
            record.dkimSelector,
            record.dkimPublicKeyPem,
            record.dmarcPolicy,
            record.dnssecDsDigest,
            record.verificationStatus,
            record.version,
            record.auditChecksum,
            record.createdAt,
            record.updatedAt,
          )
          .run();
      } catch {
        this.degradedTenants.add(tenantId);
      }
    }

    const compKey = compositePolicyKey(tenantId, policyId);
    this.memoryPolicies.set(compKey, record);
    this.idempotencyIndex.set(compositeIdempotencyKey(tenantId, idempotencyKey), compKey);
    this.auditChainTips.set(tenantId, auditChecksum);

    const usage = await this.incrementUsage(tenantId, nowIso);
    const degraded = this.degradedTenants.has(tenantId);

    return {
      ok: true,
      replayed: false,
      policy: { ...record },
      usage,
      storageMode: this.resolveStorageMode(tenantId),
      degraded,
      serverLatencyMs: measureLatencyMs(startMs),
    };
  }

  public async updatePolicy(
    tenantId: string,
    policyId: string,
    input: ValidatedUpdateDnsPolicyInput,
  ): Promise<UpdatePolicyOutcome> {
    const startMs = Date.now();
    const nowIso = this.now().toISOString();

    const existing = await this.findByCompositeId(tenantId, policyId);
    if (!existing) {
      return {
        ok: false,
        status: 404,
        code: 'POLICY_NOT_FOUND',
        message: `DNS policy "${policyId}" was not found for this tenant.`,
        serverLatencyMs: measureLatencyMs(startMs),
      };
    }

    if (existing.version !== input.expectedVersion) {
      return {
        ok: false,
        status: 409,
        code: 'VERSION_CONFLICT',
        message: `Optimistic lock failed: expected version ${input.expectedVersion}, current version is ${existing.version}.`,
        currentVersion: existing.version,
        serverLatencyMs: measureLatencyMs(startMs),
      };
    }

    const nextSelector = input.dkimSelector ?? existing.dkimSelector;
    const nextPublicKeyPem = input.dkimPublicKeyPem ?? existing.dkimPublicKeyPem;
    const nextDmarcPolicy = input.dmarcPolicy ?? existing.dmarcPolicy;
    const nextEnforceStrict = input.enforceStrict ?? existing.enforceStrict;
    const nextDmarcRua = input.dmarcRua ?? existing.dmarcRua;
    const nextSpfInclude = input.spfInclude ?? existing.spfInclude;

    const dnssecDsDigest = await computeDnssecDsDigestSha256(
      existing.domain,
      nextSelector,
      nextPublicKeyPem,
    );

    const verification = evaluateDnsPolicyVerification({
      dmarcPolicy: nextDmarcPolicy,
      enforceStrict: nextEnforceStrict,
      dkimPublicKeyPem: nextPublicKeyPem,
      dnssecDsDigest,
    });

    if (!verification.ok) {
      return {
        ok: false,
        status: 400,
        code: verification.code ?? 'POLICY_VERIFICATION_FAILED',
        message: verification.reason ?? 'DNS authentication policy verification failed.',
        serverLatencyMs: measureLatencyMs(startMs),
      };
    }

    const nextVersion = existing.version + 1;
    const canonical = buildAuditCanonicalPayload({
      tenantId,
      id: existing.id,
      domain: existing.domain,
      dkimSelector: nextSelector,
      dmarcPolicy: nextDmarcPolicy,
      dnssecDsDigest,
      verificationStatus: verification.status,
      version: nextVersion,
      previousChecksum: existing.auditChecksum,
    });
    const auditChecksum = await computeAuditHmacSha256(this.auditSecret, canonical);

    const records = synthesizeDnsRecords({
      domain: existing.domain,
      dkimSelector: nextSelector,
      dkimPublicKeyPem: nextPublicKeyPem,
      dmarcPolicy: nextDmarcPolicy,
      dnssecDsDigest,
      dmarcRua: nextDmarcRua,
      spfInclude: nextSpfInclude,
    });

    const updated: DnsAuthPolicyRecord = {
      ...existing,
      dkimSelector: nextSelector,
      dkimPublicKeyPem: nextPublicKeyPem,
      dmarcPolicy: nextDmarcPolicy,
      dmarcRua: nextDmarcRua,
      spfInclude: nextSpfInclude,
      enforceStrict: nextEnforceStrict,
      dnssecDsDigest,
      verificationStatus: verification.status,
      records,
      version: nextVersion,
      auditChecksum,
      updatedAt: nowIso,
    };

    if (this.db && !this.degradedTenants.has(tenantId)) {
      try {
        const res = await this.db
          .prepare(
            `UPDATE prod_r25_f05_dns_policies
             SET dkim_selector = ?,
                 dkim_public_key_pem = ?,
                 dmarc_policy = ?,
                 dnssec_ds_digest = ?,
                 verification_status = ?,
                 version = ?,
                 audit_checksum = ?,
                 updated_at = ?
             WHERE tenant_id = ? AND id = ? AND version = ?`,
          )
          .bind(
            updated.dkimSelector,
            updated.dkimPublicKeyPem,
            updated.dmarcPolicy,
            updated.dnssecDsDigest,
            updated.verificationStatus,
            updated.version,
            updated.auditChecksum,
            updated.updatedAt,
            tenantId,
            policyId,
            input.expectedVersion,
          )
          .run();
        if (res.meta && res.meta.changes === 0) {
          return {
            ok: false,
            status: 409,
            code: 'VERSION_CONFLICT',
            message: 'Concurrent update conflict detected while updating DNS policy.',
            serverLatencyMs: measureLatencyMs(startMs),
          };
        }
      } catch {
        this.degradedTenants.add(tenantId);
      }
    }

    const compKey = compositePolicyKey(tenantId, policyId);
    this.memoryPolicies.set(compKey, updated);
    this.auditChainTips.set(tenantId, auditChecksum);

    const usage = await this.incrementUsage(tenantId, nowIso);
    const degraded = this.degradedTenants.has(tenantId);

    return {
      ok: true,
      policy: { ...updated },
      usage,
      storageMode: this.resolveStorageMode(tenantId),
      degraded,
      serverLatencyMs: measureLatencyMs(startMs),
    };
  }

  public async deletePolicy(
    tenantId: string,
    policyId: string,
  ): Promise<DeletePolicyOutcome> {
    const startMs = Date.now();
    const nowIso = this.now().toISOString();

    const existing = await this.findByCompositeId(tenantId, policyId);
    if (!existing) {
      return {
        ok: false,
        status: 404,
        code: 'POLICY_NOT_FOUND',
        message: `DNS policy "${policyId}" was not found for this tenant.`,
        serverLatencyMs: measureLatencyMs(startMs),
      };
    }

    if (this.db && !this.degradedTenants.has(tenantId)) {
      try {
        await this.db
          .prepare(
            'DELETE FROM prod_r25_f05_dns_policies WHERE tenant_id = ? AND id = ?',
          )
          .bind(tenantId, policyId)
          .run();
      } catch {
        this.degradedTenants.add(tenantId);
      }
    }

    // Cascading delete across policy store and idempotency index; tombstone prevents resurrection.
    const compKey = compositePolicyKey(tenantId, policyId);
    this.memoryPolicies.delete(compKey);
    this.idempotencyIndex.delete(
      compositeIdempotencyKey(tenantId, existing.idempotencyKey),
    );
    this.deletedPolicyKeys.add(compKey);

    // Immutable usage accounting: DELETE never decrements totalVerifications.
    const usage = await this.readUsageFromD1(tenantId, nowIso);
    const degraded = this.degradedTenants.has(tenantId);

    return {
      ok: true,
      deletedPolicyId: policyId,
      usage,
      storageMode: this.resolveStorageMode(tenantId),
      degraded,
      serverLatencyMs: measureLatencyMs(startMs),
    };
  }

  public async verifyPolicyAuditSeal(
    record: DnsAuthPolicyRecord,
    previousChecksum: string = AUDIT_GENESIS_CHECKSUM,
  ): Promise<boolean> {
    const canonical = buildAuditCanonicalPayload({
      tenantId: record.tenantId,
      id: record.id,
      domain: record.domain,
      dkimSelector: record.dkimSelector,
      dmarcPolicy: record.dmarcPolicy,
      dnssecDsDigest: record.dnssecDsDigest,
      verificationStatus: record.verificationStatus,
      version: record.version,
      previousChecksum,
    });
    return await verifyAuditHmacSha256(
      this.auditSecret,
      canonical,
      record.auditChecksum,
    );
  }
}
