import {
  validateCreateFeatureFlagInput,
  validateUpdateFeatureFlagInput,
  validateEvaluateFeatureFlagInput,
  validateVariantReferences,
  type CreateFeatureFlagInput,
  type EvaluateFeatureFlagInput,
  type FeatureFlagRecord,
  type FlagEvaluationResult,
  type FlagStatus,
  type FlagVariant,
  type TargetingRule,
  type UpdateFeatureFlagInput,
} from './r16_feature_flags_controlled_rollout_sdk_schema.ts';

export class FeatureFlagConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'FeatureFlagConflictError';
  }
}

export class FeatureFlagNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'FeatureFlagNotFoundError';
  }
}

interface FlagRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  flag_key: string;
  rollout_percentage: number;
  salt: string;
  variants_json: string;
  targeting_rules_json: string;
  default_variant: string;
  status: string;
  audit_checksum: string;
  flag_hmac: string;
  version: number;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

function toHex(buf: ArrayBuffer): string {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
  return toHex(digest);
}

export async function hmacSha256Hex(secret: string, payload: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(payload));
  return toHex(sig);
}

/**
 * Standard 32-bit MurmurHash3 (x86_32) for deterministic sticky rollout bucketing (< 2ms SLA).
 */
export function murmurHash3_32(input: string, seed = 0): number {
  const data = new TextEncoder().encode(input);
  let h1 = seed >>> 0;
  const c1 = 0xcc9e2d51;
  const c2 = 0x1b873593;
  const nblocks = Math.floor(data.length / 4);

  for (let i = 0; i < nblocks; i += 1) {
    const idx = i * 4;
    let k1 =
      (data[idx] & 0xff) |
      ((data[idx + 1] & 0xff) << 8) |
      ((data[idx + 2] & 0xff) << 16) |
      ((data[idx + 3] & 0xff) << 24);

    k1 = Math.imul(k1, c1);
    k1 = (k1 << 15) | (k1 >>> 17);
    k1 = Math.imul(k1, c2);

    h1 ^= k1;
    h1 = (h1 << 13) | (h1 >>> 19);
    h1 = (Math.imul(h1, 5) + 0xe6546b64) >>> 0;
  }

  const tailIdx = nblocks * 4;
  let k1 = 0;
  switch (data.length & 3) {
    case 3:
      k1 ^= (data[tailIdx + 2] & 0xff) << 16;
    // falls through
    case 2:
      k1 ^= (data[tailIdx + 1] & 0xff) << 8;
    // falls through
    case 1:
      k1 ^= data[tailIdx] & 0xff;
      k1 = Math.imul(k1, c1);
      k1 = (k1 << 15) | (k1 >>> 17);
      k1 = Math.imul(k1, c2);
      h1 ^= k1;
      break;
    default:
      break;
  }

  h1 ^= data.length;
  h1 ^= h1 >>> 16;
  h1 = Math.imul(h1, 0x85ebca6b);
  h1 ^= h1 >>> 13;
  h1 = Math.imul(h1, 0xc2b2ae35);
  h1 ^= h1 >>> 16;

  return h1 >>> 0;
}

export function evaluateFeatureFlag(
  record: FeatureFlagRecord,
  input: EvaluateFeatureFlagInput,
): FlagEvaluationResult {
  const started = Date.now();
  const context = validateEvaluateFeatureFlagInput(input);
  if (!context.ok) throw new TypeError(context.message);
  input = context.value;
  const config = validateVariantReferences(record.variants, record.defaultVariant, record.targetingRules);
  if (!config.ok) throw new TypeError(config.message);
  const hash = murmurHash3_32(`${record.tenantId}:${record.flagKey}:${record.salt}:${input.subjectId}`, 1337);
  const bucket = hash % 100;

  if (record.status !== 'active') {
    return {
      flagKey: record.flagKey,
      subjectId: input.subjectId,
      bucket,
      inRollout: false,
      assignedVariant: record.defaultVariant,
      reason: 'paused',
      evalLatencyMs: Math.max(0, Date.now() - started),
    };
  }

  const attrs = input.attributes ?? {};
  for (const rule of record.targetingRules) {
    if (Object.hasOwn(attrs, rule.attribute) && attrs[rule.attribute] === rule.equals) {
      return {
        flagKey: record.flagKey,
        subjectId: input.subjectId,
        bucket,
        inRollout: true,
        assignedVariant: rule.variant,
        reason: 'targeting_rule',
        evalLatencyMs: Math.max(0, Date.now() - started),
      };
    }
  }

  if (bucket >= record.rolloutPercentage) {
    return {
      flagKey: record.flagKey,
      subjectId: input.subjectId,
      bucket,
      inRollout: false,
      assignedVariant: record.defaultVariant,
      reason: 'outside_rollout',
      evalLatencyMs: Math.max(0, Date.now() - started),
    };
  }

  const totalWeight = record.variants.reduce((acc, v) => acc + v.weight, 0);
  const variantHash = murmurHash3_32(
    `variant:${record.tenantId}:${record.flagKey}:${record.salt}:${input.subjectId}`,
    4242,
  );
  let target = variantHash % Math.max(1, totalWeight);
  let assigned = record.defaultVariant;
  for (const v of record.variants) {
    if (target < v.weight) {
      assigned = v.key;
      break;
    }
    target -= v.weight;
  }

  return {
    flagKey: record.flagKey,
    subjectId: input.subjectId,
    bucket,
    inRollout: true,
    assignedVariant: assigned,
    reason: 'rollout_bucket',
    evalLatencyMs: Math.max(0, Date.now() - started),
  };
}

function mapRow(row: FlagRow): FeatureFlagRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    flagKey: row.flag_key,
    rolloutPercentage: row.rollout_percentage,
    salt: row.salt,
    variants: JSON.parse(row.variants_json) as FlagVariant[],
    targetingRules: JSON.parse(row.targeting_rules_json) as TargetingRule[],
    defaultVariant: row.default_variant,
    status: row.status as FlagStatus,
    auditChecksum: row.audit_checksum,
    flagHmac: row.flag_hmac,
    version: row.version,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

const SELECT_COLS = [
  'id',
  'tenant_id',
  'idempotency_key',
  'flag_key',
  'rollout_percentage',
  'salt',
  'variants_json',
  'targeting_rules_json',
  'default_variant',
  'status',
  'audit_checksum',
  'flag_hmac',
  'version',
  'created_at',
  'updated_at',
  'deleted_at',
].join(', ');

export class FeatureFlagRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    if (!signingSecret || signingSecret.trim().length < 8) {
      throw new Error('FeatureFlagRepository requires a non-empty signing secret (>= 8 chars).');
    }
    this.db = db;
    this.signingSecret = signingSecret;
  }

  private async recordUsage(
    tenantId: string,
    flagId: string | null,
    action: string,
    latencyMs: number,
  ): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO f25_flags_usage_ledger (id, tenant_id, flag_id, action, latency_ms, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        crypto.randomUUID(),
        tenantId,
        flagId,
        action,
        Math.max(0, Math.round(latencyMs)),
        new Date().toISOString(),
      )
      .run();
  }

  async create(
    tenantId: string,
    input: CreateFeatureFlagInput,
    idempotencyKey?: string | null,
  ): Promise<{ record: FeatureFlagRecord; deduplicated: boolean }> {
    const checked = validateCreateFeatureFlagInput(input);
    if (!checked.ok) throw new TypeError(checked.message);
    input = checked.value;
    const started = Date.now();
    const cleanKey = idempotencyKey?.trim() || null;
    if (cleanKey) {
      const existing = await this.db
        .prepare(
          `SELECT ${SELECT_COLS} FROM f25_experiment_assignments
           WHERE tenant_id = ? AND idempotency_key = ? AND deleted_at IS NULL`,
        )
        .bind(tenantId, cleanKey)
        .first<FlagRow>();
      if (existing) {
        await this.recordUsage(tenantId, existing.id, 'create_deduplicated', Date.now() - started);
        return { record: mapRow(existing), deduplicated: true };
      }
    }

    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    const salt = input.salt ?? `salt_${id.slice(0, 8)}`;
    const variantsJson = JSON.stringify(input.variants);
    const rulesJson = JSON.stringify(input.targetingRules ?? []);
    const payload = `${tenantId}:${id}:${input.flagKey}:${input.rolloutPercentage}:${salt}:${variantsJson}:${rulesJson}:${input.defaultVariant}:active:1`;
    const auditChecksum = await sha256Hex(payload);
    const flagHmac = await hmacSha256Hex(this.signingSecret, `${payload}:${auditChecksum}`);

    await this.db
      .prepare(
        `INSERT INTO f25_experiment_assignments (
          id, tenant_id, idempotency_key, flag_key, rollout_percentage, salt,
          variants_json, targeting_rules_json, default_variant, status,
          audit_checksum, flag_hmac, version, created_at, updated_at, deleted_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, 1, ?, ?, NULL)`,
      )
      .bind(
        id,
        tenantId,
        cleanKey,
        input.flagKey,
        input.rolloutPercentage,
        salt,
        variantsJson,
        rulesJson,
        input.defaultVariant,
        auditChecksum,
        flagHmac,
        now,
        now,
      )
      .run();

    const created = await this.getById(tenantId, id);
    if (!created) {
      throw new Error('Failed to read back created feature flag.');
    }
    await this.recordUsage(tenantId, id, 'create', Date.now() - started);
    return { record: created, deduplicated: false };
  }

  async list(tenantId: string, limit = 50): Promise<FeatureFlagRecord[]> {
    const safeLimit = Math.min(Math.max(1, Math.trunc(limit)), 200);
    const res = await this.db
      .prepare(
        `SELECT ${SELECT_COLS} FROM f25_experiment_assignments
         WHERE tenant_id = ? AND deleted_at IS NULL
         ORDER BY created_at DESC LIMIT ?`,
      )
      .bind(tenantId, safeLimit)
      .all<FlagRow>();
    return (res.results ?? []).map(mapRow);
  }

  async getById(tenantId: string, id: string): Promise<FeatureFlagRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT ${SELECT_COLS} FROM f25_experiment_assignments
         WHERE id = ? AND tenant_id = ? AND deleted_at IS NULL`,
      )
      .bind(id, tenantId)
      .first<FlagRow>();
    return row ? mapRow(row) : null;
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateFeatureFlagInput,
  ): Promise<FeatureFlagRecord> {
    const started = Date.now();
    const existing = await this.getById(tenantId, id);
    if (!existing) {
      throw new FeatureFlagNotFoundError(`Feature flag ${id} not found for tenant ${tenantId}.`);
    }
    if (existing.version !== input.expectedVersion) {
      throw new FeatureFlagConflictError(
        `Version conflict on feature flag ${id}: expected ${input.expectedVersion}, actual ${existing.version}.`,
      );
    }

    const checked = validateUpdateFeatureFlagInput(input);
    if (!checked.ok) throw new TypeError(checked.message);
    input = checked.value;
    const nextRollout = input.rolloutPercentage ?? existing.rolloutPercentage;
    const nextVariants = input.variants ?? existing.variants;
    const nextRules = input.targetingRules ?? existing.targetingRules;
    const nextDefault = input.defaultVariant ?? existing.defaultVariant;
    const references = validateVariantReferences(nextVariants, nextDefault, nextRules);
    if (!references.ok) throw new TypeError(references.message);
    const nextStatus = input.status ?? existing.status;
    const nextVersion = existing.version + 1;
    const now = new Date().toISOString();
    const variantsJson = JSON.stringify(nextVariants);
    const rulesJson = JSON.stringify(nextRules);
    const payload = `${tenantId}:${id}:${existing.flagKey}:${nextRollout}:${existing.salt}:${variantsJson}:${rulesJson}:${nextDefault}:${nextStatus}:${nextVersion}`;
    const auditChecksum = await sha256Hex(payload);
    const flagHmac = await hmacSha256Hex(this.signingSecret, `${payload}:${auditChecksum}`);

    const res = await this.db
      .prepare(
        `UPDATE f25_experiment_assignments
         SET rollout_percentage = ?, variants_json = ?, targeting_rules_json = ?,
             default_variant = ?, status = ?, audit_checksum = ?, flag_hmac = ?,
             version = ?, updated_at = ?
         WHERE id = ? AND tenant_id = ? AND version = ? AND deleted_at IS NULL`,
      )
      .bind(
        nextRollout,
        variantsJson,
        rulesJson,
        nextDefault,
        nextStatus,
        auditChecksum,
        flagHmac,
        nextVersion,
        now,
        id,
        tenantId,
        input.expectedVersion,
      )
      .run();

    const changes = Number((res as unknown as { meta?: { changes?: number } }).meta?.changes ?? 0);
    if (changes === 0) {
      throw new FeatureFlagConflictError(`Concurrent modification detected on feature flag ${id}.`);
    }

    const updated = await this.getById(tenantId, id);
    if (!updated) {
      throw new FeatureFlagNotFoundError(`Feature flag ${id} disappeared after update.`);
    }
    await this.recordUsage(tenantId, id, 'update', Date.now() - started);
    return updated;
  }

  async evaluate(
    tenantId: string,
    id: string,
    input: EvaluateFeatureFlagInput,
  ): Promise<FlagEvaluationResult> {
    const started = Date.now();
    const record = await this.getById(tenantId, id);
    if (!record) {
      throw new FeatureFlagNotFoundError(`Feature flag ${id} not found for tenant ${tenantId}.`);
    }
    const result = evaluateFeatureFlag(record, input);
    await this.recordUsage(tenantId, id, 'evaluate', Date.now() - started);
    return result;
  }

  async softDelete(tenantId: string, id: string): Promise<boolean> {
    const started = Date.now();
    const now = new Date().toISOString();
    const res = await this.db
      .prepare(
        `UPDATE f25_experiment_assignments
         SET deleted_at = ?, updated_at = ?
         WHERE id = ? AND tenant_id = ? AND deleted_at IS NULL`,
      )
      .bind(now, now, id, tenantId)
      .run();
    const changes = Number((res as unknown as { meta?: { changes?: number } }).meta?.changes ?? 0);
    if (changes > 0) {
      await this.recordUsage(tenantId, id, 'delete', Date.now() - started);
      return true;
    }
    return false;
  }

  async countUsageEvents(tenantId: string): Promise<number> {
    const row = await this.db
      .prepare('SELECT COUNT(*) AS cnt FROM f25_flags_usage_ledger WHERE tenant_id = ?')
      .bind(tenantId)
      .first<{ cnt: number }>();
    return Number(row?.cnt ?? 0);
  }
}
