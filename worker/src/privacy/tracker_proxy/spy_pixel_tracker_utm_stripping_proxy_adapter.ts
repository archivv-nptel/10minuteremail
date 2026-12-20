import {
  DEFAULT_PROXY_BASE_URL,
  type CreateTrackerPolicyInput,
  type SanitizeHtmlResult,
  type TrackerProxyStatus,
  type TrackerProxyUsageSummary,
  type TrackerSanitizePolicyRecord,
  type UpdateTrackerPolicyInput,
} from './spy_pixel_tracker_utm_stripping_proxy_schema.ts';

export class TrackerPolicyNotFoundError extends Error {
  constructor(id: string) {
    super(`Tracker proxy policy not found: ${id}`);
    this.name = 'TrackerPolicyNotFoundError';
  }
}

export class TrackerPolicyConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'TrackerPolicyConflictError';
  }
}

interface TrackerPolicyRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  policy_name: string;
  strip_utm_params: number;
  block_one_by_one_pixels: number;
  proxy_remote_images: number;
  proxy_base_url: string;
  status: string;
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

const TRACKER_PARAM_NAMES = new Set(['fbclid', 'gclid', 'mc_eid']);
const TRACKER_URL_RE = /(?:\/open\b|\/track\b|pixel\.gif)/i;
const IMG_TAG_RE = /<img\b[^>]*>/gi;
const HREF_ATTR_RE = /\bhref\s*=\s*(?:"([^"]*)"|'([^']*)')/gi;
const SRC_ATTR_RE = /\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)')/i;
const WIDTH_ATTR_RE = /\bwidth\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i;
const HEIGHT_ATTR_RE = /\bheight\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i;
const STYLE_ATTR_RE = /\bstyle\s*=\s*(?:"([^"]*)"|'([^']*)')/i;

async function sha256Hex(payload: string): Promise<string> {
  const bytes = new TextEncoder().encode(payload);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function rowToRecord(row: TrackerPolicyRow): TrackerSanitizePolicyRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    policyName: row.policy_name,
    stripUtmParams: Boolean(row.strip_utm_params),
    blockOneByOnePixels: Boolean(row.block_one_by_one_pixels),
    proxyRemoteImages: Boolean(row.proxy_remote_images),
    proxyBaseUrl: row.proxy_base_url,
    status: row.status as TrackerProxyStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function isTinyDimension(raw: string | undefined): boolean {
  if (!raw) return false;
  const cleaned = raw.trim().toLowerCase().replace(/px$/, '');
  return cleaned === '0' || cleaned === '1';
}

function isTrackingPixelTag(imgTag: string): boolean {
  const widthMatch = imgTag.match(WIDTH_ATTR_RE);
  const heightMatch = imgTag.match(HEIGHT_ATTR_RE);
  const widthVal = widthMatch?.[1] ?? widthMatch?.[2] ?? widthMatch?.[3];
  const heightVal = heightMatch?.[1] ?? heightMatch?.[2] ?? heightMatch?.[3];
  if (isTinyDimension(widthVal) && isTinyDimension(heightVal)) {
    return true;
  }

  const styleMatch = imgTag.match(STYLE_ATTR_RE);
  const styleVal = styleMatch?.[1] ?? styleMatch?.[2] ?? '';
  if (styleVal) {
    const sw = styleVal.match(/\bwidth\s*:\s*([0-9]+(?:px)?)/i)?.[1];
    const sh = styleVal.match(/\bheight\s*:\s*([0-9]+(?:px)?)/i)?.[1];
    if (isTinyDimension(sw) && isTinyDimension(sh)) {
      return true;
    }
  }

  const srcMatch = imgTag.match(SRC_ATTR_RE);
  const srcVal = srcMatch?.[1] ?? srcMatch?.[2] ?? '';
  if (srcVal && TRACKER_URL_RE.test(srcVal)) {
    return true;
  }

  return false;
}

function isTrackingParam(name: string): boolean {
  const lower = name.toLowerCase();
  return lower.startsWith('utm_') || TRACKER_PARAM_NAMES.has(lower);
}

export class TrackerProxyRepository {
  private readonly db: D1Database;
  private readonly now: () => number;

  constructor(db: D1Database, now: () => number = () => Date.now()) {
    this.db = db;
    this.now = now;
  }

  async create(
    tenantId: string,
    input: CreateTrackerPolicyInput,
  ): Promise<{ record: TrackerSanitizePolicyRecord; replayed: boolean }> {
    const existing = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f49_tracker_policies
          WHERE tenant_id = ?1 AND idempotency_key = ?2`,
      )
      .bind(tenantId, input.idempotencyKey)
      .first<TrackerPolicyRow>();
    if (existing) {
      return { record: rowToRecord(existing), replayed: true };
    }

    const id = `trp_${crypto.randomUUID()}`;
    const ts = new Date(this.now()).toISOString();
    const stripUtmParams = input.stripUtmParams === undefined ? 1 : input.stripUtmParams ? 1 : 0;
    const blockOneByOnePixels =
      input.blockOneByOnePixels === undefined ? 1 : input.blockOneByOnePixels ? 1 : 0;
    const proxyRemoteImages =
      input.proxyRemoteImages === undefined ? 1 : input.proxyRemoteImages ? 1 : 0;
    const proxyBaseUrl = input.proxyBaseUrl ?? DEFAULT_PROXY_BASE_URL;
    const status: TrackerProxyStatus = 'active';
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${input.idempotencyKey}|${input.policyName}|${stripUtmParams}|${blockOneByOnePixels}|${proxyRemoteImages}|${proxyBaseUrl}|${status}|1`,
    );

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f49_tracker_policies
           (id, tenant_id, idempotency_key, policy_name, strip_utm_params,
            block_one_by_one_pixels, proxy_remote_images, proxy_base_url,
            status, version, audit_checksum, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 1, ?10, ?11, ?11)`,
      )
      .bind(
        id,
        tenantId,
        input.idempotencyKey,
        input.policyName,
        stripUtmParams,
        blockOneByOnePixels,
        proxyRemoteImages,
        proxyBaseUrl,
        status,
        checksum,
        ts,
      )
      .run();

    const created = await this.getById(tenantId, id);
    return { record: created, replayed: false };
  }

  async list(tenantId: string, limit = 50): Promise<TrackerSanitizePolicyRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 200);
    const res = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f49_tracker_policies
          WHERE tenant_id = ?1
          ORDER BY updated_at DESC
          LIMIT ?2`,
      )
      .bind(tenantId, safeLimit)
      .all<TrackerPolicyRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<TrackerSanitizePolicyRecord> {
    const row = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f49_tracker_policies
          WHERE tenant_id = ?1 AND id = ?2`,
      )
      .bind(tenantId, id)
      .first<TrackerPolicyRow>();
    if (!row) throw new TrackerPolicyNotFoundError(id);
    return rowToRecord(row);
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateTrackerPolicyInput,
  ): Promise<TrackerSanitizePolicyRecord> {
    const existing = await this.getById(tenantId, id);
    if (existing.version !== input.expectedVersion) {
      throw new TrackerPolicyConflictError(
        `Version conflict for tracker policy ${id}: expected ${input.expectedVersion}, actual ${existing.version}`,
      );
    }

    const nextPolicyName = input.policyName !== undefined ? input.policyName : existing.policyName;
    const nextStripUtm =
      input.stripUtmParams !== undefined ? input.stripUtmParams : existing.stripUtmParams;
    const nextBlockPixels =
      input.blockOneByOnePixels !== undefined
        ? input.blockOneByOnePixels
        : existing.blockOneByOnePixels;
    const nextProxyImages =
      input.proxyRemoteImages !== undefined ? input.proxyRemoteImages : existing.proxyRemoteImages;
    const nextStatus = input.status !== undefined ? input.status : existing.status;
    const nextVersion = existing.version + 1;
    const ts = new Date(this.now()).toISOString();
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${nextPolicyName}|${nextStripUtm ? 1 : 0}|${nextBlockPixels ? 1 : 0}|${nextProxyImages ? 1 : 0}|${existing.proxyBaseUrl}|${nextStatus}|${nextVersion}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f49_tracker_policies
            SET policy_name = ?1,
                strip_utm_params = ?2,
                block_one_by_one_pixels = ?3,
                proxy_remote_images = ?4,
                status = ?5,
                version = ?6,
                audit_checksum = ?7,
                updated_at = ?8
          WHERE tenant_id = ?9 AND id = ?10 AND version = ?11`,
      )
      .bind(
        nextPolicyName,
        nextStripUtm ? 1 : 0,
        nextBlockPixels ? 1 : 0,
        nextProxyImages ? 1 : 0,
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
      throw new TrackerPolicyConflictError(`Concurrent modification detected for tracker policy ${id}.`);
    }
    return this.getById(tenantId, id);
  }

  async sanitizeHtml(
    tenantId: string,
    id: string,
    rawHtml: string,
  ): Promise<SanitizeHtmlResult> {
    const policy = await this.getById(tenantId, id);
    let sanitizedHtml = rawHtml;
    let pixelsBlocked = 0;
    let utmParamsStripped = 0;
    let imagesProxied = 0;

    if (policy.status === 'active') {
      if (policy.blockOneByOnePixels || policy.proxyRemoteImages) {
        sanitizedHtml = sanitizedHtml.replace(IMG_TAG_RE, (imgTag) => {
          if (policy.blockOneByOnePixels && isTrackingPixelTag(imgTag)) {
            pixelsBlocked += 1;
            return '';
          }
          if (policy.proxyRemoteImages) {
            return imgTag.replace(SRC_ATTR_RE, (fullAttr, dblUrl, sglUrl) => {
              const rawUrl = dblUrl ?? sglUrl ?? '';
              const quote = dblUrl !== undefined ? '"' : "'";
              if (
                rawUrl.startsWith('https://') &&
                !rawUrl.startsWith(policy.proxyBaseUrl)
              ) {
                imagesProxied += 1;
                return `src=${quote}${policy.proxyBaseUrl}?u=${encodeURIComponent(rawUrl)}${quote}`;
              }
              return fullAttr;
            });
          }
          return imgTag;
        });
      }

      if (policy.stripUtmParams) {
        sanitizedHtml = sanitizedHtml.replace(HREF_ATTR_RE, (fullAttr, dblUrl, sglUrl) => {
          const rawUrl = dblUrl ?? sglUrl ?? '';
          const quote = dblUrl !== undefined ? '"' : "'";
          if (!/^https?:\/\//i.test(rawUrl)) {
            return fullAttr;
          }
          try {
            const parsed = new URL(rawUrl);
            const keysToDelete: string[] = [];
            for (const key of parsed.searchParams.keys()) {
              if (isTrackingParam(key)) {
                keysToDelete.push(key);
              }
            }
            if (keysToDelete.length === 0) {
              return fullAttr;
            }
            for (const key of keysToDelete) {
              parsed.searchParams.delete(key);
            }
            utmParamsStripped += keysToDelete.length;
            return `href=${quote}${parsed.toString()}${quote}`;
          } catch {
            return fullAttr;
          }
        });
      }
    }

    const ts = new Date(this.now()).toISOString();
    await this.db
      .prepare(
        `INSERT INTO prod_r25_f49_usage
           (tenant_id, total_emails_sanitized, total_pixels_blocked, total_utm_stripped, updated_at)
         VALUES (?1, 1, ?2, ?3, ?4)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_emails_sanitized = total_emails_sanitized + 1,
           total_pixels_blocked = total_pixels_blocked + excluded.total_pixels_blocked,
           total_utm_stripped = total_utm_stripped + excluded.total_utm_stripped,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, pixelsBlocked, utmParamsStripped, ts)
      .run();

    return {
      policyId: policy.id,
      sanitizedHtml,
      pixelsBlocked,
      utmParamsStripped,
      imagesProxied,
      sanitizedAt: ts,
    };
  }

  async delete(tenantId: string, id: string): Promise<void> {
    const res = await this.db
      .prepare(`DELETE FROM prod_r25_f49_tracker_policies WHERE tenant_id = ?1 AND id = ?2`)
      .bind(tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new TrackerPolicyNotFoundError(id);
    }
  }

  async getUsage(tenantId: string): Promise<TrackerProxyUsageSummary> {
    const row = await this.db
      .prepare(
        `SELECT tenant_id, total_emails_sanitized, total_pixels_blocked, total_utm_stripped, updated_at
           FROM prod_r25_f49_usage
          WHERE tenant_id = ?1`,
      )
      .bind(tenantId)
      .first<{
        tenant_id: string;
        total_emails_sanitized: number;
        total_pixels_blocked: number;
        total_utm_stripped: number;
        updated_at: string;
      }>();
    return {
      tenantId,
      totalEmailsSanitized: Number(row?.total_emails_sanitized ?? 0),
      totalPixelsBlocked: Number(row?.total_pixels_blocked ?? 0),
      totalUtmStripped: Number(row?.total_utm_stripped ?? 0),
      updatedAt: row?.updated_at ?? null,
    };
  }
}
