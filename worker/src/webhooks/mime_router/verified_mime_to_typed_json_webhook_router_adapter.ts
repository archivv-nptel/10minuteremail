import type {
  CreateMimeWebhookRouteInput,
  MimeWebhookRouteRecord,
  MimeWebhookStatus,
  MimeWebhookUsageSummary,
  ParsedMimeDispatchResult,
  ParsedMimePayload,
  UpdateMimeWebhookRouteInput,
} from './verified_mime_to_typed_json_webhook_router_schema.ts';

export class MimeWebhookNotFoundError extends Error {
  constructor(id: string) {
    super(`MIME webhook route not found: ${id}`);
    this.name = 'MimeWebhookNotFoundError';
  }
}

export class MimeWebhookConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'MimeWebhookConflictError';
  }
}

interface MimeWebhookRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  route_name: string;
  target_url: string;
  strip_quoted_replies: number;
  require_spf_dkim_pass: number;
  last_signature_hmac: string | null;
  dispatch_count: number;
  status: string;
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

const textEncoder = new TextEncoder();

async function sha256Hex(payload: string): Promise<string> {
  const bytes = textEncoder.encode(payload);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function computeHmacSha256Hex(secret: string, payload: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    textEncoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const signature = await crypto.subtle.sign('HMAC', key, textEncoder.encode(payload));
  return Array.from(new Uint8Array(signature))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export async function verifyWebhookSignature(
  secret: string,
  payload: string,
  signatureHex: string,
): Promise<boolean> {
  if (!secret || secret.trim().length === 0) {
    throw new Error('webhookSigningSecret must be a non-empty string.');
  }
  const expected = await computeHmacSha256Hex(secret, payload);
  return constantTimeEqual(expected, signatureHex.trim().toLowerCase());
}

function parseRfc822Mime(
  rawMime: string,
  stripQuotedReplies: boolean,
): ParsedMimePayload {
  const normalized = rawMime.replace(/\r\n/g, '\n');
  const splitIdx = normalized.indexOf('\n\n');
  const headerBlock = splitIdx === -1 ? normalized : normalized.slice(0, splitIdx);
  const rawBody = splitIdx === -1 ? '' : normalized.slice(splitIdx + 2);

  // Unfold continuation header lines (RFC 5322 folding)
  const unfoldedLines: string[] = [];
  for (const line of headerBlock.split('\n')) {
    if ((line.startsWith(' ') || line.startsWith('\t')) && unfoldedLines.length > 0) {
      unfoldedLines[unfoldedLines.length - 1] += ` ${line.trim()}`;
    } else if (line.trim().length > 0) {
      unfoldedLines.push(line);
    }
  }

  const headers = new Map<string, string>();
  for (const line of unfoldedLines) {
    const colonIdx = line.indexOf(':');
    if (colonIdx === -1) continue;
    const key = line.slice(0, colonIdx).trim().toLowerCase();
    const value = line.slice(colonIdx + 1).trim();
    const prev = headers.get(key);
    headers.set(key, prev ? `${prev}; ${value}` : value);
  }

  const from = headers.get('from') ?? '';
  const to = headers.get('to') ?? '';
  const subject = headers.get('subject') ?? '';
  const authResults = (headers.get('authentication-results') ?? '').toLowerCase();

  const spfPass = /\bspf=pass\b/.test(authResults);
  const dkimPass = /\bdkim=pass\b/.test(authResults);

  let body = rawBody.trim();
  let quotedRepliesStripped = false;

  if (stripQuotedReplies && body.length > 0) {
    const lines = body.split('\n');
    const kept: string[] = [];
    for (const line of lines) {
      const trimmed = line.trim();
      if (/^On .+ wrote:$/.test(trimmed)) {
        quotedRepliesStripped = true;
        break;
      }
      if (trimmed.startsWith('>')) {
        quotedRepliesStripped = true;
        continue;
      }
      kept.push(line);
    }
    body = kept.join('\n').trim();
  }

  return {
    from,
    to,
    subject,
    body,
    spfPass,
    dkimPass,
    quotedRepliesStripped,
  };
}

function rowToRecord(row: MimeWebhookRow): MimeWebhookRouteRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    routeName: row.route_name,
    targetUrl: row.target_url,
    stripQuotedReplies: Boolean(row.strip_quoted_replies),
    requireSpfDkimPass: Boolean(row.require_spf_dkim_pass),
    lastSignatureHmac: row.last_signature_hmac,
    dispatchCount: Number(row.dispatch_count),
    status: row.status as MimeWebhookStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class MimeWebhookRouterRepository {
  private readonly db: D1Database;
  private readonly webhookSigningSecret: string;
  private readonly now: () => number;

  constructor(
    db: D1Database,
    webhookSigningSecret: string,
    now: () => number = () => Date.now(),
  ) {
    if (typeof webhookSigningSecret !== 'string' || webhookSigningSecret.trim().length === 0) {
      throw new Error('webhookSigningSecret must be a non-empty string.');
    }
    this.db = db;
    this.webhookSigningSecret = webhookSigningSecret;
    this.now = now;
  }

  async create(
    tenantId: string,
    input: CreateMimeWebhookRouteInput,
  ): Promise<{ record: MimeWebhookRouteRecord; replayed: boolean }> {
    const existing = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f54_mime_webhooks
          WHERE tenant_id = ?1 AND idempotency_key = ?2`,
      )
      .bind(tenantId, input.idempotencyKey)
      .first<MimeWebhookRow>();
    if (existing) {
      return { record: rowToRecord(existing), replayed: true };
    }

    const id = `mwh_${crypto.randomUUID()}`;
    const ts = new Date(this.now()).toISOString();
    const stripQuoted = input.stripQuotedReplies === undefined ? 1 : input.stripQuotedReplies ? 1 : 0;
    const requireAuth = input.requireSpfDkimPass === undefined ? 1 : input.requireSpfDkimPass ? 1 : 0;
    const status: MimeWebhookStatus = 'active';
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${input.idempotencyKey}|${input.routeName}|${input.targetUrl}|${stripQuoted}|${requireAuth}|${status}|1`,
    );

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f54_mime_webhooks
           (id, tenant_id, idempotency_key, route_name, target_url,
            strip_quoted_replies, require_spf_dkim_pass, last_signature_hmac,
            dispatch_count, status, version, audit_checksum, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL, 0, ?8, 1, ?9, ?10, ?10)`,
      )
      .bind(
        id,
        tenantId,
        input.idempotencyKey,
        input.routeName,
        input.targetUrl,
        stripQuoted,
        requireAuth,
        status,
        checksum,
        ts,
      )
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f54_usage (tenant_id, total_routes_created, total_webhooks_dispatched, updated_at)
         VALUES (?1, 1, 0, ?2)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_routes_created = total_routes_created + 1,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, ts)
      .run();

    return { record: await this.getById(tenantId, id), replayed: false };
  }

  async list(tenantId: string, limit = 50): Promise<MimeWebhookRouteRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 200);
    const res = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f54_mime_webhooks
          WHERE tenant_id = ?1
          ORDER BY updated_at DESC
          LIMIT ?2`,
      )
      .bind(tenantId, safeLimit)
      .all<MimeWebhookRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<MimeWebhookRouteRecord> {
    const row = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f54_mime_webhooks
          WHERE tenant_id = ?1 AND id = ?2`,
      )
      .bind(tenantId, id)
      .first<MimeWebhookRow>();
    if (!row) throw new MimeWebhookNotFoundError(id);
    return rowToRecord(row);
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateMimeWebhookRouteInput,
  ): Promise<MimeWebhookRouteRecord> {
    const existing = await this.getById(tenantId, id);
    if (existing.version !== input.expectedVersion) {
      throw new MimeWebhookConflictError(
        `Version conflict for MIME webhook route ${id}: expected ${input.expectedVersion}, actual ${existing.version}`,
      );
    }

    const nextTargetUrl = input.targetUrl ?? existing.targetUrl;
    const nextStripQuoted =
      input.stripQuotedReplies !== undefined ? input.stripQuotedReplies : existing.stripQuotedReplies;
    const nextRequireAuth =
      input.requireSpfDkimPass !== undefined ? input.requireSpfDkimPass : existing.requireSpfDkimPass;
    const nextStatus = input.status ?? existing.status;
    const nextVersion = existing.version + 1;
    const ts = new Date(this.now()).toISOString();
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${existing.routeName}|${nextTargetUrl}|${nextStripQuoted ? 1 : 0}|${nextRequireAuth ? 1 : 0}|${nextStatus}|${nextVersion}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f54_mime_webhooks
            SET target_url = ?1,
                strip_quoted_replies = ?2,
                require_spf_dkim_pass = ?3,
                status = ?4,
                version = ?5,
                audit_checksum = ?6,
                updated_at = ?7
          WHERE tenant_id = ?8 AND id = ?9 AND version = ?10`,
      )
      .bind(
        nextTargetUrl,
        nextStripQuoted ? 1 : 0,
        nextRequireAuth ? 1 : 0,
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
      throw new MimeWebhookConflictError(
        `Concurrent modification detected for MIME webhook route ${id}.`,
      );
    }
    return this.getById(tenantId, id);
  }

  async parseAndSignMime(
    tenantId: string,
    id: string,
    rawMime: string,
  ): Promise<ParsedMimeDispatchResult> {
    const start = this.now();
    const existing = await this.getById(tenantId, id);
    const parsed = parseRfc822Mime(rawMime, existing.stripQuotedReplies);

    const canonicalPayloadJson = JSON.stringify({
      body: parsed.body,
      dkimPass: parsed.dkimPass,
      from: parsed.from,
      quotedRepliesStripped: parsed.quotedRepliesStripped,
      routeId: existing.id,
      spfPass: parsed.spfPass,
      subject: parsed.subject,
      tenantId,
      to: parsed.to,
    });

    const signatureHmac = await computeHmacSha256Hex(
      this.webhookSigningSecret,
      canonicalPayloadJson,
    );

    if (existing.requireSpfDkimPass && (!parsed.spfPass || !parsed.dkimPass)) {
      return {
        dispatched: false,
        reason: 'SPF_DKIM_VERIFICATION_FAILED',
        from: parsed.from,
        to: parsed.to,
        subject: parsed.subject,
        body: parsed.body,
        spfPass: parsed.spfPass,
        dkimPass: parsed.dkimPass,
        payload: parsed,
        canonicalPayloadJson,
        signatureHmac,
        latencyMs: Math.max(0, this.now() - start),
        record: existing,
      };
    }

    const nextDispatchCount = existing.dispatchCount + 1;
    const nextVersion = existing.version + 1;
    const ts = new Date(this.now()).toISOString();
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|dispatched|${signatureHmac}|${nextDispatchCount}|${nextVersion}`,
    );

    await this.db
      .prepare(
        `UPDATE prod_r25_f54_mime_webhooks
            SET last_signature_hmac = ?1,
                dispatch_count = ?2,
                status = 'active',
                version = ?3,
                audit_checksum = ?4,
                updated_at = ?5
          WHERE tenant_id = ?6 AND id = ?7`,
      )
      .bind(signatureHmac, nextDispatchCount, nextVersion, checksum, ts, tenantId, id)
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f54_usage (tenant_id, total_routes_created, total_webhooks_dispatched, updated_at)
         VALUES (?1, 0, 1, ?2)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_webhooks_dispatched = total_webhooks_dispatched + 1,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, ts)
      .run();

    return {
      dispatched: true,
      from: parsed.from,
      to: parsed.to,
      subject: parsed.subject,
      body: parsed.body,
      spfPass: parsed.spfPass,
      dkimPass: parsed.dkimPass,
      payload: parsed,
      canonicalPayloadJson,
      signatureHmac,
      latencyMs: Math.max(0, this.now() - start),
      record: await this.getById(tenantId, id),
    };
  }

  async delete(tenantId: string, id: string): Promise<void> {
    const res = await this.db
      .prepare(`DELETE FROM prod_r25_f54_mime_webhooks WHERE tenant_id = ?1 AND id = ?2`)
      .bind(tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new MimeWebhookNotFoundError(id);
    }
  }

  async getUsage(tenantId: string): Promise<MimeWebhookUsageSummary> {
    const row = await this.db
      .prepare(
        `SELECT tenant_id, total_routes_created, total_webhooks_dispatched, updated_at
           FROM prod_r25_f54_usage
          WHERE tenant_id = ?1`,
      )
      .bind(tenantId)
      .first<{
        tenant_id: string;
        total_routes_created: number;
        total_webhooks_dispatched: number;
        updated_at: string;
      }>();
    return {
      tenantId,
      totalRoutesCreated: Number(row?.total_routes_created ?? 0),
      totalWebhooksDispatched: Number(row?.total_webhooks_dispatched ?? 0),
      updatedAt: row?.updated_at ?? null,
    };
  }
}
