import {
  type CreateReverseAliasInput,
  type DmarcArcPolicy,
  type ReverseAliasRecord,
  type ReverseAliasStatus,
  type ReverseAliasUsageSummary,
  type UpdateReverseAliasInput,
} from './reverse_alias_outbound_reply_masking_schema.ts';

export class ReverseAliasNotFoundError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ReverseAliasNotFoundError';
  }
}

export class ReverseAliasConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ReverseAliasConflictError';
  }
}

interface ReverseAliasRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  alias_address: string;
  target_recipient: string;
  reverse_token_hmac: string;
  preserve_message_id: number;
  strip_received_headers: number;
  dmarc_arc_policy: string;
  status: string;
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

interface ReverseAliasUsageRow {
  tenant_id: string;
  total_masked_replies: number;
  total_headers_stripped: number;
  updated_at: string;
}

export interface MaskOutboundHeadersResult {
  headers: Record<string, string>;
  strippedHeaders: string[];
  reverseTokenHmac: string;
  dmarcArcPolicy: DmarcArcPolicy;
}

const STRIP_HEADER_NAMES = new Set(['received', 'x-originating-ip', 'return-path']);

function toHex(buf: ArrayBuffer): string {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input));
  return toHex(digest);
}

async function hmacSha256Hex(secret: string, payload: string): Promise<string> {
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

function constantTimeEqual(a: string, b: string): boolean {
  const encoder = new TextEncoder();
  const aBytes = encoder.encode(a);
  const bBytes = encoder.encode(b);
  if (aBytes.length !== bBytes.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < aBytes.length; i += 1) {
    diff |= aBytes[i] ^ bBytes[i];
  }
  return diff === 0;
}

export async function verifyReverseTokenHmac(
  hmacSecret: string,
  payload: string,
  expectedHex: string,
): Promise<boolean> {
  if (!hmacSecret || hmacSecret.trim().length === 0) {
    throw new Error('hmacSecret must be a non-empty string.');
  }
  const computed = await hmacSha256Hex(hmacSecret, payload);
  return constantTimeEqual(computed.toLowerCase(), expectedHex.trim().toLowerCase());
}

function mapRow(row: ReverseAliasRow): ReverseAliasRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    aliasAddress: row.alias_address,
    targetRecipient: row.target_recipient,
    reverseTokenHmac: row.reverse_token_hmac,
    preserveMessageId: Number(row.preserve_message_id) === 1,
    stripReceivedHeaders: Number(row.strip_received_headers) === 1,
    dmarcArcPolicy: row.dmarc_arc_policy as DmarcArcPolicy,
    status: row.status as ReverseAliasStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class ReverseAliasRepository {
  private readonly db: D1Database;
  private readonly hmacSecret: string;
  private readonly now: () => number;

  constructor(db: D1Database, hmacSecret: string, now: () => number = () => Date.now()) {
    if (!hmacSecret || hmacSecret.trim().length === 0) {
      throw new Error('hmacSecret must be a non-empty string.');
    }
    this.db = db;
    this.hmacSecret = hmacSecret;
    this.now = now;
  }

  private nowIso(): string {
    return new Date(this.now()).toISOString();
  }

  private async incrementUsage(
    tenantId: string,
    maskedRepliesDelta: number,
    headersStrippedDelta: number,
    updatedAt: string,
  ): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO prod_r25_f42_usage (tenant_id, total_masked_replies, total_headers_stripped, updated_at)
         VALUES (?, ?, ?, ?)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_masked_replies = total_masked_replies + excluded.total_masked_replies,
           total_headers_stripped = total_headers_stripped + excluded.total_headers_stripped,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, maskedRepliesDelta, headersStrippedDelta, updatedAt)
      .run();
  }

  async create(
    tenantId: string,
    input: CreateReverseAliasInput,
  ): Promise<{ record: ReverseAliasRecord; replayed: boolean }> {
    const existing = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f42_reverse_aliases
         WHERE tenant_id = ? AND idempotency_key = ?`,
      )
      .bind(tenantId, input.idempotencyKey)
      .first<ReverseAliasRow>();
    if (existing) {
      return { record: mapRow(existing), replayed: true };
    }

    const id = crypto.randomUUID();
    const nowIso = this.nowIso();
    const aliasAddress = input.aliasAddress.trim().toLowerCase();
    const targetRecipient = input.targetRecipient.trim().toLowerCase();
    const status: ReverseAliasStatus = 'active';
    const version = 1;

    const auditChecksum = await sha256Hex(
      JSON.stringify({
        id,
        tenantId,
        idempotencyKey: input.idempotencyKey,
        aliasAddress,
        targetRecipient,
        preserveMessageId: input.preserveMessageId,
        stripReceivedHeaders: input.stripReceivedHeaders,
        dmarcArcPolicy: input.dmarcArcPolicy,
        status,
        version,
      }),
    );
    const reverseTokenHmac = await hmacSha256Hex(
      this.hmacSecret,
      `${tenantId}:${id}:${aliasAddress}:${targetRecipient}`,
    );

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f42_reverse_aliases (
          id, tenant_id, idempotency_key, alias_address, target_recipient,
          reverse_token_hmac, preserve_message_id, strip_received_headers,
          dmarc_arc_policy, status, version, audit_checksum, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        id,
        tenantId,
        input.idempotencyKey,
        aliasAddress,
        targetRecipient,
        reverseTokenHmac,
        input.preserveMessageId ? 1 : 0,
        input.stripReceivedHeaders ? 1 : 0,
        input.dmarcArcPolicy,
        status,
        version,
        auditChecksum,
        nowIso,
        nowIso,
      )
      .run();

    return {
      record: {
        id,
        tenantId,
        idempotencyKey: input.idempotencyKey,
        aliasAddress,
        targetRecipient,
        reverseTokenHmac,
        preserveMessageId: input.preserveMessageId,
        stripReceivedHeaders: input.stripReceivedHeaders,
        dmarcArcPolicy: input.dmarcArcPolicy,
        status,
        version,
        auditChecksum,
        createdAt: nowIso,
        updatedAt: nowIso,
      },
      replayed: false,
    };
  }

  async list(tenantId: string, limit = 50): Promise<ReverseAliasRecord[]> {
    const safeLimit = Math.max(1, Math.min(limit, 200));
    const res = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f42_reverse_aliases
         WHERE tenant_id = ?
         ORDER BY updated_at DESC LIMIT ?`,
      )
      .bind(tenantId, safeLimit)
      .all<ReverseAliasRow>();
    return (res.results ?? []).map(mapRow);
  }

  async getById(tenantId: string, id: string): Promise<ReverseAliasRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f42_reverse_aliases
         WHERE tenant_id = ? AND id = ?`,
      )
      .bind(tenantId, id)
      .first<ReverseAliasRow>();
    return row ? mapRow(row) : null;
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateReverseAliasInput,
  ): Promise<ReverseAliasRecord> {
    const existing = await this.getById(tenantId, id);
    if (!existing) {
      throw new ReverseAliasNotFoundError(`Reverse alias ${id} not found.`);
    }
    if (existing.version !== input.expectedVersion) {
      throw new ReverseAliasConflictError(
        `Version conflict for reverse alias ${id}: expected ${input.expectedVersion}, actual ${existing.version}.`,
      );
    }

    const nextPreserveMessageId = input.preserveMessageId ?? existing.preserveMessageId;
    const nextStripReceivedHeaders = input.stripReceivedHeaders ?? existing.stripReceivedHeaders;
    const nextDmarcArcPolicy = input.dmarcArcPolicy ?? existing.dmarcArcPolicy;
    const nextStatus = input.status ?? existing.status;
    const nextVersion = existing.version + 1;
    const nowIso = this.nowIso();

    const auditChecksum = await sha256Hex(
      JSON.stringify({
        id,
        tenantId,
        idempotencyKey: existing.idempotencyKey,
        aliasAddress: existing.aliasAddress,
        targetRecipient: existing.targetRecipient,
        preserveMessageId: nextPreserveMessageId,
        stripReceivedHeaders: nextStripReceivedHeaders,
        dmarcArcPolicy: nextDmarcArcPolicy,
        status: nextStatus,
        version: nextVersion,
      }),
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f42_reverse_aliases
         SET preserve_message_id = ?, strip_received_headers = ?, dmarc_arc_policy = ?,
             status = ?, audit_checksum = ?, version = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND version = ?`,
      )
      .bind(
        nextPreserveMessageId ? 1 : 0,
        nextStripReceivedHeaders ? 1 : 0,
        nextDmarcArcPolicy,
        nextStatus,
        auditChecksum,
        nextVersion,
        nowIso,
        tenantId,
        id,
        input.expectedVersion,
      )
      .run();

    if ((res.meta?.changes ?? 0) === 0) {
      throw new ReverseAliasConflictError(
        `Concurrent modification detected for reverse alias ${id}.`,
      );
    }

    return {
      ...existing,
      preserveMessageId: nextPreserveMessageId,
      stripReceivedHeaders: nextStripReceivedHeaders,
      dmarcArcPolicy: nextDmarcArcPolicy,
      status: nextStatus,
      auditChecksum,
      version: nextVersion,
      updatedAt: nowIso,
    };
  }

  async delete(tenantId: string, id: string): Promise<void> {
    const res = await this.db
      .prepare(
        `DELETE FROM prod_r25_f42_reverse_aliases
         WHERE tenant_id = ? AND id = ?`,
      )
      .bind(tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new ReverseAliasNotFoundError(`Reverse alias ${id} not found.`);
    }
  }

  async maskOutboundHeaders(
    tenantId: string,
    id: string,
    headers: Record<string, string>,
  ): Promise<MaskOutboundHeadersResult> {
    const existing = await this.getById(tenantId, id);
    if (!existing) {
      throw new ReverseAliasNotFoundError(`Reverse alias ${id} not found.`);
    }
    if (existing.status !== 'active') {
      throw new ReverseAliasConflictError(
        `Reverse alias ${id} cannot mask headers while status is "${existing.status}".`,
      );
    }

    const masked: Record<string, string> = {};
    const strippedHeaders: string[] = [];
    let fromKey = 'From';
    let preservedMessageId: { key: string; value: string } | null = null;

    for (const [key, value] of Object.entries(headers)) {
      const lower = key.toLowerCase();
      if (lower === 'from') {
        fromKey = key;
        continue;
      }
      if (existing.stripReceivedHeaders && STRIP_HEADER_NAMES.has(lower)) {
        strippedHeaders.push(key);
        continue;
      }
      if (lower === 'message-id') {
        if (existing.preserveMessageId) {
          preservedMessageId = { key, value };
        } else {
          strippedHeaders.push(key);
        }
        continue;
      }
      masked[key] = value;
    }

    masked[fromKey] = existing.aliasAddress;
    if (preservedMessageId) {
      masked[preservedMessageId.key] = preservedMessageId.value;
    }

    await this.incrementUsage(tenantId, 1, strippedHeaders.length, this.nowIso());

    return {
      headers: masked,
      strippedHeaders,
      reverseTokenHmac: existing.reverseTokenHmac,
      dmarcArcPolicy: existing.dmarcArcPolicy,
    };
  }

  async getUsage(tenantId: string): Promise<ReverseAliasUsageSummary> {
    const row = await this.db
      .prepare(
        `SELECT tenant_id, total_masked_replies, total_headers_stripped, updated_at
         FROM prod_r25_f42_usage
         WHERE tenant_id = ?`,
      )
      .bind(tenantId)
      .first<ReverseAliasUsageRow>();
    if (!row) {
      return {
        tenantId,
        totalMaskedReplies: 0,
        totalHeadersStripped: 0,
        updatedAt: null,
      };
    }
    return {
      tenantId: row.tenant_id,
      totalMaskedReplies: Number(row.total_masked_replies),
      totalHeadersStripped: Number(row.total_headers_stripped),
      updatedAt: row.updated_at,
    };
  }
}
