import type {
  AgentInboxRecord,
  AgentInboxStatus,
  AgentInboxUsageSummary,
  CreateAgentInboxInput,
  EvaluateOutboundResult,
  UpdateAgentInboxInput,
} from './scoped_ai_agent_sandboxed_inboxes_schema.ts';

export class AgentInboxNotFoundError extends Error {
  constructor(id: string) {
    super(`Agent sandboxed inbox not found: ${id}`);
    this.name = 'AgentInboxNotFoundError';
  }
}

export class AgentInboxConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'AgentInboxConflictError';
  }
}

interface AgentInboxRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  agent_name: string;
  agent_address: string;
  allowed_recipients_json: string;
  hourly_outbound_cap: number;
  outbound_sent_count: number;
  require_human_approval: number;
  status: string;
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

const AGENT_EMAIL_DOMAIN = 'agents.10minuteremail.local';

async function sha256Hex(payload: string): Promise<string> {
  const bytes = new TextEncoder().encode(payload);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function slugifyAgentName(agentName: string): string {
  const slug = agentName
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
  return slug || 'agent';
}

function parseAllowedRecipients(raw: string): string[] {
  try {
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      return parsed.filter((item): item is string => typeof item === 'string');
    }
    return [];
  } catch {
    return [];
  }
}

function isRecipientAllowed(allowedRecipients: string[], recipientEmail: string): boolean {
  if (allowedRecipients.length === 0) return true;
  const normalized = recipientEmail.trim().toLowerCase();
  return allowedRecipients.some((pattern) => {
    const p = pattern.trim().toLowerCase();
    if (p.startsWith('@')) {
      return normalized.endsWith(p);
    }
    return normalized === p;
  });
}

function rowToRecord(row: AgentInboxRow): AgentInboxRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    agentName: row.agent_name,
    agentAddress: row.agent_address,
    allowedRecipients: parseAllowedRecipients(row.allowed_recipients_json),
    hourlyOutboundCap: Number(row.hourly_outbound_cap),
    outboundSentCount: Number(row.outbound_sent_count),
    requireHumanApproval: Boolean(row.require_human_approval),
    status: row.status as AgentInboxStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class AgentInboxRepository {
  private readonly db: D1Database;
  private readonly now: () => number;

  constructor(db: D1Database, now: () => number = () => Date.now()) {
    this.db = db;
    this.now = now;
  }

  async create(
    tenantId: string,
    input: CreateAgentInboxInput,
  ): Promise<{ record: AgentInboxRecord; replayed: boolean }> {
    const existing = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f51_agent_inboxes
          WHERE tenant_id = ?1 AND idempotency_key = ?2`,
      )
      .bind(tenantId, input.idempotencyKey)
      .first<AgentInboxRow>();
    if (existing) {
      return { record: rowToRecord(existing), replayed: true };
    }

    const id = `agt_${crypto.randomUUID()}`;
    const ts = new Date(this.now()).toISOString();
    const slug = slugifyAgentName(input.agentName);
    const agentAddress = `${slug}@${AGENT_EMAIL_DOMAIN}`;
    const allowedRecipients = (input.allowedRecipients ?? []).map((r) => r.trim().toLowerCase());
    const allowedRecipientsJson = JSON.stringify(allowedRecipients);
    const hourlyOutboundCap = input.hourlyOutboundCap ?? 20;
    const requireHumanApproval = input.requireHumanApproval === undefined ? 1 : input.requireHumanApproval ? 1 : 0;
    const status: AgentInboxStatus = 'active';
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${input.idempotencyKey}|${agentAddress}|${allowedRecipientsJson}|${hourlyOutboundCap}|${requireHumanApproval}|${status}|1`,
    );

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f51_agent_inboxes
           (id, tenant_id, idempotency_key, agent_name, agent_address, allowed_recipients_json,
            hourly_outbound_cap, outbound_sent_count, require_human_approval, status, version,
            audit_checksum, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8, ?9, 1, ?10, ?11, ?11)`,
      )
      .bind(
        id,
        tenantId,
        input.idempotencyKey,
        input.agentName,
        agentAddress,
        allowedRecipientsJson,
        hourlyOutboundCap,
        requireHumanApproval,
        status,
        checksum,
        ts,
      )
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f51_usage (tenant_id, total_agent_inboxes, total_outbound_blocked, total_outbound_allowed, updated_at)
         VALUES (?1, 1, 0, 0, ?2)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_agent_inboxes = total_agent_inboxes + 1,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, ts)
      .run();

    return { record: await this.getById(tenantId, id), replayed: false };
  }

  async list(tenantId: string, limit = 50): Promise<AgentInboxRecord[]> {
    const safeLimit = Math.min(Math.max(Math.trunc(limit), 1), 200);
    const res = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f51_agent_inboxes
          WHERE tenant_id = ?1
          ORDER BY updated_at DESC
          LIMIT ?2`,
      )
      .bind(tenantId, safeLimit)
      .all<AgentInboxRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<AgentInboxRecord> {
    const row = await this.db
      .prepare(
        `SELECT * FROM prod_r25_f51_agent_inboxes
          WHERE tenant_id = ?1 AND id = ?2`,
      )
      .bind(tenantId, id)
      .first<AgentInboxRow>();
    if (!row) throw new AgentInboxNotFoundError(id);
    return rowToRecord(row);
  }

  async update(
    tenantId: string,
    id: string,
    input: UpdateAgentInboxInput,
  ): Promise<AgentInboxRecord> {
    const existing = await this.getById(tenantId, id);
    if (existing.version !== input.expectedVersion) {
      throw new AgentInboxConflictError(
        `Version conflict for agent sandboxed inbox ${id}: expected ${input.expectedVersion}, actual ${existing.version}`,
      );
    }

    const nextAllowed =
      input.allowedRecipients !== undefined
        ? input.allowedRecipients.map((r) => r.trim().toLowerCase())
        : existing.allowedRecipients;
    const nextAllowedJson = JSON.stringify(nextAllowed);
    const nextCap = input.hourlyOutboundCap ?? existing.hourlyOutboundCap;
    const nextApproval =
      input.requireHumanApproval !== undefined ? input.requireHumanApproval : existing.requireHumanApproval;
    const nextStatus = input.status ?? existing.status;
    const nextVersion = existing.version + 1;
    const ts = new Date(this.now()).toISOString();
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${existing.agentAddress}|${nextAllowedJson}|${nextCap}|${nextApproval ? 1 : 0}|${nextStatus}|${nextVersion}`,
    );

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f51_agent_inboxes
            SET allowed_recipients_json = ?1,
                hourly_outbound_cap = ?2,
                require_human_approval = ?3,
                status = ?4,
                version = ?5,
                audit_checksum = ?6,
                updated_at = ?7
          WHERE tenant_id = ?8 AND id = ?9 AND version = ?10`,
      )
      .bind(
        nextAllowedJson,
        nextCap,
        nextApproval ? 1 : 0,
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
      throw new AgentInboxConflictError(
        `Concurrent modification detected for agent sandboxed inbox ${id}.`,
      );
    }
    return this.getById(tenantId, id);
  }

  async evaluateOutbound(
    tenantId: string,
    id: string,
    recipientEmail: string,
  ): Promise<EvaluateOutboundResult> {
    const start = this.now();
    const existing = await this.getById(tenantId, id);
    const ts = new Date(this.now()).toISOString();
    const normalizedRecipient = recipientEmail.trim().toLowerCase();

    let blockedReason: string | undefined;
    let nextStatus: AgentInboxStatus = existing.status;

    if (existing.status === 'suspended') {
      blockedReason = 'INBOX_SUSPENDED';
    } else if (!isRecipientAllowed(existing.allowedRecipients, normalizedRecipient)) {
      blockedReason = 'RECIPIENT_NOT_ALLOWLISTED';
    } else if (existing.outboundSentCount >= existing.hourlyOutboundCap) {
      blockedReason = 'HOURLY_OUTBOUND_CAP_EXCEEDED';
      nextStatus = 'throttled';
    } else if (existing.requireHumanApproval) {
      blockedReason = 'HUMAN_APPROVAL_REQUIRED';
    }

    if (blockedReason) {
      const nextVersion = existing.version + 1;
      const checksum = await sha256Hex(
        `${tenantId}|${id}|${existing.idempotencyKey}|${existing.agentAddress}|blocked|${blockedReason}|${normalizedRecipient}|${nextStatus}|${nextVersion}`,
      );

      await this.db
        .prepare(
          `UPDATE prod_r25_f51_agent_inboxes
              SET status = ?1, version = ?2, audit_checksum = ?3, updated_at = ?4
            WHERE tenant_id = ?5 AND id = ?6`,
        )
        .bind(nextStatus, nextVersion, checksum, ts, tenantId, id)
        .run();

      await this.db
        .prepare(
          `INSERT INTO prod_r25_f51_usage (tenant_id, total_agent_inboxes, total_outbound_blocked, total_outbound_allowed, updated_at)
           VALUES (?1, 0, 1, 0, ?2)
           ON CONFLICT(tenant_id) DO UPDATE SET
             total_outbound_blocked = total_outbound_blocked + 1,
             updated_at = excluded.updated_at`,
        )
        .bind(tenantId, ts)
        .run();

      return {
        allowed: false,
        reason: blockedReason,
        requiresHumanApproval: existing.requireHumanApproval,
        remainingHourlyQuota: Math.max(0, existing.hourlyOutboundCap - existing.outboundSentCount),
        latencyMs: Math.max(0, this.now() - start),
        record: await this.getById(tenantId, id),
      };
    }

    const nextSentCount = existing.outboundSentCount + 1;
    const nextVersion = existing.version + 1;
    const checksum = await sha256Hex(
      `${tenantId}|${id}|${existing.idempotencyKey}|${existing.agentAddress}|allowed|${normalizedRecipient}|${nextSentCount}|${nextVersion}`,
    );

    await this.db
      .prepare(
        `UPDATE prod_r25_f51_agent_inboxes
            SET outbound_sent_count = ?1,
                status = 'active',
                version = ?2,
                audit_checksum = ?3,
                updated_at = ?4
          WHERE tenant_id = ?5 AND id = ?6`,
      )
      .bind(nextSentCount, nextVersion, checksum, ts, tenantId, id)
      .run();

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f51_usage (tenant_id, total_agent_inboxes, total_outbound_blocked, total_outbound_allowed, updated_at)
         VALUES (?1, 0, 0, 1, ?2)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_outbound_allowed = total_outbound_allowed + 1,
           updated_at = excluded.updated_at`,
      )
      .bind(tenantId, ts)
      .run();

    return {
      allowed: true,
      requiresHumanApproval: false,
      remainingHourlyQuota: Math.max(0, existing.hourlyOutboundCap - nextSentCount),
      latencyMs: Math.max(0, this.now() - start),
      record: await this.getById(tenantId, id),
    };
  }

  async delete(tenantId: string, id: string): Promise<void> {
    const res = await this.db
      .prepare(`DELETE FROM prod_r25_f51_agent_inboxes WHERE tenant_id = ?1 AND id = ?2`)
      .bind(tenantId, id)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      throw new AgentInboxNotFoundError(id);
    }
  }

  async getUsage(tenantId: string): Promise<AgentInboxUsageSummary> {
    const row = await this.db
      .prepare(
        `SELECT tenant_id, total_agent_inboxes, total_outbound_blocked, total_outbound_allowed, updated_at
           FROM prod_r25_f51_usage
          WHERE tenant_id = ?1`,
      )
      .bind(tenantId)
      .first<{
        tenant_id: string;
        total_agent_inboxes: number;
        total_outbound_blocked: number;
        total_outbound_allowed: number;
        updated_at: string;
      }>();
    return {
      tenantId,
      totalAgentInboxes: Number(row?.total_agent_inboxes ?? 0),
      totalOutboundBlocked: Number(row?.total_outbound_blocked ?? 0),
      totalOutboundAllowed: Number(row?.total_outbound_allowed ?? 0),
      updatedAt: row?.updated_at ?? null,
    };
  }
}
