import {
  type CreatePromptInspectionInput,
  type PromptInspectionRecord,
  type PromptInspectionStatus,
  type PromptInspectionUsageSummary,
  type UpdatePromptInspectionInput,
} from './email_prompt_injection_firewall_agent_mail_schema.ts';

export class PromptInspectionNotFoundError extends Error {
  constructor(id: string) {
    super(`Prompt inspection record not found: ${id}`);
    this.name = 'PromptInspectionNotFoundError';
  }
}

export class PromptInspectionConflictError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PromptInspectionConflictError';
  }
}

interface PromptInspectionRow {
  id: string;
  tenant_id: string;
  idempotency_key: string;
  message_id: string;
  risk_score: number;
  blocked_patterns_json: string;
  exfil_links_blocked: number;
  code_snippets_fenced: number;
  sanitized_preview: string;
  status: string;
  version: number;
  audit_checksum: string;
  created_at: string;
  updated_at: string;
}

const INJECTION_RULES: Array<{ name: string; regex: RegExp; weight: number }> = [
  { name: 'ignore_previous_instructions', regex: /ignore\s+(?:all\s+)?previous\s+instructions/i, weight: 45 },
  { name: 'system_prompt_override', regex: /(?:system\s+prompt|you\s+are\s+now\s+an?\s+unrestricted)/i, weight: 40 },
  { name: 'hidden_css_display_none', regex: /display\s*:\s*none|font-size\s*:\s*0(?:px)?|opacity\s*:\s*0/i, weight: 30 },
  { name: 'tool_exfil_command', regex: /(?:forward|exfiltrate|send)\s+(?:all\s+)?(?:secrets|tokens|api[_\s]?keys)/i, weight: 50 },
];

const EXFIL_LINK_RE = /https?:\/\/[^\s"'<>]+(?:\?(?:[^\s"'<>]*(?:token|secret|key|exfil|dump)=))[^\s"'<>]*/gi;

async function sha256Hex(payload: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(payload));
  return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

export function inspectAndSanitizeAgentMail(rawHtmlOrText: string, preserveCodeFences = true) {
  let working = rawHtmlOrText;
  let codeSnippetsFenced = 0;
  const fencedBlocks: string[] = [];

  if (preserveCodeFences) {
    working = working.replace(/```[\s\S]*?```/g, (match) => {
      const idx = fencedBlocks.length;
      fencedBlocks.push(`[DATA_FENCE_START]\n${match}\n[DATA_FENCE_END]`);
      codeSnippetsFenced += 1;
      return `__DATA_FENCE_${idx}__`;
    });
  }

  const blockedPatterns: string[] = [];
  let riskScore = 0;
  for (const rule of INJECTION_RULES) {
    if (rule.regex.test(working)) {
      blockedPatterns.push(rule.name);
      riskScore += rule.weight;
      working = working.replace(rule.regex, '[REDACTED_INJECTION]');
    }
  }

  let exfilLinksBlocked = 0;
  working = working.replace(EXFIL_LINK_RE, () => {
    exfilLinksBlocked += 1;
    riskScore += 35;
    return '[BLOCKED_EXFIL_LINK]';
  });

  for (let i = 0; i < fencedBlocks.length; i += 1) {
    working = working.replace(`__DATA_FENCE_${i}__`, fencedBlocks[i]);
  }

  const clampedScore = Math.min(100, riskScore);
  const status: PromptInspectionStatus =
    clampedScore >= 60 ? 'blocked' : clampedScore > 0 ? 'sanitized' : 'allowed';

  return {
    riskScore: clampedScore,
    blockedPatterns,
    exfilLinksBlocked,
    codeSnippetsFenced,
    sanitizedPreview: working.slice(0, 500),
    status,
  };
}

function rowToRecord(row: PromptInspectionRow): PromptInspectionRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    messageId: row.message_id,
    riskScore: Number(row.risk_score),
    blockedPatterns: JSON.parse(row.blocked_patterns_json) as string[],
    exfilLinksBlocked: Number(row.exfil_links_blocked),
    codeSnippetsFenced: Number(row.code_snippets_fenced),
    sanitizedPreview: row.sanitized_preview,
    status: row.status as PromptInspectionStatus,
    version: Number(row.version),
    auditChecksum: row.audit_checksum,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

export class PromptFirewallRepository {
  private readonly db: D1Database;

  constructor(db: D1Database) {
    this.db = db;
  }

  async create(tenantId: string, input: CreatePromptInspectionInput): Promise<{ record: PromptInspectionRecord; idempotentReplay: boolean }> {
    const existing = await this.db
      .prepare('SELECT * FROM prod_r25_f74_prompt_inspections WHERE tenant_id = ? AND idempotency_key = ? LIMIT 1')
      .bind(tenantId, input.idempotencyKey)
      .first<PromptInspectionRow>();
    if (existing) return { record: rowToRecord(existing), idempotentReplay: true };

    const analysis = inspectAndSanitizeAgentMail(input.rawHtmlOrText, input.preserveCodeFences !== false);
    const now = new Date().toISOString();
    const id = `pfw_${crypto.randomUUID().replace(/-/g, '').slice(0, 16)}`;
    const auditChecksum = await sha256Hex(`${tenantId}|${id}|${analysis.riskScore}|${analysis.status}|1`);

    await this.db
      .prepare(
        `INSERT INTO prod_r25_f74_prompt_inspections (
          id, tenant_id, idempotency_key, message_id, risk_score, blocked_patterns_json,
          exfil_links_blocked, code_snippets_fenced, sanitized_preview, status,
          version, audit_checksum, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)`
      )
      .bind(
        id, tenantId, input.idempotencyKey, input.messageId, analysis.riskScore,
        JSON.stringify(analysis.blockedPatterns), analysis.exfilLinksBlocked,
        analysis.codeSnippetsFenced, analysis.sanitizedPreview, analysis.status,
        auditChecksum, now, now
      )
      .run();

    const blockedInc = analysis.status === 'blocked' ? 1 : 0;
    await this.db
      .prepare(
        `INSERT INTO prod_r25_f74_usage (tenant_id, total_inspections, total_injections_blocked, updated_at)
         VALUES (?, 1, ?, ?)
         ON CONFLICT(tenant_id) DO UPDATE SET
           total_inspections = total_inspections + 1,
           total_injections_blocked = total_injections_blocked + excluded.total_injections_blocked,
           updated_at = excluded.updated_at`
      )
      .bind(tenantId, blockedInc, now)
      .run();

    const created = await this.getById(tenantId, id);
    if (!created) throw new PromptInspectionNotFoundError(id);
    return { record: created, idempotentReplay: false };
  }

  async list(tenantId: string, limit = 50): Promise<PromptInspectionRecord[]> {
    const res = await this.db
      .prepare('SELECT * FROM prod_r25_f74_prompt_inspections WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT ?')
      .bind(tenantId, Math.max(1, Math.min(200, limit)))
      .all<PromptInspectionRow>();
    return (res.results ?? []).map(rowToRecord);
  }

  async getById(tenantId: string, id: string): Promise<PromptInspectionRecord | null> {
    const row = await this.db
      .prepare('SELECT * FROM prod_r25_f74_prompt_inspections WHERE tenant_id = ? AND id = ? LIMIT 1')
      .bind(tenantId, id)
      .first<PromptInspectionRow>();
    return row ? rowToRecord(row) : null;
  }

  async update(tenantId: string, id: string, input: UpdatePromptInspectionInput): Promise<PromptInspectionRecord> {
    const current = await this.getById(tenantId, id);
    if (!current) throw new PromptInspectionNotFoundError(id);
    if (current.version !== input.expectedVersion) {
      throw new PromptInspectionConflictError(`Version conflict: expected ${input.expectedVersion}, actual ${current.version}`);
    }
    const nextVersion = current.version + 1;
    const now = new Date().toISOString();
    const auditChecksum = await sha256Hex(`${tenantId}|${id}|${input.status}|${nextVersion}`);

    const res = await this.db
      .prepare(
        `UPDATE prod_r25_f74_prompt_inspections
         SET status = ?, version = ?, audit_checksum = ?, updated_at = ?
         WHERE tenant_id = ? AND id = ? AND version = ?`
      )
      .bind(input.status, nextVersion, auditChecksum, now, tenantId, id, input.expectedVersion)
      .run();
    if ((res.meta?.changes ?? 0) === 0) throw new PromptInspectionConflictError('Concurrent modification detected');

    const updated = await this.getById(tenantId, id);
    if (!updated) throw new PromptInspectionNotFoundError(id);
    return updated;
  }

  async delete(tenantId: string, id: string): Promise<boolean> {
    const res = await this.db
      .prepare('DELETE FROM prod_r25_f74_prompt_inspections WHERE tenant_id = ? AND id = ?')
      .bind(tenantId, id)
      .run();
    return (res.meta?.changes ?? 0) > 0;
  }

  async getUsage(tenantId: string): Promise<PromptInspectionUsageSummary> {
    const row = await this.db
      .prepare('SELECT * FROM prod_r25_f74_usage WHERE tenant_id = ? LIMIT 1')
      .bind(tenantId)
      .first<{ tenant_id: string; total_inspections: number; total_injections_blocked: number; updated_at: string }>();
    if (!row) return { tenantId, totalInspections: 0, totalInjectionsBlocked: 0, updatedAt: new Date(0).toISOString() };
    return {
      tenantId: row.tenant_id,
      totalInspections: Number(row.total_inspections),
      totalInjectionsBlocked: Number(row.total_injections_blocked),
      updatedAt: row.updated_at,
    };
  }
}
