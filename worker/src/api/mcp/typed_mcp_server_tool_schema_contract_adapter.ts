import {
  MCP_CONTRACT_VERSION,
  MCP_TOOL_SCHEMAS,
  isValidApprovalTransition,
  validateInvokeMcpToolInput,
  validateUpdateMcpInvocationInput,
} from "./typed_mcp_server_tool_schema_contract_schema.ts";
import type {
  InvokeMcpToolInput,
  McpApprovalState,
  McpCapabilityScope,
  McpRiskLevel,
  McpToolInvocationRecord,
  McpToolName,
  UpdateMcpInvocationInput,
} from "./typed_mcp_server_tool_schema_contract_schema.ts";

export {
  MCP_TOOL_SCHEMAS,
  validateInvokeMcpToolInput,
  validateUpdateMcpInvocationInput,
};
export type {
  InvokeMcpToolInput,
  McpApprovalState,
  McpCapabilityScope,
  McpRiskLevel,
  McpToolInvocationRecord,
  McpToolName,
  UpdateMcpInvocationInput,
};

export class McpConflictError extends Error {
  public readonly statusCode = 409;
  public readonly code: string;

  constructor(message: string, code = "MCP_VERSION_CONFLICT") {
    super(message);
    this.name = "McpConflictError";
    this.code = code;
  }
}

export class McpNotFoundError extends Error {
  public readonly statusCode = 404;
  public readonly code: string;

  constructor(message: string, code = "MCP_INVOCATION_NOT_FOUND") {
    super(message);
    this.name = "McpNotFoundError";
    this.code = code;
  }
}

export class McpPolicyError extends Error {
  public readonly statusCode = 403;
  public readonly code: string;

  constructor(message: string, code = "MCP_POLICY_VIOLATION") {
    super(message);
    this.name = "McpPolicyError";
    this.code = code;
  }
}

interface McpInvocationRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  tool_name: McpToolName;
  capability_scope: McpCapabilityScope;
  arguments_json: string;
  risk_level: McpRiskLevel;
  approval_state: McpApprovalState;
  approver_id: string | null;
  result_json: string | null;
  audit_checksum: string;
  invocation_hmac: string;
  version: number;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

export interface InvokeToolResult {
  readonly record: McpToolInvocationRecord;
  readonly replayed: boolean;
  readonly latencyMs: number;
}

export interface DeleteInvocationResult {
  readonly deleted: true;
  readonly id: string;
  readonly deletedAt: string;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function canonicalizeValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeValue(item));
  }
  if (typeof value === "object" && value !== null) {
    const record = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(record).sort()) {
      sorted[key] = canonicalizeValue(record[key]);
    }
    return sorted;
  }
  return value;
}

function canonicalStringify(value: unknown): string {
  return JSON.stringify(canonicalizeValue(value));
}

async function sha256Hex(payload: string): Promise<string> {
  const encoded = new TextEncoder().encode(payload);
  const digest = await crypto.subtle.digest("SHA-256", encoded);
  return bytesToHex(new Uint8Array(digest));
}

async function hmacSha256Hex(secret: string, payload: string): Promise<string> {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    encoder.encode(payload),
  );
  return bytesToHex(new Uint8Array(signature));
}

function parseJsonObject(raw: string): Record<string, unknown> {
  const parsed: unknown = JSON.parse(raw);
  if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
    return parsed as Record<string, unknown>;
  }
  return {};
}

function mapRowToRecord(row: McpInvocationRow): McpToolInvocationRecord {
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    toolName: row.tool_name,
    capabilityScope: row.capability_scope,
    arguments: parseJsonObject(row.arguments_json),
    riskLevel: row.risk_level,
    approvalState: row.approval_state,
    approverId: row.approver_id,
    result: row.result_json !== null ? parseJsonObject(row.result_json) : null,
    auditChecksum: row.audit_checksum,
    invocationHmac: row.invocation_hmac,
    version: row.version,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

function buildExecutionResult(
  toolName: McpToolName,
  args: Record<string, unknown>,
  actorId: string,
  executedAt: string,
  approverId: string | null,
  approverNote?: string,
): Record<string, unknown> {
  const base: Record<string, unknown> = {
    contractVersion: MCP_CONTRACT_VERSION,
    toolName,
    status: "executed",
    executedBy: actorId,
    executedAt,
  };
  if (approverId !== null) {
    base.approvedBy = approverId;
  }
  if (approverNote !== undefined) {
    base.approverNote = approverNote;
  }

  switch (toolName) {
    case "mailbox.list_messages": {
      const limit = typeof args.limit === "number" ? args.limit : 25;
      base.limitApplied = limit;
      base.messages = [];
      break;
    }
    case "mailbox.extract_otp": {
      base.messageId = args.messageId;
      base.otpExtracted = true;
      break;
    }
    case "mailbox.send_reply": {
      base.to = args.to;
      base.subject = args.subject;
      base.dispatched = true;
      break;
    }
    case "vault.rotate_key": {
      base.vaultId = args.vaultId;
      base.rotated = true;
      break;
    }
  }
  return base;
}

const SELECT_INVOCATION_COLUMNS = [
  "id",
  "tenant_id",
  "idempotency_key",
  "tool_name",
  "capability_scope",
  "arguments_json",
  "risk_level",
  "approval_state",
  "approver_id",
  "result_json",
  "audit_checksum",
  "invocation_hmac",
  "version",
  "created_at",
  "updated_at",
  "deleted_at",
].join(", ");

export class McpToolContractRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    if (typeof signingSecret !== "string" || signingSecret.trim().length === 0) {
      throw new Error("signingSecret must be a non-empty string.");
    }
    this.db = db;
    this.signingSecret = signingSecret;
  }

  private async computeIntegrityProofs(params: {
    id: string;
    tenantId: string;
    toolName: McpToolName;
    capabilityScope: McpCapabilityScope;
    argumentsJson: string;
    riskLevel: McpRiskLevel;
    approvalState: McpApprovalState;
    approverId: string | null;
    resultJson: string | null;
    version: number;
  }): Promise<{ auditChecksum: string; invocationHmac: string }> {
    const checksumPayload = canonicalStringify({
      id: params.id,
      tenantId: params.tenantId,
      toolName: params.toolName,
      capabilityScope: params.capabilityScope,
      argumentsJson: params.argumentsJson,
      riskLevel: params.riskLevel,
      approvalState: params.approvalState,
      approverId: params.approverId,
      resultJson: params.resultJson,
      version: params.version,
    });
    const auditChecksum = await sha256Hex(checksumPayload);
    const hmacPayload = `${params.tenantId}:${params.id}:${params.version}:${params.approvalState}:${auditChecksum}`;
    const invocationHmac = await hmacSha256Hex(this.signingSecret, hmacPayload);
    return { auditChecksum, invocationHmac };
  }

  private async appendUsageLedger(
    tenantId: string,
    invocationId: string,
    action: string,
    latencyMs: number,
    createdAt: string,
  ): Promise<void> {
    const ledgerId = crypto.randomUUID();
    await this.db
      .prepare(
        "INSERT INTO f12_mcp_usage_ledger (id, tenant_id, invocation_id, action, latency_ms, created_at) VALUES (?, ?, ?, ?, ?, ?)",
      )
      .bind(ledgerId, tenantId, invocationId, action, latencyMs, createdAt)
      .run();
  }

  public async invokeTool(
    tenantId: string,
    actorId: string,
    input: InvokeMcpToolInput,
    idempotencyKey?: string,
  ): Promise<InvokeToolResult> {
    const startedAt = Date.now();

    if (typeof tenantId !== "string" || tenantId.trim().length === 0) {
      throw new McpPolicyError("tenantId is required.", "INVALID_TENANT");
    }
    if (typeof actorId !== "string" || actorId.trim().length === 0) {
      throw new McpPolicyError("actorId is required.", "INVALID_ACTOR");
    }

    const validation = validateInvokeMcpToolInput(input);
    if (!validation.ok) {
      throw new McpPolicyError(validation.message, validation.code);
    }

    const normalizedKey =
      typeof idempotencyKey === "string" && idempotencyKey.trim().length > 0
        ? idempotencyKey.trim()
        : null;

    if (normalizedKey !== null) {
      const existingRow = await this.db
        .prepare(
          `SELECT ${SELECT_INVOCATION_COLUMNS} FROM f12_mcp_tool_invocations WHERE tenant_id = ? AND idempotency_key = ? AND deleted_at IS NULL LIMIT 1`,
        )
        .bind(tenantId, normalizedKey)
        .first<McpInvocationRow>();

      if (existingRow !== null) {
        const latencyMs = Math.max(0, Date.now() - startedAt);
        await this.appendUsageLedger(
          tenantId,
          existingRow.id,
          "invoke_replayed",
          latencyMs,
          new Date().toISOString(),
        );
        return {
          record: mapRowToRecord(existingRow),
          replayed: true,
          latencyMs,
        };
      }
    }

    const validInput = validation.value;
    const schema = MCP_TOOL_SCHEMAS[validInput.toolName];
    const nowIso = new Date().toISOString();
    const id = crypto.randomUUID();
    const version = 1;
    const approvalState: McpApprovalState = schema.requiresHumanApproval
      ? "pending_approval"
      : "executed";

    const resultObj =
      approvalState === "executed"
        ? buildExecutionResult(
            validInput.toolName,
            validInput.arguments,
            actorId,
            nowIso,
            null,
          )
        : null;

    const argumentsJson = canonicalStringify(validInput.arguments);
    const resultJson =
      resultObj !== null ? canonicalStringify(resultObj) : null;

    const { auditChecksum, invocationHmac } = await this.computeIntegrityProofs({
      id,
      tenantId,
      toolName: validInput.toolName,
      capabilityScope: schema.requiredScope,
      argumentsJson,
      riskLevel: schema.riskLevel,
      approvalState,
      approverId: null,
      resultJson,
      version,
    });

    await this.db
      .prepare(
        `INSERT INTO f12_mcp_tool_invocations (${SELECT_INVOCATION_COLUMNS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`,
      )
      .bind(
        id,
        tenantId,
        normalizedKey,
        validInput.toolName,
        schema.requiredScope,
        argumentsJson,
        schema.riskLevel,
        approvalState,
        null,
        resultJson,
        auditChecksum,
        invocationHmac,
        version,
        nowIso,
        nowIso,
      )
      .run();

    const latencyMs = Math.max(0, Date.now() - startedAt);
    await this.appendUsageLedger(
      tenantId,
      id,
      approvalState === "executed"
        ? "invoke_executed"
        : "invoke_pending_approval",
      latencyMs,
      nowIso,
    );

    const record: McpToolInvocationRecord = {
      id,
      tenantId,
      idempotencyKey: normalizedKey,
      toolName: validInput.toolName,
      capabilityScope: schema.requiredScope,
      arguments: validInput.arguments,
      riskLevel: schema.riskLevel,
      approvalState,
      approverId: null,
      result: resultObj,
      auditChecksum,
      invocationHmac,
      version,
      createdAt: nowIso,
      updatedAt: nowIso,
      deletedAt: null,
    };

    return { record, replayed: false, latencyMs };
  }

  public async listInvocations(
    tenantId: string,
    limit = 50,
  ): Promise<McpToolInvocationRecord[]> {
    const safeLimit = Math.max(1, Math.min(200, Math.trunc(limit)));
    const result = await this.db
      .prepare(
        `SELECT ${SELECT_INVOCATION_COLUMNS} FROM f12_mcp_tool_invocations WHERE tenant_id = ? AND deleted_at IS NULL ORDER BY created_at DESC, id DESC LIMIT ?`,
      )
      .bind(tenantId, safeLimit)
      .all<McpInvocationRow>();

    const rows = result.results ?? [];
    return rows.map((row) => mapRowToRecord(row));
  }

  public async getInvocation(
    tenantId: string,
    id: string,
  ): Promise<McpToolInvocationRecord | null> {
    const row = await this.db
      .prepare(
        `SELECT ${SELECT_INVOCATION_COLUMNS} FROM f12_mcp_tool_invocations WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL LIMIT 1`,
      )
      .bind(tenantId, id)
      .first<McpInvocationRow>();

    return row !== null ? mapRowToRecord(row) : null;
  }

  public async updateInvocation(
    tenantId: string,
    actorId: string,
    id: string,
    input: UpdateMcpInvocationInput,
  ): Promise<McpToolInvocationRecord> {
    const startedAt = Date.now();

    if (typeof actorId !== "string" || actorId.trim().length === 0) {
      throw new McpPolicyError("actorId is required.", "INVALID_ACTOR");
    }

    const validation = validateUpdateMcpInvocationInput(input);
    if (!validation.ok) {
      throw new McpPolicyError(validation.message, validation.code);
    }

    const existingRow = await this.db
      .prepare(
        `SELECT ${SELECT_INVOCATION_COLUMNS} FROM f12_mcp_tool_invocations WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL LIMIT 1`,
      )
      .bind(tenantId, id)
      .first<McpInvocationRow>();

    if (existingRow === null) {
      throw new McpNotFoundError(
        `MCP invocation '${id}' was not found for tenant.`,
      );
    }

    const existing = mapRowToRecord(existingRow);
    const validInput = validation.value;

    if (existing.version !== validInput.expectedVersion) {
      throw new McpConflictError(
        `Version conflict for invocation '${id}': expected ${validInput.expectedVersion}, actual ${existing.version}.`,
      );
    }

    if (!isValidApprovalTransition(existing.approvalState, validInput.approvalState)) {
      throw new McpPolicyError(
        `Invalid approval state transition from '${existing.approvalState}' to '${validInput.approvalState}'.`,
        "INVALID_STATE_TRANSITION",
      );
    }

    const nowIso = new Date().toISOString();
    const nextVersion = existing.version + 1;
    const nextApproverId =
      validInput.approvalState === "approved" ||
      validInput.approvalState === "rejected"
        ? actorId
        : existing.approverId;

    let nextResult: Record<string, unknown> | null = existing.result;
    if (validInput.approvalState === "executed") {
      nextResult = buildExecutionResult(
        existing.toolName,
        existing.arguments,
        actorId,
        nowIso,
        nextApproverId,
        validInput.approverNote,
      );
    } else if (validInput.approverNote !== undefined) {
      nextResult = {
        decision: validInput.approvalState,
        decidedBy: actorId,
        decidedAt: nowIso,
        approverNote: validInput.approverNote,
      };
    }

    const nextResultJson =
      nextResult !== null ? canonicalStringify(nextResult) : null;

    const { auditChecksum, invocationHmac } = await this.computeIntegrityProofs({
      id: existing.id,
      tenantId: existing.tenantId,
      toolName: existing.toolName,
      capabilityScope: existing.capabilityScope,
      argumentsJson: existingRow.arguments_json,
      riskLevel: existing.riskLevel,
      approvalState: validInput.approvalState,
      approverId: nextApproverId,
      resultJson: nextResultJson,
      version: nextVersion,
    });

    const updateRes = await this.db
      .prepare(
        "UPDATE f12_mcp_tool_invocations SET approval_state = ?, approver_id = ?, result_json = ?, audit_checksum = ?, invocation_hmac = ?, version = ?, updated_at = ? WHERE tenant_id = ? AND id = ? AND version = ? AND deleted_at IS NULL",
      )
      .bind(
        validInput.approvalState,
        nextApproverId,
        nextResultJson,
        auditChecksum,
        invocationHmac,
        nextVersion,
        nowIso,
        tenantId,
        id,
        validInput.expectedVersion,
      )
      .run();

    const changes = updateRes.meta?.changes ?? 0;
    if (changes === 0) {
      throw new McpConflictError(
        `Concurrent update conflict for invocation '${id}'.`,
      );
    }

    const latencyMs = Math.max(0, Date.now() - startedAt);
    await this.appendUsageLedger(
      tenantId,
      id,
      `transition_${existing.approvalState}_to_${validInput.approvalState}`,
      latencyMs,
      nowIso,
    );

    return {
      ...existing,
      approvalState: validInput.approvalState,
      approverId: nextApproverId,
      result: nextResult,
      auditChecksum,
      invocationHmac,
      version: nextVersion,
      updatedAt: nowIso,
    };
  }

  public async deleteInvocation(
    tenantId: string,
    actorId: string,
    id: string,
  ): Promise<DeleteInvocationResult> {
    const startedAt = Date.now();

    if (typeof actorId !== "string" || actorId.trim().length === 0) {
      throw new McpPolicyError("actorId is required.", "INVALID_ACTOR");
    }

    const nowIso = new Date().toISOString();
    const deleteRes = await this.db
      .prepare(
        "UPDATE f12_mcp_tool_invocations SET deleted_at = ?, updated_at = ?, version = version + 1 WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL",
      )
      .bind(nowIso, nowIso, tenantId, id)
      .run();

    const changes = deleteRes.meta?.changes ?? 0;
    if (changes === 0) {
      throw new McpNotFoundError(
        `MCP invocation '${id}' was not found for tenant.`,
      );
    }

    const latencyMs = Math.max(0, Date.now() - startedAt);
    await this.appendUsageLedger(
      tenantId,
      id,
      "soft_delete",
      latencyMs,
      nowIso,
    );

    return {
      deleted: true,
      id,
      deletedAt: nowIso,
    };
  }
}
