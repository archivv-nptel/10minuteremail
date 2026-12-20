export type McpEmailTool = 'create_alias' | 'read_otp' | 'send_safe';
export type McpSessionStatus = 'completed' | 'blocked_by_f74' | 'revoked';

export interface CreateMcpSessionInput {
  idempotencyKey: string;
  agentId: string;
  toolName: McpEmailTool;
  aliasAddress?: string;
  inboundBody?: string;
}

export interface UpdateMcpSessionInput {
  expectedVersion: number;
  status: McpSessionStatus;
}

export interface McpSessionRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  agentId: string;
  toolName: McpEmailTool;
  aliasAddress: string;
  extractedOtp: string | null;
  firewallStatus: string;
  latencyMs: number;
  status: McpSessionStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface McpSessionUsageSummary {
  tenantId: string;
  totalMcpCalls: number;
  totalFirewallBlocks: number;
  updatedAt: string;
}

export function validateCreateMcpSessionInput(raw: unknown): CreateMcpSessionInput {
  if (!raw || typeof raw !== 'object') throw new Error('Request body must be a JSON object');
  const obj = raw as Record<string, unknown>;
  const idempotencyKey = typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 3 || idempotencyKey.length > 128) throw new Error('idempotencyKey must be 3-128 characters');
  const agentId = typeof obj.agentId === 'string' ? obj.agentId.trim() : '';
  if (agentId.length < 2 || agentId.length > 128) throw new Error('agentId must be 2-128 characters');
  const toolName = obj.toolName as McpEmailTool;
  if (!['create_alias', 'read_otp', 'send_safe'].includes(toolName)) {
    throw new Error('toolName must be create_alias, read_otp, or send_safe');
  }
  const aliasAddress = typeof obj.aliasAddress === 'string' && obj.aliasAddress.trim() ? obj.aliasAddress.trim().toLowerCase() : undefined;
  const inboundBody = typeof obj.inboundBody === 'string' ? obj.inboundBody : undefined;
  return { idempotencyKey, agentId, toolName, aliasAddress, inboundBody };
}

export function validateUpdateMcpSessionInput(raw: unknown): UpdateMcpSessionInput {
  if (!raw || typeof raw !== 'object') throw new Error('Request body must be a JSON object');
  const obj = raw as Record<string, unknown>;
  const expectedVersion = Number(obj.expectedVersion);
  if (!Number.isInteger(expectedVersion) || expectedVersion < 1) throw new Error('expectedVersion must be a positive integer');
  const status = obj.status as McpSessionStatus;
  if (!['completed', 'blocked_by_f74', 'revoked'].includes(status)) throw new Error('status must be completed, blocked_by_f74, or revoked');
  return { expectedVersion, status };
}
