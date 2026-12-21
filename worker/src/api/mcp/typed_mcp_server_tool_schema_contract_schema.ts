export const MCP_CONTRACT_VERSION = "contracts.mcp.gateway.v1" as const;
export const MCP_CONTRACT_OWNER = "OWN-20" as const;

export type McpRiskLevel = "low" | "medium" | "high";
export type McpApprovalState =
  | "pending_approval"
  | "approved"
  | "rejected"
  | "executed";
export type McpMutableApprovalState = "approved" | "rejected" | "executed";
export type McpCapabilityScope = "mcp:read" | "mcp:write" | "mcp:admin";

export interface McpJsonSchemaProperty {
  readonly type: "string" | "number" | "boolean";
  readonly required: boolean;
  readonly description: string;
  readonly minLength?: number;
  readonly maxLength?: number;
  readonly minimum?: number;
  readonly maximum?: number;
  readonly integer?: boolean;
}

export interface McpToolInputSchema {
  readonly type: "object";
  readonly additionalProperties: false;
  readonly required: readonly string[];
  readonly properties: Readonly<Record<string, McpJsonSchemaProperty>>;
}

export interface McpToolSchemaDefinition {
  readonly toolName: McpToolName;
  readonly contractVersion: typeof MCP_CONTRACT_VERSION;
  readonly owner: typeof MCP_CONTRACT_OWNER;
  readonly description: string;
  readonly riskLevel: McpRiskLevel;
  readonly requiredScope: McpCapabilityScope;
  readonly requiresHumanApproval: boolean;
  readonly inputSchema: McpToolInputSchema;
}

export type McpToolName =
  | "mailbox.list_messages"
  | "mailbox.extract_otp"
  | "mailbox.send_reply"
  | "vault.rotate_key";

export const MCP_TOOL_SCHEMAS: Readonly<
  Record<McpToolName, McpToolSchemaDefinition>
> = Object.freeze({
  "mailbox.list_messages": {
    toolName: "mailbox.list_messages",
    contractVersion: MCP_CONTRACT_VERSION,
    owner: MCP_CONTRACT_OWNER,
    description: "List recent messages in the tenant mailbox.",
    riskLevel: "low",
    requiredScope: "mcp:read",
    requiresHumanApproval: false,
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: [],
      properties: {
        limit: {
          type: "number",
          required: false,
          integer: true,
          minimum: 1,
          maximum: 100,
          description: "Optional maximum number of messages to return (1-100).",
        },
      },
    },
  },
  "mailbox.extract_otp": {
    toolName: "mailbox.extract_otp",
    contractVersion: MCP_CONTRACT_VERSION,
    owner: MCP_CONTRACT_OWNER,
    description: "Extract a one-time verification code from a specific message.",
    riskLevel: "medium",
    requiredScope: "mcp:read",
    requiresHumanApproval: false,
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["messageId"],
      properties: {
        messageId: {
          type: "string",
          required: true,
          minLength: 1,
          maxLength: 256,
          description: "Identifier of the message from which to extract an OTP.",
        },
      },
    },
  },
  "mailbox.send_reply": {
    toolName: "mailbox.send_reply",
    contractVersion: MCP_CONTRACT_VERSION,
    owner: MCP_CONTRACT_OWNER,
    description:
      "Send an outbound email reply on behalf of the tenant (requires HITL approval).",
    riskLevel: "high",
    requiredScope: "mcp:write",
    requiresHumanApproval: true,
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["to", "subject", "body"],
      properties: {
        to: {
          type: "string",
          required: true,
          minLength: 3,
          maxLength: 320,
          description: "Recipient email address.",
        },
        subject: {
          type: "string",
          required: true,
          minLength: 1,
          maxLength: 256,
          description: "Subject line of the reply.",
        },
        body: {
          type: "string",
          required: true,
          minLength: 1,
          maxLength: 20000,
          description: "Plain-text body of the reply.",
        },
      },
    },
  },
  "vault.rotate_key": {
    toolName: "vault.rotate_key",
    contractVersion: MCP_CONTRACT_VERSION,
    owner: MCP_CONTRACT_OWNER,
    description:
      "Rotate the active cryptographic key for a vault (requires HITL approval).",
    riskLevel: "high",
    requiredScope: "mcp:admin",
    requiresHumanApproval: true,
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["vaultId"],
      properties: {
        vaultId: {
          type: "string",
          required: true,
          minLength: 1,
          maxLength: 128,
          description: "Identifier of the vault whose key will be rotated.",
        },
      },
    },
  },
});

export interface ValidationFailure {
  readonly ok: false;
  readonly code: string;
  readonly message: string;
}

export interface ValidationSuccess<T> {
  readonly ok: true;
  readonly value: T;
}

export type ValidationResult<T> = ValidationSuccess<T> | ValidationFailure;

export interface InvokeMcpToolInput {
  readonly toolName: McpToolName;
  readonly grantedScopes: readonly string[];
  readonly arguments: Record<string, unknown>;
}

export interface UpdateMcpInvocationInput {
  readonly expectedVersion: number;
  readonly approvalState: McpMutableApprovalState;
  readonly approverNote?: string;
}

export interface McpToolInvocationRecord {
  readonly id: string;
  readonly tenantId: string;
  readonly idempotencyKey: string | null;
  readonly toolName: McpToolName;
  readonly capabilityScope: McpCapabilityScope;
  readonly arguments: Record<string, unknown>;
  readonly riskLevel: McpRiskLevel;
  readonly approvalState: McpApprovalState;
  readonly approverId: string | null;
  readonly executionAvailable: false;
  readonly result: Record<string, unknown> | null;
  readonly auditChecksum: string;
  readonly invocationHmac: string;
  readonly version: number;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly deletedAt: string | null;
}

export interface McpUsageLedgerRecord {
  readonly id: string;
  readonly tenantId: string;
  readonly invocationId: string;
  readonly action: string;
  readonly latencyMs: number;
  readonly createdAt: string;
}

export const VALID_APPROVAL_TRANSITIONS: Readonly<
  Record<McpApprovalState, readonly McpApprovalState[]>
> = Object.freeze({
  pending_approval: ["approved", "rejected"],
  approved: ["executed"],
  rejected: [],
  executed: [],
});

export function isValidApprovalTransition(
  from: McpApprovalState,
  to: McpApprovalState,
): boolean {
  const allowed = VALID_APPROVAL_TRANSITIONS[from];
  return allowed.includes(to);
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isKnownMcpToolName(value: string): value is McpToolName {
  return Object.prototype.hasOwnProperty.call(MCP_TOOL_SCHEMAS, value);
}

function fail(code: string, message: string): ValidationFailure {
  return { ok: false, code, message };
}

export function validateInvokeMcpToolInput(
  raw: unknown,
): ValidationResult<InvokeMcpToolInput> {
  if (!isPlainRecord(raw)) {
    return fail("INVALID_PAYLOAD", "Request body must be a JSON object.");
  }

  const rawToolName = raw.toolName;
  if (typeof rawToolName !== "string" || !isKnownMcpToolName(rawToolName)) {
    return fail(
      "UNKNOWN_TOOL",
      `Unsupported MCP tool: ${String(rawToolName ?? "")}.`,
    );
  }

  const schema = MCP_TOOL_SCHEMAS[rawToolName];

  const rawScopes = raw.grantedScopes;
  if (
    !Array.isArray(rawScopes) ||
    !rawScopes.every(
      (scope): scope is string =>
        typeof scope === "string" && scope.trim().length > 0,
    )
  ) {
    return fail(
      "INVALID_SCOPES",
      "grantedScopes must be an array of non-empty capability scope strings.",
    );
  }

  const normalizedScopes = rawScopes.map((scope) => scope.trim());
  if (!normalizedScopes.includes(schema.requiredScope)) {
    return fail(
      "MISSING_CAPABILITY_SCOPE",
      `Tool '${rawToolName}' requires capability scope '${schema.requiredScope}'.`,
    );
  }

  const rawArgs = raw.arguments;
  if (!isPlainRecord(rawArgs)) {
    return fail(
      "INVALID_ARGUMENTS",
      "arguments must be a JSON object matching the tool schema.",
    );
  }

  const propertyDefs = schema.inputSchema.properties;
  for (const key of Object.keys(rawArgs)) {
    if (!Object.prototype.hasOwnProperty.call(propertyDefs, key)) {
      return fail(
        "UNKNOWN_ARGUMENT",
        `Unexpected argument '${key}' for tool '${rawToolName}'.`,
      );
    }
  }

  const validatedArgs: Record<string, unknown> = {};

  for (const [key, prop] of Object.entries(propertyDefs)) {
    const hasKey = Object.prototype.hasOwnProperty.call(rawArgs, key);
    const val = hasKey ? rawArgs[key] : undefined;

    if (val === undefined || val === null) {
      if (prop.required) {
        return fail(
          "MISSING_REQUIRED_ARGUMENT",
          `Missing required argument '${key}' for tool '${rawToolName}'.`,
        );
      }
      if (val === null) {
        return fail(
          "INVALID_ARGUMENT_TYPE",
          `Argument '${key}' must be of type '${prop.type}', not null.`,
        );
      }
      continue;
    }

    if (typeof val !== prop.type) {
      return fail(
        "INVALID_ARGUMENT_TYPE",
        `Argument '${key}' must be of type '${prop.type}'.`,
      );
    }

    if (prop.type === "string") {
      const strVal = val as string;
      if (
        prop.minLength !== undefined &&
        strVal.trim().length < prop.minLength
      ) {
        return fail(
          "INVALID_ARGUMENT_VALUE",
          `Argument '${key}' must have length >= ${prop.minLength}.`,
        );
      }
      if (prop.maxLength !== undefined && strVal.length > prop.maxLength) {
        return fail(
          "INVALID_ARGUMENT_VALUE",
          `Argument '${key}' must have length <= ${prop.maxLength}.`,
        );
      }
      validatedArgs[key] = strVal;
    } else if (prop.type === "number") {
      const numVal = val as number;
      if (!Number.isFinite(numVal)) {
        return fail(
          "INVALID_ARGUMENT_VALUE",
          `Argument '${key}' must be a finite number.`,
        );
      }
      if (prop.integer && !Number.isInteger(numVal)) {
        return fail(
          "INVALID_ARGUMENT_VALUE",
          `Argument '${key}' must be an integer.`,
        );
      }
      if (prop.minimum !== undefined && numVal < prop.minimum) {
        return fail(
          "INVALID_ARGUMENT_VALUE",
          `Argument '${key}' must be >= ${prop.minimum}.`,
        );
      }
      if (prop.maximum !== undefined && numVal > prop.maximum) {
        return fail(
          "INVALID_ARGUMENT_VALUE",
          `Argument '${key}' must be <= ${prop.maximum}.`,
        );
      }
      validatedArgs[key] = numVal;
    } else {
      validatedArgs[key] = val;
    }
  }

  return {
    ok: true,
    value: {
      toolName: rawToolName,
      grantedScopes: normalizedScopes,
      arguments: validatedArgs,
    },
  };
}

const VALID_MUTABLE_APPROVAL_STATES: ReadonlySet<string> = new Set([
  "approved",
  "rejected",
  "executed",
]);

export function validateUpdateMcpInvocationInput(
  raw: unknown,
): ValidationResult<UpdateMcpInvocationInput> {
  if (!isPlainRecord(raw)) {
    return fail("INVALID_PAYLOAD", "Update payload must be a JSON object.");
  }

  const expectedVersion = raw.expectedVersion;
  if (
    typeof expectedVersion !== "number" ||
    !Number.isInteger(expectedVersion) ||
    expectedVersion < 1
  ) {
    return fail(
      "INVALID_EXPECTED_VERSION",
      "expectedVersion must be an integer >= 1.",
    );
  }

  const approvalState = raw.approvalState;
  if (
    typeof approvalState !== "string" ||
    !VALID_MUTABLE_APPROVAL_STATES.has(approvalState)
  ) {
    return fail(
      "INVALID_APPROVAL_STATE",
      "approvalState must be one of: approved, rejected, executed.",
    );
  }

  const approverNote = raw.approverNote;
  if (approverNote !== undefined) {
    if (typeof approverNote !== "string") {
      return fail("INVALID_APPROVER_NOTE", "approverNote must be a string.");
    }
    if (approverNote.length > 1000) {
      return fail(
        "INVALID_APPROVER_NOTE",
        "approverNote must be at most 1000 characters.",
      );
    }
  }

  const validated: UpdateMcpInvocationInput =
    approverNote !== undefined
      ? {
          expectedVersion,
          approvalState: approvalState as McpMutableApprovalState,
          approverNote,
        }
      : {
          expectedVersion,
          approvalState: approvalState as McpMutableApprovalState,
        };

  return { ok: true, value: validated };
}
