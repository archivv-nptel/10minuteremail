import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";

import {
  MCP_TOOL_SCHEMAS,
  validateInvokeMcpToolInput,
  validateUpdateMcpInvocationInput,
} from "./typed_mcp_server_tool_schema_contract_schema.ts";
import {
  McpConflictError,
  McpExecutionUnavailableError,
  McpNotFoundError,
  McpPolicyError,
  McpToolContractRepository,
} from "./typed_mcp_server_tool_schema_contract_adapter.ts";

const migration = readFileSync(
  new URL("../../../../db/migrations/r25-f12_typed_mcp_server_tool_schema_contract.sql", import.meta.url),
  "utf8",
);

class SqliteD1Database {
  constructor() {
    this.sql = new DatabaseSync(":memory:");
    this.sql.exec(migration);
  }

  get invocations() {
    return this.sql.prepare("SELECT * FROM f12_mcp_tool_invocations").all();
  }

  get usageLedger() {
    return this.sql.prepare("SELECT * FROM f12_mcp_usage_ledger ORDER BY rowid").all();
  }

  prepare(sql) {
    const statement = this.sql.prepare(sql);
    return {
      bind: (...params) => ({
        first: async () => statement.get(...params) ?? null,
        all: async () => ({ success: true, results: statement.all(...params) }),
        run: async () => ({ success: true, meta: statement.run(...params) }),
      }),
    };
  }
}

function bytesToHex(bytes) {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

async function computeExpectedHmac(secret, payload) {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, encoder.encode(payload));
  return bytesToHex(new Uint8Array(sig));
}

test("strict JSON-schema argument validation and built-in MCP tool registry", () => {
  assert.equal(MCP_TOOL_SCHEMAS["mailbox.list_messages"].riskLevel, "low");
  assert.equal(MCP_TOOL_SCHEMAS["mailbox.extract_otp"].riskLevel, "medium");
  assert.equal(MCP_TOOL_SCHEMAS["mailbox.send_reply"].riskLevel, "high");
  assert.equal(MCP_TOOL_SCHEMAS["vault.rotate_key"].riskLevel, "high");

  const validListDefault = validateInvokeMcpToolInput({
    toolName: "mailbox.list_messages",
    grantedScopes: ["mcp:read"],
    arguments: {},
  });
  assert.equal(validListDefault.ok, true);

  const validListLimit = validateInvokeMcpToolInput({
    toolName: "mailbox.list_messages",
    grantedScopes: ["mcp:read"],
    arguments: { limit: 15 },
  });
  assert.equal(validListLimit.ok, true);

  const unknownTool = validateInvokeMcpToolInput({
    toolName: "mailbox.drop_table",
    grantedScopes: ["mcp:admin"],
    arguments: {},
  });
  assert.equal(unknownTool.ok, false);
  assert.equal(unknownTool.code, "UNKNOWN_TOOL");

  const missingRequired = validateInvokeMcpToolInput({
    toolName: "mailbox.extract_otp",
    grantedScopes: ["mcp:read"],
    arguments: {},
  });
  assert.equal(missingRequired.ok, false);
  assert.equal(missingRequired.code, "MISSING_REQUIRED_ARGUMENT");

  const wrongType = validateInvokeMcpToolInput({
    toolName: "mailbox.list_messages",
    grantedScopes: ["mcp:read"],
    arguments: { limit: "25" },
  });
  assert.equal(wrongType.ok, false);
  assert.equal(wrongType.code, "INVALID_ARGUMENT_TYPE");

  const extraArg = validateInvokeMcpToolInput({
    toolName: "vault.rotate_key",
    grantedScopes: ["mcp:admin"],
    arguments: { vaultId: "vault-01", force: true },
  });
  assert.equal(extraArg.ok, false);
  assert.equal(extraArg.code, "UNKNOWN_ARGUMENT");

  const invalidUpdate = validateUpdateMcpInvocationInput({
    expectedVersion: 0,
    approvalState: "approved",
  });
  assert.equal(invalidUpdate.ok, false);
  assert.equal(invalidUpdate.code, "INVALID_EXPECTED_VERSION");
});

test("missing capability scope fails closed in validator and repository", async () => {
  const missingWrite = validateInvokeMcpToolInput({
    toolName: "mailbox.send_reply",
    grantedScopes: ["mcp:read"],
    arguments: {
      to: "ops@example.com",
      subject: "Status",
      body: "All green.",
    },
  });
  assert.equal(missingWrite.ok, false);
  assert.equal(missingWrite.code, "MISSING_CAPABILITY_SCOPE");

  const db = new SqliteD1Database();
  const repo = new McpToolContractRepository(db, "test-signing-secret");

  await assert.rejects(
    () =>
      repo.invokeTool("tenant-a", "agent-1", {
        toolName: "vault.rotate_key",
        grantedScopes: ["mcp:read", "mcp:write"],
        arguments: { vaultId: "v-100" },
      }),
    (err) => {
      assert.ok(err instanceof McpPolicyError);
      assert.equal(err.code, "MISSING_CAPABILITY_SCOPE");
      return true;
    },
  );
});

test("HITL approval state machine enforces valid transitions and rejects invalid ones", async () => {
  const db = new SqliteD1Database();
  const repo = new McpToolContractRepository(db, "hitl-secret-key");

  for (const request of [
    { toolName: "mailbox.list_messages", arguments: { limit: 10 } },
    { toolName: "mailbox.extract_otp", arguments: { messageId: "synthetic-message" } },
  ]) {
    await assert.rejects(
      () => repo.invokeTool("tenant-a", "agent-1", { ...request, grantedScopes: ["mcp:read"] }),
      (err) => err instanceof McpExecutionUnavailableError && err.statusCode === 503,
    );
  }
  assert.deepEqual(db.invocations, []);
  assert.deepEqual(db.usageLedger, []);

  // High risk starts in pending_approval
  const highRes = await repo.invokeTool("tenant-a", "agent-1", {
    toolName: "mailbox.send_reply",
    grantedScopes: ["mcp:write"],
    arguments: {
      to: "alice@example.com",
      subject: "Invoice #99",
      body: "Attached.",
    },
  });
  assert.equal(highRes.record.approvalState, "pending_approval");
  assert.equal(highRes.record.result, null);
  assert.equal(highRes.record.version, 1);

  // Cannot skip approval directly to executed
  await assert.rejects(
    () =>
      repo.updateInvocation("tenant-a", "human-approver", highRes.record.id, {
        expectedVersion: 1,
        approvalState: "executed",
      }),
    (err) => {
      assert.ok(err instanceof McpPolicyError);
      assert.equal(err.code, "INVALID_STATE_TRANSITION");
      return true;
    },
  );

  // pending_approval -> approved
  const approved = await repo.updateInvocation(
    "tenant-a",
    "human-approver",
    highRes.record.id,
    {
      expectedVersion: 1,
      approvalState: "approved",
      approverNote: "Verified recipient domain.",
    },
  );
  assert.equal(approved.approvalState, "approved");
  assert.equal(approved.approverId, "human-approver");
  assert.equal(approved.version, 2);

  // approved -> rejected is invalid
  await assert.rejects(
    () =>
      repo.updateInvocation("tenant-a", "human-approver", highRes.record.id, {
        expectedVersion: 2,
        approvalState: "rejected",
      }),
    (err) => err instanceof McpPolicyError,
  );

  const ledgerCount = db.usageLedger.length;
  await assert.rejects(
    () => repo.updateInvocation("tenant-a", "executor-worker", highRes.record.id, {
      expectedVersion: 2,
      approvalState: "executed",
    }),
    (err) => err instanceof McpExecutionUnavailableError,
  );
  assert.deepEqual(await repo.getInvocation("tenant-a", highRes.record.id), approved);
  assert.equal(db.usageLedger.length, ledgerCount);

});

test("SHA-256 audit checksum and HMAC-SHA256 signature verify deterministically", async () => {
  const secret = "super-secret-signing-key-2026";
  const db = new SqliteD1Database();
  const repo = new McpToolContractRepository(db, secret);

  const { record } = await repo.invokeTool("tenant-crypto", "agent-c", {
    toolName: "vault.rotate_key",
    grantedScopes: ["mcp:admin"],
    arguments: { vaultId: "vault-prod-1" },
  });

  assert.match(record.auditChecksum, /^[0-9a-f]{64}$/);
  assert.match(record.invocationHmac, /^[0-9a-f]{64}$/);

  const expectedHmac = await computeExpectedHmac(
    secret,
    `${record.tenantId}:${record.id}:${record.version}:${record.approvalState}:${record.auditChecksum}`,
  );
  assert.equal(record.invocationHmac, expectedHmac);

  const updated = await repo.updateInvocation(
    "tenant-crypto",
    "sec-admin",
    record.id,
    { expectedVersion: 1, approvalState: "rejected" },
  );
  assert.notEqual(updated.auditChecksum, record.auditChecksum);
  assert.notEqual(updated.invocationHmac, record.invocationHmac);

  const expectedUpdatedHmac = await computeExpectedHmac(
    secret,
    `${updated.tenantId}:${updated.id}:${updated.version}:${updated.approvalState}:${updated.auditChecksum}`,
  );
  assert.equal(updated.invocationHmac, expectedUpdatedHmac);
});

test("idempotency key replays existing invocation without creating duplicates", async () => {
  const db = new SqliteD1Database();
  const repo = new McpToolContractRepository(db, "idem-secret");

  const first = await repo.invokeTool(
    "tenant-a",
    "agent-1",
    {
      toolName: "vault.rotate_key",
      grantedScopes: ["mcp:admin"],
      arguments: { vaultId: "synthetic-vault" },
    },
    "idem-key-123",
  );
  assert.equal(first.replayed, false);

  const second = await repo.invokeTool(
    "tenant-a",
    "agent-1",
    {
      toolName: "vault.rotate_key",
      grantedScopes: ["mcp:admin"],
      arguments: { vaultId: "synthetic-vault" },
    },
    "idem-key-123",
  );
  assert.equal(second.replayed, true);
  assert.equal(second.record.id, first.record.id);
  assert.equal(second.record.auditChecksum, first.record.auditChecksum);
  assert.equal(second.record.invocationHmac, first.record.invocationHmac);
  assert.equal(db.invocations.length, 1);

  // Same idempotency key for a different tenant creates a new invocation
  const otherTenant = await repo.invokeTool(
    "tenant-b",
    "agent-2",
    {
      toolName: "vault.rotate_key",
      grantedScopes: ["mcp:admin"],
      arguments: { vaultId: "synthetic-vault" },
    },
    "idem-key-123",
  );
  assert.equal(otherTenant.replayed, false);
  assert.notEqual(otherTenant.record.id, first.record.id);
  assert.equal(db.invocations.length, 2);
});

test("optimistic locking raises 409 McpConflictError on stale expectedVersion", async () => {
  const db = new SqliteD1Database();
  const repo = new McpToolContractRepository(db, "lock-secret");

  const { record } = await repo.invokeTool("tenant-a", "agent-1", {
    toolName: "vault.rotate_key",
    grantedScopes: ["mcp:admin"],
    arguments: { vaultId: "vault-lock" },
  });

  await repo.updateInvocation("tenant-a", "admin-1", record.id, {
    expectedVersion: 1,
    approvalState: "approved",
  });

  await assert.rejects(
    () =>
      repo.updateInvocation("tenant-a", "admin-2", record.id, {
        expectedVersion: 1,
        approvalState: "rejected",
      }),
    (err) => {
      assert.ok(err instanceof McpConflictError);
      assert.equal(err.statusCode, 409);
      return true;
    },
  );
});

test("soft-delete hides invocation while preserving immutable usage ledger", async () => {
  const db = new SqliteD1Database();
  const repo = new McpToolContractRepository(db, "delete-secret");

  const { record } = await repo.invokeTool("tenant-a", "agent-1", {
    toolName: "vault.rotate_key",
    grantedScopes: ["mcp:admin"],
    arguments: { vaultId: "vault-del" },
  });

  await repo.updateInvocation("tenant-a", "admin-1", record.id, {
    expectedVersion: 1,
    approvalState: "approved",
  });

  const delRes = await repo.deleteInvocation("tenant-a", "admin-1", record.id);
  assert.equal(delRes.deleted, true);
  assert.equal(delRes.id, record.id);

  assert.equal(await repo.getInvocation("tenant-a", record.id), null);
  assert.deepEqual(await repo.listInvocations("tenant-a"), []);

  // Second delete fails with 404
  await assert.rejects(
    () => repo.deleteInvocation("tenant-a", "admin-1", record.id),
    (err) => err instanceof McpNotFoundError && err.statusCode === 404,
  );

  // Immutable usage ledger preserves all 3 lifecycle events
  const ledgerActions = db.usageLedger
    .filter((entry) => entry.invocation_id === record.id)
    .map((entry) => entry.action);
  assert.deepEqual(ledgerActions, [
    "invoke_pending_approval",
    "transition_pending_approval_to_approved",
    "soft_delete",
  ]);
});

test("tenant isolation blocks cross-tenant reads, updates, and deletes", async () => {
  const db = new SqliteD1Database();
  const repo = new McpToolContractRepository(db, "iso-secret");

  const { record } = await repo.invokeTool("tenant-alpha", "agent-a", {
    toolName: "vault.rotate_key",
    grantedScopes: ["mcp:admin"],
    arguments: { vaultId: "vault-alpha" },
  });

  assert.equal(await repo.getInvocation("tenant-beta", record.id), null);
  assert.deepEqual(await repo.listInvocations("tenant-beta"), []);

  await assert.rejects(
    () =>
      repo.updateInvocation("tenant-beta", "attacker", record.id, {
        expectedVersion: 1,
        approvalState: "approved",
      }),
    (err) => err instanceof McpNotFoundError,
  );

  await assert.rejects(
    () => repo.deleteInvocation("tenant-beta", "attacker", record.id),
    (err) => err instanceof McpNotFoundError,
  );

  // Original tenant still sees intact record
  const stillThere = await repo.getInvocation("tenant-alpha", record.id);
  assert.notEqual(stillThere, null);
  assert.equal(stillThere?.approvalState, "pending_approval");
});

test("legacy stub results are not returned as verified executions", async () => {
  const db = new SqliteD1Database();
  const repo = new McpToolContractRepository(db, "test-secret");
  const input = {
    toolName: "vault.rotate_key",
    grantedScopes: ["mcp:admin"],
    arguments: { vaultId: "synthetic-vault" },
  };
  const { record } = await repo.invokeTool("tenant-a", "agent-a", input, "key");
  const legacy = JSON.stringify({ status: "executed", rotated: true });
  db.sql.prepare("UPDATE f12_mcp_tool_invocations SET approval_state = 'executed', result_json = ?").run(legacy);
  for (const found of [
    await repo.getInvocation("tenant-a", record.id),
    ...(await repo.listInvocations("tenant-a")),
    (await repo.invokeTool("tenant-a", "agent-a", input, "key")).record,
  ]) {
    assert.equal(found.executionAvailable, false);
    assert.deepEqual(found.result, { status: "unverified_legacy" });
  }
  assert.equal(db.invocations[0].result_json, legacy);
  await assert.rejects(
    () => repo.invokeTool("tenant-a", "agent-a", {
      ...input, arguments: { vaultId: "other-synthetic-vault" },
    }, "key"),
    (err) => err instanceof McpConflictError && err.code === "MCP_IDEMPOTENCY_CONFLICT",
  );
});
