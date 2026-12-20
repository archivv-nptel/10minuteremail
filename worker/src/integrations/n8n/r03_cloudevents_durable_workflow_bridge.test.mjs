import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  CloudEventsConflictError,
  CloudEventsNotFoundError,
  CloudEventsOutboxRepository,
  computeAuditChecksum,
  computeWebhookSignatureHmac,
  validateEnqueueCloudEventInput,
  validateUpdateOutboxEventInput,
} from "./r03_cloudevents_durable_workflow_bridge_adapter.ts";

function createInMemoryD1() {
  const outbox = new Map();
  const ledger = [];

  function cloneRow(row) {
    return row ? { ...row } : null;
  }

  function executeStatement(sql, params) {
    const normalized = sql.replace(/\s+/g, " ").trim();

    if (normalized.startsWith("INSERT INTO f13_cloudevents_outbox")) {
      const [
        id,
        tenant_id,
        idempotency_key,
        event_type,
        event_source,
        subject,
        target_webhook_url,
        payload_json,
        delivery_state,
        attempt_count,
        max_attempts,
        next_attempt_at,
        audit_checksum,
        webhook_signature_hmac,
        version,
        created_at,
        updated_at,
        deleted_at,
      ] = params;
      outbox.set(id, {
        id,
        tenant_id,
        idempotency_key,
        event_type,
        event_source,
        subject,
        target_webhook_url,
        payload_json,
        delivery_state,
        attempt_count,
        max_attempts,
        next_attempt_at,
        audit_checksum,
        webhook_signature_hmac,
        version,
        created_at,
        updated_at,
        deleted_at,
      });
      return { results: [], meta: { changes: 1 } };
    }

    if (normalized.startsWith("INSERT INTO f13_cloudevents_usage_ledger")) {
      const [id, tenant_id, event_id, action, latency_ms, created_at] = params;
      ledger.push({
        id,
        tenant_id,
        event_id,
        action,
        latency_ms,
        created_at,
      });
      return { results: [], meta: { changes: 1 } };
    }

    if (
      normalized.includes("FROM f13_cloudevents_outbox") &&
      normalized.includes("WHERE tenant_id = ? AND idempotency_key = ?")
    ) {
      const [tenantId, idempotencyKey] = params;
      const found = Array.from(outbox.values()).find(
        (row) =>
          row.tenant_id === tenantId &&
          row.idempotency_key === idempotencyKey &&
          row.deleted_at === null,
      );
      return { results: found ? [cloneRow(found)] : [], meta: { changes: 0 } };
    }

    if (
      normalized.includes("FROM f13_cloudevents_outbox") &&
      normalized.includes("WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL")
    ) {
      const [tenantId, id] = params;
      const row = outbox.get(id);
      const found =
        row && row.tenant_id === tenantId && row.deleted_at === null
          ? cloneRow(row)
          : null;
      return { results: found ? [found] : [], meta: { changes: 0 } };
    }

    if (
      normalized.includes("FROM f13_cloudevents_outbox") &&
      normalized.includes("delivery_state = 'pending'") &&
      normalized.includes("next_attempt_at <= ?")
    ) {
      const [tenantId, nowIso, limit] = params;
      const rows = Array.from(outbox.values())
        .filter(
          (row) =>
            row.tenant_id === tenantId &&
            row.deleted_at === null &&
            row.delivery_state === "pending" &&
            row.next_attempt_at <= nowIso,
        )
        .sort((a, b) => {
          const nextCmp = a.next_attempt_at.localeCompare(b.next_attempt_at);
          return nextCmp !== 0
            ? nextCmp
            : a.created_at.localeCompare(b.created_at);
        })
        .slice(0, limit)
        .map((row) => cloneRow(row));
      return { results: rows, meta: { changes: 0 } };
    }

    if (
      normalized.includes("FROM f13_cloudevents_outbox") &&
      normalized.includes("ORDER BY created_at DESC")
    ) {
      const [tenantId, limit] = params;
      const rows = Array.from(outbox.values())
        .filter(
          (row) => row.tenant_id === tenantId && row.deleted_at === null,
        )
        .sort((a, b) => b.created_at.localeCompare(a.created_at))
        .slice(0, limit)
        .map((row) => cloneRow(row));
      return { results: rows, meta: { changes: 0 } };
    }

    if (
      normalized.startsWith("UPDATE f13_cloudevents_outbox SET delivery_state = ?")
    ) {
      const [
        deliveryState,
        attemptCount,
        nextAttemptAt,
        nextVersion,
        updatedAt,
        tenantId,
        id,
        expectedVersion,
      ] = params;
      const row = outbox.get(id);
      if (
        !row ||
        row.tenant_id !== tenantId ||
        row.version !== expectedVersion ||
        row.deleted_at !== null
      ) {
        return { results: [], meta: { changes: 0 } };
      }
      row.delivery_state = deliveryState;
      row.attempt_count = attemptCount;
      row.next_attempt_at = nextAttemptAt;
      row.version = nextVersion;
      row.updated_at = updatedAt;
      return { results: [], meta: { changes: 1 } };
    }

    if (
      normalized.startsWith("UPDATE f13_cloudevents_outbox SET deleted_at = ?")
    ) {
      const [deletedAt, updatedAt, tenantId, id] = params;
      const row = outbox.get(id);
      if (!row || row.tenant_id !== tenantId || row.deleted_at !== null) {
        return { results: [], meta: { changes: 0 } };
      }
      row.deleted_at = deletedAt;
      row.updated_at = updatedAt;
      return { results: [], meta: { changes: 1 } };
    }

    throw new Error(`Unsupported mock SQL: ${normalized}`);
  }

  const db = {
    prepare(sql) {
      let boundParams = [];
      const stmt = {
        bind(...params) {
          boundParams = params;
          return stmt;
        },
        async first() {
          const res = executeStatement(sql, boundParams);
          return res.results.length > 0 ? res.results[0] : null;
        },
        async all() {
          const res = executeStatement(sql, boundParams);
          return { success: true, results: res.results, meta: res.meta };
        },
        async run() {
          const res = executeStatement(sql, boundParams);
          return { success: true, results: res.results, meta: res.meta };
        },
      };
      return stmt;
    },
  };

  return { db, outbox, ledger };
}

describe("R25-F13 CloudEvents & Durable Workflow Bridge (Layer 2)", () => {
  const SIGNING_SECRET = "r25-f13-super-secret-signing-key";

  it("rejects SSRF webhook targets (localhost, private IPs, metadata IP) and non-HTTPS URLs", () => {
    const baseInput = {
      eventType: "com.aether.r25.workflow.triggered",
      eventSource: "/aether/r25/bridge",
      subject: "workflow/run-001",
      payload: { runId: "run-001", step: "ingest" },
    };

    const blockedUrls = [
      "http://hooks.example.com/n8n/webhook",
      "https://localhost/webhook",
      "https://127.0.0.1/webhook",
      "https://169.254.169.254/latest/meta-data/",
      "https://10.0.0.42/internal",
      "https://192.168.1.15/webhook",
      "https://172.16.0.5/webhook",
      "https://[::1]/webhook",
    ];

    for (const targetWebhookUrl of blockedUrls) {
      const result = validateEnqueueCloudEventInput({
        ...baseInput,
        targetWebhookUrl,
      });
      assert.equal(result.ok, false, `Expected rejection for ${targetWebhookUrl}`);
      assert.equal(typeof result.code, "string");
      assert.equal(typeof result.message, "string");
    }

    const badMaxAttempts = validateEnqueueCloudEventInput({
      ...baseInput,
      targetWebhookUrl: "https://hooks.example.com/n8n/webhook",
      maxAttempts: 11,
    });
    assert.equal(badMaxAttempts.ok, false);
    assert.equal(badMaxAttempts.code, "INVALID_MAX_ATTEMPTS");

    const badUpdate = validateUpdateOutboxEventInput({
      expectedVersion: 0,
      deliveryState: "delivered",
    });
    assert.equal(badUpdate.ok, false);
    assert.equal(badUpdate.code, "INVALID_EXPECTED_VERSION");
  });

  it("enqueues a valid HTTPS CloudEvent 1.0 envelope with verified HMAC-SHA256 signature and SHA-256 audit checksum", async () => {
    const { db, ledger } = createInMemoryD1();
    const repo = new CloudEventsOutboxRepository(db, SIGNING_SECRET);

    const validated = validateEnqueueCloudEventInput({
      eventType: "com.aether.r25.workflow.dispatched",
      eventSource: "/aether/r25/n8n-bridge",
      subject: "order/ord-9001",
      targetWebhookUrl: "https://n8n.example.com/webhook/r25-orders",
      payload: { orderId: "ord-9001", totalCents: 4999, tags: ["vip", "sync"] },
    });
    assert.equal(validated.ok, true);

    const { record, replayed, latencyMs } = await repo.enqueueEvent(
      "tenant-alpha",
      "actor-1",
      validated.value,
      "idem-order-9001",
    );

    assert.equal(replayed, false);
    assert.equal(typeof latencyMs, "number");
    assert.equal(record.deliveryState, "pending");
    assert.equal(record.attemptCount, 0);
    assert.equal(record.maxAttempts, 5);
    assert.equal(record.version, 1);
    assert.equal(record.envelope.specversion, "1.0");
    assert.equal(record.envelope.type, "com.aether.r25.workflow.dispatched");
    assert.equal(record.envelope.source, "/aether/r25/n8n-bridge");
    assert.equal(record.envelope.subject, "order/ord-9001");
    assert.deepEqual(record.payload, {
      orderId: "ord-9001",
      totalCents: 4999,
      tags: ["vip", "sync"],
    });

    const expectedChecksum = await computeAuditChecksum(record.payloadJson);
    const expectedHmac = await computeWebhookSignatureHmac(
      SIGNING_SECRET,
      record.payloadJson,
    );
    assert.equal(record.auditChecksum, expectedChecksum);
    assert.equal(record.webhookSignatureHmac, expectedHmac);
    assert.equal(record.webhookSignatureHmac.length, 64);
    assert.equal(ledger.length, 1);
  });

  it("polls only eligible pending outbox events", async () => {
    const { db } = createInMemoryD1();
    const repo = new CloudEventsOutboxRepository(db, SIGNING_SECRET);

    const v1 = validateEnqueueCloudEventInput({
      eventType: "com.aether.r25.job.queued",
      eventSource: "/aether/r25",
      subject: "job/1",
      targetWebhookUrl: "https://n8n.example.com/webhook/job-1",
      payload: { job: 1 },
    });
    const v2 = validateEnqueueCloudEventInput({
      eventType: "com.aether.r25.job.queued",
      eventSource: "/aether/r25",
      subject: "job/2",
      targetWebhookUrl: "https://n8n.example.com/webhook/job-2",
      payload: { job: 2 },
    });
    assert.equal(v1.ok, true);
    assert.equal(v2.ok, true);

    const first = await repo.enqueueEvent("tenant-poll", "actor-1", v1.value);
    const second = await repo.enqueueEvent("tenant-poll", "actor-1", v2.value);

    await repo.updateEvent("tenant-poll", "actor-worker", first.record.id, {
      expectedVersion: 1,
      deliveryState: "delivered",
      incrementAttempt: true,
    });

    const pending = await repo.pollPendingOutbox("tenant-poll", 10);
    assert.equal(pending.length, 1);
    assert.equal(pending[0].id, second.record.id);
    assert.equal(pending[0].deliveryState, "pending");
  });

  it("auto-transitions to dead_letter when attemptCount reaches maxAttempts during failed retry", async () => {
    const { db } = createInMemoryD1();
    const repo = new CloudEventsOutboxRepository(db, SIGNING_SECRET);

    const validated = validateEnqueueCloudEventInput({
      eventType: "com.aether.r25.webhook.retry",
      eventSource: "/aether/r25",
      subject: "retry/1",
      targetWebhookUrl: "https://n8n.example.com/webhook/retry",
      payload: { attemptTest: true },
      maxAttempts: 2,
    });
    assert.equal(validated.ok, true);

    const { record } = await repo.enqueueEvent(
      "tenant-retry",
      "actor-1",
      validated.value,
    );

    const afterFirstFail = await repo.updateEvent(
      "tenant-retry",
      "actor-worker",
      record.id,
      {
        expectedVersion: 1,
        deliveryState: "pending",
        incrementAttempt: true,
      },
    );
    assert.equal(afterFirstFail.attemptCount, 1);
    assert.equal(afterFirstFail.deliveryState, "pending");
    assert.equal(afterFirstFail.version, 2);

    const afterSecondFail = await repo.updateEvent(
      "tenant-retry",
      "actor-worker",
      record.id,
      {
        expectedVersion: 2,
        deliveryState: "pending",
        incrementAttempt: true,
      },
    );
    assert.equal(afterSecondFail.attemptCount, 2);
    assert.equal(afterSecondFail.deliveryState, "dead_letter");
    assert.equal(afterSecondFail.version, 3);

    const pending = await repo.pollPendingOutbox("tenant-retry");
    assert.equal(pending.length, 0);
  });

  it("replays existing event on duplicate idempotencyKey without creating duplicates", async () => {
    const { db, outbox } = createInMemoryD1();
    const repo = new CloudEventsOutboxRepository(db, SIGNING_SECRET);

    const validated = validateEnqueueCloudEventInput({
      eventType: "com.aether.r25.invoice.paid",
      eventSource: "/aether/r25/billing",
      subject: "invoice/inv-77",
      targetWebhookUrl: "https://n8n.example.com/webhook/invoices",
      payload: { invoiceId: "inv-77" },
    });
    assert.equal(validated.ok, true);

    const first = await repo.enqueueEvent(
      "tenant-idem",
      "actor-1",
      validated.value,
      "idem-key-77",
    );
    const second = await repo.enqueueEvent(
      "tenant-idem",
      "actor-1",
      validated.value,
      "idem-key-77",
    );

    assert.equal(first.replayed, false);
    assert.equal(second.replayed, true);
    assert.equal(second.record.id, first.record.id);
    assert.equal(second.record.auditChecksum, first.record.auditChecksum);
    assert.equal(
      second.record.webhookSignatureHmac,
      first.record.webhookSignatureHmac,
    );
    assert.equal(outbox.size, 1);
  });

  it("enforces optimistic locking with CloudEventsConflictError (409) and throws CloudEventsNotFoundError (404)", async () => {
    const { db } = createInMemoryD1();
    const repo = new CloudEventsOutboxRepository(db, SIGNING_SECRET);

    const validated = validateEnqueueCloudEventInput({
      eventType: "com.aether.r25.sync.started",
      eventSource: "/aether/r25",
      subject: "sync/1",
      targetWebhookUrl: "https://n8n.example.com/webhook/sync",
      payload: { syncId: "1" },
    });
    assert.equal(validated.ok, true);

    const { record } = await repo.enqueueEvent(
      "tenant-lock",
      "actor-1",
      validated.value,
    );

    await repo.updateEvent("tenant-lock", "actor-worker", record.id, {
      expectedVersion: 1,
      deliveryState: "dispatched",
      incrementAttempt: false,
    });

    await assert.rejects(
      () =>
        repo.updateEvent("tenant-lock", "actor-worker", record.id, {
          expectedVersion: 1,
          deliveryState: "delivered",
          incrementAttempt: false,
        }),
      (err) => {
        assert.ok(err instanceof CloudEventsConflictError);
        assert.equal(err.status, 409);
        return true;
      },
    );

    await assert.rejects(
      () =>
        repo.updateEvent("tenant-lock", "actor-worker", "non-existent-id", {
          expectedVersion: 1,
          deliveryState: "delivered",
          incrementAttempt: false,
        }),
      (err) => {
        assert.ok(err instanceof CloudEventsNotFoundError);
        assert.equal(err.status, 404);
        return true;
      },
    );
  });

  it("soft-deletes outbox records while preserving immutable usage ledger history", async () => {
    const { db, ledger } = createInMemoryD1();
    const repo = new CloudEventsOutboxRepository(db, SIGNING_SECRET);

    const validated = validateEnqueueCloudEventInput({
      eventType: "com.aether.r25.record.archived",
      eventSource: "/aether/r25",
      subject: "record/42",
      targetWebhookUrl: "https://n8n.example.com/webhook/archive",
      payload: { recordId: 42 },
    });
    assert.equal(validated.ok, true);

    const { record } = await repo.enqueueEvent(
      "tenant-del",
      "actor-1",
      validated.value,
    );

    const deleted = await repo.deleteEvent("tenant-del", "actor-admin", record.id);
    assert.equal(deleted.deleted, true);
    assert.equal(deleted.id, record.id);

    const fetched = await repo.getEvent("tenant-del", record.id);
    assert.equal(fetched, null);

    const listed = await repo.listEvents("tenant-del");
    assert.equal(listed.length, 0);

    assert.equal(ledger.length, 2);
    assert.equal(ledger[0].event_id, record.id);
    assert.equal(ledger[1].event_id, record.id);
    assert.ok(ledger[1].action.startsWith("soft_delete:"));
  });

  it("enforces strict tenant isolation across reads, polling, updates, deletes, and idempotency", async () => {
    const { db } = createInMemoryD1();
    const repo = new CloudEventsOutboxRepository(db, SIGNING_SECRET);

    const validated = validateEnqueueCloudEventInput({
      eventType: "com.aether.r25.tenant.event",
      eventSource: "/aether/r25",
      subject: "tenant/secret",
      targetWebhookUrl: "https://n8n.example.com/webhook/tenant",
      payload: { secret: "alpha-only" },
    });
    assert.equal(validated.ok, true);

    const alpha = await repo.enqueueEvent(
      "tenant-a",
      "actor-a",
      validated.value,
      "shared-idem-key",
    );

    assert.equal(await repo.getEvent("tenant-b", alpha.record.id), null);
    assert.equal((await repo.listEvents("tenant-b")).length, 0);
    assert.equal((await repo.pollPendingOutbox("tenant-b")).length, 0);

    await assert.rejects(
      () =>
        repo.updateEvent("tenant-b", "actor-b", alpha.record.id, {
          expectedVersion: 1,
          deliveryState: "delivered",
          incrementAttempt: false,
        }),
      (err) => err instanceof CloudEventsNotFoundError,
    );

    await assert.rejects(
      () => repo.deleteEvent("tenant-b", "actor-b", alpha.record.id),
      (err) => err instanceof CloudEventsNotFoundError,
    );

    const beta = await repo.enqueueEvent(
      "tenant-b",
      "actor-b",
      validated.value,
      "shared-idem-key",
    );
    assert.equal(beta.replayed, false);
    assert.notEqual(beta.record.id, alpha.record.id);
  });
});
