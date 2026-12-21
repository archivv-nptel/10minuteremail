import { DatabaseSync } from "node:sqlite";
import { readFileSync } from "node:fs";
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
  const sqlite = new DatabaseSync(":memory:");
  sqlite.exec(readFileSync(new URL(
    "../../../../db/migrations/r25-f13_r03_cloudevents_durable_workflow_bridge.sql", import.meta.url,
  ), "utf8"));
  const db = {
    prepare(sql) {
      const statement = sqlite.prepare(sql);
      return { bind: (...args) => ({
        first: async () => statement.get(...args) ?? null,
        all: async () => ({ success: true, results: statement.all(...args) }),
        run: async () => ({ success: true, meta: statement.run(...args) }),
        runSync: () => ({ success: true, meta: statement.run(...args) }),
      }) };
    },
    async batch(statements) {
      sqlite.exec("BEGIN");
      try {
        const result = statements.map(statement => statement.runSync());
        sqlite.exec("COMMIT");
        return result;
      } catch (error) {
        sqlite.exec("ROLLBACK");
        throw error;
      }
    },
  };
  return {
    db, sqlite,
    outboxSize: () => sqlite.prepare("SELECT COUNT(*) AS count FROM f13_cloudevents_outbox").get().count,
    ledger: () => sqlite.prepare("SELECT * FROM f13_cloudevents_usage_ledger ORDER BY rowid").all(),
  };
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
    assert.equal(ledger().length, 1);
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
    const { db, outboxSize } = createInMemoryD1();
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
    assert.equal(outboxSize(), 1);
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

    assert.equal(ledger().length, 2);
    assert.equal(ledger()[0].event_id, record.id);
    assert.equal(ledger()[1].event_id, record.id);
    assert.ok(ledger()[1].action.startsWith("soft_delete:"));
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

it("rolls back when ledger persistence fails and replays concurrent enqueues once", async () => {
  const { db, sqlite, outboxSize, ledger } = createInMemoryD1();
  const repo = new CloudEventsOutboxRepository(db, "synthetic-signing-secret");
  const input = {
    eventType: "com.example.fixture",
    eventSource: "/test",
    subject: "synthetic",
    targetWebhookUrl: "https://example.invalid/unused",
    payload: { fixture: true },
  };
  sqlite.exec(`CREATE TRIGGER fail_meter BEFORE INSERT ON f13_cloudevents_usage_ledger
    BEGIN SELECT RAISE(ABORT, 'synthetic ledger unavailable'); END;`);
  await assert.rejects(() => repo.enqueueEvent("tenant-a", "actor-a", input, "fixture-key"));
  assert.equal(outboxSize(), 0);
  assert.equal(ledger().length, 0);
  sqlite.exec("DROP TRIGGER fail_meter");
  const results = await Promise.all(Array.from({ length: 4 }, () =>
    repo.enqueueEvent("tenant-a", "actor-a", input, "fixture-key")));
  assert.equal(results.filter(result => !result.replayed).length, 1);
  assert.equal(new Set(results.map(result => result.record.id)).size, 1);
  assert.equal(outboxSize(), 1);
  assert.equal(ledger().length, 1);
  await assert.rejects(
    () => repo.enqueueEvent("tenant-a", "actor-a", { ...input, subject: "another fixture" }, "fixture-key"),
    CloudEventsConflictError,
  );
  const id = results[0].record.id;
  sqlite.exec(`CREATE TRIGGER fail_meter BEFORE INSERT ON f13_cloudevents_usage_ledger
    BEGIN SELECT RAISE(ABORT, 'synthetic ledger unavailable'); END;`);
  await assert.rejects(() => repo.deleteEvent("tenant-a", "actor-a", id));
  assert.notEqual(await repo.getEvent("tenant-a", id), null);
  sqlite.exec("DROP TRIGGER fail_meter");
  await repo.deleteEvent("tenant-a", "actor-a", id);
  await assert.rejects(() => repo.enqueueEvent("tenant-a", "actor-a", input, "fixture-key"), CloudEventsConflictError);
});

it("rejects oversized or non-JSON evidence at the repository boundary before persisting", async () => {
  const { db, outboxSize, ledger } = createInMemoryD1();
  const repo = new CloudEventsOutboxRepository(db, "synthetic-signing-secret");
  const input = {
    eventType: "com.example.fixture", eventSource: "/test", subject: "synthetic",
    targetWebhookUrl: "https://example.invalid/unused", payload: { fixture: true },
  };
  let deep = {};
  for (let i = 0; i < 30; i += 1) deep = { next: deep };
  for (const payload of [{ text: "x".repeat(65_537) }, { value: Infinity }, deep]) {
    await assert.rejects(
      () => repo.enqueueEvent("tenant-a", "actor-a", { ...input, payload }),
      { code: "INVALID_PAYLOAD" },
    );
  }
  assert.equal(outboxSize(), 0);
  assert.equal(ledger().length, 0);
  const result = await repo.enqueueEvent("tenant-a", "actor-a", input);
  await assert.rejects(
    () => repo.updateEvent("tenant-a", "actor-a", result.record.id, {
      expectedVersion: 1, deliveryState: "unknown",
    }), { code: "INVALID_DELIVERY_STATE" },
  );
  assert.equal(ledger().length, 1);
});

it("keeps terminal records out of the pending outbox and excludes exhausted legacy rows", async () => {
  const { db, ledger } = createInMemoryD1();
  const repo = new CloudEventsOutboxRepository(db, 'test-fixture-secret');
  const input = {
    eventType: "com.example.fixture", eventSource: "/fixture", subject: "job",
    targetWebhookUrl: "https://example.com/fixture", payload: {}, maxAttempts: 1,
  };
  const { record: finished } = await repo.enqueueEvent("tenant-a", "fixture", input);
  const { record: failed } = await repo.enqueueEvent("tenant-a", "fixture", input);
  const { record: legacy } = await repo.enqueueEvent("tenant-a", "fixture", input);
  const { record: other } = await repo.enqueueEvent("tenant-b", "fixture", input);
  await repo.updateEvent("tenant-a", "fixture", finished.id, {
    expectedVersion: 1, deliveryState: "delivered", incrementAttempt: true,
  });
  await repo.updateEvent("tenant-a", "fixture", failed.id, {
    expectedVersion: 1, deliveryState: "pending", incrementAttempt: true,
  });
  const count = ledger().length;
  for (const id of [finished.id, failed.id]) {
    await assert.rejects(() => repo.updateEvent("tenant-a", "fixture", id, {
      expectedVersion: 2, deliveryState: "pending",
    }), CloudEventsConflictError);
    assert.equal((await repo.getEvent("tenant-a", id)).version, 2);
  }
  await db.prepare("UPDATE f13_cloudevents_outbox SET attempt_count = max_attempts WHERE id = ?").bind(legacy.id).run();
  assert.deepEqual(await repo.pollPendingOutbox("tenant-a"), []);
  assert.deepEqual((await repo.pollPendingOutbox("tenant-b")).map((row) => row.id), [other.id]);
  assert.equal(ledger().length, count);
});
