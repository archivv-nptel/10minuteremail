import test from "node:test";
import assert from "node:assert/strict";

import {
  HybridSearchAdapterRepository,
  HybridSearchConflictError,
  HybridSearchNotFoundError,
  rankHybridDocuments,
  validateHybridSearchInput,
  validateIndexDocumentInput,
  validateUpdateCheckpointInput,
  verifyCheckpointIntegrity,
} from "./r24_hybrid_lexical_vector_search_adapter_adapter.ts";

class InMemoryD1Database {
  constructor() {
    this.checkpoints = [];
    this.usageLedger = [];
  }

  prepare(sql) {
    const checkpoints = this.checkpoints;
    const usageLedger = this.usageLedger;
    const normalizedSql = sql.replace(/\s+/g, " ").trim();

    const makeStatement = (boundArgs) => ({
      bind(...args) {
        return makeStatement(args);
      },

      async first() {
        const res = await this.all();
        return res.results.length > 0 ? res.results[0] : null;
      },

      async all() {
        if (
          normalizedSql.startsWith(
            "SELECT COALESCE(MAX(checkpoint_seq), 0) AS max_seq FROM f14_search_sync_checkpoints",
          )
        ) {
          const [tenantId] = boundArgs;
          const matching = checkpoints.filter(
            (row) => row.tenant_id === tenantId,
          );
          const maxSeq = matching.reduce(
            (acc, row) => Math.max(acc, row.checkpoint_seq),
            0,
          );
          return { results: [{ max_seq: maxSeq }], success: true, meta: { changes: 0 } };
        }

        if (normalizedSql.includes("FROM f14_search_sync_checkpoints")) {
          let rows = checkpoints.map((row) => ({ ...row }));

          if (normalizedSql.includes("WHERE tenant_id = ? AND idempotency_key = ?")) {
            const [tenantId, idempotencyKey] = boundArgs;
            rows = rows.filter(
              (r) => r.tenant_id === tenantId && r.idempotency_key === idempotencyKey,
            );
            rows = rows.slice(0, 1);
          } else if (
            normalizedSql.includes(
              "WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL",
            )
          ) {
            const [tenantId, id] = boundArgs;
            rows = rows.filter(
              (r) =>
                r.tenant_id === tenantId &&
                r.id === id &&
                r.deleted_at === null,
            );
            rows = rows.slice(0, 1);
          } else if (
            normalizedSql.includes(
              "WHERE tenant_id = ? AND index_name = ? AND deleted_at IS NULL",
            )
          ) {
            const [tenantId, indexName] = boundArgs;
            rows = rows
              .filter(
                (r) =>
                  r.tenant_id === tenantId &&
                  r.index_name === indexName &&
                  r.deleted_at === null,
              )
              .sort((a, b) => b.checkpoint_seq - a.checkpoint_seq);
          } else if (
            normalizedSql.includes("WHERE tenant_id = ? AND deleted_at IS NULL")
          ) {
            const [tenantId, limit] = boundArgs;
            rows = rows
              .filter((r) => r.tenant_id === tenantId && r.deleted_at === null)
              .sort((a, b) => b.checkpoint_seq - a.checkpoint_seq);
            if (typeof limit === "number") {
              rows = rows.slice(0, limit);
            }
          }

          return { results: rows, success: true, meta: { changes: 0 } };
        }

        if (normalizedSql.includes("FROM f14_search_usage_ledger")) {
          const [tenantId, limit] = boundArgs;
          const rows = usageLedger
            .filter((r) => r.tenant_id === tenantId)
            .map((r) => ({ ...r }))
            .reverse()
            .slice(0, typeof limit === "number" ? limit : 100);
          return { results: rows, success: true, meta: { changes: 0 } };
        }

        return { results: [], success: true, meta: { changes: 0 } };
      },

      async run() {
        if (
          normalizedSql.startsWith("CREATE TABLE") ||
          normalizedSql.startsWith("CREATE UNIQUE INDEX") ||
          normalizedSql.startsWith("CREATE INDEX")
        ) {
          return { results: [], success: true, meta: { changes: 0 } };
        }

        if (normalizedSql.startsWith("INSERT INTO f14_search_sync_checkpoints")) {
          const [
            id,
            tenant_id,
            idempotency_key,
            index_name,
            document_id,
            title,
            body_text,
            vector_json,
            sync_state,
            checkpoint_seq,
            audit_checksum,
            index_hmac,
            version,
            created_at,
            updated_at,
          ] = boundArgs;

          checkpoints.push({
            id,
            tenant_id,
            idempotency_key,
            index_name,
            document_id,
            title,
            body_text,
            vector_json,
            sync_state,
            checkpoint_seq,
            audit_checksum,
            index_hmac,
            version,
            created_at,
            updated_at,
            deleted_at: null,
          });
          return { results: [], success: true, meta: { changes: 1 } };
        }

        if (normalizedSql.startsWith("INSERT INTO f14_search_usage_ledger")) {
          const [id, tenant_id, checkpoint_id, action, latency_ms, created_at] =
            boundArgs;
          usageLedger.push({
            id,
            tenant_id,
            checkpoint_id,
            action,
            latency_ms,
            created_at,
          });
          return { results: [], success: true, meta: { changes: 1 } };
        }

        if (
          normalizedSql.startsWith(
            "UPDATE f14_search_sync_checkpoints SET title = ?",
          )
        ) {
          const [
            title,
            body_text,
            sync_state,
            audit_checksum,
            index_hmac,
            version,
            updated_at,
            tenant_id,
            id,
            expectedVersion,
          ] = boundArgs;

          let changes = 0;
          for (let i = 0; i < checkpoints.length; i += 1) {
            const row = checkpoints[i];
            if (
              row.tenant_id === tenant_id &&
              row.id === id &&
              row.version === expectedVersion &&
              row.deleted_at === null
            ) {
              row.title = title;
              row.body_text = body_text;
              row.sync_state = sync_state;
              row.audit_checksum = audit_checksum;
              row.index_hmac = index_hmac;
              row.version = version;
              row.updated_at = updated_at;
              changes = 1;
              break;
            }
          }
          return { results: [], success: true, meta: { changes } };
        }

        if (
          normalizedSql.startsWith(
            "UPDATE f14_search_sync_checkpoints SET deleted_at = ?",
          )
        ) {
          const [deleted_at, updated_at, tenant_id, id] = boundArgs;
          let changes = 0;
          for (let i = 0; i < checkpoints.length; i += 1) {
            const row = checkpoints[i];
            if (
              row.tenant_id === tenant_id &&
              row.id === id &&
              row.deleted_at === null
            ) {
              row.deleted_at = deleted_at;
              row.updated_at = updated_at;
              changes = 1;
              break;
            }
          }
          return { results: [], success: true, meta: { changes } };
        }

        throw new Error(`Unsupported SQL in mock D1: ${normalizedSql}`);
      },
    });

    return makeStatement([]);
  }
}

const TEST_SECRET = "f14-hybrid-search-signing-secret-v1";

test("validators enforce schema rules and auto-normalize vectors to unit length", () => {
  const validIndex = validateIndexDocumentInput({
    indexName: "mail_messages",
    documentId: "doc-1",
    title: "Quarterly Invoice",
    bodyText: "Invoice details for Q4 billing cycle",
    vector: [3, 4, 0, 0],
  });
  assert.equal(validIndex.ok, true);
  if (validIndex.ok) {
    const norm = Math.sqrt(
      validIndex.value.vector.reduce((sum, v) => sum + v * v, 0),
    );
    assert.ok(Math.abs(norm - 1) < 1e-9);
    assert.ok(Math.abs(validIndex.value.vector[0] - 0.6) < 1e-9);
    assert.ok(Math.abs(validIndex.value.vector[1] - 0.8) < 1e-9);
  }

  const badSlug = validateIndexDocumentInput({
    indexName: "Invalid Slug!",
    documentId: "doc-1",
    title: "Title",
    bodyText: "Body",
    vector: [1, 0, 0, 0],
  });
  assert.equal(badSlug.ok, false);
  if (!badSlug.ok) {
    assert.equal(typeof badSlug.code, "string");
    assert.equal(typeof badSlug.message, "string");
  }

  const shortVec = validateIndexDocumentInput({
    indexName: "mail_messages",
    documentId: "doc-1",
    title: "Title",
    bodyText: "Body",
    vector: [1, 2, 3],
  });
  assert.equal(shortVec.ok, false);

  const zeroVec = validateIndexDocumentInput({
    indexName: "mail_messages",
    documentId: "doc-1",
    title: "Title",
    bodyText: "Body",
    vector: [0, 0, 0, 0],
  });
  assert.equal(zeroVec.ok, false);

  const badUpdate = validateUpdateCheckpointInput({
    expectedVersion: 0,
    syncState: "indexed",
  });
  assert.equal(badUpdate.ok, false);

  const validSearch = validateHybridSearchInput({
    queryText: "quarterly invoice",
    queryVector: [0, 3, 4, 0],
  });
  assert.equal(validSearch.ok, true);
  if (validSearch.ok) {
    assert.equal(validSearch.value.topK, 10);
    assert.equal(validSearch.value.rrfK, 60);
    assert.ok(validSearch.value.queryVector !== undefined);
  }

  const badTopK = validateHybridSearchInput({
    queryText: "invoice",
    topK: 99,
  });
  assert.equal(badTopK.ok, false);
});

test("BM25 + quantized vector RRF fusion ranks hybrid matches ahead of single-signal matches", () => {
  const docs = [
    {
      id: "doc-lex-only",
      indexName: "kb",
      documentId: "d1",
      title: "Kubernetes Ingress TLS Certificate Renewal",
      bodyText: "Automated TLS certificate renewal guide for kubernetes ingress controllers.",
      vector: [0, 0, 0, 1],
    },
    {
      id: "doc-vec-only",
      indexName: "kb",
      documentId: "d2",
      title: "Team Lunch Menu",
      bodyText: "Weekly catering options and dietary notes for Friday.",
      vector: [1, 0, 0, 0],
    },
    {
      id: "doc-hybrid-best",
      indexName: "kb",
      documentId: "d3",
      title: "Kubernetes TLS Certificate Rotation",
      bodyText: "Zero-downtime kubernetes TLS certificate rotation and renewal steps.",
      vector: [0.98, 0.2, 0, 0],
    },
    {
      id: "doc-noise",
      indexName: "kb",
      documentId: "d4",
      title: "Office Supplies Inventory",
      bodyText: "Notebooks, pens, and printer paper stock levels.",
      vector: [0.2, 0.9, 0.1, 0],
    },
  ];

  const ranked = rankHybridDocuments(docs, {
    queryText: "kubernetes tls certificate renewal",
    queryVector: [1, 0, 0, 0],
    topK: 3,
    rrfK: 60,
  });

  assert.equal(ranked.length, 3);
  assert.equal(ranked[0].id, "doc-hybrid-best");
  assert.ok(ranked[0].bm25Score > 0);
  assert.ok(ranked[0].vectorScore > 0.9);

  for (const item of ranked) {
    const expectedRrf = (item.lexicalRank ? 1 / (60 + item.lexicalRank) : 0)
      + (item.vectorRank ? 1 / (60 + item.vectorRank) : 0);
    assert.ok(Math.abs(item.rrfScore - expectedRrf) < 1e-12);
  }
});

test("strict tenant isolation prevents cross-tenant leakage on search and reads", async () => {
  const db = new InMemoryD1Database();
  const repo = new HybridSearchAdapterRepository(db, TEST_SECRET);
  await repo.ensureSchema();

  const alphaInput = validateIndexDocumentInput({
    indexName: "emails",
    documentId: "alpha-1",
    title: "Alpha Secret Merger Memo",
    bodyText: "Confidential acquisition timeline for tenant alpha.",
    vector: [1, 0, 0, 0],
  });
  const betaInput = validateIndexDocumentInput({
    indexName: "emails",
    documentId: "beta-1",
    title: "Beta Secret Merger Memo",
    bodyText: "Confidential acquisition timeline for tenant beta.",
    vector: [1, 0, 0, 0],
  });
  assert.equal(alphaInput.ok, true);
  assert.equal(betaInput.ok, true);
  if (!alphaInput.ok || !betaInput.ok) {
    return;
  }

  const alphaRes = await repo.indexDocument("tenant-alpha", "user-a", alphaInput.value);
  const betaRes = await repo.indexDocument("tenant-beta", "user-b", betaInput.value);

  const searchInput = validateHybridSearchInput({
    queryText: "secret merger memo",
    queryVector: [1, 0, 0, 0],
    topK: 10,
    rrfK: 60,
  });
  assert.equal(searchInput.ok, true);
  if (!searchInput.ok) {
    return;
  }

  const alphaSearch = await repo.hybridSearch("tenant-alpha", searchInput.value);
  assert.equal(alphaSearch.totalCandidates, 1);
  assert.equal(alphaSearch.results.length, 1);
  assert.equal(alphaSearch.results[0].id, alphaRes.record.id);

  const crossTenantGet = await repo.getCheckpoint("tenant-alpha", betaRes.record.id);
  assert.equal(crossTenantGet, null);

  const alphaList = await repo.listCheckpoints("tenant-alpha");
  assert.equal(alphaList.length, 1);
  assert.equal(alphaList[0].tenantId, "tenant-alpha");
});

test("SHA-256 audit checksum and HMAC-SHA256 index signature verify and detect tampering", async () => {
  const db = new InMemoryD1Database();
  const repo = new HybridSearchAdapterRepository(db, TEST_SECRET);

  const input = validateIndexDocumentInput({
    indexName: "docs",
    documentId: "integrity-1",
    title: "Security Audit Log",
    bodyText: "Signed search checkpoint payload.",
    vector: [0.5, 0.5, 0.5, 0.5],
  });
  assert.equal(input.ok, true);
  if (!input.ok) {
    return;
  }

  const { record } = await repo.indexDocument("tenant-sec", "actor-1", input.value);
  assert.match(record.auditChecksum, /^[0-9a-f]{64}$/);
  assert.match(record.indexHmac, /^[0-9a-f]{64}$/);

  assert.equal(await verifyCheckpointIntegrity(record, TEST_SECRET), true);
  assert.equal(await verifyCheckpointIntegrity(record, "wrong-secret"), false);
  assert.equal(
    await verifyCheckpointIntegrity({ ...record, title: "Tampered Title" }, TEST_SECRET),
    false,
  );
});

test("idempotency replay returns original record without duplicate writes", async () => {
  const db = new InMemoryD1Database();
  const repo = new HybridSearchAdapterRepository(db, TEST_SECRET);

  const input = validateIndexDocumentInput({
    indexName: "docs",
    documentId: "idem-doc",
    title: "Idempotent Entry",
    bodyText: "Should only be indexed once per tenant + idempotency key.",
    vector: [1, 2, 3, 4],
  });
  assert.equal(input.ok, true);
  if (!input.ok) {
    return;
  }

  const first = await repo.indexDocument("tenant-1", "actor-1", input.value, "req-idem-42");
  const second = await repo.indexDocument("tenant-1", "actor-1", input.value, "req-idem-42");
  const otherTenant = await repo.indexDocument("tenant-2", "actor-2", input.value, "req-idem-42");

  assert.equal(first.replayed, false);
  assert.equal(second.replayed, true);
  assert.equal(second.record.id, first.record.id);
  assert.equal(second.record.auditChecksum, first.record.auditChecksum);
  assert.equal(second.record.indexHmac, first.record.indexHmac);

  assert.equal(otherTenant.replayed, false);
  assert.notEqual(otherTenant.record.id, first.record.id);

  const listed = await repo.listCheckpoints("tenant-1");
  assert.equal(listed.length, 1);
});

test("optimistic lock throws 409 conflict on stale version and 404 on missing checkpoint", async () => {
  const db = new InMemoryD1Database();
  const repo = new HybridSearchAdapterRepository(db, TEST_SECRET);

  const input = validateIndexDocumentInput({
    indexName: "docs",
    documentId: "lock-doc",
    title: "Initial Title",
    bodyText: "Initial body text.",
    vector: [1, 0, 1, 0],
  });
  assert.equal(input.ok, true);
  if (!input.ok) {
    return;
  }

  const { record } = await repo.indexDocument("tenant-lock", "actor-1", input.value);
  assert.equal(record.version, 1);

  const validUpdate = validateUpdateCheckpointInput({
    expectedVersion: 1,
    syncState: "reindexing",
    title: "Updated Title",
  });
  assert.equal(validUpdate.ok, true);
  if (!validUpdate.ok) {
    return;
  }

  const updated = await repo.updateCheckpoint(
    "tenant-lock",
    "actor-1",
    record.id,
    validUpdate.value,
  );
  assert.equal(updated.version, 2);
  assert.equal(updated.syncState, "reindexing");
  assert.equal(updated.title, "Updated Title");
  assert.equal(await verifyCheckpointIntegrity(updated, TEST_SECRET), true);

  await assert.rejects(
    async () => {
      await repo.updateCheckpoint("tenant-lock", "actor-1", record.id, {
        expectedVersion: 1,
        syncState: "stale",
      });
    },
    (err) => err instanceof HybridSearchConflictError && err.status === 409,
  );

  await assert.rejects(
    async () => {
      await repo.updateCheckpoint("tenant-lock", "actor-1", "non-existent-id", {
        expectedVersion: 1,
        syncState: "stale",
      });
    },
    (err) => err instanceof HybridSearchNotFoundError && err.status === 404,
  );
});

test("soft-delete excludes document from search while preserving immutable usage ledger", async () => {
  const db = new InMemoryD1Database();
  const repo = new HybridSearchAdapterRepository(db, TEST_SECRET);

  const input = validateIndexDocumentInput({
    indexName: "archive",
    documentId: "del-1",
    title: "Ephemeral Contract Draft",
    bodyText: "Draft contract scheduled for soft deletion.",
    vector: [0.2, 0.4, 0.6, 0.8],
  });
  assert.equal(input.ok, true);
  if (!input.ok) {
    return;
  }

  const { record } = await repo.indexDocument("tenant-del", "actor-1", input.value);
  await repo.updateCheckpoint("tenant-del", "actor-1", record.id, {
    expectedVersion: 1,
    syncState: "stale",
  });

  const searchInput = validateHybridSearchInput({
    queryText: "ephemeral contract draft",
    queryVector: [0.2, 0.4, 0.6, 0.8],
  });
  assert.equal(searchInput.ok, true);
  if (!searchInput.ok) {
    return;
  }

  const beforeDelete = await repo.hybridSearch("tenant-del", searchInput.value);
  assert.equal(beforeDelete.results.length, 1);

  const deleted = await repo.deleteCheckpoint("tenant-del", "actor-1", record.id);
  assert.equal(deleted.deleted, true);
  assert.equal(deleted.id, record.id);

  const afterDeleteSearch = await repo.hybridSearch("tenant-del", searchInput.value);
  assert.equal(afterDeleteSearch.results.length, 0);
  assert.equal(await repo.getCheckpoint("tenant-del", record.id), null);

  const ledger = await repo.listUsageLedger("tenant-del");
  const actions = ledger.map((entry) => entry.action);
  assert.equal(ledger.length, 5);
  assert.ok(actions.includes("index"));
  assert.ok(actions.includes("update"));
  assert.ok(actions.includes("delete"));
  assert.equal(actions.filter((a) => a === "search").length, 2);
});

test("local search fails without returning partial results when its tenant corpus exceeds the budget", async () => {
  const { createSqliteD1Database } = await import("../../core/test_d1_helper.mjs");
  const db = createSqliteD1Database();
  const repo = new HybridSearchAdapterRepository(db, TEST_SECRET);
  const { readFileSync } = await import("node:fs");
  db.exec(readFileSync(new URL("../../../../db/migrations/r25-f14_r24_hybrid_lexical_vector_search_adapter.sql", import.meta.url), "utf8"));
  db.exec(`WITH RECURSIVE nums(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM nums WHERE n < 129)
    INSERT INTO f14_search_sync_checkpoints
      (id, tenant_id, index_name, document_id, title, body_text, vector_json, audit_checksum, index_hmac, created_at, updated_at)
    SELECT 'a-' || n, 'tenant-a', CASE WHEN n = 1 THEN 'small' ELSE 'large' END,
      'doc-' || n, 'synthetic', 'sample text', '[1,0,0,0]', 'unused', 'unused', '2026-12-22', '2026-12-22'
    FROM nums;
    INSERT INTO f14_search_sync_checkpoints
      (id, tenant_id, index_name, document_id, title, body_text, vector_json, audit_checksum, index_hmac, created_at, updated_at)
    VALUES ('b-1','tenant-b','small','other','synthetic','sample text','[1,0,0,0]','unused','unused','2026-12-22','2026-12-22');`);
  const input = { queryText: "sample", rrfK: 60, topK: 10 };
  await assert.rejects(() => repo.hybridSearch("tenant-a", input), { code: "LOCAL_CORPUS_LIMIT" });
  assert.equal((await repo.listUsageLedger("tenant-a")).length, 0);
  assert.equal((await repo.hybridSearch("tenant-a", { ...input, indexName: "small" })).totalCandidates, 1);
  assert.equal((await repo.hybridSearch("tenant-b", input)).totalCandidates, 1);
  await db.prepare("UPDATE f14_search_sync_checkpoints SET body_text = ? WHERE id = ?")
    .bind("x".repeat(140_000), "a-1").run();
  await assert.rejects(
    () => repo.hybridSearch("tenant-a", { ...input, indexName: "small" }),
    { code: "LOCAL_CORPUS_LIMIT" },
  );
});

test("local SQLite search matches Bengali text and excludes documents with no positive signal", async () => {
  const { createSqliteD1Database } = await import("../../core/test_d1_helper.mjs");
  const { readFileSync } = await import("node:fs");
  const db = createSqliteD1Database();
  db.exec(readFileSync(new URL("../../../../db/migrations/r25-f14_r24_hybrid_lexical_vector_search_adapter.sql", import.meta.url), "utf8"));
  const repo = new HybridSearchAdapterRepository(db, TEST_SECRET);
  const fixtures = [
    ["bn", "বাংলা বার্তা", [0, 1, 0, 0]],
    ["opposite", "Other", [-1, 0, 0, 0]],
    ["aligned", "Elsewhere", [1, 0, 0, 0]],
    ["wrong-dimension", "Different", [1, 0, 0, 0, 0]],
  ];
  for (const [documentId, title, vector] of fixtures) {
    await repo.indexDocument("tenant-search", "test-actor", {
      indexName: "test", documentId, title, vector, bodyText: "Synthetic fixture",
    });
  }
  const query = { queryText: "বার্তা", rrfK: 60, topK: 10 };
  const lexical = await repo.hybridSearch("tenant-search", query);
  assert.deepEqual(lexical.results.map((r) => r.documentId), ["bn"]);
  assert.equal(lexical.results[0].vectorRank, 0);
  const hybrid = await repo.hybridSearch("tenant-search", { ...query, queryVector: [1, 0, 0, 0] });
  assert.deepEqual(hybrid.results.map((r) => r.documentId).sort(), ["aligned", "bn"]);
  assert.equal(hybrid.results.find((r) => r.documentId === "aligned").lexicalRank, 0);
  assert.equal(hybrid.totalCandidates, 4);
  assert.deepEqual((await repo.hybridSearch("tenant-search", { ...query, queryText: "unseen" })).results, []);
});

test("local ranking uses only the newest checkpoint per tenant and index and honors its tombstone", async () => {
  const { createSqliteD1Database } = await import("../../core/test_d1_helper.mjs");
  const { readFileSync } = await import("node:fs");
  const db = createSqliteD1Database();
  db.exec(readFileSync(new URL("../../../../db/migrations/r25-f14_r24_hybrid_lexical_vector_search_adapter.sql", import.meta.url), "utf8"));
  const repo = new HybridSearchAdapterRepository(db, TEST_SECRET);
  const base = { indexName: "inbox", documentId: "same-doc", vector: [1, 0, 0, 0], bodyText: "fixture" };
  await repo.indexDocument("tenant-a", "fixture", { ...base, title: "Old archived text" });
  const { record: newest } = await repo.indexDocument("tenant-a", "fixture", { ...base, title: "Replacement text" });
  await repo.indexDocument("tenant-a", "fixture", { ...base, indexName: "other", title: "Old text in a separate index" });
  await repo.indexDocument("tenant-b", "fixture", { ...base, title: "Old text in a separate tenant" });
  const search = (queryText, tenant = "tenant-a", indexName = "inbox") =>
    repo.hybridSearch(tenant, { queryText, indexName, rrfK: 60, topK: 10 });

  const old = await search("old");
  assert.equal(old.totalCandidates, 1);
  assert.equal(old.results.length, 0);
  assert.equal((await search("replacement")).results[0].id, newest.id);
  assert.equal((await search("old", "tenant-a", "other")).results.length, 1);
  assert.equal((await search("old", "tenant-b")).results.length, 1);

  await repo.deleteCheckpoint("tenant-a", "fixture", newest.id);
  assert.equal((await search("old")).totalCandidates, 0);
  assert.equal((await search("old")).results.length, 0);
  const { record: reindexed } = await repo.indexDocument("tenant-a", "fixture", { ...base, title: "Explicit restore" });
  assert.equal((await search("restore")).results[0].id, reindexed.id);
});
