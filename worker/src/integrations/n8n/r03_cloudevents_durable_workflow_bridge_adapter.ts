import {
  CLOUDEVENTS_SPEC_VERSION,
  validateEnqueueCloudEventInput,
  validateUpdateOutboxEventInput,
} from "./r03_cloudevents_durable_workflow_bridge_schema.ts";
import type {
  CloudEventDeliveryState,
  CloudEventEnvelope,
  CloudEventOutboxRecord,
  CloudEventOutboxRow,
  EnqueueCloudEventInput,
  UpdateOutboxEventInput,
} from "./r03_cloudevents_durable_workflow_bridge_schema.ts";

export {
  validateEnqueueCloudEventInput,
  validateUpdateOutboxEventInput,
};

export type {
  CloudEventDeliveryState,
  CloudEventEnvelope,
  CloudEventOutboxRecord,
  CloudEventOutboxRow,
  EnqueueCloudEventInput,
  UpdateOutboxEventInput,
};

export class CloudEventsConflictError extends Error {
  public readonly code: string;
  public readonly status: number;

  constructor(message: string) {
    super(message);
    this.name = "CloudEventsConflictError";
    this.code = "CONFLICT";
    this.status = 409;
  }
}

export class CloudEventsNotFoundError extends Error {
  public readonly code: string;
  public readonly status: number;

  constructor(message: string) {
    super(message);
    this.name = "CloudEventsNotFoundError";
    this.code = "NOT_FOUND";
    this.status = 404;
  }
}

export interface EnqueueCloudEventResult {
  record: CloudEventOutboxRecord;
  replayed: boolean;
  latencyMs: number;
}

export interface DeleteCloudEventResult {
  deleted: true;
  id: string;
  deletedAt: string;
}

function bytesToHex(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let hex = "";
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

function normalizeForCanonicalJson(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => normalizeForCanonicalJson(item));
  }
  if (typeof value === "object" && value !== null) {
    const record = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    const keys = Object.keys(record).sort();
    for (const key of keys) {
      const entry = record[key];
      if (entry !== undefined) {
        sorted[key] = normalizeForCanonicalJson(entry);
      }
    }
    return sorted;
  }
  return value;
}

export function canonicalJsonStringify(value: unknown): string {
  return JSON.stringify(normalizeForCanonicalJson(value));
}

export async function computeAuditChecksum(content: string): Promise<string> {
  const data = new TextEncoder().encode(content);
  const digest = await crypto.subtle.digest("SHA-256", data);
  return bytesToHex(digest);
}

export async function computeWebhookSignatureHmac(
  signingSecret: string,
  content: string,
): Promise<string> {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(signingSecret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = await crypto.subtle.sign("HMAC", key, encoder.encode(content));
  return bytesToHex(signature);
}

function clampLimit(limit: number | undefined, fallback: number): number {
  if (typeof limit !== "number" || !Number.isFinite(limit)) {
    return fallback;
  }
  return Math.min(200, Math.max(1, Math.trunc(limit)));
}

function requireNonEmptyIdentifier(value: string, label: string): string {
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    throw new Error(`${label} must be a non-empty string.`);
  }
  return trimmed;
}

function mapRowToRecord(row: CloudEventOutboxRow): CloudEventOutboxRecord {
  const parsed = JSON.parse(row.payload_json) as CloudEventEnvelope;
  return {
    id: row.id,
    tenantId: row.tenant_id,
    idempotencyKey: row.idempotency_key,
    eventType: row.event_type,
    eventSource: row.event_source,
    subject: row.subject,
    targetWebhookUrl: row.target_webhook_url,
    payload: parsed.data,
    payloadJson: row.payload_json,
    envelope: parsed,
    deliveryState: row.delivery_state,
    attemptCount: row.attempt_count,
    maxAttempts: row.max_attempts,
    nextAttemptAt: row.next_attempt_at,
    auditChecksum: row.audit_checksum,
    webhookSignatureHmac: row.webhook_signature_hmac,
    version: row.version,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    deletedAt: row.deleted_at,
  };
}

export class CloudEventsOutboxRepository {
  private readonly db: D1Database;
  private readonly signingSecret: string;

  constructor(db: D1Database, signingSecret: string) {
    this.db = db;
    this.signingSecret = requireNonEmptyIdentifier(
      signingSecret,
      "signingSecret",
    );
  }

  private async appendUsageLedger(
    tenantId: string,
    eventId: string,
    action: string,
    latencyMs: number,
    createdAt: string,
  ): Promise<void> {
    const ledgerId = crypto.randomUUID();
    await this.db
      .prepare(
        `INSERT INTO f13_cloudevents_usage_ledger (
          id, tenant_id, event_id, action, latency_ms, created_at
        ) VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bind(ledgerId, tenantId, eventId, action, latencyMs, createdAt)
      .run();
  }

  public async enqueueEvent(
    tenantId: string,
    actorId: string,
    input: EnqueueCloudEventInput,
    idempotencyKey?: string,
  ): Promise<EnqueueCloudEventResult> {
    const startedAt = Date.now();
    const safeTenantId = requireNonEmptyIdentifier(tenantId, "tenantId");
    const safeActorId = requireNonEmptyIdentifier(actorId, "actorId");
    const normalizedIdempotencyKey =
      typeof idempotencyKey === "string" && idempotencyKey.trim().length > 0
        ? idempotencyKey.trim()
        : null;

    if (normalizedIdempotencyKey !== null) {
      const existingRow = await this.db
        .prepare(
          `SELECT
            id, tenant_id, idempotency_key, event_type, event_source, subject,
            target_webhook_url, payload_json, delivery_state, attempt_count,
            max_attempts, next_attempt_at, audit_checksum, webhook_signature_hmac,
            version, created_at, updated_at, deleted_at
          FROM f13_cloudevents_outbox
          WHERE tenant_id = ? AND idempotency_key = ? AND deleted_at IS NULL
          LIMIT 1`,
        )
        .bind(safeTenantId, normalizedIdempotencyKey)
        .first<CloudEventOutboxRow>();

      if (existingRow !== null) {
        const latencyMs = Math.max(0, Date.now() - startedAt);
        const nowIso = new Date().toISOString();
        await this.appendUsageLedger(
          safeTenantId,
          existingRow.id,
          `enqueue_replay:${safeActorId}`,
          latencyMs,
          nowIso,
        );
        return {
          record: mapRowToRecord(existingRow),
          replayed: true,
          latencyMs,
        };
      }
    }

    const id = crypto.randomUUID();
    const nowIso = new Date().toISOString();
    const maxAttempts = input.maxAttempts ?? 5;
    const envelope: CloudEventEnvelope = {
      specversion: CLOUDEVENTS_SPEC_VERSION,
      id,
      type: input.eventType,
      source: input.eventSource,
      subject: input.subject,
      time: nowIso,
      datacontenttype: "application/json",
      data: input.payload,
    };

    const payloadJson = canonicalJsonStringify(envelope);
    const [auditChecksum, webhookSignatureHmac] = await Promise.all([
      computeAuditChecksum(payloadJson),
      computeWebhookSignatureHmac(this.signingSecret, payloadJson),
    ]);

    const row: CloudEventOutboxRow = {
      id,
      tenant_id: safeTenantId,
      idempotency_key: normalizedIdempotencyKey,
      event_type: input.eventType,
      event_source: input.eventSource,
      subject: input.subject,
      target_webhook_url: input.targetWebhookUrl,
      payload_json: payloadJson,
      delivery_state: "pending",
      attempt_count: 0,
      max_attempts: maxAttempts,
      next_attempt_at: nowIso,
      audit_checksum: auditChecksum,
      webhook_signature_hmac: webhookSignatureHmac,
      version: 1,
      created_at: nowIso,
      updated_at: nowIso,
      deleted_at: null,
    };

    await this.db
      .prepare(
        `INSERT INTO f13_cloudevents_outbox (
          id, tenant_id, idempotency_key, event_type, event_source, subject,
          target_webhook_url, payload_json, delivery_state, attempt_count,
          max_attempts, next_attempt_at, audit_checksum, webhook_signature_hmac,
          version, created_at, updated_at, deleted_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        row.id,
        row.tenant_id,
        row.idempotency_key,
        row.event_type,
        row.event_source,
        row.subject,
        row.target_webhook_url,
        row.payload_json,
        row.delivery_state,
        row.attempt_count,
        row.max_attempts,
        row.next_attempt_at,
        row.audit_checksum,
        row.webhook_signature_hmac,
        row.version,
        row.created_at,
        row.updated_at,
        row.deleted_at,
      )
      .run();

    const latencyMs = Math.max(0, Date.now() - startedAt);
    await this.appendUsageLedger(
      safeTenantId,
      id,
      `enqueue:${safeActorId}`,
      latencyMs,
      nowIso,
    );

    return {
      record: mapRowToRecord(row),
      replayed: false,
      latencyMs,
    };
  }

  public async listEvents(
    tenantId: string,
    limit?: number,
  ): Promise<CloudEventOutboxRecord[]> {
    const safeTenantId = requireNonEmptyIdentifier(tenantId, "tenantId");
    const safeLimit = clampLimit(limit, 50);

    const result = await this.db
      .prepare(
        `SELECT
          id, tenant_id, idempotency_key, event_type, event_source, subject,
          target_webhook_url, payload_json, delivery_state, attempt_count,
          max_attempts, next_attempt_at, audit_checksum, webhook_signature_hmac,
          version, created_at, updated_at, deleted_at
        FROM f13_cloudevents_outbox
        WHERE tenant_id = ? AND deleted_at IS NULL
        ORDER BY created_at DESC
        LIMIT ?`,
      )
      .bind(safeTenantId, safeLimit)
      .all<CloudEventOutboxRow>();

    return result.results.map((row) => mapRowToRecord(row));
  }

  public async getEvent(
    tenantId: string,
    id: string,
  ): Promise<CloudEventOutboxRecord | null> {
    const safeTenantId = requireNonEmptyIdentifier(tenantId, "tenantId");
    const safeId = requireNonEmptyIdentifier(id, "id");

    const row = await this.db
      .prepare(
        `SELECT
          id, tenant_id, idempotency_key, event_type, event_source, subject,
          target_webhook_url, payload_json, delivery_state, attempt_count,
          max_attempts, next_attempt_at, audit_checksum, webhook_signature_hmac,
          version, created_at, updated_at, deleted_at
        FROM f13_cloudevents_outbox
        WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL
        LIMIT 1`,
      )
      .bind(safeTenantId, safeId)
      .first<CloudEventOutboxRow>();

    return row === null ? null : mapRowToRecord(row);
  }

  public async pollPendingOutbox(
    tenantId: string,
    limit?: number,
  ): Promise<CloudEventOutboxRecord[]> {
    const safeTenantId = requireNonEmptyIdentifier(tenantId, "tenantId");
    const safeLimit = clampLimit(limit, 25);
    const nowIso = new Date().toISOString();

    const result = await this.db
      .prepare(
        `SELECT
          id, tenant_id, idempotency_key, event_type, event_source, subject,
          target_webhook_url, payload_json, delivery_state, attempt_count,
          max_attempts, next_attempt_at, audit_checksum, webhook_signature_hmac,
          version, created_at, updated_at, deleted_at
        FROM f13_cloudevents_outbox
        WHERE tenant_id = ?
          AND deleted_at IS NULL
          AND delivery_state = 'pending'
          AND next_attempt_at <= ?
        ORDER BY next_attempt_at ASC, created_at ASC
        LIMIT ?`,
      )
      .bind(safeTenantId, nowIso, safeLimit)
      .all<CloudEventOutboxRow>();

    return result.results.map((row) => mapRowToRecord(row));
  }

  public async updateEvent(
    tenantId: string,
    actorId: string,
    id: string,
    input: UpdateOutboxEventInput,
  ): Promise<CloudEventOutboxRecord> {
    const startedAt = Date.now();
    const safeTenantId = requireNonEmptyIdentifier(tenantId, "tenantId");
    const safeActorId = requireNonEmptyIdentifier(actorId, "actorId");
    const safeId = requireNonEmptyIdentifier(id, "id");

    const existing = await this.getEvent(safeTenantId, safeId);
    if (existing === null) {
      throw new CloudEventsNotFoundError(
        `CloudEvent outbox record '${safeId}' was not found.`,
      );
    }

    if (existing.version !== input.expectedVersion) {
      throw new CloudEventsConflictError(
        `Optimistic lock mismatch for '${safeId}': expected version ${input.expectedVersion}, actual version ${existing.version}.`,
      );
    }

    const shouldIncrement = input.incrementAttempt === true;
    const nextAttemptCount = shouldIncrement
      ? existing.attemptCount + 1
      : existing.attemptCount;

    const nextDeliveryState: CloudEventDeliveryState =
      shouldIncrement &&
      input.deliveryState !== "delivered" &&
      nextAttemptCount >= existing.maxAttempts
        ? "dead_letter"
        : input.deliveryState;

    const nextVersion = existing.version + 1;
    const nowIso = new Date().toISOString();
    const nextAttemptAt = input.nextAttemptAt ?? existing.nextAttemptAt;

    const updateResult = await this.db
      .prepare(
        `UPDATE f13_cloudevents_outbox
        SET delivery_state = ?,
            attempt_count = ?,
            next_attempt_at = ?,
            version = ?,
            updated_at = ?
        WHERE tenant_id = ?
          AND id = ?
          AND version = ?
          AND deleted_at IS NULL`,
      )
      .bind(
        nextDeliveryState,
        nextAttemptCount,
        nextAttemptAt,
        nextVersion,
        nowIso,
        safeTenantId,
        safeId,
        input.expectedVersion,
      )
      .run();

    if (updateResult.meta.changes === 0) {
      throw new CloudEventsConflictError(
        `Concurrent modification detected for '${safeId}' at version ${input.expectedVersion}.`,
      );
    }

    const latencyMs = Math.max(0, Date.now() - startedAt);
    const ledgerAction =
      nextDeliveryState === "dead_letter"
        ? `dead_letter:${safeActorId}`
        : `update_${nextDeliveryState}:${safeActorId}`;

    await this.appendUsageLedger(
      safeTenantId,
      safeId,
      ledgerAction,
      latencyMs,
      nowIso,
    );

    return {
      ...existing,
      deliveryState: nextDeliveryState,
      attemptCount: nextAttemptCount,
      nextAttemptAt,
      version: nextVersion,
      updatedAt: nowIso,
    };
  }

  public async deleteEvent(
    tenantId: string,
    actorId: string,
    id: string,
  ): Promise<DeleteCloudEventResult> {
    const startedAt = Date.now();
    const safeTenantId = requireNonEmptyIdentifier(tenantId, "tenantId");
    const safeActorId = requireNonEmptyIdentifier(actorId, "actorId");
    const safeId = requireNonEmptyIdentifier(id, "id");
    const nowIso = new Date().toISOString();

    const deleteResult = await this.db
      .prepare(
        `UPDATE f13_cloudevents_outbox
        SET deleted_at = ?, updated_at = ?
        WHERE tenant_id = ? AND id = ? AND deleted_at IS NULL`,
      )
      .bind(nowIso, nowIso, safeTenantId, safeId)
      .run();

    if (deleteResult.meta.changes === 0) {
      throw new CloudEventsNotFoundError(
        `CloudEvent outbox record '${safeId}' was not found.`,
      );
    }

    const latencyMs = Math.max(0, Date.now() - startedAt);
    await this.appendUsageLedger(
      safeTenantId,
      safeId,
      `soft_delete:${safeActorId}`,
      latencyMs,
      nowIso,
    );

    return {
      deleted: true,
      id: safeId,
      deletedAt: nowIso,
    };
  }
}
