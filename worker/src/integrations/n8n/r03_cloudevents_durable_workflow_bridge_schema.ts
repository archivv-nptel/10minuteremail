export const R25_F13_OWNER = "OWN-05";
export const R25_F13_CONTRACT_ID = "contracts.workflow.cloudevents.v1";
export const CLOUDEVENTS_SPEC_VERSION = "1.0";

export const F13_CLOUDEVENTS_OUTBOX_TABLE = "f13_cloudevents_outbox";
export const F13_CLOUDEVENTS_USAGE_LEDGER_TABLE = "f13_cloudevents_usage_ledger";

export const CLOUD_EVENT_DELIVERY_STATES = [
  "pending",
  "dispatched",
  "delivered",
  "dead_letter",
] as const;

export type CloudEventDeliveryState =
  (typeof CLOUD_EVENT_DELIVERY_STATES)[number];

export interface ValidationFailure {
  ok: false;
  code: string;
  message: string;
}

export interface ValidationSuccess<T> {
  ok: true;
  value: T;
}

export type ValidationResult<T> = ValidationSuccess<T> | ValidationFailure;

export interface EnqueueCloudEventInput {
  eventType: string;
  eventSource: string;
  subject: string;
  targetWebhookUrl: string;
  payload: Record<string, unknown>;
  maxAttempts?: number;
}

export interface UpdateOutboxEventInput {
  expectedVersion: number;
  deliveryState: CloudEventDeliveryState;
  incrementAttempt?: boolean;
  nextAttemptAt?: string;
}

export interface CloudEventEnvelope {
  specversion: typeof CLOUDEVENTS_SPEC_VERSION;
  id: string;
  type: string;
  source: string;
  subject: string;
  time: string;
  datacontenttype: "application/json";
  data: Record<string, unknown>;
}

export interface CloudEventOutboxRow {
  id: string;
  tenant_id: string;
  idempotency_key: string | null;
  event_type: string;
  event_source: string;
  subject: string;
  target_webhook_url: string;
  payload_json: string;
  delivery_state: CloudEventDeliveryState;
  attempt_count: number;
  max_attempts: number;
  next_attempt_at: string;
  audit_checksum: string;
  webhook_signature_hmac: string;
  version: number;
  created_at: string;
  updated_at: string;
  deleted_at: string | null;
}

export interface CloudEventUsageLedgerRow {
  id: string;
  tenant_id: string;
  event_id: string;
  action: string;
  latency_ms: number;
  created_at: string;
}

export interface CloudEventOutboxRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  eventType: string;
  eventSource: string;
  subject: string;
  targetWebhookUrl: string;
  payload: Record<string, unknown>;
  payloadJson: string;
  envelope: CloudEventEnvelope;
  deliveryState: CloudEventDeliveryState;
  attemptCount: number;
  maxAttempts: number;
  nextAttemptAt: string;
  auditChecksum: string;
  webhookSignatureHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export const F13_CLOUDEVENTS_OUTBOX_DDL = `
CREATE TABLE IF NOT EXISTS f13_cloudevents_outbox (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  idempotency_key TEXT,
  event_type TEXT NOT NULL,
  event_source TEXT NOT NULL,
  subject TEXT NOT NULL,
  target_webhook_url TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  delivery_state TEXT NOT NULL CHECK (delivery_state IN ('pending', 'dispatched', 'delivered', 'dead_letter')),
  attempt_count INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 5,
  next_attempt_at TEXT NOT NULL,
  audit_checksum TEXT NOT NULL,
  webhook_signature_hmac TEXT NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  deleted_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_f13_cloudevents_outbox_tenant_idem
  ON f13_cloudevents_outbox (tenant_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL AND deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_f13_outbox_status_sample
  ON f13_cloudevents_outbox (tenant_id, updated_at DESC, id DESC)
  WHERE deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_f13_cloudevents_outbox_poll
  ON f13_cloudevents_outbox (tenant_id, delivery_state, next_attempt_at)
  WHERE deleted_at IS NULL;
`.trim();

export const F13_CLOUDEVENTS_USAGE_LEDGER_DDL = `
CREATE TABLE IF NOT EXISTS f13_cloudevents_usage_ledger (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  event_id TEXT NOT NULL,
  action TEXT NOT NULL,
  latency_ms INTEGER NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_f13_cloudevents_usage_ledger_tenant_event
  ON f13_cloudevents_usage_ledger (tenant_id, event_id, created_at);
`.trim();

const REVERSE_DNS_EVENT_TYPE_RE =
  /^[a-zA-Z][a-zA-Z0-9-]*(?:\.[a-zA-Z0-9][a-zA-Z0-9_-]*){2,}$/;

const DELIVERY_STATE_SET: ReadonlySet<string> = new Set(
  CLOUD_EVENT_DELIVERY_STATES,
);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isPrivateOrBlockedIpv4(host: string): boolean {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!match) {
    return false;
  }
  const octets = [
    Number(match[1]),
    Number(match[2]),
    Number(match[3]),
    Number(match[4]),
  ];
  if (octets.some((octet) => !Number.isInteger(octet) || octet < 0 || octet > 255)) {
    return true;
  }
  const [a, b] = octets;
  if (a === 0 || a === 10 || a === 127) {
    return true;
  }
  if (a === 169 && b === 254) {
    return true;
  }
  if (a === 192 && b === 168) {
    return true;
  }
  if (a === 172 && b >= 16 && b <= 31) {
    return true;
  }
  if (a === 100 && b >= 64 && b <= 127) {
    return true;
  }
  return false;
}

function isPrivateOrBlockedHost(hostname: string): boolean {
  const normalized = hostname
    .trim()
    .toLowerCase()
    .replace(/^\[/, "")
    .replace(/\]$/, "")
    .replace(/\.+$/, "");

  if (normalized.length === 0) {
    return true;
  }

  if (
    normalized === "localhost" ||
    normalized.endsWith(".localhost") ||
    normalized.endsWith(".local") ||
    normalized.endsWith(".internal")
  ) {
    return true;
  }

  if (isPrivateOrBlockedIpv4(normalized)) {
    return true;
  }

  if (normalized.includes(":")) {
    if (
      normalized === "::1" ||
      normalized === "::" ||
      normalized === "0:0:0:0:0:0:0:1" ||
      normalized === "0:0:0:0:0:0:0:0" ||
      normalized.startsWith("fe80:") ||
      normalized.startsWith("fc") ||
      normalized.startsWith("fd") ||
      normalized.startsWith("::ffff:")
    ) {
      return true;
    }
  }

  return false;
}

function isBoundedJson(root: unknown): boolean {
  const stack = [{ value: root, depth: 0 }];
  let pending = 1;
  let characters = 0;
  const maxBytes = 65_536;
  while (stack.length > 0) {
    const current = stack.pop();
    if (!current) break;
    const { value, depth } = current;
    if (depth > 16) return false;
    if (typeof value === "string") {
      characters += value.length;
    } else if (typeof value === "number") {
      if (!Number.isFinite(value)) return false;
    } else if (typeof value === "object" && value !== null) {
      if (!Array.isArray(value) && Object.getPrototypeOf(value) !== Object.prototype &&
          Object.getPrototypeOf(value) !== null) return false;
      const keys = Object.keys(value);
      pending += keys.length;
      if (pending > 4096 || (Array.isArray(value) && keys.length !== value.length)) return false;
      for (const key of keys) {
        characters += key.length;
        const property = Object.getOwnPropertyDescriptor(value, key);
        if (property === undefined || !("value" in property)) return false;
        stack.push({ value: property.value, depth: depth + 1 });
      }
    } else if (value !== null && typeof value !== "boolean") {
      return false;
    }
    if (characters > maxBytes) return false;
  }
  return new TextEncoder().encode(JSON.stringify(root)).byteLength <= maxBytes;
}

export function validateEnqueueCloudEventInput(
  raw: unknown,
): ValidationResult<EnqueueCloudEventInput> {
  if (!isPlainRecord(raw)) {
    return {
      ok: false,
      code: "INVALID_INPUT",
      message: "Request body must be a JSON object.",
    };
  }

  const eventTypeRaw = raw["eventType"];
  if (typeof eventTypeRaw !== "string") {
    return {
      ok: false,
      code: "INVALID_EVENT_TYPE",
      message: "eventType must be a reverse-DNS string.",
    };
  }
  const eventType = eventTypeRaw.trim();
  if (
    eventType.length === 0 ||
    eventType.length > 255 ||
    !REVERSE_DNS_EVENT_TYPE_RE.test(eventType)
  ) {
    return {
      ok: false,
      code: "INVALID_EVENT_TYPE",
      message:
        "eventType must be a valid reverse-DNS identifier (e.g. com.aether.r25.workflow.triggered).",
    };
  }

  const eventSourceRaw = raw["eventSource"];
  if (typeof eventSourceRaw !== "string") {
    return {
      ok: false,
      code: "INVALID_EVENT_SOURCE",
      message: "eventSource must be a non-empty string.",
    };
  }
  const eventSource = eventSourceRaw.trim();
  if (eventSource.length === 0 || eventSource.length > 512) {
    return {
      ok: false,
      code: "INVALID_EVENT_SOURCE",
      message: "eventSource must be between 1 and 512 characters.",
    };
  }

  const subjectRaw = raw["subject"];
  if (typeof subjectRaw !== "string") {
    return {
      ok: false,
      code: "INVALID_SUBJECT",
      message: "subject must be a non-empty string.",
    };
  }
  const subject = subjectRaw.trim();
  if (subject.length === 0 || subject.length > 255) {
    return {
      ok: false,
      code: "INVALID_SUBJECT",
      message: "subject must be between 1 and 255 characters.",
    };
  }

  const targetWebhookUrlRaw = raw["targetWebhookUrl"];
  if (typeof targetWebhookUrlRaw !== "string") {
    return {
      ok: false,
      code: "INVALID_WEBHOOK_URL",
      message: "targetWebhookUrl must be a valid HTTPS URL.",
    };
  }
  const targetWebhookUrlTrimmed = targetWebhookUrlRaw.trim();
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(targetWebhookUrlTrimmed);
  } catch {
    return {
      ok: false,
      code: "INVALID_WEBHOOK_URL",
      message: "targetWebhookUrl is not a valid URL.",
    };
  }

  if (parsedUrl.protocol !== "https:") {
    return {
      ok: false,
      code: "INVALID_WEBHOOK_PROTOCOL",
      message: "targetWebhookUrl must use the https: protocol.",
    };
  }

  if (parsedUrl.username !== "" || parsedUrl.password !== "") {
    return {
      ok: false,
      code: "INVALID_WEBHOOK_URL",
      message: "targetWebhookUrl must not include embedded credentials.",
    };
  }

  if (isPrivateOrBlockedHost(parsedUrl.hostname)) {
    return {
      ok: false,
      code: "SSRF_TARGET_REJECTED",
      message:
        "targetWebhookUrl resolves to a blocked localhost or private network address.",
    };
  }

  const payloadRaw = raw["payload"];
  if (!isPlainRecord(payloadRaw)) {
    return {
      ok: false,
      code: "INVALID_PAYLOAD",
      message: "payload must be a non-null JSON object.",
    };
  }

  try {
    if (!isBoundedJson(payloadRaw)) throw new Error("Invalid payload budget");
  } catch {
    return {
      ok: false,
      code: "INVALID_PAYLOAD",
      message: "payload must be JSON data within 64 KiB, 16 levels, and 4096 nodes.",
    };
  }

  const maxAttemptsRaw = raw["maxAttempts"];
  let maxAttempts = 5;
  if (maxAttemptsRaw !== undefined) {
    if (
      typeof maxAttemptsRaw !== "number" ||
      !Number.isInteger(maxAttemptsRaw) ||
      maxAttemptsRaw < 1 ||
      maxAttemptsRaw > 10
    ) {
      return {
        ok: false,
        code: "INVALID_MAX_ATTEMPTS",
        message: "maxAttempts must be an integer between 1 and 10.",
      };
    }
    maxAttempts = maxAttemptsRaw;
  }

  return {
    ok: true,
    value: {
      eventType,
      eventSource,
      subject,
      targetWebhookUrl: parsedUrl.toString(),
      payload: payloadRaw,
      maxAttempts,
    },
  };
}

export function validateUpdateOutboxEventInput(
  raw: unknown,
): ValidationResult<UpdateOutboxEventInput> {
  if (!isPlainRecord(raw)) {
    return {
      ok: false,
      code: "INVALID_INPUT",
      message: "Request body must be a JSON object.",
    };
  }

  const expectedVersionRaw = raw["expectedVersion"];
  if (
    typeof expectedVersionRaw !== "number" ||
    !Number.isInteger(expectedVersionRaw) ||
    expectedVersionRaw < 1
  ) {
    return {
      ok: false,
      code: "INVALID_EXPECTED_VERSION",
      message: "expectedVersion must be an integer greater than or equal to 1.",
    };
  }

  const deliveryStateRaw = raw["deliveryState"];
  if (
    typeof deliveryStateRaw !== "string" ||
    !DELIVERY_STATE_SET.has(deliveryStateRaw)
  ) {
    return {
      ok: false,
      code: "INVALID_DELIVERY_STATE",
      message:
        "deliveryState must be one of: pending, dispatched, delivered, dead_letter.",
    };
  }

  const incrementAttemptRaw = raw["incrementAttempt"];
  let incrementAttempt = false;
  if (incrementAttemptRaw !== undefined) {
    if (typeof incrementAttemptRaw !== "boolean") {
      return {
        ok: false,
        code: "INVALID_INCREMENT_ATTEMPT",
        message: "incrementAttempt must be a boolean when provided.",
      };
    }
    incrementAttempt = incrementAttemptRaw;
  }

  const nextAttemptAtRaw = raw["nextAttemptAt"];
  let nextAttemptAt: string | undefined;
  if (nextAttemptAtRaw !== undefined) {
    if (
      typeof nextAttemptAtRaw !== "string" ||
      Number.isNaN(Date.parse(nextAttemptAtRaw))
    ) {
      return {
        ok: false,
        code: "INVALID_NEXT_ATTEMPT_AT",
        message: "nextAttemptAt must be a valid ISO-8601 timestamp.",
      };
    }
    nextAttemptAt = new Date(nextAttemptAtRaw).toISOString();
  }

  const value: UpdateOutboxEventInput = {
    expectedVersion: expectedVersionRaw,
    deliveryState: deliveryStateRaw as CloudEventDeliveryState,
    incrementAttempt,
  };
  if (nextAttemptAt !== undefined) {
    value.nextAttemptAt = nextAttemptAt;
  }

  return {
    ok: true,
    value,
  };
}
