export type VirtualSmtpBoxStatus = 'ready' | 'running' | 'stopped';

export interface VirtualSmtpBoxRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  boxName: string;
  smtpPort: number;
  webUiPort: number;
  offlineOnly: boolean;
  portFallbackApplied: boolean;
  capturedMessagesCount: number;
  status: VirtualSmtpBoxStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateVirtualSmtpBoxInput {
  idempotencyKey: string;
  boxName: string;
  smtpPort: number;
  webUiPort: number;
  offlineOnly: boolean;
  portFallbackApplied: boolean;
}

export interface UpdateVirtualSmtpBoxInput {
  status?: VirtualSmtpBoxStatus;
  capturedMessagesDelta?: number;
  expectedVersion: number;
}

export interface VirtualSmtpUsageSummary {
  tenantId: string;
  totalBoxesCreated: number;
  totalCapturedMessages: number;
  updatedAt: string | null;
}

export type ValidationOutcome<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const VALID_STATUSES = new Set<VirtualSmtpBoxStatus>(['ready', 'running', 'stopped']);

export function validateCreateVirtualSmtpBoxInput(
  input: unknown,
): ValidationOutcome<CreateVirtualSmtpBoxInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;
  const idempotencyKey = typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 4 || idempotencyKey.length > 128) {
    return { ok: false, code: 'INVALID_IDEMPOTENCY_KEY', message: 'idempotencyKey must be 4-128 characters.' };
  }

  const boxName = typeof obj.boxName === 'string' ? obj.boxName.trim() : '';
  if (boxName.length < 2 || boxName.length > 128) {
    return { ok: false, code: 'INVALID_BOX_NAME', message: 'boxName must be 2-128 characters.' };
  }

  const requestedPort = obj.smtpPort === undefined ? 1025 : Number(obj.smtpPort);
  if (!Number.isInteger(requestedPort) || requestedPort < 1 || requestedPort > 65535) {
    return { ok: false, code: 'INVALID_SMTP_PORT', message: 'smtpPort must be 1-65535.' };
  }

  // Port 25 privileged permission fallback -> default non-privileged port 1025
  const portFallbackApplied = requestedPort < 1024;
  const smtpPort = portFallbackApplied ? 1025 : requestedPort;

  const webUiPort = obj.webUiPort === undefined ? 8025 : Number(obj.webUiPort);
  if (!Number.isInteger(webUiPort) || webUiPort < 1024 || webUiPort > 65535) {
    return { ok: false, code: 'INVALID_WEB_UI_PORT', message: 'webUiPort must be 1024-65535.' };
  }

  const offlineOnly = obj.offlineOnly === undefined ? true : Boolean(obj.offlineOnly);

  return {
    ok: true,
    value: {
      idempotencyKey,
      boxName,
      smtpPort,
      webUiPort,
      offlineOnly,
      portFallbackApplied,
    },
  };
}

export function validateUpdateVirtualSmtpBoxInput(
  input: unknown,
): ValidationOutcome<UpdateVirtualSmtpBoxInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;
  const expectedVersion = obj.expectedVersion;
  if (typeof expectedVersion !== 'number' || !Number.isInteger(expectedVersion) || expectedVersion < 1) {
    return { ok: false, code: 'INVALID_VERSION', message: 'expectedVersion must be a positive integer.' };
  }
  const out: UpdateVirtualSmtpBoxInput = { expectedVersion };
  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.has(obj.status as VirtualSmtpBoxStatus)) {
      return { ok: false, code: 'INVALID_STATUS', message: 'status must be ready, running, or stopped.' };
    }
    out.status = obj.status as VirtualSmtpBoxStatus;
  }
  if (obj.capturedMessagesDelta !== undefined) {
    const delta = Number(obj.capturedMessagesDelta);
    if (!Number.isInteger(delta) || delta < 0 || delta > 100000) {
      return { ok: false, code: 'INVALID_DELTA', message: 'capturedMessagesDelta must be 0-100000.' };
    }
    out.capturedMessagesDelta = delta;
  }
  return { ok: true, value: out };
}
