export type StatelessRelayStatus = 'active' | 'degraded_451' | 'paused';

export interface StatelessRelayRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  relayName: string;
  upstreamMxHost: string;
  upstreamPort: number;
  tlsRequired: boolean;
  persistedBodyBytes: 0;
  forwardedCount: number;
  transient451Count: number;
  status: StatelessRelayStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateStatelessRelayInput {
  idempotencyKey: string;
  relayName: string;
  upstreamMxHost: string;
  upstreamPort: number;
  tlsRequired: boolean;
}

export interface UpdateStatelessRelayInput {
  upstreamMxHost?: string;
  upstreamPort?: number;
  status?: StatelessRelayStatus;
  expectedVersion: number;
}

export interface RelayForwardOutcome {
  smtpCode: 250 | 451;
  persistedBodyBytes: 0;
  message: string;
}

export interface StatelessRelayUsageSummary {
  tenantId: string;
  totalRelaysConfigured: number;
  totalMessagesForwarded: number;
  totalTransient451: number;
  updatedAt: string | null;
}

export type ValidationOutcome<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const HOSTNAME_RE = /^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const VALID_STATUSES = new Set<StatelessRelayStatus>(['active', 'degraded_451', 'paused']);

function isValidHostname(host: string): boolean {
  return host.length >= 3 && host.length <= 253 && HOSTNAME_RE.test(host);
}

function isValidPort(port: unknown): port is number {
  return typeof port === 'number' && Number.isInteger(port) && port >= 25 && port <= 65535;
}

export function validateCreateStatelessRelayInput(
  input: unknown,
): ValidationOutcome<CreateStatelessRelayInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;

  const idempotencyKey = typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 4 || idempotencyKey.length > 128) {
    return { ok: false, code: 'INVALID_IDEMPOTENCY_KEY', message: 'idempotencyKey must be 4-128 characters.' };
  }

  const relayName = typeof obj.relayName === 'string' ? obj.relayName.trim() : '';
  if (relayName.length < 2 || relayName.length > 128) {
    return { ok: false, code: 'INVALID_RELAY_NAME', message: 'relayName must be 2-128 characters.' };
  }

  const upstreamMxHost = typeof obj.upstreamMxHost === 'string' ? obj.upstreamMxHost.trim().toLowerCase() : '';
  if (!isValidHostname(upstreamMxHost)) {
    return { ok: false, code: 'INVALID_UPSTREAM_MX_HOST', message: 'upstreamMxHost must be a valid hostname (3-253 characters).' };
  }

  let upstreamPort = 587;
  if (obj.upstreamPort !== undefined) {
    if (!isValidPort(obj.upstreamPort)) {
      return { ok: false, code: 'INVALID_UPSTREAM_PORT', message: 'upstreamPort must be an integer between 25 and 65535.' };
    }
    upstreamPort = obj.upstreamPort;
  }

  let tlsRequired = true;
  if (obj.tlsRequired !== undefined) {
    if (typeof obj.tlsRequired !== 'boolean') {
      return { ok: false, code: 'INVALID_TLS_REQUIRED', message: 'tlsRequired must be a boolean.' };
    }
    tlsRequired = obj.tlsRequired;
  }

  return {
    ok: true,
    value: {
      idempotencyKey,
      relayName,
      upstreamMxHost,
      upstreamPort,
      tlsRequired,
    },
  };
}

export function validateUpdateStatelessRelayInput(
  input: unknown,
): ValidationOutcome<UpdateStatelessRelayInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;

  const expectedVersion = obj.expectedVersion;
  if (typeof expectedVersion !== 'number' || !Number.isInteger(expectedVersion) || expectedVersion < 1) {
    return { ok: false, code: 'INVALID_VERSION', message: 'expectedVersion must be a positive integer.' };
  }

  const out: UpdateStatelessRelayInput = { expectedVersion };

  if (obj.upstreamMxHost !== undefined) {
    const upstreamMxHost = typeof obj.upstreamMxHost === 'string' ? obj.upstreamMxHost.trim().toLowerCase() : '';
    if (!isValidHostname(upstreamMxHost)) {
      return { ok: false, code: 'INVALID_UPSTREAM_MX_HOST', message: 'upstreamMxHost must be a valid hostname (3-253 characters).' };
    }
    out.upstreamMxHost = upstreamMxHost;
  }

  if (obj.upstreamPort !== undefined) {
    if (!isValidPort(obj.upstreamPort)) {
      return { ok: false, code: 'INVALID_UPSTREAM_PORT', message: 'upstreamPort must be an integer between 25 and 65535.' };
    }
    out.upstreamPort = obj.upstreamPort;
  }

  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.has(obj.status as StatelessRelayStatus)) {
      return { ok: false, code: 'INVALID_STATUS', message: 'status must be active, degraded_451, or paused.' };
    }
    out.status = obj.status as StatelessRelayStatus;
  }

  return { ok: true, value: out };
}
