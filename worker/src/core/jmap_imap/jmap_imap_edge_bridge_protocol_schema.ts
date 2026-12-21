/**
 * Feature R25-F08: JMAP/IMAP Edge Bridge Protocol — Schema & Validators
 */

export const R25_F08_FEATURE_ID = 'R25-F08' as const;
export const R25_F08_ROUTE_BASE =
  '/api/v2/10minuteremail/jmap-imap-edge-bridge' as const;
export const R25_F08_CLOUDEVENT_TYPE =
  'com.aether.r25.jmap_imap_edge_bridge_protocol.v1' as const;

export const ALLOWED_BRIDGE_PROTOCOLS = ['jmap', 'imap', 'dual'] as const;
export type BridgeProtocol = (typeof ALLOWED_BRIDGE_PROTOCOLS)[number];

export const ALLOWED_BRIDGE_STATUSES = [
  'active',
  'draining',
  'suspended',
] as const;
export type BridgeSessionStatus = (typeof ALLOWED_BRIDGE_STATUSES)[number];

export const ALLOWED_BRIDGE_CAPABILITIES = [
  'urn:ietf:params:jmap:core',
  'urn:ietf:params:jmap:mail',
  'urn:ietf:params:jmap:submission',
  'imap4rev2',
  'idle',
  'condstore',
] as const;
export type BridgeCapability = (typeof ALLOWED_BRIDGE_CAPABILITIES)[number];

export const MIN_CPU_QUOTA_MS = 5;
export const MAX_CPU_QUOTA_MS = 500;
export const DEFAULT_CPU_QUOTA_MS = 50;

export const MIN_RAM_QUOTA_MB = 16;
export const MAX_RAM_QUOTA_MB = 512;
export const DEFAULT_RAM_QUOTA_MB = 64;

export interface CreateBridgeSessionInput {
  protocol: BridgeProtocol;
  accountId: string;
  capabilities: BridgeCapability[];
  cpuQuotaMs: number;
  ramQuotaMb: number;
}

export interface UpdateBridgeSessionInput {
  expectedVersion: number;
  status?: BridgeSessionStatus;
  highestModseq?: number;
  cpuQuotaMs?: number;
  ramQuotaMb?: number;
}

export interface BridgeSessionRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  protocol: BridgeProtocol;
  accountId: string;
  capabilities: BridgeCapability[];
  imapUidValidity: number;
  highestModseq: number;
  cpuQuotaMs: number;
  ramQuotaMb: number;
  status: BridgeSessionStatus;
  auditChecksum: string;
  sessionHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export interface BridgeUsageLedgerRecord {
  id: string;
  tenantId: string;
  sessionId: string;
  action: string;
  latencyMs: number;
  createdAt: string;
}

export type BridgeValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const ALLOWED_PROTOCOL_SET = new Set<string>(ALLOWED_BRIDGE_PROTOCOLS);
const ALLOWED_STATUS_SET = new Set<string>(ALLOWED_BRIDGE_STATUSES);
const ALLOWED_CAPABILITY_SET = new Set<string>(ALLOWED_BRIDGE_CAPABILITIES);

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function isIntegerInRange(value: unknown, min: number, max: number): value is number {
  return (
    typeof value === 'number' &&
    Number.isInteger(value) &&
    value >= min &&
    value <= max
  );
}

export function validateCreateBridgeSessionInput(
  input: unknown,
): BridgeValidationResult<CreateBridgeSessionInput> {
  if (!isPlainObject(input)) {
    return {
      ok: false,
      code: 'F08_INVALID_INPUT',
      message: 'Body must be a JSON object.',
    };
  }

  const rawProtocol = typeof input.protocol === 'string' ? input.protocol.trim() : '';
  if (!ALLOWED_PROTOCOL_SET.has(rawProtocol)) {
    return {
      ok: false,
      code: 'F08_INVALID_PROTOCOL',
      message: `protocol must be one of: ${ALLOWED_BRIDGE_PROTOCOLS.join(', ')}.`,
    };
  }

  const accountId =
    typeof input.accountId === 'string' ? input.accountId.trim() : '';
  if (accountId.length === 0 || accountId.length > 128) {
    return {
      ok: false,
      code: 'F08_INVALID_ACCOUNT_ID',
      message: 'accountId must be a non-empty string (1-128 characters).',
    };
  }

  if (!Array.isArray(input.capabilities) || input.capabilities.length === 0) {
    return {
      ok: false,
      code: 'F08_INVALID_CAPABILITIES',
      message: 'capabilities must be a non-empty array of supported JMAP/IMAP URNs.',
    };
  }

  const normalizedCapabilities: BridgeCapability[] = [];
  const seen = new Set<string>();
  for (const item of input.capabilities) {
    if (typeof item !== 'string') {
      return {
        ok: false,
        code: 'F08_INVALID_CAPABILITY',
        message: 'Every capability must be a string.',
      };
    }
    const trimmed = item.trim();
    if (!ALLOWED_CAPABILITY_SET.has(trimmed)) {
      return {
        ok: false,
        code: 'F08_UNSUPPORTED_CAPABILITY',
        message: `Unsupported capability "${trimmed}". Allowed: ${ALLOWED_BRIDGE_CAPABILITIES.join(', ')}.`,
      };
    }
    if (!seen.has(trimmed)) {
      seen.add(trimmed);
      normalizedCapabilities.push(trimmed as BridgeCapability);
    }
  }

  let cpuQuotaMs = DEFAULT_CPU_QUOTA_MS;
  if (input.cpuQuotaMs !== undefined) {
    if (!isIntegerInRange(input.cpuQuotaMs, MIN_CPU_QUOTA_MS, MAX_CPU_QUOTA_MS)) {
      return {
        ok: false,
        code: 'F08_INVALID_CPU_QUOTA',
        message: `cpuQuotaMs must be an integer between ${String(MIN_CPU_QUOTA_MS)} and ${String(MAX_CPU_QUOTA_MS)}.`,
      };
    }
    cpuQuotaMs = input.cpuQuotaMs;
  }

  let ramQuotaMb = DEFAULT_RAM_QUOTA_MB;
  if (input.ramQuotaMb !== undefined) {
    if (!isIntegerInRange(input.ramQuotaMb, MIN_RAM_QUOTA_MB, MAX_RAM_QUOTA_MB)) {
      return {
        ok: false,
        code: 'F08_INVALID_RAM_QUOTA',
        message: `ramQuotaMb must be an integer between ${String(MIN_RAM_QUOTA_MB)} and ${String(MAX_RAM_QUOTA_MB)}.`,
      };
    }
    ramQuotaMb = input.ramQuotaMb;
  }

  return {
    ok: true,
    value: {
      protocol: rawProtocol as BridgeProtocol,
      accountId,
      capabilities: normalizedCapabilities,
      cpuQuotaMs,
      ramQuotaMb,
    },
  };
}

export function validateUpdateBridgeSessionInput(
  input: unknown,
): BridgeValidationResult<UpdateBridgeSessionInput> {
  if (!isPlainObject(input)) {
    return {
      ok: false,
      code: 'F08_INVALID_INPUT',
      message: 'Body must be a JSON object.',
    };
  }

  const expectedVersion = input.expectedVersion;
  if (
    typeof expectedVersion !== 'number' ||
    !Number.isInteger(expectedVersion) ||
    expectedVersion < 1
  ) {
    return {
      ok: false,
      code: 'F08_INVALID_VERSION',
      message: 'expectedVersion must be a positive integer.',
    };
  }

  const result: UpdateBridgeSessionInput = { expectedVersion };

  if (input.status !== undefined) {
    const rawStatus = typeof input.status === 'string' ? input.status.trim() : '';
    if (!ALLOWED_STATUS_SET.has(rawStatus)) {
      return {
        ok: false,
        code: 'F08_INVALID_STATUS',
        message: `status must be one of: ${ALLOWED_BRIDGE_STATUSES.join(', ')}.`,
      };
    }
    result.status = rawStatus as BridgeSessionStatus;
  }

  if (input.highestModseq !== undefined) {
    if (
      typeof input.highestModseq !== 'number' ||
      !Number.isSafeInteger(input.highestModseq) ||
      input.highestModseq < 0
    ) {
      return {
        ok: false,
        code: 'F08_INVALID_HIGHEST_MODSEQ',
        message: 'highestModseq must be a non-negative integer.',
      };
    }
    result.highestModseq = input.highestModseq;
  }

  if (input.cpuQuotaMs !== undefined) {
    if (!isIntegerInRange(input.cpuQuotaMs, MIN_CPU_QUOTA_MS, MAX_CPU_QUOTA_MS)) {
      return {
        ok: false,
        code: 'F08_INVALID_CPU_QUOTA',
        message: `cpuQuotaMs must be an integer between ${String(MIN_CPU_QUOTA_MS)} and ${String(MAX_CPU_QUOTA_MS)}.`,
      };
    }
    result.cpuQuotaMs = input.cpuQuotaMs;
  }

  if (input.ramQuotaMb !== undefined) {
    if (!isIntegerInRange(input.ramQuotaMb, MIN_RAM_QUOTA_MB, MAX_RAM_QUOTA_MB)) {
      return {
        ok: false,
        code: 'F08_INVALID_RAM_QUOTA',
        message: `ramQuotaMb must be an integer between ${String(MIN_RAM_QUOTA_MB)} and ${String(MAX_RAM_QUOTA_MB)}.`,
      };
    }
    result.ramQuotaMb = input.ramQuotaMb;
  }

  return { ok: true, value: result };
}
