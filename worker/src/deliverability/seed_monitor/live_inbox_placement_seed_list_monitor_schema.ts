export type SeedMailboxProvider = 'gmail' | 'o365' | 'yahoo';

export type PlacementBucket = 'inbox' | 'promotions' | 'spam' | 'missing';

export type SeedMonitorStatus = 'pending' | 'completed' | 'rotated';

export interface SeedMonitorRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string;
  campaignName: string;
  senderDomain: string;
  seedPoolId: string;
  gmailPlacement: PlacementBucket;
  o365Placement: PlacementBucket;
  yahooPlacement: PlacementBucket;
  inboxRatePct: number;
  seedRotated: boolean;
  status: SeedMonitorStatus;
  version: number;
  auditChecksum: string;
  createdAt: string;
  updatedAt: string;
}

export interface CreateSeedMonitorInput {
  idempotencyKey: string;
  campaignName: string;
  senderDomain: string;
  seedPoolId: string;
  seedBurned: boolean;
}

export interface UpdateSeedMonitorInput {
  gmailPlacement?: PlacementBucket;
  o365Placement?: PlacementBucket;
  yahooPlacement?: PlacementBucket;
  rotateSeedPool?: boolean;
  status?: SeedMonitorStatus;
  expectedVersion: number;
}

export interface SeedMonitorUsageSummary {
  tenantId: string;
  totalProbesRun: number;
  totalSeedRotations: number;
  updatedAt: string | null;
}

export type ValidationOutcome<T> =
  | { ok: true; value: T }
  | { ok: false; code: string; message: string };

const VALID_PLACEMENTS = new Set<PlacementBucket>(['inbox', 'promotions', 'spam', 'missing']);
const VALID_STATUSES = new Set<SeedMonitorStatus>(['pending', 'completed', 'rotated']);
const DOMAIN_RE = /^(?=.{1,253}$)(?!-)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;

export function validateCreateSeedMonitorInput(
  input: unknown,
): ValidationOutcome<CreateSeedMonitorInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;

  const idempotencyKey = typeof obj.idempotencyKey === 'string' ? obj.idempotencyKey.trim() : '';
  if (idempotencyKey.length < 4 || idempotencyKey.length > 128) {
    return {
      ok: false,
      code: 'INVALID_IDEMPOTENCY_KEY',
      message: 'idempotencyKey must be 4-128 characters.',
    };
  }

  const campaignName = typeof obj.campaignName === 'string' ? obj.campaignName.trim() : '';
  if (campaignName.length < 2 || campaignName.length > 128) {
    return {
      ok: false,
      code: 'INVALID_CAMPAIGN_NAME',
      message: 'campaignName must be 2-128 characters.',
    };
  }

  const senderDomain = typeof obj.senderDomain === 'string' ? obj.senderDomain.trim().toLowerCase() : '';
  if (!DOMAIN_RE.test(senderDomain)) {
    return {
      ok: false,
      code: 'INVALID_SENDER_DOMAIN',
      message: 'senderDomain must be a valid domain name.',
    };
  }

  let seedPoolId = 'pool-alpha';
  if (obj.seedPoolId !== undefined) {
    if (typeof obj.seedPoolId !== 'string' || obj.seedPoolId.trim().length < 2 || obj.seedPoolId.trim().length > 64) {
      return {
        ok: false,
        code: 'INVALID_SEED_POOL_ID',
        message: 'seedPoolId must be 2-64 characters.',
      };
    }
    seedPoolId = obj.seedPoolId.trim();
  }

  let seedBurned = false;
  if (obj.seedBurned !== undefined) {
    if (typeof obj.seedBurned !== 'boolean') {
      return {
        ok: false,
        code: 'INVALID_SEED_BURNED',
        message: 'seedBurned must be a boolean.',
      };
    }
    seedBurned = obj.seedBurned;
  }

  return {
    ok: true,
    value: {
      idempotencyKey,
      campaignName,
      senderDomain,
      seedPoolId,
      seedBurned,
    },
  };
}

export function validateUpdateSeedMonitorInput(
  input: unknown,
): ValidationOutcome<UpdateSeedMonitorInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, code: 'INVALID_INPUT', message: 'Request body must be a JSON object.' };
  }
  const obj = input as Record<string, unknown>;

  const expectedVersion = obj.expectedVersion;
  if (typeof expectedVersion !== 'number' || !Number.isInteger(expectedVersion) || expectedVersion < 1) {
    return {
      ok: false,
      code: 'INVALID_VERSION',
      message: 'expectedVersion must be a positive integer.',
    };
  }

  const out: UpdateSeedMonitorInput = { expectedVersion };

  if (obj.gmailPlacement !== undefined) {
    if (
      typeof obj.gmailPlacement !== 'string' ||
      !VALID_PLACEMENTS.has(obj.gmailPlacement as PlacementBucket)
    ) {
      return {
        ok: false,
        code: 'INVALID_PLACEMENT',
        message: 'gmailPlacement must be inbox, promotions, spam, or missing.',
      };
    }
    out.gmailPlacement = obj.gmailPlacement as PlacementBucket;
  }

  if (obj.o365Placement !== undefined) {
    if (
      typeof obj.o365Placement !== 'string' ||
      !VALID_PLACEMENTS.has(obj.o365Placement as PlacementBucket)
    ) {
      return {
        ok: false,
        code: 'INVALID_PLACEMENT',
        message: 'o365Placement must be inbox, promotions, spam, or missing.',
      };
    }
    out.o365Placement = obj.o365Placement as PlacementBucket;
  }

  if (obj.yahooPlacement !== undefined) {
    if (
      typeof obj.yahooPlacement !== 'string' ||
      !VALID_PLACEMENTS.has(obj.yahooPlacement as PlacementBucket)
    ) {
      return {
        ok: false,
        code: 'INVALID_PLACEMENT',
        message: 'yahooPlacement must be inbox, promotions, spam, or missing.',
      };
    }
    out.yahooPlacement = obj.yahooPlacement as PlacementBucket;
  }

  if (obj.rotateSeedPool !== undefined) {
    if (typeof obj.rotateSeedPool !== 'boolean') {
      return {
        ok: false,
        code: 'INVALID_ROTATE_FLAG',
        message: 'rotateSeedPool must be a boolean.',
      };
    }
    out.rotateSeedPool = obj.rotateSeedPool;
  }

  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.has(obj.status as SeedMonitorStatus)) {
      return {
        ok: false,
        code: 'INVALID_STATUS',
        message: 'status must be pending, completed, or rotated.',
      };
    }
    out.status = obj.status as SeedMonitorStatus;
  }

  return { ok: true, value: out };
}
