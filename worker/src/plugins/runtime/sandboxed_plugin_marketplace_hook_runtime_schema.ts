export type PluginStatus = 'enabled' | 'disabled' | 'quarantined' | 'archived';

export type PluginCapability = 'mail:read' | 'mail:tag' | 'webhook:emit' | 'storage:kv';

export interface SandboxPolicy {
  networkEgress: boolean;
  maxCpuMs: number;
  maxMemoryMb: number;
  allowedCapabilities: PluginCapability[];
}

export interface CreateInstalledPluginInput {
  pluginSlug: string;
  pluginVersion: string;
  hookEvent: string;
  capabilities: PluginCapability[];
  coldStartBudgetMs?: number;
}

export interface UpdateInstalledPluginInput {
  expectedVersion: number;
  status?: PluginStatus;
  capabilities?: PluginCapability[];
}

export interface InstalledPluginRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  pluginSlug: string;
  pluginVersion: string;
  hookEvent: string;
  capabilities: PluginCapability[];
  sandboxPolicy: SandboxPolicy;
  coldStartBudgetMs: number;
  status: PluginStatus;
  auditChecksum: string;
  pluginHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; errors: string[] };

const VALID_STATUSES: readonly PluginStatus[] = ['enabled', 'disabled', 'quarantined', 'archived'];
const VALID_CAPABILITIES: readonly PluginCapability[] = [
  'mail:read',
  'mail:tag',
  'webhook:emit',
  'storage:kv',
];
const PLUGIN_SLUG_REGEX = /^[a-z][a-z0-9-]{1,63}$/;
const SEMVER_REGEX = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const HOOK_EVENT_REGEX = /^[a-z][a-z0-9_.:-]{2,63}$/;

export function evaluateCapabilitySandbox(capabilities: readonly PluginCapability[]): SandboxPolicy {
  const allowedCapabilities: PluginCapability[] = [];
  const seen = new Set<PluginCapability>();
  for (const cap of capabilities) {
    if (VALID_CAPABILITIES.includes(cap) && !seen.has(cap)) {
      seen.add(cap);
      allowedCapabilities.push(cap);
    }
  }

  const networkEgress = allowedCapabilities.includes('webhook:emit');
  const maxCpuMs = Math.min(20, 5 + allowedCapabilities.length * 4);
  const maxMemoryMb = Math.min(64, 16 + allowedCapabilities.length * 8);

  return {
    networkEgress,
    maxCpuMs,
    maxMemoryMb,
    allowedCapabilities,
  };
}

export function validateCreateInstalledPluginInput(
  raw: unknown,
): ValidationResult<CreateInstalledPluginInput> {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return { ok: false, errors: ['Request body must be a JSON object.'] };
  }
  const obj = raw as Record<string, unknown>;
  const errors: string[] = [];

  const pluginSlug = typeof obj.pluginSlug === 'string' ? obj.pluginSlug.trim() : '';
  if (!PLUGIN_SLUG_REGEX.test(pluginSlug)) {
    errors.push('pluginSlug must match /^[a-z][a-z0-9-]{1,63}$/.');
  }

  const pluginVersion = typeof obj.pluginVersion === 'string' ? obj.pluginVersion.trim() : '';
  if (!SEMVER_REGEX.test(pluginVersion)) {
    errors.push('pluginVersion must be a valid semantic version string.');
  }

  const hookEvent = typeof obj.hookEvent === 'string' ? obj.hookEvent.trim() : '';
  if (!HOOK_EVENT_REGEX.test(hookEvent)) {
    errors.push('hookEvent must match /^[a-z][a-z0-9_.:-]{2,63}$/.');
  }

  const capabilities: PluginCapability[] = [];
  if (!Array.isArray(obj.capabilities) || obj.capabilities.length === 0 || obj.capabilities.length > 16) {
    errors.push('capabilities must be a non-empty array of valid plugin capabilities.');
  } else {
    const seen = new Set<PluginCapability>();
    for (const cap of obj.capabilities) {
      if (typeof cap !== 'string' || !VALID_CAPABILITIES.includes(cap as PluginCapability)) {
        errors.push(`Invalid capability: ${String(cap)}.`);
      } else {
        const typedCap = cap as PluginCapability;
        if (!seen.has(typedCap)) {
          seen.add(typedCap);
          capabilities.push(typedCap);
        }
      }
    }
  }

  let coldStartBudgetMs = 50;
  if (obj.coldStartBudgetMs !== undefined) {
    if (
      typeof obj.coldStartBudgetMs !== 'number' ||
      !Number.isInteger(obj.coldStartBudgetMs) ||
      obj.coldStartBudgetMs < 1 ||
      obj.coldStartBudgetMs > 5000
    ) {
      errors.push('coldStartBudgetMs must be an integer between 1 and 5000.');
    } else {
      coldStartBudgetMs = obj.coldStartBudgetMs;
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: {
      pluginSlug,
      pluginVersion,
      hookEvent,
      capabilities,
      coldStartBudgetMs,
    },
  };
}

export function validateUpdateInstalledPluginInput(
  raw: unknown,
): ValidationResult<UpdateInstalledPluginInput> {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return { ok: false, errors: ['Request body must be a JSON object.'] };
  }
  const obj = raw as Record<string, unknown>;
  const errors: string[] = [];

  if (
    typeof obj.expectedVersion !== 'number' ||
    !Number.isInteger(obj.expectedVersion) ||
    obj.expectedVersion < 1
  ) {
    errors.push('expectedVersion must be a positive integer.');
  }

  let status: PluginStatus | undefined;
  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.includes(obj.status as PluginStatus)) {
      errors.push(`status must be one of: ${VALID_STATUSES.join(', ')}.`);
    } else {
      status = obj.status as PluginStatus;
    }
  }

  let capabilities: PluginCapability[] | undefined;
  if (obj.capabilities !== undefined) {
    if (!Array.isArray(obj.capabilities) || obj.capabilities.length === 0 || obj.capabilities.length > 16) {
      errors.push('capabilities must be a non-empty array of valid plugin capabilities.');
    } else {
      capabilities = [];
      const seen = new Set<PluginCapability>();
      for (const cap of obj.capabilities) {
        if (typeof cap !== 'string' || !VALID_CAPABILITIES.includes(cap as PluginCapability)) {
          errors.push(`Invalid capability: ${String(cap)}.`);
        } else {
          const typedCap = cap as PluginCapability;
          if (!seen.has(typedCap)) {
            seen.add(typedCap);
            capabilities.push(typedCap);
          }
        }
      }
    }
  }

  if (status === undefined && capabilities === undefined) {
    errors.push('At least one of status or capabilities must be provided.');
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: {
      expectedVersion: obj.expectedVersion as number,
      ...(status !== undefined ? { status } : {}),
      ...(capabilities !== undefined ? { capabilities } : {}),
    },
  };
}
