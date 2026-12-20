export type WebWorkspaceStatus = 'active' | 'degraded' | 'maintenance' | 'archived';

export type StandaloneWebRoute =
  | '/inbox'
  | '/aliases'
  | '/domains'
  | '/rules'
  | '/deliverability'
  | '/qa-pools';

export interface OnboardingStep {
  key: string;
  completed: boolean;
}

export interface CreateWebWorkspaceInput {
  workspaceSlug: string;
  enabledRoutes: StandaloneWebRoute[];
  commandPaletteEnabled?: boolean;
  wcagAaVerified?: boolean;
}

export interface UpdateWebWorkspaceInput {
  expectedVersion: number;
  status?: WebWorkspaceStatus;
  enabledRoutes?: StandaloneWebRoute[];
  completedStepKeys?: string[];
}

export interface WebWorkspaceRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  workspaceSlug: string;
  enabledRoutes: StandaloneWebRoute[];
  commandPaletteEnabled: boolean;
  wcagAaVerified: boolean;
  onboardingChecklist: OnboardingStep[];
  status: WebWorkspaceStatus;
  auditChecksum: string;
  workspaceHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; errors: string[] };

const VALID_STATUSES: readonly WebWorkspaceStatus[] = [
  'active',
  'degraded',
  'maintenance',
  'archived',
];

const VALID_ROUTES: readonly StandaloneWebRoute[] = [
  '/inbox',
  '/aliases',
  '/domains',
  '/rules',
  '/deliverability',
  '/qa-pools',
];

const DEFAULT_ONBOARDING_STEP_KEYS: readonly string[] = [
  'verify_domain',
  'create_alias',
  'configure_rules',
  'enable_command_palette',
  'review_deliverability',
];

const WORKSPACE_SLUG_REGEX = /^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$/;
const STEP_KEY_REGEX = /^[a-z0-9][a-z0-9_-]{0,63}$/i;

export function buildDefaultOnboardingChecklist(): OnboardingStep[] {
  return DEFAULT_ONBOARDING_STEP_KEYS.map((key) => ({
    key,
    completed: false,
  }));
}

function validateRoutes(rawRoutes: unknown, errors: string[]): StandaloneWebRoute[] {
  if (!Array.isArray(rawRoutes) || rawRoutes.length === 0 || rawRoutes.length > VALID_ROUTES.length) {
    errors.push(`enabledRoutes must be a non-empty array of valid routes (${VALID_ROUTES.join(', ')}).`);
    return [];
  }

  const parsed: StandaloneWebRoute[] = [];
  for (const route of rawRoutes) {
    if (typeof route !== 'string' || !VALID_ROUTES.includes(route as StandaloneWebRoute)) {
      errors.push(`Invalid route: ${String(route)}.`);
    } else {
      parsed.push(route as StandaloneWebRoute);
    }
  }

  return Array.from(new Set(parsed));
}

export function validateCreateWebWorkspaceInput(
  raw: unknown,
): ValidationResult<CreateWebWorkspaceInput> {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return { ok: false, errors: ['Request body must be a JSON object.'] };
  }

  const obj = raw as Record<string, unknown>;
  const errors: string[] = [];

  const workspaceSlug = typeof obj.workspaceSlug === 'string' ? obj.workspaceSlug.trim().toLowerCase() : '';
  if (!WORKSPACE_SLUG_REGEX.test(workspaceSlug)) {
    errors.push('workspaceSlug must be 3-64 lowercase alphanumeric characters or hyphens, starting and ending with an alphanumeric character.');
  }

  const enabledRoutes = validateRoutes(obj.enabledRoutes, errors);

  let commandPaletteEnabled: boolean | undefined;
  if (obj.commandPaletteEnabled !== undefined) {
    if (typeof obj.commandPaletteEnabled !== 'boolean') {
      errors.push('commandPaletteEnabled must be a boolean.');
    } else {
      commandPaletteEnabled = obj.commandPaletteEnabled;
    }
  }

  let wcagAaVerified: boolean | undefined;
  if (obj.wcagAaVerified !== undefined) {
    if (typeof obj.wcagAaVerified !== 'boolean') {
      errors.push('wcagAaVerified must be a boolean.');
    } else {
      wcagAaVerified = obj.wcagAaVerified;
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: {
      workspaceSlug,
      enabledRoutes,
      ...(commandPaletteEnabled !== undefined ? { commandPaletteEnabled } : {}),
      ...(wcagAaVerified !== undefined ? { wcagAaVerified } : {}),
    },
  };
}

export function validateUpdateWebWorkspaceInput(
  raw: unknown,
): ValidationResult<UpdateWebWorkspaceInput> {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return { ok: false, errors: ['Request body must be a JSON object.'] };
  }

  const obj = raw as Record<string, unknown>;
  const errors: string[] = [];

  if (typeof obj.expectedVersion !== 'number' || !Number.isInteger(obj.expectedVersion) || obj.expectedVersion < 1) {
    errors.push('expectedVersion must be a positive integer.');
  }

  let status: WebWorkspaceStatus | undefined;
  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.includes(obj.status as WebWorkspaceStatus)) {
      errors.push(`status must be one of: ${VALID_STATUSES.join(', ')}.`);
    } else {
      status = obj.status as WebWorkspaceStatus;
    }
  }

  let enabledRoutes: StandaloneWebRoute[] | undefined;
  if (obj.enabledRoutes !== undefined) {
    enabledRoutes = validateRoutes(obj.enabledRoutes, errors);
  }

  let completedStepKeys: string[] | undefined;
  if (obj.completedStepKeys !== undefined) {
    if (!Array.isArray(obj.completedStepKeys) || obj.completedStepKeys.length > 50) {
      errors.push('completedStepKeys must be an array of up to 50 step keys.');
    } else {
      const normalizedKeys: string[] = [];
      for (const key of obj.completedStepKeys) {
        if (typeof key !== 'string' || !STEP_KEY_REGEX.test(key.trim())) {
          errors.push(`Invalid onboarding step key: ${String(key)}.`);
        } else {
          normalizedKeys.push(key.trim());
        }
      }
      completedStepKeys = Array.from(new Set(normalizedKeys));
    }
  }

  if (status === undefined && enabledRoutes === undefined && completedStepKeys === undefined) {
    errors.push('At least one mutable field must be provided.');
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: {
      expectedVersion: obj.expectedVersion as number,
      ...(status !== undefined ? { status } : {}),
      ...(enabledRoutes !== undefined ? { enabledRoutes } : {}),
      ...(completedStepKeys !== undefined ? { completedStepKeys } : {}),
    },
  };
}
