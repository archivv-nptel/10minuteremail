export type DesktopOsPlatform = 'macos' | 'windows' | 'linux';
export type KeychainBackend = 'apple_keychain' | 'windows_credential_manager' | 'libsecret';
export type DesktopClientStatus = 'paired' | 'offline_airgapped' | 'revoked' | 'archived';

export interface CreateDesktopClientInput {
  osPlatform: DesktopOsPlatform;
  appVersion: string;
  globalHotkey?: string;
  airgappedMode?: boolean;
  localDeltaCursor?: number;
}

export interface UpdateDesktopClientInput {
  expectedVersion: number;
  status?: DesktopClientStatus;
  localDeltaCursor?: number;
  airgappedMode?: boolean;
}

export interface DesktopClientRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  osPlatform: DesktopOsPlatform;
  appVersion: string;
  keychainBackend: KeychainBackend;
  globalHotkey: string;
  airgappedMode: boolean;
  localDeltaCursor: number;
  status: DesktopClientStatus;
  auditChecksum: string;
  clientHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; errors: string[] };

const VALID_OS_PLATFORMS: readonly DesktopOsPlatform[] = ['macos', 'windows', 'linux'];
const VALID_STATUSES: readonly DesktopClientStatus[] = ['paired', 'offline_airgapped', 'revoked', 'archived'];
const SEMVER_REGEX = /^\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?$/;
const HOTKEY_REGEX = /^[A-Za-z0-9][A-Za-z0-9+ _-]{0,63}$/;

const KEYCHAIN_BY_OS: Readonly<Record<DesktopOsPlatform, KeychainBackend>> = {
  macos: 'apple_keychain',
  windows: 'windows_credential_manager',
  linux: 'libsecret',
};

export function resolveKeychainBackend(osPlatform: DesktopOsPlatform): KeychainBackend {
  return KEYCHAIN_BY_OS[osPlatform];
}

export function validateCreateDesktopClientInput(
  raw: unknown,
): ValidationResult<CreateDesktopClientInput> {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return { ok: false, errors: ['Request body must be a JSON object.'] };
  }
  const obj = raw as Record<string, unknown>;
  const errors: string[] = [];

  if (typeof obj.osPlatform !== 'string' || !VALID_OS_PLATFORMS.includes(obj.osPlatform as DesktopOsPlatform)) {
    errors.push(`osPlatform must be one of: ${VALID_OS_PLATFORMS.join(', ')}.`);
  }

  const appVersion = typeof obj.appVersion === 'string' ? obj.appVersion.trim() : '';
  if (!SEMVER_REGEX.test(appVersion)) {
    errors.push('appVersion must be a valid semver string (e.g. 1.0.0).');
  }

  let globalHotkey: string | undefined;
  if (obj.globalHotkey !== undefined) {
    const candidate = typeof obj.globalHotkey === 'string' ? obj.globalHotkey.trim() : '';
    if (!HOTKEY_REGEX.test(candidate)) {
      errors.push('globalHotkey must be a valid hotkey string up to 64 characters.');
    } else {
      globalHotkey = candidate;
    }
  }

  let airgappedMode: boolean | undefined;
  if (obj.airgappedMode !== undefined) {
    if (typeof obj.airgappedMode !== 'boolean') {
      errors.push('airgappedMode must be a boolean.');
    } else {
      airgappedMode = obj.airgappedMode;
    }
  }

  let localDeltaCursor: number | undefined;
  if (obj.localDeltaCursor !== undefined) {
    if (
      typeof obj.localDeltaCursor !== 'number' ||
      !Number.isSafeInteger(obj.localDeltaCursor) ||
      obj.localDeltaCursor < 0
    ) {
      errors.push('localDeltaCursor must be a non-negative integer.');
    } else {
      localDeltaCursor = obj.localDeltaCursor;
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  return {
    ok: true,
    value: {
      osPlatform: obj.osPlatform as DesktopOsPlatform,
      appVersion,
      ...(globalHotkey !== undefined ? { globalHotkey } : {}),
      ...(airgappedMode !== undefined ? { airgappedMode } : {}),
      ...(localDeltaCursor !== undefined ? { localDeltaCursor } : {}),
    },
  };
}

export function validateUpdateDesktopClientInput(
  raw: unknown,
): ValidationResult<UpdateDesktopClientInput> {
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return { ok: false, errors: ['Request body must be a JSON object.'] };
  }
  const obj = raw as Record<string, unknown>;
  const errors: string[] = [];

  if (
    typeof obj.expectedVersion !== 'number' ||
    !Number.isSafeInteger(obj.expectedVersion) ||
    obj.expectedVersion < 1
  ) {
    errors.push('expectedVersion must be a positive integer.');
  }

  let status: DesktopClientStatus | undefined;
  if (obj.status !== undefined) {
    if (typeof obj.status !== 'string' || !VALID_STATUSES.includes(obj.status as DesktopClientStatus)) {
      errors.push(`status must be one of: ${VALID_STATUSES.join(', ')}.`);
    } else {
      status = obj.status as DesktopClientStatus;
    }
  }

  let localDeltaCursor: number | undefined;
  if (obj.localDeltaCursor !== undefined) {
    if (
      typeof obj.localDeltaCursor !== 'number' ||
      !Number.isSafeInteger(obj.localDeltaCursor) ||
      obj.localDeltaCursor < 0
    ) {
      errors.push('localDeltaCursor must be a non-negative integer.');
    } else {
      localDeltaCursor = obj.localDeltaCursor;
    }
  }

  let airgappedMode: boolean | undefined;
  if (obj.airgappedMode !== undefined) {
    if (typeof obj.airgappedMode !== 'boolean') {
      errors.push('airgappedMode must be a boolean.');
    } else {
      airgappedMode = obj.airgappedMode;
    }
  }

  if (status === undefined && localDeltaCursor === undefined && airgappedMode === undefined) {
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
      ...(localDeltaCursor !== undefined ? { localDeltaCursor } : {}),
      ...(airgappedMode !== undefined ? { airgappedMode } : {}),
    },
  };
}
