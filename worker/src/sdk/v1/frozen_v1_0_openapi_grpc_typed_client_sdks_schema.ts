export type SdkTarget = 'typescript' | 'python' | 'go' | 'rust' | 'grpc-proto';

export type GrantStatus = 'active' | 'rotated' | 'revoked';

export interface CreateApiKeyGrantInput {
  grantName: string;
  sdkTarget: SdkTarget;
  contractVersion?: string;
  scopes: string[];
  expiresAt?: string;
}

export interface UpdateApiKeyGrantInput {
  expectedVersion: number;
  status?: GrantStatus;
  scopes?: string[];
  expiresAt?: string | null;
}

export interface ApiKeyGrantRecord {
  id: string;
  tenantId: string;
  idempotencyKey: string | null;
  grantName: string;
  sdkTarget: SdkTarget;
  contractVersion: string;
  scopes: string[];
  keyPrefix: string;
  keyHashSha256: string;
  generatedArtifactSha256: string;
  status: GrantStatus;
  expiresAt: string | null;
  auditChecksum: string;
  grantHmac: string;
  version: number;
  createdAt: string;
  updatedAt: string;
  deletedAt: string | null;
}

export type ValidationResult<T> =
  | { ok: true; value: T }
  | { ok: false; errors: string[] };

export interface SdkEndpointSpec {
  operationId: string;
  method: 'GET' | 'POST' | 'PATCH' | 'DELETE' | 'RPC';
  path: string;
  requiredScope: string;
}

export interface TypedSdkManifest {
  contractVersion: string;
  sdkTarget: SdkTarget;
  packageName: string;
  protocol: 'openapi-3.1' | 'grpc-proto3';
  frozen: true;
  scopes: string[];
  endpoints: SdkEndpointSpec[];
  clientStub: string;
}

const VALID_SDK_TARGETS: ReadonlySet<string> = new Set<SdkTarget>([
  'typescript',
  'python',
  'go',
  'rust',
  'grpc-proto',
]);

const VALID_GRANT_STATUSES: ReadonlySet<string> = new Set<GrantStatus>([
  'active',
  'rotated',
  'revoked',
]);

const GRANT_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:@/ -]{2,119}$/;
const FROZEN_CONTRACT_PATTERN = /^v1\.0(?:\.[0-9]+)?$/;
const SCOPE_PATTERN = /^[a-z][a-z0-9_-]{1,31}:[a-z][a-z0-9_*-]{1,31}$/;
const ISO_TIMESTAMP_PATTERN =
  /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$/;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isValidIsoTimestamp(value: string): boolean {
  if (!ISO_TIMESTAMP_PATTERN.test(value)) {
    return false;
  }
  return !Number.isNaN(Date.parse(value));
}

function validateScopes(rawScopes: unknown, errors: string[]): string[] {
  if (!Array.isArray(rawScopes) || rawScopes.length === 0) {
    errors.push('scopes must be a non-empty array of scope strings');
    return [];
  }
  if (rawScopes.length > 32) {
    errors.push('scopes cannot exceed 32 entries');
    return [];
  }

  const normalized = new Set<string>();
  for (let i = 0; i < rawScopes.length; i += 1) {
    const item = rawScopes[i];
    if (typeof item !== 'string') {
      errors.push(`scopes[${i}] must be a string`);
      continue;
    }
    const trimmed = item.trim();
    if (!SCOPE_PATTERN.test(trimmed)) {
      errors.push(`scopes[${i}] must match resource:action format`);
      continue;
    }
    normalized.add(trimmed);
  }

  return Array.from(normalized).sort();
}

export function isSdkTarget(value: unknown): value is SdkTarget {
  return typeof value === 'string' && VALID_SDK_TARGETS.has(value);
}

export function isGrantStatus(value: unknown): value is GrantStatus {
  return typeof value === 'string' && VALID_GRANT_STATUSES.has(value);
}

export function validateCreateApiKeyGrantInput(
  raw: unknown,
): ValidationResult<CreateApiKeyGrantInput> {
  if (!isPlainRecord(raw)) {
    return { ok: false, errors: ['payload must be a JSON object'] };
  }

  const errors: string[] = [];

  let grantName = '';
  if (typeof raw.grantName !== 'string') {
    errors.push('grantName is required and must be a string');
  } else {
    grantName = raw.grantName.trim();
    if (!GRANT_NAME_PATTERN.test(grantName)) {
      errors.push(
        'grantName must be 3-120 printable ASCII characters starting with an alphanumeric character',
      );
    }
  }

  let sdkTarget: SdkTarget = 'typescript';
  if (!isSdkTarget(raw.sdkTarget)) {
    errors.push(
      'sdkTarget must be one of: typescript, python, go, rust, grpc-proto',
    );
  } else {
    sdkTarget = raw.sdkTarget;
  }

  let contractVersion = 'v1.0';
  if (raw.contractVersion !== undefined) {
    if (typeof raw.contractVersion !== 'string') {
      errors.push('contractVersion must be a string');
    } else {
      contractVersion = raw.contractVersion.trim();
      if (!FROZEN_CONTRACT_PATTERN.test(contractVersion)) {
        errors.push('contractVersion must match frozen v1.0 contract (e.g. v1.0)');
      }
    }
  }

  const scopes = validateScopes(raw.scopes, errors);

  let expiresAt: string | undefined;
  if (raw.expiresAt !== undefined && raw.expiresAt !== null) {
    if (typeof raw.expiresAt !== 'string' || !isValidIsoTimestamp(raw.expiresAt.trim())) {
      errors.push('expiresAt must be a valid ISO-8601 timestamp');
    } else {
      expiresAt = raw.expiresAt.trim();
    }
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  const value: CreateApiKeyGrantInput = {
    grantName,
    sdkTarget,
    contractVersion,
    scopes,
  };
  if (expiresAt !== undefined) {
    value.expiresAt = expiresAt;
  }

  return { ok: true, value };
}

export function validateUpdateApiKeyGrantInput(
  raw: unknown,
): ValidationResult<UpdateApiKeyGrantInput> {
  if (!isPlainRecord(raw)) {
    return { ok: false, errors: ['payload must be a JSON object'] };
  }

  const errors: string[] = [];

  let expectedVersion = 0;
  if (
    typeof raw.expectedVersion !== 'number' ||
    !Number.isInteger(raw.expectedVersion) ||
    raw.expectedVersion < 1
  ) {
    errors.push('expectedVersion is required and must be a positive integer');
  } else {
    expectedVersion = raw.expectedVersion;
  }

  let status: GrantStatus | undefined;
  if (raw.status !== undefined) {
    if (!isGrantStatus(raw.status)) {
      errors.push('status must be one of: active, rotated, revoked');
    } else {
      status = raw.status;
    }
  }

  let scopes: string[] | undefined;
  if (raw.scopes !== undefined) {
    scopes = validateScopes(raw.scopes, errors);
  }

  let expiresAt: string | null | undefined;
  if (raw.expiresAt !== undefined) {
    if (raw.expiresAt === null) {
      expiresAt = null;
    } else if (
      typeof raw.expiresAt !== 'string' ||
      !isValidIsoTimestamp(raw.expiresAt.trim())
    ) {
      errors.push('expiresAt must be a valid ISO-8601 timestamp or null');
    } else {
      expiresAt = raw.expiresAt.trim();
    }
  }

  if (status === undefined && scopes === undefined && expiresAt === undefined) {
    errors.push('at least one of status, scopes, or expiresAt must be provided');
  }

  if (errors.length > 0) {
    return { ok: false, errors };
  }

  const value: UpdateApiKeyGrantInput = { expectedVersion };
  if (status !== undefined) {
    value.status = status;
  }
  if (scopes !== undefined) {
    value.scopes = scopes;
  }
  if (expiresAt !== undefined) {
    value.expiresAt = expiresAt;
  }

  return { ok: true, value };
}

function buildEndpointsForScopes(
  target: SdkTarget,
  contractVersion: string,
  canonicalScopes: readonly string[],
): SdkEndpointSpec[] {
  const isGrpc = target === 'grpc-proto';
  const versionPrefix = `/api/${contractVersion}`;
  const endpoints: SdkEndpointSpec[] = [];

  for (const scope of canonicalScopes) {
    const [resource, action] = scope.split(':');
    const safeResource = resource ?? 'core';
    const safeAction = action ?? 'read';
    const pascalResource =
      safeResource.charAt(0).toUpperCase() + safeResource.slice(1);
    const pascalAction =
      safeAction.replace('*', 'All').charAt(0).toUpperCase() +
      safeAction.replace('*', 'All').slice(1);

    if (isGrpc) {
      endpoints.push({
        operationId: `${pascalAction}${pascalResource}`,
        method: 'RPC',
        path: `/tenminuteremail.${contractVersion.replace(/\./g, '_')}.SdkService/${pascalAction}${pascalResource}`,
        requiredScope: scope,
      });
      continue;
    }

    const method: SdkEndpointSpec['method'] =
      safeAction === 'write' || safeAction === 'create'
        ? 'POST'
        : safeAction === 'update' || safeAction === 'rotate'
          ? 'PATCH'
          : safeAction === 'delete' || safeAction === 'revoke'
            ? 'DELETE'
            : 'GET';

    endpoints.push({
      operationId: `${safeAction}_${safeResource}`,
      method,
      path: `${versionPrefix}/${safeResource}`,
      requiredScope: scope,
    });
  }

  return endpoints;
}

function buildClientStub(
  target: SdkTarget,
  contractVersion: string,
  endpoints: readonly SdkEndpointSpec[],
): string {
  if (target === 'grpc-proto') {
    const protoPkg = `tenminuteremail.${contractVersion.replace(/\./g, '_')}`;
    const rpcs = endpoints
      .map(
        (ep) =>
          `  rpc ${ep.operationId} (${ep.operationId}Request) returns (${ep.operationId}Response);`,
      )
      .join('\n');
    return [
      'syntax = "proto3";',
      `package ${protoPkg};`,
      'service SdkService {',
      rpcs,
      '}',
    ].join('\n');
  }

  if (target === 'typescript') {
    const methods = endpoints
      .map(
        (ep) =>
          `  ${ep.operationId}(payload?: Record<string, unknown>): Promise<Response>; // ${ep.method} ${ep.path}`,
      )
      .join('\n');
    return [
      `// Frozen OpenAPI ${contractVersion} TypeScript SDK`,
      'export interface TenMinuteRemailV1Client {',
      methods,
      '}',
    ].join('\n');
  }

  if (target === 'python') {
    const methods = endpoints
      .map(
        (ep) =>
          `    def ${ep.operationId}(self, payload: dict | None = None) -> dict: ... # ${ep.method} ${ep.path}`,
      )
      .join('\n');
    return [
      `# Frozen OpenAPI ${contractVersion} Python SDK`,
      'class TenMinuteRemailV1Client:',
      methods,
    ].join('\n');
  }

  if (target === 'go') {
    const methods = endpoints
      .map(
        (ep) =>
          `\t${ep.operationId}(ctx context.Context, body map[string]any) error // ${ep.method} ${ep.path}`,
      )
      .join('\n');
    return [
      `// Frozen OpenAPI ${contractVersion} Go SDK`,
      'package remailv1',
      'type Client interface {',
      methods,
      '}',
    ].join('\n');
  }

  const rustMethods = endpoints
    .map(
      (ep) =>
        `    fn ${ep.operationId}(&self) -> Result<(), SdkError>; // ${ep.method} ${ep.path}`,
    )
    .join('\n');
  return [
    `// Frozen OpenAPI ${contractVersion} Rust SDK`,
    'pub trait TenMinuteRemailV1Client {',
    rustMethods,
    '}',
  ].join('\n');
}

function getPackageName(target: SdkTarget, contractVersion: string): string {
  const cleanVersion = contractVersion.replace(/[^a-zA-Z0-9]/g, '_');
  switch (target) {
    case 'typescript':
      return `@tenminuteremail/sdk-${contractVersion}`;
    case 'python':
      return `tenminuteremail_sdk_${cleanVersion}`;
    case 'go':
      return `github.com/tenminuteremail/sdk-go/${contractVersion}`;
    case 'rust':
      return `tenminuteremail-sdk-${contractVersion.replace(/\./g, '-')}`;
    case 'grpc-proto':
      return `tenminuteremail.${cleanVersion}`;
  }
}

export function synthesizeTypedSdkManifest(
  target: SdkTarget,
  contractVersion: string,
  scopes: readonly string[],
): TypedSdkManifest {
  const canonicalScopes = Array.from(
    new Set(scopes.map((scope) => scope.trim()).filter((scope) => scope.length > 0)),
  ).sort();
  const normalizedVersion = contractVersion.trim() || 'v1.0';
  const endpoints = buildEndpointsForScopes(
    target,
    normalizedVersion,
    canonicalScopes,
  );

  return {
    contractVersion: normalizedVersion,
    sdkTarget: target,
    packageName: getPackageName(target, normalizedVersion),
    protocol: target === 'grpc-proto' ? 'grpc-proto3' : 'openapi-3.1',
    frozen: true,
    scopes: canonicalScopes,
    endpoints,
    clientStub: buildClientStub(target, normalizedVersion, endpoints),
  };
}
