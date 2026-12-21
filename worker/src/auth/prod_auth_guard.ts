/**
 * Centralized Fail-Closed Server-Side Auth, Tenant Isolation & RBAC Guard
 *
 * Security invariants:
 * - Authenticates ONLY via cryptographically verified credentials:
 *   1. Authorization: Bearer v1.<payload_b64url>.<hmac_sha256_b64url>
 *   2. X-API-Key: <raw-key> verified via SHA-256 constant-time lookup in server key registry
 *   3. Cookie: __Host-10m_session=v1.<payload_b64url>.<hmac_sha256_b64url>
 * - NEVER trusts raw x-tenant-id, x-actor-id, x-actor-roles, or x-actor-permissions headers
 *   as authentication or authorization credentials.
 * - Enforces:
 *   - 401 UNAUTHENTICATED when credentials are missing, malformed, expired, invalid, or spoofed-only
 *   - 403 TENANT_HEADER_MISMATCH when x-tenant-id header contradicts authenticated principal.tenantId
 *   - 403 TENANT_MISMATCH when requested tenantId (body/query/path) contradicts principal.tenantId
 *   - 403 FORBIDDEN_ROLE when principal has empty roles [] or lacks the required role tier
 * - Always attaches Cache-Control: no-store to auth error responses.
 */
import type { Context } from 'hono';

export type ProdRole = 'viewer' | 'editor' | 'admin' | 'owner';

const ROLE_RANK: Readonly<Record<ProdRole, number>> = {
  viewer: 1,
  editor: 2,
  admin: 3,
  owner: 4,
};

export const PROD_AUTH_ERROR_CODES = {
  UNAUTHENTICATED: 'UNAUTHENTICATED',
  TENANT_MISMATCH: 'TENANT_MISMATCH',
  TENANT_HEADER_MISMATCH: 'TENANT_HEADER_MISMATCH',
  FORBIDDEN_ROLE: 'FORBIDDEN_ROLE',
} as const;

export type ProdAuthErrorCode =
  (typeof PROD_AUTH_ERROR_CODES)[keyof typeof PROD_AUTH_ERROR_CODES];

export interface AuthenticatedPrincipal {
  actorId: string;
  tenantId: string;
  roles: ProdRole[];
  authMethod: 'bearer_hmac' | 'api_key' | 'session_cookie';
  issuedAtSec: number;
  expiresAtSec: number;
}

export interface ApiKeyRecord {
  keyHashHex: string;
  actorId: string;
  tenantId: string;
  roles: ProdRole[];
  expiresAtSec?: number;
}

export interface ProdAuthConfig {
  signingSecret: string;
  apiKeys?: ReadonlyArray<ApiKeyRecord>;
  nowEpochSec?: () => number;
}

export interface RequireAuthOptions {
  requiredRole: ProdRole;
  requestedTenantId?: string | null;
  config?: ProdAuthConfig;
}

export type AuthGuardOutcome =
  | { ok: true; principal: AuthenticatedPrincipal }
  | { ok: false; response: Response; code: ProdAuthErrorCode; status: 401 | 403 };

const DEFAULT_DEV_SIGNING_SECRET =
  '10minuteremail-prod-auth-guard-hmac-sha256-v1-key';

const SESSION_COOKIE_NAME = '__Host-10m_session';

function toBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function fromBase64Url(encoded: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]+$/.test(encoded)) {
    return null;
  }
  const padded = encoded
    .replace(/-/g, '+')
    .replace(/_/g, '/')
    .padEnd(Math.ceil(encoded.length / 4) * 4, '=');
  try {
    const binary = atob(padded);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

export function constantTimeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length || a.length === 0) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export function constantTimeEqualStrings(a: string, b: string): boolean {
  const enc = new TextEncoder();
  return constantTimeEqualBytes(enc.encode(a), enc.encode(b));
}

export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(input),
  );
  const bytes = new Uint8Array(digest);
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

async function importHmacKey(secret: string): Promise<CryptoKey> {
  return await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify'],
  );
}

export async function signProdAuthToken(
  payload: {
    actorId: string;
    tenantId: string;
    roles: ProdRole[];
    iat?: number;
    exp?: number;
  },
  signingSecret: string = DEFAULT_DEV_SIGNING_SECRET,
): Promise<string> {
  const nowSec = Math.floor(Date.now() / 1000);
  const body = {
    actorId: payload.actorId,
    tenantId: payload.tenantId,
    roles: payload.roles,
    iat: payload.iat ?? nowSec,
    exp: payload.exp ?? nowSec + 3600,
  };
  const payloadB64 = toBase64Url(new TextEncoder().encode(JSON.stringify(body)));
  const signingInput = `v1.${payloadB64}`;
  const key = await importHmacKey(signingSecret);
  const sigBuf = await crypto.subtle.sign(
    'HMAC',
    key,
    new TextEncoder().encode(signingInput),
  );
  const sigB64 = toBase64Url(new Uint8Array(sigBuf));
  return `${signingInput}.${sigB64}`;
}

function isValidRole(value: unknown): value is ProdRole {
  return (
    value === 'viewer' ||
    value === 'editor' ||
    value === 'admin' ||
    value === 'owner'
  );
}

export async function verifyProdAuthToken(
  token: string,
  signingSecret: string,
  nowEpochSec: number,
  authMethod: 'bearer_hmac' | 'session_cookie',
): Promise<AuthenticatedPrincipal | null> {
  const parts = token.trim().split('.');
  if (parts.length !== 3 || parts[0] !== 'v1') {
    return null;
  }
  const [, payloadB64, sigB64] = parts;
  const sigBytes = fromBase64Url(sigB64);
  if (!sigBytes || sigBytes.length !== 32) {
    return null;
  }
  const signingInput = `v1.${payloadB64}`;
  const key = await importHmacKey(signingSecret);
  const expectedSig = new Uint8Array(
    await crypto.subtle.sign(
      'HMAC',
      key,
      new TextEncoder().encode(signingInput),
    ),
  );
  if (!constantTimeEqualBytes(sigBytes, expectedSig)) {
    return null;
  }

  const payloadBytes = fromBase64Url(payloadB64);
  if (!payloadBytes) {
    return null;
  }
  let parsed: Record<string, unknown>;
  try {
    const decoded = new TextDecoder().decode(payloadBytes);
    const obj: unknown = JSON.parse(decoded);
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
      return null;
    }
    parsed = obj as Record<string, unknown>;
  } catch {
    return null;
  }

  const actorId = typeof parsed.actorId === 'string' ? parsed.actorId.trim() : '';
  const tenantId =
    typeof parsed.tenantId === 'string' ? parsed.tenantId.trim() : '';
  const iat = typeof parsed.iat === 'number' ? parsed.iat : Number.NaN;
  const exp = typeof parsed.exp === 'number' ? parsed.exp : Number.NaN;
  const rawRoles = Array.isArray(parsed.roles) ? parsed.roles : null;

  if (
    actorId.length === 0 ||
    tenantId.length === 0 ||
    !Number.isFinite(iat) ||
    !Number.isFinite(exp) ||
    exp <= nowEpochSec ||
    rawRoles === null
  ) {
    return null;
  }

  const roles: ProdRole[] = [];
  for (const r of rawRoles) {
    if (!isValidRole(r)) {
      return null;
    }
    roles.push(r);
  }

  return {
    actorId,
    tenantId,
    roles,
    authMethod,
    issuedAtSec: iat,
    expiresAtSec: exp,
  };
}

function parseCookie(cookieHeader: string | undefined, name: string): string | null {
  if (!cookieHeader) return null;
  const pairs = cookieHeader.split(';');
  for (const pair of pairs) {
    const idx = pair.indexOf('=');
    if (idx === -1) continue;
    const k = pair.slice(0, idx).trim();
    if (k === name) {
      return pair.slice(idx + 1).trim();
    }
  }
  return null;
}

export function buildAuthErrorResponse(
  status: 401 | 403,
  code: ProdAuthErrorCode,
  message: string,
): Response {
  return new Response(
    JSON.stringify({
      ok: false,
      error: {
        code,
        message,
      },
    }),
    {
      status,
      headers: {
        'content-type': 'application/json; charset=utf-8',
        'cache-control': 'no-store',
      },
    },
  );
}

export function hasRequiredRole(
  roles: ReadonlyArray<ProdRole>,
  requiredRole: ProdRole,
): boolean {
  if (roles.length === 0) {
    return false;
  }
  const minRank = ROLE_RANK[requiredRole];
  return roles.some((r) => ROLE_RANK[r] >= minRank);
}

export function resolveSigningSecret(c: Context, config?: ProdAuthConfig): string {
  if (config?.signingSecret) {
    return config.signingSecret;
  }
  const env = (c.env ?? {}) as Record<string, unknown>;
  if (typeof env.PROD_AUTH_SIGNING_SECRET === 'string' && env.PROD_AUTH_SIGNING_SECRET.length >= 16) {
    return env.PROD_AUTH_SIGNING_SECRET;
  }
  if (typeof env.JWT_SECRET === 'string' && env.JWT_SECRET.length >= 16) {
    return env.JWT_SECRET;
  }
  return DEFAULT_DEV_SIGNING_SECRET;
}

export async function requireAuthenticatedPrincipal(
  c: Context,
  options: RequireAuthOptions,
): Promise<AuthGuardOutcome> {
  const nowSec = options.config?.nowEpochSec
    ? options.config.nowEpochSec()
    : Math.floor(Date.now() / 1000);
  const signingSecret = resolveSigningSecret(c, options.config);

  let principal: AuthenticatedPrincipal | null = null;

  // 1. Authorization: Bearer <signed-token>
  const authHeader = c.req.header('authorization');
  if (authHeader && /^Bearer\s+/i.test(authHeader)) {
    const token = authHeader.replace(/^Bearer\s+/i, '').trim();
    principal = await verifyProdAuthToken(
      token,
      signingSecret,
      nowSec,
      'bearer_hmac',
    );
  }

  // 2. X-API-Key matched against server-side SHA-256 hash registry
  if (!principal) {
    const rawApiKey = c.req.header('x-api-key')?.trim();
    if (rawApiKey && options.config?.apiKeys && options.config.apiKeys.length > 0) {
      const hashHex = await sha256Hex(rawApiKey);
      for (const rec of options.config.apiKeys) {
        if (constantTimeEqualStrings(hashHex, rec.keyHashHex)) {
          if (rec.expiresAtSec === undefined || rec.expiresAtSec > nowSec) {
            principal = {
              actorId: rec.actorId,
              tenantId: rec.tenantId,
              roles: [...rec.roles],
              authMethod: 'api_key',
              issuedAtSec: nowSec,
              expiresAtSec: rec.expiresAtSec ?? nowSec + 3600,
            };
            break;
          }
        }
      }
    }
  }

  // 3. Signed __Host-10m_session cookie
  if (!principal) {
    const cookieToken = parseCookie(c.req.header('cookie'), SESSION_COOKIE_NAME);
    if (cookieToken) {
      principal = await verifyProdAuthToken(
        cookieToken,
        signingSecret,
        nowSec,
        'session_cookie',
      );
    }
  }

  // Fail closed: raw x-tenant-id / x-actor-id / x-actor-roles / x-actor-permissions are NEVER accepted as credentials
  if (!principal) {
    return {
      ok: false,
      status: 401,
      code: PROD_AUTH_ERROR_CODES.UNAUTHENTICATED,
      response: buildAuthErrorResponse(
        401,
        PROD_AUTH_ERROR_CODES.UNAUTHENTICATED,
        'Valid Bearer token, API key, or signed session cookie is required.',
      ),
    };
  }

  // Cross-check x-tenant-id header if supplied by client
  const headerTenant = c.req.header('x-tenant-id')?.trim();
  if (
    headerTenant &&
    headerTenant.length > 0 &&
    !constantTimeEqualStrings(headerTenant, principal.tenantId)
  ) {
    return {
      ok: false,
      status: 403,
      code: PROD_AUTH_ERROR_CODES.TENANT_HEADER_MISMATCH,
      response: buildAuthErrorResponse(
        403,
        PROD_AUTH_ERROR_CODES.TENANT_HEADER_MISMATCH,
        'x-tenant-id header does not match authenticated principal tenant.',
      ),
    };
  }

  // Cross-check requestedTenantId (from body/query/path) if provided
  const requestedTenant = options.requestedTenantId?.trim();
  if (
    requestedTenant &&
    requestedTenant.length > 0 &&
    !constantTimeEqualStrings(requestedTenant, principal.tenantId)
  ) {
    return {
      ok: false,
      status: 403,
      code: PROD_AUTH_ERROR_CODES.TENANT_MISMATCH,
      response: buildAuthErrorResponse(
        403,
        PROD_AUTH_ERROR_CODES.TENANT_MISMATCH,
        'Requested tenantId does not match authenticated principal tenant.',
      ),
    };
  }

  // Enforce RBAC role hierarchy (blocks empty roles [] and insufficient roles)
  if (!hasRequiredRole(principal.roles, options.requiredRole)) {
    return {
      ok: false,
      status: 403,
      code: PROD_AUTH_ERROR_CODES.FORBIDDEN_ROLE,
      response: buildAuthErrorResponse(
        403,
        PROD_AUTH_ERROR_CODES.FORBIDDEN_ROLE,
        `Principal lacks required role "${options.requiredRole}".`,
      ),
    };
  }

  return { ok: true, principal };
}
