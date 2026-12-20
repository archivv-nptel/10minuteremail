/**
 * Live Production Auth Resolver for Cloudflare Workers (`worker_prod_auth.ts`).
 *
 * Strictly fail-closed Layer 3 server-side authentication:
 *  1. `Authorization: ApiKey <raw>` or `x-api-key: <raw>` -> real SHA-256 hex digest
 *     queried against D1 `prod_api_keys.lookup_hash_sha256` (rejects revoked/expired).
 *  2. `Authorization: Bearer <jwt>` -> real WebCrypto HS256 JWT signature verification
 *     against validated `env.JWT_SECRET` (supports both Worker user JWTs and prod tenant JWTs).
 *  3. NEVER trusts spoofable headers (`x-tenant-id`, `x-actor-id`, `x-actor-roles`,
 *     `x-actor-permissions`) as identity or authorization sources.
 */

import { type AuthenticatedPrincipal, type ProdRole } from './prod_auth_guard.ts';

export interface WorkerProdAuthEnv {
  DB?: D1Database;
  JWT_SECRET?: string;
}

export interface WorkerAuthFailure {
  status: 401 | 403;
  code: string;
  message: string;
}

const VALID_ROLES = new Set<ProdRole>(['viewer', 'editor', 'admin', 'owner']);

function toBase64Url(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function fromBase64Url(input: string): Uint8Array | null {
  try {
    const normalized = input.replace(/-/g, '+').replace(/_/g, '/');
    const pad = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
    const bin = atob(normalized + pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

function constantTimeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export async function hashApiKeySha256(rawKey: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(rawKey));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function importHs256Key(secret: string): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify'],
  );
}

export async function signWorkerJwt(
  payload: {
    sub: string;
    tenantId: string;
    roles: string[];
    exp?: number;
  },
  secret: string,
): Promise<string> {
  const headerB64 = toBase64Url(
    new TextEncoder().encode(JSON.stringify({ alg: 'HS256', typ: 'JWT' })),
  );
  const nowSec = Math.floor(Date.now() / 1000);
  const body = {
    sub: payload.sub,
    tenant_id: payload.tenantId,
    roles: payload.roles,
    iat: nowSec,
    exp: payload.exp ?? nowSec + 3600,
  };
  const payloadB64 = toBase64Url(new TextEncoder().encode(JSON.stringify(body)));
  const signingInput = `${headerB64}.${payloadB64}`;
  const key = await importHs256Key(secret);
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(signingInput));
  return `${signingInput}.${toBase64Url(new Uint8Array(sig))}`;
}

function normalizeRoles(rawRoles: unknown): ProdRole[] {
  if (!Array.isArray(rawRoles)) return [];
  const out: ProdRole[] = [];
  for (const r of rawRoles) {
    if (typeof r === 'string' && VALID_ROLES.has(r as ProdRole)) {
      out.push(r as ProdRole);
    }
  }
  return out;
}

async function verifyWorkerJwt(
  token: string,
  secret: string,
  nowMs: number,
): Promise<AuthenticatedPrincipal | null> {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [headerB64, payloadB64, sigB64] = parts;
  const headerBytes = fromBase64Url(headerB64);
  const payloadBytes = fromBase64Url(payloadB64);
  const sigBytes = fromBase64Url(sigB64);
  if (!headerBytes || !payloadBytes || !sigBytes) return null;

  let header: Record<string, unknown>;
  let payload: Record<string, unknown>;
  try {
    header = JSON.parse(new TextDecoder().decode(headerBytes)) as Record<string, unknown>;
    payload = JSON.parse(new TextDecoder().decode(payloadBytes)) as Record<string, unknown>;
  } catch {
    return null;
  }

  if (header.alg !== 'HS256') return null;
  const key = await importHs256Key(secret);
  const expectedSig = new Uint8Array(
    await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(`${headerB64}.${payloadB64}`)),
  );
  if (!constantTimeEqualBytes(expectedSig, sigBytes)) return null;

  const nowSec = Math.floor(nowMs / 1000);
  const exp = typeof payload.exp === 'number' ? payload.exp : 0;
  const iat = typeof payload.iat === 'number' ? payload.iat : nowSec;
  if (!exp || exp <= nowSec) return null;

  const actorId =
    typeof payload.sub === 'string' && payload.sub.trim()
      ? payload.sub.trim()
      : typeof payload.user_id === 'number' || typeof payload.user_id === 'string'
        ? String(payload.user_id)
        : '';
  const tenantId =
    typeof payload.tenant_id === 'string' && payload.tenant_id.trim()
      ? payload.tenant_id.trim()
      : typeof payload.tenantId === 'string' && payload.tenantId.trim()
        ? payload.tenantId.trim()
        : '';

  if (!actorId || !tenantId) return null;

  const roles = Array.isArray(payload.roles)
    ? normalizeRoles(payload.roles)
    : typeof payload.user_role === 'string' && VALID_ROLES.has(payload.user_role as ProdRole)
      ? [payload.user_role as ProdRole]
      : [];

  return {
    actorId,
    tenantId,
    roles,
    authMethod: 'bearer_hmac',
    issuedAtSec: iat,
    expiresAtSec: exp,
  };
}

interface D1ApiKeyRow {
  id: string;
  tenant_id: string;
  actor_id: string;
  roles_json: string;
  revoked_at: string | null;
  expires_at: string | null;
}

async function resolveApiKeyFromD1(
  rawKey: string,
  db: D1Database,
  nowMs: number,
): Promise<AuthenticatedPrincipal | null> {
  if (!rawKey || rawKey.trim().length < 8) return null;
  const lookupHash = await hashApiKeySha256(rawKey.trim());
  const row = await db
    .prepare(
      `SELECT id, tenant_id, actor_id, roles_json, revoked_at, expires_at
         FROM prod_api_keys
        WHERE lookup_hash_sha256 = ?
        LIMIT 1`,
    )
    .bind(lookupHash)
    .first<D1ApiKeyRow>();

  if (!row) return null;
  if (row.revoked_at) return null;
  let expiresAtSec = Math.floor(nowMs / 1000) + 86400;
  if (row.expires_at) {
    const expMs = Date.parse(row.expires_at);
    if (Number.isNaN(expMs) || expMs <= nowMs) return null;
    expiresAtSec = Math.floor(expMs / 1000);
  }

  let parsedRoles: unknown = [];
  try {
    parsedRoles = JSON.parse(row.roles_json);
  } catch {
    parsedRoles = [];
  }

  return {
    actorId: row.actor_id,
    tenantId: row.tenant_id,
    roles: normalizeRoles(parsedRoles),
    authMethod: 'api_key',
    issuedAtSec: Math.floor(nowMs / 1000),
    expiresAtSec,
  };
}

export type WorkerAuthOutcome =
  | { ok: true; principal: AuthenticatedPrincipal }
  | { ok: false; failure: WorkerAuthFailure };

export async function authenticateWorkerRequest(
  headers: Headers,
  env: WorkerProdAuthEnv,
  requiredRole: ProdRole,
  nowMs: number = Date.now(),
): Promise<WorkerAuthOutcome> {
  const authHeader = headers.get('authorization')?.trim() ?? '';
  const xApiKey = headers.get('x-api-key')?.trim() ?? '';

  let principal: AuthenticatedPrincipal | null = null;

  if (authHeader.toLowerCase().startsWith('apikey ')) {
    const rawKey = authHeader.slice(7).trim();
    if (env.DB) {
      principal = await resolveApiKeyFromD1(rawKey, env.DB, nowMs);
    }
  } else if (xApiKey.length > 0) {
    if (env.DB) {
      principal = await resolveApiKeyFromD1(xApiKey, env.DB, nowMs);
    }
  } else if (authHeader.toLowerCase().startsWith('bearer ')) {
    const token = authHeader.slice(7).trim();
    if (env.JWT_SECRET && env.JWT_SECRET.trim().length > 0) {
      principal = await verifyWorkerJwt(token, env.JWT_SECRET, nowMs);
    }
  }

  if (!principal) {
    return {
      ok: false,
      failure: {
        status: 401,
        code: 'UNAUTHENTICATED',
        message: 'Valid Bearer JWT or D1 API key credential is required.',
      },
    };
  }

  const claimedTenant = headers.get('x-tenant-id')?.trim();
  if (claimedTenant && claimedTenant !== principal.tenantId) {
    return {
      ok: false,
      failure: {
        status: 403,
        code: 'TENANT_HEADER_MISMATCH',
        message: 'x-tenant-id header does not match authenticated principal tenant.',
      },
    };
  }

  const roleWeight: Record<ProdRole, number> = { viewer: 1, editor: 2, admin: 3, owner: 4 };
  const maxWeight = principal.roles.reduce((acc, role) => Math.max(acc, roleWeight[role] ?? 0), 0);
  if (principal.roles.length === 0 || maxWeight < roleWeight[requiredRole]) {
    return {
      ok: false,
      failure: {
        status: 403,
        code: 'FORBIDDEN_ROLE',
        message: `Role '${requiredRole}' or higher is required.`,
      },
    };
  }

  return { ok: true, principal };
}

export interface IssuedProdApiKey {
  id: string;
  rawKey: string;
  tenantId: string;
  actorId: string;
  roles: ProdRole[];
  expiresAt: string | null;
  createdAt: string;
}

export interface ProdApiKeySummary {
  id: string;
  tenantId: string;
  actorId: string;
  roles: ProdRole[];
  revokedAt: string | null;
  expiresAt: string | null;
  createdAt: string;
}

function generateSecureApiKey(): string {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  return `r25_${hex}`;
}

export async function issueProdApiKey(
  db: D1Database,
  params: { tenantId: string; actorId: string; roles: ProdRole[]; expiresAt?: string | null },
): Promise<IssuedProdApiKey> {
  const id = `key_${crypto.randomUUID()}`;
  const rawKey = generateSecureApiKey();
  const lookupHash = await hashApiKeySha256(rawKey);
  const createdAt = new Date().toISOString();
  const expiresAt = params.expiresAt ?? null;
  const roles = normalizeRoles(params.roles);
  const effectiveRoles: ProdRole[] = roles.length > 0 ? roles : ['viewer'];

  const keyPrefix = rawKey.slice(0, 12);

  await db
    .prepare(
      `INSERT INTO prod_api_keys (id, tenant_id, key_prefix, actor_id, roles_json, lookup_hash_sha256, revoked_at, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?)`,
    )
    .bind(id, params.tenantId, keyPrefix, params.actorId, JSON.stringify(effectiveRoles), lookupHash, expiresAt, createdAt)
    .run();

  return {
    id,
    rawKey,
    tenantId: params.tenantId,
    actorId: params.actorId,
    roles: effectiveRoles,
    expiresAt,
    createdAt,
  };
}

export async function listProdApiKeys(db: D1Database, tenantId: string): Promise<ProdApiKeySummary[]> {
  const res = await db
    .prepare(
      `SELECT id, tenant_id, actor_id, roles_json, revoked_at, expires_at, created_at
         FROM prod_api_keys
        WHERE tenant_id = ?
        ORDER BY created_at DESC
        LIMIT 100`,
    )
    .bind(tenantId)
    .all<{
      id: string;
      tenant_id: string;
      actor_id: string;
      roles_json: string;
      revoked_at: string | null;
      expires_at: string | null;
      created_at: string;
    }>();

  return (res.results ?? []).map((row) => {
    let parsed: unknown = [];
    try {
      parsed = JSON.parse(row.roles_json);
    } catch {
      parsed = [];
    }
    return {
      id: row.id,
      tenantId: row.tenant_id,
      actorId: row.actor_id,
      roles: normalizeRoles(parsed),
      revokedAt: row.revoked_at,
      expiresAt: row.expires_at,
      createdAt: row.created_at,
    };
  });
}

export async function revokeProdApiKey(db: D1Database, tenantId: string, keyId: string): Promise<boolean> {
  const revokedAt = new Date().toISOString();
  const res = await db
    .prepare(
      `UPDATE prod_api_keys
          SET revoked_at = ?
        WHERE id = ? AND tenant_id = ? AND revoked_at IS NULL`,
    )
    .bind(revokedAt, keyId, tenantId)
    .run();
  return (res.meta?.changes ?? 0) > 0;
}

export async function rotateProdApiKey(
  db: D1Database,
  tenantId: string,
  keyId: string,
): Promise<IssuedProdApiKey | null> {
  const existing = await db
    .prepare(
      `SELECT id, tenant_id, actor_id, roles_json, expires_at
         FROM prod_api_keys
        WHERE id = ? AND tenant_id = ? AND revoked_at IS NULL
        LIMIT 1`,
    )
    .bind(keyId, tenantId)
    .first<{ id: string; tenant_id: string; actor_id: string; roles_json: string; expires_at: string | null }>();
  if (!existing) return null;

  await revokeProdApiKey(db, tenantId, keyId);
  let parsed: unknown = [];
  try {
    parsed = JSON.parse(existing.roles_json);
  } catch {
    parsed = [];
  }
  return issueProdApiKey(db, {
    tenantId,
    actorId: existing.actor_id,
    roles: normalizeRoles(parsed),
    expiresAt: existing.expires_at,
  });
}
