/**
 * Feature R25-F05: Automated DNSSEC/DKIM/DMARC Setup
 * Layer 3 fail-closed Hono API service.
 */
import { Hono, type Context } from 'hono';
import {
  requireAuthenticatedPrincipal,
  type ProdAuthConfig,
} from '../../auth/prod_auth_guard.ts';
import {
  DnsAuthPolicyRepository,
  hasDnsAuditSecret,
  type D1LikeDatabase,
} from './automated_dnssec_dkim_dmarc_adapter.ts';
import {
  R25_F05_CLOUDEVENT_TYPE,
  R25_F05_FEATURE_ID,
  R25_F05_ROUTE_BASE,
  validateCreateDnsPolicyInput,
  validateUpdateDnsPolicyInput,
} from './automated_dnssec_dkim_dmarc_schema.ts';

export interface DnsAuthPolicyAppOptions {
  repository?: DnsAuthPolicyRepository;
  authConfig?: ProdAuthConfig;
  db?: D1LikeDatabase | null;
  auditSecret?: string;
}

function extractBodyTenantId(body: unknown): string | undefined {
  if (typeof body === 'object' && body !== null && !Array.isArray(body)) {
    const raw = (body as Record<string, unknown>).tenantId;
    if (typeof raw === 'string' && raw.trim().length > 0) {
      return raw.trim();
    }
  }
  return undefined;
}

function unavailable(c: Context): Response {
  return c.json({
    ok: false,
    error: { code: 'DNS_POLICY_UNAVAILABLE', message: 'DNS policy service is not configured.' },
  }, 503, { 'cache-control': 'no-store' });
}

export function createDnsAuthPolicyApp(options: DnsAuthPolicyAppOptions = {}): Hono {
  const app = new Hono();
  const repository =
    options.repository ??
    (hasDnsAuditSecret(options.auditSecret)
      ? new DnsAuthPolicyRepository({ db: options.db ?? null, auditSecret: options.auditSecret })
      : null);

  // GET /health (viewer)
  app.get(`${R25_F05_ROUTE_BASE}/health`, async (c) => {
    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: 'viewer',
      requestedTenantId: c.req.query('tenantId'),
      config: options.authConfig,
    });
    if (!auth.ok) {
      return auth.response;
    }
    if (!repository) return unavailable(c);

    const health = await repository.getHealth(auth.principal.tenantId);
    return c.json(
      {
        ok: true,
        eventType: R25_F05_CLOUDEVENT_TYPE,
        tenantId: auth.principal.tenantId,
        verificationScope: 'local_record_plan',
        ...health,
      },
      200,
      { 'cache-control': 'no-store' },
    );
  });

  // GET /policies (viewer)
  app.get(`${R25_F05_ROUTE_BASE}/policies`, async (c) => {
    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: 'viewer',
      requestedTenantId: c.req.query('tenantId'),
      config: options.authConfig,
    });
    if (!auth.ok) {
      return auth.response;
    }
    if (!repository) return unavailable(c);

    const result = await repository.listPolicies(auth.principal.tenantId);
    return c.json(
      {
        ok: true,
          eventType: R25_F05_CLOUDEVENT_TYPE,
        tenantId: auth.principal.tenantId,
        verificationScope: 'local_record_plan',
        ...result,
      },
      200,
      { 'cache-control': 'no-store' },
    );
  });

  // POST /policies (editor, returns 201)
  app.post(`${R25_F05_ROUTE_BASE}/policies`, async (c) => {
    let rawBody: unknown = null;
    try {
      rawBody = await c.req.json();
    } catch {
      rawBody = null;
    }

    const requestedTenantId =
      extractBodyTenantId(rawBody) ?? c.req.query('tenantId');

    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: 'editor',
      requestedTenantId,
      config: options.authConfig,
    });
    if (!auth.ok) {
      return auth.response;
    }
    if (!repository) return unavailable(c);

    const validated = validateCreateDnsPolicyInput(rawBody);
    if (!validated.ok) {
      return c.json(
        {
          ok: false,
          error: {
            code: validated.code,
            message: validated.message,
          },
        },
        400,
        { 'cache-control': 'no-store' },
      );
    }

    const headerIdempotencyKey = c.req.header('idempotency-key')?.trim();
    if (headerIdempotencyKey && validated.value.idempotencyKey &&
        headerIdempotencyKey !== validated.value.idempotencyKey) {
      return c.json({
        ok: false,
        error: { code: 'IDEMPOTENCY_KEY_MISMATCH', message: 'Header and body idempotency keys must match.' },
      }, 400, { 'cache-control': 'no-store' });
    }
    const idempotencyKey =
      headerIdempotencyKey && headerIdempotencyKey.length > 0
        ? headerIdempotencyKey
        : validated.value.idempotencyKey ?? crypto.randomUUID();

    const created = await repository.createPolicy(
      auth.principal.tenantId,
      validated.value,
      idempotencyKey,
    );

    if (!created.ok) {
      return c.json(
        {
          ok: false,
          error: {
            code: created.code,
            message: created.message,
          },
          serverLatencyMs: created.serverLatencyMs,
        },
        created.status,
        { 'cache-control': 'no-store' },
      );
    }

    return c.json(
      {
        ok: true,
        featureId: R25_F05_FEATURE_ID,
        eventType: R25_F05_CLOUDEVENT_TYPE,
        tenantId: auth.principal.tenantId,
        replayed: created.replayed,
        verificationScope: 'local_record_plan',
        policy: created.policy,
        usage: created.usage,
        storageMode: created.storageMode,
        degraded: created.degraded,
        serverLatencyMs: created.serverLatencyMs,
      },
      201,
      {
        'cache-control': 'no-store',
        'x-idempotency-replayed': created.replayed ? 'true' : 'false',
      },
    );
  });

  // PUT /policies/:id (editor, enforces expectedVersion, returns 200 | 400 | 404 | 409)
  app.put(`${R25_F05_ROUTE_BASE}/policies/:id`, async (c) => {
    let rawBody: unknown = null;
    try {
      rawBody = await c.req.json();
    } catch {
      rawBody = null;
    }

    const requestedTenantId =
      extractBodyTenantId(rawBody) ?? c.req.query('tenantId');

    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: 'editor',
      requestedTenantId,
      config: options.authConfig,
    });
    if (!auth.ok) {
      return auth.response;
    }
    if (!repository) return unavailable(c);

    const policyId = c.req.param('id')?.trim();
    if (!policyId) {
      return c.json(
        {
          ok: false,
          error: {
            code: 'INVALID_POLICY_ID',
            message: 'Policy ID path parameter is required.',
          },
        },
        400,
        { 'cache-control': 'no-store' },
      );
    }

    const validated = validateUpdateDnsPolicyInput(rawBody);
    if (!validated.ok) {
      return c.json(
        {
          ok: false,
          error: {
            code: validated.code,
            message: validated.message,
          },
        },
        400,
        { 'cache-control': 'no-store' },
      );
    }

    const updated = await repository.updatePolicy(
      auth.principal.tenantId,
      policyId,
      validated.value,
    );

    if (!updated.ok) {
      return c.json(
        {
          ok: false,
          error: {
            code: updated.code,
            message: updated.message,
            ...(updated.currentVersion !== undefined
              ? { currentVersion: updated.currentVersion }
              : {}),
          },
          serverLatencyMs: updated.serverLatencyMs,
        },
        updated.status,
        { 'cache-control': 'no-store' },
      );
    }

    return c.json(
      {
        ok: true,
        featureId: R25_F05_FEATURE_ID,
        eventType: R25_F05_CLOUDEVENT_TYPE,
        tenantId: auth.principal.tenantId,
        verificationScope: 'local_record_plan',
        policy: updated.policy,
        usage: updated.usage,
        storageMode: updated.storageMode,
        degraded: updated.degraded,
        serverLatencyMs: updated.serverLatencyMs,
      },
      200,
      { 'cache-control': 'no-store' },
    );
  });

  // DELETE /policies/:id (admin, cascading delete, immutable usage preserved, returns 200 | 404)
  app.delete(`${R25_F05_ROUTE_BASE}/policies/:id`, async (c) => {
    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: 'admin',
      requestedTenantId: c.req.query('tenantId'),
      config: options.authConfig,
    });
    if (!auth.ok) {
      return auth.response;
    }
    if (!repository) return unavailable(c);

    const policyId = c.req.param('id')?.trim();
    if (!policyId) {
      return c.json(
        {
          ok: false,
          error: {
            code: 'INVALID_POLICY_ID',
            message: 'Policy ID path parameter is required.',
          },
        },
        400,
        { 'cache-control': 'no-store' },
      );
    }

    const deleted = await repository.deletePolicy(
      auth.principal.tenantId,
      policyId,
    );

    if (!deleted.ok) {
      return c.json(
        {
          ok: false,
          error: {
            code: deleted.code,
            message: deleted.message,
          },
          serverLatencyMs: deleted.serverLatencyMs,
        },
        deleted.status,
        { 'cache-control': 'no-store' },
      );
    }

    return c.json(
      {
        ok: true,
        featureId: R25_F05_FEATURE_ID,
        eventType: R25_F05_CLOUDEVENT_TYPE,
        tenantId: auth.principal.tenantId,
        deletedPolicyId: deleted.deletedPolicyId,
        usage: deleted.usage,
        storageMode: deleted.storageMode,
        degraded: deleted.degraded,
        serverLatencyMs: deleted.serverLatencyMs,
      },
      200,
      { 'cache-control': 'no-store' },
    );
  });

  return app;
}

export const dnsAuthPolicyApi = createDnsAuthPolicyApp();
export default dnsAuthPolicyApi;
