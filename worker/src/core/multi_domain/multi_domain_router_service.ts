/**
 * Layer 3 Fail-Closed Hono API Service
 * Feature R25-F01: Multi-Domain Inbound/Outbound Router
 */
import { Hono } from 'hono';
import { streamSSE } from 'hono/streaming';
import type { Context } from 'hono';
import {
  requireAuthenticatedPrincipal,
  type ProdAuthConfig,
} from '../../auth/prod_auth_guard.ts';
import {
  ConflictError,
  MultiDomainRouterRepository,
  NotFoundError,
  RouteStorageUnavailableError,
} from './multi_domain_router_adapter.ts';
import {
  R25_F01_CLOUDEVENT_TYPE,
  R25_F01_FEATURE_ID,
  R25_F01_ROUTE_BASE,
  isPlainObject,
  validateCreateRouteInput,
  validateUpdateRouteInput,
} from './multi_domain_router_schema.ts';

export interface MultiDomainRouterServiceOptions {
  repository?: MultiDomainRouterRepository;
  authConfig?: ProdAuthConfig;
  checkpointSigningKey?: string;
}

interface WorkerBindings {
  DB?: D1Database;
  PROD_AUTH_SIGNING_SECRET?: string;
  JWT_SECRET?: string;
  R25_F01_CHECKPOINT_SECRET?: string;
  ENABLE_R25_F01_ROUTER?: string;
}

function resolveRepository(
  c: Context,
  explicitRepo: MultiDomainRouterRepository | undefined,
  fallbackRepo: MultiDomainRouterRepository,
  checkpointSigningKey?: string,
): MultiDomainRouterRepository {
  if (explicitRepo) {
    return explicitRepo;
  }
  const env = (c.env ?? {}) as WorkerBindings;
  if (env.DB) {
    return new MultiDomainRouterRepository({
      db: env.DB,
      checkpointSigningKey:
        checkpointSigningKey ?? env.R25_F01_CHECKPOINT_SECRET,
    });
  }
  return fallbackRepo;
}

export function createMultiDomainRouterApp(
  options: MultiDomainRouterServiceOptions = {},
): Hono {
  const app = new Hono();
  app.onError((error, c) => {
    if (!(error instanceof RouteStorageUnavailableError)) throw error;
    return c.json({ ok: false, error: {
      code: 'ROUTE_STORAGE_UNAVAILABLE', message: 'Route storage is unavailable.',
    } }, 503);
  });
  const defaultRepository =
    options.repository ??
    new MultiDomainRouterRepository({
      checkpointSigningKey: options.checkpointSigningKey,
    });

  app.get(`${R25_F01_ROUTE_BASE}/stream`, async (c) => {
    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: 'viewer', requestedTenantId: c.req.query('tenantId'), config: options.authConfig,
    });
    if (!auth.ok) return auth.response;
    const db = ((c.env ?? {}) as WorkerBindings).DB;
    const unavailable = () => c.json({ ok: false, error: {
      code: 'ROUTE_STORAGE_UNAVAILABLE', message: 'Progress storage is unavailable.',
    } }, 503);
    if (!db) return unavailable();

    // Aggregate metadata only; never stream mail bodies, route rules, or job identifiers.
    const read = () => db.prepare(
      `SELECT COUNT(*) AS records, COALESCE(SUM(version), 0) AS revisions,
              MAX(updated_at) AS lastUpdatedAt
         FROM prod_r25_f01_domain_routes WHERE tenant_id = ?`,
    ).bind(auth.principal.tenantId).first<{
      records: number; revisions: number; lastUpdatedAt: string | null;
    }>();
    const first = await read().catch(() => null);
    if (!first) return unavailable();

    const response = streamSSE(c, async (stream) => {
      let snapshot = JSON.stringify({ featureId: R25_F01_FEATURE_ID, ...first });
      await stream.writeSSE({ event: 'progress', data: snapshot });
      // Bound DB work and stream lifetime; clients can reconnect explicitly.
      for (let sample = 0; sample < 3 && !stream.aborted; sample += 1) {
        await stream.sleep(350);
        if (stream.aborted) return;
        const result = await read().catch(() => null);
        if (!result) {
          await stream.writeSSE({ event: 'error', data: JSON.stringify({ code: 'ROUTE_STORAGE_UNAVAILABLE' }) });
          return;
        }
        const next = JSON.stringify({ featureId: R25_F01_FEATURE_ID, ...result });
        if (next !== snapshot) {
          await stream.writeSSE({ event: 'progress', data: next });
          snapshot = next;
        }
      }
      if (!stream.aborted) await stream.writeSSE({ event: 'done', data: JSON.stringify({ done: true }) });
    });
    response.headers.set('Cache-Control', 'no-store');
    return response;
  });

  // GET /health (viewer) — per-tenant health & server-measured latency
  app.get(`${R25_F01_ROUTE_BASE}/health`, async (c) => {
    const requestedTenantId = c.req.query('tenantId') ?? null;
    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: 'viewer',
      requestedTenantId,
      config: options.authConfig,
    });
    if (!auth.ok) {
      return auth.response;
    }

    const repo = resolveRepository(
      c,
      options.repository,
      defaultRepository,
      options.checkpointSigningKey,
    );
    const health = await repo.checkTenantHealth(auth.principal.tenantId);

    return c.json(
      {
        ok: true,
        featureId: R25_F01_FEATURE_ID,
        eventType: R25_F01_CLOUDEVENT_TYPE,
        tenantId: health.tenantId,
        status: health.status,
        storageMode: health.storageMode,
        serverLatencyMs: health.serverLatencyMs,
      },
      200,
    );
  });

  // GET /routes (viewer) — lists tenant routes + immutable usage
  app.get(`${R25_F01_ROUTE_BASE}/routes`, async (c) => {
    const requestedTenantId = c.req.query('tenantId') ?? null;
    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: 'viewer',
      requestedTenantId,
      config: options.authConfig,
    });
    if (!auth.ok) {
      return auth.response;
    }

    const repo = resolveRepository(
      c,
      options.repository,
      defaultRepository,
      options.checkpointSigningKey,
    );
    const result = await repo.listRoutes(auth.principal.tenantId);

    return c.json(
      {
        ok: true,
        featureId: R25_F01_FEATURE_ID,
        eventType: R25_F01_CLOUDEVENT_TYPE,
        tenantId: auth.principal.tenantId,
        status: result.status,
        storageMode: result.storageMode,
        routes: result.routes,
        usageCount: result.usage.totalDispatches,
        usage: result.usage,
        serverLatencyMs: result.serverLatencyMs,
      },
      200,
    );
  });

  // POST /routes (editor) — validates acyclic DAG + idempotency key
  app.post(`${R25_F01_ROUTE_BASE}/routes`, async (c) => {
    let rawBody: unknown = undefined;
    let parseFailed = false;
    try {
      rawBody = await c.req.json();
    } catch {
      parseFailed = true;
    }

    const bodyTenantId =
      isPlainObject(rawBody) && typeof rawBody.tenantId === 'string'
        ? rawBody.tenantId
        : null;
    const requestedTenantId = bodyTenantId ?? c.req.query('tenantId') ?? null;

    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: 'editor',
      requestedTenantId,
      config: options.authConfig,
    });
    if (!auth.ok) {
      return auth.response;
    }

    if (parseFailed) {
      return c.json(
        {
          ok: false,
          error: {
            code: 'INVALID_JSON',
            message: 'Request body must be valid JSON.',
          },
        },
        400,
      );
    }

    const headerIdempotencyKey = c.req.header('idempotency-key') ?? null;
    const validation = validateCreateRouteInput(rawBody, headerIdempotencyKey);
    if (!validation.ok) {
      return c.json(
        {
          ok: false,
          error: {
            code: validation.code,
            message: validation.message,
          },
        },
        400,
      );
    }

    const repo = resolveRepository(
      c,
      options.repository,
      defaultRepository,
      options.checkpointSigningKey,
    );
    const created = await repo.createRoute(
      auth.principal.tenantId,
      validation.value,
    );

    return c.json(
      {
        ok: true,
        featureId: R25_F01_FEATURE_ID,
        eventType: R25_F01_CLOUDEVENT_TYPE,
        idempotentReplay: created.idempotentReplay,
        route: created.route,
        usageCount: created.usage.totalDispatches,
        usage: created.usage,
        storageMode: created.storageMode,
        serverLatencyMs: created.serverLatencyMs,
      },
      created.idempotentReplay ? 200 : 201,
    );
  });

  // PUT /routes/:id (editor) — optimistic locking via expectedVersion
  app.put(`${R25_F01_ROUTE_BASE}/routes/:id`, async (c) => {
    let rawBody: unknown = undefined;
    let parseFailed = false;
    try {
      rawBody = await c.req.json();
    } catch {
      parseFailed = true;
    }

    const bodyTenantId =
      isPlainObject(rawBody) && typeof rawBody.tenantId === 'string'
        ? rawBody.tenantId
        : null;
    const requestedTenantId = bodyTenantId ?? c.req.query('tenantId') ?? null;

    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: 'editor',
      requestedTenantId,
      config: options.authConfig,
    });
    if (!auth.ok) {
      return auth.response;
    }

    if (parseFailed) {
      return c.json(
        {
          ok: false,
          error: {
            code: 'INVALID_JSON',
            message: 'Request body must be valid JSON.',
          },
        },
        400,
      );
    }

    const routeId = c.req.param('id')?.trim() ?? '';
    if (routeId.length === 0) {
      return c.json(
        {
          ok: false,
          error: {
            code: 'INVALID_ROUTE_ID',
            message: 'Route id parameter is required.',
          },
        },
        400,
      );
    }

    const validation = validateUpdateRouteInput(rawBody);
    if (!validation.ok) {
      return c.json(
        {
          ok: false,
          error: {
            code: validation.code,
            message: validation.message,
          },
        },
        400,
      );
    }

    const repo = resolveRepository(
      c,
      options.repository,
      defaultRepository,
      options.checkpointSigningKey,
    );

    try {
      const updated = await repo.updateRoute(
        auth.principal.tenantId,
        routeId,
        validation.value,
      );
      return c.json(
        {
          ok: true,
          featureId: R25_F01_FEATURE_ID,
          eventType: R25_F01_CLOUDEVENT_TYPE,
          route: updated.route,
          storageMode: updated.storageMode,
          serverLatencyMs: updated.serverLatencyMs,
        },
        200,
      );
    } catch (err) {
      if (err instanceof ConflictError) {
        return c.json(
          {
            ok: false,
            error: {
              code: err.code,
              message: err.message,
            },
          },
          409,
        );
      }
      if (err instanceof NotFoundError) {
        return c.json(
          {
            ok: false,
            error: {
              code: err.code,
              message: err.message,
            },
          },
          404,
        );
      }
      throw err;
    }
  });

  // DELETE /routes/:id (admin) — cascading delete, immutable usage preserved
  app.delete(`${R25_F01_ROUTE_BASE}/routes/:id`, async (c) => {
    const requestedTenantId = c.req.query('tenantId') ?? null;
    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: 'admin',
      requestedTenantId,
      config: options.authConfig,
    });
    if (!auth.ok) {
      return auth.response;
    }

    const routeId = c.req.param('id')?.trim() ?? '';
    if (routeId.length === 0) {
      return c.json(
        {
          ok: false,
          error: {
            code: 'INVALID_ROUTE_ID',
            message: 'Route id parameter is required.',
          },
        },
        400,
      );
    }

    const repo = resolveRepository(
      c,
      options.repository,
      defaultRepository,
      options.checkpointSigningKey,
    );

    try {
      const removed = await repo.deleteRoute(auth.principal.tenantId, routeId);
      return c.json(
        {
          ok: true,
          featureId: R25_F01_FEATURE_ID,
          eventType: R25_F01_CLOUDEVENT_TYPE,
          deleted: removed.deleted,
          routeId: removed.routeId,
          usageCount: removed.usage.totalDispatches,
          usage: removed.usage,
          storageMode: removed.storageMode,
          serverLatencyMs: removed.serverLatencyMs,
        },
        200,
      );
    } catch (err) {
      if (err instanceof NotFoundError) {
        return c.json(
          {
            ok: false,
            error: {
              code: err.code,
              message: err.message,
            },
          },
          404,
        );
      }
      throw err;
    }
  });

  return app;
}

export const multiDomainRouterApi = createMultiDomainRouterApp();
export default multiDomainRouterApi;

/** Entry point for the Worker: this path never uses development credentials or memory storage. */
export async function serveConfiguredMultiDomainRouter(c: Context): Promise<Response> {
  const env = c.env as WorkerBindings;
  if (env.ENABLE_R25_F01_ROUTER !== 'true') {
    return c.json({ ok: false, error: { code: 'NOT_FOUND', message: 'Not found.' } }, 404);
  }
  if (!env.DB || typeof env.PROD_AUTH_SIGNING_SECRET !== 'string' ||
      env.PROD_AUTH_SIGNING_SECRET.trim().length < 32 ||
      typeof env.R25_F01_CHECKPOINT_SECRET !== 'string' ||
      env.R25_F01_CHECKPOINT_SECRET.trim().length < 32) {
    return c.json({ ok: false, error: {
      code: 'ROUTER_NOT_CONFIGURED', message: 'Router configuration is incomplete.',
    } }, 503);
  }
  const repository = new MultiDomainRouterRepository({
    db: env.DB, checkpointSigningKey: env.R25_F01_CHECKPOINT_SECRET, requireDurableStorage: true,
  });
  const router = createMultiDomainRouterApp({
    repository, authConfig: { signingSecret: env.PROD_AUTH_SIGNING_SECRET },
  });
  return router.fetch(c.req.raw, c.env);
}
