/**
 * Feature R25-F02: Rust WASM MIME & S/MIME Parser v2 — Fail-Closed Hono API
 * Part of #1 (R25-F02)
 */
import { Hono } from 'hono';
import type { ProdAuthConfig } from '../../auth/prod_auth_guard.ts';
import { requireAuthenticatedPrincipal } from '../../auth/prod_auth_guard.ts';
import {
  MimeParserDomainError,
  MimeSmimeParserRepository,
} from './rust_wasm_mime_smime_parser_adapter.ts';
import {
  R25_F02_CLOUDEVENT_TYPE,
  R25_F02_FEATURE_ID,
  R25_F02_ROUTE_BASE,
  validateParseMimeInput,
  validateUpdateMimeJobInput,
} from './rust_wasm_mime_smime_parser_schema.ts';

export interface MimeParserAppOptions {
  repository?: MimeSmimeParserRepository;
  authConfig?: ProdAuthConfig;
}

export function createMimeSmimeParserApp(options: MimeParserAppOptions = {}): Hono {
  const app = new Hono();
  const repo = options.repository ?? new MimeSmimeParserRepository();

  app.get(`${R25_F02_ROUTE_BASE}/health`, async (c) => {
    const started = performance.now();
    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: 'viewer',
      requestedTenantId: c.req.query('tenantId'),
      config: options.authConfig,
    });
    if (!auth.ok) return auth.response;

    const storageMode = await repo.checkStorageMode(auth.principal.tenantId);
    return c.json({
      ok: true,
      featureId: R25_F02_FEATURE_ID,
      status: storageMode === 'd1' ? 'healthy' : 'degraded',
      storageMode,
      serverLatencyMs: Number((performance.now() - started).toFixed(3)),
    });
  });

  app.get(`${R25_F02_ROUTE_BASE}/jobs`, async (c) => {
    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: 'viewer',
      requestedTenantId: c.req.query('tenantId'),
      config: options.authConfig,
    });
    if (!auth.ok) return auth.response;

    return c.json({
      ok: true,
      featureId: R25_F02_FEATURE_ID,
      jobs: await repo.listJobs(auth.principal.tenantId),
      usage: await repo.readUsage(auth.principal.tenantId),
      degraded: repo.isTenantDegraded(auth.principal.tenantId),
    });
  });

  app.post(`${R25_F02_ROUTE_BASE}/parse`, async (c) => {
    let rawBody: unknown;
    try {
      rawBody = await c.req.json();
    } catch {
      return c.json(
        { ok: false, error: { code: 'OWN18_INVALID_JSON', message: 'Malformed JSON body.' } },
        400,
      );
    }

    const requestedTenantId =
      rawBody && typeof rawBody === 'object' && !Array.isArray(rawBody)
        ? typeof (rawBody as Record<string, unknown>).tenantId === 'string'
          ? ((rawBody as Record<string, unknown>).tenantId as string)
          : undefined
        : undefined;

    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: 'editor',
      requestedTenantId,
      config: options.authConfig,
    });
    if (!auth.ok) return auth.response;

    const validated = validateParseMimeInput(rawBody);
    if (!validated.ok) {
      return c.json(
        { ok: false, error: { code: validated.code, message: validated.message } },
        400,
      );
    }

    const { job, replayed } = await repo.parseAndStore(
      auth.principal.tenantId,
      validated.value,
    );

    return c.json(
      {
        ok: true,
        replayed,
        job,
        cloudEvent: {
          specversion: '1.0',
          type: R25_F02_CLOUDEVENT_TYPE,
          source: 'urn:aether:r25:10minuteremail:rust-wasm-mime-s-mime-parser-v2',
          id: `ce_${job.id}`,
          subject: job.id,
          time: job.updatedAt,
          data: {
            jobId: job.id,
            tenantId: job.tenantId,
            partCount: job.partCount,
            auditChecksum: job.auditChecksum,
          },
        },
      },
      replayed ? 200 : 201,
    );
  });

  app.put(`${R25_F02_ROUTE_BASE}/jobs/:id`, async (c) => {
    let rawBody: unknown;
    try {
      rawBody = await c.req.json();
    } catch {
      return c.json(
        { ok: false, error: { code: 'OWN18_INVALID_JSON', message: 'Malformed JSON body.' } },
        400,
      );
    }

    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: 'editor',
      config: options.authConfig,
    });
    if (!auth.ok) return auth.response;

    const validated = validateUpdateMimeJobInput(rawBody);
    if (!validated.ok) {
      return c.json(
        { ok: false, error: { code: validated.code, message: validated.message } },
        400,
      );
    }

    try {
      const updated = await repo.updateJobStatus(
        auth.principal.tenantId,
        c.req.param('id'),
        validated.value,
      );
      return c.json({ ok: true, job: updated }, 200);
    } catch (err) {
      if (err instanceof MimeParserDomainError) {
        return c.json(
          { ok: false, error: { code: err.code, message: err.message } },
          err.status,
        );
      }
      throw err;
    }
  });

  app.delete(`${R25_F02_ROUTE_BASE}/jobs/:id`, async (c) => {
    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: 'admin',
      config: options.authConfig,
    });
    if (!auth.ok) return auth.response;

    const deleted = await repo.deleteJobCascading(
      auth.principal.tenantId,
      c.req.param('id'),
    );
    if (!deleted) {
      return c.json(
        { ok: false, error: { code: 'OWN18_NOT_FOUND', message: 'Job not found.' } },
        404,
      );
    }
    return c.json({
      ok: true,
      deletedId: c.req.param('id'),
      usage: await repo.readUsage(auth.principal.tenantId),
    });
  });

  return app;
}

export const mimeSmimeParserApi = createMimeSmimeParserApp();
export default mimeSmimeParserApi;
