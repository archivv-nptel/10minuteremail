/**
 * Feature R25-F02: Rust WASM MIME & S/MIME Parser v2 — Fail-Closed Hono API
 * Part of #1 (R25-F02)
 */
import { Hono, type Context } from 'hono';
import { streamSSE } from 'hono/streaming';
import { boundMimeHeaderParser, type MimeParserBinding } from './mime_wasm_binding.ts';
import { bodyLimit } from 'hono/body-limit';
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
  R25_F02_MAX_RAW_MIME_BYTES,
  validateParseMimeInput,
  validateUpdateMimeJobInput,
} from './rust_wasm_mime_smime_parser_schema.ts';

export interface MimeParserAppOptions {
  repository?: MimeSmimeParserRepository;
  authConfig?: ProdAuthConfig;
  preAuthenticate?: boolean;
}

export function createMimeSmimeParserApp(options: MimeParserAppOptions = {}): Hono {
  const app = new Hono();
  const repo = options.repository ?? new MimeSmimeParserRepository();

  app.onError((err, c) => {
    if (!(err instanceof MimeParserDomainError)) throw err;
    return c.json({ ok: false, error: { code: err.code, message: err.message } }, err.status);
  });

  if (options.preAuthenticate) {
    app.use(`${R25_F02_ROUTE_BASE}/*`, async (c, next) => {
      const auth = await requireAuthenticatedPrincipal(c, { requiredRole: 'viewer', config: options.authConfig });
      if (!auth.ok) return auth.response;
      await next();
    });
  }

  // A JSON encoder can use up to six bytes per escaped byte of MIME.
  app.use(`${R25_F02_ROUTE_BASE}/*`, bodyLimit({
    maxSize: R25_F02_MAX_RAW_MIME_BYTES * 6 + 4096,
    onError: (c) => c.json({ ok: false, error: {
      code: 'MIME_REQUEST_TOO_LARGE', message: 'MIME request exceeds the body limit.',
    } }, 413),
  }));

  app.get(`${R25_F02_ROUTE_BASE}/stream`, async (c) => {
    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: 'viewer', requestedTenantId: c.req.query('tenantId'), config: options.authConfig,
    });
    if (!auth.ok) return auth.response;
    const db = ((c.env ?? {}) as MimeWorkerBindings).DB;
    const unavailable = () => c.json({ ok: false, error: {
      code: 'MIME_STORAGE_UNAVAILABLE', message: 'Progress storage is unavailable.',
    } }, 503);
    if (!db) return unavailable();

    // Aggregate metadata only; never stream mail bodies, route rules, or job identifiers.
    const read = () => db.prepare(
      `SELECT COUNT(*) AS records, COALESCE(SUM(version), 0) AS revisions,
              MAX(updated_at) AS lastUpdatedAt
         FROM prod_r25_f02_mime_jobs WHERE tenant_id = ?`,
    ).bind(auth.principal.tenantId).first<{
      records: number; revisions: number; lastUpdatedAt: string | null;
    }>();
    const first = await read().catch(() => null);
    if (!first) return unavailable();

    const response = streamSSE(c, async (stream) => {
      let snapshot = JSON.stringify({ featureId: R25_F02_FEATURE_ID, ...first });
      await stream.writeSSE({ event: 'progress', data: snapshot });
      // Bound DB work and stream lifetime; clients can reconnect explicitly.
      for (let sample = 0; sample < 3 && !stream.aborted; sample += 1) {
        await stream.sleep(350);
        if (stream.aborted) return;
        const result = await read().catch(() => null);
        if (!result) {
          await stream.writeSSE({ event: 'error', data: JSON.stringify({ code: 'MIME_STORAGE_UNAVAILABLE' }) });
          return;
        }
        const next = JSON.stringify({ featureId: R25_F02_FEATURE_ID, ...result });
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

    const idempotencyKey = c.req.header('idempotency-key');
    if (idempotencyKey !== undefined && rawBody && typeof rawBody === 'object' && !Array.isArray(rawBody)) {
      const body = rawBody as Record<string, unknown>;
      if (Object.hasOwn(body, 'idempotencyKey') && body.idempotencyKey !== idempotencyKey) {
        return c.json({ ok: false, error: {
          code: 'OWN18_IDEMPOTENCY_KEY_MISMATCH', message: 'Header and body idempotency keys must match.',
        } }, 400);
      }
      rawBody = { ...body, idempotencyKey };
    }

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

interface MimeWorkerBindings {
  DB?: D1Database;
  ENABLE_R25_F02_MIME?: string;
  PROD_AUTH_SIGNING_SECRET?: string;
  R25_F02_MIME_AUDIT_SECRET?: string;
  R25_F02_MIME_WASM?: MimeParserBinding;
  REQUIRE_R25_F02_MIME_WASM?: string;
}

export async function serveConfiguredMimeParser(c: Context): Promise<Response> {
  const env = c.env as MimeWorkerBindings;
  if (env.ENABLE_R25_F02_MIME !== 'true') {
    return c.json({ ok: false, error: { code: 'NOT_FOUND', message: 'Not found.' } }, 404);
  }
  if (!env.DB || typeof env.PROD_AUTH_SIGNING_SECRET !== 'string' ||
      env.PROD_AUTH_SIGNING_SECRET.trim().length < 32 ||
      typeof env.R25_F02_MIME_AUDIT_SECRET !== 'string' ||
      env.R25_F02_MIME_AUDIT_SECRET.trim().length < 32) {
    return c.json({ ok: false, error: {
      code: 'MIME_NOT_CONFIGURED', message: 'MIME parser configuration is incomplete.',
    } }, 503);
  }
  if (env.REQUIRE_R25_F02_MIME_WASM === 'true' && !env.R25_F02_MIME_WASM) {
    return c.json({ ok: false, error: {
      code: 'MIME_WASM_UNAVAILABLE', message: 'The Rust MIME parser is not configured.',
    } }, 503);
  }
  const api = createMimeSmimeParserApp({
    repository: new MimeSmimeParserRepository({
      db: env.DB, sealSecret: env.R25_F02_MIME_AUDIT_SECRET, requireDurableStorage: true,
      parseHeaders: env.R25_F02_MIME_WASM ? boundMimeHeaderParser(env.R25_F02_MIME_WASM) : undefined,
    }),
    authConfig: { signingSecret: env.PROD_AUTH_SIGNING_SECRET },
    preAuthenticate: true,
  });
  return api.fetch(c.req.raw, c.env);
}
