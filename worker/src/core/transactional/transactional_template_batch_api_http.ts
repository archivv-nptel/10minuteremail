import { Hono, type Context } from 'hono';
import { streamSSE } from 'hono/streaming';
import { requireAuthenticatedPrincipal } from '../../auth/prod_auth_guard.ts';
import {
  TransactionalBatchRepository,
  TransactionalConflictError,
  TransactionalNotFoundError,
} from './transactional_template_batch_api_adapter.ts';
import {
  R25_F07_ROUTE_BASE,
  validateCreateBatchInput,
  type TransactionalBatchRecord,
} from './transactional_template_batch_api_schema.ts';

import { TransactionalRenderBudgetError } from './transactional_template_batch_api_service.ts';

const MAX_BODY_BYTES = 512 * 1024;
const MAX_RENDER_WORK = 2 * 1024 * 1024;

type BatchEnv = HonoCustomType['Bindings'] & {
  ENABLE_R25_F07_BATCH_API?: string;
  PROD_AUTH_SIGNING_SECRET?: string;
  R25_F07_WEBHOOK_SIGNING_SECRET?: string;
};

class BodyLimitError extends Error {}

async function readPayload(request: Request): Promise<unknown> {
  const declared = request.headers.get('content-length');
  if (declared !== null && Number(declared) > MAX_BODY_BYTES) throw new BodyLimitError();
  if (!request.body) throw new SyntaxError();
  const reader = request.body.getReader();
  const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false });
  let total = 0;
  const parts: string[] = [];
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_BODY_BYTES) throw new BodyLimitError();
      parts.push(decoder.decode(value, { stream: true }));
    }
    parts.push(decoder.decode());
    return JSON.parse(parts.join('')) as unknown;
  } catch (error) {
    await reader.cancel().catch(() => undefined);
    throw error;
  } finally {
    reader.releaseLock();
  }
}

function summary(batch: TransactionalBatchRecord) {
  const { id, templateName, renderedCount, status, version, createdAt, updatedAt } = batch;
  return { id, templateName, renderedCount, status, version, createdAt, updatedAt };
}

const batchApi = new Hono<HonoCustomType>();
batchApi.all(R25_F07_ROUTE_BASE, (c) => handleRequest(c, false));
batchApi.all(`${R25_F07_ROUTE_BASE}/:id`, (c) => handleRequest(c, false));
batchApi.get(`${R25_F07_ROUTE_BASE}/:id/progress`, (c) => handleRequest(c, true));
batchApi.notFound((c) => c.json({ ok: false, error: { code: 'NOT_FOUND' } }, 404, { 'Cache-Control': 'no-store' }));

export function serveTransactionalBatchApi(c: Context<HonoCustomType>) {
  return batchApi.fetch(c.req.raw, c.env);
}

async function handleRequest(c: Context<HonoCustomType>, isProgress: boolean): Promise<Response> {
  c.header('Cache-Control', 'no-store');
  const error = (code: string, status: 400 | 401 | 403 | 404 | 409 | 413 | 415 | 503) =>
    c.json({ ok: false, error: { code } }, status);
  const env = c.env as BatchEnv;
  if (env.ENABLE_R25_F07_BATCH_API !== 'true') return error('NOT_FOUND', 404);
  const request = c.req.raw;
  const id = c.req.param('id');
  const isRead = request.method === 'GET';
  if (isProgress && !isRead) return error('NOT_FOUND', 404);
  if (!(isRead || (!id && request.method === 'POST') || (id && request.method === 'DELETE'))) {
    return error('NOT_FOUND', 404);
  }

  try {
    if (!env.PROD_AUTH_SIGNING_SECRET || env.PROD_AUTH_SIGNING_SECRET.trim().length < 32) {
      return error('BATCH_STORAGE_UNAVAILABLE', 503);
    }
    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: isRead ? 'viewer' : 'editor',
      requestedTenantId: c.req.query('tenantId'),
      config: { signingSecret: env.PROD_AUTH_SIGNING_SECRET },
    });
    if (!auth.ok) return auth.response;
    if (auth.principal.authMethod !== 'bearer_hmac') return error('BEARER_REQUIRED', 401);
    if (!env.DB || !env.R25_F07_WEBHOOK_SIGNING_SECRET ||
        env.R25_F07_WEBHOOK_SIGNING_SECRET.trim().length < 32) {
      return error('BATCH_STORAGE_UNAVAILABLE', 503);
    }
    const { tenantId, actorId } = auth.principal;
    const repo = new TransactionalBatchRepository(env.DB, env.R25_F07_WEBHOOK_SIGNING_SECRET);
    const metadata = { ok: true, schemaVersion: 1, deliveryConfigured: false } as const;
    if (isProgress && id) {
      const initial = await repo.getProgress(tenantId, id);
      if (!initial || initial.deletedAt) return error('NOT_FOUND', 404);
      const response = streamSSE(c, async (stream) => {
        let progress = initial;
        await stream.writeSSE({ event: 'progress', id: String(progress.version), data: JSON.stringify(progress) });
        for (let i = 0; i < 10 && !stream.aborted; i += 1) {
          await stream.sleep(1_000);
          if (stream.aborted || Date.now() >= auth.principal.expiresAtSec * 1000) return;
          try {
            const current = await repo.getProgress(tenantId, id);
            if (!current) return;
            if (current.version !== progress.version) {
              progress = current;
              await stream.writeSSE({ event: 'progress', id: String(progress.version), data: JSON.stringify(progress) });
            }
            if (current.deletedAt) return;
          } catch {
            await stream.writeSSE({ event: 'unavailable', data: '{"code":"BATCH_STORAGE_UNAVAILABLE"}' });
            return;
          }
        }
      });
      response.headers.set('Cache-Control', 'no-store');
      return response;
    }
    if (isRead) {
      if (!id) return c.json({ ...metadata, batches: (await repo.listBatches(tenantId, 25)).map(summary) });
      const batch = await repo.getBatch(tenantId, id);
      return batch ? c.json({ ...metadata, batch: summary(batch) }) : error('NOT_FOUND', 404);
    }
    if (request.method === 'DELETE' && id) {
      const batch = await repo.deleteBatch(tenantId, actorId, id);
      return c.json({ ...metadata, batch: summary(batch) });
    }
    const idem = request.headers.get('idempotency-key')?.trim();
    if (!idem || !/^[!-~]{1,128}$/.test(idem) || idem.includes(',')) {
      return error('INVALID_IDEMPOTENCY_KEY', 400);
    }
    if (request.headers.get('content-type')?.split(';', 1)[0]?.trim().toLowerCase() !== 'application/json') {
      return error('EXPECTED_JSON', 415);
    }
    let body: unknown;
    try {
      body = await readPayload(request);
    } catch (err) {
      return err instanceof BodyLimitError ? error('BODY_TOO_LARGE', 413) : error('INVALID_JSON', 400);
    }
    if (!body || typeof body !== 'object' || !('schemaVersion' in body) || body.schemaVersion !== 1) {
      return error('UNSUPPORTED_SCHEMA_VERSION', 400);
    }
    if ('tenantId' in body && body.tenantId !== tenantId) return error('TENANT_MISMATCH', 403);
    const validated = validateCreateBatchInput(body);
    if (!validated.ok) return error(validated.code, 400);
    const { htmlTemplate, subjectTemplate, recipients } = validated.value;
    if ((htmlTemplate.length + subjectTemplate.length) * recipients.length > MAX_RENDER_WORK) {
      return error('RENDER_BUDGET_EXCEEDED', 413);
    }
    const result = await repo.createBatch(tenantId, actorId, validated.value, idem);
    return c.json({ ...metadata, replayed: result.replayed, batch: summary(result.batch) }, result.replayed ? 200 : 201);
  } catch (err) {
    if (err instanceof TransactionalNotFoundError) return error('NOT_FOUND', 404);
    if (err instanceof TransactionalRenderBudgetError) return error('RENDER_BUDGET_EXCEEDED', 413);
    if (err instanceof TransactionalConflictError) return error('BATCH_CONFLICT', 409);
    return error('BATCH_STORAGE_UNAVAILABLE', 503);
  }
}
