import { Hono, type Context } from 'hono';
import { requireAuthenticatedPrincipal } from '../../auth/prod_auth_guard.ts';
import {
  AiRouterBudgetError,
  AiRouterConflictError,
  AiRouterDlpRepository,
  type AiRoutingTraceRecord,
} from './r38_unified_ai_router_dlp_guardrails_adapter.ts';
import { validateCreateAiRouteInput } from './r38_unified_ai_router_dlp_guardrails_schema.ts';

export const R25_F10_ROUTE_BASE = '/api/v2/10minuteremail/r38-unified-ai-router-dlp-guardrails';

type RouterEnv = HonoCustomType['Bindings'] & {
  ENABLE_R25_F10_ROUTER_PREVIEW?: string;
  PROD_AUTH_SIGNING_SECRET?: string;
  R25_F10_TRACE_SIGNING_SECRET?: string;
};

class BodyLimitError extends Error {}

async function readBody(request: Request): Promise<unknown> {
  const max = 128 * 1024;
  if (Number(request.headers.get('content-length') ?? 0) > max) throw new BodyLimitError();
  const reader = request.body?.getReader();
  if (!reader) throw new SyntaxError();
  const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false });
  const parts: string[] = [];
  let bytes = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > max) throw new BodyLimitError();
      parts.push(decoder.decode(value, { stream: true }));
    }
    parts.push(decoder.decode());
    return JSON.parse(parts.join('')) as unknown;
  } catch (err) {
    await reader.cancel().catch(() => undefined);
    throw err;
  } finally {
    reader.releaseLock();
  }
}

function publicTrace(trace: AiRoutingTraceRecord) {
  const { id, taskType, status, version, createdAt, estimatedCostUsd, estimatedLatencyMs, dlpFindings, selectedModel, fallbackUsed } = trace;
  const previewState = status === 'completed' ? 'preview_computed' : status;
  // Old DLP-blocked traces may have carried a model suggestion. Do not expose it.
  return { id, taskType, status: previewState, version, createdAt, dlpFindings,
    selectedModel: status === 'blocked_dlp' ? null : selectedModel || null,
    fallbackUsed: status === 'blocked_dlp' ? false : fallbackUsed,
    estimatedCostUsd: status === 'blocked_dlp' ? 0 : estimatedCostUsd,
    estimatedLatencyMs: status === 'blocked_dlp' ? 0 : estimatedLatencyMs,
  };
}

const app = new Hono<HonoCustomType>();

async function handle(c: Context<HonoCustomType>, write: boolean): Promise<Response> {
  c.header('Cache-Control', 'no-store');
  const fail = (code: string, status: 400 | 401 | 403 | 404 | 409 | 413 | 415 | 422 | 503) =>
    c.json({ ok: false, error: { code } }, status);
  const env = c.env as RouterEnv;
  if (env.ENABLE_R25_F10_ROUTER_PREVIEW !== 'true') return fail('NOT_FOUND', 404);
  if (!env.PROD_AUTH_SIGNING_SECRET || env.PROD_AUTH_SIGNING_SECRET.trim().length < 32) {
    return fail('ROUTER_NOT_CONFIGURED', 503);
  }
  try {
    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: write ? 'editor' : 'viewer',
      requestedTenantId: c.req.query('tenantId'),
      config: { signingSecret: env.PROD_AUTH_SIGNING_SECRET },
    });
    if (!auth.ok) return auth.response;
    if (auth.principal.authMethod !== 'bearer_hmac') return fail('BEARER_REQUIRED', 401);
    if (!env.DB || !env.R25_F10_TRACE_SIGNING_SECRET || env.R25_F10_TRACE_SIGNING_SECRET.trim().length < 32) {
      return fail('ROUTER_NOT_CONFIGURED', 503);
    }
    const repo = new AiRouterDlpRepository(env.DB, env.R25_F10_TRACE_SIGNING_SECRET);
    const { tenantId, actorId } = auth.principal;
    const envelope = { ok: true, schemaVersion: 1, mode: 'local_preview', inferencePerformed: false } as const;
    if (!write) {
      const id = c.req.param('id');
      if (id) {
        const trace = await repo.getTrace(tenantId, id);
        return trace ? c.json({ ...envelope, trace: publicTrace(trace) }) : fail('NOT_FOUND', 404);
      }
      return c.json({ ...envelope, traces: (await repo.listTraces(tenantId, 25)).map(publicTrace) });
    }
    const key = c.req.header('idempotency-key')?.trim();
    if (!key || !/^[!-~]{1,128}$/.test(key) || key.includes(',')) return fail('INVALID_IDEMPOTENCY_KEY', 400);
    if (c.req.header('content-type')?.split(';', 1)[0]?.trim().toLowerCase() !== 'application/json') {
      return fail('EXPECTED_JSON', 415);
    }
    let payload: unknown;
    try {
      payload = await readBody(c.req.raw);
    } catch (err) {
      return err instanceof BodyLimitError ? fail('BODY_TOO_LARGE', 413) : fail('INVALID_JSON', 400);
    }
    if (!payload || typeof payload !== 'object' || !('schemaVersion' in payload) || payload.schemaVersion !== 1) {
      return fail('UNSUPPORTED_SCHEMA_VERSION', 400);
    }
    if ('tenantId' in payload && payload.tenantId !== tenantId) return fail('TENANT_MISMATCH', 403);
    const checked = validateCreateAiRouteInput(payload);
    if (!checked.ok) return fail('INVALID_ROUTING_INPUT', 400);
    const { record, replayed } = await repo.routeAndPersist(tenantId, actorId, checked.value, key);
    return c.json({ ...envelope, trace: publicTrace(record), replayed }, replayed ? 200 : 201);
  } catch (error) {
    if (error instanceof AiRouterBudgetError) return fail('NO_MODEL_WITHIN_BUDGET', 422);
    if (error instanceof AiRouterConflictError) return fail('ROUTER_CONFLICT', 409);
    return fail('ROUTER_STORAGE_UNAVAILABLE', 503);
  }
}

app.post(`${R25_F10_ROUTE_BASE}/preview`, (c) => handle(c, true));
app.get(`${R25_F10_ROUTE_BASE}/traces`, (c) => handle(c, false));
app.get(`${R25_F10_ROUTE_BASE}/traces/:id`, (c) => handle(c, false));
app.notFound((c) => c.json({ ok: false, error: { code: 'NOT_FOUND' } }, 404, { 'Cache-Control': 'no-store' }));

export function serveAiRouterPreview(c: Context<HonoCustomType>) {
  return app.fetch(c.req.raw, c.env);
}
