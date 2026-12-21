import { Hono, type Context } from 'hono';
import { requireAuthenticatedPrincipal } from '../../auth/prod_auth_guard.ts';
import {
  TelemetryConflictError,
  TelemetryNotFoundError,
  TelemetrySloRepository,
} from './r07_telemetry_error_usage_metering_hook_adapter.ts';
import {
  validateIngestTelemetryInput,
  validateUpdateTelemetryInput,
  type TelemetrySloWindowRecord,
} from './r07_telemetry_error_usage_metering_hook_schema.ts';

export const R25_F11_ROUTE_BASE = '/api/v2/10minuteremail/r07-telemetry-error-usage-metering-hook';
type MeterEnv = HonoCustomType['Bindings'] & {
  ENABLE_R25_F11_LOCAL_METERING?: string;
  PROD_AUTH_SIGNING_SECRET?: string;
  R25_F11_METER_SIGNING_SECRET?: string;
};
type Action = 'read' | 'ingest' | 'update' | 'delete';
class PayloadLimitError extends Error {}

async function readPayload(request: Request): Promise<unknown> {
  const limit = 4096;
  if (Number(request.headers.get('content-length') ?? 0) > limit) throw new PayloadLimitError();
  const reader = request.body?.getReader();
  if (!reader) throw new SyntaxError();
  const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false });
  let bytes = 0;
  const chunks: string[] = [];
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > limit) throw new PayloadLimitError();
      chunks.push(decoder.decode(value, { stream: true }));
    }
    chunks.push(decoder.decode());
    return JSON.parse(chunks.join('')) as unknown;
  } catch (err) {
    await reader.cancel().catch(() => undefined);
    throw err;
  } finally {
    reader.releaseLock();
  }
}

function publicWindow(window: TelemetrySloWindowRecord) {
  const { id, serviceName, latencyMs, errorCount, costUsd, sampled, samplingReason, sloBurnRate, status, version, createdAt } = window;
  return { id, serviceName, latencyMs, errorCount, costUsd, sampled, samplingReason, sloBurnRate, status, version, createdAt };
}

const INGEST_FIELDS = new Set(['schemaVersion', 'serviceName', 'traceId', 'spanName', 'latencyMs',
  'errorCount', 'costUsd', 'headSampleRate', 'latencyThresholdMs', 'costAnomalyThresholdUsd']);
const UPDATE_FIELDS = new Set(['schemaVersion', 'status', 'expectedVersion']);

async function handle(c: Context<HonoCustomType>, action: Action): Promise<Response> {
  c.header('Cache-Control', 'no-store');
  const fail = (code: string, status: 400 | 401 | 403 | 404 | 409 | 413 | 415 | 503) =>
    c.json({ ok: false, error: { code } }, status);
  const env = c.env as MeterEnv;
  if (env.ENABLE_R25_F11_LOCAL_METERING !== 'true') return fail('NOT_FOUND', 404);
  if (!env.PROD_AUTH_SIGNING_SECRET || env.PROD_AUTH_SIGNING_SECRET.trim().length < 32) {
    return fail('TELEMETRY_NOT_CONFIGURED', 503);
  }
  try {
    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: action === 'delete' ? 'admin' : action === 'read' ? 'viewer' : 'editor',
      requestedTenantId: c.req.query('tenantId'),
      config: { signingSecret: env.PROD_AUTH_SIGNING_SECRET },
    });
    if (!auth.ok) return auth.response;
    if (auth.principal.authMethod !== 'bearer_hmac') return fail('BEARER_REQUIRED', 401);
    if (!env.DB || !env.R25_F11_METER_SIGNING_SECRET || env.R25_F11_METER_SIGNING_SECRET.trim().length < 32) {
      return fail('TELEMETRY_NOT_CONFIGURED', 503);
    }
    const { tenantId, actorId } = auth.principal;
    const repo = new TelemetrySloRepository(env.DB, env.R25_F11_METER_SIGNING_SECRET);
    const result = { ok: true, schemaVersion: 1, mode: 'local_metering', exportEnabled: false } as const;
    const id = c.req.param('id');
    if (action === 'read') {
      if (!id) return c.json({ ...result, windows: (await repo.listWindows(tenantId, 25)).map(publicWindow) });
      const record = await repo.getWindow(tenantId, id);
      return record ? c.json({ ...result, window: publicWindow(record) }) : fail('NOT_FOUND', 404);
    }
    if (action === 'delete') {
      if (!id) return fail('NOT_FOUND', 404);
      await repo.deleteWindow(tenantId, actorId, id);
      return c.json({ ...result, deleted: true });
    }
    if (c.req.header('content-type')?.split(';', 1)[0]?.trim().toLowerCase() !== 'application/json') {
      return fail('EXPECTED_JSON', 415);
    }
    let raw: unknown;
    try {
      raw = await readPayload(c.req.raw);
    } catch (err) {
      return err instanceof PayloadLimitError ? fail('BODY_TOO_LARGE', 413) : fail('INVALID_JSON', 400);
    }
    if (!raw || typeof raw !== 'object' || !('schemaVersion' in raw) || raw.schemaVersion !== 1) {
      return fail('UNSUPPORTED_SCHEMA_VERSION', 400);
    }
    const accepted = action === 'ingest' ? INGEST_FIELDS : UPDATE_FIELDS;
    if (Object.keys(raw).some((key) => !accepted.has(key))) return fail('UNSUPPORTED_TELEMETRY_FIELD', 400);

    if (action === 'update') {
      if (!id) return fail('NOT_FOUND', 404);
      const input = validateUpdateTelemetryInput(raw);
      if (!input.ok) return fail(input.code, 400);
      return c.json({ ...result, window: publicWindow(await repo.updateWindow(tenantId, actorId, id, input.value)) });
    }
    const key = c.req.header('idempotency-key')?.trim();
    if (!key || !/^[A-Za-z0-9._-]{1,128}$/.test(key)) return fail('INVALID_IDEMPOTENCY_KEY', 400);
    const input = validateIngestTelemetryInput(raw);
    if (!input.ok) return fail(input.code, 400);
    const { serviceName, spanName, traceId } = input.value;
    // Keep identifiers structural. Do not accept email addresses, URL paths, request bodies,
    // arbitrary attributes, stack traces, or human-readable error messages.
    if (![serviceName, spanName].every((name) => /^[a-z][a-z0-9_.-]{0,63}$/.test(name)) ||
        !/^[0-9a-f]{32}$/.test(traceId) || /^0+$/.test(traceId)) return fail('INVALID_TELEMETRY_IDENTIFIER', 400);
    const { record, replayed } = await repo.ingestWindow(tenantId, actorId, input.value, key);
    return c.json({ ...result, window: publicWindow(record), replayed }, replayed ? 200 : 201);
  } catch (err) {
    if (err instanceof TelemetryNotFoundError) return fail('NOT_FOUND', 404);
    if (err instanceof TelemetryConflictError) return fail('WINDOW_CONFLICT', 409);
    return fail('TELEMETRY_STORAGE_UNAVAILABLE', 503);
  }
}

const app = new Hono<HonoCustomType>();
app.get(`${R25_F11_ROUTE_BASE}/windows`, (c) => handle(c, 'read'));
app.get(`${R25_F11_ROUTE_BASE}/windows/:id`, (c) => handle(c, 'read'));
app.post(`${R25_F11_ROUTE_BASE}/windows`, (c) => handle(c, 'ingest'));
app.patch(`${R25_F11_ROUTE_BASE}/windows/:id`, (c) => handle(c, 'update'));
app.delete(`${R25_F11_ROUTE_BASE}/windows/:id`, (c) => handle(c, 'delete'));
app.notFound((c) => c.json({ ok: false, error: { code: 'NOT_FOUND' } }, 404, { 'Cache-Control': 'no-store' }));

export function serveLocalTelemetry(c: Context<HonoCustomType>) {
  return app.fetch(c.req.raw, c.env);
}
