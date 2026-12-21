import { Hono, type Context } from 'hono';
import { streamSSE } from 'hono/streaming';
import { requireAuthenticatedPrincipal } from '../../auth/prod_auth_guard.ts';
import {
  JmapBridgeConflictError,
  JmapBridgeNotFoundError,
  JmapBridgeValidationError,
  JmapImapBridgeRepository,
} from './jmap_imap_edge_bridge_protocol_adapter.ts';
import {
  R25_F08_ROUTE_BASE,
  validateCreateBridgeSessionInput,
  validateUpdateBridgeSessionInput,
  type BridgeSessionRecord,
} from './jmap_imap_edge_bridge_protocol_schema.ts';

type BridgeEnv = HonoCustomType['Bindings'] & {
  ENABLE_R25_F08_SESSION_API?: string;
  PROD_AUTH_SIGNING_SECRET?: string;
  R25_F08_SESSION_SIGNING_SECRET?: string;
};

class SizeLimitError extends Error {}

async function readJson(request: Request): Promise<unknown> {
  const maxBytes = 16 * 1024;
  if (Number(request.headers.get('content-length') ?? 0) > maxBytes) throw new SizeLimitError();
  const reader = request.body?.getReader();
  if (!reader) throw new SyntaxError();
  const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false });
  const chunks: string[] = [];
  let bytes = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > maxBytes) throw new SizeLimitError();
      chunks.push(decoder.decode(value, { stream: true }));
    }
    chunks.push(decoder.decode());
    return JSON.parse(chunks.join('')) as unknown;
  } catch (error) {
    await reader.cancel().catch(() => undefined);
    throw error;
  } finally {
    reader.releaseLock();
  }
}

function publicSession(session: BridgeSessionRecord) {
  const { id, status, version, protocol, cpuQuotaMs, ramQuotaMb, highestModseq, updatedAt } = session;
  return { id, status, version, protocol, requestedCpuQuotaMs: cpuQuotaMs, requestedRamQuotaMb: ramQuotaMb, highestModseq, updatedAt };
}

const app = new Hono<HonoCustomType>();

async function handle(c: Context<HonoCustomType>, progress = false): Promise<Response> {
  c.header('Cache-Control', 'no-store');
  const error = (code: string, status: 400 | 401 | 403 | 404 | 409 | 413 | 415 | 503) =>
    c.json({ ok: false, error: { code } }, status);
  const env = c.env as BridgeEnv;
  if (env.ENABLE_R25_F08_SESSION_API !== 'true') return error('NOT_FOUND', 404);
  const method = c.req.method;
  const id = c.req.param('id');
  const isRead = method === 'GET';
  if (!(isRead || (!id && method === 'POST') || (id && (method === 'PATCH' || method === 'DELETE')))) {
    return error('NOT_FOUND', 404);
  }
  if (!env.PROD_AUTH_SIGNING_SECRET || env.PROD_AUTH_SIGNING_SECRET.trim().length < 32) {
    return error('BRIDGE_NOT_CONFIGURED', 503);
  }

  try {
    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: isRead ? 'viewer' : 'editor',
      requestedTenantId: c.req.query('tenantId'),
      config: { signingSecret: env.PROD_AUTH_SIGNING_SECRET },
    });
    if (!auth.ok) return auth.response;
    if (auth.principal.authMethod !== 'bearer_hmac') return error('BEARER_REQUIRED', 401);
    if (!env.DB || !env.R25_F08_SESSION_SIGNING_SECRET || env.R25_F08_SESSION_SIGNING_SECRET.trim().length < 32) {
      return error('BRIDGE_NOT_CONFIGURED', 503);
    }
    const { tenantId, actorId, expiresAtSec } = auth.principal;
    const repo = new JmapImapBridgeRepository(env.DB, env.R25_F08_SESSION_SIGNING_SECRET);
    const envelope = { ok: true, schemaVersion: 1, mailboxTransportConfigured: false, runtimeQuotasEnforced: false } as const;
    if (progress && id) {
      const initial = await repo.getSession(tenantId, id);
      if (!initial) return error('NOT_FOUND', 404);
      const response = streamSSE(c, async (stream) => {
        let version = initial.version;
        await stream.writeSSE({ event: 'progress', data: JSON.stringify(publicSession(initial)) });
        for (let i = 0; i < 10 && !stream.aborted; i += 1) {
          await stream.sleep(1000);
          if (stream.aborted || Date.now() >= expiresAtSec * 1000) return;
          try {
            const row = await repo.getSession(tenantId, id);
            if (!row) {
              await stream.writeSSE({ event: 'removed', data: '{}' });
              return;
            }
            if (row.version !== version) {
              version = row.version;
              await stream.writeSSE({ event: 'progress', data: JSON.stringify(publicSession(row)) });
            }
          } catch {
            await stream.writeSSE({ event: 'unavailable', data: '{}' });
            return;
          }
        }
      });
      response.headers.set('Cache-Control', 'no-store');
      return response;
    }
    if (isRead) {
      if (!id) return c.json({ ...envelope, sessions: (await repo.listSessions(tenantId, 25)).map(publicSession) });
      const row = await repo.getSession(tenantId, id);
      return row ? c.json({ ...envelope, session: publicSession(row) }) : error('NOT_FOUND', 404);
    }
    if (id && method === 'DELETE') {
      return await repo.deleteSession(tenantId, actorId, id)
        ? c.json({ ...envelope, removed: true }) : error('NOT_FOUND', 404);
    }
    if (c.req.header('content-type')?.split(';', 1)[0]?.trim().toLowerCase() !== 'application/json') {
      return error('EXPECTED_JSON', 415);
    }
    let body: unknown;
    try {
      body = await readJson(c.req.raw);
    } catch (err) {
      return err instanceof SizeLimitError ? error('BODY_TOO_LARGE', 413) : error('INVALID_JSON', 400);
    }
    if (!body || typeof body !== 'object' || !('schemaVersion' in body) || body.schemaVersion !== 1) {
      return error('UNSUPPORTED_SCHEMA_VERSION', 400);
    }
    if ('tenantId' in body && body.tenantId !== tenantId) return error('TENANT_MISMATCH', 403);
    if (id && method === 'PATCH') {
      const validated = validateUpdateBridgeSessionInput(body);
      if (!validated.ok) return error(validated.code, 400);
      return c.json({ ...envelope, session: publicSession(await repo.updateSession(tenantId, actorId, id, validated.value)) });
    }
    const key = c.req.header('idempotency-key')?.trim();
    if (!key || !/^[!-~]{1,128}$/.test(key) || key.includes(',')) return error('INVALID_IDEMPOTENCY_KEY', 400);
    const validated = validateCreateBridgeSessionInput(body);
    if (!validated.ok) return error(validated.code, 400);
    const { session, replayed } = await repo.createSession(tenantId, actorId, validated.value, key);
    return c.json({ ...envelope, session: publicSession(session), replayed }, replayed ? 200 : 201);
  } catch (err) {
    if (err instanceof JmapBridgeConflictError) return error(err.code, 409);
    if (err instanceof JmapBridgeNotFoundError) return error(err.code, 404);
    if (err instanceof JmapBridgeValidationError) return error(err.code, 400);
    return error('BRIDGE_STORAGE_UNAVAILABLE', 503);
  }
}

app.all(R25_F08_ROUTE_BASE, (c) => handle(c));
app.all(`${R25_F08_ROUTE_BASE}/:id`, (c) => handle(c));
app.get(`${R25_F08_ROUTE_BASE}/:id/progress`, (c) => handle(c, true));
app.notFound((c) => c.json({ ok: false, error: { code: 'NOT_FOUND' } }, 404, { 'Cache-Control': 'no-store' }));

export function serveBridgeSessionApi(c: Context<HonoCustomType>) {
  return app.fetch(c.req.raw, c.env);
}
