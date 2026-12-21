import { Hono, type Context } from 'hono';
import { requireAuthenticatedPrincipal } from '../prod_auth_guard.ts';
import {
  RebacConflictError,
  RebacNotFoundError,
  RebacTenantIsolationRepository,
} from './r22_authzed_rebac_tenant_isolation_adapter.ts';
import {
  R25_F09_ROUTE_BASE,
  validateCheckPermissionInput,
  validateCreateTupleInput,
  validateUpdateTupleInput,
  type RebacTupleRecord,
} from './r22_authzed_rebac_tenant_isolation_schema.ts';

type RebacEnv = HonoCustomType['Bindings'] & {
  ENABLE_R25_F09_REBAC_API?: string;
  PROD_AUTH_SIGNING_SECRET?: string;
  R25_F09_TUPLE_SIGNING_SECRET?: string;
};

class PayloadLimitError extends Error {}

async function readPayload(request: Request): Promise<unknown> {
  const max = 8192;
  if (Number(request.headers.get('content-length') ?? 0) > max) throw new PayloadLimitError();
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
      if (bytes > max) throw new PayloadLimitError();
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

function publicTuple(tuple: RebacTupleRecord) {
  const { id, objectType, objectId, relation, subjectType, subjectId, effect, status, version } = tuple;
  return { id, objectType, objectId, relation, subjectType, subjectId, effect, status, version };
}

type Action = 'check' | 'create' | 'update' | 'delete';

async function handle(c: Context<HonoCustomType>, action: Action): Promise<Response> {
  c.header('Cache-Control', 'no-store');
  const fail = (code: string, status: 400 | 401 | 403 | 404 | 409 | 413 | 415 | 503) =>
    c.json({ ok: false, error: { code } }, status);
  const env = c.env as RebacEnv;
  if (env.ENABLE_R25_F09_REBAC_API !== 'true') return fail('NOT_FOUND', 404);
  if (!env.PROD_AUTH_SIGNING_SECRET || env.PROD_AUTH_SIGNING_SECRET.trim().length < 32) {
    return fail('POLICY_AUTHORITY_UNAVAILABLE', 503);
  }
  try {
    const auth = await requireAuthenticatedPrincipal(c, {
      requiredRole: action === 'check' ? 'viewer' : 'admin',
      requestedTenantId: c.req.query('tenantId'),
      config: { signingSecret: env.PROD_AUTH_SIGNING_SECRET },
    });
    if (!auth.ok) return auth.response;
    if (auth.principal.authMethod !== 'bearer_hmac') return fail('BEARER_REQUIRED', 401);
    if (!env.DB || !env.R25_F09_TUPLE_SIGNING_SECRET || env.R25_F09_TUPLE_SIGNING_SECRET.trim().length < 32) {
      return fail('POLICY_AUTHORITY_UNAVAILABLE', 503);
    }
    const { actorId, tenantId } = auth.principal;
    const repo = new RebacTenantIsolationRepository(env.DB, env.R25_F09_TUPLE_SIGNING_SECRET);
    const base = { ok: true, schemaVersion: 1, authority: 'tenant-d1' } as const;
    if (action === 'delete') {
      const id = c.req.param('id');
      if (!id) return fail('NOT_FOUND', 404);
      return c.json({ ...base, tuple: publicTuple(await repo.deleteTuple(tenantId, actorId, id)) });
    }
    if (c.req.header('content-type')?.split(';', 1)[0]?.trim().toLowerCase() !== 'application/json') {
      return fail('EXPECTED_JSON', 415);
    }
    let body: unknown;
    try {
      body = await readPayload(c.req.raw);
    } catch (err) {
      return err instanceof PayloadLimitError ? fail('BODY_TOO_LARGE', 413) : fail('INVALID_JSON', 400);
    }
    if (!body || typeof body !== 'object' || !('schemaVersion' in body) || body.schemaVersion !== 1) {
      return fail('UNSUPPORTED_SCHEMA_VERSION', 400);
    }
    if ('tenantId' in body && body.tenantId !== tenantId) return fail('TENANT_MISMATCH', 403);

    if (action === 'check') {
      if (('subjectId' in body && body.subjectId !== actorId) ||
          ('subjectType' in body && body.subjectType !== 'user')) return fail('SELF_CHECK_ONLY', 403);
      const validated = validateCheckPermissionInput({ ...body, subjectType: 'user', subjectId: actorId });
      if (!validated.ok) return fail(validated.code, 400);
      const { allowed, reason } = await repo.checkPermission(tenantId, validated.value);
      if (reason === 'POLICY_LIMIT' || reason === 'TRAVERSAL_LIMIT' || reason === 'UNSUPPORTED_POLICY') {
        return fail('POLICY_EVALUATION_INCOMPLETE', 503);
      }
      return c.json({ ...base, allowed });
    }
    if (action === 'update') {
      const validated = validateUpdateTupleInput(body);
      if (!validated.ok) return fail(validated.code, 400);
      const id = c.req.param('id');
      if (!id) return fail('NOT_FOUND', 404);
      if (validated.value.relation === 'parent') return fail('UNSUPPORTED_RELATION', 400);
      if (validated.value.relation === 'member') {
        const current = await repo.getTuple(tenantId, id);
        if (!current) return fail('NOT_FOUND', 404);
        if (current.objectType !== 'group') return fail('MEMBERSHIP_REQUIRES_GROUP', 400);
      }
      return c.json({ ...base, tuple: publicTuple(await repo.updateTuple(tenantId, actorId, id, validated.value)) });
    }
    const key = c.req.header('idempotency-key')?.trim();
    if (!key || !/^[!-~]{1,128}$/.test(key) || key.includes(',')) return fail('INVALID_IDEMPOTENCY_KEY', 400);
    const validated = validateCreateTupleInput(body);
    if (!validated.ok) return fail(validated.code, 400);
    if (validated.value.relation === 'parent') return fail('UNSUPPORTED_RELATION', 400);
    if (validated.value.relation === 'member' && validated.value.objectType !== 'group') {
      return fail('MEMBERSHIP_REQUIRES_GROUP', 400);
    }
    const { tuple, replayed } = await repo.createTuple(tenantId, actorId, validated.value, key);
    return c.json({ ...base, tuple: publicTuple(tuple), replayed }, replayed ? 200 : 201);
  } catch (err) {
    if (err instanceof RebacNotFoundError) return fail(err.code, 404);
    if (err instanceof RebacConflictError) return fail(err.code, 409);
    return fail('POLICY_AUTHORITY_UNAVAILABLE', 503);
  }
}

const app = new Hono<HonoCustomType>();
app.post(`${R25_F09_ROUTE_BASE}/check`, (c) => handle(c, 'check'));
app.post(`${R25_F09_ROUTE_BASE}/tuples`, (c) => handle(c, 'create'));
app.patch(`${R25_F09_ROUTE_BASE}/tuples/:id`, (c) => handle(c, 'update'));
app.delete(`${R25_F09_ROUTE_BASE}/tuples/:id`, (c) => handle(c, 'delete'));
app.notFound((c) => c.json({ ok: false, error: { code: 'NOT_FOUND' } }, 404, { 'Cache-Control': 'no-store' }));

export function serveRebacApi(c: Context<HonoCustomType>) {
  return app.fetch(c.req.raw, c.env);
}
