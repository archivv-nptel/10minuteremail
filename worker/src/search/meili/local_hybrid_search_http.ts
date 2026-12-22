import { Hono } from 'hono';
import { bodyLimit } from 'hono/body-limit';
import { requireAuthenticatedPrincipal } from '../../auth/prod_auth_guard.ts';
import {
  HybridSearchAdapterRepository,
  HybridSearchCapacityError,
  HybridSearchInputError,
} from './r24_hybrid_lexical_vector_search_adapter_adapter.ts';
import { validateHybridSearchInput } from './r24_hybrid_lexical_vector_search_adapter_schema.ts';

export const LOCAL_SEARCH_ROUTE = '/api/v2/10minuteremail/r24-hybrid-lexical-vector-search-adapter';
import type { AuthenticatedPrincipal } from '../../auth/prod_auth_guard.ts';

type Bindings = {
  DB?: D1Database;
  R25_F14_LOCAL_SEARCH?: string;
  R25_F14_SEARCH_SIGNING_SECRET?: string;
  PROD_AUTH_SIGNING_SECRET?: string;
};

const app = new Hono<{ Bindings: Bindings; Variables: { searchPrincipal: AuthenticatedPrincipal } }>();

app.use('*', async (c, next) => {
  c.header('Cache-Control', 'no-store');
  if (c.env?.R25_F14_LOCAL_SEARCH !== 'true') return c.notFound();
  const secret = c.env.PROD_AUTH_SIGNING_SECRET;
  if (typeof secret !== 'string' || secret.trim().length < 16) {
    return c.json({ ok: false, error: { code: 'SEARCH_UNAVAILABLE' } }, 503);
  }
  const auth = await requireAuthenticatedPrincipal(c, {
    requiredRole: 'admin',
    requestedTenantId: c.req.query('tenantId'),
    config: { signingSecret: secret },
  });
  if (!auth.ok) return auth.response;
  c.set('searchPrincipal', auth.principal);
  await next();
});

app.post(LOCAL_SEARCH_ROUTE, bodyLimit({
  maxSize: 24 * 1024,
  onError: (c) => c.json({ ok: false, error: { code: 'SEARCH_REQUEST_TOO_LARGE' } }, 413),
}), async (c) => {
  const principal = c.get('searchPrincipal');
  const key = c.env.R25_F14_SEARCH_SIGNING_SECRET;
  if (!c.env.DB || typeof key !== 'string' || key.trim().length < 16) {
    return c.json({ ok: false, error: { code: 'SEARCH_UNAVAILABLE' } }, 503);
  }
  let body: unknown;
  try { body = await c.req.json(); } catch {
    return c.json({ ok: false, error: { code: 'MALFORMED_JSON' } }, 400);
  }
  if (body && typeof body === 'object' && 'tenantId' in body && body.tenantId !== principal.tenantId) {
    return c.json({ ok: false, error: { code: 'TENANT_MISMATCH' } }, 403);
  }
  const input = validateHybridSearchInput(body);
  if (!input.ok) return c.json({ ok: false, error: { code: input.code } }, 400);
  try {
    const result = await new HybridSearchAdapterRepository(c.env.DB, key)
      .hybridSearch(principal.tenantId, input.value);
    return c.json({
      ok: true, mode: 'local', totalCandidates: result.totalCandidates,
      results: result.results.map(({ id, indexName, documentId, title, rrfScore }) =>
        ({ id, indexName, documentId, title, rrfScore })),
    });
  } catch (err) {
    if (err instanceof HybridSearchInputError) return c.json({ ok: false, error: { code: err.code } }, 400);
    if (err instanceof HybridSearchCapacityError) return c.json({ ok: false, error: { code: err.code } }, 503);
    return c.json({ ok: false, error: { code: 'SEARCH_UNAVAILABLE' } }, 503);
  }
});

export function serveLocalHybridSearch(request: Request, env: Bindings): Promise<Response> {
  return Promise.resolve(app.fetch(request, env));
}
