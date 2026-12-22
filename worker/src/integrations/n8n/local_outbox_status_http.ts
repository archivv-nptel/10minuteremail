import type { Context } from 'hono';
import { requireAuthenticatedPrincipal } from '../../auth/prod_auth_guard.ts';
import { CLOUD_EVENT_DELIVERY_STATES } from './r03_cloudevents_durable_workflow_bridge_schema.ts';

export const LOCAL_OUTBOX_STATUS_ROUTE = '/api/v2/10minuteremail/r03-cloudevents-durable-workflow-bridge/status';
export const STATUS_SAMPLE_LIMIT = 100;

export async function serveLocalOutboxStatus(c: Context<HonoCustomType>): Promise<Response> {
  c.header('Cache-Control', 'no-store');
  const env = c.env as HonoCustomType['Bindings'] & {
    R25_F13_LOCAL_OUTBOX_STATUS?: string;
    PROD_AUTH_SIGNING_SECRET?: string;
  };
  if (env?.R25_F13_LOCAL_OUTBOX_STATUS !== 'true') return c.notFound();
  const unavailable = () => c.json({ ok: false, error: { code: 'OUTBOX_STATUS_UNAVAILABLE' } }, 503);
  const secret = env.PROD_AUTH_SIGNING_SECRET;
  if (typeof secret !== 'string' || secret.trim().length < 16 || !env.DB) return unavailable();
  const auth = await requireAuthenticatedPrincipal(c, {
    requiredRole: 'admin',
    requestedTenantId: c.req.query('tenantId'),
    config: { signingSecret: secret },
  });
  if (!auth.ok) return auth.response;

  try {
    const result = await env.DB.prepare(
      `SELECT delivery_state FROM f13_cloudevents_outbox
       WHERE tenant_id = ? AND deleted_at IS NULL
       ORDER BY updated_at DESC, id DESC LIMIT ?`,
    ).bind(auth.principal.tenantId, STATUS_SAMPLE_LIMIT + 1).all<{ delivery_state: string }>();
    if (!result.success) return unavailable();
    const counts = { pending: 0, dispatched: 0, delivered: 0, dead_letter: 0, unknown: 0 };
    const sample = result.results.slice(0, STATUS_SAMPLE_LIMIT);
    for (const row of sample) {
      const state = CLOUD_EVENT_DELIVERY_STATES.find((value) => value === row.delivery_state) ?? 'unknown';
      counts[state] += 1;
    }
    return c.json({
      ok: true,
      mode: 'status-only',
      sampled: sample.length,
      truncated: result.results.length > STATUS_SAMPLE_LIMIT,
      counts,
    });
  } catch {
    return unavailable();
  }
}
