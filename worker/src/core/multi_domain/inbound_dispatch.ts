export interface InboundRoutingBindings {
  DB: D1Database;
  ENABLE_R25_F01_INBOUND?: string;
  R25_F01_DOMAIN_TENANTS?: string;
}

export async function resolveInboundMode(
  env: InboundRoutingBindings,
  recipient: string,
): Promise<'legacy' | 'mailbox-only'> {
  if (env.ENABLE_R25_F01_INBOUND !== 'true') return 'legacy';
  const domain = recipient.slice(recipient.lastIndexOf('@') + 1).toLowerCase();
  let owners: unknown;
  try {
    owners = JSON.parse(env.R25_F01_DOMAIN_TENANTS ?? '');
  } catch {
    throw new Error('Inbound route ownership is not configured.');
  }
  if (!owners || typeof owners !== 'object' || Array.isArray(owners)) {
    throw new Error('Inbound route ownership is not configured.');
  }
  if (!Object.hasOwn(owners, domain)) return 'legacy';
  const tenant = (owners as Record<string, unknown>)[domain];
  if (typeof tenant !== 'string' || tenant.trim() !== tenant || !tenant) {
    throw new Error('Inbound route ownership is not configured.');
  }
  const { results } = await env.DB.prepare(
    `SELECT target_pool, direction FROM prod_r25_f01_domain_routes
       WHERE tenant_id = ? AND domain = ? AND status = 'active'
         AND direction IN ('inbound', 'bidirectional')
       LIMIT 2`,
  ).bind(tenant, domain).all<{ target_pool: string; direction: string }>();
  if (results.length === 0) return 'legacy';
  if (results.length !== 1) throw new Error('More than one active inbound route matches.');
  const { target_pool: pool, direction } = results[0];
  if (pool === 'mailbox') return 'legacy';
  // A bidirectional route may select its outbound provider, while inbound
  // delivery keeps the original mailbox and ordinary processing.
  if (direction === 'bidirectional' && ['resend', 'smtp', 'cloudflare'].includes(pool)) return 'legacy';
  if (direction === 'inbound' && pool === 'mailbox-only') return 'mailbox-only';
  throw new Error('Inbound route selects an unsupported policy.');
}
