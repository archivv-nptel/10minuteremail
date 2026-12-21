import { assertDispatchPath } from './dispatch_dag.ts';

// Resolve only deployment-owned domains and the existing, fixed provider set.
export type OutboundProvider = 'resend' | 'smtp' | 'cloudflare';

export interface OutboundRoutingBindings {
  DB: D1Database;
  ENABLE_R25_F01_OUTBOUND?: string;
  R25_F01_DOMAIN_TENANTS?: string;
  ENABLE_R25_F01_DISPATCH_DAG?: string;
}

export async function resolveOutboundProvider(
  env: OutboundRoutingBindings,
  senderDomain: string,
): Promise<OutboundProvider | null> {
  if (env.ENABLE_R25_F01_OUTBOUND !== 'true') return null;
  let owners: unknown;
  try {
    owners = JSON.parse(env.R25_F01_DOMAIN_TENANTS ?? '');
  } catch {
    throw new Error('Outbound route ownership is not configured.');
  }
  if (!owners || typeof owners !== 'object' || Array.isArray(owners)) {
    throw new Error('Outbound route ownership is not configured.');
  }
  const domain = senderDomain.toLowerCase();
  if (!Object.hasOwn(owners, domain)) return null;
  const tenant = (owners as Record<string, unknown>)[domain];
  if (typeof tenant !== 'string' || tenant.trim() !== tenant || !tenant) {
    throw new Error('Outbound route ownership is not configured.');
  }
  const { results } = await env.DB.prepare(
    `SELECT dag_rules_json, target_pool FROM prod_r25_f01_domain_routes
       WHERE tenant_id = ? AND domain = ? AND status = 'active'
         AND direction IN ('outbound', 'bidirectional')
       LIMIT 2`,
  ).bind(tenant, domain).all<{ dag_rules_json: string; target_pool: string }>();
  if (results.length === 0) return null;
  if (results.length !== 1) throw new Error('More than one active outbound route matches.');
  if (env.ENABLE_R25_F01_DISPATCH_DAG === 'true') {
    assertDispatchPath(results[0].dag_rules_json, domain, results[0].target_pool, 'outbound');
  }
  const provider = results[0].target_pool;
  if (provider !== 'resend' && provider !== 'smtp' && provider !== 'cloudflare') {
    throw new Error('Outbound route selects an unsupported provider.');
  }
  return provider;
}

export async function dispatchViaOutboundProvider(
  env: OutboundRoutingBindings,
  senderDomain: string,
  providers: Partial<Record<OutboundProvider, () => Promise<void>>>,
): Promise<boolean> {
  const selected = await resolveOutboundProvider(env, senderDomain);
  const send = selected ? providers[selected] : providers.resend ?? providers.smtp ?? providers.cloudflare;
  if (!send) {
    if (selected) throw new Error('The selected outbound provider is not configured.');
    return false;
  }
  await send();
  return true;
}
