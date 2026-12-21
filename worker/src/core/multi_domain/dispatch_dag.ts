import { validateCreateRouteInput } from './multi_domain_router_schema.ts';

export function assertDispatchPath(
  serialized: string,
  domain: string,
  pool: string,
  direction: 'inbound' | 'outbound',
): void {
  let dagRules: unknown;
  try {
    dagRules = JSON.parse(serialized);
  } catch {
    throw new Error('Invalid route dispatch graph.');
  }
  const result = validateCreateRouteInput({ domain, targetPool: pool, direction, dagRules }, 'dispatch-validation');
  if (!result.ok) throw new Error('Invalid route dispatch graph.');
  const { nodes, edges } = result.value.dagRules;
  if (nodes.some((node) => node.type !== 'ingress' && node.type !== 'filter' && node.type !== 'pool_dispatch') ||
      edges.some((edge) => !['', 'always', 'inbound', 'outbound'].includes(edge.condition?.trim() ?? ''))) {
    throw new Error('Unsupported node or condition in route dispatch graph.');
  }
  const entries = nodes.filter((node) => node.type === 'ingress');
  if (entries.length !== 1 || edges.some((edge) => edge.to === entries[0].id)) {
    throw new Error('Route dispatch graph needs one ingress entry.');
  }
  const nodesById = new Map(nodes.map((node) => [node.id, node]));
  let node = entries[0];
  for (let step = 0; step < nodes.length; step += 1) {
    const outgoing = edges.filter((edge) => edge.from === node.id);
    if (node.type === 'pool_dispatch') {
      if (outgoing.length !== 0) throw new Error('Pool dispatch must be terminal.');
      return;
    }
    const matching = outgoing.filter((edge) => {
      const condition = edge.condition?.trim() ?? '';
      return condition === '' || condition === 'always' || condition === direction;
    }).sort((a, b) => (a.priority ?? 0) - (b.priority ?? 0));
    const [first, second] = matching;
    if (!first || (second && (first.priority ?? 0) === (second.priority ?? 0))) {
      throw new Error('Route dispatch graph has no unique next step.');
    }
    const next = nodesById.get(first.to);
    if (!next) throw new Error('Invalid route dispatch graph.');
    node = next;
  }
  throw new Error('Route dispatch graph did not reach a pool.');
}
