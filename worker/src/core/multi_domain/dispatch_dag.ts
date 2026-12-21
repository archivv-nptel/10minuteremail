import { type DagEdge, validateCreateRouteInput } from './multi_domain_router_schema.ts';

export function assertDispatchPath(
  serialized: string,
  domain: string,
  pool: string,
  direction: 'inbound' | 'outbound',
): void {
  // Bound the strict runtime path, including graphs already stored in D1.
  if (serialized.length > 131_072) throw new Error('Route dispatch graph is too large.');
  let dagRules: unknown;
  try {
    dagRules = JSON.parse(serialized);
  } catch {
    throw new Error('Invalid route dispatch graph.');
  }
  if (dagRules && typeof dagRules === 'object' &&
      (('nodes' in dagRules && Array.isArray(dagRules.nodes) && dagRules.nodes.length > 128) ||
       ('edges' in dagRules && Array.isArray(dagRules.edges) && dagRules.edges.length > 512))) {
    throw new Error('Route dispatch graph is too large.');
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
  const outgoing = new Map<string, DagEdge[]>();
  for (const edge of edges) {
    const list = outgoing.get(edge.from);
    if (list) list.push(edge);
    else outgoing.set(edge.from, [edge]);
  }
  let node = entries[0];
  for (let step = 0; step < nodes.length; step += 1) {
    const candidates = outgoing.get(node.id) ?? [];
    if (node.type === 'pool_dispatch') {
      if (candidates.length !== 0) throw new Error('Pool dispatch must be terminal.');
      return;
    }
    let first: DagEdge | undefined;
    let tied = false;
    for (const edge of candidates) {
      const condition = edge.condition?.trim() ?? '';
      if (condition !== '' && condition !== 'always' && condition !== direction) continue;
      const priority = edge.priority ?? 0;
      if (!first || priority < (first.priority ?? 0)) {
        first = edge;
        tied = false;
      } else if (priority === (first.priority ?? 0)) {
        tied = true;
      }
    }
    if (!first || tied) throw new Error('Route dispatch graph has no unique next step.');
    const next = nodesById.get(first.to);
    if (!next) throw new Error('Invalid route dispatch graph.');
    node = next;
  }
  throw new Error('Route dispatch graph did not reach a pool.');
}
