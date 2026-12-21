import assert from 'node:assert/strict';
import { test } from 'node:test';
import { assertDispatchPath } from './dispatch_dag.ts';

const from = 'start';
const filter = 'filter';
const pool = 'pool';
const nodes = [
  { id: from, type: 'ingress' }, { id: filter, type: 'filter' },
  { id: pool, type: 'pool_dispatch' }, { id: 'extra', type: 'filter' },
];
const good = [
  { from, to: filter },
  { from: filter, to: pool, condition: 'outbound', priority: 1 },
  { from: filter, to: 'extra', condition: 'inbound', priority: 1 },
];
const check = (edges, direction = 'outbound') =>
  assertDispatchPath(JSON.stringify({ nodes, edges }), 'owned.test', 'smtp', direction);

test('matches a bounded dispatch path and rejects wrong direction, ties and expressions', () => {
  assert.doesNotThrow(() => check(good));
  assert.throws(() => check(good, 'inbound'), /no unique/);
  assert.throws(() => check([...good, { from: filter, to: 'extra', condition: 'always', priority: 1 }]), /no unique/);
  assert.throws(() => check([{ from, to: pool, condition: 'arbitrary expression' }]), /Unsupported/);
  assert.throws(() => check([...good, { from: pool, to: from }]), /Invalid/);
});

test('selects the unique best edge even if inferior edges tie first', () => {
  assert.doesNotThrow(() => check([
    ...good.slice(0, 1),
    { from: filter, to: 'extra', priority: 9 },
    { from: filter, to: 'extra', priority: 9 },
    { from: filter, to: pool, priority: 1 },
  ]));
});

test('bounds persisted strict graphs before validation', () => {
  const chain = count => {
    const chainNodes = Array.from({ length: count }, (_, i) => ({
      id: `n${i}`, type: i === 0 ? 'ingress' : i === count - 1 ? 'pool_dispatch' : 'filter',
    }));
    return JSON.stringify({ nodes: chainNodes, edges: chainNodes.slice(1).map((n, i) => ({
      from: chainNodes[i].id, to: n.id,
    })) });
  };
  const validate = graph => assertDispatchPath(graph, 'owned.test', 'smtp', 'inbound');
  assert.doesNotThrow(() => validate(chain(128)));
  assert.throws(() => validate(chain(129)), /too large/);
  assert.throws(() => check(Array.from({ length: 513 }, () => ({ from, to: pool }))), /too large/);
  assert.throws(() => validate(' '.repeat(131_073)), /too large/);
});
