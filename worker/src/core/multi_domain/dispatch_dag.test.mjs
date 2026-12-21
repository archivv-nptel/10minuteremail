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
