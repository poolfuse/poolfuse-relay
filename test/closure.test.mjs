import assert from 'node:assert/strict';
import { test } from 'node:test';

import { billableClosureGaps, normaliseDependencyKind } from './packs.mjs';

/**
 * `billableClosureGaps` is the billable-dependency closure rule (audit E10 C4). These
 * cases pin the rule itself; `scripts/check-relay-pack-closure.mjs` applies it to every
 * checked-in pack and records the real gaps as dated findings.
 */
const runtime = (dependencies) => ({
  resources: dependencies.map(({ kind, route }) => ({ kind, route })),
  dependencies: dependencies.map(({ kind }) => ({ kind, requireMarker: false, matches: [] })),
});
const teardown = (steps, extra = {}) => ({ steps, ...extra });

test('normalises provider kind spellings to one bucket', () => {
  for (const kind of ['volumes', 'volume', 'VOLUME', 'block_volumes', 'Volume']) {
    assert.equal(normaliseDependencyKind(kind), kind === 'block_volumes' ? 'blockvolume' : 'volume');
  }
  assert.equal(normaliseDependencyKind('primary_ips'), 'primaryip');
  assert.equal(normaliseDependencyKind('reserved_ipv6'), 'reservedipv6');
});

test('a billable dependency with no teardown reach is a gap', () => {
  const gaps = billableClosureGaps(
    runtime([{ kind: 'volumes', route: '/v1/volumes' }]),
    teardown([{ method: 'DELETE', pathTemplate: '/v1/servers/{id}' }]),
  );
  assert.deepEqual(gaps, [
    {
      kind: 'volume',
      path: 'runtime.dependencies[volumes]',
      reason: 'no cascade entry and no teardown step under /v1/volumes',
    },
  ]);
});

test('a non-billable dependency is not a gap', () => {
  // A plain network has no price of its own; only priced objects are in scope.
  const gaps = billableClosureGaps(
    runtime([{ kind: 'networks', route: '/v1/networks' }]),
    teardown([{ method: 'DELETE', pathTemplate: '/v1/servers/{id}' }]),
  );
  assert.deepEqual(gaps, []);
});

test('a delete step under the kind route covers it', () => {
  const gaps = billableClosureGaps(
    runtime([
      { kind: 'volumes', route: '/v1/volumes' },
      { kind: 'snapshots', route: '/v1/snapshots' },
    ]),
    teardown([
      { method: 'GET', pathTemplate: '/v1/servers/{id}/volumes' },
      { method: 'DELETE', pathTemplate: '/v1/volumes/{item}' },
      { method: 'DELETE', pathTemplate: '/v1/servers/{id}' },
    ]),
  );
  assert.deepEqual(
    gaps.map((gap) => gap.kind),
    ['snapshot'],
  );
});

test('a native cascade entry covers the kind', () => {
  const gaps = billableClosureGaps(
    runtime([{ kind: 'primary_ips', route: '/v1/primary_ips' }]),
    teardown([{ method: 'DELETE', pathTemplate: '/v1/servers/{id}' }], {
      cascade: [{ pointer: '/server/public_net/ipv4/id', kind: 'primary_ips' }],
    }),
  );
  assert.deepEqual(gaps, []);
});

test('an explicit retained disposition covers the kind only with a reason', () => {
  const covered = billableClosureGaps(
    runtime([{ kind: 'snapshots', route: '/v1/snapshots' }]),
    teardown([{ method: 'DELETE', pathTemplate: '/v1/servers/{id}' }], {
      retained: [{ kind: 'snapshots', reason: 'Customer-owned images outlive the lease by contract.' }],
    }),
  );
  assert.deepEqual(covered, []);
});

test('every declared billable kind is examined once', () => {
  const gaps = billableClosureGaps(
    runtime([
      { kind: 'volumes', route: '/v1/volumes' },
      { kind: 'volume', route: '/v1/volumes' },
      { kind: 'floating_ips', route: '/v1/floating_ips' },
    ]),
    teardown([{ method: 'DELETE', pathTemplate: '/v1/servers/{id}' }]),
  );
  assert.deepEqual(
    gaps.map((gap) => gap.kind),
    ['volume', 'floatingip'],
  );
});
