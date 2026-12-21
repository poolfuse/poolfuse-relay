// The name marker's exact comparison. A name-marker pack has no label field: the server
// name *is* the ownership marker, and a lease owns exactly the one server whose name is
// `leaseServerName(leaseId)`. A prefix match would let a lease claim, act on or delete a
// server merely because its name starts with the lease name, so `hasLeaseMarker` compares
// the whole value. These are interpreter-level assertions; the HTTP paths that consume the
// helper are covered by name-marker.test.mjs.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import { relayPacks } from './packs.mjs';

const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));
const {
  outputFiles: [bundle],
} = await build({
  stdin: {
    contents: `export { hasLeaseMarker } from '../src/lease.ts'; export { leaseServerName } from '../src/policy.ts';`,
    resolveDir: new URL('.', import.meta.url).pathname,
  },
  bundle: true,
  format: 'esm',
  platform: 'node',
  write: false,
  logLevel: 'warning',
});
const { hasLeaseMarker, leaseServerName } = await import(
  `data:text/javascript;base64,${Buffer.from(bundle.contents).toString('base64')}`
);

const leaseId = 'l' + 'a'.repeat(31);
const name = leaseServerName(leaseId);
// `umbrella` is the fictional name-marker fixture: `rules.marker === 'name'`, the marker
// lives at `/name` and there is no label field to fall back on.
const pack = relayPacks.umbrella;
assert.equal(pack.lease.marker, 'name');
assert.equal(pack.rules.markerPath, '/name');

test('the name marker matches the lease name exactly', () => {
  assert.equal(name, 'mcbp-lease-' + leaseId.slice(1));
  assert.equal(hasLeaseMarker(pack, { name }, leaseId), true);
});

test('a name that only starts with the lease name is a different server', () => {
  for (const longer of [
    name + '-extra',
    name + '0',
    name + '-',
    // A second lease-shaped name sharing the prefix must never be claimed either.
    name.slice(0, -1) + 'b',
  ])
    assert.equal(
      hasLeaseMarker(pack, { name: longer }, leaseId),
      false,
      `a prefix match must not claim ${longer}`,
    );
});

test('a shorter name that the lease name extends is not claimed', () => {
  for (const shorter of [name.slice(0, -1), 'mcbp-lease', 'mcbp-lease-'])
    assert.equal(hasLeaseMarker(pack, { name: shorter }, leaseId), false, shorter);
});

test('without a lease id, only the relay prefix is claimed, never an arbitrary name', () => {
  // The id-less form is the create guard: it recognises any relay-shaped name.
  assert.equal(hasLeaseMarker(pack, { name }, undefined), true);
  assert.equal(hasLeaseMarker(pack, { name: name + '-extra' }, undefined), true);
  // A hand-made server whose name merely contains or resembles the prefix is not ours.
  assert.equal(hasLeaseMarker(pack, { name: 'customer-prod-db' }, undefined), false);
  assert.equal(hasLeaseMarker(pack, { name: 'mcbp-LEASE-' + leaseId.slice(1) }, undefined), false);
});

test('a missing or non-string name is never owned', () => {
  for (const server of [{}, { name: undefined }, { name: null }, { name: 41 }, { name: [name] }])
    assert.equal(hasLeaseMarker(pack, server, leaseId), false, JSON.stringify(server));
});
