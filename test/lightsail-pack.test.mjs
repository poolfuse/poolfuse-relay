import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { test } from 'node:test';

/**
 * The Amazon Lightsail pack, exercised against the public relay interpreter exactly as a
 * customer's relay would execute it.
 *
 * The shipped packs live in the control plane; this test proves the *recipe* is
 * self-consistent with the relay's own validator and teardown runner. The fixture reuses the
 * published digest (the only place a real origin is allowed to appear) and re-validates the
 * policy, image rule and teardown the pack declares.
 */
const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));
const {
  outputFiles: [bundle],
} = await build({
  stdin: {
    contents: `
      export { policyPackSchema } from './src/packs/schema.ts';
      export { runTeardown, initialTeardownState } from './src/teardown.ts';
      export { rule } from './src/policy.ts';
      export { relayPacks, isLeaseRelayProvider, leaseRelayProviders } from '../../src/modules/byok/relay-packs/index.ts';
    `,
    resolveDir: new URL('..', import.meta.url).pathname,
  },
  bundle: true,
  format: 'esm',
  platform: 'node',
  write: false,
  logLevel: 'warning',
});
const relay = await import(
  `data:text/javascript;base64,${Buffer.from(bundle.contents).toString('base64')}`
);

const digests = JSON.parse(
  await readFile(new URL('../PACK-DIGESTS.json', import.meta.url), 'utf8'),
);
const published = digests.packs.find((entry) => entry.id === 'lightsail');
const ORIGIN = published?.origins?.[0];
const instanceName = 'mcbp-lt-lightsail-4f7c';
const leaseId = 'l' + 'a'.repeat(31);

/**
 * The shipped pack, bundled from the control plane rather than a hand-written fixture, so a
 * mutation of the shipped ownership key, marker style or minimum version fails this test.
 */
const pack = relay.relayPacks.lightsail;


test('the published Lightsail pack pins one https origin and a SigV4 lightsail scope', () => {
  assert.ok(published, 'lightsail has no published digest');
  assert.equal(published.version, '1.1.0');
  assert.match(published.sha256, /^[a-f0-9]{64}$/);
  assert.deepEqual(published.origins, [ORIGIN]);
  assert.equal(pack.endpoint.origin, ORIGIN);
  assert.equal(pack.endpoint.auth.kind, 'sigv4');
  assert.deepEqual(pack.endpoint.auth.scope, { region: 'us-east-1', service: 'lightsail' });
  // Every operation is the one JSON-RPC path; no policy path names a provider host.
  assert.equal(pack.endpoint.auth.canonicalPath, '/');
  for (const pattern of pack.policy.read) assert.match(pattern, /^\//);
});

test('the relay interpreter admits the create and pins the owner marker shape', () => {
  // Every Lightsail create is the one JSON-RPC path, so the create route is the server path.
  assert.deepEqual(relay.rule(pack, 'POST', '/'), { kind: 'create' });
  assert.deepEqual(relay.rule(pack, 'GET', `/instances/${instanceName}`), { kind: 'read' });
  // The owner pattern pins the deterministic marker shape to 62 hex characters.
  assert.doesNotMatch('mcbp-owner', new RegExp(pack.rules.ownerPattern));
  assert.match('m' + 'a'.repeat(62), new RegExp(pack.rules.ownerPattern));
  assert.doesNotMatch('m' + 'a'.repeat(61), new RegExp(pack.rules.ownerPattern));
});

test('teardown refuses an instance without the lease marker before deleting', async () => {
  const calls = [];
  const io = {
    async request(method, path) {
      calls.push(method + ' ' + path);
      if (method === 'GET' && path === `/instances/${instanceName}`)
        return Response.json({
          instance: { tags: [{ key: 'mcbp-owner', value: 'm' + 'f'.repeat(62) }] },
        });
      return new Response(null, { status: 404 });
    },
    async findMarked() {
      return null;
    },
    noteMarked() {},
    ownsDependency() {
      return false;
    },
    recordDependency() {},
  };
  const outcome = await relay.runTeardown(
    pack,
    leaseId,
    instanceName,
    relay.initialTeardownState(),
    async () => {},
    io,
  );
  assert.deepEqual(outcome, { retryAfterMs: null, halted: 'teardown_ownership_lost' });
  assert.equal(
    calls.some((call) => call.startsWith('DELETE')),
    false,
  );
});

test('the declared teardown recipe deletes the marked instance and proves absence on 404', async () => {
  // This is a recipe-level check of the pack's declared steps, not a wire claim: the relay
  // adopts a 404 as the absence proof rather than the typed `NotFoundException` the native
  // API answers, and it compares a `mcbp-lease` marker that no Lightsail create stamps yet.
  // The pack therefore stays paused (`notConnectable`, asserted in the test below), and this
  // fixture carries the declared marker, never an observed one.
  const calls = [];
  let gone = false;
  const io = {
    async request(method, path) {
      calls.push(method + ' ' + path);
      if (method === 'GET' && path === `/instances/${instanceName}`) {
        if (gone) return new Response(null, { status: 404 });
        return Response.json({
          instance: { name: instanceName, tags: [{ key: 'mcbp-lease', value: leaseId }] },
        });
      }
      if (method === 'DELETE' && path === `/instances/${instanceName}`) {
        gone = true;
        return Response.json({ operations: [{ id: 'op-1', status: 'Started' }] });
      }
      return new Response(null, { status: 404 });
    },
    async findMarked() {
      return null;
    },
    noteMarked() {},
    ownsDependency() {
      return false;
    },
    recordDependency() {},
  };
  const outcome = await relay.runTeardown(
    pack,
    leaseId,
    instanceName,
    relay.initialTeardownState(),
    async () => {},
    io,
  );
  assert.deepEqual(outcome, { retryAfterMs: null });
  assert.deepEqual(calls, [
    `GET /instances/${instanceName}`,
    `DELETE /instances/${instanceName}`,
    `GET /instances/${instanceName}`,
  ]);
});

test('the paused pack refuses a real adapter-owned instance instead of a fabricated lease tag', async () => {
  // Rule #0 honesty: Lightsail is paused (`notConnectable`) and no create template stamps
  // `mcbp-lease:<leaseId>`, so the only tag a real instance carries is the adapter's
  // `mcbp-owner`. The relay must refuse that instance; a positive teardown test built on a
  // lease tag the wire never carries would prove nothing.
  assert.equal(relay.isLeaseRelayProvider('lightsail'), false);
  assert.equal(relay.leaseRelayProviders.includes('lightsail'), false);
  assert.equal(pack.teardown.ownership.kind, 'label-list');
  assert.equal(pack.teardown.ownership.key, 'mcbp-lease');
  const calls = [];
  const io = {
    async request(method, path) {
      calls.push(method + ' ' + path);
      if (method === 'GET' && path === `/instances/${instanceName}`)
        return Response.json({
          instance: {
            name: instanceName,
            tags: [
              { key: 'managed-by', value: 'monovps' },
              // Exactly what `CreateInstances` writes: the owner marker, never a lease marker.
              { key: 'mcbp-owner', value: 'm' + 'a'.repeat(62) },
            ],
          },
        });
      return new Response(null, { status: 404 });
    },
    async findMarked() {
      return null;
    },
    noteMarked() {},
    ownsDependency() {
      return false;
    },
    recordDependency() {},
  };
  const outcome = await relay.runTeardown(
    pack,
    leaseId,
    instanceName,
    relay.initialTeardownState(),
    async () => {},
    io,
  );
  assert.deepEqual(outcome, { retryAfterMs: null, halted: 'teardown_ownership_lost' });
  assert.equal(
    calls.some((call) => call.startsWith('DELETE')),
    false,
  );
});

test('an instance that stays visible after delete is never reported absent', async () => {
  let deleted = false;
  const io = {
    async request(method, path) {
      void path;
      if (method === 'DELETE') {
        deleted = true;
        // The delete answered an operation, never the instance.
        return Response.json({ operations: [{ id: 'op-2', status: 'Started' }] });
      }
      // Every read still returns the instance, so the relay must keep retrying.
      if (!deleted) return new Response(null, { status: 404 });
      return Response.json({
        instance: { name: instanceName, tags: [{ key: 'mcbp-lease', value: leaseId }] },
      });
    },
    async findMarked() {
      return null;
    },
    noteMarked() {},
    ownsDependency() {
      return false;
    },
    recordDependency() {},
  };
  await assert.rejects(
    relay.runTeardown(
      pack,
      leaseId,
      instanceName,
      relay.initialTeardownState(),
      async () => {},
      io,
    ),
    (error) => {
      assert.equal(error.code, 'provider_delete_pending');
      return true;
    },
  );
});
