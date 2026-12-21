import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { test } from 'node:test';

/**
 * The Vultr pack, scanned against the relay 2.3.0 interpreter's data contract and the
 * published pack digest list. The pack module is bundled exactly as the control plane
 * builds it (it names no provider host here; the digest list is the only file allowed to).
 *
 * A booted relay run of the full lease lifecycle lives in the control-plane Vitest suite
 * (`src/modules/byok/relay-packs/vultr-pack.test.ts`), which drives the same `RelayCore` on
 * `node:sqlite`; this file proves the shipped pack bytes alone: the validator accepts them,
 * the power verbs and the base64 user_data route as the interpreter expects, and both
 * billable-debris guards are declared.
 */
const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));
const relayRoot = new URL('..', import.meta.url).pathname;
const controlPlane = new URL('../../../src/modules/', import.meta.url);

const { outputFiles: [relayBundle] } = await build({
  stdin: {
    contents: `
      export { policyPackSchema } from './src/packs/schema.ts';
      export { rule, keyPath, createPath, acceptCreate } from './src/policy.ts';
      export { hasLeaseMarker } from './src/lease.ts';
      export { runTeardown, initialTeardownState } from './src/teardown.ts';
    `,
    resolveDir: relayRoot,
  },
  bundle: true,
  format: 'esm',
  platform: 'node',
  write: false,
  logLevel: 'warning',
});
const relay = await import(
  `data:text/javascript;base64,${Buffer.from(relayBundle.text).toString('base64')}`
);

const { outputFiles: [sectionBundle] } = await build({
  stdin: {
    contents: `export * as sections from './byok/relay-packs/providers/vultr.ts';`,
    resolveDir: controlPlane.pathname,
  },
  bundle: true,
  format: 'esm',
  platform: 'node',
  write: false,
  logLevel: 'warning',
});
const { sections } = await import(
  `data:text/javascript;base64,${Buffer.from(sectionBundle.text).toString('base64')}`
);

const digests = JSON.parse(await readFile(new URL('../PACK-DIGESTS.json', import.meta.url), 'utf8'));
const published = digests.packs.find((entry) => entry.id === 'vultr');
const ORIGIN = published?.origins?.[0];
const FIXTURE_ORIGIN = 'https://fixture.test';
const pack = relay.policyPackSchema.parse({
  id: 'vultr',
  version: '1.1.0',
  licence: 'PoolFuse Relay Pack Licence 1.0',
  policy: sections.vultrPolicy,
  endpoint: { ...sections.vultrEndpoint, origin: FIXTURE_ORIGIN },
  receipt: sections.vultrReceipt,
  lease: sections.vultrLease,
  rules: sections.vultrRules,
  runtime: sections.vultrRuntime,
  teardown: sections.vultrTeardown,
});
const instance = 'cb676a46-66fd-4dfb-b839-443f2e6c0b60';
const leaseId = 'l' + 'a'.repeat(31);

test('the published digest list names the pack origin', () => {
  assert.ok(ORIGIN, 'vultr has no published digest');
  assert.equal(new URL(ORIGIN).origin, ORIGIN);
  // The shipped pack targets the same origin the control plane publishes.
  assert.equal(sections.vultrEndpoint.origin, ORIGIN);
});

test('the checked-in Vultr pack passes the relay validator with its 2.3.0 shape', () => {
  assert.equal(pack.endpoint.minimumLeaseVersion, '2.3.0');
  assert.equal(pack.rules.actionStyle, 'direct-path');
  assert.equal(pack.rules.sshKeyKind, 'opaque');
  assert.deepEqual(pack.rules.suppressionKey, {
    lookup: 'by-list',
    listPointer: '/ssh_keys',
    rootPointer: '/ssh_key',
    idField: '/id',
    publicKeyField: '/ssh_key',
    nameField: '/name',
    createPublicKeyField: 'ssh_key',
    conflictStatuses: [400, 409],
  });
  assert.equal(pack.runtime.imageRule, 'catalog-list');
  assert.equal(pack.runtime.imagePath, '/v2/os');
  assert.equal(pack.runtime.imageRoot, '/os');
  assert.equal(pack.runtime.imageIdPattern, '[1-9][0-9]{0,9}');
  // The template base64-encodes cloud-init and sends a numeric os_id.
  assert.equal(pack.rules.createTemplate.user_data, '{userData:base64}');
  assert.equal(pack.rules.createTemplate.os_id, '{image:number}');
  // The create names the key field it writes, and reads whole collections it guards.
  assert.ok(pack.policy.create.includes('/sshkey_id'));
  for (const path of ['/v2/ssh-keys', '/v2/blocks', '/v2/reserved-ips']) {
    assert.ok(pack.policy.read.includes(path), path);
    assert.ok(pack.runtime.leaseOnly.noQuery.includes(path), path);
  }
  // No firewall routes: the Vultr Cloud Firewall is inbound-only.
  assert.equal('firewall' in pack.policy, false);
});

test('the direct-path power verbs and the DELETE route on the interpreter', () => {
  const base = pack.rules.serverPath;
  for (const verb of ['start', 'halt', 'reboot']) {
    assert.deepEqual(relay.rule(pack, 'POST', `${base}/${instance}/${verb}`), {
      kind: 'action',
      server: instance,
      action: verb,
    });
  }
  // The legacy `/actions/{verb}` shape is not what Vultr documents, so it does not route.
  assert.equal(relay.rule(pack, 'POST', `${base}/${instance}/actions/start`), null);
  // The instance id is a UUID, so the DELETE matches the pack's snapshot pattern (same path).
  assert.deepEqual(relay.rule(pack, 'DELETE', `${base}/${instance}`), { kind: 'deleteSnapshot' });
});

test('the marker reads the mcbp-lease tag and nothing else', () => {
  const row = { id: instance, tags: [`mcbp-lease:${leaseId}`, 'managed-by:monovps'] };
  assert.equal(relay.hasLeaseMarker(pack, row, leaseId), true);
  assert.equal(relay.hasLeaseMarker(pack, row, 'l' + 'b'.repeat(31)), false);
  assert.equal(relay.hasLeaseMarker(pack, { id: instance, tags: [] }, leaseId), false);
});

test('both billable-debris guards are declared for the teardown', () => {
  assert.deepEqual(pack.teardown.guards, [
    { pathTemplate: '/v2/blocks', collectionPointer: '/blocks', serverIdPointer: '/attached_to_instance' },
    { pathTemplate: '/v2/reserved-ips', collectionPointer: '/reserved_ips', serverIdPointer: '/instance_id' },
  ]);
  // The teardown is exactly one DELETE (no power step: a halted instance bills 100%).
  assert.deepEqual(pack.teardown.steps.map((step) => step.method), ['DELETE']);
  assert.deepEqual(pack.teardown.ownership, {
    pathTemplate: '/v2/instances/{id}',
    pointer: '/instance/tags',
    kind: 'tags',
    key: 'mcbp-lease',
  });
});

test('a tagged instance tears down to the documented 404 absence', async () => {
  const calls = [];
  let present = true;
  const io = {
    async request(method, path) {
      calls.push(`${method} ${path}`);
      if (method === 'GET' && path === '/v2/blocks')
        return Response.json({ blocks: [], meta: { links: { next: '' } } });
      if (method === 'GET' && path === '/v2/reserved-ips')
        return Response.json({ reserved_ips: [], meta: { links: { next: '' } } });
      if (!present) return Response.json({ error: 'Invalid resource', status: 404 }, { status: 404 });
      if (method === 'GET' && path === '/v2/instances/' + instance)
        return Response.json({ instance: { id: instance, tags: [`mcbp-lease:${leaseId}`] } });
      if (method === 'DELETE' && path === '/v2/instances/' + instance) {
        present = false;
        return new Response(null, { status: 204 });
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
    instance,
    relay.initialTeardownState(),
    async () => {},
    io,
  );
  assert.deepEqual(outcome, { retryAfterMs: null });
  assert.equal(calls.includes('DELETE /v2/instances/' + instance), true);
  assert.equal(calls.filter((call) => call.startsWith('DELETE')).length, 1);
});

test('an attached Block Storage volume halts the teardown instead of leaking', async () => {
  const calls = [];
  const io = {
    async request(method, path) {
      calls.push(`${method} ${path}`);
      if (method === 'GET' && path === '/v2/blocks')
        return Response.json({
          blocks: [{ id: 'block-1', attached_to_instance: instance }],
          meta: { links: { next: '' } },
        });
      if (method === 'GET' && path === '/v2/reserved-ips')
        return Response.json({ reserved_ips: [], meta: { links: { next: '' } } });
      if (method === 'GET' && path === '/v2/instances/' + instance)
        return Response.json({ instance: { id: instance, tags: [`mcbp-lease:${leaseId}`] } });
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
    instance,
    relay.initialTeardownState(),
    async () => {},
    io,
  );
  assert.deepEqual(outcome, { retryAfterMs: null, halted: 'teardown_dependency_unowned' });
  assert.equal(calls.some((call) => call.startsWith('DELETE')), false);
});
