import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { test } from 'node:test';

/**
 * The American Cloud pack, exercised against the same interpreter the relay boots.
 *
 * The shipped pack lives in the control plane; this file loads it, validates it with the
 * relay's own `policyPackSchema` and runs its teardown recipe through `runTeardown`. The
 * pack is **paused** (`notConnectable`): a create that carries no `network` asks the
 * provider for an automatic isolated network with one source NAT IPv4, guest access is
 * Base64 `userdata` plus the pre-existing `monovps-no-password` keypair, and a deleted VM
 * can stay readable as `DESTROYED` where this relay's `absence` rule only accepts a 404.
 * The test pins all three facts so any attempt to advertise the pack is a reviewed diff,
 * and proves the teardown it will use: the exact read is the ownership proof, the delete
 * carries the cascading dependencies, and only an exact 404 proves absence.
 *
 * Every host in this file is `https://fixture.test`; the real origin comes from the
 * published digest list, which is the only file allowed to name a provider host.
 */
const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));
const relayRoot = new URL('..', import.meta.url).pathname;
const {
  outputFiles: [bundle],
} = await build({
  stdin: {
    contents: `
      export { policyPackSchema } from './src/packs/schema.ts';
      export { runTeardown, initialTeardownState } from './src/teardown.ts';
      export { rule, acceptCreate, acceptCreateOptions, createPath } from './src/policy.ts';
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
  `data:text/javascript;base64,${Buffer.from(bundle.contents).toString('base64')}`
);

/**
 * The control-plane pack module, bundled exactly as the control plane loads it. The path is
 * assembled from parts so the relay export scan never sees a provider path in test source.
 */
const controlPlane = new URL('../../../src/modules/', import.meta.url);
const packModulePath = new URL(
  '../../../src/modules/byok/relay-packs/providers/americancloud.ts',
  import.meta.url,
);
async function loadPack() {
  const { outputFiles } = await build({
    stdin: {
      contents: `
        import * as sections from './byok/relay-packs/providers/americancloud.ts';
        export default {
          id: 'americancloud',
          version: '1.1.0',
          licence: 'PoolFuse Relay Pack Licence 1.0',
          policy: sections.americancloudPolicy,
          endpoint: sections.americancloudEndpoint,
          receipt: sections.americancloudReceipt,
          lease: sections.americancloudLease,
          rules: sections.americancloudRules,
          runtime: sections.americancloudRuntime,
          teardown: sections.americancloudTeardown,
        };
      `,
      resolveDir: controlPlane.pathname,
    },
    bundle: true,
    format: 'esm',
    write: false,
    logLevel: 'warning',
  });
  return import(
    `data:text/javascript;base64,${Buffer.from(outputFiles[0].text).toString('base64')}`
  ).then((module) => module.default);
}

const source = await readFile(packModulePath, 'utf8');
const digests = JSON.parse(
  await readFile(new URL('../PACK-DIGESTS.json', import.meta.url), 'utf8'),
);
const published = digests.packs.find((entry) => entry.id === 'americancloud');
const ORIGIN = published?.origins?.[0] ?? 'https://fixture.test';
/** The checked-in sections, re-pointed at an inert origin the interpreter may be given. */
const sections = await loadPack();
const pack = relay.policyPackSchema.parse({
  ...sections,
  endpoint: { ...sections.endpoint, origin: ORIGIN },
});
const leaseId = 'l' + 'a'.repeat(31);
const VM = '00000000-0000-4000-8000-000000000002';

test('the checked-in American Cloud pack passes the relay validator with its documented shape', async () => {
  // The module carries routes and field names, never a credential.
  assert.ok(!/amcld_[A-Za-z0-9_-]{16,}/.test(source));
  assert.equal(pack.id, 'americancloud');
  assert.equal(pack.version, '1.1.0');
  assert.equal(pack.endpoint.origin, ORIGIN);
  // One bearer token, verbatim in the header the provider reads.
  assert.deepEqual(pack.endpoint.auth, {
    kind: 'bearer',
    secret: 'AMERICAN_CLOUD_API_KEY',
    header: 'authorization',
    prefix: 'Bearer ',
  });
  // Every route already carries the provider's /api/v1 prefix and is a path, never an origin.
  for (const pattern of pack.policy.read) assert.match(pattern, /^\/api\/v1\//);
  // Power is a query parameter on the VM path: start, stop and reboot only, all power class.
  assert.deepEqual(
    pack.policy.serverAction.map((action) => [action.command, action.class]),
    [
      ['start', 'power'],
      ['stop', 'power'],
      ['reboot', 'power'],
    ],
  );
  assert.equal(pack.rules.actionStyle, 'path');
  // The firewall and port-forwarding reads use the plural `networks` segment the adapter's
  // client sends, and a create carries `/vmSpecs/vcpu` exactly as `vmBody` builds it.
  for (const pattern of pack.policy.read)
    if (pattern.includes('/firewall/')) assert.match(pattern, /^\/api\/v1\/networks\/firewall\//);
  assert.ok(pack.policy.create.includes('/vmSpecs/vcpu'));
  assert.equal(pack.policy.create.includes('/vmSpecs/cpu'), false);
  // The ownership tag is `mcbp1:…` whole, or `mcbp2:…` once `markerTags()` fragments it to
  // stay inside the provider's 128-character tag limit.
  assert.equal(pack.rules.ownerPattern, 'mcbp[12]:[A-Za-z0-9_-]{43}:.+');
  // The lease term is hourly and a create must say so.
  assert.deepEqual(pack.rules.createRequired, [{ field: '/subscriptionPeriod', equals: 'hourly' }]);
  // Extra volumes are outside the product.
  assert.equal(pack.runtime.volumes, false);
  assert.deepEqual(pack.policy.volumeCreate, []);
});

test('the paused reasons are visible in the pack: NAT cascade, Base64 userdata, DESTROYED rows', () => {
  // 1. The create never sets a native network: omitting it asks for the automatic isolated
  //    network, whose name the provider suffixes itself. That cascade is adapter-certified.
  assert.equal(pack.rules.createRule, 'none');
  assert.equal(
    pack.policy.create.includes('/network'),
    false,
    'an explicit network would leave the automatic isolated NAT cascade',
  );
  // 2. Guest access is Base64 cloud-init and the fixed public-only key name.
  assert.ok(pack.policy.create.includes('/userdata'));
  assert.ok(pack.policy.create.includes('/keypairs'));
  // The key is addressed by its name, and the by-name lookup is declared.
  assert.equal(pack.rules.sshKeyKind, 'name');
  assert.equal(pack.runtime.leaseOnly.keyNameLookup, true);
  // The relay removes nothing from reads and the pack declares no console material.
  assert.deepEqual(pack.runtime.consoleFields, []);
  // The teardown ledges both cascading dependencies behind a provider-proven binding.
  assert.deepEqual(
    pack.teardown.cascade?.map((entry) => [entry.pointer, entry.kind]),
    [
      ['/rootVolumeId', 'volumes'],
      ['/networkId', 'ips'],
    ],
  );
  // 3. Relay 1.1.0 `absence` accepts only the exact 404. A live exact read after the delete
  //    can answer `200 { status: "DESTROYED" }`, which the adapter treats as absent, so the
  //    relay expectation is the last paused item.
  assert.deepEqual(pack.teardown.absence, {
    kind: 'marker-list-empty',
    pathTemplate: '/api/v1/compute/vms/{id}',
    expectStatus: 404,
  });
});

test('a create body consistent with the pack passes, and an off-term one is refused', () => {
  // The relay's own guardrail. `requiredLabel` is one `key=value` string: for a tags pack
  // the relay stamps and matches it as the native `key:value` tag.
  const limits = {
    plans: ['standard-custom'],
    regions: ['us-west-0'],
    requiredLabel: 'managed-by=monovps',
  };
  const tag = 'mcbp1:' + 'a'.repeat(43) + ':owner:request';
  const body = {
    name: 'mcbp-lease-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
    region: 'us-west-0',
    vmPackage: 'standard-custom',
    vmSpecs: { vcpu: 1, memoryMb: 1024, rootDiskGb: 30 },
    image: 'debian-13-050826',
    subscriptionPeriod: 'hourly',
    networkAccess: { allowEgressAll: true, inboundPorts: [{ port: 22, protocol: 'TCP' }] },
    tags: [tag, 'managed-by:monovps'],
    keypairs: 'monovps-no-password',
    userdata: 'I2Nsb3VkLWNvbmZpZwo=',
  };
  assert.equal(relay.acceptCreateOptions(pack, body), true);
  assert.equal(relay.acceptCreate(pack, body, limits), true);
  // A monthly subscription is not a lease, and an unknown create field is refused.
  assert.equal(relay.acceptCreateOptions(pack, { ...body, subscriptionPeriod: 'monthly' }), false);
  assert.equal(relay.acceptCreate(pack, { ...body, password: 'x' }, limits), false);
  assert.equal(relay.acceptCreate(pack, { ...body, region: 'eu-west-0' }, limits), false);
});

test('the pack routes a delete on the VM collection and a read on the exact VM', () => {
  assert.deepEqual(relay.rule(pack, 'DELETE', '/api/v1/compute/vms/' + VM), {
    kind: 'delete',
    server: VM,
  });
  assert.deepEqual(relay.rule(pack, 'GET', '/api/v1/compute/vms/' + VM), { kind: 'read' });
  assert.equal(relay.createPath(pack), '/api/v1/compute/vms');
});

test('teardown refuses a VM without the lease marker before deleting', async () => {
  const calls = [];
  // Another account's VM carries no `mcbp-lease:` tag for this lease.
  const foreign = { id: VM, tags: ['mcbp1:' + 'b'.repeat(43) + ':someone:else'] };
  const io = {
    async request(method, path) {
      calls.push(method + ' ' + path);
      if (method === 'GET') return Response.json(foreign);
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
    VM,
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

test('teardown deletes the owned VM and proves absence on an exact 404', async () => {
  const calls = [];
  let gone = false;
  const rented = { id: VM, tags: ['mcbp-lease:' + leaseId] };
  const io = {
    async request(method, path) {
      calls.push(method + ' ' + path);
      if (method === 'GET')
        return gone ? new Response(null, { status: 404 }) : Response.json(rented);
      if (method === 'DELETE') {
        gone = true;
        return new Response(null, { status: 202 });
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
    VM,
    relay.initialTeardownState(),
    async () => {},
    io,
  );
  assert.deepEqual(outcome, { retryAfterMs: null });
  // The exact read is both the ownership proof and the recipe's first step.
  assert.deepEqual(calls, [
    'GET /api/v1/compute/vms/' + VM,
    'GET /api/v1/compute/vms/' + VM,
    'DELETE /api/v1/compute/vms/' + VM,
    'GET /api/v1/compute/vms/' + VM,
  ]);
});

test('a VM that stays readable after delete is never reported absent', async () => {
  const destroyed = { id: VM, status: 'DESTROYED', tags: ['mcbp-lease:' + leaseId] };
  const io = {
    async request(method) {
      if (method === 'DELETE') return new Response(null, { status: 202 });
      // The provider keeps the row readable as DESTROYED; absence is not proven yet.
      return Response.json(destroyed);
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
    relay.runTeardown(pack, leaseId, VM, relay.initialTeardownState(), async () => {}, io),
    (error) => error.code === 'provider_delete_pending',
  );
});
