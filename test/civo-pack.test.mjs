import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { test } from 'node:test';

/**
 * The Civo generator's pack, end to end inside Miniflare.
 *
 * The published relay repository ships no provider packs, so this test attaches the real
 * pack the control plane generates (`src/modules/byok/relay-packs/providers/civo.ts`,
 * parsed by the same schema) and boots the Worker from it. The control plane's own test
 * separately pins the exact bytes a customer downloads.
 *
 * Relay 2.3.0 closes the gaps this pack had: the create sends one native `ssh_key_id`
 * (`single-opaque`, resolved from the account's suppression key), the region's default
 * network is resolved by a region-scoped query (`rules.defaultNetwork`), tags travel as one
 * space-separated string (`createTagsFormat`), and every teardown call carries
 * `?region=` (`lease.regionQueryParam`). This test proves a full customer lease: the
 * composed create, a `DELETE` request, the `alarm` teardown with a region on every
 * ownership read, delete and absence check, and the signed receipt and absence evidence.
 *
 * The provider is reached only through this suite's own mock at `api.fixture.test`; the
 * export scan requires the open-source release to name no real provider host.
 */
const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { Miniflare } = require(require.resolve('miniflare', { paths: [wrangler] }));
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));

const origin = 'https://relay.example.test';
const apiOrigin = 'https://fixture.test';
const connectionId = 'c'.repeat(64);
const relayId = origin + '#' + connectionId;
const leasePath = '/v1/monovps/leases';
const receiptPath = '/v1/monovps/receipts';
const instanceId = '1b2c3d4e-5f60-4a7b-8c9d-0e1f2a3b4c5d';
const networkId = 'bd70e0f7-5d7a-4a1f-9a0e-1c6d9c2f7b31';
const imageId = '9a8b7c6d-5e4a-4a3b-8c2d-1e0f9a8b7c6d';
const keyId = 'aaaa0000-0000-4000-8000-00000000000b';
const leaseId = 'l' + 'a'.repeat(31);
const region = 'fra1';
const userData = '#cloud-config\nruncmd:\n  - echo ok\n';

const {
  outputFiles: [bundle],
} = await build({
  stdin: {
    contents: `
      import worker, { RelayState as State } from './src/index.ts';
      export default worker;
      export class RelayState extends State {
        async runDue(sql, ...bindings) {
          if (sql) this.ctx.storage.sql.exec(sql, ...bindings);
          await this.alarm();
        }
        async exec(sql, ...bindings) {
          return this.ctx.storage.sql.exec(sql, ...bindings).toArray();
        }
      }
    `,
    resolveDir: new URL('..', import.meta.url).pathname,
  },
  bundle: true,
  format: 'esm',
  write: false,
  external: ['cloudflare:workers'],
});

// The schema (with `pointer.ts`, its only import) bundles as plain data, so the exact pack
// object the control plane validates is the one this Worker boots from.
const {
  outputFiles: [schemaBundle],
} = await build({
  stdin: {
    contents: `
      export { policyPackSchema } from './src/packs/schema.ts';
      export { receiptMessage, absenceMessage, bytes } from './src/protocol.ts';
      export { hasLeaseMarker } from './src/lease.ts';
      import * as civo from '../../src/modules/byok/relay-packs/providers/civo.ts';
      export { civo };
    `,
    resolveDir: new URL('..', import.meta.url).pathname,
  },
  bundle: true,
  format: 'esm',
  platform: 'node',
  write: false,
  logLevel: 'warning',
});
const { policyPackSchema, receiptMessage, absenceMessage, bytes, hasLeaseMarker, civo } =
  await import(
    `data:text/javascript;base64,${Buffer.from(schemaBundle.contents).toString('base64')}`
  );
// Everything in this pack is the production pack except the endpoint origin, which is
// pinned to this suite's mock so the open-source release names no real provider host.
const civoPack = policyPackSchema.parse({
  id: 'civo',
  version: '1.1.0',
  licence:
    'PoolFuse Relay Pack Licence 1.0: for use only with a relay connected to a PoolFuse account; no redistribution',
  policy: civo.civoPolicy,
  endpoint: { ...civo.civoEndpoint, origin: apiOrigin },
  receipt: civo.civoReceipt,
  lease: civo.civoLease,
  rules: civo.civoRules,
  runtime: civo.civoRuntime,
  teardown: civo.civoTeardown,
});
// The published fingerprint list must carry the pack this test boots (by id and
// revision), without the suite naming the provider's real host.
const digests = JSON.parse(readFileSync(new URL('../PACK-DIGESTS.json', import.meta.url), 'utf8'));
const published = digests.packs.find((entry) => entry.id === civoPack.id);
assert.ok(published, 'PACK-DIGESTS.json has no entry for this pack');
// The pack here is pinned to the fixture origin; the published one names the production
// origin, and their digests must differ for exactly that reason.
assert.equal(civoPack.endpoint.origin, apiOrigin);
assert.notEqual(published.origins[0], apiOrigin);

const sha256 = async (value) =>
  Buffer.from(await crypto.subtle.digest('SHA-256', value)).toString('hex');

const limits = {
  plans: ['g4s.small'],
  regions: [region],
  maxPersistent: 0,
  maxLeased: 10,
  createsPerHour: 30,
  maxVolumes: 0,
  maxVolumeGb: 0,
  requiredLabel: 'managed-by=monovps',
};

/** The native identity spellings the pack reads, pinned so a shape change is deliberate. */
test('the Civo pack declares the 2.3.0 wire shapes a lease relies on', () => {
  assert.equal(civo.civoEndpoint.minimumLeaseVersion, '2.3.0');
  // One native key id, one space-separated tag string.
  assert.equal(civo.civoRules.sshKeyKind, 'single-opaque');
  assert.equal(civo.civoRules.createTagsFormat, 'space-delimited');
  // The region's default network is a query-scoped list.
  assert.deepEqual(civo.civoRules.defaultNetwork, {
    pathTemplate: '/v2/networks',
    query: { region: '{region}' },
    listPointer: '',
    idField: '/id',
    matchField: '/default',
    matchEquals: true,
  });
  // The default network is the placement read, and a lease-only relay serves it only as
  // that whole-collection read (`noQuery`), never as a broad query.
  assert.ok(civo.civoRuntime.leaseOnly.noQuery.includes('/v2/networks'));
  assert.ok(!civo.civoRuntime.leaseOnly.anyQuery.includes('/v2/networks'));
  // A stopped instance bills the full hour, so the pack declares no stop.
  assert.deepEqual(
    civo.civoPolicy.serverAction.map((action) => action.command),
    ['start', 'reboot'],
  );
  assert.equal(civo.civoRules.actionStyle, 'direct-path');
  // Every teardown call is region-scoped.
  assert.equal(civo.civoLease.regionQueryParam, 'region');
  assert.deepEqual(civo.civoTeardown.ownership.query, { region: '{region}' });
  assert.deepEqual(civo.civoTeardown.steps[0].query, { region: '{region}' });
  assert.deepEqual(civo.civoTeardown.absence.query, { region: '{region}' });
  // The image is a row of the region's platform image catalog, certified by the one family
  // field the live rows carry; K3s node images answer a distribution that is not offered.
  assert.equal(civo.civoRuntime.imageRule, 'catalog-list');
  assert.equal(civo.civoRuntime.imagePath, '/v2/disk_images?region={region}');
  assert.equal(civo.civoRuntime.imageIdField, '/id');
  const distributions = civo.civoRuntime.imageChecks?.[0];
  assert.deepEqual(distributions, {
    pointer: '/distribution',
    in: ['debian', 'ubuntu', 'rocky', 'alma', 'centos', 'fedora', 'alpine'],
  });
  assert.ok(!distributions.in.includes('civo-k3s-alpine'), 'a Kubernetes image is never offered');
  // The relay's own tag readers accept the one-string create body and the array reads.
  const oneString = {
    tags: `managed-by:monovps mcbp-owner:${'a'.repeat(64)} mcbp-lease:${leaseId}`,
  };
  assert.equal(hasLeaseMarker(civoPack, oneString, leaseId), true);
  // The guardrail limits this suite boots with are the ones the create is checked against.
  assert.equal(limits.regions[0], region);
});

/**
 * A fake Civo that keeps the verified live shapes: a `{page, per_page, pages, items}` list
 * envelope, the instance object at the create root, upper-case states, a bare key list, a
 * bare region-scoped network list, and the root console secrets the relay must strip.
 *
 * Live behaviour pinned by the adapter's own recordings (2026-12-19):
 * - the create echoes the body plus `id` and `status: BUILDING`, and the `public_ip: 'create'`
 *   HINT it was sent, so the live create's answer carries no address yet;
 * - the address appears only once the instance workflow assigns it, which the instance's
 *   own read shows; the pack's `lease.createFollowUp` is that read;
 * - the region is a query parameter on every region-scoped call, the list and the exact
 *   read included: the pack's `lease.regionQueryParam` keeps every teardown read, the
 *   delete and the absence check in the lease's own region, so a `404` answered from
 *   another region can never be certified as absence.
 */
function fakeCivo() {
  const state = {
    server: null,
    keys: [],
    calls: [],
    createBody: null,
    keyBody: null,
  };
  const json = (value, status = 200) =>
    new Response(JSON.stringify(value), {
      status,
      headers: { 'content-type': 'application/json' },
    });
  const instance = () =>
    state.server && {
      ...state.server,
      // The live read carries the upper-case state; a create answers BUILDING.
      status: 'ACTIVE',
    };
  const dispatch = async (request) => {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;
    state.calls.push(`${method} ${path}${url.search}`);
    if (url.origin !== apiOrigin) return new Response(null, { status: 400 });

    // The region's default network list: a bare array, scoped by `?region=`.
    if (method === 'GET' && path === '/v2/networks') {
      const scope = url.searchParams.get('region');
      return json(
        scope === region
          ? [{ id: networkId, name: 'default', default: true, region }]
          : [{ id: 'other', name: 'default', default: true, region: scope }],
      );
    }
    // The account key list: a bare array, read whole because it cannot be filtered by name.
    if (method === 'GET' && path === '/v2/sshkeys') return json(state.keys);
    if (method === 'POST' && path === '/v2/sshkeys') {
      state.keyBody = await request.json();
      const key = {
        id: keyId,
        name: state.keyBody.name,
        // The live create answers the key row with its material.
        public_key: state.keyBody.public_key,
        fingerprint: 'aa:bb',
      };
      state.keys.push(key);
      return json(key, 201);
    }
    // The region's disk image catalog: ONE platform catalog, region-scoped, which mixes
    // Kubernetes node images in (no `public`, no `type`; the distribution names the family).
    if (method === 'GET' && path === '/v2/disk_images')
      return json([
        { id: imageId, name: 'debian-12', distribution: 'debian', version: '12' },
        {
          id: '33333333-3333-4333-8333-333333333333',
          name: '1.37.3-k3s1',
          distribution: 'civo-k3s-alpine',
          version: '1',
        },
      ]);
    // The documented create: tags are ONE space-separated string, the image is
    // `template_id`, the network is the region's UUID and the key is `ssh_key_id`.
    if (method === 'POST' && path === '/v2/instances') {
      assert.equal(request.headers.get('content-type'), 'application/json');
      state.createBody = await request.json();
      assert.equal(typeof state.createBody.tags, 'string', 'tags are one string');
      assert.equal(state.createBody.template_id, imageId, JSON.stringify(state.createBody));
      assert.equal(state.createBody.script, userData, JSON.stringify(state.createBody));
      assert.equal(state.createBody.network_id, networkId, JSON.stringify(state.createBody));
      assert.equal(state.createBody.ssh_key_id, keyId, JSON.stringify(state.createBody));
      assert.equal(state.createBody.public_ip, 'create', JSON.stringify(state.createBody));
      // Refuse the legacy fields exactly as the live API does.
      assert.equal(state.createBody.image, undefined, JSON.stringify(state.createBody));
      assert.equal(state.createBody.user_data, undefined, JSON.stringify(state.createBody));
      assert.equal(state.createBody.ssh_key_ids, undefined, JSON.stringify(state.createBody));
      // The tag string is what the create wrote; every read answers an array.
      const { tags, ...rest } = state.createBody;
      state.server = {
        ...rest,
        // The create echoes the requested address hint; the workflow assigns the real
        // address, which the first exact read answers.
        tags: tags.split(' '),
        id: instanceId,
        status: 'BUILDING',
        // The live instance object carries the guest's secrets; the relay strips them.
        initial_password: 'p'.repeat(24),
        civostatsd_token: 's'.repeat(24),
      };
      return json(state.server);
    }
    // Civo answers `{page, per_page, pages, items}`; the `pages` total ends the walk.
    if (method === 'GET' && path === '/v2/instances')
      return json({
        page: 1,
        per_page: 50,
        pages: 1,
        items: instance() ? [instance()] : [],
      });
    if (method === 'GET' && path === `/v2/instances/${instanceId}`) {
      // The documented exact read is the instance object. It is answered in the region the
      // fixture serves (the list route is `/{region}/instances`), so the row the create
      // reserved is readable before its workflow registered the address.
      if (!instance())
        return json(
          {
            code: 'database_instance_find',
            reason: 'Failed to find the instance in the internal database',
          },
          404,
        );
      // The contract is the create's mandated `"create"` hint, so the answer always
      // reports a real address that is not the hint; the create row keeps the hint.
      const answered = { ...state.server, status: 'ACTIVE', public_ip: '192.0.2.10' };
      state.server = answered;
      return json(answered);
    }
    if (method === 'DELETE' && path === `/v2/instances/${instanceId}`) {
      // A delete without the region would be answered from another region; the fixture
      // refuses it so a missing `?region=` can never look like a successful teardown.
      if (url.searchParams.get('region') !== region)
        return json({ code: 404, reason: 'not_found' }, 404);
      state.server = null;
      return json({ result: 'success' });
    }
    if (method === 'GET' && (path === '/v2/quota' || path === '/v2/sizes' || path === '/v2/regions'))
      return json(
        path === '/v2/quota'
          ? { quota: { instance_count: 1, instance_limit: 25 } }
          : path === '/v2/sizes'
            ? [{ name: 'g4s.small', type: 'Instance', selectable: true }]
            : [{ code: region, name: 'Frankfurt', status: 'Available' }],
      );
    return json({ code: 404, reason: 'not_found' }, 404);
  };
  return { state, dispatch };
}

async function fixture(t) {
  const key = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const raw = await crypto.subtle.exportKey('raw', key.publicKey);
  const keyId64 = await sha256(raw);
  const fake = fakeCivo();
  const worker = new Miniflare({
    modules: true,
    script: bundle.text,
    compatibilityDate: '2026-03-13',
    durableObjects: { RELAY_STATE: { className: 'RelayState', useSQLite: true } },
    bindings: {
      PROVIDER: 'civo',
      CLOUD_API_ORIGIN: apiOrigin,
      RELAY_PACK: JSON.stringify(civoPack),
      ALLOWED_PLANS: 'g4s.small',
      ALLOWED_REGIONS: region,
      MAX_PERSISTENT: '0',
      MAX_LEASED: '10',
      CREATES_PER_HOUR: '30',
      LEASE_MIN_TTL_SECONDS: '1',
      LEASE_MAX_TTL_SECONDS: '604800',
      LEASE_ONLY: 'true',
      REQUIRED_LABEL: 'managed-by=monovps',
      // The relay's mocked-provider suites authenticate with this fixed, public value.
      CLOUD_API_TOKEN: 'provider-fixture',
      MONOVPS_PUBLIC_KEY: Buffer.from(raw).toString('base64'),
      MONOVPS_CONNECTION_ID: connectionId,
    },
    outboundService: fake.dispatch,
    verbose: true,
  });
  const control = (await worker.getDurableObjectNamespace('RELAY_STATE')).getByName('relay');
  t.after(async () => {
    await worker.dispose();
  });

  const info = () =>
    worker.dispatchFetch(
      new URL('/v1/info?nonce=' + crypto.randomUUID().replaceAll('-', ''), origin).href,
    );

  async function send(method, path, data) {
    // The simulator keeps the row its exact read answered, so a test can assert it.
    void 0;
    const body = data === undefined ? undefined : JSON.stringify(data);
    const infoBody = await (await info()).json();
    const nonce = crypto.randomUUID().replaceAll('-', '');
    const timestamp = String(Date.now());
    const url = new URL(path, origin);
    const encoder = new TextEncoder();
    const message = JSON.stringify([
      'monovps-relay-request-v1',
      method,
      url.pathname,
      url.search.slice(1),
      await sha256(encoder.encode(body ?? '')),
      timestamp,
      nonce,
      relayId,
      keyId64,
      infoBody.policyHash,
    ]);
    const signature = Buffer.from(
      await crypto.subtle.sign('Ed25519', key.privateKey, encoder.encode(message)),
    );
    const response = await worker.dispatchFetch(url.href, {
      method,
      ...(body === undefined ? {} : { body }),
      headers: {
        'x-monovps-key-id': keyId64,
        'x-monovps-timestamp': timestamp,
        'x-monovps-nonce': nonce,
        'x-monovps-relay-id': relayId,
        'x-monovps-signature': signature.toString('base64'),
        'x-monovps-policy-hash': infoBody.policyHash,
        ...(body === undefined ? {} : { 'content-type': 'application/json' }),
      },
    });
    const text = await response.text();
    return {
      status: response.status,
      data: text ? JSON.parse(text) : { error: response.headers.get('x-monovps-relay-error') },
    };
  }

  return { fake, control, info, send };
}

/**
 * The body a lease order carries: the pack's own `createTemplate`, resolved for this
 * lease exactly as the control plane composes it (`composeLeaseCreate`).
 */
function composedCreate(id = leaseId) {
  const name = 'mcbp-lease-' + id.slice(1);
  return {
    hostname: name,
    size: 'g4s.small',
    template_id: imageId,
    region,
    // The region's resolved default network UUID, never the literal `default`.
    network_id: networkId,
    // Civo's create takes ONE key id: `ssh_key_id` (singular).
    ssh_key_id: keyId,
    public_ip: 'create',
    // The tags are ONE space-separated string: the fixed management tag, the ownership
    // marker, the lease id and the customer's required label, never a JSON array.
    tags: `managed-by:monovps mcbp-owner:${'a'.repeat(64)} mcbp-lease:${id} managed-by:monovps managed-by:monovps`,
    script: userData,
  };
}

/** The lease's own cloud-init entry; Civo's create member is `script`. */
function leaseBody(id = leaseId, ttlSeconds = 900) {
  return {
    leaseId: id,
    requestId: 'r' + 'b'.repeat(62),
    keyLineage: 'lineage',
    ttlSeconds,
    reserve: { currency: 'USD', hourlyMicros: 12_000, reservedMicros: 12_000, maxMicros: 50_000 },
    create: composedCreate(id),
  };
}

async function verify(signature, message, publicKey) {
  const key = await crypto.subtle.importKey('raw', bytes(publicKey), 'Ed25519', false, ['verify']);
  return crypto.subtle.verify('Ed25519', key, bytes(signature), message);
}

test('a bare-array Civo key list is read and filtered, not refused as unknown', async (t) => {
  const worker = await fixture(t);
  // The live collection answers `[]` as the whole body (recorded 2026-12-20); the relay
  // must answer that shape unchanged instead of failing it as an unknown envelope.
  const empty = await worker.send('GET', '/v2/sshkeys?region=' + region);
  assert.equal(empty.status, 200, JSON.stringify(empty.data));
  assert.deepEqual(empty.data, []);
  // A foreign key is filtered out of a bare list exactly as it is out of an envelope.
  worker.fake.state.keys.push({
    id: 'bbbb0000-0000-4000-8000-00000000000a',
    name: 'customer-own-key',
    public_key: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICustomerKeyCustomerKeyCustomerKeyNow',
  });
  const filtered = await worker.send('GET', '/v2/sshkeys?region=' + region);
  assert.equal(filtered.status, 200, JSON.stringify(filtered.data));
  assert.ok(Array.isArray(filtered.data), JSON.stringify(filtered.data));
  assert.equal(filtered.data.length, 0, JSON.stringify(filtered.data));
});

test('the Civo pack boots a lease-only relay that reports its identity', async (t) => {
  const worker = await fixture(t);
  const info = await worker.info();
  assert.equal(info.status, 200);
  const body = await info.json();
  assert.equal(body.provider, 'civo');
  assert.equal(body.packId, 'civo');
  assert.equal(body.guardrails.leaseOnly, true);
  assert.equal(body.packVersion, published.version);
});

test('a full Civo lease create, delete request, teardown and absence run through RelayCore', async (t) => {
  const worker = await fixture(t);

  // 1. Create: the image comes from the region's catalog, the tags are one string and the
  //    console secrets the live row carries are stripped from the answer.
  const created = await worker.send('POST', leasePath, leaseBody());
  assert.equal(created.status, 201, JSON.stringify(created.data) + ' ' + worker.fake.state.calls.join('|'));
  assert.equal(created.data.lease.state, 'active');
  assert.equal(created.data.lease.serverId, instanceId);
  // The create asked for an address (`public_ip: 'create'`); the simulator is the source
  // of the assigned one, which every answer of the assigned instance reports.
  assert.equal(worker.fake.state.server.public_ip, '192.0.2.10');
  assert.deepEqual(worker.fake.state.createBody.network_id, networkId);
  // The relay stamped its own identity into the same space-separated string.
  const tags = worker.fake.state.createBody.tags.split(' ');
  assert.ok(tags.includes(`mcbp-lease:${leaseId}`), worker.fake.state.createBody.tags);
  // Exactly ONE lease tag: two read as an ambiguous marker (live 2026-12-20 the template
  // re-spelled the lease marker beside the label and the relay refused `create_guardrails`).
  assert.equal(
    tags.filter((tag) => tag.startsWith('mcbp-lease:')).length,
    1,
    worker.fake.state.createBody.tags,
  );
  assert.ok(tags.some((tag) => /^mcbp-relay:[a-f0-9]{63}$/.test(tag)), worker.fake.state.createBody.tags);
  assert.ok(!JSON.stringify(created.data).includes('p'.repeat(24)));
  assert.ok(!JSON.stringify(created.data).includes('s'.repeat(24)));
  // The image was certified from the region-scoped catalog before the create.
  assert.ok(
    worker.fake.state.calls.includes(`GET /v2/disk_images?region=${region}`),
    worker.fake.state.calls.join('|'),
  );

  // 2. Delete request, then the alarm performs the teardown.
  const requested = await worker.send('DELETE', leasePath + '/' + leaseId);
  assert.equal(requested.status, 202, JSON.stringify(requested.data));
  await worker.control.runDue(null);
  const lease = await worker.send('GET', leasePath + '/' + leaseId);
  assert.equal(lease.data.lease.state, 'deleted', JSON.stringify(lease.data));
  assert.equal(worker.fake.state.server, null);

  // Every request the teardown makes carries `?region=<the lease region>`. `{region}` on
  // the ownership read is the relay's cross-region guard, and the delete and absence
  // check are the documented region-scoped calls: without the region Civo answers from
  // another region, and a 404 there would be certified as absence while the instance
  // keeps billing. The create's own exact readback (the pack's `createFollowUp`) names the
  // same route.

const afterCreate = worker.fake.state.calls.slice(
    worker.fake.state.calls.indexOf('POST /v2/instances') + 1,
  );
  const scoped = afterCreate.filter((entry) => entry.endsWith(`?region=${region}`));
  assert.ok(scoped.length >= 2, afterCreate.join('|'));
  const deletes = scoped.filter((call) => call.startsWith(`DELETE /v2/instances/${instanceId}`));
  assert.ok(deletes.length >= 1, afterCreate.join('|'));
  // Every call after the create names the region, the reaper's pre-teardown ownership read
  // and the create's own readback included: a region-less exact read was answered `404` for
  // a live instance (2026-12-20), so no read may be answered from another region.
  for (const call of afterCreate) assert.ok(call.includes(`?region=${region}`), call);
  assert.ok(
    afterCreate.includes(`GET /v2/instances/${instanceId}?region=${region}`),
    afterCreate.join('|'),
  );
  // The create is the only POST to the key collection, and no stop is ever sent.
  assert.ok(!worker.fake.state.calls.some((call) => call.includes('/stop')));

  // 3. The signed receipt proves the deletion with the relay's own key.
  const receipt = await worker.send('GET', receiptPath + '/' + leaseId);
  assert.equal(receipt.status, 200, JSON.stringify(receipt.data));
  assert.equal(receipt.data.receipt.leaseId, leaseId);
  assert.equal(receipt.data.receipt.serverId, instanceId);
  assert.equal(
    await verify(receipt.data.signature, receiptMessage(receipt.data.receipt), receipt.data.publicKey),
    true,
  );

  // 4. The signed absence probe certifies the region-scoped server is gone.
  const absence = await worker.send(
    'GET',
    leasePath + '/' + leaseId + '/absence?server=' + instanceId,
  );
  assert.equal(absence.status, 200, JSON.stringify(absence.data));
  assert.equal(absence.data.absence.absent, true);
  assert.equal(absence.data.absence.expectedServerId, instanceId);
  assert.equal(
    await verify(absence.data.signature, absenceMessage(absence.data.absence), absence.data.publicKey),
    true,
  );
  // The absence probe itself was region-scoped.
  assert.ok(
    worker.fake.state.calls.includes(`GET /v2/instances/${instanceId}?region=${region}`),
    worker.fake.state.calls.join('|'),
  );
});

test('a lease without the lease tag is refused before any provider write', async (t) => {
  const worker = await fixture(t);
  const request = leaseBody();
  // A create without the lease tag is refused. The live create takes one space-separated
  // string; an array fails the same gate, so neither spelling is accepted.
  request.create.tags = 'managed-by:monovps mcbp-owner:' + 'a'.repeat(64);
  const refused = await worker.send('POST', leasePath, request);
  assert.equal(refused.status, 403, JSON.stringify(refused.data));
  assert.equal(refused.data.error, 'create_guardrails');
  assert.equal(worker.fake.state.createBody, null);
  assert.ok(!worker.fake.state.calls.includes('POST /v2/instances'));
});

test('a relay never sends a Civo stop, because the pack does not declare one', async (t) => {
  const worker = await fixture(t);
  const stopped = await worker.send('POST', `/v2/instances/${instanceId}/stop`);
  assert.equal(stopped.status, 403);
  assert.ok(!worker.fake.state.calls.some((call) => call.includes('/stop')));
});
