import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import { startRelay } from './relay-harness.mjs';

/**
 * A catalog-following pack (OpenStack Keystone) whose **catalog** endpoints live on a
 * different host from the pack's own `endpoint.origin`.
 *
 * The pack addresses its lease API at the compute node it was authored against, and the
 * credential's token catalog grants the real endpoints: compute on `:8774`, network on
 * `:9696`. Two relay forwards are re-derived from pack data rather than from a caller's
 * path — the create follow-up re-read (`managedServer`) and the absence check that follows
 * a delete — and both must resolve through the same catalog join the authored routes use.
 * A forward that re-derived the origin from `pack.endpoint.origin` would throw
 * `Invalid upstream` (or answer 502) here and the lease would never converge.
 *
 * Nothing here reaches a provider: the identity endpoint, the pack node and every catalog
 * node are fakes at documentation hosts, asserted on their exact URL.
 */
const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));

const {
  outputFiles: [bundle],
} = await build({
  stdin: {
    contents: `
      export { policyPackSchema } from '../src/packs/schema.ts';
      export { isPrivateHost } from '../src/auth.ts';
    `,
    resolveDir: new URL('.', import.meta.url).pathname,
    sourcefile: 'catalog-follow-pack-entry.js',
  },
  bundle: true,
  format: 'esm',
  platform: 'node',
  write: false,
  logLevel: 'warning',
});
const { policyPackSchema, isPrivateHost } = await import(
  `data:text/javascript;base64,${Buffer.from(bundle.text).toString('base64')}`
);

const relayOrigin = 'https://relay.example.test';
const connectionId = 'c'.repeat(64);
const routes = '/v1/monovps/leases';
const PROJECT = '2'.repeat(32);

/** The host the pack's own `endpoint.origin` names — deliberately NOT a catalog host. */
const PACK_HOST = 'authored.openstack.example.test';
/** The hosts the credential's catalog grants. */
const COMPUTE = 'https://compute.openstack.example.test:8774';
const NETWORK = 'https://network.openstack.example.test:9696';
const IDENTITY = 'https://identity.openstack.example.test:5000';
const CATALOG_ORIGINS = [COMPUTE, NETWORK].join(',');

const LEASE_ID = 'l' + 'a'.repeat(31);
const SERVER_ID = '10000000-0000-4000-8000-000000000001';
const NETWORK_ID = '20000000-0000-4000-8000-000000000002';
const FLAVOR_ID = '30000000-0000-4000-8000-000000000003';
const IMAGE_ID = '40000000-0000-4000-8000-000000000004';

const applicationCredential = {
  applicationCredentialId: 'ab'.repeat(16),
  applicationCredentialSecret: 'fixture-application-credential-secret-0001',
  projectId: PROJECT,
};

/** The token a Keystone application-credential exchange answers (catalog shape, trimmed). */
const token = {
  token: {
    expires_at: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
    project: { id: PROJECT },
    user: null,
    catalog: [
      {
        type: 'compute',
        endpoints: [{ interface: 'public', region: 'europe-nl', url: COMPUTE + '/v2.1' }],
      },
      {
        type: 'network',
        endpoints: [{ interface: 'public', region: 'europe-nl', url: NETWORK }],
      },
      // Cinder's endpoint carries the project id after its version (`/v3/<project>`), the
      // shape the real catalog returns; the pack declares `volumev3`, so the exchange
      // requires it to resolve.
      {
        type: 'volumev3',
        endpoints: [
          { interface: 'public', region: 'europe-nl', url: COMPUTE + '/v3/' + PROJECT },
        ],
      },
    ],
  },
};

/**
 * The pack: native OpenStack routes carrying each service's own version, the create
 * acknowledged with an id and read back, and the per-service catalog map the real pack
 * declares (`/v2.0` → network).
 */
const catalogPack = policyPackSchema.parse({
  id: 'openstack',
  version: '1.0.0',
  licence: 'Synthetic catalog-following fixture',
  policy: {
    read: [
      `/v2\\.1/servers(?:/detail)?`,
      `/v2\\.1/servers/[0-9a-f-]{36}`,
      `/v2\\.1/flavors/[0-9a-f-]{36}`,
      `/v2\\.1/images/[0-9a-f-]{36}`,
      // Glance's own unprefixed route. No service prefix covers it, so the join must refuse
      // it rather than quietly send it to the compute node as `/v2.1/images/<id>`.
      `/v2/images/[0-9a-f-]{36}`,
      '/v2\\.0/networks',
      '/v2\\.0/ports',
      '/v2\\.0/ports/[0-9a-f-]{36}',
    ],
    pinnedQueries: [{ path: '/v2\\.0/networks', query: { 'router:external': 'true' } }],
    volumeCreate: [],
    serverAction: [{ command: 'start', class: 'power' }],
    create: ['/name', '/flavorRef', '/imageRef', '/networks', '/key_name', '/metadata'],
  },
  endpoint: {
    origin: 'https://' + PACK_HOST + ':8774',
    minimumLeaseVersion: '2.4.0',
    auth: {
      kind: 'keystone-v3',
      secret: 'OPENSTACK_KEYSTONE',
      tokenOrigin: IDENTITY,
      tokenPath: '/v3/auth/tokens',
      subjectTokenHeader: 'x-subject-token',
      header: 'x-auth-token',
      prefix: '',
      expiresAt: '/token/expires_at',
      serviceType: 'compute',
      interface: 'public',
      region: 'europe-nl',
      catalogOrigin: true,
      // Exactly the shape the real Leafcloud pack ships: a network entry and the Cinder
      // version, and **no** `/v2.1` entry — the compute routes are core APIs of the
      // `serviceType` endpoint, not a service prefix. Declaring one here would hide a
      // regression where every Nova route is refused for having no prefix.
      serviceEndpoints: [
        { type: 'network', prefix: '/v2.0' },
        { type: 'volumev3', prefix: '/v3/' },
      ],
      catalogOrigins: [COMPUTE, NETWORK],
    },
  },
  receipt: {
    root: '/server',
    id: '/id',
    name: '/name',
    addresses: ['/addresses'],
    status: '/status',
    ips: [{ pointer: '/addresses', version: 'v4' }],
  },
  lease: {
    marker: 'labels',
    selector: null,
    selectorDelimiter: '=',
    serverCollection: '/v2.1/servers',
    serverIdPattern: '[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}',
    serverIdType: 'string',
    rowIdField: '/id',
    createRoot: '/server',
    planField: '/flavorRef',
    excludedPlanPrefix: null,
    pagination: { kind: 'none' },
    maxPages: 20,
    responseStyle: 'nested',
    createFollowUp: { responseIdPointer: '/server/id', maxPolls: 3, pollIntervalMs: 0 },
  },
  rules: {
    serverPath: '/v2.1/servers',
    keyPath: '/v2.1/os-keypairs',
    volumePath: `/v3/${PROJECT}/volumes`,
    snapshotPath: `/v3/${PROJECT}/snapshots`,
    volumeId: 'uuid',
    actionStyle: 'body',
    ownerKey: 'mcbp_owner',
    ownerPattern: 'mcbp-[a-f0-9]{64}',
    ownerMarkerFormat: 'mcbp-{digest}',
    planField: '/flavorRef',
    regionField: null,
    imageField: '/imageRef',
    backupsField: '/',
    nameField: '/name',
    sshKeysField: '/key_name',
    sshKeyKind: 'name',
    marker: 'labels',
    markerPath: '/metadata',
    labelListPath: '/metadata',
    labelKeyField: '/managed-by',
    labelValueField: '/managed-by',
    createRule: 'none',
    defaultNetwork: {
      pathTemplate: '/v2.0/networks',
      listPointer: '/networks',
      idField: '/id',
      matchField: '/router:external',
      matchEquals: true,
      query: { 'router:external': 'true' },
    },
    volumeSizeField: '/size',
    networkField: '/',
    networkFields: [],
    volumeServerField: '/',
    actionFields: {},
  },
  runtime: {
    leaseOnly: {
      noQuery: ['/v2.1/servers'],
      anyQuery: [],
      sentinelPath: null,
      keyNameLookup: false,
      catalogPath: null,
      // Admits Glance's unprefixed image route through the lease-only gate so the *join*
      // is what decides it: with no matching service prefix, the join must refuse.
      imagePattern: '/v2/images/[0-9a-f-]{36}',
    },
    consoleFields: [],
    ownershipStyle: 'labels',
    trackPrimaryIps: false,
    volumes: false,
    checkVolumeRegion: false,
    suppressionFingerprint: null,
    imageRule: 'template',
    imagePath: '/v2.1/images/',
    imageRoot: '/image',
    imageIdField: '/id',
    imageChecks: [{ pointer: '/status', equals: 'ACTIVE' }],
    sentinelRequired: false,
    accountAlias: null,
    accountPath: null,
    metricsPath: null,
    dependencyPattern: '/v2\\.0/ports/[0-9a-f-]{36}',
    resources: [
      {
        kind: 'servers',
        route: '/v2.1/servers',
        collection: '/servers',
        response: '/servers',
        rowId: '/id',
        operations: ['list', 'read'],
      },
    ],
    dependencies: [],
  },
  teardown: {
    ownership: {
      pathTemplate: '/v2.1/servers/{id}',
      pointer: '/server/metadata',
      kind: 'labels',
      key: 'mcbp-lease',
    },
    steps: [
      { method: 'GET', pathTemplate: '/v2.1/servers/{id}', expectStatus: [200, 404] },
      {
        method: 'DELETE',
        pathTemplate: '/v2.1/servers/{id}',
        expectStatus: [202, 204, 404],
      },
    ],
    absence: { kind: 'status', pathTemplate: '/v2.1/servers/{id}', expectStatus: 404 },
  },
});

const packJson = JSON.stringify(catalogPack);

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const leaseBody = () => ({
  leaseId: LEASE_ID,
  requestId: 'r' + 'b'.repeat(62),
  keyLineage: 'lineage',
  ttlSeconds: 900,
  reserve: { currency: 'USD', hourlyMicros: 12_000, reservedMicros: 12_000, maxMicros: 50_000 },
  create: {
    name: 'mcbp-lease-' + LEASE_ID.slice(1),
    flavorRef: FLAVOR_ID,
    imageRef: IMAGE_ID,
    networks: [{ uuid: NETWORK_ID }],
    key_name: 'lease-key',
    // Nova carries the lease markers as server metadata, the map the pack declares as
    // `rules.markerPath`; this is the shape the real openstack pack composes.
    metadata: {
      'managed-by': 'monovps',
      // The shared owner marker: `mcbp-` + the 64-hex SHA-256 digest the pack's
      // `ownerPattern` requires (`mcbp-[a-f0-9]{64}`), exactly as the control plane builds it.
      mcbp_owner: 'mcbp-' + 'a'.repeat(64),
      'mcbp-lease': LEASE_ID,
    },
  },
});

/**
 * The provider as OpenStack really serves it, split across hosts: the identity endpoint
 * issues the token, the **catalog** compute node answers the server routes, and the
 * **catalog** network node answers the Neutron routes. The authored pack host answers
 * nothing, so any forward that falls back to it is caught.
 */
function openstack(state = { servers: new Map(), deletions: 0 }) {
  return async (request, url) => {
    if (url.origin === IDENTITY) {
      if (url.pathname !== '/v3/auth/tokens') return new Response(null, { status: 404 });
      state.exchanges = (state.exchanges ?? 0) + 1;
      return new Response(JSON.stringify(token), {
        status: 201,
        headers: { 'x-subject-token': 'subject-token-' + state.exchanges },
      });
    }
    if (url.origin === NETWORK) {
      if (request.method === 'GET' && url.pathname === '/v2.0/networks')
        return Response.json({
          networks: [{ id: NETWORK_ID, name: 'external', 'router:external': true, shared: true }],
        });
      return new Response(null, { status: 404 });
    }
    if (url.origin !== COMPUTE) return new Response(null, { status: 404 });
    const server = url.pathname.match(/^\/v2\.1\/servers\/([0-9a-f-]{36})$/);
    if (request.method === 'POST' && url.pathname === '/v2.1/servers') {
      const body = await request.json();
      // Nova acknowledges an id and nothing else; the relay must read the row back.
      state.servers.set(body.server.name, { id: SERVER_ID, body: body.server });
      return Response.json({ server: { id: SERVER_ID } }, { status: 202 });
    }
    if (request.method === 'GET' && server) {
      const row = [...state.servers.values()].find((item) => item.id === server[1]);
      if (!row) return new Response(null, { status: 404 });
      return Response.json({
        server: {
          id: row.id,
          name: row.body.name,
          status: 'ACTIVE',
          metadata: row.body.metadata,
          addresses: { external: [{ addr: '203.0.113.10', version: 4 }] },
        },
      });
    }
    if (request.method === 'DELETE' && server) {
      for (const [name, row] of state.servers) if (row.id === server[1]) state.servers.delete(name);
      state.deletions += 1;
      return new Response(null, { status: 204 });
    }
    if (request.method === 'GET' && url.pathname === '/v2.1/images/' + IMAGE_ID)
      // Nova's own view of the image catalog, admitted by the pack's `template` checks.
      return Response.json({ image: { id: IMAGE_ID, status: 'ACTIVE' } });
    if (request.method === 'GET' && url.pathname === '/v2.1/servers')
      return Response.json({ servers: [...state.servers.values()].map((row) => ({ id: row.id })) });
    return new Response(null, { status: 404 });
  };
}

async function relay(t, { provider, origins = [IDENTITY, COMPUTE, NETWORK], bindings = {} }) {
  return startRelay(t, {
    pack: packJson,
    origin: relayOrigin,
    connectionId,
    expectOrigins: origins,
    bindings: {
      // The deployment's own pins the control plane emits with the pack.
      PROVIDER: 'openstack',
      CLOUD_API_ORIGIN: 'https://' + PACK_HOST + ':8774',
      // The deployment pins the identity host the pack names as its `tokenOrigin`; the
      // control plane derives this from the pack (`TOKEN_ORIGIN`) exactly the same way.
      TOKEN_ORIGIN: IDENTITY,
      CLOUD_API_SECRETS: JSON.stringify({ OPENSTACK_KEYSTONE: JSON.stringify(applicationCredential) }),
      CATALOG_ORIGINS,
      ALLOWED_PLANS: FLAVOR_ID,
      ALLOWED_REGIONS: 'europe-nl',
      ...bindings,
    },
    provider,
  });
}

test('a lease create, its create-recovery re-read, delete and the 404 absence check all converge across catalog hosts', async (t) => {
  const state = { servers: new Map(), deletions: 0 };
  const worker = await relay(t, { provider: openstack(state) });

  const created = await worker.send('POST', routes, leaseBody());
  assert.equal(
    created.status,
    201,
    JSON.stringify(created.data) + ' ' + worker.calls.join('|'),
  );
  assert.equal(created.data.lease.state, 'active');
  assert.equal(created.data.lease.serverId, SERVER_ID);
  // The create and the follow-up read are both on the compute catalog node, never on the
  // pack's own authored host.
  assert.ok(
    worker.calls.includes(`${COMPUTE} POST /v2.1/servers`),
    'the create reaches the catalog compute node',
  );
  assert.ok(
    worker.calls.includes(`${COMPUTE} GET /v2.1/servers/${SERVER_ID}`),
    'the create follow-up re-read reaches the catalog compute node',
  );
  // The placement default-network read is a lease-essential forwarded route on the
  // Neutron catalog host; it must be joined onto `network`, never the compute node.
  const placement = await worker.send('GET', '/v2.0/networks?router%3Aexternal=true');
  assert.equal(placement.status, 200, JSON.stringify(placement.data) + ' ' + worker.calls.join(' | '));
  assert.deepEqual(placement.data.networks.map((row) => row.id), [NETWORK_ID]);
  assert.ok(
    worker.calls.some((call) => call.startsWith(`${NETWORK} GET /v2.0/networks`)),
    'the placement network lookup reaches the catalog network node: ' + worker.calls.join(' | '),
  );
  assert.ok(
    worker.calls.every((call) => !call.startsWith(`${COMPUTE} GET /v2.0/networks`)),
    'the network route is never joined onto the compute node: ' + worker.calls.join(' | '),
  );
  // One exchange served the whole lease.
  assert.equal(state.exchanges, 1);

  // The create-recovery re-read through the relay's own managed-server path. Before the
  // fix this answered 502 (`Invalid upstream`): the re-read was re-derived from the pack's
  // authored origin, which no catalog endpoint lives on.
  const read = await worker.send('GET', `/v2.1/servers/${SERVER_ID}`);
  assert.equal(read.status, 200, JSON.stringify(read.data) + ' ' + worker.calls.join('|'));
  assert.equal(read.data.server.id, SERVER_ID);
  assert.equal(read.data.server.name, leaseBody().create.name);

  // Delete, then let the scheduled teardown run. The recipe re-reads the exact server,
  // deletes it, and proves absence with the pack's 404 check — every one of those forwards
  // is joined onto the catalog compute node, never the pack's authored origin.
  const removed = await worker.send('DELETE', `${routes}/${LEASE_ID}`);
  assert.equal(removed.status, 202, JSON.stringify(removed.data) + ' ' + worker.calls.join('|'));
  await sleep(1_100);
  await worker.control.runDue();
  const row = await worker.control.exec('SELECT state FROM leases WHERE leaseId = ?', LEASE_ID);
  assert.equal(row[0].state, 'deleted', JSON.stringify(row));
  assert.equal(state.deletions, 1);
  assert.equal(state.servers.size, 0, 'no orphan server is left behind');
  assert.ok(
    worker.calls.filter((call) => call === `${COMPUTE} GET /v2.1/servers/${SERVER_ID}`).length >= 3,
    'the delete and its absence check each re-read the exact server: ' + worker.calls.join('|'),
  );

  // The absence check itself is the last forward the teardown made: the exact server read
  // after the delete. It reached the catalog compute node (never throwing `Invalid
  // upstream`) and the provider answered 404, which the pack reads as absence. The lease
  // is `deleted` because that 404 converged, not because a read was skipped.
  const reads = worker.calls.filter((call) => call === `${COMPUTE} GET /v2.1/servers/${SERVER_ID}`);
  // The create follow-up, the explicit re-read above, and the teardown's own re-read and
  // absence poll: several exact reads, every one of them on the catalog compute node.
  assert.ok(reads.length >= 4, 'the teardown re-read and proved absence: ' + worker.calls.join('|'));
  // Every server forward stayed on the compute catalog node; none touched the authored host.
  assert.ok(
    worker.calls.every((call) => !call.includes(PACK_HOST)),
    'no forward reaches the pack\'s authored origin: ' + worker.calls.join('|'),
  );
});

test('a catalog endpoint that is not a declared origin is refused, never reached', async (t) => {
  // The token's catalog names a compute node the pack did not declare. The exchange fails
  // closed, so the relay never forwards to (or authenticates against) a foreign host.
  const foreign = structuredClone(token);
  foreign.token.catalog[0].endpoints[0].url = 'https://foreign.openstack.example.test:8774/v2.1';
  const worker = await relay(t, {
    provider: async (request, url) => {
      if (url.origin === IDENTITY)
        return new Response(JSON.stringify(foreign), {
          status: 201,
          headers: { 'x-subject-token': 'subject-token' },
        });
      return new Response(null, { status: 500 });
    },
  });
  const created = await worker.send('POST', routes, leaseBody());
  assert.notEqual(created.status, 201, JSON.stringify(created.data));
  assert.ok(
    worker.origins.every((origin) => origin !== 'https://foreign.openstack.example.test:8774'),
    'a foreign catalog host is never reached: ' + worker.origins.join('|'),
  );
  assert.ok(
    worker.calls.every((call) => !call.includes('/v2.1/servers')),
    'no provider server route is attempted: ' + worker.calls.join('|'),
  );
});

test('a private catalog address is refused even when it is a declared origin', async (t) => {
  // Both the pack and the deployment pin the private address as a catalog origin. The join
  // still refuses it: an RFC 1918 endpoint is never a provider API.
  const privateOrigin = 'https://10.0.0.5:8774';
  const privateToken = structuredClone(token);
  privateToken.token.catalog[0].endpoints[0].url = privateOrigin + '/v2.1';
  const worker = await relay(t, {
    origins: [IDENTITY, COMPUTE, NETWORK],
    bindings: { CATALOG_ORIGINS: [COMPUTE, NETWORK, privateOrigin].join(',') },
    provider: async (request, url) => {
      if (url.origin === IDENTITY)
        return new Response(JSON.stringify(privateToken), {
          status: 201,
          headers: { 'x-subject-token': 'subject-token' },
        });
      return new Response(null, { status: 500 });
    },
  });
  const created = await worker.send('POST', routes, leaseBody());
  assert.notEqual(created.status, 201, JSON.stringify(created.data));
  assert.ok(
    worker.origins.every((origin) => origin !== privateOrigin),
    'a private catalog host is never reached: ' + worker.origins.join('|'),
  );
});

test('a route under no declared service prefix is refused, not joined onto the compute base', async (t) => {
  // `/v2/images/<id>` is Glance's own route and belongs to no declared service prefix of
  // this pack (it declares `/v2.0` and `/v2.1`). Joined onto the compute base it would
  // become `/v2.1/images/<id>` — a route the caller never asked for. It is refused.
  const worker = await relay(t, { provider: openstack() });
  // Warm the session so the refusal is the join's, not the exchange's.
  await worker.send('GET', `/v2.1/servers/${SERVER_ID}`);
  const before = worker.calls.length;
  const refused = await worker.send('GET', `/v2/images/${IMAGE_ID}`);
  assert.notEqual(refused.status, 200, JSON.stringify(refused.data) + ' calls=' + worker.calls.join('|'));
  const attempted = worker.calls.slice(before);
  assert.ok(
    attempted.every((call) => !call.includes('/images/')),
    'the unprefixed image route is never joined onto the compute base: ' + worker.calls.join('|'),
  );
});

/**
 * A provider that revokes the token it issued: the first `revocations` **compute** forwards
 * answer `401` and every later one succeeds. The identity endpoint counts its exchanges, so
 * a test can assert exactly how many re-authentications a 401 cost. Only compute forwards
 * are revoked, so the token exchange itself always succeeds.
 */
function revoking(state, { revocations = 1 } = {}) {
  const inner = openstack(state);
  return async (request, url) => {
    if (url.origin === IDENTITY) return inner(request, url);
    if (url.origin === COMPUTE) {
      state.forwarded = (state.forwarded ?? 0) + 1;
      if (state.forwarded <= revocations) return new Response(null, { status: 401 });
    }
    return inner(request, url);
  };
}

/** Every forward to the provider, excluding the token exchange. */
const providerForwards = (worker) => worker.calls.filter((call) => !call.startsWith(`${IDENTITY} `));
const exchangesOf = (worker) =>
  worker.calls.filter((call) => call === `${IDENTITY} POST /v3/auth/tokens`).length;

test('a revoked token costs exactly one re-authentication, end to end through the relay', async (t) => {
  const state = { servers: new Map(), deletions: 0 };
  const worker = await relay(t, { provider: revoking(state, { revocations: 1 }) });
  // The relay holds a token the provider revokes: the first read answers 401, the relay
  // invalidates once and re-exchanges, and the retried read succeeds. Exactly one renewal,
  // and the caller sees the real answer.
  const before = exchangesOf(worker);
  assert.equal(before, 0);
  const read = await worker.send('GET', '/v2.1/servers');
  assert.equal(read.status, 200, JSON.stringify(read.data) + ' ' + worker.calls.join('|'));
  // One forward refused, one retry: two attempts at the route, never three.
  const attempts = providerForwards(worker).filter((call) =>
    call.startsWith(`${COMPUTE} GET /v2.1/servers`),
  );
  assert.equal(
    attempts.length,
    2,
    'the refused read was retried exactly once: ' + worker.calls.join('|'),
  );
  assert.equal(
    exchangesOf(worker),
    2,
    'the first exchange plus exactly one re-exchange: ' + worker.calls.join('|'),
  );
});

test('a 401 that repeats surfaces the provider error after one renewal, never a loop', async (t) => {
  const state = { servers: new Map(), deletions: 0 };
  // Every compute forward is refused, so the renewed token is refused too. The `renewed`
  // bound is what stops this after one renewal; without it the relay would renew forever.
  const worker = await relay(t, {
    provider: revoking(state, { revocations: Number.MAX_SAFE_INTEGER }),
  });
  const read = await worker.send('GET', '/v2.1/servers');
  assert.equal(
    read.status,
    401,
    'the provider 401 stands after the one renewal: ' + worker.calls.join('|'),
  );

  // Exactly two attempts at the route: the refused call and its single retry.
  const attempts = providerForwards(worker).filter((call) =>
    call.startsWith(`${COMPUTE} GET /v2.1/servers`),
  );
  assert.equal(
    attempts.length,
    2,
    'attempted twice, never in a loop: ' + worker.calls.join('|'),
  );
  assert.equal(
    exchangesOf(worker),
    2,
    'the first exchange plus exactly one renewal: ' + worker.calls.join('|'),
  );
});

test('the default-network placement lookup resolves on the Neutron catalog endpoint, and only its pinned query', async (t) => {
  // `defaultPlacementLookup` admits exactly the pack's `pinnedQueries` pair and `read()`
  // serves it narrowed to the rows that prove themselves the external network. This is the
  // Leafcloud query (`/v2.0/networks?router:external=true`) on a catalog pack, so the read
  // must be joined onto the token's `network` endpoint, not the compute one.
  const worker = await relay(t, { provider: openstack() });
  const placement = await worker.send('GET', '/v2.0/networks?router%3Aexternal=true');
  assert.equal(placement.status, 200, JSON.stringify(placement.data) + ' ' + worker.calls.join('|'));
  // Narrowed to the one default row and its id fields — never the rest of the account.
  assert.deepEqual(Object.keys(placement.data.networks[0]).sort(), ['id', 'router:external']);
  assert.equal(placement.data.networks[0].id, NETWORK_ID);
  assert.ok(
    worker.calls.some((call) => call.startsWith(`${NETWORK} GET /v2.0/networks`)),
    'the lookup is joined onto the network catalog endpoint: ' + worker.calls.join('|'),
  );
  // Any other query on that route is refused: the pin is literal, never a prefix.
  for (const widened of [
    '/v2.0/networks?router%3Aexternal=true&name=external',
    '/v2.0/networks?router%3Aexternal=false',
    '/v2.0/networks?router%3Aexternal=true&router%3Aexternal=true',
  ]) {
    const refused = await worker.send('GET', widened);
    assert.notEqual(refused.status, 200, widened + ' -> ' + JSON.stringify(refused.data));
  }
});

test('a catalog origin the parser rewrites to v4-mapped IPv6 is refused before any forward', async (t) => {
  // The review's bypass: `catalogOrigins: ["https://[::ffff:169.254.169.254]"]` used to be
  // accepted because the check read `::ffff:` text. The URL parser normalises that literal
  // to `[::ffff:a9fe:a9fe]`, so the check now runs on bytes and the host is refused.
  const mapped = 'https://[::ffff:a9fe:a9fe]';
  const rewritten = new URL('https://[::ffff:169.254.169.254]');
  assert.equal(rewritten.hostname, '[::ffff:a9fe:a9fe]', 'the parser rewrites a dotted tail');

  const mappedToken = structuredClone(token);
  mappedToken.token.catalog[0].endpoints[0].url = mapped + '/v2.1';
  const worker = await relay(t, {
    // The deployment pins the literal, exactly as a customer's generated relay would.
    origins: [IDENTITY, COMPUTE, NETWORK, mapped],
    bindings: { CATALOG_ORIGINS: [COMPUTE, NETWORK, mapped].join(',') },
    provider: async (request, url) => {
      if (url.origin === IDENTITY)
        return new Response(JSON.stringify(mappedToken), {
          status: 201,
          headers: { 'x-subject-token': 'subject-token' },
        });
      return new Response(null, { status: 500 });
    },
  });
  const created = await worker.send('POST', routes, leaseBody());
  assert.notEqual(created.status, 201, JSON.stringify(created.data));
  assert.ok(
    worker.origins.every((origin) => origin !== mapped),
    'the v4-mapped metadata host is never reached: ' + worker.origins.join('|'),
  );
  assert.ok(
    worker.calls.every((call) => !call.includes('/v2.1/servers')),
    'no provider server route is attempted: ' + worker.calls.join('|'),
  );
  // The pack itself parses (a literal is not a policy decision), but the deployment's own
  // origin policy refuses it, and `catalogEndpoint`/`pinnedUpstream` both re-check it, so
  // no path from an installed pack reaches the host.
  assert.equal(isPrivateHost(new URL(mapped).hostname), true);
});
