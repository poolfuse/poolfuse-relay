import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

/**
 * The Scaleway customer pack, end to end inside Miniflare.
 *
 * Scaleway authorizes every call with one header (`X-Auth-Token`), returns `tags` as a
 * flat `key:value` array, takes its cloud-config as a separate `text/plain` call and
 * reserves a created server `stopped` until a `poweron` action. Relay 2.3.0 carries all of
 * that as pack data (`lease.postCreate`), so this test proves a full customer lease: the
 * composed create, the boot-volume tag, the cloud-init write, the power-on, a `DELETE`
 * request, the `alarm` teardown (power-off → `stopped` → delete → server `404` → volume
 * delete → absence) and the signed receipt and absence evidence.
 *
 * The control-plane pack module is bundled exactly as the control plane loads it; the
 * path is assembled from parts because the relay export scans this file and must stay
 * provider-free.
 */
const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { Miniflare } = require(require.resolve('miniflare', { paths: [wrangler] }));
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));
const root = new URL('..', import.meta.url).pathname;
const controlPlane = fileURLToPath(new URL('../../../src/modules/', import.meta.url));
const packModule = fileURLToPath(
  new URL('../../../src/modules/byok/relay-packs/providers/', import.meta.url),
);

/** The relay's own pack parser, bundled with the same pipeline the relay boots. */
const { parseRelayPack } = await (async () => {
  const { outputFiles } = await build({
    stdin: { contents: `export { parseRelayPack } from './src/pack.ts';`, resolveDir: root },
    bundle: true,
    format: 'esm',
    write: false,
    logLevel: 'warning',
  });
  return import(
    `data:text/javascript;base64,${Buffer.from(outputFiles[0].text).toString('base64')}`
  );
})();

/** Bundle the checked-in pack module exactly as the control plane loads it. */
async function loadPack() {
  const { outputFiles } = await build({
    stdin: {
      contents: `
        import * as sections from './byok/relay-packs/providers/scaleway.ts';
        export default {
          id: 'scaleway',
          version: '1.1.0',
          licence: 'PoolFuse Relay Pack Licence 1.0',
          policy: sections.scalewayPolicy,
          endpoint: sections.scalewayEndpoint,
          receipt: sections.scalewayReceipt,
          lease: sections.scalewayLease,
          rules: sections.scalewayRules,
          runtime: sections.scalewayRuntime,
          teardown: sections.scalewayTeardown,
        };
      `,
      resolveDir: controlPlane,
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

/** The relay Worker bundle the relay is booted from. */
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
      }
    `,
    resolveDir: root,
  },
  bundle: true,
  format: 'esm',
  write: false,
  external: ['cloudflare:workers'],
});

/** The relay's own receipt and absence statements, bundled so the proof is checked. */
const {
  outputFiles: [statementBundle],
} = await build({
  stdin: {
    contents: `export { receiptMessage, absenceMessage, bytes } from './src/protocol.ts';`,
    resolveDir: root,
  },
  bundle: true,
  format: 'esm',
  platform: 'node',
  write: false,
  logLevel: 'warning',
});
const { receiptMessage, absenceMessage, bytes } = await import(
  `data:text/javascript;base64,${Buffer.from(statementBundle.text).toString('base64')}`
);

const origin = 'https://relay.example.test';
const connectionId = 'c'.repeat(64);
const relayId = origin + '#' + connectionId;
const leasePath = '/v1/monovps/leases';
const receiptPath = '/v1/monovps/receipts';
const zone = 'fr-par-1';
const serverId = 'a20a3857-dad4-4d96-a919-2d459f71f3e8';
const volumeId = '11111111-1111-4111-8111-111111111111';
// A read-only `slice_` segment of the image's own boot volume, keyed `slice_0` in the
// server's volume map: the capture skips a key with that prefix, so the relay never tags,
// reads or deletes it as a device of the lease.
const sliceKey = 'slice_0';
const sliceVolumeId = '22222222-2222-4222-8222-222222222222';
const projectId = '33333333-3333-4333-8333-333333333333';
const organizationId = '44444444-4444-4444-8444-444444444444';
const plan = 'DEV1-S';
const image = '9a8b7c6d-5e4a-4a3b-8c2d-1e0f9a8b7c6d';
const leaseId = 'l' + 'a'.repeat(31);
const serverName = 'mcbp-lease-' + leaseId.slice(1);
const userData = '#cloud-config\nruncmd:\n  - echo ok\n';
const zonePath = `/instance/v1/zones/${zone}`;
const servers = `${zonePath}/servers`;
const volumes = `${zonePath}/volumes`;

const sha256 = async (value) =>
  Buffer.from(await crypto.subtle.digest('SHA-256', value)).toString('hex');

/** The pack the control plane generates, pinned to this suite's mock origin. */
async function packFixture() {
  const source = await loadPack();
  const apiOrigin = JSON.parse(JSON.stringify(source.endpoint.origin));
  const pack = parseRelayPack({ ...source, endpoint: { ...source.endpoint, origin: apiOrigin } });
  return { pack, apiOrigin };
}

/** The rows a Scaleway Instance API answers with. */
function serverRow(body, state) {
  return {
    id: serverId,
    name: body.name,
    organization: '44444444-4444-4444-8444-444444444444',
    project: body.project,
    commercial_type: body.commercial_type,
    dynamic_ip_required: body.dynamic_ip_required,
    enable_ipv6: body.enable_ipv6,
    hostname: body.name,
    image: { id: body.image, name: 'ubuntu_noble' },
    protected: false,
    public_ip: { id: volumeId, address: '192.0.2.10', dynamic: true },
    public_ips: [{ id: volumeId, address: '192.0.2.10', dynamic: true }],
    // Live Scaleway refuses a delete while the server is not `stopped`.
    state,
    state_detail: state === 'running' ? 'booted' : state,
    tags: body.tags,
    security_group: null,
    maintenances: [],
    // The volumes are a keyed object, exactly as a live create answers it: the boot
    // volume at device `0` and the read-only `slice_` segment beside it.
    volumes: {
      '0': { id: volumeId, name: body.name + '-0', size: body.volumes?.['0']?.size ?? 0, volume_type: 'l_ssd' },
      [sliceKey]: { id: sliceVolumeId, name: body.name + '-slice', size: 0, volume_type: 'b_ssd' },
    },
    boot_type: 'local',
    zone,
  };
}

function fixturePack(t, { pack, apiOrigin, calls, native, publicKey, organization = organizationId }) {
  return new Miniflare({
    modules: true,
    script: bundle.text,
    compatibilityDate: '2026-03-13',
    durableObjects: { RELAY_STATE: { className: 'RelayState', useSQLite: true } },
    bindings: {
      PROVIDER: 'scaleway',
      MAX_SERVERS: '1',
      CLOUD_API_ORIGIN: apiOrigin,
      // The pack names its credential slot; the mocked-provider suites authenticate with
      // this fixed, public value, exactly like the relay's own fixtures.
      CLOUD_API_SECRETS: JSON.stringify({ SCW_SECRET_KEY: 'provider-fixture' }),
      RELAY_PACK: JSON.stringify(pack),
      ALLOWED_PLANS: plan,
      ALLOWED_REGIONS: zone,
      // The operator's own organization: the only value `{organization}` is filled from.
      ACCOUNT_ORGANIZATION: organization,
      MAX_PERSISTENT: '0',
      MAX_LEASED: '10',
      LEASE_MIN_TTL_SECONDS: '1',
      LEASE_MAX_TTL_SECONDS: '604800',
      LEASE_ONLY: 'true',
      REQUIRED_LABEL: 'managed-by=monovps',
      MONOVPS_PUBLIC_KEY: publicKey,
      MONOVPS_CONNECTION_ID: connectionId,
    },
    outboundService: async (request) => {
      const url = new URL(request.url);
      calls.push(`${request.method} ${url.pathname}${url.search}`);
      if (url.origin !== apiOrigin) return new Response(null, { status: 400 });
      return native(request, url);
    },
  });
}

async function fixture(t, options = {}) {
  const key = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const raw = await crypto.subtle.exportKey('raw', key.publicKey);
  const signingKeyId = await sha256(raw);
  const { pack, apiOrigin } = await packFixture();
  const calls = [];
  const state = {
    // A test may fail the create's own power-on to prove the leased row stays owned.
    failPowerOn: options.failPowerOn === true,
    createBody: null,
    server: null,
    volumeTags: {},
    cloudInit: null,
    // The create reserves the server stopped; only `poweron` runs it.
    powered: false,
    deletedVolumes: [],
    requiredStatus: null,
  };
  const json = (value, status = 200) => Response.json(value, { status });
  const notFound = () =>
    json({ message: 'resource is not found', resource: 'server', type: 'not_found' }, 404);

  const native = async (request, url) => {
    const path = url.pathname;
    const method = request.method;
    if (method === 'POST' && path === servers) {
      state.createBody = await request.json();
      // Live Scaleway refuses a create body carrying an unknown member; `hostname`, `zone`
      // and a volume-template `tags` are not members of `POST /servers`.
      const volumesBody = state.createBody.volumes ?? {};
      assert.equal(state.createBody.hostname, undefined);
      assert.equal(state.createBody.security_group, undefined);
      assert.equal(volumesBody['0']?.tags, undefined);
      assert.equal(state.createBody.ssh_keys, undefined, 'no SSH key member on POST /servers');
      // A live zonal create must name a project; the pack resolves the account's own.
      assert.equal(typeof state.createBody.project, 'string', 'project is required');
      state.server = {
        ...serverRow(state.createBody, 'stopped'),
        // The create answers the reservation, stopped and without volume tags.
        tags: state.createBody.tags,
      };
      return json({ server: state.server }, 201);
    }
    if (method === 'PATCH' && path.startsWith(`${volumes}/`)) {
      const id = path.slice(volumes.length + 1);
      const body = await request.json();
      // A live volume PATCH carries the `{ tags }` member alone, exactly the shape the
      // adapter sends (`lifecycle.ts`: `client.patch(zonePath(volumes/{id}), { tags })`):
      // the volume's read-only members are never echoed back.
      assert.deepEqual(Object.keys(body), ['tags'], 'the volume update is the tags member');
      assert.ok(Array.isArray(body.tags), 'tags is the volume tag list');
      const device = Object.entries(state.server?.volumes ?? {}).find(([, row]) => row.id === id);
      if (!state.server || !device)
        return json({ message: 'resource is not found', resource: 'volume', type: 'not_found' }, 404);
      state.volumeTags[id] = body.tags;
      return json({ volume: { id, name: device[1].name, tags: body.tags, server: { id: serverId } } });
    }
    if (method === 'PATCH' && path === `${servers}/${serverId}/user_data/cloud-init`) {
      // The raw cloud-config travels as `text/plain`; the live answer is `204`.
      state.cloudInitType = request.headers.get('content-type');
      state.cloudInitBody = await request.text();
      state.cloudInitIsJson = /^\s*\{/.test(state.cloudInitBody);
      return new Response(null, { status: 204 });
    }
    if (method === 'POST' && path === `${servers}/${serverId}/action`) {
      const body = await request.json();
      assert.equal(typeof body.action, 'string');
      if (body.action === 'poweron') {
        if (state.failPowerOn) return json({ message: 'temporarily unavailable' }, 503);
        state.powered = true;
      }
      if (body.action === 'poweroff') {
        // A live power-off is refused while the server is already `stopping`; the fixture
        // settles straight to `stopped` so the wait step sees it on its first poll.
        state.powered = false;
      }
      return json({
        task: { id: '55555555-5555-4555-8555-555555555555', status: 'pending', href_from: path },
      });
    }
    if (method === 'GET' && path === servers) {
      // A marker walk names the lease selector; this lease has no row left, so it is an
      // empty page, never a missing collection.
      assert.equal(url.searchParams.get('tags'), `mcbp-lease:${leaseId}`);
      const rows = state.server && !state.server.tags.includes(`mcbp-lease:${leaseId}`) ? [] : state.server ? [state.server] : [];
      return json({ servers: rows, total_count: rows.length });
    }
    if (method === 'GET' && path === `${servers}/${serverId}`) {
      if (!state.server) return notFound();
      return json({ server: { ...state.server, state: state.powered ? 'running' : 'stopped' } });
    }
    if (method === 'DELETE' && path === `${servers}/${serverId}`) {
      if (!state.server) return notFound();
      // A live delete is refused (`400`) while the server is not `stopped`.
      if (state.powered)
        return json({ message: 'server is running', type: 'transient_state' }, 400);
      // The server delete detaches its block volumes; they stay on the account until
      // deleted. The image's own boot slice is released with the server.
      state.detachedVolumes = Object.fromEntries(
        Object.entries(state.server.volumes).filter(([key]) => !key.startsWith('slice_')),
      );
      state.server = null;
      return new Response(null, { status: 204 });
    }
    if (method === 'GET' && path.startsWith(`${volumes}/`)) {
      const id = path.slice(volumes.length + 1);
      const rows = state.server ? state.server.volumes : state.detachedVolumes ?? {};
      const exists = !state.deletedVolumes.includes(id) && Object.values(rows).some((row) => row.id === id);
      return exists
        ? json({
            volume: {
              id,
              name: Object.values(rows).find((row) => row.id === id).name,
              tags: state.volumeTags[id] ?? [],
              server: { id: serverId },
            },
          })
        : json({ message: 'resource is not found', resource: 'volume', type: 'not_found' }, 404);
    }
    if (method === 'DELETE' && path.startsWith(`${volumes}/`)) {
      const id = path.slice(volumes.length + 1);
      const rows = state.server ? state.server.volumes : state.detachedVolumes ?? {};
      const device = Object.entries(rows).find(([, row]) => row.id === id);
      if (!device || state.deletedVolumes.includes(id))
        return json({ message: 'resource is not found', resource: 'volume', type: 'not_found' }, 404);
      // A live volume delete is refused while the server still holds it; once the server
      // is gone the volume is removed and its exact read answers 404.
      if (state.server)
        return json({ message: 'volume is attached', type: 'invalid_request_error' }, 400);
      delete rows[device[0]];
      state.deletedVolumes.push(id);
      return new Response(null, { status: 204 });
    }
    if (method === 'GET' && path === `${zonePath}/images/${image}`)
      // A live Scaleway image row carries no `type`; it proves a stock OS image by its own
      // `public` flag, exactly as the pack certifies it.
      return json({ image: { id: image, name: 'ubuntu_noble', public: true, arch: 'x86_64' } });
    // The project list is organization-scoped: the same path without the query is refused,
    // exactly as live Scaleway answers it (`400 invalid_arguments`). A test may put a
    // second project from the same organization in front of the relay.
    if (method === 'GET' && path === '/account/v3/projects')
      return url.search === `?organization_id=${organizationId}`
        ? json({
            projects: options.projects ?? [
              { id: projectId, name: 'default', organization_id: organizationId },
            ],
          })
        : json({ type: 'invalid_arguments', message: 'invalid argument(s)' }, 400);
    return notFound();
  };

  const worker = fixturePack(t, {
    pack,
    apiOrigin,
    calls,
    native,
    publicKey: Buffer.from(raw).toString('base64'),
    ...(options.organization === undefined ? {} : { organization: options.organization }),
  });
  const control = (await worker.getDurableObjectNamespace('RELAY_STATE')).getByName('relay');
  t.after(async () => {
    await worker.dispose();
  });

  const info = async () => {
    const response = await worker.dispatchFetch(
      new URL('/v1/info?nonce=' + crypto.randomUUID().replaceAll('-', ''), origin).href,
    );
    return response.json();
  };

  async function send(method, path, data) {
    const body = data === undefined ? undefined : JSON.stringify(data);
    const infoBody = await info();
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
      signingKeyId,
      infoBody.policyHash,
    ]);
    const signature = Buffer.from(
      await crypto.subtle.sign('Ed25519', key.privateKey, encoder.encode(message)),
    );
    const response = await worker.dispatchFetch(url.href, {
      method,
      ...(body === undefined ? {} : { body }),
      headers: {
        'x-monovps-key-id': signingKeyId,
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

  return { pack, apiOrigin, calls, state, control, send, ...options };
}

async function verify(signature, message, publicKey) {
  const key = await crypto.subtle.importKey('raw', bytes(publicKey), 'Ed25519', false, ['verify']);
  return crypto.subtle.verify('Ed25519', key, bytes(signature), message);
}

test('the checked-in Scaleway pack passes the relay validator with its 2.3.0 shape', async () => {
  const source = await readFileText(packModule + 'scaleway.ts');
  // The module carries comments and the documented route shapes, never a credential.
  assert.ok(!/scw-[A-Za-z0-9]{16,}/.test(source));
  const { pack } = await packFixture();
  assert.equal(pack.id, 'scaleway');
  assert.match(pack.endpoint.origin, /^https:\/\/[a-z0-9.-]+$/);
  // One header credential with an empty prefix: no signing and no token exchange.
  assert.equal(pack.endpoint.auth.kind, 'bearer');
  assert.equal(pack.endpoint.auth.prefix, '');
  assert.equal(pack.endpoint.auth.header, 'x-auth-token');
  assert.equal(pack.endpoint.minimumLeaseVersion, '2.3.0');
  // A lease addresses one zone: every server, volume and image route is prefixed. The one
  // account route is the project list the placement default reads.
  for (const pattern of pack.policy.read)
    assert.ok(
      pattern.startsWith('/instance/v1/zones/') || pattern === '/account/v3/projects',
      pattern,
    );
  assert.deepEqual(
    pack.policy.serverAction.map((action) => action.command),
    ['poweron', 'poweroff'],
  );
  // The documented create body, and no SSH key member.
  for (const field of ['/name', '/commercial_type', '/image', '/tags', '/volumes'])
    assert.ok(pack.policy.create.includes(field), field);
  // The zone is the endpoint's own path segment, never a create member.
  assert.equal(pack.policy.create.includes('/zone'), false);
  assert.equal(pack.rules.regionField, null);
  assert.equal(pack.rules.createTemplate.zone, undefined);
  // The create and its boot volume both name the account's own project, which a live
  // `POST /servers` and `POST /volumes` require (`Must contain one of ['organization',
  // 'project']`). The project is the pack's placement default, read through an
  // organization-scoped list whose query value is the `{organization}` placeholder the
  // relay fills from its own `ACCOUNT_ORGANIZATION`; the pack itself carries no org id.
  assert.ok(pack.policy.create.includes('/project'), '/project');
  assert.deepEqual(pack.rules.defaultProject, {
    pathTemplate: '/account/v3/projects',
    query: { organization_id: '{organization}' },
    listPointer: '/projects',
    idField: '/id',
    matchField: '/name',
    matchEquals: 'default',
  });
  // The boot volume mirrors the adapter's create: an `l_ssd` in the same project.
  assert.deepEqual(pack.rules.createTemplate.volumes, {
    '0': {
      volume_type: 'l_ssd',
      name: '{name}-0',
      size: 20 * 1024 * 1024 * 1024,
      project: '{project}',
    },
  });
  assert.equal(pack.rules.sshKeyKind, 'none');
  assert.equal(pack.lease.excludedPlanPrefix, 'MAC');
  assert.equal(pack.lease.selectorDelimiter, ':');
  assert.equal(pack.rules.ownerPattern, 'mcbp-owner:[0-9a-f]{64}');
  // The steps a lease runs after the create: the boot volume's tags, the cloud-config as
  // `text/plain`, then the power-on.
  assert.deepEqual(
    pack.lease.postCreate.map((step) => `${step.method} ${step.pathTemplate}`),
    [
      `PATCH /instance/v1/zones/fr-par-1/volumes/{item}`,
      `PATCH /instance/v1/zones/fr-par-1/servers/{id}/user_data/cloud-init`,
      `POST /instance/v1/zones/fr-par-1/servers/{id}/action`,
    ],
  );
  assert.equal(pack.lease.postCreate[1].contentType, 'text/plain');
  assert.deepEqual(pack.lease.postCreate[1].bodyTemplate, '{userData}');
  // The recipe: capture, power-off (wait), delete (wait), then the object-map volumes.
  assert.deepEqual(
    pack.teardown.steps.map((step) => step.method),
    ['GET', 'POST', 'DELETE', 'DELETE'],
  );
  assert.equal(pack.teardown.steps[3].forEach.sourceKind, 'object-values');
  assert.equal(pack.teardown.steps[3].forEach.skipKeyPrefix, 'slice_');
  assert.deepEqual(pack.teardown.absence, {
    kind: 'status',
    pathTemplate: '/instance/v1/zones/fr-par-1/servers/{id}',
    expectStatus: 404,
  });
});

async function readFileText(path) {
  const { readFile } = await import('node:fs/promises');
  return readFile(path, 'utf8');
}

/** The body a lease order carries: the pack's own `createTemplate`, resolved. */
function composedCreate() {
  return {
    name: serverName,
    commercial_type: plan,
    image,
    project: projectId,
    dynamic_ip_required: true,
    enable_ipv6: false,
    // The lease's own tags as the compose resolves them: the owner digest, the relay's
    // required label and the lease marker (the pack template names it; the request's
    // labels carry only `managed-by`).
    tags: [`mcbp-owner:${'a'.repeat(64)}`, 'managed-by:monovps', `mcbp-lease:${leaseId}`],
    volumes: {
      '0': {
        volume_type: 'l_ssd',
        name: serverName + '-0',
        size: 20 * 1024 * 1024 * 1024,
        project: projectId,
      },
    },
  };
}

/** The same create body, with the lease's cloud-config in the request's own entry. */
function composedCreateWithUserData() {
  return { ...composedCreate(), user_data: userData };
}

function leaseBody() {
  return {
    leaseId,
    requestId: 'r' + 'b'.repeat(62),
    keyLineage: 'lineage',
    ttlSeconds: 900,
    reserve: { currency: 'USD', hourlyMicros: 12_000, reservedMicros: 12_000, maxMicros: 50_000 },
    create: composedCreateWithUserData(),
  };
}


test('a full Scaleway lease create, delete request, teardown and absence run through RelayCore', async (t) => {
  const worker = await fixture(t);

  // 1. Create: the composed body, then the boot volume's tags, the cloud-config and the
  //    power-on — in that order, before the lease reports success.
  const created = await worker.send('POST', leasePath, leaseBody());
  assert.equal(created.status, 201, JSON.stringify(created.data) + ' ' + worker.calls.join('|'));
  assert.equal(created.data.lease.state, 'active');
  assert.equal(created.data.lease.serverId, serverId);
  const body = worker.state.createBody;
  assert.equal(body.name, serverName);
  assert.equal(body.commercial_type, plan);
  assert.equal(body.image, image);
  // The zone travels in the path, never the body.
  assert.equal(body.zone, undefined);
  // The account's own project, resolved through the relay's declared org-scoped read.
  assert.equal(body.project, projectId);
  assert.equal(body.dynamic_ip_required, true);
  assert.deepEqual(body.volumes, composedCreate().volumes);
  // The relay stamped its own identity beside the lease marker on the tag list.
  assert.ok(body.tags.includes(`mcbp-lease:${leaseId}`), JSON.stringify(body.tags));
  // Exactly ONE lease tag: two would read as an ambiguous marker (live 2026-12-19 the
  // template re-spelled the lease marker beside the label expansion and the relay refused
  // the create with `create_guardrails`).
  assert.equal(
    body.tags.filter((tag) => String(tag).startsWith('mcbp-lease:')).length,
    1,
    JSON.stringify(body.tags),
  );
  assert.ok(body.tags.some((tag) => /^mcbp-relay:[a-f0-9]{63}$/.test(tag)), JSON.stringify(body.tags));
  // The boot volume carries the ownership tags the create could not send, so its delete
  // can prove the marker: the fixed management tag, the owner digest, the lease id and the
  // relay identity — the same tag-list the adapter PATCHes onto an allocated volume.
  const patched = worker.state.volumeTags[volumeId];
  assert.ok(patched.includes('managed-by:monovps'), JSON.stringify(patched));
  assert.ok(patched.includes(`mcbp-owner:${'a'.repeat(64)}`), JSON.stringify(patched));
  assert.ok(patched.includes(`mcbp-lease:${leaseId}`), JSON.stringify(patched));
  assert.ok(patched.some((tag) => /^mcbp-relay:[a-f0-9]{63}$/.test(tag)), JSON.stringify(patched));
  // The cloud-config was written verbatim, as exactly `text/plain` (a charset parameter is
  // refused by the live API), not as JSON.
  assert.equal(worker.state.cloudInitType, 'text/plain');
  assert.equal(worker.state.cloudInitIsJson, false);
  assert.equal(worker.state.cloudInitBody, userData);
  // The server booted.
  assert.equal(worker.state.powered, true);
  const order = worker.calls.filter((call) => !call.startsWith('GET /account'));
  const create = order.indexOf(`POST ${servers}`);
  const tag = order.findIndex((call) => call.startsWith(`PATCH ${volumes}/`));
  const cloudInit = order.indexOf(`PATCH ${servers}/${serverId}/user_data/cloud-init`);
  const poweron = order.indexOf(`POST ${servers}/${serverId}/action`);
  assert.ok(create >= 0 && create < tag, worker.calls.join('|'));
  assert.ok(tag < cloudInit && cloudInit < poweron, worker.calls.join('|'));

  // 2. Delete request, then the alarm performs the teardown.
  const requested = await worker.send('DELETE', leasePath + '/' + leaseId);
  assert.equal(requested.status, 202, JSON.stringify(requested.data));
  await worker.control.runDue(null);
  const lease = await worker.send('GET', leasePath + '/' + leaseId);
  assert.equal(lease.data.lease.state, 'deleted', JSON.stringify({ lease: lease.data, calls: worker.calls }));
  assert.equal(worker.state.server, null);
  // The recipe powered the server off before it deleted: live Scaleway refuses
  // `DELETE /servers/{id}` while the server runs, and the fixture refuses it the same way.
  // These are the reaper's own calls, from the first exact read after the delete request:
  // the ownership read, the power-off, the settled-state waits, the server delete, its
  // `404` and the boot volume's own marker read and delete.
  const poweroff = worker.calls.indexOf(`POST ${servers}/${serverId}/action`);
  const serverDelete = worker.calls.indexOf(`DELETE ${servers}/${serverId}`);
  assert.ok(poweroff >= 0, worker.calls.join('|'));
  assert.ok(serverDelete > poweroff, worker.calls.slice(poweroff).join('|'));
  // The boot volume captured from the object map was deleted once. A volume keyed
  // `slice_` is a segment of the image's own boot volume, not a device the create
  // allocated: it is never tagged and never deleted on its own.
  assert.ok(worker.calls.includes(`DELETE ${volumes}/${volumeId}`), worker.calls.join('|'));
  // The capture skipped the `slice_` key: that volume is deleted only because it is a real
  // block volume of the running server, never by the relay's own recipe.
  assert.ok(!worker.calls.includes(`DELETE ${volumes}/${sliceVolumeId}`), worker.calls.join('|'));
  // The server's exact read answers 404 once the delete settles: the reaper reads it at
  // least three times (before the power-off, after it, after the delete).
  assert.ok(
    worker.calls.filter((call) => call === `GET ${servers}/${serverId}`).length >= 3,
    `GET ${servers}/${serverId} appears ${worker.calls.filter((call) => call === `GET ${servers}/${serverId}`).length} times`,
  );

  // 3. The signed receipt proves the deletion with the relay's own key.
  const receipt = await worker.send('GET', receiptPath + '/' + leaseId);
  assert.equal(receipt.status, 200, JSON.stringify(receipt.data));
  assert.equal(receipt.data.receipt.leaseId, leaseId);
  assert.equal(receipt.data.receipt.serverId, serverId);
  assert.equal(
    await verify(receipt.data.signature, receiptMessage(receipt.data.receipt), receipt.data.publicKey),
    true,
  );

  // 4. The signed absence probe certifies the server is gone.
  const absence = await worker.send('GET', leasePath + '/' + leaseId + '/absence?server=' + serverId);
  assert.equal(absence.status, 200, JSON.stringify(absence.data));
  assert.equal(absence.data.absence.absent, true);
  assert.equal(absence.data.absence.expectedServerId, serverId);
  assert.equal(
    await verify(absence.data.signature, absenceMessage(absence.data.absence), absence.data.publicKey),
    true,
  );
});

test('a create without the lease tag is refused before any provider write', async (t) => {
  const worker = await fixture(t);
  const request = leaseBody();
  request.create.tags = ['managed-by:monovps'];
  const refused = await worker.send('POST', leasePath, request);
  assert.equal(refused.status, 403, JSON.stringify(refused.data));
  assert.equal(refused.data.error, 'create_guardrails');
  assert.equal(worker.state.createBody, null);
  assert.ok(!worker.calls.some((call) => call.startsWith(`POST ${servers}`)));
});

test('a create that names a key is refused, because the pack sends none', async (t) => {
  const worker = await fixture(t);
  const request = leaseBody();
  // `POST /servers` has no `ssh_keys` member; the key arrives inside the cloud-config.
  request.create.ssh_keys = ['ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixture'];
  const refused = await worker.send('POST', leasePath, request);
  assert.equal(refused.status, 403, JSON.stringify(refused.data));
  assert.equal(refused.data.error, 'create_guardrails');
  assert.ok(!worker.calls.some((call) => call.startsWith(`POST ${servers}`)));
});

test('a failed power-on leaves the owned server in the ledger and answers unknown', async (t) => {
  // The create's own power-on is its last post-create step; if it is refused, the lease
  // must not report success: the server exists and the reaper must keep owning it.
  const worker = await fixture(t, { failPowerOn: true });
  const created = await worker.send('POST', leasePath, leaseBody());
  assert.equal(created.status, 502, JSON.stringify(created.data) + ' ' + worker.calls.join('|'));
  assert.equal(created.data.error, 'create_outcome_unknown');
  // The volume tags and the cloud-config did run before the refused power-on.
  assert.ok(worker.calls.some((call) => call.startsWith(`PATCH ${volumes}/`)));
  assert.ok(worker.calls.includes(`PATCH ${servers}/${serverId}/user_data/cloud-init`));
  assert.ok(worker.calls.includes(`POST ${servers}/${serverId}/action`));
  // The server still exists on the account, so the ledger owns it.
  assert.notEqual(worker.state.server, null);
});

test('the project read relays only the placement default, never a sibling project', async (t) => {
  const listPath = '/account/v3/projects';
  const siblingId = '55555555-5555-4555-8555-555555555555';
  // A live organization can hold several projects. The pack narrows the answer to the
  // project it proves is the placement default, so the relay must not relay a sibling.
  const worker = await fixture(t, {
    projects: [
      { id: projectId, name: 'default', organization_id: organizationId },
      { id: siblingId, name: 'customer-two', organization_id: organizationId },
    ],
  });
  const ok = await worker.send('GET', `${listPath}?organization_id=${organizationId}`);
  assert.equal(ok.status, 200, JSON.stringify(ok.data));
  assert.deepEqual(ok.data.projects, [{ id: projectId, name: 'default' }]);
  assert.ok(
    !JSON.stringify(ok.data).includes(siblingId),
    'a sibling project id must never be relayed',
  );
});

test('the project read is bound to the operator organization, and fails closed without it', async (t) => {
  const listPath = '/account/v3/projects';
  // A relay whose org matches reads the list in exactly the declared form.
  const bound = await fixture(t);
  const ok = await bound.send('GET', `${listPath}?organization_id=${organizationId}`);
  assert.equal(ok.status, 200, JSON.stringify(ok.data));
  assert.deepEqual(ok.data.projects, [{ id: projectId, name: 'default' }]);
  // A different organization is never forwarded, even on the declared path.
  const other = await bound.send('GET', `${listPath}?organization_id=${'9'.repeat(8)}-9999-4999-8999-999999999999}`);
  assert.equal(other.status, 403, JSON.stringify(other.data));
  assert.ok(!bound.calls.some((call) => call.includes('9999-4999')));
  // With no operator organization the relay cannot address the list at all: the read is
  // denied and nothing reaches the provider.
  const unbound = await fixture(t, { organization: '' });
  const denied = await unbound.send('GET', `${listPath}?organization_id=${organizationId}`);
  assert.equal(denied.status, 403, JSON.stringify(denied.data));
  assert.ok(!unbound.calls.some((call) => call.startsWith(`GET ${listPath}`)));
});
