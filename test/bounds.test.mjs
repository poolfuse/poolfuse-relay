import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createRequire } from 'node:module';
import { packBindings, relayPacks } from './packs.mjs';

/**
 * The local bounds a customer sets on a relay: the console opt-in, the volume caps and
 * the optional hourly price ceiling. Every case boots the real Worker bundle and talks
 * to it with signed requests, so the bound is proven where it is enforced.
 */
const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { Miniflare } = require(require.resolve('miniflare', { paths: [wrangler] }));
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));
const origin = 'https://relay.example.test';
const connectionId = 'c'.repeat(64);
const relayId = origin + '#' + connectionId;
const leasePath = '/v1/monovps/leases';

const {
  outputFiles: [bundle],
} = await build({
  stdin: {
    contents: `import worker, { RelayState as State } from './src/index.ts';
      export default worker;
      export class RelayState extends State {}`,
    resolveDir: new URL('..', import.meta.url).pathname,
  },
  bundle: true,
  format: 'esm',
  write: false,
  external: ['cloudflare:workers'],
});

const sha256 = async (value) =>
  Buffer.from(await crypto.subtle.digest('SHA-256', value)).toString('hex');

const owner = 'm' + 'a'.repeat(62);
const labels = { 'managed-by': 'monovps', 'mcbp-owner': owner };

/** A fictional provider: one labelled server, labelled volumes, no console by default. */
function fakeProvider() {
  const state = { server: null, volumes: [], calls: [], volumeListFails: false };
  const page = (key, rows) =>
    Response.json({
      [key]: rows,
      meta: {
        pagination: { page: 1, per_page: 50, last_page: 1, next_page: null, total_entries: rows.length },
      },
    });
  const dispatch = async (request) => {
    const url = new URL(request.url);
    const path = url.pathname;
    state.calls.push(request.method + ' ' + path);
    if (path === '/v1/images/101')
      return Response.json({ image: { id: 101, type: 'system', status: 'available' } });
    if (path === '/v1/servers' && request.method === 'POST') {
      state.server = { ...(await request.json()), id: 41, status: 'running' };
      return Response.json({ server: state.server, action: { id: 51 } }, { status: 201 });
    }
    if (path === '/v1/servers' && request.method === 'GET')
      return page('servers', state.server ? [state.server] : []);
    if (path === '/v1/servers/41' && request.method === 'GET')
      return state.server
        ? Response.json({ server: state.server })
        : new Response(null, { status: 404 });
    if (path === '/v1/servers/41' && request.method === 'DELETE') {
      state.server = null;
      return new Response(null, { status: 204 });
    }
    if (/\/v1\/servers\/41\/actions\/[a-z_]+$/.test(path) && request.method === 'POST')
      return Response.json({
        action: { id: 52, status: 'running' },
        wss_url: 'wss://console.example.test/session',
        password: 'provider-console-password',
      });
    if (path === '/v1/servers/41/actions/request_console' && request.method === 'POST')
      return Response.json({
        action: { id: 52, command: 'request_console', status: 'running' },
        wss_url: 'wss://console.example.test/session',
        password: 'provider-console-password',
      });
    if (path === '/v1/volumes' && request.method === 'GET') {
      if (state.volumeListFails) return new Response(null, { status: 500 });
      return page('volumes', state.volumes);
    }
    if (path === '/v1/volumes' && request.method === 'POST') {
      const volume = { ...(await request.json()), id: 7 };
      state.volumes.push(volume);
      return Response.json({ volume, action: { id: 53 } }, { status: 201 });
    }
    if (path === '/v1/volumes/7' && request.method === 'GET') {
      const volume = state.volumes.find((item) => String(item.id) === '7');
      return volume
        ? Response.json({ volume })
        : new Response(null, { status: 404 });
    }
    if (path === '/v1/volumes/7/actions/resize' && request.method === 'POST') {
      const { size } = await request.json();
      const volume = state.volumes.find((item) => String(item.id) === '7');
      if (volume) volume.size = size;
      return Response.json({ action: { id: 54, status: 'running' } });
    }
    return new Response(null, { status: 404 });
  };
  return { state, dispatch };
}

async function fixture(t, env = {}, pack) {
  const keyPair = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const raw = await crypto.subtle.exportKey('raw', keyPair.publicKey);
  const keyId = await sha256(raw);
  const fake = fakeProvider();
  const worker = new Miniflare({
    modules: true,
    script: bundle.text,
    compatibilityDate: '2026-03-13',
    durableObjects: { RELAY_STATE: { className: 'RelayState', useSQLite: true } },
    bindings: {
      PROVIDER: 'acme',
      ...packBindings('acme'),
      ...(pack ? { RELAY_PACK: JSON.stringify(pack) } : {}),
      ALLOWED_PLANS: '118',
      ALLOWED_REGIONS: 'hel1',
      MAX_LEASED: '10',
      CREATES_PER_HOUR: '30',
      REQUIRED_LABEL: 'managed-by=monovps',
      SENTINEL_ID: '91',
      CLOUD_API_TOKEN: 'provider-fixture',
      MONOVPS_PUBLIC_KEY: Buffer.from(raw).toString('base64'),
      MONOVPS_CONNECTION_ID: connectionId,
      ...env,
    },
    outboundService: fake.dispatch,
  });
  t.after(async () => {
    await worker.dispose();
  });

  async function send(method, path, data) {
    const body = data && JSON.stringify(data);
    const info = await (
      await worker.dispatchFetch(new URL('/v1/info?nonce=' + crypto.randomUUID().replaceAll('-', ''), origin).href)
    ).json();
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
      keyId,
      info.policyHash,
    ]);
    const signature = Buffer.from(
      await crypto.subtle.sign('Ed25519', keyPair.privateKey, encoder.encode(message)),
    );
    const response = await worker.dispatchFetch(url.href, {
      method,
      ...(body ? { body } : {}),
      headers: {
        'x-monovps-key-id': keyId,
        'x-monovps-timestamp': timestamp,
        'x-monovps-nonce': nonce,
        'x-monovps-relay-id': relayId,
        'x-monovps-signature': signature.toString('base64'),
        'x-monovps-policy-hash': info.policyHash,
      },
    });
    const text = await response.text();
    return {
      status: response.status,
      data: text ? JSON.parse(text) : null,
      errorHeader: response.headers.get('x-monovps-relay-error'),
    };
  }

  return { fake, send };
}

function volumeBody(size, name = 'mcbp-volume') {
  return { name, zone: 'hel1', size, labels: { 'mcbp-owner': owner } };
}

function leaseBody(leaseId, hourlyMicros = 12_000) {
  return {
    leaseId,
    requestId: 'r' + 'b'.repeat(62),
    keyLineage: 'lineage',
    ttlSeconds: 900,
    reserve: { currency: 'USD', hourlyMicros, reservedMicros: hourlyMicros, maxMicros: 50_000 },
    create: {
      name: 'mcbp-lease-' + leaseId.slice(1),
      flavor: '118',
      zone: 'hel1',
      image: 101,
      ssh_keys: [12],
      labels: { ...labels, 'mcbp-lease': leaseId },
    },
  };
}

const host = { LEASE_ONLY: 'false' };
const leases = { LEASE_ONLY: 'true' };

test('the console is refused unless ALLOW_CONSOLE=true', async (t) => {
  for (const value of [undefined, '', 'false', 'no']) {
    const worker = await fixture(t, {
      ...host,
      ...(value === undefined ? {} : { ALLOW_CONSOLE: value }),
    });
    worker.fake.state.server = { id: 41, labels, status: 'running' };
    const before = worker.fake.state.calls.length;
    const denied = await worker.send('POST', '/v1/servers/41/actions/request_console', {});
    assert.deepEqual(denied, {
      status: 403,
      data: { error: 'console_denied' },
      errorHeader: 'console_denied',
    });
    // The refusal happens before the ownership read and the provider call.
    assert.equal(worker.fake.state.calls.length, before);
  }
});

test('the console gate follows the pack action class, not a fixed action name', async (t) => {
  // Review bypass: a pack that calls its console action something else. The class is data
  // in the pinned pack, so every name in a gated class is refused the same way.
  const pack = structuredClone(relayPacks.acme);
  pack.policy.serverAction = [
    { command: 'get_remote_access', class: 'console' },
    { command: 'lish', class: 'console' },
    { command: 'serial', class: 'console' },
    { command: 'rescue', class: 'rescue' },
    { command: 'reset_password', class: 'password' },
    { command: 'change_root_password', class: 'password' },
    { command: 'attach_iso', class: 'iso' },
    { command: 'poweroff', class: 'power' },
  ];
  const gated = [
    'get_remote_access',
    'lish',
    'serial',
    'rescue',
    'reset_password',
    'change_root_password',
    'attach_iso',
  ];
  const worker = await fixture(t, host, pack);
  worker.fake.state.server = { id: 41, labels, status: 'running' };
  const before = worker.fake.state.calls.length;
  for (const name of gated) {
    const denied = await worker.send('POST', `/v1/servers/41/actions/${name}`, {});
    assert.deepEqual(
      denied,
      { status: 403, data: { error: 'console_denied' }, errorHeader: 'console_denied' },
      name,
    );
  }
  assert.equal(worker.fake.state.calls.length, before);
  // The opt-in is the only switch: the same class then reaches the provider.
  const enabled = await fixture(t, { ...host, ALLOW_CONSOLE: 'true' }, pack);
  enabled.fake.state.server = { id: 41, labels, status: 'running' };
  const opened = await enabled.send('POST', '/v1/servers/41/actions/get_remote_access', {});
  assert.equal(opened.status, 200, JSON.stringify(opened.data));
  assert.ok(
    enabled.fake.state.calls.includes('POST /v1/servers/41/actions/get_remote_access'),
  );
  // An action outside the gated classes is not blocked by the console switch.
  const power = await worker.send('POST', '/v1/servers/41/actions/poweroff', {});
  assert.equal(power.status, 200, JSON.stringify(power.data));
});

test('ALLOW_CONSOLE=true passes the console answer through', async (t) => {
  const worker = await fixture(t, { ...host, ALLOW_CONSOLE: 'true' });
  worker.fake.state.server = { id: 41, labels, status: 'running' };
  const opened = await worker.send('POST', '/v1/servers/41/actions/request_console', {});
  assert.equal(opened.status, 200, JSON.stringify(opened.data));
  assert.equal(opened.data.wss_url, 'wss://console.example.test/session');
  assert.equal(opened.data.password, 'provider-console-password');
  assert.ok(worker.fake.state.calls.includes('POST /v1/servers/41/actions/request_console'));
});

test('MAX_VOLUME_GB bounds volume creates', async (t) => {
  const worker = await fixture(t, { ...host, MAX_VOLUME_GB: '10' });
  const before = worker.fake.state.calls.length;
  const tooLarge = await worker.send('POST', '/v1/volumes', volumeBody(11, 'mcbp-volume-large'));
  assert.equal(tooLarge.status, 403);
  assert.equal(tooLarge.data.error, 'volume_cap');
  // Nothing reached the provider: the cap is local.
  assert.equal(worker.fake.state.calls.length, before);
  const sized = await worker.send('POST', '/v1/volumes', volumeBody(10, 'mcbp-volume-edge'));
  assert.equal(sized.status, 201, JSON.stringify(sized.data));
  assert.equal(sized.data.volume.labels['managed-by'], 'monovps');
});

test('MAX_VOLUMES bounds volume creates and ignores volumes another connection owns', async (t) => {
  const inventory = [
    { id: 7, name: 'mcbp-volume-owned', zone: 'hel1', size: 10, labels },
    // A volume without the required label belongs to someone else and never counts.
    { id: 8, name: 'foreign-volume', zone: 'hel1', size: 10, labels: {} },
  ];
  const full = await fixture(t, { ...host, MAX_VOLUMES: '1' });
  full.fake.state.volumes = structuredClone(inventory);
  const refused = await full.send('POST', '/v1/volumes', volumeBody(10, 'mcbp-volume-second'));
  assert.equal(refused.status, 403);
  assert.equal(refused.data.error, 'volume_limit');
  assert.equal(
    full.fake.state.calls.filter((call) => call === 'POST /v1/volumes').length,
    0,
  );
  // One more slot, one owned volume and one foreign volume: the create is allowed, so
  // only the labelled volume counted toward the cap.
  const room = await fixture(t, { ...host, MAX_VOLUMES: '2' });
  room.fake.state.volumes = structuredClone(inventory);
  const accepted = await room.send('POST', '/v1/volumes', volumeBody(10, 'mcbp-volume-second'));
  assert.equal(accepted.status, 201, JSON.stringify(accepted.data));
});

test('MAX_VOLUMES=0 refuses every volume create', async (t) => {
  const worker = await fixture(t, { ...host, MAX_VOLUMES: '0' });
  const refused = await worker.send('POST', '/v1/volumes', volumeBody(10));
  assert.equal(refused.status, 403);
  assert.equal(refused.data.error, 'volume_limit');
});

test('a volume row without the marker field fails closed instead of counting zero', async (t) => {
  const worker = await fixture(t, { ...host, MAX_VOLUMES: '5' });
  // A pack whose volume rows carry no label object at all is unevaluable: the relay must
  // not read that as "this relay owns no volumes".
  worker.fake.state.volumes = [{ id: 7, name: 'mcbp-volume-unlabelled', zone: 'hel1', size: 10 }];
  const refused = await worker.send('POST', '/v1/volumes', volumeBody(10, 'mcbp-volume-new'));
  assert.equal(refused.status, 502);
  assert.equal(refused.data.error, 'volume_inventory_unavailable');
  assert.equal(
    worker.fake.state.calls.filter((call) => call === 'POST /v1/volumes').length,
    0,
  );
});

test('an unprovable volume inventory fails closed', async (t) => {
  const worker = await fixture(t, { ...host, MAX_VOLUMES: '5' });
  worker.fake.state.volumeListFails = true;
  const before = worker.fake.state.calls.length;
  const refused = await worker.send('POST', '/v1/volumes', volumeBody(10));
  assert.equal(refused.status, 502);
  assert.equal(refused.data.error, 'volume_inventory_unavailable');
  // The walk itself reached the provider; no create was attempted.
  assert.equal(worker.fake.state.calls.filter((call) => call === 'POST /v1/volumes').length, 0);
  assert.ok(worker.fake.state.calls.length > before);
});

test('volume creates count against CREATES_PER_HOUR', async (t) => {
  const worker = await fixture(t, { ...host, CREATES_PER_HOUR: '1' });
  const first = await worker.send('POST', '/v1/volumes', volumeBody(10, 'mcbp-volume-one'));
  assert.equal(first.status, 201, JSON.stringify(first.data));
  const second = await worker.send('POST', '/v1/volumes', volumeBody(10, 'mcbp-volume-two'));
  assert.equal(second.status, 403);
  assert.equal(second.data.error, 'creates_per_hour');
  assert.equal(
    worker.fake.state.calls.filter((call) => call === 'POST /v1/volumes').length,
    1,
  );
});

test('MAX_VOLUME_GB bounds volume resizes', async (t) => {
  const worker = await fixture(t, { ...host, MAX_VOLUME_GB: '10' });
  worker.fake.state.volumes = [{ id: 7, name: 'mcbp-volume', zone: 'hel1', size: 10, labels }];
  const before = worker.fake.state.calls.length;
  const refused = await worker.send('POST', '/v1/volumes/7/actions/resize', { size: 11 });
  assert.equal(refused.status, 403);
  assert.equal(refused.data.error, 'volume_cap');
  assert.equal(worker.fake.state.calls.length, before);
  const resized = await worker.send('POST', '/v1/volumes/7/actions/resize', { size: 10 });
  assert.equal(resized.status, 200, JSON.stringify(resized.data));
  assert.ok(worker.fake.state.calls.includes('POST /v1/volumes/7/actions/resize'));
});

test('MAX_HOURLY_MICRO_USD refuses a lease above the signed hourly quote', async (t) => {
  const worker = await fixture(t, { ...leases, MAX_HOURLY_MICRO_USD: '12000' });
  const before = worker.fake.state.calls.length;
  const refused = await worker.send('POST', leasePath, leaseBody('l' + '1'.repeat(31), 12_001));
  assert.equal(refused.status, 403);
  assert.equal(refused.data.error, 'hourly_price_ceiling');
  // The ceiling is checked before any provider create.
  assert.equal(worker.fake.state.calls.length, before);
  const atCeiling = await worker.send('POST', leasePath, leaseBody('l' + '2'.repeat(31), 12_000));
  assert.equal(atCeiling.status, 201, JSON.stringify(atCeiling.data));
  assert.equal(atCeiling.data.lease.state, 'active');
});

test('an unset ceiling accepts the same quote', async (t) => {
  const worker = await fixture(t, leases);
  const accepted = await worker.send('POST', leasePath, leaseBody('l' + '3'.repeat(31), 12_001));
  assert.equal(accepted.status, 201, JSON.stringify(accepted.data));
});

/**
 * A pack whose create body can declare extra storage devices (the UpCloud shape). Each
 * created device is a volume, so the caps must apply to it before the provider is called.
 */
function devicePack() {
  const pack = structuredClone(relayPacks.acme);
  pack.policy.create = [...pack.policy.create, '/storage_devices'];
  pack.rules.createDevices = {
    pointer: '/storage_devices/storage_device',
    fields: ['/action', '/storage', '/size', '/tier', '/labels'],
    actionField: '/action',
    sourceField: '/storage',
    sizeField: '/size',
    labelField: '/labels',
    actions: ['clone', 'create'],
    certified: ['clone'],
  };
  return pack;
}

function deviceLease(leaseId, size, count = 1) {
  const body = leaseBody(leaseId);
  return {
    ...body,
    create: {
      ...body.create,
      storage_devices: {
        storage_device: Array.from({ length: count }, () => ({
          action: 'create',
          size,
          tier: 'standard',
          labels: [],
        })),
      },
    },
  };
}

test('MAX_VOLUME_GB bounds storage devices declared in the create body', async (t) => {
  const worker = await fixture(t, { ...leases, MAX_VOLUME_GB: '500' }, devicePack());
  const refused = await worker.send('POST', leasePath, deviceLease('l' + 'a'.repeat(31), 4000));
  assert.equal(refused.status, 403);
  assert.equal(refused.data.error, 'volume_cap');
  assert.equal(
    worker.fake.state.calls.filter((call) => call === 'POST /v1/servers').length,
    0,
  );
  const accepted = await worker.send('POST', leasePath, deviceLease('l' + 'b'.repeat(31), 10));
  assert.equal(accepted.status, 201, JSON.stringify(accepted.data));
});

test('MAX_VOLUMES bounds create devices and zero refuses them all', async (t) => {
  const none = await fixture(t, { ...leases, MAX_VOLUMES: '0' }, devicePack());
  const refused = await none.send('POST', leasePath, deviceLease('l' + 'c'.repeat(31), 10));
  assert.equal(refused.status, 403);
  assert.equal(refused.data.error, 'volume_limit');

  const one = await fixture(t, { ...leases, MAX_VOLUMES: '1' }, devicePack());
  const many = await one.send('POST', leasePath, deviceLease('l' + 'd'.repeat(31), 10, 2));
  assert.equal(many.status, 403);
  assert.equal(many.data.error, 'volume_limit');
  // One device fits the cap.
  const ok = await one.send('POST', leasePath, deviceLease('l' + 'e'.repeat(31), 10));
  assert.equal(ok.status, 201, JSON.stringify(ok.data));
});

test('create devices spend CREATES_PER_HOUR', async (t) => {
  // The lease server plus its one created device spend two units.
  const worker = await fixture(t, { ...leases, CREATES_PER_HOUR: '2' }, devicePack());
  const accepted = await worker.send('POST', leasePath, deviceLease('l' + 'f'.repeat(31), 10));
  assert.equal(accepted.status, 201, JSON.stringify(accepted.data));
  const refused = await worker.send('POST', leasePath, deviceLease('l' + '1'.repeat(31), 10));
  assert.equal(refused.status, 403);
  assert.equal(refused.data.error, 'creates_per_hour');
  assert.equal(
    worker.fake.state.calls.filter((call) => call === 'POST /v1/servers').length,
    1,
  );
});
