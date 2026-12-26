import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { gzipSync } from 'node:zlib';
import { relayPacks } from './packs.mjs';

const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { Miniflare } = require(require.resolve('miniflare', { paths: [wrangler] }));
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));

const origin = 'https://relay.example.test';
const connectionId = 'c'.repeat(64);
const relayId = origin + '#' + connectionId;
const leasePath = '/v1/monovps/leases';
const receiptsPath = '/v1/monovps/receipts';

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
          // Miniflare asserts on a void RPC result; return a serializable value.
          return 'ok';
        }
        async exec(sql, ...bindings) {
          return this.ctx.storage.sql.exec(sql, ...bindings).toArray();
        }
        clockNow() {
          return this.core.leaseClock();
        }
        pinClock(step) {
          this.core.leaseClock({ now: () => (step.value += 1) });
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

const sha256 = async (value) =>
  Buffer.from(await crypto.subtle.digest('SHA-256', value)).toString('hex');

function acmePack(version = '1.0.0', teardownPath = '/v1/servers/{id}') {
  const pack = structuredClone(relayPacks.acme);
  pack.id = 'acme';
  pack.version = version;
  pack.endpoint = { ...pack.endpoint, origin: 'https://fixture.test', minimumLeaseVersion: '1.0.0' };
  pack.teardown = structuredClone(pack.teardown);
  pack.teardown.steps = [{ method: 'DELETE', pathTemplate: teardownPath, expectStatus: [200, 204, 404] }];
  return pack;
}

function leaseBody(leaseId, ttlSeconds = 900) {
  return {
    leaseId,
    requestId: 'r' + 'b'.repeat(62),
    keyLineage: 'lineage',
    ttlSeconds,
    reserve: { currency: 'USD', hourlyMicros: 12_000, reservedMicros: 12_000, maxMicros: 50_000 },
    create: {
      name: 'mcbp-lease-' + leaseId.slice(1),
      flavor: '118',
      zone: 'hel1',
      image: 101,
      ssh_keys: [12],
      labels: {
        'managed-by': 'monovps',
        'mcbp-owner': 'm' + 'a'.repeat(62),
        'mcbp-lease': leaseId,
      },
    },
  };
}

function fakeProvider(apiOrigin) {
  const state = { server: null, servers: null, calls: [], deletePath: null, createError: null };
  const page = (key, rows) =>
    Response.json({
      [key]: rows,
      meta: { pagination: { page: 1, per_page: 50, next_page: null, last_page: 1, total_entries: rows.length } },
    });
  const dispatch = async (request) => {
    const url = new URL(request.url);
    const path = url.pathname;
    state.calls.push(request.method + ' ' + path);
    if (url.origin !== apiOrigin) return new Response(null, { status: 400 });
    if (path === '/v1/images/101')
      return Response.json({ image: { id: 101, type: 'system', status: 'available' } });
    if (path === '/v1/servers' && request.method === 'POST') {
      const body = await request.json();
      // The fake provider decides per placement, so a test can refuse only the first one.
      const failure = typeof state.createError === 'function'
        ? state.createError(body)
        : state.createError;
      if (failure)
        return Response.json(failure.body, { status: failure.status });
      state.server = { ...body, id: 41, status: 'running' };
      return Response.json({ server: state.server, action: { id: 51 } }, { status: 201 });
    }
    if (path === '/v1/servers' && request.method === 'GET')
      return page('servers', state.servers ?? (state.server ? [state.server] : []));
    if (path === '/v1/servers/41' && request.method === 'GET')
      return state.server ? Response.json({ server: state.server }) : new Response(null, { status: 404 });
    if (path === '/v1/servers/41' && request.method === 'DELETE') {
      state.deletePath = path;
      state.server = null;
      return new Response(null, { status: 204 });
    }
    if (path === '/v1/volumes' || path === '/v1/primary_ips' || path === '/v1/floating_ips')
      return page(path.slice(4), []);
    if (path === '/v1/images') return page('images', []);
    if (path === '/v1/load_balancers') return page('load_balancers', []);
    return new Response(null, { status: 404 });
  };
  return { state, dispatch };
}

async function fixture(t, options = {}) {
  const key = (await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']));
  const raw = await crypto.subtle.exportKey('raw', key.publicKey);
  const keyId = await sha256(raw);
  const persistence = options.persist ? await mkdtemp(join(tmpdir(), 'relay-packs-')) : undefined;
  const fake = fakeProvider(options.apiOrigin ?? 'https://fixture.test');
  let worker;
  let control;

  async function start(overrides = {}) {
    worker = new Miniflare({
      modules: true,
      script: bundle.text,
      compatibilityDate: '2026-03-13',
      durableObjects: { RELAY_STATE: { className: 'RelayState', useSQLite: true } },
      durableObjectsPersist: persistence,
      bindings: Object.fromEntries(
        Object.entries({
        PROVIDER: 'acme',
        CLOUD_API_ORIGIN: 'https://fixture.test',
        RELAY_PACK: JSON.stringify(options.pack ?? acmePack()),
        ALLOWED_PLANS: '118',
        ALLOWED_REGIONS: 'hel1',
        // This file exercises the host-mode policy: native servers, volumes and keys.
        // Lease-only is the relay default, so host mode is the explicit opt-out.
        LEASE_ONLY: 'false',
        MAX_PERSISTENT: '3',
        MAX_LEASED: '10',
        CREATES_PER_HOUR: '30',
        LEASE_MIN_TTL_SECONDS: '1',
        LEASE_MAX_TTL_SECONDS: '2592000',
        REQUIRED_LABEL: 'managed-by=monovps',
        SENTINEL_ID: '91',
        CLOUD_API_TOKEN: 'provider-fixture',
        MONOVPS_PUBLIC_KEY: Buffer.from(raw).toString('base64'),
        MONOVPS_CONNECTION_ID: connectionId,
        ...(options.env ?? {}),
        ...overrides,
        }).filter(([, value]) => value !== undefined),
      ),
      outboundService: fake.dispatch,
    });
    const namespace = await worker.getDurableObjectNamespace('RELAY_STATE');
    control = namespace.getByName('relay');
  }

  /**
   * A fixture clock for the tests that must watch the relay read time. The Worker half
   * keeps verified wall time (`systemClock`); the lease ledger reads this counter, which
   * starts at wall time and advances 1 ms per read, so it stays strictly increasing and
   * never moves the ledger ahead of its own deadline. A stamp the relay forgot stays 0.
   */
  const step = { value: Math.floor(Date.now() / 1000) * 1000 };
  await start();
  t.after(async () => {
    await worker.dispose();
    if (persistence) await rm(persistence, { recursive: true, force: true });
  });

  async function info() {
    return worker.dispatchFetch(new URL('/v1/info?nonce=' + crypto.randomUUID().replaceAll('-', ''), origin).href);
  }

  async function send(method, path, data, options = {}, startedAt = null) {
    const body = data && JSON.stringify(data);
    const infoResponse = await info();
    const infoBody = await infoResponse.clone().json();
    if (options.expectInfoUnavailable) return { status: infoResponse.status, data: infoBody };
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
      options.pin ?? infoBody.policyHash,
    ]);
    const signature = Buffer.from(
      await crypto.subtle.sign('Ed25519', key.privateKey, encoder.encode(message)),
    );
    const requestStartedAt = startedAt ?? Date.now();
    const response = await worker.dispatchFetch(url.href, {
      method,
      ...(body ? { body } : {}),
      headers: {
        'x-monovps-key-id': keyId,
        'x-monovps-timestamp': timestamp,
        'x-monovps-nonce': nonce,
        'x-monovps-relay-id': relayId,
        'x-monovps-signature': signature.toString('base64'),
        'x-monovps-policy-hash': options.pin ?? infoBody.policyHash,
      },
    });
    return { status: response.status, data: await response.json(), requestStartedAt };
  }

  return {
    fake,
    get control() {
      return control;
    },
    /** Pin the ledger to a clock this fixture advances one millisecond per read. */
    async pinClock() {
      await control.pinClock(step);
    },
    get clock() {
      return step;
    },
    info,
    send,
    async restart(overrides) {
      await worker.dispose();
      await start(overrides);
    },
  };
}

/**
 * An attempt stamped real time: after the request began, never the initial zero, and in
 * the order the placements were tried.
 */
function assertAttemptTimes(attempts, requestStartedAt) {
  assert.ok(attempts.length > 0);
  for (const attempt of attempts) {
    assert.equal(typeof attempt.at, 'number', JSON.stringify(attempt));
    assert.ok(attempt.at > 0, `attempt ${attempt.index} has no timestamp: ${attempt.at}`);
    assert.ok(
      attempt.at >= requestStartedAt,
      `attempt ${attempt.index} was stamped before its request: ${attempt.at} < ${requestStartedAt}`,
    );
    assert.ok(attempt.at <= Date.now(), `attempt ${attempt.index} is in the future`);
  }
  for (let index = 1; index < attempts.length; index++)
    assert.ok(
      attempts[index].at >= attempts[index - 1].at,
      `attempt ${attempts[index].index} is stamped before the attempt that preceded it`,
    );
}

test('boots a Worker from the compact gz1 RELAY_PACK form', async (t) => {
  const compact = 'gz1:' + gzipSync(Buffer.from(JSON.stringify(acmePack()))).toString('base64');
  const worker = await fixture(t, { env: { RELAY_PACK: compact } });
  const request = leaseBody('l' + 'f'.repeat(31), 900);
  const created = await worker.send('POST', leasePath, request);
  assert.equal(created.status, 201, JSON.stringify(created.data));
  assert.equal(created.data.lease.state, 'active');
});

test('a fictional acme pack creates, expires and proves absence without MonoVPS', async (t) => {
  const worker = await fixture(t);
  const request = leaseBody('l' + 'a'.repeat(31), 1);
  const created = await worker.send('POST', leasePath, request);
  assert.equal(created.status, 201);
  assert.equal(created.data.lease.state, 'active');
  assert.equal(created.data.lease.provider, 'acme');
  assert.ok(worker.fake.state.server);
  await sleep(1_100);
  await worker.control.runDue();
  const expired = await worker.control.exec('SELECT state FROM leases WHERE leaseId = ?', request.leaseId);
  assert.equal(expired[0].state, 'deleted');
  assert.equal(worker.fake.state.server, null);
});

test('a missing or invalid pack answers 503 while an armed lease still deletes', async (t) => {
  const request = leaseBody('l' + 'b'.repeat(31), 1);
  const worker = await fixture(t, { persist: true });
  assert.equal((await worker.send('POST', leasePath, request)).status, 201);
  const pin = (await worker.info()).headers.get('x-monovps-config-hash');
  await worker.restart({ RELAY_PACK: '{not json' });
  const info = await worker.info();
  assert.equal(info.status, 503);
  assert.equal((await info.json()).error, 'relay_pack_invalid');
  const signed = await worker.send('GET', leasePath + '/' + request.leaseId, undefined, {
    pin: pin,
  });
  assert.equal(signed.status, 503);
  assert.equal(signed.data.error, 'relay_pack_invalid');
  await sleep(1_100);
  await worker.control.runDue();
  const row = await worker.control.exec('SELECT state FROM leases WHERE leaseId = ?', request.leaseId);
  assert.equal(row[0].state, 'deleted');
  assert.equal(worker.fake.state.server, null);
});

test('a pack change keeps the lease recipe and never 409s a request carrying configHash', async (t) => {
  const request = leaseBody('l' + 'c'.repeat(31), 1);
  const worker = await fixture(t, { persist: true });
  const created = await worker.send('POST', leasePath, request);
  assert.equal(created.status, 201);
  await worker.restart({ RELAY_PACK: JSON.stringify(acmePack('1.0.1', '/v1/other/{id}')) });
  // configHash is unchanged; a pack change refreshes capabilities only.
  const observed = await worker.send('GET', leasePath + '/' + request.leaseId);
  assert.equal(observed.status, 200);
  await sleep(1_100);
  await worker.control.runDue();
  const row = await worker.control.exec('SELECT state FROM leases WHERE leaseId = ?', request.leaseId);
  assert.equal(row[0].state, 'deleted');
  // The old recipe deleted the server; the new teardown path was never used.
  assert.equal(worker.fake.state.server, null);
  assert.ok(!worker.fake.state.calls.includes('DELETE /v1/other/41'));
  assert.ok(worker.fake.state.calls.includes('DELETE /v1/servers/41'));
});

test('origin, provider and sentinel mismatches refuse the pack at boot', async (t) => {
  const cases = [
    { name: 'missing', overrides: { RELAY_PACK: undefined } },
    { name: 'provider', overrides: { RELAY_PACK: JSON.stringify({ ...acmePack(), id: 'other' }) } },
    { name: 'origin', overrides: { RELAY_PACK: JSON.stringify({ ...acmePack(), endpoint: { ...acmePack().endpoint, origin: 'https://github.com' } }) } },
    { name: 'sentinel', overrides: { SENTINEL_ID: '' } },
  ];
  for (const entry of cases) {
    const worker = await fixture(t, { env: entry.overrides });
    const info = await worker.info();
    assert.equal(info.status, 503, entry.name);
    assert.equal((await info.json()).error, 'relay_pack_invalid', entry.name);
  }
});

test('LEASE_ONLY with MAX_PERSISTENT=0 still advertises and creates leases', async (t) => {
  const worker = await fixture(t, { env: { LEASE_ONLY: 'true', MAX_PERSISTENT: '0' } });
  const info = await worker.info();
  assert.equal(info.status, 200);
  assert.equal(info.headers.get('x-monovps-max-persistent'), '0');
  assert.equal((await info.json()).guardrails.maxServers, 1);
  const created = await worker.send('POST', leasePath, leaseBody('l' + '9'.repeat(31)));
  assert.equal(created.status, 201, JSON.stringify(created.data));
});

test('the split caps refuse one more than each limit and hold a slot until absence', async (t) => {
  const native = {
    name: 'mcbp-lt-persistent',
    flavor: '118',
    zone: 'hel1',
    image: 101,
    ssh_keys: [12],
    labels: { 'managed-by': 'monovps', 'mcbp-owner': 'm' + 'a'.repeat(62) },
  };
  const persistent = await fixture(t, { env: { MAX_PERSISTENT: '1', CREATES_PER_HOUR: '30' } });
  const firstCreate = await persistent.send('POST', '/v1/servers', native);
  assert.equal(firstCreate.status, 201, JSON.stringify(firstCreate.data));
  const held = await persistent.send('POST', '/v1/servers', { ...native, name: 'mcbp-lt-second' });
  assert.equal(held.status, 403);
  assert.equal(held.data.error, 'server_limit');
  // The slot is released only after the provider proves the exact server absent.
  persistent.fake.state.server = null;
  const released = await persistent.send('POST', '/v1/servers', { ...native, name: 'mcbp-lt-third' });
  assert.equal(released.status, 201, JSON.stringify(released.data));

  const leased = await fixture(t, { env: { MAX_LEASED: '1', CREATES_PER_HOUR: '30' } });
  const firstLease = await leased.send('POST', leasePath, leaseBody('l' + 'f'.repeat(31)));
  assert.equal(firstLease.status, 201, JSON.stringify(firstLease.data));
  const over = await leased.send('POST', leasePath, leaseBody('l' + '1'.repeat(31)));
  assert.equal(over.status, 403, JSON.stringify(over.data));
  assert.equal(over.data.error, 'server_limit');

  const budget = await fixture(t, { env: { MAX_LEASED: '10', CREATES_PER_HOUR: '1' } });
  const firstBudget = await budget.send('POST', leasePath, leaseBody('l' + '2'.repeat(31)));
  assert.equal(firstBudget.status, 201, JSON.stringify(firstBudget.data));
  const extra = await budget.send('POST', leasePath, leaseBody('l' + '3'.repeat(31)));
  assert.equal(extra.status, 403);
  assert.equal(extra.data.error, 'creates_per_hour');
});

test('repair moves an errored lease to the current same-provider pack', async (t) => {
  const request = leaseBody('l' + '7'.repeat(31), 1);
  const worker = await fixture(t, { persist: true });
  assert.equal((await worker.send('POST', leasePath, request)).status, 201);
  await worker.control.exec(
    `UPDATE leases SET lastError = 'provider_unavailable', lastErrorAt = ? WHERE leaseId = ?`,
    Date.now() - 3_600_001,
    request.leaseId,
  );
  const before = await worker.control.exec(
    'SELECT packHash FROM lease_packs WHERE leaseId = ?',
    request.leaseId,
  );
  await worker.restart({ RELAY_PACK: JSON.stringify(acmePack('1.0.1')) });
  await sleep(1_100);
  await worker.control.runDue();
  const after = await worker.control.exec(
    'SELECT packHash FROM lease_packs WHERE leaseId = ?',
    request.leaseId,
  );
  assert.notEqual(after[0].packHash, before[0].packHash);
  const row = await worker.control.exec(
    'SELECT state FROM leases WHERE leaseId = ?',
    request.leaseId,
  );
  assert.equal(row[0].state, 'deleted');
});

test('repair applies to a lease stuck creating, not only to deletes', async (t) => {
  const request = leaseBody('l' + '2'.repeat(31), 900);
  const worker = await fixture(t, { persist: true });
  assert.equal((await worker.send('POST', leasePath, request)).status, 201);
  await worker.control.exec(
    `UPDATE leases SET state = 'creating', serverId = NULL, lastError = 'provider_unavailable',
      lastErrorAt = ?, nextAttemptAt = ? WHERE leaseId = ?`,
    Date.now() - 3_600_001,
    Date.now() - 1_000,
    request.leaseId,
  );
  const before = await worker.control.exec(
    'SELECT packHash FROM lease_packs WHERE leaseId = ?',
    request.leaseId,
  );
  await worker.restart({ RELAY_PACK: JSON.stringify(acmePack('1.0.1')) });
  await sleep(1_100);
  await worker.control.runDue();
  const after = await worker.control.exec(
    'SELECT packHash FROM lease_packs WHERE leaseId = ?',
    request.leaseId,
  );
  assert.notEqual(after[0].packHash, before[0].packHash);
});

test('binds a pre-2.0 lease to the current pack on first boot', async (t) => {
  const request = leaseBody('l' + '8'.repeat(31), 900);
  const worker = await fixture(t, { persist: true });
  assert.equal((await worker.send('POST', leasePath, request)).status, 201);
  await worker.control.exec('DELETE FROM lease_packs WHERE leaseId = ?', request.leaseId);
  await worker.restart();
  const bound = await worker.control.exec(
    'SELECT packHash FROM lease_packs WHERE leaseId = ?',
    request.leaseId,
  );
  assert.equal(bound.length, 1);
});

test('repair never moves a lease to another provider pack', async (t) => {
  const request = leaseBody('l' + '1'.repeat(31), 1);
  const worker = await fixture(t, { persist: true });
  assert.equal((await worker.send('POST', leasePath, request)).status, 201);
  await worker.control.exec(
    `UPDATE leases SET state = 'deleting', lastError = 'provider_unavailable',
      lastErrorAt = ? WHERE leaseId = ?`,
    Date.now() - 3_600_001,
    request.leaseId,
  );
  const before = await worker.control.exec(
    'SELECT packHash FROM lease_packs WHERE leaseId = ?',
    request.leaseId,
  );
  const other = acmePack('1.0.0');
  other.id = 'other';
  await worker.restart({
    PROVIDER: 'other',
    CLOUD_API_ORIGIN: 'https://fixture.test',
    RELAY_PACK: JSON.stringify(other),
  });
  await worker.control.runDue();
  const after = await worker.control.exec(
    'SELECT packHash FROM lease_packs WHERE leaseId = ?',
    request.leaseId,
  );
  assert.equal(after[0].packHash, before[0].packHash);
  const row = await worker.control.exec(
    'SELECT state FROM leases WHERE leaseId = ?',
    request.leaseId,
  );
  assert.notEqual(row[0].state, 'deleted');
});

test('reclaims an uncertain null-id slot only after proving the name', async (t) => {
  const native = {
    name: 'mcbp-native',
    flavor: '118',
    zone: 'hel1',
    image: 101,
    ssh_keys: [12],
    labels: { 'managed-by': 'monovps', 'mcbp-owner': 'm' + 'a'.repeat(62) },
  };
  const absent = await fixture(t, { env: { MAX_PERSISTENT: '1' } });
  absent.fake.state.createError = { status: 500, body: { error: { code: 'server_error' } } };
  assert.equal((await absent.send('POST', '/v1/servers', native)).status, 500);
  await absent.control.exec('UPDATE servers SET createdAt = ? WHERE name = ?', Date.now() - 16 * 60_000, native.name);
  absent.fake.state.createError = null;
  assert.equal((await absent.send('POST', '/v1/servers', native)).status, 201);

  const found = await fixture(t, { env: { MAX_PERSISTENT: '1' } });
  found.fake.state.createError = { status: 500, body: { error: { code: 'server_error' } } };
  assert.equal((await found.send('POST', '/v1/servers', native)).status, 500);
  await found.control.exec('UPDATE servers SET createdAt = ? WHERE name = ?', Date.now() - 16 * 60_000, native.name);
  found.fake.state.server = { ...native, id: 41, labels: native.labels };
  found.fake.state.createError = null;
  assert.equal(
    (await found.send('POST', '/v1/servers', { ...native, name: 'mcbp-native-2' })).status,
    403,
  );
  const adopted = await found.control.exec('SELECT id FROM servers WHERE name = ?', native.name);
  assert.equal(adopted[0].id, '41');
});

test('releases a null-id slot whose name matches a foreign server', async (t) => {
  const native = {
    name: 'mcbp-shared',
    flavor: '118',
    zone: 'hel1',
    image: 101,
    ssh_keys: [12],
    labels: { 'managed-by': 'monovps', 'mcbp-owner': 'm' + 'a'.repeat(62) },
  };
  const persistent = await fixture(t, { env: { MAX_PERSISTENT: '1' } });
  persistent.fake.state.createError = { status: 500, body: { error: { code: 'server_error' } } };
  assert.equal((await persistent.send('POST', '/v1/servers', native)).status, 500);
  await persistent.control.exec(
    'UPDATE servers SET createdAt = ? WHERE name = ?',
    Date.now() - 16 * 60_000,
    native.name,
  );
  // Someone else created this exact name; it carries none of our ownership labels.
  persistent.fake.state.server = { ...native, id: 99, labels: {} };
  persistent.fake.state.createError = null;
  assert.equal((await persistent.send('POST', '/v1/servers', native)).status, 201);
  const released = await persistent.control.exec('SELECT id FROM servers WHERE name = ?', native.name);
  assert.equal(released[0].id, '41');

  const leased = await fixture(t, { env: { MAX_LEASED: '1' } });
  const first = leaseBody('l' + '3'.repeat(31), 900);
  leased.fake.state.createError = { status: 500, body: { error: { code: 'server_error' } } };
  assert.equal((await leased.send('POST', leasePath, first)).status, 502);
  await leased.control.exec(
    'UPDATE servers SET createdAt = ? WHERE name = ?',
    Date.now() - 16 * 60_000,
    first.create.name,
  );
  leased.fake.state.server = { ...first.create, id: 99, labels: {} };
  leased.fake.state.createError = null;
  const second = leaseBody('l' + '4'.repeat(31), 900);
  assert.equal((await leased.send('POST', leasePath, second)).status, 201);
  const leftover = await leased.control.exec(
    'SELECT name FROM servers WHERE name = ? AND id IS NULL',
    first.create.name,
  );
  assert.equal(leftover.length, 0);
});

test('a leased slot with no leases row never adopts a server carrying a lease marker', async (t) => {
  // A create failed after reserving its slot, so the slot keeps no id while the provider
  // still answers that exact name — carrying another lease's marker. The ledger row that
  // would name the slot is then gone, leaving `reclaimSlots` no `leaseId` to compare.
  // Reading a marker with an undefined owner would adopt that foreign server for good.
  const worker = await fixture(t, { env: { MAX_LEASED: '1', MAX_PERSISTENT: '0' } });
  const staleName = 'mcbp-lease-' + '5'.repeat(31);
  const stale = leaseBody('l' + '5'.repeat(31), 900);
  worker.fake.state.createError = { status: 502, body: { error: 'unavailable' } };
  assert.equal((await worker.send('POST', leasePath, stale)).status, 502);
  // The provider row exists under that name, stamped by someone else's lease, and the slot
  // is past the grace window with no ledger row behind it.
  worker.fake.state.servers = [
    {
      name: staleName,
      id: 71,
      flavor: '118',
      zone: 'hel1',
      image: 101,
      ssh_keys: [12],
      labels: {
        'managed-by': 'monovps',
        'mcbp-owner': 'm' + 'a'.repeat(62),
        'mcbp-lease': 'l' + '9'.repeat(31),
      },
    },
  ];
  await worker.control.exec('DELETE FROM leases');
  await worker.control.exec(
    'UPDATE servers SET createdAt = ? WHERE name = ?',
    Date.now() - 16 * 60_000,
    staleName,
  );
  // At the cap, the next lease runs the slot reclaim before it is refused. The reclaimed
  // slot is released and the next create is refused by the fake provider, which fails.
  worker.fake.state.createError = { status: 502, body: { error: 'unavailable' } };
  const next = leaseBody('l' + '7'.repeat(31), 900);
  assert.equal((await worker.send('POST', leasePath, next)).status, 502);

  // The stale slot was released, never bound to the foreign server id.
  const left = await worker.control.exec('SELECT name, id FROM servers WHERE name = ?', staleName);
  assert.deepEqual(left, []);
});

test('enforces the placement cap and the pack allow-lists itself', async (t) => {
  const worker = await fixture(t);
  const first = leaseBody('l' + '7'.repeat(31), 900);
  // The relay owns the bound: a caller cannot widen it from the request body.
  const tooMany = { ...first, candidates: [first.create, first.create, first.create, first.create] };
  const refused = await worker.send('POST', leasePath, tooMany);
  assert.equal(refused.status, 400);
  assert.equal(worker.fake.state.calls.length, 0);
  const empty = { ...first, candidates: [] };
  assert.equal((await worker.send('POST', leasePath, empty)).status, 400);
  // Every placement passes the pack's create allow-list before any provider call, so a
  // fallback can never carry a plan or region the operator did not allow.
  const escaped = {
    ...first,
    candidates: [first.create, { ...first.create, zone: 'not-allowed' }],
  };
  const creates = () =>
    worker.fake.state.calls.filter((call) => call === 'POST /v1/servers').length;
  const denied = await worker.send('POST', leasePath, escaped);
  assert.equal(denied.status, 403);
  assert.equal(denied.data.error, 'create_guardrails');
  assert.equal(creates(), 0);
  const escapedPlan = { ...first, candidates: [first.create, { ...first.create, flavor: '999' }] };
  assert.equal((await worker.send('POST', leasePath, escapedPlan)).status, 403);
  assert.equal(creates(), 0);
  // The same placement twice is not a fallback, and is refused before any provider call.
  const duplicate = { ...first, candidates: [first.create, { ...first.create }] };
  assert.equal((await worker.send('POST', leasePath, duplicate)).status, 400);
  assert.equal(creates(), 0);
});

test('counts every placement attempt against the hourly create budget', async (t) => {
  // One create left in the window: the first placement is refused by the provider (a
  // definitive answer), and the fallback must not exceed the budget to try the next one.
  const worker = await fixture(t, {
    env: { CREATES_PER_HOUR: '1', ALLOWED_PLANS: '118,119', ALLOWED_REGIONS: 'hel1,fsn1' },
  });
  const request = leaseBody('l' + '8'.repeat(31), 900);
  worker.fake.state.createError = {
    status: 400,
    body: { error: { code: 'out_of_stock', message: 'sold out' } },
  };
  const second = { ...request.create, zone: 'fsn1', flavor: '119' };
  const attempted = await worker.send('POST', leasePath, {
    ...request,
    candidates: [request.create, second],
  });
  // The first attempt consumes the only create; the list stops instead of spending more,
  // and because that attempt was a definitive refusal the answer stays definitive.
  assert.equal(attempted.status, 422);
  assert.equal(attempted.data.error, 'provider_rate_limited');
  assert.equal(
    worker.fake.state.calls.filter((call) => call === 'POST /v1/servers').length,
    1,
    JSON.stringify(worker.fake.state.calls),
  );
  const row = await worker.control.exec('SELECT candidateIndex, attempts FROM leases');
  assert.equal(row.length, 1);
  assert.equal(row[0].candidateIndex, 0);
  assert.equal(JSON.parse(row[0].attempts).length, 2);
});

test('tries the approved placements in order and reports the one it used', async (t) => {
  const worker = await fixture(t, {
    env: { ALLOWED_PLANS: '118,119', ALLOWED_REGIONS: 'hel1,fsn1' },
  });
  const request = leaseBody('l' + '9'.repeat(31), 900);
  const second = { ...request.create, zone: 'fsn1', flavor: '119' };
  const entered = [];
  worker.fake.state.createError = (body) => {
    entered.push(`${body.zone}/${body.flavor}`);
    // The customer's first choice is sold out; the second placement is created.
    return body.flavor === '119'
      ? null
      : { status: 400, body: { error: { code: 'out_of_stock' } } };
  };
  const created = await worker.send(
    'POST',
    leasePath,
    {
      ...request,
      candidates: [request.create, second],
    },
  );
  assert.equal(created.status, 201, JSON.stringify(created.data));
  assert.deepEqual(entered, ['hel1/118', 'fsn1/119']);
  assert.equal(created.data.lease.candidateIndex, 1);
  assert.equal(created.data.lease.state, 'active');
  assert.deepEqual(
    created.data.lease.attempts.map((attempt) => [attempt.index, attempt.outcome]),
    [
      [0, 'capacity'],
      [1, 'created'],
    ],
  );
  // `at` is stamped when the placement settles, so it is a real epoch time inside the
  // request window and never before, in order, one per attempt.
  assertAttemptTimes(created.data.lease.attempts, created.requestStartedAt);
  // With a clock the test owns, the stamps are the relay's own reads: a create that
  // never stamped its answer leaves the initial 0 and fails here.
  const clocked = await fixture(t, {
    env: { ALLOWED_PLANS: '118,119', ALLOWED_REGIONS: 'hel1,fsn1' },
  });
  await clocked.pinClock();
  const clockStartedAt = clocked.clock.value;
  clocked.fake.state.createError = (body) =>
    body.flavor === '119'
      ? null
      : { status: 400, body: { error: { code: 'out_of_stock' } } };
  const stamped = await clocked.send('POST', leasePath, {
    ...request,
    candidates: [request.create, second],
  });
  const settleReads = stamped.data.lease.attempts.map((attempt) => attempt.at);
  // The ledger clock advances one millisecond per read, so the stamps say exactly which
  // reads they are. In order: the create budget check, then the attempt's own settle
  // read, for each placement, and the receipt read. The pair per placement is the
  // property under test: a create whose answer is never stamped keeps the initial 0.
  const budgetRead = clockStartedAt + 1;
  const offsets = settleReads.map((read) => read - budgetRead);
  assert.equal(offsets.length, 2);
  for (const [position, offset] of offsets.entries())
    assert.ok(
      offset > position * 2,
      `attempt ${position} was stamped without its own read: offsets ${offsets}`,
    );
  for (let position = 1; position < settleReads.length; position++)
    assert.ok(
      settleReads[position] > settleReads[position - 1],
      `settle reads are not increasing: ${settleReads}`,
    );
  // The list, the index and the receipt also survive the observe path.
  const observed = await worker.send('GET', leasePath + '/' + request.leaseId);
  assert.equal(observed.data.lease.candidateIndex, 1);
  assert.equal(observed.data.lease.attempts.length, 2);
});

test('does not fall back after an ambiguous or unclassified create', async (t) => {
  const first = leaseBody('l' + 'a'.repeat(31), 900);
  const fallback = { ...first.create, zone: 'fsn1', flavor: '119' };
  const wide = { ALLOWED_PLANS: '118,119', ALLOWED_REGIONS: 'hel1,fsn1' };

  const ambiguous = await fixture(t, { env: wide });
  ambiguous.fake.state.createError = () => ({ status: 500, body: { error: 'boom' } });
  const unclear = await ambiguous.send('POST', leasePath, {
    ...first,
    candidates: [first.create, fallback],
  });
  // A 5xx may have created a server: the relay stops and lets the reaper prove it.
  assert.equal(unclear.status, 502);
  assert.equal(unclear.data.error, 'create_outcome_unknown');
  assert.equal(
    ambiguous.fake.state.calls.filter((call) => call === 'POST /v1/servers').length,
    1,
  );
  const unclearRow = await ambiguous.control.exec(
    'SELECT candidateIndex, attempts FROM leases WHERE leaseId = ?',
    first.leaseId,
  );
  assert.equal(unclearRow[0].candidateIndex, 0);
  assert.equal(JSON.parse(unclearRow[0].attempts)[0].outcome, null);
  assertAttemptTimes(JSON.parse(unclearRow[0].attempts), unclear.requestStartedAt);

  const unclassified = await fixture(t, { env: wide });
  unclassified.fake.state.createError = () => ({
    status: 422,
    body: { error: { code: 'invalid_input', message: 'bad image' } },
  });
  const refused = await unclassified.send('POST', leasePath, {
    ...first,
    candidates: [first.create, fallback],
  });
  // A definitive refusal with no pack mapping proves nothing was created, but it is not a
  // capacity or quota refusal either: it stops the list.
  assert.equal(refused.status, 502);
  assert.equal(
    unclassified.fake.state.calls.filter((call) => call === 'POST /v1/servers').length,
    1,
  );
  const refusedRow = await unclassified.control.exec(
    'SELECT attempts FROM leases WHERE leaseId = ?',
    first.leaseId,
  );
  assert.equal(JSON.parse(refusedRow[0].attempts)[0].outcome, 'rejected');
  assertAttemptTimes(JSON.parse(refusedRow[0].attempts), refused.requestStartedAt);
});

test('reports the index and time of an ambiguous placement, never the first one', async (t) => {
  const worker = await fixture(t, {
    env: { ALLOWED_PLANS: '118,119', ALLOWED_REGIONS: 'hel1,fsn1' },
  });
  const request = leaseBody('l' + 'b'.repeat(31), 900);
  const second = { ...request.create, zone: 'fsn1', flavor: '119' };
  worker.fake.state.createError = (body) =>
    body.flavor === '119'
      ? { status: 500, body: { error: 'boom' } }
      : { status: 400, body: { error: { code: 'out_of_stock' } } };
  const unclear = await worker.send('POST', leasePath, {
    ...request,
    candidates: [request.create, second],
  });
  assert.equal(unclear.status, 502);
  const row = await worker.control.exec(
    'SELECT candidateIndex, attempts FROM leases WHERE leaseId = ?',
    request.leaseId,
  );
  // The second placement owns the unclear answer: pointing the reaper at the first one
  // would send it looking for a server that cannot exist.
  assert.equal(row[0].candidateIndex, 1);
  const attempts = JSON.parse(row[0].attempts);
  assert.deepEqual(
    attempts.map((attempt) => [attempt.index, attempt.outcome]),
    [
      [0, 'capacity'],
      [1, null],
    ],
  );
  assertAttemptTimes(attempts, unclear.requestStartedAt);
  assert.equal(worker.fake.state.calls.filter((call) => call === 'POST /v1/servers').length, 2);
});

test('answers definitively when the create budget cuts the list after a refusal', async (t) => {
  // One create left in the window. The first placement is refused definitively, then the
  // budget stops the list: the untouched placement proves nothing was created, so the
  // answer is definitive (rate limited), not an unclear create the reaper must resolve.
  const worker = await fixture(t, {
    env: { CREATES_PER_HOUR: '1', ALLOWED_PLANS: '118,119', ALLOWED_REGIONS: 'hel1,fsn1' },
  });
  const request = leaseBody('l' + 'c'.repeat(31), 900);
  worker.fake.state.createError = () => ({
    status: 400,
    body: { error: { code: 'out_of_stock' } },
  });
  const limited = await worker.send('POST', leasePath, {
    ...request,
    candidates: [request.create, { ...request.create, zone: 'fsn1', flavor: '119' }],
  });
  assert.equal(limited.status, 422);
  assert.equal(limited.data.error, 'provider_rate_limited');
  assert.deepEqual(
    limited.data.attempts.map((attempt) => attempt.outcome),
    ['capacity', null],
  );
  assert.equal(worker.fake.state.calls.filter((call) => call === 'POST /v1/servers').length, 1);
  const row = await worker.control.exec(
    'SELECT createRejected, lastError FROM leases WHERE leaseId = ?',
    request.leaseId,
  );
  assert.equal(row[0].createRejected, 2);
  assert.equal(row[0].lastError, 'provider_rate_limited');
});

test('classifies definitive create refusals from the pack mapping', async (t) => {
  const worker = await fixture(t);
  const capacity = leaseBody('l' + '4'.repeat(31), 900);
  worker.fake.state.createError = {
    status: 400,
    body: { error: { code: 'out_of_stock', message: 'sold out' } },
  };
  // A classified refusal is definitive: the caller learns why and may fall back.
  for (const _ of [1, 2]) {
    // Replaying the same create reports the same refusal instead of an in-flight lease.
    const refused = await worker.send('POST', leasePath, capacity);
    assert.equal(refused.status, 422);
    assert.equal(refused.data.error, 'provider_capacity');
    assert.equal(refused.data.attempts.length, 1);
    assert.equal(refused.data.attempts[0].index, 0);
    assert.equal(refused.data.attempts[0].outcome, 'capacity');
  }
  const capacityRow = await worker.control.exec(
    'SELECT lastError FROM leases WHERE leaseId = ?',
    capacity.leaseId,
  );
  assert.equal(capacityRow[0].lastError, 'provider_capacity');
  worker.fake.state.createError = {
    status: 403,
    body: { error: { code: 'plan_quota_exceeded', message: 'quota' } },
  };
  const quota = leaseBody('l' + '5'.repeat(31), 900);
  const quotaRefused = await worker.send('POST', leasePath, quota);
  assert.equal(quotaRefused.status, 422);
  assert.equal(quotaRefused.data.error, 'provider_quota');
  const quotaRow = await worker.control.exec(
    'SELECT lastError FROM leases WHERE leaseId = ?',
    quota.leaseId,
  );
  assert.equal(quotaRow[0].lastError, 'provider_quota');
  worker.fake.state.createError = {
    status: 422,
    body: { error: { code: 'invalid_input', message: 'bad image' } },
  };
  const other = leaseBody('l' + '6'.repeat(31), 900);
  assert.equal((await worker.send('POST', leasePath, other)).status, 502);
  const otherRow = await worker.control.exec(
    'SELECT lastError FROM leases WHERE leaseId = ?',
    other.leaseId,
  );
  assert.equal(otherRow[0].lastError, 'provider_create_rejected');
});

test('a signed deletion receipt verifies with the info key and outlives lease pruning', async (t) => {
  const request = leaseBody('l' + 'd'.repeat(31), 1);
  const worker = await fixture(t);
  assert.equal((await worker.send('POST', leasePath, request)).status, 201);
  await sleep(1_100);
  await worker.control.runDue();
  const info = await (await worker.info()).json();
  const receiptResponse = await worker.send('GET', receiptsPath + '/' + request.leaseId);
  assert.equal(receiptResponse.status, 200);
  const { receipt, signature, publicKey } = receiptResponse.data;
  assert.equal(publicKey, info.publicKey);
  assert.equal(receipt.leaseId, request.leaseId);
  assert.equal(receipt.serverId, '41');
  const key = await crypto.subtle.importKey(
    'raw',
    Buffer.from(publicKey, 'base64'),
    'Ed25519',
    false,
    ['verify'],
  );
  const message = new TextEncoder().encode(
    JSON.stringify(['monovps-relay-receipt-v1', canonical(receipt)]),
  );
  assert.equal(
    await crypto.subtle.verify('Ed25519', key, Buffer.from(signature, 'base64'), message),
    true,
  );
  // Prune the lease row while the receipt is still inside its 30-day window.
  await worker.control.runDue(
    'UPDATE leases SET pruneAt = ? WHERE leaseId = ?',
    Date.now() - 1,
    request.leaseId,
  );
  await worker.control.runDue('UPDATE receipts SET createdAt = ?', Date.now() - 29 * 24 * 3600_000);
  const remaining = await worker.control.exec('SELECT COUNT(*) AS count FROM receipts WHERE leaseId = ?', request.leaseId);
  assert.equal(Number(remaining[0].count), 1);
  assert.equal((await worker.send('GET', receiptsPath + '/' + request.leaseId)).status, 200);
  // After 30 days the receipt is pruned independently.
  await worker.control.runDue('UPDATE receipts SET createdAt = ?', Date.now() - 31 * 24 * 3600_000);
  const pruned = await worker.control.exec(
    'SELECT COUNT(*) AS count FROM receipts WHERE leaseId = ?',
    request.leaseId,
  );
  assert.equal(Number(pruned[0].count), 0);
  assert.equal((await worker.send('GET', receiptsPath + '/' + request.leaseId)).status, 404);
});

function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value !== null && typeof value === 'object') {
    return `{${Object.entries(value)
      .filter(([, item]) => item !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([key, item]) => `${JSON.stringify(key)}:${canonical(item)}`)
      .join(',')}}`;
  }
  return JSON.stringify(value);
}

test('recovery mutations answer 403 and the manifest reads still work', async (t) => {
  const worker = await fixture(t, {
    apiOrigin: 'https://api.acme.invalid',
    pack: relayPacks.acme,
    env: { PROVIDER: 'acme', CLOUD_API_ORIGIN: 'https://api.acme.invalid' },
  });
  const server = {
    name: 'mcbp-native',
    flavor: '118',
    zone: 'hel1',
    image: 101,
    ssh_keys: [12],
    labels: { 'managed-by': 'monovps', 'mcbp-owner': 'm' + 'a'.repeat(62) },
  };
  assert.equal((await worker.send('POST', '/v1/servers', server)).status, 201);
  for (const [method, path, body] of [
    ['POST', '/v1/servers/41/actions/create_image', { type: 'snapshot' }],
    ['POST', '/v1/servers/41/actions/enable_backup', {}],
    ['PUT', '/v1/servers/41', { labels: {} }],
    ['DELETE', '/v1/images/123'],
  ]) {
    const response = await worker.send(method, path, body);
    assert.equal(response.status, 403, method + ' ' + path + ' ' + JSON.stringify(response.data));
    assert.equal(response.data.error, 'recovery_points_unsupported', method + ' ' + path);
  }
  const volumes = await worker.send('GET', '/v1/volumes?relay_server_id=41');
  assert.equal(volumes.status, 200, JSON.stringify(volumes.data));
  const images = await worker.send('GET', '/v1/images?relay_server_id=41');
  assert.equal(images.status, 200);
  const ips = await worker.send('GET', '/v1/primary_ips?relay_server_id=41');
  assert.equal(ips.status, 200);
});


