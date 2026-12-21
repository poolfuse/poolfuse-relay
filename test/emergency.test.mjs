import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createRequire } from 'node:module';
import { packBindings, relayPacks } from './packs.mjs';

/**
 * The local operator emergency teardown (`monovps relay reap-all --local`). It is the one
 * relay endpoint with no MonoVPS signature: it authenticates with the customer-held
 * OPERATOR_EMERGENCY_TOKEN and must delete every lease-marked server while MonoVPS is
 * unreachable. These cases boot the real Worker bundle and a fake provider; nothing here
 * contacts a MonoVPS origin.
 */
const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { Miniflare } = require(require.resolve('miniflare', { paths: [wrangler] }));
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));
const origin = 'https://relay.example.test';
const providerOrigin = 'https://api.acme.invalid';
const connectionId = 'c'.repeat(64);
const relayId = origin + '#' + connectionId;
const leasePath = '/v1/monovps/leases';
const emergencyPath = '/v1/monovps/emergency/reap';
const emergencyHeader = 'x-monovps-emergency-token';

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

/** A fictional provider that only ever answers on its own origin. */
function fakeProvider() {
  const state = {
    servers: new Map(),
    primaryIps: new Map(),
    calls: [],
    nextId: 41,
    attach: null,
  };
  const page = (rows) =>
    Response.json({
      servers: rows,
      meta: {
        pagination: { page: 1, per_page: 50, last_page: 1, next_page: null, total_entries: rows.length },
      },
    });
  const dispatch = async (request) => {
    const url = new URL(request.url);
    if (url.origin !== providerOrigin)
      throw new Error(`Relay called a non-provider origin: ${url.origin}`);
    const path = url.pathname;
    state.calls.push(`${request.method} ${path}`);
    if (path === '/v1/images/101')
      return Response.json({ image: { id: 101, type: 'system', status: 'available' } });
    if (path === '/v1/servers' && request.method === 'GET') {
      let rows = [...state.servers.values()];
      const selector = url.searchParams.get('label_selector');
      if (selector !== null) {
        const [key, value] = selector.split('=');
        rows = rows.filter((server) => server.labels?.[key] === value);
      }
      return page(rows);
    }
    if (path === '/v1/servers' && request.method === 'POST') {
      const body = await request.json();
      const id = state.nextId++;
      const server = {
        ...body,
        id,
        status: 'running',
        ...(state.attach ? { public_net: state.attach } : {}),
      };
      state.servers.set(id, server);
      return Response.json({ server, action: { id: 51 } }, { status: 201 });
    }
    const ipMatch = /^\/v1\/primary_ips\/([1-9][0-9]*)$/.exec(path);
    if (ipMatch) {
      const id = ipMatch[1];
      if (request.method === 'GET')
        return state.primaryIps.has(id)
          ? Response.json({ primary_ip: state.primaryIps.get(id) })
          : new Response(null, { status: 404 });
      if (request.method === 'DELETE') {
        state.primaryIps.delete(id);
        return new Response(null, { status: 204 });
      }
    }
    const match = /^\/v1\/servers\/([1-9][0-9]*)$/.exec(path);
    if (match) {
      const id = Number(match[1]);
      if (request.method === 'GET')
        return state.servers.has(id)
          ? Response.json({ server: state.servers.get(id) })
          : new Response(null, { status: 404 });
      if (request.method === 'DELETE') {
        if (!state.servers.has(id)) return new Response(null, { status: 404 });
        const server = state.servers.get(id);
        // Only auto-delete addresses cascade with the server, as Hetzner does.
        for (const address of [
          server?.public_net?.ipv4?.id,
          server?.public_net?.ipv6?.id,
        ]) {
          const ip = state.primaryIps.get(String(address));
          if (ip?.auto_delete === true) state.primaryIps.delete(String(address));
        }
        state.servers.delete(id);
        return new Response(null, { status: 204 });
      }
    }
    return new Response(null, { status: 404 });
  };
  return { state, dispatch };
}

/**
 * The cascade the real Hetzner pack declares: deleting a server cascades into its
 * auto-delete Primary IPs, so each address must be ledger-owned or provable-adoptable.
 */
function cascadePack() {
  const pack = structuredClone(relayPacks.acme);
  const adoptIf = {
    pathTemplate: '/v1/primary_ips/{item}',
    checks: [
      { pointer: '/primary_ip/assignee_type', equals: 'server' },
      { pointer: '/primary_ip/assignee_id', equalsServer: true },
      { pointer: '/primary_ip/auto_delete', equals: true },
    ],
  };
  pack.teardown = {
    ownership: {
      pathTemplate: '/v1/servers/{id}',
      pointer: '/server/labels',
      kind: 'labels',
      key: 'mcbp-lease',
    },
    cascade: [
      { pointer: '/server/public_net/ipv4/id', kind: 'primary_ips', adoptIf },
      { pointer: '/server/public_net/ipv6/id', kind: 'primary_ips', adoptIf },
    ],
    steps: [{ method: 'DELETE', pathTemplate: '/v1/servers/{id}', expectStatus: [200, 204, 404] }],
    absence: { kind: 'marker-list-empty', pathTemplate: '/v1/servers/{id}', expectStatus: 404 },
  };
  return pack;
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
      await worker.dispatchFetch(
        new URL('/v1/info?nonce=' + crypto.randomUUID().replaceAll('-', ''), origin).href,
      )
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

  /** The unsigned local call: only the customer-held token authorizes it. */
  async function reap(headers = {}, params = new URLSearchParams()) {
    const endpoint = new URL(emergencyPath, origin);
    for (const [key, value] of params) endpoint.searchParams.append(key, value);
    const response = await worker.dispatchFetch(endpoint.href, {
      method: 'POST',
      headers,
    });
    const text = await response.text();
    return {
      status: response.status,
      data: text ? JSON.parse(text) : null,
      errorHeader: response.headers.get('x-monovps-relay-error'),
    };
  }

  const control = async () => (await worker.getDurableObjectNamespace('RELAY_STATE')).getByName('relay');
  /** The relay's own per-instance identity: the info key it generates and publishes. */
  const relayKeyId = async () =>
    (
      await (
        await worker.dispatchFetch(
          new URL('/v1/info?nonce=' + crypto.randomUUID().replaceAll('-', ''), origin).href,
        )
      ).json()
    ).keyId;
  return {
    fake, send, reap, worker, control, keyId, relayKeyId,
    // The identity as written to a provider row: the provider max, capped at 63.
    relayMarker: async () => (await relayKeyId()).slice(0, 63),
  };
}

function leaseBody(leaseId) {
  return {
    leaseId,
    requestId: 'r' + 'b'.repeat(62),
    keyLineage: 'lineage',
    ttlSeconds: 900,
    reserve: { currency: 'USD', hourlyMicros: 12_000, reservedMicros: 12_000, maxMicros: 50_000 },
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

const token = 'e'.repeat(43);

test('an unset, empty or under-16-character emergency token refuses the reap before any provider work', async (t) => {
  const short = 'e'.repeat(15);
  for (const [env, provided] of [
    [{}, token],
    [{ OPERATOR_EMERGENCY_TOKEN: '' }, token],
    [{ OPERATOR_EMERGENCY_TOKEN: '   ' }, token],
    [{ OPERATOR_EMERGENCY_TOKEN: short }, short],
    [{ OPERATOR_EMERGENCY_TOKEN: `  ${short}  ` }, short],
  ]) {
    const worker = await fixture(t, env);
    const refused = await worker.reap({ [emergencyHeader]: provided });
    assert.equal(refused.status, 503);
    assert.equal(refused.errorHeader, 'emergency_reap_unavailable');
    assert.equal(worker.fake.state.calls.length, 0);
  }
  const minimum = 'e'.repeat(16);
  const boundary = await fixture(t, { OPERATOR_EMERGENCY_TOKEN: minimum });
  const admitted = await boundary.reap({ [emergencyHeader]: minimum });
  assert.equal(admitted.status, 200);
  // The PoolFuse name wins, and both legacy names are still read.
  const poolfuse = await fixture(t, { POOLFUSE_RELAY_EMERGENCY_TOKEN: minimum });
  assert.equal((await poolfuse.reap({ [emergencyHeader]: minimum })).status, 200);
  const preRename = await fixture(t, { MONOVPS_RELAY_EMERGENCY_TOKEN: minimum });
  assert.equal((await preRename.reap({ [emergencyHeader]: minimum })).status, 200);
  const both = await fixture(t, {
    POOLFUSE_RELAY_EMERGENCY_TOKEN: token,
    OPERATOR_EMERGENCY_TOKEN: minimum,
  });
  assert.equal((await both.reap({ [emergencyHeader]: minimum })).status, 401);
  assert.equal((await both.reap({ [emergencyHeader]: token })).status, 200);
});

test('a wrong token is refused and a valid MonoVPS signature is not a substitute', async (t) => {
  const worker = await fixture(t, { OPERATOR_EMERGENCY_TOKEN: token });
  worker.fake.state.servers.set(77, {
    id: 77,
    name: 'persistent',
    labels: { 'managed-by': 'monovps', 'mcbp-owner': owner },
  });
  const wrong = await worker.reap({ [emergencyHeader]: 'x'.repeat(43) });
  assert.equal(wrong.status, 401);
  assert.equal(wrong.errorHeader, 'invalid_operator_token');
  // A perfectly signed relay request still needs the operator token.
  const signed = await worker.send('POST', emergencyPath);
  assert.equal(signed.status, 401);
  assert.equal(signed.errorHeader, 'invalid_operator_token');
  assert.equal(worker.fake.state.servers.size, 1);
  assert.equal(worker.fake.state.calls.length, 0);
});

test('a valid token deletes every lease-marked server with MonoVPS unreachable', async (t) => {
  const worker = await fixture(t, { OPERATOR_EMERGENCY_TOKEN: token });
  // One lease the ledger knows and one marked server the ledger never recorded.
  const leaseId = 'l' + '1'.repeat(31);
  const created = await worker.send('POST', leasePath, leaseBody(leaseId));
  assert.equal(created.status, 201, JSON.stringify(created.data));
  const orphanId = 'l' + '2'.repeat(31);
  worker.fake.state.servers.set(55, {
    id: 55,
    name: 'mcbp-lease-' + orphanId.slice(1),
    status: 'running',
    // The relay's own identity marker: an unrecorded row is deleted only when this relay
    // proves it created it.
    labels: { ...labels, 'mcbp-lease': orphanId, 'mcbp-relay': await worker.relayMarker() },
  });
  // A persistent server without the lease marker must survive.
  worker.fake.state.servers.set(77, {
    id: 77,
    name: 'persistent-production',
    status: 'running',
    labels: { 'managed-by': 'monovps', 'mcbp-owner': owner },
  });

  const reaped = await worker.reap({ [emergencyHeader]: token });
  assert.equal(reaped.status, 200, JSON.stringify(reaped.data));
  assert.equal(reaped.data.confirmed, true, JSON.stringify(reaped.data));
  assert.equal(reaped.data.remaining, 0);
  const conclusions = reaped.data.reaped.map((entry) => entry.conclusion);
  assert.deepEqual(conclusions, ['deleted', 'deleted']);
  // Only the lease-marked servers are gone; the persistent one is untouched.
  assert.deepEqual([...worker.fake.state.servers.keys()], [77]);
  // The provider confirmed the exact server absent.
  assert.ok(worker.fake.state.calls.includes('DELETE /v1/servers/41'));
  assert.ok(worker.fake.state.calls.includes('GET /v1/servers/41'));
  assert.ok(worker.fake.state.calls.includes('DELETE /v1/servers/55'));

  // Re-running is idempotent: nothing left to confirm or delete.
  const deletes = worker.fake.state.calls.filter((call) => call.startsWith('DELETE')).length;
  const again = await worker.reap({ [emergencyHeader]: token });
  assert.equal(again.status, 200);
  assert.equal(again.data.confirmed, true);
  assert.equal(again.data.remaining, 0);
  assert.equal(
    worker.fake.state.calls.filter((call) => call.startsWith('DELETE')).length,
    deletes,
  );
  assert.deepEqual([...worker.fake.state.servers.keys()], [77]);
});

test('the emergency endpoint rejects a non-POST method', async (t) => {
  const worker = await fixture(t, { OPERATOR_EMERGENCY_TOKEN: token });
  const response = await worker.worker.dispatchFetch(new URL(emergencyPath, origin).href, {
    method: 'GET',
    headers: { [emergencyHeader]: token },
  });
  assert.equal(response.status, 405);
  assert.equal(worker.fake.state.calls.length, 0);
});

test('a lost ledger entry cannot keep a lease-marked server alive: the unowned cascade is skipped', async (t) => {
  const worker = await fixture(t, { OPERATOR_EMERGENCY_TOKEN: token }, cascadePack());
  const leaseId = 'l' + '1'.repeat(31);
  worker.fake.state.servers.set(41, {
    id: 41,
    name: 'mcbp-lease-' + leaseId.slice(1),
    status: 'running',
    labels: { ...labels, 'mcbp-lease': leaseId, 'mcbp-relay': await worker.relayMarker() },
    public_net: { ipv4: { id: 9 }, ipv6: { id: 10 } },
  });
  worker.fake.state.primaryIps.set('9', {
    id: 9, auto_delete: true, assignee_type: 'server', assignee_id: 41,
  });
  // Hetzner IPv6 routinely has auto_delete:false, so it is not adoptable. With the ledger
  // entry lost, the relay must still delete the lease-marked server and leave this IP alone.
  worker.fake.state.primaryIps.set('10', {
    id: 10, auto_delete: false, assignee_type: 'server', assignee_id: 41,
  });

  const reaped = await worker.reap({ [emergencyHeader]: token });
  assert.equal(reaped.status, 200, JSON.stringify(reaped.data));
  assert.equal(reaped.data.confirmed, true, JSON.stringify(reaped.data));
  assert.equal(reaped.data.remaining, 0);
  const entry = reaped.data.reaped[0];
  assert.equal(entry.conclusion, 'deleted', JSON.stringify(entry));
  assert.deepEqual(entry.skipped, ['primary_ips:10']);
  // The lease-marked server and the adoptable IPv4 are gone (provider 404 confirmation).
  assert.equal(worker.fake.state.servers.has(41), false);
  assert.equal(worker.fake.state.primaryIps.has('9'), false);
  // The unowned IPv6 was never deleted and the server delete still happened.
  assert.equal(worker.fake.state.primaryIps.has('10'), true);
  assert.equal(worker.fake.state.calls.includes('DELETE /v1/primary_ips/10'), false);
  assert.equal(worker.fake.state.calls.includes('DELETE /v1/servers/41'), true);
});

test('an unrecorded row this relay cannot prove it created is reported, never deleted', async (t) => {
  const worker = await fixture(t, { OPERATOR_EMERGENCY_TOKEN: token });
  // One row predates the relay marker, and one belongs to another relay on the same
  // account. Neither may be deleted by this relay's local reap.
  const legacy = 'l' + '3'.repeat(31);
  const foreign = 'l' + '4'.repeat(31);
  worker.fake.state.servers.set(66, {
    id: 66,
    name: 'mcbp-lease-' + legacy.slice(1),
    status: 'running',
    labels: { ...labels, 'mcbp-lease': legacy },
  });
  worker.fake.state.servers.set(67, {
    id: 67,
    name: 'mcbp-lease-' + foreign.slice(1),
    status: 'running',
    labels: { ...labels, 'mcbp-lease': foreign, 'mcbp-relay': 'd'.repeat(64) },
  });

  const reaped = await worker.reap({ [emergencyHeader]: token });
  assert.equal(reaped.status, 200, JSON.stringify(reaped.data));
  assert.equal(reaped.data.confirmed, false);
  assert.equal(reaped.data.remaining, 2);
  assert.deepEqual(
    reaped.data.reaped.map((entry) => [entry.serverId, entry.conclusion, entry.error]),
    [
      ['66', 'unproven', 'relay_identity_unproven'],
      ['67', 'unproven', 'relay_identity_unproven'],
    ],
  );
  assert.deepEqual([...worker.fake.state.servers.keys()].sort(), [66, 67]);
  assert.equal(
    worker.fake.state.calls.some((call) => call === 'DELETE /v1/servers/66' || call === 'DELETE /v1/servers/67'),
    false,
  );
});

test('an operator-adopted row is re-read, recorded and deleted; a row without a marker is refused', async (t) => {
  const worker = await fixture(t, { OPERATOR_EMERGENCY_TOKEN: token });
  const adoptId = 'l' + '6'.repeat(31);
  worker.fake.state.servers.set(91, {
    id: 91,
    name: 'mcbp-lease-' + adoptId.slice(1),
    status: 'running',
    labels: { ...labels, 'mcbp-lease': adoptId },
  });
  worker.fake.state.servers.set(92, { id: 92, name: 'persistent', status: 'running' });
  const reaped = await worker.reap(
    { [emergencyHeader]: token },
    new URLSearchParams([['adopt', '91'], ['adopt', '92']]),
  );
  assert.equal(reaped.status, 200, JSON.stringify(reaped.data));
  assert.equal(reaped.data.confirmed, false);
  const entry = reaped.data.reaped.find((row) => row.leaseId === adoptId);
  assert.equal(entry.conclusion, 'deleted');
  assert.equal(worker.fake.state.servers.has(91), false);
  // The unmarked row is not adopted and never deleted.
  assert.equal(worker.fake.state.servers.has(92), true);
  assert.ok(
    reaped.data.reaped.some(
      (row) => row.serverId === '92' && row.error === 'lease_marker_required',
    ),
  );
  // The adopted lease is in the ledger now, so a later ledger pass owns it.
  const detail = await worker.send('GET', `${leasePath}/${adoptId}`);
  assert.equal(detail.status, 200, JSON.stringify(detail.data));
  assert.equal(detail.data.lease.state, 'deleted');
});

test('a ledger-owned auto_delete:false cascade is deleted rather than skipped', async (t) => {
  const worker = await fixture(t, { OPERATOR_EMERGENCY_TOKEN: token }, cascadePack());
  const leaseId = 'l' + '2'.repeat(31);
  // The create receipt names both Primary IPs, so the ledger owns them even though the
  // IPv6 would fail the pack's adoptIf check (auto_delete:false).
  worker.fake.state.attach = { ipv4: { id: 9 }, ipv6: { id: 10 } };
  worker.fake.state.primaryIps.set('9', {
    id: 9, auto_delete: true, assignee_type: 'server', assignee_id: 41,
  });
  worker.fake.state.primaryIps.set('10', {
    id: 10, auto_delete: false, assignee_type: 'server', assignee_id: 41,
  });
  const created = await worker.send('POST', leasePath, leaseBody(leaseId));
  assert.equal(created.status, 201, JSON.stringify(created.data));

  const reaped = await worker.reap({ [emergencyHeader]: token });
  assert.equal(reaped.status, 200, JSON.stringify(reaped.data));
  assert.equal(reaped.data.confirmed, true, JSON.stringify(reaped.data));
  const entry = reaped.data.reaped[0];
  assert.equal(entry.conclusion, 'deleted', JSON.stringify(entry));
  // Ledger ownership means no adoption attempt and no skip.
  assert.equal(entry.skipped, undefined);
  assert.equal(worker.fake.state.servers.has(41), false);
  assert.equal(worker.fake.state.calls.includes('GET /v1/primary_ips/10'), false);
  assert.equal(worker.fake.state.calls.includes('DELETE /v1/primary_ips/10'), false);
  assert.equal(worker.fake.state.calls.includes('DELETE /v1/servers/41'), true);
});
