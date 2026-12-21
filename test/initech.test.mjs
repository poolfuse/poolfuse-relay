import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { packJson, relayPacks } from './packs.mjs';

const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { Miniflare } = require(require.resolve('miniflare', { paths: [wrangler] }));
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));

const origin = 'https://relay.example.test';
const connectionId = 'c'.repeat(64);
const relayId = origin + '#' + connectionId;
const routes = '/v1/monovps/leases';
const serverPath = '/1.3/server';
const templateId = '01000000-0000-4000-8000-000020070100';
const serverId = '00379b3f-ad4d-4b3c-ab0a-4ed9df646cbd';
const diskId = '018f4039-1fd0-4cae-9f60-ea297a8480c3';
const unownedDiskId = '018f4039-1fd0-4cae-9f60-ea297a8480c4';
const owner = 'mcbp-' + 'a'.repeat(64);
const managed = { key: 'managed-by', value: 'monovps' };

const { outputFiles: [bundle] } = await build({
  stdin: {
    contents: `
      import worker, { RelayState as State } from './src/index.ts';
      export default worker;
      export class RelayState extends State {
        async runDue(sql, ...bindings) {
          this.ctx.storage.sql.exec(sql, ...bindings);
          await this.alarm();
          // Miniflare asserts on a void RPC result; return a serializable value.
          return 'ok';
        }
        async query(sql, ...bindings) {
          return this.ctx.storage.sql.exec(sql, ...bindings).toArray();
        }
        async rewind(leaseId) {
          const key = 'teardown:' + leaseId;
          const state = await this.ctx.storage.get(key);
          state.waitingSince = Date.now() - 120_000;
          await this.ctx.storage.put(key, state);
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

function labelsFor(leaseId) {
  return { label: [managed, { key: 'mcbp-owner', value: owner }, { key: 'mcbp-lease', value: leaseId }] };
}

function createBody(leaseId, overrides = {}) {
  const title = 'mcbp-lease-' + leaseId.slice(1);
  return {
    zone: 'uk-lon1',
    plan: 'STARTER-1xCPU-1GB',
    title,
    hostname: title,
    labels: labelsFor(leaseId),
    simple_backup: 'no',
    firewall: 'on',
    metadata: 'yes',
    remote_access_enabled: 'no',
    password_delivery: 'none',
    login_user: {
      username: 'root',
      create_password: 'no',
      ssh_keys: { ssh_key: ['ssh-ed25519 ' + 'A'.repeat(32)] },
    },
    networking: {
      interfaces: {
        interface: [
          { type: 'public', ip_addresses: { ip_address: [{ family: 'IPv4' }] } },
          { type: 'public', ip_addresses: { ip_address: [{ family: 'IPv6' }] } },
        ],
      },
    },
    storage_devices: {
      storage_device: [
        {
          action: 'clone',
          storage: templateId,
          size: 10,
          tier: 'standard',
          title,
          labels: [{ key: 'mcbp-lease', value: leaseId }],
        },
      ],
    },
    ...overrides,
  };
}

function leaseBody(suffix = 'a', overrides = {}) {
  const leaseId = 'l' + suffix.repeat(31);
  return {
    leaseId,
    // One request id per lease suffix: a repeated id is an idempotent replay, not a create.
    requestId: 'r' + suffix.repeat(62),
    keyLineage: 'lineage',
    ttlSeconds: 900,
    reserve: { currency: 'USD', hourlyMicros: 12_000, reservedMicros: 12_000, maxMicros: 50_000 },
    create: createBody(leaseId, overrides),
  };
}

function serverRow(leaseId, rows = []) {
  const labels = labelsFor(leaseId);
  return {
    uuid: serverId,
    zone: 'uk-lon1',
    title: 'mcbp-lease-' + leaseId.slice(1),
    hostname: 'mcbp-lease-' + leaseId.slice(1),
    plan: 'STARTER-1xCPU-1GB',
    state: 'started',
    labels,
    ip_addresses: {
      ip_address: [
        { access: 'public', address: '203.0.113.10', family: 'IPv4', part_of_plan: 'yes' },
        { access: 'public', address: '2001:db8::1', family: 'IPv6' },
      ],
    },
    storage_devices: {
      storage_device: rows.map((storage) => ({
        storage,
        type: 'disk',
        address: 'virtio:0',
        part_of_plan: 'yes',
        labels: labels.label,
      })),
    },
    simple_backup: 'no',
    firewall: 'on',
  };
}

function storageRow(id, labels, servers = [serverId]) {
  return {
    uuid: id,
    title: 'mcbp-' + id.slice(0, 8),
    type: 'normal',
    access: 'private',
    state: 'online',
    size: 10,
    labels,
    servers: { server: servers },
    backups: { backup: [] },
    backup_rule: {},
    encrypted: 'no',
    part_of_plan: 'yes',
  };
}

async function fixture(t, options = {}) {
  const key = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify']);
  const raw = await crypto.subtle.exportKey('raw', key.publicKey);
  const keyId = await sha256(raw);
  const persistence = options.persist ? await mkdtemp(join(tmpdir(), 'byok-initech-')) : undefined;
  const calls = [];
  const state = {
    server: null,
    storages: new Map(),
    inventory: null,
    keepStarted: false,
    stopConflict: false,
    ghostAbsence: false,
    createStatus: 201,
    serverDeleteStatus: 204,
    // The template the provider answers for `templateId`; a test may replace it with a
    // private, offline or different-id row to exercise the image deny path.
    template: null,
  };
  let worker;
  let control;

  const template = {
    uuid: templateId,
    title: 'Debian GNU/Linux 12 (Bookworm)',
    type: 'template',
    access: 'public',
    state: 'online',
    template_type: 'cloud-init',
    license: 0,
    size: 10,
    labels: [],
  };

  async function start() {
    worker = new Miniflare({
      modules: true,
      script: bundle.text,
      compatibilityDate: '2026-03-13',
      durableObjects: { RELAY_STATE: { className: 'RelayState', useSQLite: true } },
      durableObjectsPersist: persistence,
      bindings: {
        PROVIDER: 'initech',
        CLOUD_API_ORIGIN: relayPacks.initech.endpoint.origin,
        RELAY_PACK: packJson('initech', (pack) => {
          if (options.pageLimit) pack.lease.pagination.limit = Number(options.pageLimit);
          if (options.waitTimeout) {
            const wait = pack.teardown.steps[2].waitFor;
            wait.timeoutSeconds = Number(options.waitTimeout);
            wait.intervalSeconds = Number(options.waitInterval ?? 1);
          }
        }),
        ALLOWED_PLANS: 'STARTER-1xCPU-1GB',
        ALLOWED_REGIONS: 'uk-lon1',
        MAX_SERVERS: String(options.maxServers ?? 2),
        // This suite exercises native collections and templates, which lease-only denies.
        LEASE_ONLY: 'false',
        REQUIRED_LABEL: 'managed-by=monovps',
        SENTINEL_ID: '91',
        CLOUD_API_TOKEN: 'provider-fixture',
        MONOVPS_PUBLIC_KEY: Buffer.from(raw).toString('base64'),
        MONOVPS_CONNECTION_ID: connectionId,
      },
      outboundService: async (request) => {
        const url = new URL(request.url);
        assert.equal(url.origin, 'https://api.initech.invalid');
        assert.equal(request.headers.get('authorization'), 'Bearer provider-fixture');
        assert.equal(request.headers.has('x-monovps-signature'), false);
        calls.push(request.method + ' ' + url.pathname + url.search);
        const path = url.pathname;
        if (path === '/1.3/storage/' + templateId && request.method === 'GET')
          return Response.json({ storage: state.template ?? template });
        if (path === '/1.3/storage/template' && request.method === 'GET')
          return Response.json({ storages: { storage: [template] } });
        if (path.startsWith('/1.3/storage/')) {
          const id = path.slice('/1.3/storage/'.length);
          if (request.method === 'GET')
            return state.storages.has(id)
              ? Response.json({ storage: state.storages.get(id) })
              : Response.json({ error: { error_code: 'STORAGE_NOT_FOUND' } }, { status: 404 });
          if (request.method === 'DELETE') {
            state.storages.delete(id);
            return new Response(null, { status: 200 });
          }
        }
        if (path === serverPath && request.method === 'POST') {
          const body = await request.json();
          assert.ok(body.server);
          if (state.createStatus !== 201) return new Response(null, { status: state.createStatus });
          const disk = body.server.storage_devices.storage_device[0];
          state.storages.set(diskId, storageRow(diskId, disk.labels ?? []));
          state.server = serverRow(body.server.labels.label.find((l) => l.key === 'mcbp-lease').value, [diskId]);
          state.server = { ...state.server, ...body.server, uuid: serverId, state: 'started' };
          state.server.storage_devices = {
            storage_device: [
              {
                storage: diskId,
                type: 'disk',
                address: 'virtio:0',
                part_of_plan: 'yes',
                labels: disk.labels ?? [],
              },
            ],
          };
          return Response.json({ server: state.server }, { status: 201 });
        }
        if (path === serverPath && request.method === 'GET') {
          const offset = Number(url.searchParams.get('offset') ?? 0);
          const limit = Number(url.searchParams.get('limit') ?? 100);
          const rows = state.inventory ?? (state.server ? [state.server] : []);
          return Response.json({ servers: { server: rows.slice(offset, offset + limit) } });
        }
        if (path === serverPath + '/' + serverId) {
          if (request.method === 'GET')
            return state.server || state.ghostAbsence
              ? Response.json({ server: state.server ?? serverRow('x'.repeat(31), []) })
              : Response.json({ error: { error_code: 'SERVER_NOT_FOUND' } }, { status: 404 });
          if (request.method === 'DELETE') {
            state.server = null;
            return new Response(null, { status: state.serverDeleteStatus });
          }
        }
        if (path === serverPath + '/' + serverId + '/stop' && request.method === 'POST') {
          if (!state.server) return new Response(null, { status: 404 });
          if (state.stopConflict && state.server.state === 'stopped')
            return new Response(null, { status: 400 });
          if (!state.keepStarted) state.server.state = 'stopped';
          return Response.json({ server: state.server });
        }
        return new Response(null, { status: 404 });
      },
    });
    const namespace = await worker.getDurableObjectNamespace('RELAY_STATE');
    control = namespace.getByName('relay');
  }

  await start();
  t.after(async () => {
    await worker.dispose();
    if (persistence) await rm(persistence, { recursive: true, force: true });
  });

  return {
    calls,
    state,
    get control() {
      return control;
    },
    async restart() {
      await worker.dispose();
      await start();
    },
    async send(method, path, data, options = {}) {
      const body = data && JSON.stringify(data);
      const info = await (
        await worker.dispatchFetch(
          new URL('/v1/info?nonce=' + crypto.randomUUID().replaceAll('-', ''), origin).href,
        )
      ).json();
      const nonce = options.nonce ?? crypto.randomUUID().replaceAll('-', '');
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
        await crypto.subtle.sign('Ed25519', key.privateKey, encoder.encode(message)),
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
      return { status: response.status, data: await response.json() };
    },
  };
}

async function lease(worker, input) {
  const response = await worker.send('GET', routes + '/' + input.leaseId);
  assert.equal(response.status, 200);
  return response.data.lease;
}

async function expire(worker, input) {
  await worker.control.runDue(
    'UPDATE leases SET expiresAt = ?, nextAttemptAt = 0 WHERE leaseId = ?',
    Date.now() - 1,
    input.leaseId,
  );
}

async function due(worker, input) {
  await worker.control.runDue(
    'UPDATE leases SET nextAttemptAt = 0 WHERE leaseId = ?',
    input.leaseId,
  );
}

test('serves the storage template catalog instead of an image point read', async (t) => {
  const worker = await fixture(t);
  const response = await worker.send('GET', '/1.3/storage/template');
  assert.equal(response.status, 200);
  assert.equal(response.data.storages.storage[0].uuid, templateId);
  assert.ok(worker.calls.includes('GET /1.3/storage/template'));
});

test('does not advertise native volume management', async (t) => {
  const worker = await fixture(t);
  for (const [method, path] of [
    ['GET', '/1.3/storage'],
    ['POST', '/1.3/storage'],
    ['POST', '/1.3/storage/' + diskId + '/actions/attach'],
    ['DELETE', '/1.3/storage/' + diskId + '/actions/detach'],
  ])
    assert.equal((await worker.send(method, path, method === 'POST' ? {} : undefined)).status, 403);
});

test('walks a multi-page marker-filtered server list', async (t) => {
  const worker = await fixture(t, { pageLimit: 2 });
  worker.state.inventory = [
    { uuid: '00000000-0000-4000-8000-000000000001', zone: 'uk-lon1', title: 'other', labels: { label: [] } },
    { uuid: '00000000-0000-4000-8000-000000000002', zone: 'uk-lon1', title: 'other', labels: { label: [] } },
    {
      uuid: serverId,
      zone: 'uk-lon1',
      title: 'mcbp-lease',
      labels: { label: [managed, { key: 'mcbp-owner', value: owner }] },
    },
    { uuid: '00000000-0000-4000-8000-000000000003', zone: 'uk-lon1', title: 'other', labels: { label: [] } },
    { uuid: '00000000-0000-4000-8000-000000000004', zone: 'uk-lon1', title: 'other', labels: { label: [] } },
  ];
  const response = await worker.send('GET', serverPath);
  assert.equal(response.status, 200);
  assert.equal(response.data.servers.length, 1);
  assert.equal(response.data.servers[0].uuid, serverId);
  assert.equal(
    worker.calls.filter((call) => call.startsWith('GET ' + serverPath + '?')).length,
    3,
  );
});

test('creates a lease through the nested Initech server envelope', async (t) => {
  const worker = await fixture(t);
  const input = leaseBody();
  const missingOwner = leaseBody('b', {
    labels: { label: [{ key: 'managed-by', value: 'monovps' }, { key: 'mcbp-owner', value: owner }] },
  });
  assert.deepEqual(await worker.send('POST', routes, missingOwner), {
    status: 403,
    data: { error: 'create_guardrails' },
  });
  const response = await worker.send('POST', routes, input);
  assert.equal(response.status, 201);
  assert.equal(response.data.lease.state, 'active');
  assert.equal(response.data.lease.serverId, serverId);
  assert.equal(worker.state.server.hostname, input.create.hostname);
  assert.ok(worker.calls.includes('POST ' + serverPath));
  assert.deepEqual(await worker.control.query('SELECT name, id FROM servers'), [
    { name: input.create.hostname, id: serverId },
  ]);
});

test('a template image is cloned only when it is the requested public template', async (t) => {
  const worker = await fixture(t);
  // The clone names `templateId`; the provider's answer for that id must carry that id and
  // pass every declared check (type, access, state, template_type). A row missing any one,
  // or answering with a different id, refuses the lease before a server is created.
  const good = {
    uuid: templateId,
    title: 'Debian GNU/Linux 12 (Bookworm)',
    type: 'template',
    access: 'public',
    state: 'online',
    template_type: 'cloud-init',
    license: 0,
    size: 10,
    labels: [],
  };
  // Lease ids are `l` + 31 lowercase hex characters, so each case repeats its own digit.
  const cases = [
    ['private template', '1', { access: 'private' }],
    ['stopped template', '2', { state: 'stopped' }],
    ['wrong template type', '3', { template_type: 'iso' }],
    ['wrong storage type', '4', { type: 'normal' }],
    ['different image id', '5', { uuid: '02000000-0000-4000-8000-00002007010f' }],
  ];
  for (const [name, digit, override] of cases) {
    worker.state.template = { ...good, ...override };
    // A distinct request id per case: the same one would be an idempotent replay, not a
    // fresh create that reaches the image check.
    const response = await worker.send('POST', routes, leaseBody(digit));
    assert.equal(response.status, 403, name + ': ' + JSON.stringify(response.data));
    assert.equal(response.data.error, 'create_guardrails', name);
  }
  assert.equal(
    worker.calls.filter((call) => call === 'POST ' + serverPath).length,
    0,
    'a refused clone never reaches the provider create',
  );
  // The good template still passes, proving the refusals came from the row, not the pack.
  worker.state.template = good;
  const allowed = await worker.send('POST', routes, leaseBody('f'));
  assert.equal(allowed.status, 201, JSON.stringify(allowed.data));
  assert.equal(allowed.data.lease.state, 'active');
});

test('runs stop, wait, server delete, owned disk delete, and absence', async (t) => {
  const worker = await fixture(t);
  const input = leaseBody();
  assert.equal((await worker.send('POST', routes, input)).status, 201);
  await expire(worker, input);
  const deleted = await lease(worker, input);
  assert.equal(deleted.state, 'deleted');
  assert.ok(deleted.absenceConfirmedAt > 0);
  assert.equal(deleted.lastError, null);
  assert.equal(worker.state.server, null);
  assert.equal(worker.state.storages.has(diskId), false);
  const calls = worker.calls.slice(worker.calls.indexOf('GET ' + serverPath + '/' + serverId));
  assert.equal(calls[0], 'GET ' + serverPath + '/' + serverId);
  assert.ok(calls.includes('POST ' + serverPath + '/' + serverId + '/stop'));
  assert.ok(calls.includes('DELETE ' + serverPath + '/' + serverId + '?storages=0'));
  assert.ok(calls.includes('GET /1.3/storage/' + diskId));
  assert.ok(calls.includes('DELETE /1.3/storage/' + diskId + '?backups=keep'));
  assert.equal(calls.includes('DELETE ' + serverPath + '/' + serverId + '?storages=1'), false);
});

test('skips captured storage without the lease label', async (t) => {
  const worker = await fixture(t);
  const input = leaseBody();
  assert.equal((await worker.send('POST', routes, input)).status, 201);
  worker.state.storages.set(
    unownedDiskId,
    storageRow(unownedDiskId, [{ key: 'managed-by', value: 'monovps' }]),
  );
  worker.state.server.storage_devices.storage_device.push({
    storage: unownedDiskId,
    type: 'disk',
    address: 'virtio:1',
    part_of_plan: 'no',
    labels: [{ key: 'managed-by', value: 'monovps' }],
  });
  await expire(worker, input);
  const deleted = await lease(worker, input);
  assert.equal(deleted.state, 'deleted');
  assert.equal(deleted.lastError, 'teardown_unowned_items');
  assert.equal(worker.state.storages.has(diskId), false);
  assert.equal(worker.state.storages.has(unownedDiskId), true);
  assert.equal(worker.calls.includes('DELETE /1.3/storage/' + unownedDiskId + '?backups=keep'), false);
});

test('resumes a waiting recipe after an alarm restart', async (t) => {
  const worker = await fixture(t, { persist: true, waitTimeout: 60, waitInterval: 1 });
  const input = leaseBody();
  assert.equal((await worker.send('POST', routes, input)).status, 201);
  worker.state.keepStarted = true;
  await expire(worker, input);
  const waiting = await lease(worker, input);
  assert.equal(waiting.state, 'deleting');
  assert.equal(waiting.lastError, null);
  assert.equal(waiting.absenceConfirmedAt, null);
  assert.equal(
    worker.calls.filter((call) => call === 'POST ' + serverPath + '/' + serverId + '/stop').length,
    1,
  );

  await worker.restart();
  worker.state.keepStarted = false;
  if (worker.state.server) worker.state.server.state = 'stopped';
  await due(worker, input);
  const deleted = await lease(worker, input);
  assert.equal(deleted.state, 'deleted');
  assert.equal(
    worker.calls.filter((call) => call === 'POST ' + serverPath + '/' + serverId + '/stop').length,
    1,
  );
  assert.equal(worker.state.storages.has(diskId), false);
});

test('treats an already stopped server as a successful stop', async (t) => {
  const worker = await fixture(t);
  const input = leaseBody();
  assert.equal((await worker.send('POST', routes, input)).status, 201);
  worker.state.server.state = 'stopped';
  worker.state.stopConflict = true;
  await expire(worker, input);
  const deleted = await lease(worker, input);
  assert.equal(deleted.state, 'deleted');
  assert.ok(deleted.absenceConfirmedAt > 0);
  assert.equal(worker.state.server, null);
  assert.ok(worker.calls.includes('POST ' + serverPath + '/' + serverId + '/stop'));
});

test('a wait timeout retries instead of marking the lease deleted', async (t) => {
  const worker = await fixture(t, { waitTimeout: 1, waitInterval: 1 });
  const input = leaseBody();
  assert.equal((await worker.send('POST', routes, input)).status, 201);
  worker.state.keepStarted = true;
  await expire(worker, input);
  assert.equal((await lease(worker, input)).state, 'deleting');
  await worker.control.rewind(input.leaseId);
  await due(worker, input);
  const timedOut = await lease(worker, input);
  assert.equal(timedOut.state, 'deleting');
  assert.equal(timedOut.lastError, 'teardown_wait_timeout');
  assert.equal(timedOut.absenceConfirmedAt, null);
  assert.ok(timedOut.nextAttemptAt > Date.now());

  worker.state.keepStarted = false;
  worker.state.server.state = 'stopped';
  await due(worker, input);
  assert.equal((await lease(worker, input)).state, 'deleted');
});

test('does not mark deleted when the absence proof still sees the server', async (t) => {
  const worker = await fixture(t);
  const input = leaseBody();
  assert.equal((await worker.send('POST', routes, input)).status, 201);
  worker.state.ghostAbsence = true;
  await expire(worker, input);
  const pending = await lease(worker, input);
  assert.equal(pending.state, 'deleting');
  assert.equal(pending.lastError, 'provider_delete_pending');
  assert.equal(pending.absenceConfirmedAt, null);
});
