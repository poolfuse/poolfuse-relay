import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import { packBindings } from './packs.mjs';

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
const unownedDiskId = '018f4039-1fd0-4cae-9f60-ea297a8480c4';
const owner = 'mcbp-' + 'a'.repeat(64);
const managed = { key: 'managed-by', value: 'monovps' };

const {
  outputFiles: [bundle],
} = await build({
  stdin: {
    contents: `import worker, { RelayState as State } from './src/index.ts';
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
      }`,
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
  return {
    label: [managed, { key: 'mcbp-owner', value: owner }, { key: 'mcbp-lease', value: leaseId }],
  };
}

function cloneDevice(leaseId, overrides = {}) {
  const title = 'mcbp-lease-' + leaseId.slice(1);
  return {
    action: 'clone',
    storage: templateId,
    size: 10,
    tier: 'standard',
    title,
    labels: [{ key: 'mcbp-lease', value: leaseId }],
    ...overrides,
  };
}

function leaseBody(suffix = 'a', overrides = {}) {
  const leaseId = 'l' + suffix.repeat(31);
  const title = 'mcbp-lease-' + leaseId.slice(1);
  return {
    leaseId,
    requestId: 'r' + 'b'.repeat(62),
    keyLineage: 'lineage',
    ttlSeconds: 900,
    reserve: { currency: 'USD', hourlyMicros: 12_000, reservedMicros: 12_000, maxMicros: 50_000 },
    create: {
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
      storage_devices: { storage_device: [cloneDevice(leaseId)] },
      ...overrides,
    },
  };
}

function serverRow(leaseId, disks) {
  return {
    uuid: serverId,
    zone: 'uk-lon1',
    title: 'mcbp-lease-' + leaseId.slice(1),
    hostname: 'mcbp-lease-' + leaseId.slice(1),
    plan: 'STARTER-1xCPU-1GB',
    state: 'started',
    labels: labelsFor(leaseId),
    ip_addresses: {
      ip_address: [
        { access: 'public', address: '203.0.113.10', family: 'IPv4', part_of_plan: 'yes' },
        { access: 'public', address: '2001:db8::1', family: 'IPv6' },
      ],
    },
    storage_devices: {
      storage_device: disks.map((disk, index) => ({
        storage: disk.id,
        type: 'disk',
        address: 'virtio:' + index,
        part_of_plan: index === 0 ? 'yes' : 'no',
        labels: disk.labels,
      })),
    },
    simple_backup: 'no',
    firewall: 'on',
  };
}

function storageRow(id, labels) {
  return {
    uuid: id,
    title: 'mcbp-' + id.slice(0, 8),
    type: 'normal',
    access: 'private',
    state: 'online',
    size: 10,
    labels,
    servers: { server: [serverId] },
    backups: { backup: [] },
    backup_rule: {},
    encrypted: 'no',
    part_of_plan: 'no',
  };
}

async function fixture(t) {
  const key = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify']);
  const raw = await crypto.subtle.exportKey('raw', key.publicKey);
  const keyId = await sha256(raw);
  const calls = [];
  const state = { server: null, storages: new Map(), nextDisk: 0 };
  let worker;

  const diskId = () =>
    '018f4039-1fd0-4cae-9f60-' + String(++state.nextDisk).padStart(12, '0');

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

  worker = new Miniflare({
    modules: true,
    script: bundle.text,
    compatibilityDate: '2026-03-13',
    durableObjects: { RELAY_STATE: { className: 'RelayState', useSQLite: true } },
    bindings: {
      PROVIDER: 'initech',
      ...packBindings('initech'),
      ALLOWED_PLANS: 'STARTER-1xCPU-1GB',
      ALLOWED_REGIONS: 'uk-lon1',
      MAX_SERVERS: '2',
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
      calls.push(request.method + ' ' + url.pathname + url.search);
      const path = url.pathname;
      if (path === '/1.3/storage/' + templateId && request.method === 'GET')
        return Response.json({ storage: template });
      // The local volume cap counts the relay's labelled storage before a create.
      if (path === '/1.3/storage' && request.method === 'GET') {
        const offset = Number(url.searchParams.get('offset') ?? 0);
        const limit = Number(url.searchParams.get('limit') ?? 100);
        const rows = [...state.storages.values()];
        return Response.json({
          storages: { storage: offset >= rows.length ? [] : rows.slice(offset, offset + limit) },
        });
      }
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
        const leaseId = body.server.labels.label.find((label) => label.key === 'mcbp-lease').value;
        const disks = body.server.storage_devices.storage_device.map((device) => {
          const id = diskId();
          const labels = device.labels ?? [];
          state.storages.set(id, storageRow(id, labels));
          return { id, labels };
        });
        state.server = serverRow(leaseId, disks);
        state.server = { ...state.server, ...body.server, uuid: serverId, state: 'started' };
        state.server.storage_devices = {
          storage_device: disks.map((disk, index) => ({
            storage: disk.id,
            type: 'disk',
            address: 'virtio:' + index,
            part_of_plan: index === 0 ? 'yes' : 'no',
            labels: disk.labels,
          })),
        };
        return Response.json({ server: state.server }, { status: 201 });
      }
      if (path === serverPath && request.method === 'GET') {
        const offset = Number(url.searchParams.get('offset') ?? 0);
        const limit = Number(url.searchParams.get('limit') ?? 100);
        const rows = state.server ? [state.server] : [];
        return Response.json({ servers: { server: rows.slice(offset, offset + limit) } });
      }
      if (path === serverPath + '/' + serverId) {
        if (request.method === 'GET')
          return state.server
            ? Response.json({ server: state.server })
            : new Response(null, { status: 404 });
        if (request.method === 'DELETE') {
          state.server = null;
          return new Response(null, { status: 204 });
        }
      }
      if (path === serverPath + '/' + serverId + '/stop' && request.method === 'POST') {
        if (!state.server) return new Response(null, { status: 404 });
        state.server.state = 'stopped';
        return Response.json({ server: state.server });
      }
      return new Response(null, { status: 404 });
    },
  });
  const namespace = await worker.getDurableObjectNamespace('RELAY_STATE');
  const control = namespace.getByName('relay');
  t.after(async () => worker.dispose());

  return {
    calls,
    state,
    get control() {
      return control;
    },
    async send(method, path, data) {
      const info = await (
        await worker.dispatchFetch(
          new URL('/v1/info?nonce=' + crypto.randomUUID().replaceAll('-', ''), origin).href,
        )
      ).json();
      const body = data && JSON.stringify(data);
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

test('rejects a second device that attaches existing account storage', async (t) => {
  const worker = await fixture(t);
  const input = leaseBody('a', {
    storage_devices: {
      storage_device: [
        cloneDevice('l' + 'a'.repeat(31)),
        { action: 'attach', storage: unownedDiskId },
      ],
    },
  });
  assert.deepEqual(await worker.send('POST', routes, input), {
    status: 403,
    data: { error: 'create_guardrails' },
  });
  assert.equal(worker.calls.includes('POST ' + serverPath), false);
});

test('requires backups to be explicitly off for every create', async (t) => {
  const worker = await fixture(t);
  const omitted = leaseBody();
  delete omitted.create.simple_backup;
  assert.deepEqual(await worker.send('POST', routes, omitted), {
    status: 403,
    data: { error: 'create_guardrails' },
  });
  const enabled = leaseBody('b', { simple_backup: 'yes' });
  assert.deepEqual(await worker.send('POST', routes, enabled), {
    status: 403,
    data: { error: 'create_guardrails' },
  });
  assert.equal(worker.calls.includes('POST ' + serverPath), false);
});

test('marks every created disk and teardown deletes only the marked ones', async (t) => {
  const worker = await fixture(t);
  const leaseId = 'l' + 'a'.repeat(31);
  const input = leaseBody('a', {
    storage_devices: {
      storage_device: [
        cloneDevice(leaseId),
        { action: 'create', size: 10, tier: 'standard', title: 'data', labels: [] },
      ],
    },
  });
  assert.equal((await worker.send('POST', routes, input)).status, 201);
  const created = [...worker.state.storages.values()];
  assert.equal(created.length, 2);
  for (const storage of created) {
    assert.equal(
      storage.labels.filter((label) => label.key === 'mcbp-lease' && label.value === leaseId)
        .length,
      1,
    );
  }
  // A disk the lease cannot prove it created survives teardown.
  worker.state.storages.set(
    unownedDiskId,
    storageRow(unownedDiskId, [{ key: 'managed-by', value: 'monovps' }]),
  );
  worker.state.server.storage_devices.storage_device.push({
    storage: unownedDiskId,
    type: 'disk',
    address: 'virtio:2',
    part_of_plan: 'no',
    labels: [{ key: 'managed-by', value: 'monovps' }],
  });
  await expire(worker, input);
  const deleted = await lease(worker, input);
  assert.equal(deleted.state, 'deleted');
  assert.equal(deleted.lastError, 'teardown_unowned_items');
  assert.equal(worker.state.server, null);
  assert.equal(worker.state.storages.has(unownedDiskId), true);
  assert.equal(
    [...worker.state.storages.keys()].some((id) => id !== unownedDiskId),
    false,
  );
  assert.equal(worker.calls.includes('DELETE /1.3/storage/' + unownedDiskId + '?backups=keep'), false);
});

