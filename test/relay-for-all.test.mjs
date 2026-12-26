// Tests for the 4 declarative Relay FOR ALL extensions and the 30-day Max TTL:
//   1. pollCreateTask (async create task polling + query + error classification)
//   2. Expanded marker.in: 'name' (mcbp-<ownerDigest12>-<leaseId> + co-named boot disks)
//   3. absence: 'terminated_state' | 'absent_from_list' | 'typed_exception' + JSON-RPC X-Amz-Target
//   4. postDeletePurge (runtime-extracted IDs + lease-scoped trash/disk purge + closure)
//   5. 30-day Max TTL (2,592,000 seconds)
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import { relayPacks } from './packs.mjs';

const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));
const { Miniflare } = require(require.resolve('miniflare', { paths: [wrangler] }));

const {
  outputFiles: [bundle],
} = await build({
  stdin: {
    contents: `
      export { policyPackSchema, billableClosureGaps } from './src/packs/schema.ts';
      export { maxLeaseTtlSeconds, leaseTtlBounds } from './src/protocol.ts';
      export {
        extractLeaseIdFromName,
        matchesLeaseName,
        coNamedDiskMatchesLease,
        leaseServerName,
      } from './src/policy.ts';
      export { hasLeaseMarker, leaseMarkerValue } from './src/lease.ts';
      export {
        runTeardown,
        initialTeardownState,
        ownsMarker,
        matchesTypedCode,
      } from './src/teardown.ts';
      export { sigv4Headers } from './src/auth.ts';
    `,
    resolveDir: new URL('..', import.meta.url).pathname,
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

const {
  outputFiles: [workerBundle],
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
        async leaseRow(leaseId) {
          return this.ctx.storage.sql
            .exec('SELECT * FROM leases WHERE leaseId = ?', leaseId)
            .toArray()[0];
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

const leaseId = 'l' + 'a'.repeat(31);
const ownerDigest12 = '0123456789ab';
const ownerLeaseName = `mcbp-${ownerDigest12}-${leaseId}`;
const ownerLeaseNoLName = `mcbp-${ownerDigest12}-${leaseId.slice(1)}`;
const legacyLeaseName = `mcbp-lease-${leaseId.slice(1)}`;
const connectionId = 'c'.repeat(64);
const relayOrigin = 'https://relay.example.test';
const relayId = `${relayOrigin}#${connectionId}`;
const sha256 = async (value) =>
  Buffer.from(await crypto.subtle.digest('SHA-256', value)).toString('hex');

function basePack() {
  return structuredClone(relayPacks.acme);
}

async function deployWorker(t, pack, outboundService, extraEnv = {}) {
  const key = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify']);
  const raw = await crypto.subtle.exportKey('raw', key.publicKey);
  const keyId = await sha256(raw);
  const worker = new Miniflare({
    modules: true,
    script: workerBundle.text,
    compatibilityDate: '2026-03-13',
    durableObjects: { RELAY_STATE: { className: 'RelayState', useSQLite: true } },
    bindings: {
      PROVIDER: pack.id,
      CLOUD_API_ORIGIN: pack.endpoint.origin,
      RELAY_PACK: JSON.stringify(pack),
      ALLOWED_PLANS: '118',
      ALLOWED_REGIONS: 'hel1',
      MAX_LEASED: '5',
      CREATES_PER_HOUR: '30',
      REQUIRED_LABEL: 'managed-by=monovps',
      SENTINEL_ID: '91',
      CLOUD_API_TOKEN: 'provider-fixture',
      MONOVPS_PUBLIC_KEY: Buffer.from(raw).toString('base64'),
      MONOVPS_CONNECTION_ID: connectionId,
      ...extraEnv,
    },
    outboundService,
  });
  t.after(async () => {
    await worker.dispose();
  });

  async function info() {
    const res = await worker.dispatchFetch(
      new URL('/v1/info?nonce=' + crypto.randomUUID().replaceAll('-', ''), relayOrigin).href,
    );
    return { status: res.status, headers: res.headers, data: await res.json() };
  }

  async function send(method, path, data) {
    const body = data ? JSON.stringify(data) : '';
    const current = await info();
    assert.equal(current.status, 200, JSON.stringify(current.data));
    const nonce = crypto.randomUUID().replaceAll('-', '');
    const timestamp = String(Date.now());
    const url = new URL(path, relayOrigin);
    const enc = new TextEncoder();
    const msg = JSON.stringify([
      'monovps-relay-request-v1',
      method,
      url.pathname,
      url.search.slice(1),
      await sha256(enc.encode(body)),
      timestamp,
      nonce,
      relayId,
      keyId,
      current.data.policyHash,
    ]);
    const sig = Buffer.from(await crypto.subtle.sign('Ed25519', key.privateKey, enc.encode(msg)));
    const res = await worker.dispatchFetch(url.href, {
      method,
      ...(body ? { body } : {}),
      headers: {
        'x-monovps-key-id': keyId,
        'x-monovps-timestamp': timestamp,
        'x-monovps-nonce': nonce,
        'x-monovps-relay-id': relayId,
        'x-monovps-signature': sig.toString('base64'),
        'x-monovps-policy-hash': current.data.policyHash,
      },
    });
    const text = await res.text();
    return { status: res.status, data: text ? JSON.parse(text) : null };
  }

  return { worker, info, send };
}

/* -------------------------------------------------------------------------- */
/* 1. 30-day Max TTL                                                          */
/* -------------------------------------------------------------------------- */

test('30-day Max TTL is enforced across protocol, templates and info header', async (t) => {
  assert.equal(relay.maxLeaseTtlSeconds, 2_592_000);
  assert.equal(relay.leaseTtlBounds({}).max, 2_592_000);
  assert.equal(relay.leaseTtlBounds({ LEASE_MAX_TTL_SECONDS: '9999999' }).max, 2_592_000);
  assert.equal(relay.leaseTtlBounds({ LEASE_MAX_TTL_SECONDS: '86400' }).max, 86_400);

  const toml = await readFile(new URL('../wrangler.toml.template', import.meta.url), 'utf8');
  assert.match(toml, /LEASE_MAX_TTL_SECONDS\s*=\s*"2592000"/);
  const jsonc = await readFile(new URL('../wrangler.jsonc', import.meta.url), 'utf8');
  assert.match(jsonc, /"LEASE_MAX_TTL_SECONDS":\s*"2592000"/);

  const deployed = await deployWorker(t, basePack(), async () => new Response(null, { status: 404 }));
  const info = await deployed.info();
  assert.equal(info.status, 200);
  assert.equal(info.headers.get('x-monovps-lease-max-ttl-seconds'), '2592000');
  assert.equal(info.headers.get('x-monovps-lease-extend-seconds'), '2592000');
});

/* -------------------------------------------------------------------------- */
/* 2. pollCreateTask                                                          */
/* -------------------------------------------------------------------------- */

test('pollCreateTask schema validates required states and accepts query + exact readback', () => {
  const pack = basePack();
  pack.lease.pollCreateTask = {
    taskIdPointer: '/task/id',
    taskPathTemplate: '/v1/tasks/task',
    taskQuery: { 'task[id]': '{op}', region: '{region}' },
    taskStatePointer: '/task/status',
    pendingStates: ['queued', 'running'],
    completedStates: ['completed'],
    failedStates: ['failed'],
    resultIdPointer: '/task/results/0',
    resultErrorPointer: '/task/error',
    resultErrorCodePointer: '/task/error/code',
    exactPathTemplate: '/v1/servers/{id}',
    exactQuery: { region: '{region}' },
    maxPolls: 5,
    pollIntervalMs: 0,
  };
  assert.doesNotThrow(() => relay.policyPackSchema.parse(pack));

  const bad = basePack();
  bad.lease.pollCreateTask = {
    taskIdPointer: '/task/id',
    taskPathTemplate: '/v1/tasks/{op}',
    taskStatePointer: '/task/status',
    resultIdPointer: '/server_id',
  };
  assert.throws(() => relay.policyPackSchema.parse(bad));
});

test('pollCreateTask polls async task ID end-to-end and activates created server', async (t) => {
  const pack = basePack();
  pack.policy.read = [...pack.policy.read, '/v1/tasks/[A-Za-z0-9_-]+'];
  pack.lease.pollCreateTask = {
    taskIdPointer: '/task/id',
    taskPathTemplate: '/v1/tasks/{op}',
    taskStatePointer: '/task/status',
    pendingStates: ['running'],
    completedStates: ['completed'],
    failedStates: ['failed'],
    resultIdPointer: '/task/created_server_id',
    maxPolls: 4,
    pollIntervalMs: 0,
  };
  let taskPolls = 0;
  let storedServer = null;
  const calls = [];
  const deployed = await deployWorker(t, pack, async (request) => {
    const url = new URL(request.url);
    calls.push(`${request.method} ${url.pathname}`);
    if (url.pathname === '/v1/images/101')
      return Response.json({ image: { id: 101, type: 'system', status: 'available' } });
    if (url.pathname === '/v1/servers' && request.method === 'POST') {
      storedServer = { ...(await request.json()), id: 42, status: 'running' };
      return Response.json({ task: { id: 'task-99', status: 'running' } }, { status: 202 });
    }
    if (url.pathname === '/v1/tasks/task-99') {
      taskPolls += 1;
      if (taskPolls === 1) return Response.json({ task: { id: 'task-99', status: 'running' } });
      return Response.json({
        task: { id: 'task-99', status: 'completed', created_server_id: 42 },
      });
    }
    if (url.pathname === '/v1/servers/42' && request.method === 'GET') {
      return storedServer
        ? Response.json({ server: storedServer })
        : new Response(null, { status: 404 });
    }
    return new Response(null, { status: 404 });
  });

  const created = await deployed.send('POST', '/v1/monovps/leases', {
    leaseId,
    requestId: 'r' + 'b'.repeat(62),
    keyLineage: 'lineage',
    ttlSeconds: 900,
    reserve: { currency: 'USD', hourlyMicros: 10_000, reservedMicros: 10_000, maxMicros: 50_000 },
    create: {
      name: legacyLeaseName,
      flavor: '118',
      zone: 'hel1',
      image: 101,
      ssh_keys: [12],
      labels: { 'managed-by': 'monovps', 'mcbp-owner': 'm' + 'a'.repeat(62), 'mcbp-lease': leaseId },
    },
  });
  assert.equal(created.status, 201, JSON.stringify(created.data));
  assert.equal(created.data.lease.state, 'active');
  assert.equal(created.data.lease.serverId, '42');
  assert.equal(taskPolls, 2);
  assert.ok(calls.includes('GET /v1/tasks/task-99'));
  assert.ok(calls.includes('GET /v1/servers/42'));
});

test('pollCreateTask classifies failed task refusal and releases server slot', async (t) => {
  const pack = basePack();
  pack.lease.pollCreateTask = {
    taskIdPointer: '/task/id',
    taskPathTemplate: '/v1/tasks/{op}',
    taskStatePointer: '/task/status',
    pendingStates: ['running'],
    failedStates: ['failed'],
    resultIdPointer: '/task/server_id',
    resultErrorPointer: '/task/error',
    resultErrorCodePointer: '/task/error/code',
    maxPolls: 2,
    pollIntervalMs: 0,
  };
  pack.lease.operationErrors = [{ values: ['no_capacity'], as: 'provider_capacity' }];
  const deployed = await deployWorker(t, pack, async (request) => {
    const url = new URL(request.url);
    if (url.pathname === '/v1/images/101')
      return Response.json({ image: { id: 101, type: 'system', status: 'available' } });
    if (url.pathname === '/v1/servers' && request.method === 'POST')
      return Response.json({ task: { id: 'task-fail', status: 'running' } }, { status: 202 });
    if (url.pathname === '/v1/tasks/task-fail')
      return Response.json({
        task: { id: 'task-fail', status: 'failed', error: { code: 'no_capacity' } },
      });
    return new Response(null, { status: 404 });
  });

  const refused = await deployed.send('POST', '/v1/monovps/leases', {
    leaseId,
    requestId: 'r' + 'c'.repeat(62),
    keyLineage: 'lineage',
    ttlSeconds: 900,
    reserve: { currency: 'USD', hourlyMicros: 10_000, reservedMicros: 10_000, maxMicros: 50_000 },
    create: {
      name: legacyLeaseName,
      flavor: '118',
      zone: 'hel1',
      image: 101,
      ssh_keys: [12],
      labels: { 'managed-by': 'monovps', 'mcbp-owner': 'm' + 'a'.repeat(62), 'mcbp-lease': leaseId },
    },
  });
  assert.equal(refused.status, 422, JSON.stringify(refused.data));
  assert.equal(refused.data.error, 'provider_capacity');
});

/* -------------------------------------------------------------------------- */
/* 3. Expanded marker.in: 'name' + co-named boot disks                        */
/* -------------------------------------------------------------------------- */

test('name markers accept mcbp-<ownerDigest12>-<leaseId> and reject prefix collisions', () => {
  const pack = structuredClone(relayPacks.umbrella);
  assert.equal(relay.extractLeaseIdFromName(legacyLeaseName), leaseId);
  assert.equal(relay.extractLeaseIdFromName(ownerLeaseName), leaseId);
  assert.equal(relay.extractLeaseIdFromName(ownerLeaseNoLName), leaseId);
  assert.equal(relay.extractLeaseIdFromName(`${ownerLeaseName}-extra`), null);

  assert.equal(relay.matchesLeaseName(ownerLeaseName, leaseId), true);
  assert.equal(relay.matchesLeaseName(ownerLeaseNoLName, leaseId), true);
  assert.equal(relay.matchesLeaseName(`${ownerLeaseName}-extra`, leaseId), false);
  assert.equal(relay.matchesLeaseName(ownerLeaseName, undefined), true);
  assert.equal(relay.matchesLeaseName('customer-prod-vm', undefined), false);

  assert.equal(relay.hasLeaseMarker(pack, { name: ownerLeaseName }, leaseId), true);
  assert.equal(relay.hasLeaseMarker(pack, { name: ownerLeaseNoLName }, leaseId), true);
  assert.equal(relay.hasLeaseMarker(pack, { name: `${ownerLeaseName}-boot` }, leaseId), false);
  assert.equal(relay.leaseMarkerValue(pack, { name: ownerLeaseName }), leaseId);

  // Co-named boot disks match ONLY when coNamedSuffix: true on item checks.
  assert.equal(relay.coNamedDiskMatchesLease(`${ownerLeaseName}-boot`, leaseId), true);
  assert.equal(relay.coNamedDiskMatchesLease(`${ownerLeaseName}-disk`, leaseId), true);
  assert.equal(relay.coNamedDiskMatchesLease(`${ownerLeaseName}-0`, leaseId), true);
  assert.equal(relay.coNamedDiskMatchesLease(`${legacyLeaseName}-vol-1`, leaseId), true);
  assert.equal(relay.coNamedDiskMatchesLease(`${ownerLeaseName}-other`, leaseId), false);

  assert.equal(
    relay.ownsMarker(
      { name: `${ownerLeaseName}-boot` },
      { pathTemplate: '/v1/disks/{item}', pointer: '/name', kind: 'name', coNamedSuffix: true },
      leaseId,
    ),
    true,
  );
  assert.equal(
    relay.ownsMarker(
      { name: `${ownerLeaseName}-boot` },
      { pathTemplate: '/v1/disks/{item}', pointer: '/name', kind: 'name' },
      leaseId,
    ),
    false,
  );
});

test('name-marker schema accepts owner-digest prefix and co-named volumes opt-in', () => {
  const pack = structuredClone(relayPacks.umbrella);
  pack.rules.ownershipNamePrefix = 'mcbp-[a-f0-9]{12}-l';
  pack.rules.markerIn = 'name';
  pack.rules.coNamedVolumes = true;
  pack.runtime.volumes = true;
  pack.runtime.resources = [
    ...pack.runtime.resources,
    {
      kind: 'volumes',
      route: '/v1/volumes',
      collection: '/volumes',
      response: '/volumes',
      rowId: '/id',
      operations: ['list', 'read'],
    },
  ];
  assert.doesNotThrow(() => relay.policyPackSchema.parse(pack));

  const rejected = structuredClone(pack);
  delete rejected.rules.coNamedVolumes;
  assert.throws(() => relay.policyPackSchema.parse(rejected));
});

/* -------------------------------------------------------------------------- */
/* 4. absence variants + JSON-RPC X-Amz-Target + SigV4 header signing         */
/* -------------------------------------------------------------------------- */

test('terminated_state absence proves terminal 200 or 404 and rejects live states', async () => {
  const pack = basePack();
  pack.teardown.absence = {
    kind: 'terminated_state',
    pathTemplate: '/v1/servers/{id}',
    pointer: '/server/state',
    values: ['terminated'],
  };
  assert.doesNotThrow(() => relay.policyPackSchema.parse(pack));

  const makeIo = (stateValue, status = 200) => ({
    async request(method, path) {
      if (method === 'GET' && path === '/v1/servers/41') {
        if (stateValue === 'GONE') return new Response(null, { status: 404 });
        return Response.json(
          {
            server: {
              id: 41,
              state: stateValue,
              labels: { 'mcbp-lease': leaseId },
            },
          },
          { status },
        );
      }
      if (method === 'DELETE' && path === '/v1/servers/41') return new Response(null, { status: 204 });
      return new Response(null, { status: 404 });
    },
    findMarked: async () => null,
    noteMarked: () => {},
    ownsDependency: () => false,
    recordDependency: () => {},
  });

  // First GET is ownership check, second GET is absence check.
  let reads = 0;
  const termIo = {
    ...makeIo('terminated'),
    async request(method, path) {
      if (method === 'GET') {
        reads += 1;
        return Response.json({
          server: {
            id: 41,
            state: reads === 1 ? 'running' : 'terminated',
            labels: { 'mcbp-lease': leaseId },
          },
        });
      }
      return new Response(null, { status: 204 });
    },
  };
  assert.deepEqual(
    await relay.runTeardown(pack, leaseId, '41', relay.initialTeardownState(), async () => {}, termIo),
    { retryAfterMs: null },
  );

  // Live state fails closed.
  await assert.rejects(
    relay.runTeardown(pack, leaseId, '41', relay.initialTeardownState(), async () => {}, makeIo('stopping')),
    /provider_delete_pending/,
  );

  // 404 also accepted when accept404 is omitted/true.
  reads = 0;
  const goneIo = {
    ...makeIo('GONE'),
    async request(method) {
      if (method === 'GET') {
        reads += 1;
        if (reads === 1)
          return Response.json({ server: { id: 41, labels: { 'mcbp-lease': leaseId } } });
        return new Response(null, { status: 404 });
      }
      return new Response(null, { status: 204 });
    },
  };
  assert.deepEqual(
    await relay.runTeardown(pack, leaseId, '41', relay.initialTeardownState(), async () => {}, goneIo),
    { retryAfterMs: null },
  );
});

test('absent_from_list absence checks collection and fails closed on present/empty/malformed', async () => {
  const pack = basePack();
  pack.teardown.absence = {
    kind: 'absent_from_list',
    pathTemplate: '/v1/servers',
    collectionPointer: '/servers',
    idPointer: '/id',
    requireNonEmptyList: true,
  };
  assert.doesNotThrow(() => relay.policyPackSchema.parse(pack));

  const runWithList = async (listBody) => {
    const io = {
      async request(method, path) {
        if (method === 'GET' && path === '/v1/servers/41')
          return Response.json({ server: { id: 41, labels: { 'mcbp-lease': leaseId } } });
        if (method === 'DELETE' && path === '/v1/servers/41') return new Response(null, { status: 204 });
        if (method === 'GET' && path === '/v1/servers') return Response.json(listBody);
        return new Response(null, { status: 404 });
      },
      findMarked: async () => null,
      noteMarked: () => {},
      ownsDependency: () => false,
      recordDependency: () => {},
    };
    return relay.runTeardown(pack, leaseId, '41', relay.initialTeardownState(), async () => {}, io);
  };

  // Absent from non-empty list passes.
  assert.deepEqual(await runWithList({ servers: [{ id: 99 }] }), { retryAfterMs: null });
  // Still present fails closed.
  await assert.rejects(runWithList({ servers: [{ id: 41 }, { id: 99 }] }), /provider_delete_pending/);
  // Empty list with requireNonEmptyList fails closed.
  await assert.rejects(runWithList({ servers: [] }), /provider_delete_pending/);
  // Malformed body fails closed.
  await assert.rejects(runWithList({ servers: 'oops' }), /provider_response/);
});

test('typed_exception absence matches JSON-RPC X-Amz-Target NotFoundException and rejects others', async () => {
  assert.equal(relay.matchesTypedCode('NotFoundException', ['NotFoundException']), true);
  assert.equal(
    relay.matchesTypedCode('com.acme.rpc#NotFoundException', ['NotFoundException']),
    true,
  );
  assert.equal(relay.matchesTypedCode('AccessDeniedException', ['NotFoundException']), false);

  const pack = basePack();
  pack.jsonRpc = {
    path: '/',
    targetHeader: 'x-amz-target',
    targetPrefix: 'AcmeRpc_20260101.',
    contentType: 'application/x-amz-json-1.1',
    operations: {
      DeleteInstance: { action: 'DeleteInstance', idField: 'instanceName' },
      GetInstance: { action: 'GetInstance', idField: 'instanceName' },
    },
    errors: { codePointer: '/__type', notFound: ['NotFoundException'] },
  };
  pack.teardown.absence = {
    kind: 'typed_exception',
    pathTemplate: '/',
    method: 'POST',
    action: 'GetInstance',
    body: { instanceName: '{id}' },
    statuses: [400, 404],
    codePointer: '/__type',
    codes: ['NotFoundException'],
  };
  assert.doesNotThrow(() => relay.policyPackSchema.parse(pack));

  const seenActions = [];
  const makeIo = (absenceStatus, absenceBody) => ({
    async request(method, path, _q, body, action) {
      if (action) seenActions.push({ method, path, body, action });
      if (method === 'GET' && path === '/v1/servers/41')
        return Response.json({ server: { id: 41, labels: { 'mcbp-lease': leaseId } } });
      if (method === 'DELETE' && path === '/v1/servers/41') return new Response(null, { status: 204 });
      if (action === 'GetInstance') return Response.json(absenceBody, { status: absenceStatus });
      return new Response(null, { status: 404 });
    },
    findMarked: async () => null,
    noteMarked: () => {},
    ownsDependency: () => false,
    recordDependency: () => {},
  });

  assert.deepEqual(
    await relay.runTeardown(
      pack,
      leaseId,
      '41',
      relay.initialTeardownState(),
      async () => {},
      makeIo(400, { __type: 'NotFoundException' }),
    ),
    { retryAfterMs: null },
  );
  assert.deepEqual(seenActions, [
    { method: 'POST', path: '/', body: { instanceName: '41' }, action: 'GetInstance' },
  ]);

  await assert.rejects(
    relay.runTeardown(
      pack,
      leaseId,
      '41',
      relay.initialTeardownState(),
      async () => {},
      makeIo(400, { __type: 'AccessDeniedException' }),
    ),
    /provider_unauthorized|provider_unavailable/,
  );
});

test('sigv4Headers includes extra x-amz-target header in canonical signature', async () => {
  const headers = await relay.sigv4Headers(
    {
      kind: 'sigv4',
      algorithm: 'AWS4-HMAC-SHA256',
      scope: { region: 'us-east-1', service: 'acmerpc' },
      timestamp: { header: 'x-amz-date', format: 'amz' },
      accessKeyId: 'AK',
      secretAccessKey: 'SK',
      sessionToken: null,
      contentSha256Header: false,
      signedHeaders: ['content-type', 'host', 'x-amz-date', 'x-amz-target'],
      canonicalPath: '/',
    },
    {
      method: 'POST',
      url: new URL('https://api.acme.invalid/'),
      body: '{"instanceName":"vm-1"}',
      contentType: 'application/x-amz-json-1.1',
      headers: { 'x-amz-target': 'AcmeRpc_20260101.GetInstance' },
    },
    {
      get: async (name) => (name === 'AK' ? 'AKIAEXAMPLE' : 'SECRETEXAMPLE'),
    },
    Date.UTC(2026, 11, 26, 10, 0, 0),
  );
  assert.equal(headers['x-amz-target'], 'AcmeRpc_20260101.GetInstance');
  assert.match(headers.authorization, /SignedHeaders=content-type;host;x-amz-date;x-amz-target/);

  // Changing x-amz-target must change the computed Signature.
  const other = await relay.sigv4Headers(
    {
      kind: 'sigv4',
      algorithm: 'AWS4-HMAC-SHA256',
      scope: { region: 'us-east-1', service: 'acmerpc' },
      timestamp: { header: 'x-amz-date', format: 'amz' },
      accessKeyId: 'AK',
      secretAccessKey: 'SK',
      sessionToken: null,
      contentSha256Header: false,
      signedHeaders: ['content-type', 'host', 'x-amz-date', 'x-amz-target'],
      canonicalPath: '/',
    },
    {
      method: 'POST',
      url: new URL('https://api.acme.invalid/'),
      body: '{"instanceName":"vm-1"}',
      contentType: 'application/x-amz-json-1.1',
      headers: { 'x-amz-target': 'AcmeRpc_20260101.DeleteInstance' },
    },
    {
      get: async (name) => (name === 'AK' ? 'AKIAEXAMPLE' : 'SECRETEXAMPLE'),
    },
    Date.UTC(2026, 11, 26, 10, 0, 0),
  );
  assert.notEqual(headers.authorization, other.authorization);
});

/* -------------------------------------------------------------------------- */
/* 5. postDeletePurge                                                         */
/* -------------------------------------------------------------------------- */

test('postDeletePurge injects runtime IDs, purges only matching trash entries, and closes billable gap', async () => {
  const pack = basePack();
  pack.teardown.steps = [
    { method: 'GET', pathTemplate: '/v1/servers/{id}', expectStatus: [200, 404] },
    { method: 'DELETE', pathTemplate: '/v1/servers/{id}', expectStatus: [200, 204, 404] },
  ];
  pack.teardown.postDeletePurge = [
    {
      kind: 'volumes',
      method: 'DELETE',
      pathTemplate: '/v1/volumes/{item}',
      params: [
        { name: 'volume_ids', fromStep: 0, pointer: '/server/os_volume_id', asArray: true },
        { name: 'delete_permanently', value: true },
      ],
      forEachFrom: {
        fromStep: 0,
        collectionPointer: '/server/volume_ids',
        idPointer: null,
      },
      expectStatus: [200, 204, 404],
      verifyAbsence: { pathTemplate: '/v1/volumes/{item}', expectStatus: 404 },
    },
    {
      kind: 'trash_objects',
      method: 'DELETE',
      pathTemplate: '/v1/trash/{item}',
      forEachFrom: {
        listPathTemplate: '/v1/trash',
        collectionPointer: '/trash_objects',
        matchField: '/object_id',
        matchEquals: 'serverId',
        idPointer: '/id',
      },
      expectStatus: [200, 204, 404],
    },
  ];
  assert.doesNotThrow(() => relay.policyPackSchema.parse(pack));

  // Unscoped list purge must be rejected at parse time.
  const unscoped = structuredClone(pack);
  unscoped.teardown.postDeletePurge = [
    {
      kind: 'trash_objects',
      method: 'DELETE',
      pathTemplate: '/v1/trash/{item}',
      forEachFrom: {
        listPathTemplate: '/v1/trash',
        collectionPointer: '/trash_objects',
        idPointer: '/id',
      },
      expectStatus: [200],
    },
  ];
  assert.throws(() => relay.policyPackSchema.parse(unscoped));

  // Closure check treats postDeletePurge kinds as covered.
  assert.deepEqual(
    relay.billableClosureGaps(
      {
        resources: [
          { kind: 'volumes', route: '/v1/volumes' },
          { kind: 'trash_objects', route: '/v1/trash' },
        ],
        dependencies: [
          { kind: 'volumes', requireMarker: false, matches: [] },
          { kind: 'trash_objects', requireMarker: false, matches: [] },
        ],
      },
      pack.teardown,
    ),
    [],
  );

  const calls = [];
  let deleted = false;
  const io = {
    async request(method, path, _q, body) {
      calls.push({ method, path, body });
      if (method === 'GET' && path === '/v1/servers/41') {
        if (deleted) return new Response(null, { status: 404 });
        return Response.json({
          server: {
            id: 41,
            os_volume_id: '701',
            volume_ids: ['701'],
            labels: { 'mcbp-lease': leaseId },
          },
        });
      }
      if (method === 'DELETE' && path === '/v1/servers/41') {
        deleted = true;
        return new Response(null, { status: 204 });
      }
      if (method === 'DELETE' && path === '/v1/volumes/701') return new Response(null, { status: 204 });
      if (method === 'GET' && path === '/v1/volumes/701') return new Response(null, { status: 404 });
      if (method === 'GET' && path === '/v1/trash') {
        return Response.json({
          trash_objects: [
            { id: '9001', object_id: '41' },
            { id: '9002', object_id: '999' }, // foreign object, MUST NOT be purged
          ],
        });
      }
      if (method === 'DELETE' && path === '/v1/trash/9001') return new Response(null, { status: 204 });
      return new Response(null, { status: 404 });
    },
    findMarked: async () => null,
    noteMarked: () => {},
    ownsDependency: () => false,
    recordDependency: () => {},
  };

  const outcome = await relay.runTeardown(
    pack,
    leaseId,
    '41',
    relay.initialTeardownState(),
    async () => {},
    io,
  );
  assert.equal(outcome.retryAfterMs, null);
  assert.ok(
    calls.some(
      (c) =>
        c.method === 'DELETE' &&
        c.path === '/v1/volumes/701' &&
        c.body?.delete_permanently === true &&
        JSON.stringify(c.body?.volume_ids) === JSON.stringify(['701']),
    ),
    JSON.stringify(calls),
  );
  assert.ok(calls.some((c) => c.method === 'DELETE' && c.path === '/v1/trash/9001'));
  assert.equal(
    calls.some((c) => c.method === 'DELETE' && c.path === '/v1/trash/9002'),
    false,
    'foreign trash entry must never be purged',
  );
});

test('RelayCore routes jsonRpc actions with X-Amz-Target and proves typed_exception absence', async (t) => {
  const pack = basePack();
  delete pack.endpoint.authHeader;
  delete pack.endpoint.authPrefix;
  delete pack.endpoint.authStyle;
  pack.endpoint.auth = {
    kind: 'sigv4',
    algorithm: 'AWS4-HMAC-SHA256',
    scope: { region: 'us-east-1', service: 'acmerpc' },
    timestamp: { header: 'x-amz-date', format: 'amz' },
    accessKeyId: 'ACCESS_KEY',
    secretAccessKey: 'SECRET_KEY',
    sessionToken: null,
    contentSha256Header: false,
    signedHeaders: ['content-type', 'host', 'x-amz-date', 'x-amz-target'],
    canonicalPath: '/',
  };
  pack.jsonRpc = {
    path: '/',
    targetHeader: 'x-amz-target',
    targetPrefix: 'AcmeRpc_20260101.',
    contentType: 'application/x-amz-json-1.1',
    operations: {
      GetInstance: { action: 'GetInstance', idField: 'instanceName' },
    },
    errors: { codePointer: '/__type', notFound: ['NotFoundException'] },
  };
  pack.teardown.absence = {
    kind: 'typed_exception',
    pathTemplate: '/',
    method: 'POST',
    action: 'GetInstance',
    body: { instanceName: '{id}' },
    statuses: [400],
    codePointer: '/__type',
    codes: ['NotFoundException'],
  };
  const upstreamCalls = [];
  const deployed = await deployWorker(
    t,
    pack,
    async (request) => {
      const url = new URL(request.url);
      upstreamCalls.push({
        method: request.method,
        pathname: url.pathname,
        target: request.headers.get('x-amz-target'),
        contentType: request.headers.get('content-type'),
        auth: request.headers.get('authorization'),
        body: request.method === 'POST' ? await request.text() : '',
      });
      if (request.headers.get('x-amz-target') === 'AcmeRpc_20260101.GetInstance') {
        return Response.json({ __type: 'NotFoundException' }, { status: 400 });
      }
      return Response.json({ servers: [] });
    },
    {
      CLOUD_API_SECRETS: JSON.stringify({ ACCESS_KEY: 'AKIA', SECRET_KEY: 'SECRET' }),
    },
  );
  const probe = await deployed.send(
    'GET',
    `/v1/monovps/leases/${leaseId}/absence?server=41`,
  );
  assert.equal(probe.status, 200, JSON.stringify(probe.data));
  assert.equal(probe.data.absence.absent, true);
  const rpcCall = upstreamCalls.find(
    (call) => call.target === 'AcmeRpc_20260101.GetInstance',
  );
  assert.ok(rpcCall, JSON.stringify(upstreamCalls));
  assert.equal(rpcCall.method, 'POST');
  assert.equal(rpcCall.pathname, '/');
  assert.equal(rpcCall.contentType, 'application/x-amz-json-1.1');
  assert.equal(rpcCall.body, '{"instanceName":"41"}');
  assert.match(rpcCall.auth ?? '', /SignedHeaders=content-type;host;x-amz-date;x-amz-target/);
});

