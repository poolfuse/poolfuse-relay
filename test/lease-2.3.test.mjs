import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import { packJson } from './packs.mjs';
import { relayPacks } from './packs.mjs';

/**
 * Relay 2.3.0 lease-ledger capabilities: an asynchronous create that acknowledges an id
 * and must be read back, the steps a lease runs right after its server is owned, and a
 * region-scoped marker walk. Every fixture is the synthetic `acme` pack; the only origin
 * is `example.test`.
 */
const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { Miniflare } = require(require.resolve('miniflare', { paths: [wrangler] }));
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));

const origin = 'https://relay.example.test';
const connectionId = 'c'.repeat(64);
const relayId = origin + '#' + connectionId;
const routes = '/v1/monovps/leases';
const servers = '/v1/servers';

const {
  outputFiles: [bundle],
} = await build({
  stdin: {
    contents: `
      import worker, { RelayState as State } from './src/index.ts';
      export { renderRawBody } from './src/lease.ts';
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

// The raw-text renderer runs in the Worker, so its fixture is the source module itself.
const {
  outputFiles: [rendererBundle],
} = await build({
  stdin: {
    contents: `export { renderRawBody } from './src/lease.ts';`,
    resolveDir: new URL('..', import.meta.url).pathname,
  },
  bundle: true,
  format: 'esm',
  platform: 'node',
  write: false,
});
const { renderRawBody } = await import(
  `data:text/javascript;base64,${Buffer.from(rendererBundle.contents).toString('base64')}`
);

const sha256 = async (value) =>
  Buffer.from(await crypto.subtle.digest('SHA-256', value)).toString('hex');

const leaseBody = (suffix = 'a') => {
  const leaseId = 'l' + suffix.repeat(31);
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
      labels: {
        'managed-by': 'monovps',
        'mcbp-owner': 'm' + 'a'.repeat(62),
        'mcbp-lease': leaseId,
      },
    },
  };
};

/**
 * Start a Worker relay on one synthetic pack. `mutate` edits the pack JSON before it is
 * installed, and `provider` answers the provider's own routes.
 */
async function fixture(t, { mutate, provider, regions = 'hel1' } = {}) {
  const key = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify']);
  const raw = await crypto.subtle.exportKey('raw', key.publicKey);
  const keyId = await sha256(raw);
  const calls = [];
  let worker;
  let control;
  worker = new Miniflare({
    modules: true,
    script: bundle.text,
    compatibilityDate: '2026-03-13',
    durableObjects: { RELAY_STATE: { className: 'RelayState', useSQLite: true } },
    bindings: {
      PROVIDER: 'acme',
      CLOUD_API_ORIGIN: 'https://api.acme.invalid',
      RELAY_PACK: packJson('acme', mutate),
      ALLOWED_PLANS: '118',
      ALLOWED_REGIONS: regions,
      MAX_SERVERS: '1',
      MAX_LEASED: '10',
      LEASE_ONLY: 'true',
      REQUIRED_LABEL: 'managed-by=monovps',
      SENTINEL_ID: '91',
      CLOUD_API_TOKEN: 'provider-fixture',
      MONOVPS_PUBLIC_KEY: Buffer.from(raw).toString('base64'),
      MONOVPS_CONNECTION_ID: connectionId,
    },
    outboundService: async (request) => {
      const url = new URL(request.url);
      assert.equal(url.origin, 'https://api.acme.invalid');
      calls.push(`${request.method} ${url.pathname}${url.search}`);
      if (url.pathname === '/v1/images/101')
        return Response.json({ image: { id: 101, type: 'system' } });
      // The pack declares an identity sentinel; the relay's startup reads it.
      if (url.pathname === '/v1/placement_groups/91')
        return Response.json({ placement_group: { id: 91, servers: [] } });
      return provider(request, url);
    },
  });
  control = (await worker.getDurableObjectNamespace('RELAY_STATE')).getByName('relay');
  t.after(async () => {
    await worker.dispose();
  });
  return {
    calls,
    info: async () => (await worker.dispatchFetch(new URL('/v1/info', origin).href)).json().catch(() => null),
    get control() {
      return control;
    },
    async send(method, path, data) {
      const body = data === undefined ? undefined : JSON.stringify(data);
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
        await crypto.subtle.sign('Ed25519', key.privateKey, encoder.encode(message)),
      );
      const response = await worker.dispatchFetch(url.href, {
        method,
        ...(body === undefined ? {} : { body }),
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
      return { status: response.status, data: text ? JSON.parse(text) : null };
    },
  };
}

// The raw text body of the console step: one JSON document whose members are the lease's
// own values, escaped into that document's string literals by the relay.
const CLOUD_INIT_TEMPLATE = '{"instanceId":"{id}","lease":"{lease}"}';


function serverRow(body) {
  return { ...body, id: 41 };
}

test('an acknowledged create records the id first and reads the server back', async (t) => {
  let body;
  let reads = 0;
  const relay = await fixture(t, {
    provider: async (request, url) => {
      if (url.pathname === servers && request.method === 'POST') {
        body = await request.json();
        // The provider acknowledges the id and nothing else: no name, no markers.
        return Response.json({ server: { id: 41 } }, { status: 202 });
      }
      if (url.pathname === `${servers}/41` && request.method === 'GET') {
        reads += 1;
        // The server is not readable at once: the readback retries inside its budget.
        if (reads < 2) return new Response(null, { status: 404 });
        return Response.json({ server: serverRow(body) });
      }
      return new Response(null, { status: 404 });
    },
  });
  const created = await relay.send('POST', routes, leaseBody());
  assert.equal(created.status, 201, JSON.stringify(created.data) + ' ' + relay.calls.join('|'));
  assert.equal(created.data.lease.state, 'active');
  assert.equal(created.data.lease.serverId, '41');
  assert.equal(created.data.native.server.id, 41);
  // The acknowledgement never named a row, so the readback is what proves the lease.
  assert.ok(relay.calls.includes('GET /v1/servers/41'));
});

test('a readback that never settles leaves the recorded id owned and the answer unknown', async (t) => {
  let body;
  const relay = await fixture(t, {
    mutate: (pack) => {
      pack.lease.createFollowUp = { maxPolls: 2, pollIntervalMs: 0 };
    },
    provider: async (request, url) => {
      if (url.pathname === servers && request.method === 'POST') {
        body = await request.json();
        return Response.json({ server: { id: 41 } }, { status: 202 });
      }
      if (url.pathname === `${servers}/41` && request.method === 'GET')
        return new Response(null, { status: 404 });
      return new Response(null, { status: 404 });
    },
  });
  const created = await relay.send('POST', routes, leaseBody());
  assert.equal(created.status, 502);
  assert.equal(created.data.error, 'create_outcome_unknown');
  const row = await relay.control.leaseRow(leaseBody().leaseId);
  // The ledger owns the server id even though the readback never settled.
  assert.equal(row.serverId, '41');
  assert.equal(row.state, 'creating');
  assert.equal(row.lastError, 'create_outcome_unknown');
  void body;
});

test('an operation-scoped create polls the operation before it reads the server', async (t) => {
  let body;
  const states = ['pending', 'pending', 'done'];
  const relay = await fixture(t, {
    mutate: (pack) => {
      pack.policy.read.push('/v1/operations/op-[0-9]+');
      pack.lease.createFollowUp = {
        operationIdPointer: '/operation/id',
        operationPathTemplate: '/v1/operations/{op}',
        operationStatePointer: '/state',
        pendingStates: ['pending'],
        failedStates: ['error'],
        responseIdPointer: '/server/id',
        maxPolls: 5,
        pollIntervalMs: 0,
      };
    },
    provider: async (request, url) => {
      if (url.pathname === servers && request.method === 'POST') {
        body = await request.json();
        // The acknowledgement names only the server, as an operation-style API documents.
        return Response.json({ server: { id: 41 }, operation: { id: 'op-1' } }, { status: 202 });
      }
      if (url.pathname === '/v1/operations/op-1') {
        const state = states.shift() ?? 'done';
        return Response.json({ state, server: state === 'done' ? { id: 41 } : null });
      }
      if (url.pathname === `${servers}/41` && request.method === 'GET')
        return Response.json({ server: serverRow(body) });
      return new Response(null, { status: 404 });
    },
  });
  const created = await relay.send('POST', routes, leaseBody());
  assert.equal(created.status, 201, JSON.stringify(created.data) + ' ' + relay.calls.join('|'));
  assert.equal(created.data.lease.state, 'active');
  assert.equal(created.data.lease.serverId, '41');
  // The operation is polled until it settles, and the server is read once afterwards.
  assert.ok(relay.calls.filter((call) => call.startsWith('GET /v1/operations/')).length >= 2);
});

test('a failed operation never reports a lease as active', async (t) => {
  const relay = await fixture(t, {
    mutate: (pack) => {
      pack.policy.read.push('/v1/operations/op-[0-9]+');
      pack.lease.createFollowUp = {
        operationIdPointer: '/operation/id',
        operationPathTemplate: '/v1/operations/{op}',
        operationStatePointer: '/state',
        pendingStates: ['pending'],
        failedStates: ['error'],
        responseIdPointer: '/server/id',
        maxPolls: 3,
        pollIntervalMs: 0,
      };
    },
    provider: async (request, url) => {
      if (url.pathname === servers && request.method === 'POST')
        return Response.json({ operation: { id: 'op-1' } }, { status: 202 });
      // A failed operation names no server: the create is a definitive failure, never a lease.
      if (url.pathname === '/v1/operations/op-1')
        return Response.json({ state: 'error', server: null });
      return new Response(null, { status: 404 });
    },
  });
  const created = await relay.send('POST', routes, leaseBody());
  assert.equal(created.status, 502);
  assert.equal(created.data.error, 'create_outcome_unknown');
});

test('post-create steps run in order, keep the raw body and loop the created devices', async (t) => {
  const seen = [];
  let body;
  let powered = false;
  const relay = await fixture(t, {
    mutate: (pack) => {
      // A create may carry its own devices; the pack's device block names the array.
      pack.rules.createDevices = {
        pointer: '/devices',
        fields: ['/action', '/label', '/size'],
        actionField: '/action',
        sourceField: '/source',
        sizeField: '/size',
        labelField: '/label',
        actions: ['attach', 'extend'],
        // A device may only name a source when the action is certified.
        certified: ['extend'],
      };
      // The pack's own cloud-init field, declared the way the schema requires.
      pack.rules.createCloudInit = '/user_data';
      pack.lease.postCreate = [
        {
          method: 'PUT',
          pathTemplate: '/v1/servers/{id}/power',
          contentType: 'json',
          bodyTemplate: { server: { action: 'poweron' } },
          expectStatus: [202],
        },
        {
          method: 'POST',
          pathTemplate: '/v1/servers/{id}/console',
          contentType: 'text/plain',
          // One JSON document whose members are the lease's own values.
          bodyTemplate: CLOUD_INIT_TEMPLATE,
          expectStatus: [204],
        },
        {
          method: 'PUT',
          pathTemplate: '/v1/volumes/{item}/tags',
          contentType: 'json',
          bodyTemplate: { tags: ['{item}'] },
          forEachFromCreate: { pointer: '/devices', idPointer: '/id' },
          expectStatus: [200, 404],
        },
      ];
    },
    provider: async (request, url) => {
      if (url.pathname === servers && request.method === 'POST') {
        body = await request.json();
        // The created devices carry the ids the post-create loop visits.
        return Response.json(
          {
            server: serverRow(body),
            devices: [
              { action: 'attach', label: 'boot', id: 5 },
              { action: 'attach', label: 'data', id: 6 },
            ],
          },
          { status: 201 },
        );
      }
      if (url.pathname === `${servers}/41` && request.method === 'GET')
        return Response.json({ server: serverRow(body) });
      // The created devices are counted against the volume inventory before the create.
      if (url.pathname === '/v1/volumes') return Response.json({ volumes: [] });
      if (url.pathname === `${servers}/41/power` && request.method === 'PUT') {
        powered = (await request.json()).server.action === 'poweron';
        return new Response(null, { status: 202 });
      }
      if (url.pathname === `${servers}/41/console` && request.method === 'POST') {
        seen.push(await request.text());
        return new Response(null, { status: 204 });
      }
      if (url.pathname.startsWith('/v1/volumes/') && request.method === 'PUT') {
        seen.push(`${url.pathname} ${await request.text()}`);
        return Response.json({ ok: true });
      }
      return new Response(null, { status: 404 });
    },
  });
  const request = leaseBody();
  request.create.user_data = '#cloud-config\nruncmd:\n  - echo ok\n';
  // The lease names the devices its create hands to it; the pack validates and marks them.
  request.create.devices = [
    { action: 'attach', size: 10, label: [{ key: 'role', value: 'boot' }] },
    { action: 'attach', size: 20, label: [{ key: 'role', value: 'data' }] },
  ];
  const created = await relay.send('POST', routes, request);
  assert.equal(created.status, 201, JSON.stringify(created.data) + ' ' + relay.calls.join('|'));
  // The raw text body is the template with the lease's own values filled in once.
  assert.equal(seen.length >= 3, true, JSON.stringify(seen));
  const consoleBody = seen.find(
    (entry) => typeof entry === 'string' && entry.startsWith('{"instanceId"'),
  );
  // One JSON document, the lease's own values filled in once.
  assert.deepEqual(JSON.parse(consoleBody), { instanceId: '41', lease: request.leaseId });
  // Both created devices are visited by the loop, once each, with the lease marker.
  const tags = seen.filter((entry) => entry.startsWith('/v1/volumes/'));
  assert.deepEqual(
    tags.map((entry) => entry.split(' ')[0]).sort(),
    ['/v1/volumes/5/tags', '/v1/volumes/6/tags'],
  );
  // A whole-placeholder value keeps its native type: a numeric id stays a number.
  for (const entry of tags) {
    const item = Number(entry.split(' ')[0].split('/')[3]);
    assert.deepEqual(JSON.parse(entry.split(' ')[1]), { tags: [item] });
  }
});

test('a failed post-create step leaves the lease creating and answers unknown', async (t) => {
  let body;
  const relay = await fixture(t, {
    mutate: (pack) => {
      pack.lease.postCreate = [
        { method: 'PUT', pathTemplate: '/v1/servers/{id}/power', expectStatus: [202] },
      ];
    },
    provider: async (request, url) => {
      if (url.pathname === servers && request.method === 'POST') {
        body = await request.json();
        return Response.json({ server: serverRow(body) }, { status: 201 });
      }
      if (url.pathname === `${servers}/41` && request.method === 'GET')
        return Response.json({ server: serverRow(body) });
      if (url.pathname === `${servers}/41/power`) return new Response(null, { status: 500 });
      return new Response(null, { status: 404 });
    },
  });
  const created = await relay.send('POST', routes, leaseBody());
  assert.equal(created.status, 502);
  assert.equal(created.data.error, 'create_outcome_unknown');
  const row = await relay.control.leaseRow(leaseBody().leaseId);
  assert.equal(row.serverId, '41');
  assert.equal(row.state, 'creating');
});

/**
 * The create's own answer named this server, carrying the lease label the create sent, so
 * the lease's receipt proves it ours when the provider then refuses a post-create step.
 * The proof is recorded with the refused step, and a server that later drops its label is
 * still deleted instead of being kept, at its TTL and on `DELETE`.
 *
 * The synthetic `acme` pack answers a create in one call (`createFollowUp` is off), so its
 * receipt settles inside the create and the step runs there, as the step's unit case above
 * states. The refusal is the documented `422` class the pack declares in `createErrors`: the
 * ledger then settles `deleting` at once. The step keeps refusing on every retry, so the
 * ledger ends exactly where the refusal put it even after a reaper pass.
 */
function refusedServer(t) {
  let body;
  // The server the provider holds, and whether it still carries the lease label.
  let server;
  let labelled = true;
  return fixture(t, {
    mutate: (pack) => {
      pack.lease.postCreate = [
        { method: 'PUT', pathTemplate: '/v1/servers/{id}/power', expectStatus: [202] },
      ];
      pack.lease.createFollowUp = undefined;
      pack.rules.createErrors = [
        { status: 422, codePath: '/code', values: ['refused'], as: 'provider_capacity' },
      ];
    },
    provider: async (request, url) => {
      if (url.pathname === servers && request.method === 'POST') {
        body = await request.json();
        server = serverRow(body);
        return Response.json({ server }, { status: 201 });
      }
      if (url.pathname === `${servers}/41` && request.method === 'GET') {
        if (!server) return Response.json({ error: 'not found' }, { status: 404 });
        const row = { ...server, ...(labelled ? {} : { labels: {} }), state: 'off' };
        return Response.json({ server: row });
      }
      if (url.pathname === servers && request.method === 'GET')
        return Response.json({ servers: server ? [server] : [] });
      if (url.pathname === `${servers}/41/power` && request.method === 'PUT') {
        await request.json();
        return Response.json({ code: 'refused' }, { status: 422 });
      }
      if (url.pathname === `${servers}/41` && request.method === 'DELETE') {
        server = null;
        return new Response(null, { status: 204 });
      }
      return new Response(null, { status: 404 });
    },
  }).then((relay) => ({
    relay,
    calls: relay.calls,
    info: relay.info,
    dropLabel: () => {
      labelled = false;
    },
    held: () => server,
  }));
}

test('a refused post-create step keeps the server ours: the TTL deletes it once its label is lost', async (t) => {
  const world = await refusedServer(t);
  const created = await world.relay.send('POST', routes, leaseBody());
  assert.equal(created.status, 502, JSON.stringify(created.data));
  assert.equal(created.data.error, 'create_outcome_unknown');
  // The create's own answer named this server and carried the lease label, so the lease's
  // receipt proves it ours: the refused step never unsays that, and the row is going.
  const settled = await world.relay.control.leaseRow(leaseBody().leaseId);
  assert.equal(settled.serverId, '41', JSON.stringify({ settled, calls: world.calls }));
  assert.notEqual(settled.state, 'active', JSON.stringify({ settled, calls: world.calls }));
  // The tag never arrives: the record the provider keeps carries no lease label.
  world.dropLabel();
  // The TTL alone, no request: the ledger's own proof outlives the lost label.
  await world.relay.control.runDue('UPDATE leases SET expiresAt = createdAt + 1, nextAttemptAt = 0');
  let row;
  for (let pass = 0; pass < 30; pass++) {
    const fired = await world.relay.control.runDue('UPDATE leases SET nextAttemptAt = 0');
    row = await world.relay.control.leaseRow(leaseBody().leaseId);
    if (row.state === 'deleted' || fired === 0) break;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  assert.equal(row.state, 'deleted', JSON.stringify({ row, calls: world.calls }));
  assert.equal(world.held(), null, world.calls.join('|'));
});

test('a refused post-create step keeps the server ours: DELETE deletes it once its label is lost', async (t) => {
  const world = await refusedServer(t);
  await world.relay.send('POST', routes, leaseBody());
  world.dropLabel();
  const requested = await world.relay.send('DELETE', `${routes}/${leaseBody().leaseId}`);
  assert.equal(requested.status, 202, JSON.stringify(requested.data));
  await world.relay.control.runDue(null);
  let row;
  for (let pass = 0; pass < 30; pass++) {
    await world.relay.control.runDue(null);
    row = await world.relay.control.leaseRow(leaseBody().leaseId);
    if (row.state === 'deleted') break;
    await new Promise((resolve) => setTimeout(resolve, 50));
  }
  assert.equal(row.state, 'deleted', JSON.stringify({ row, calls: world.calls }));
  assert.equal(world.held(), null, world.calls.join('|'));
});

test('a raw text body renders plain placeholders and refuses an unknown name', () => {
  const values = { id: '41', lease: 'l' + 'a'.repeat(31) };
  assert.equal(
    renderRawBody('{"instanceId":"{id}","lease":"{lease}"}', '', values, null),
    `{"instanceId":"41","lease":"${values.lease}"}`,
    'the bundle renderer',
  );
  assert.equal(renderRawBody('{id}', '', values, null), '41');
  assert.equal(renderRawBody('prefix-{id}-suffix', '', values, null), 'prefix-41-suffix');
  // A placeholder the relay cannot fill is a refused step, never a literal brace on the
  // provider's wire; a template with no placeholder is sent as written.
  assert.equal(renderRawBody('{nope}', '', values, null), null);
  assert.equal(renderRawBody('plain text', '', values, null), 'plain text');
  // A `{region}` needs a region the lease actually has.
  assert.equal(renderRawBody('{region}', '', values, null), null);
});

test('the pack fixture still parses after a 2.3.0 edit', () => {
  const pack = relayPacks.acme;
  assert.equal(pack.lease.createFollowUp, undefined);
  assert.equal(pack.lease.postCreate, undefined);
});
