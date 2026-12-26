// A provider with no label or tag field at all: the server name is the whole ownership
// marker, the auth header is a custom token header and the list is unpaginated. The
// fixture pack is fictional (`umbrella`); no real provider or host appears here.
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
const servers = '/v1/servers';
const apiOrigin = 'https://api.umbrella.invalid';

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
          try {
            await this.alarm();
          } catch (error) {
            return 'alarm failed: ' + (error && error.message);
          }
          return 'ok';
        }
        async query(sql, ...bindings) {
          return this.ctx.storage.sql.exec(sql, ...bindings).toArray();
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

const createBody = () => {
  const leaseId = 'l' + 'a'.repeat(31);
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
    },
  };
};

const sha256 = async (value) =>
  Buffer.from(await crypto.subtle.digest('SHA-256', value)).toString('hex');

async function fixture(t) {
  const key = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify']);
  const raw = await crypto.subtle.exportKey('raw', key.publicKey);
  const keyId = await sha256(raw);
  const calls = [];
  const native = { server: null, create: null, delete: null, rename: null };
  // A server the customer created by hand: it shares the account, not the relay's prefix.
  const unmanaged = { id: 77, name: 'customer-prod-db', flavor: '118', zone: 'hel1', image: 101 };
  let worker;
  let control;

  worker = new Miniflare({
    modules: true,
    script: bundle.text,
    compatibilityDate: '2026-03-13',
    durableObjects: { RELAY_STATE: { className: 'RelayState', useSQLite: true } },
    bindings: {
      PROVIDER: 'umbrella',
      ...packBindings('umbrella'),
      ALLOWED_PLANS: '118',
      ALLOWED_REGIONS: 'hel1',
      MAX_SERVERS: '1',
      REQUIRED_LABEL: 'managed-by=monovps',
      CLOUD_API_TOKEN: 'provider-fixture',
      MONOVPS_PUBLIC_KEY: Buffer.from(raw).toString('base64'),
      MONOVPS_CONNECTION_ID: connectionId,
      // This pack is exercised for persistent creates; lease-only is the default.
      LEASE_ONLY: 'false',
    },
    outboundService: async (request) => {
      const url = new URL(request.url);
      assert.equal(url.origin, apiOrigin);
      // The pack names the token header and its (empty) prefix; the relay never assumes one.
      assert.equal(request.headers.get('x-open-token'), 'provider-fixture');
      assert.equal(request.headers.has('authorization'), false);
      calls.push(request.method + ' ' + url.pathname + url.search);
      if (url.pathname === '/v1/images/101')
        return Response.json({ image: { id: 101, type: 'system' } });
      if (url.pathname === servers && request.method === 'POST') {
        const body = await request.json();
        if (native.create) return native.create(body);
        native.server = { ...body, id: 41 };
        return Response.json({ server: native.server }, { status: 201 });
      }
      if (url.pathname === servers && request.method === 'GET') {
        // Unpaginated: the pack declares `kind: none`, so no page parameters may appear.
        assert.equal(url.search, '');
        return Response.json({ servers: [unmanaged, ...(native.server ? [native.server] : [])] });
      }
      if (url.pathname === servers + '/77') return Response.json({ server: unmanaged });
      if (url.pathname === servers + '/41' && request.method === 'GET')
        return native.server
          ? Response.json({ server: native.server })
          : new Response(null, { status: 404 });
      if (url.pathname === servers + '/41' && request.method === 'PATCH') {
        if (native.rename) return native.rename(await request.json());
        return new Response(null, { status: 405 });
      }
      if (url.pathname === servers + '/41' && request.method === 'DELETE') {
        if (native.delete) return native.delete();
        native.server = null;
        return new Response(null, { status: 204 });
      }
      return new Response(null, { status: 404 });
    },
  });
  const namespace = await worker.getDurableObjectNamespace('RELAY_STATE');
  control = namespace.getByName('relay');
  t.after(async () => {
    await worker.dispose();
  });

  return {
    calls,
    native,
    get control() {
      return control;
    },
    async lease(leaseId) {
      const response = await this.send('GET', routes + '/' + leaseId);
      return response.data.lease;
    },
    async send(method, path, data, options = {}) {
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
        await crypto.subtle.sign('Ed25519', key.privateKey, encoder.encode(message)),
      );
      const response = await worker.dispatchFetch(url.href, {
        method,
        ...(body ? { body } : {}),
        ...(options.headers ? { headers: options.headers } : {}),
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

test('creates, lists and deletes a lease whose whole marker is the server name', async (t) => {
  const worker = await fixture(t);
  const request = createBody();
  const created = await worker.send('POST', routes, request);
  assert.equal(created.status, 201, JSON.stringify(created.data));
  assert.equal(created.data.lease.state, 'active');
  assert.equal(created.data.lease.serverId, '41');
  assert.equal(worker.native.server.name, request.create.name);

  const listed = await worker.send('GET', routes);
  assert.equal(listed.status, 200);
  assert.deepEqual(
    listed.data.leases.map((row) => row.leaseId),
    [request.leaseId],
  );

  const deleted = await worker.send('DELETE', routes + '/' + request.leaseId);
  assert.equal(deleted.status, 202, JSON.stringify(deleted.data));
  await worker.control.runDue();
  const settled = await worker.lease(request.leaseId);
  assert.equal(settled.state, 'deleted', JSON.stringify(worker.calls));
  assert.ok(settled.absenceConfirmedAt, JSON.stringify(worker.calls));
  assert.equal(worker.native.server, null);
  // The absence proof re-read the unpaginated list without a native selector.
  assert.ok(worker.calls.includes('GET ' + servers));
});

test('refuses a create whose name, plan or region escapes the lease policy', async (t) => {
  const worker = await fixture(t);
  const cases = [
    { name: 'wrong name', mutate: (body) => ({ ...body, create: { ...body.create, name: 'mcbp-persistent' } }) },
    { name: 'plan', mutate: (body) => ({ ...body, create: { ...body.create, flavor: '999' } }) },
    { name: 'region', mutate: (body) => ({ ...body, create: { ...body.create, zone: 'nowhere' } }) },
    { name: 'unknown field', mutate: (body) => ({ ...body, create: { ...body.create, labels: { 'mcbp-lease': body.leaseId } } }) },
  ];
  for (const entry of cases) {
    const request = entry.mutate(createBody());
    const response = await worker.send('POST', routes, request);
    assert.equal(response.status, 403, entry.name);
    assert.equal(response.data.error, 'create_guardrails', entry.name);
  }
  assert.equal(
    worker.calls.filter((call) => call === 'POST ' + servers).length,
    0,
    'a refused create never reaches the provider',
  );
});

test('a lease only claims the server carrying its own name', async (t) => {
  const worker = await fixture(t);
  const request = createBody();
  // The provider answers with a different name: the create is an unknown outcome, and the
  // lease never becomes active on a server it does not own.
  worker.native.create = async (body) => {
    worker.native.server = { ...body, id: 41, name: 'someone-elses-server' };
    return Response.json({ server: worker.native.server }, { status: 201 });
  };
  const created = await worker.send('POST', routes, request);
  assert.equal(created.status, 502);
  assert.equal(created.data.error, 'create_outcome_unknown');
  // The provider acknowledged an id, so the ledger owns it even though the name proved
  // the row is somebody else's: a server it did create is never lost or orphaned.
  assert.equal(
    (await worker.control.leaseRow(request.leaseId)).serverId,
    '41',
    'the admitted id is recorded so the reaper can delete it',
  );
  assert.equal(
    worker.calls.filter((call) => call === 'POST ' + servers).length,
    1,
    'a lease never claims a foreign-named server',
  );
  const row = await worker.lease(request.leaseId);
  assert.equal(row.state, 'creating');
});

test('a proven lease deletes the server it finished on after that server is renamed', async (t) => {
  // A marker is a per-row statement that can change; the lease's own record cannot. A
  // server this lease created and finished on is deleted by the exact id it recorded, and
  // a rename between the create and the delete takes nothing away from that.
  const worker = await fixture(t);
  const request = createBody();
  assert.equal((await worker.send('POST', routes, request)).status, 201);
  worker.native.server = { ...worker.native.server, name: 'renamed-by-hand' };
  await worker.send('DELETE', routes + '/' + request.leaseId);
  await worker.control.runDue();
  const row = await worker.lease(request.leaseId);
  assert.equal(row.state, 'deleted', JSON.stringify(row));
  assert.equal(worker.native.server, null);
  assert.equal(worker.calls.filter((call) => call === 'DELETE ' + servers + '/41').length >= 1, true);
});

test('an unmanaged server on the account is neither deleted nor listed as the relay\'s', async (t) => {
  const worker = await fixture(t);
  // The reviewer's probe: a server the customer created by hand, with no ownership prefix.
  const deleted = await worker.send('DELETE', servers + '/77');
  assert.equal(deleted.status, 403, JSON.stringify(deleted.data));
  assert.equal(deleted.data.error, 'server_label_required');
  assert.equal(
    worker.calls.filter((call) => call === 'DELETE ' + servers + '/77').length,
    0,
    'the unmanaged server is never touched',
  );

  const request = createBody();
  assert.equal((await worker.send('POST', routes, request)).status, 201);
  const inventory = await worker.send('GET', servers);
  assert.equal(inventory.status, 200);
  assert.deepEqual(
    inventory.data.servers.map((row) => row.name),
    [request.create.name],
    'only the relay-created server is part of its inventory',
  );
});

test('a persistent create outside the ownership prefix is refused', async (t) => {
  const worker = await fixture(t);
  const request = {
    name: 'customer-prod-db',
    flavor: '118',
    zone: 'hel1',
    image: 101,
    ssh_keys: [12],
  };
  const created = await worker.send('POST', servers, request);
  assert.equal(created.status, 403, JSON.stringify(created.data));
  assert.equal(created.data.error, 'create_guardrails');
  assert.equal(
    worker.calls.filter((call) => call === 'POST ' + servers).length,
    0,
    'a refused create never reaches the provider',
  );
});

test('a proven lease deletes the server it finished on after its name is extended', async (t) => {
  // Renaming the server to the lease name plus a suffix makes it a differently NAMED
  // server, not a different one: the id the lease recorded from its own create identifies
  // it exactly, and that is what the delete addresses. The exact-comparison invariant of
  // every OTHER read is pinned in name-marker-exact.test.mjs.
  const worker = await fixture(t);
  const request = createBody();
  assert.equal((await worker.send('POST', routes, request)).status, 201);
  worker.native.server = { ...worker.native.server, name: request.create.name + '-extra' };
  await worker.send('DELETE', routes + '/' + request.leaseId);
  await worker.control.runDue();
  const row = await worker.lease(request.leaseId);
  assert.equal(row.state, 'deleted', JSON.stringify(row));
  assert.equal(worker.native.server, null);
  assert.equal(worker.calls.filter((call) => call === 'DELETE ' + servers + '/41').length >= 1, true);
});
