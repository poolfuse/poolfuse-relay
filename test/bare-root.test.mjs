// A provider whose create and read bodies are the resource itself, whose list body is the
// row array, whose order route differs from its collection route and whose SSH key ids are
// opaque strings. The fixture pack is fictional (`hooli`); no real provider or host appears.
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
const orders = '/v1/orders';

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
      }
    `,
    resolveDir: new URL('..', import.meta.url).pathname,
  },
  bundle: true,
  format: 'esm',
  write: false,
  external: ['cloudflare:workers'],
});

// An opaque provider identifier, not a secret: the pack declares UUID-shaped key ids.
const opaqueRef = '3f2504e0-4f89-41d3-9a0c-0305e82c3301';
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
      size: '118',
      region: 'hel1',
      image: 101,
      ssh_keys: [opaqueRef],
      tags: ['managed-by:monovps', 'mcbp:' + 'a'.repeat(64), 'mcbp-lease:' + leaseId],
    },
  };
};

const sha256 = async (value) =>
  Buffer.from(await crypto.subtle.digest('SHA-256', value)).toString('hex');

async function fixture(t) {
  const key = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify']);
  const raw = await crypto.subtle.exportKey('raw', key.publicKey);
  const signingKeyId = await sha256(raw);
  const calls = [];
  const native = { server: null };
  let worker;

  worker = new Miniflare({
    modules: true,
    script: bundle.text,
    compatibilityDate: '2026-03-13',
    durableObjects: { RELAY_STATE: { className: 'RelayState', useSQLite: true } },
    bindings: {
      PROVIDER: 'hooli',
      ...packBindings('hooli'),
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
      assert.equal(url.origin, 'https://api.hooli.invalid');
      calls.push(request.method + ' ' + url.pathname + url.search);
      if (url.pathname === '/v1/images/101') return Response.json({ id: 101, type: 'system' });
      // The order route answers with the bare resource, never an envelope.
      if (url.pathname === orders && request.method === 'POST') {
        const body = await request.json();
        native.server = { ...body, id: 41, status: 'running' };
        return Response.json(native.server, { status: 201 });
      }
      // An exact read is the bare resource too.
      if (url.pathname === servers + '/41' && request.method === 'GET')
        return native.server
          ? Response.json(native.server)
          : new Response(null, { status: 404 });
      // The list body is the row array itself, with no page parameters.
      if (url.pathname === servers && request.method === 'GET') {
        // A marker selector is the only query this provider accepts.
        const selector = url.searchParams.get('tag_name');
        if (selector !== null)
          assert.match(selector, /^(?:managed-by:monovps|mcbp-lease:l[a-f0-9]{31})$/);
        const matches =
          selector === null || (native.server?.tags ?? []).includes(selector);
        return Response.json(matches && native.server ? [native.server] : []);
      }
      if (url.pathname === servers + '/41' && request.method === 'DELETE') {
        native.server = null;
        return Response.json({ deleted: true });
      }
      return new Response(null, { status: 404 });
    },
  });
  const namespace = await worker.getDurableObjectNamespace('RELAY_STATE');
  const control = namespace.getByName('relay');
  t.after(async () => {
    await worker.dispose();
  });

  return {
    calls,
    native,
    control,
    async lease(leaseId) {
      return (await this.send('GET', routes + '/' + leaseId)).data.lease;
    },
    async send(method, path, data) {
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
        signingKeyId,
        info.policyHash,
      ]);
      const signature = Buffer.from(
        await crypto.subtle.sign('Ed25519', key.privateKey, encoder.encode(message)),
      );
      const response = await worker.dispatchFetch(url.href, {
        method,
        ...(body ? { body } : {}),
        headers: {
          'x-monovps-key-id': signingKeyId,
          'x-monovps-timestamp': timestamp,
          'x-monovps-nonce': nonce,
          'x-monovps-relay-id': relayId,
          'x-monovps-signature': signature.toString('base64'),
          'x-monovps-policy-hash': info.policyHash,
        },
      });
      const headers = Object.fromEntries(response.headers);
      const text = await response.text();
      try {
        return { status: response.status, data: JSON.parse(text), headers };
      } catch {
        return { status: response.status, data: { raw: text.slice(0, 400) }, headers };
      }
    },
  };
}

test('creates through the order route and reads a bare receipt and a bare list', async (t) => {
  const worker = await fixture(t);
  const request = createBody();
  const created = await worker.send('POST', routes, request);
  assert.equal(created.status, 201, JSON.stringify(created.data));
  assert.equal(created.data.lease.state, 'active');
  assert.equal(created.data.lease.serverId, '41');
  // The create went to the order route, not to the collection.
  assert.ok(worker.calls.includes('POST ' + orders));
  assert.ok(!worker.calls.includes('POST ' + servers));

  const deleted = await worker.send('DELETE', routes + '/' + request.leaseId);
  assert.equal(deleted.status, 202, JSON.stringify(deleted.data));
  await worker.control.runDue();
  const settled = await worker.lease(request.leaseId);
  assert.equal(settled.state, 'deleted', JSON.stringify(worker.calls));
  assert.ok(settled.absenceConfirmedAt, JSON.stringify(worker.calls));
  assert.equal(worker.native.server, null);
});

test('a bare-array list is returned as an array', async (t) => {
  const worker = await fixture(t);
  const request = createBody();
  assert.equal((await worker.send('POST', routes, request)).status, 201);
  const response = await worker.send('GET', servers);
  assert.equal(response.status, 200, JSON.stringify(response.data));
  assert.ok(Array.isArray(response.data), JSON.stringify(response.data));
  assert.equal(response.data[0].id, 41);
  // A bare array carries its page identity in headers, so a full page that has more rows
  // is distinguishable from a truncated last page.
  assert.equal(response.headers['x-monovps-total-rows'], '1');
  assert.equal(response.headers['x-monovps-next-page'], '');
});

test('an opaque SSH key id is accepted only in its declared pattern', async (t) => {
  const worker = await fixture(t);
  const wrong = createBody();
  wrong.create.ssh_keys = ['not-a-uuid'];
  const rejected = await worker.send('POST', routes, wrong);
  assert.equal(rejected.status, 403);
  assert.equal(rejected.data.error, 'create_guardrails');
  assert.equal((await worker.send('POST', routes, createBody())).status, 201);
});
