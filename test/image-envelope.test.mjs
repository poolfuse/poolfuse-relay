// A non-template pack that omits `imageRoot`. The provider answers an image read with an
// `{ image }` envelope (the REST shape and the normalized query-API answer), so the relay
// must read the `image` member and not the envelope itself. The fixture pack is `hooli`
// with `imageRoot` removed; the document's outer `id`/`type` deliberately look like a valid
// image so that reading the bare root would wrongly accept it.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import { relayPacks } from './packs.mjs';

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
      export default worker;
      export class RelayState extends State {
        async runDue(sql, ...bindings) {
          if (sql) this.ctx.storage.sql.exec(sql, ...bindings);
          await this.alarm();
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

// `hooli` is the bare-body fixture. Removing `imageRoot` exercises the `{ image }` fallback
// the schema allows when a pack does not name a root.
const pack = structuredClone(relayPacks.hooli);
assert.equal(pack.runtime.imageRoot, '', 'the hooli fixture reads a bare image document');
assert.equal(pack.runtime.imageRule, 'type-in');
delete pack.runtime.imageRoot;
assert.equal(pack.runtime.imageRoot, undefined);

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
      ssh_keys: ['3f2504e0-4f89-41d3-9a0c-0305e82c3301'],
      tags: ['managed-by:monovps', 'mcbp:' + 'a'.repeat(64), 'mcbp-lease:' + leaseId],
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
  const state = {
    // The `{ image }` envelope's inner row. A system image for the happy path.
    image: { id: 101, type: 'system' },
    // What the *envelope* itself carries. It looks like a usable image, so a relay that
    // read the bare root document instead of `image` would accept it.
    envelope: { id: 101, type: 'system' },
    server: null,
  };
  const worker = new Miniflare({
    modules: true,
    script: bundle.text,
    compatibilityDate: '2026-03-13',
    durableObjects: { RELAY_STATE: { className: 'RelayState', useSQLite: true } },
    bindings: {
      PROVIDER: 'hooli',
      CLOUD_API_ORIGIN: pack.endpoint.origin,
      RELAY_PACK: JSON.stringify(pack),
      ALLOWED_PLANS: '118',
      ALLOWED_REGIONS: 'hel1',
      MAX_SERVERS: '1',
      REQUIRED_LABEL: 'managed-by=monovps',
      CLOUD_API_TOKEN: 'provider-fixture',
      MONOVPS_PUBLIC_KEY: Buffer.from(raw).toString('base64'),
      MONOVPS_CONNECTION_ID: connectionId,
      LEASE_ONLY: 'false',
    },
    outboundService: async (request) => {
      const url = new URL(request.url);
      assert.equal(url.origin, pack.endpoint.origin);
      calls.push(request.method + ' ' + url.pathname + url.search);
      if (url.pathname === '/v1/images/101')
        return Response.json({ ...state.envelope, image: state.image });
      if (url.pathname === '/v1/orders' && request.method === 'POST') {
        state.server = { ...(await request.json()), id: 41, status: 'running' };
        return Response.json(state.server, { status: 201 });
      }
      if (url.pathname === servers + '/41' && request.method === 'GET')
        return state.server ? Response.json(state.server) : new Response(null, { status: 404 });
      if (url.pathname === servers && request.method === 'GET') {
        const selector = url.searchParams.get('tag_name');
        const matches =
          selector === null || (state.server?.tags ?? []).includes(selector);
        return Response.json(matches && state.server ? [state.server] : []);
      }
      return new Response(null, { status: 404 });
    },
  });
  t.after(async () => {
    await worker.dispose();
  });

  return {
    calls,
    state,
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

test('an omitted imageRoot reads the { image } member, never the envelope', async (t) => {
  const worker = await fixture(t);
  const request = createBody();
  const created = await worker.send('POST', routes, request);
  assert.equal(created.status, 201, JSON.stringify(created.data));
  assert.equal(created.data.lease.state, 'active');
  assert.ok(worker.calls.includes('GET /v1/images/101'), worker.calls.join(','));
});

test('an envelope whose image member is not a usable image is refused', async (t) => {
  const worker = await fixture(t);
  // The envelope keeps a valid-looking `id`/`type`; only the `image` member is unusable.
  // A relay that read the bare root would accept this create.
  for (const [name, image] of [
    ['a recovery type', { id: 101, type: 'snapshot' }],
    ['a different id', { id: 202, type: 'system' }],
    ['no member at all', undefined],
  ]) {
    worker.state.envelope = { id: 101, type: 'system' };
    worker.state.image = image;
    const request = createBody();
    // A distinct request id per case: a repeat is an idempotent replay, not a create.
    request.requestId = 'r' + (name === 'a recovery type' ? 'c' : name === 'a different id' ? 'd' : 'e').repeat(62);
    request.leaseId =
      'l' + (name === 'a recovery type' ? 'c' : name === 'a different id' ? 'd' : 'e').repeat(31);
    request.create.name = 'mcbp-lease-' + request.leaseId.slice(1);
    request.create.tags = [
      'managed-by:monovps',
      'mcbp:' + 'a'.repeat(64),
      'mcbp-lease:' + request.leaseId,
    ];
    const response = await worker.send('POST', routes, request);
    assert.equal(response.status, 403, name + ': ' + JSON.stringify(response.data));
    assert.equal(response.data.error, 'create_guardrails', name);
  }
  assert.equal(
    worker.calls.filter((call) => call === 'POST /v1/orders').length,
    0,
    'a refused create never reaches the provider order route',
  );
});
