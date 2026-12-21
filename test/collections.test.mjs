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
const owner = 'mcbp-' + 'a'.repeat(64);
const managed = { key: 'managed-by', value: 'monovps' };

const {
  outputFiles: [bundle],
} = await build({
  stdin: {
    contents: `import worker, { RelayState as State } from './src/index.ts';
      export default worker;
      export class RelayState extends State {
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

async function start(t, provider, plans, regions, upstream, env = {}) {
  const key = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify']);
  const raw = await crypto.subtle.exportKey('raw', key.publicKey);
  const keyId = await sha256(raw);
  const calls = [];
  const worker = new Miniflare({
    modules: true,
    script: bundle.text,
    compatibilityDate: '2026-03-13',
    durableObjects: { RELAY_STATE: { className: 'RelayState', useSQLite: true } },
    bindings: {
      PROVIDER: provider,
      ...packBindings(provider),
      ALLOWED_PLANS: plans,
      ALLOWED_REGIONS: regions,
      MAX_SERVERS: '2',
      // This suite reads native collections, which lease-only mode denies.
      LEASE_ONLY: 'false',
      REQUIRED_LABEL: 'managed-by=monovps',
      SENTINEL_ID: '91',
      CLOUD_API_TOKEN: 'provider-fixture',
      MONOVPS_PUBLIC_KEY: Buffer.from(raw).toString('base64'),
      MONOVPS_CONNECTION_ID: connectionId,
      ...env,
    },
    outboundService: async (request) => {
      const url = new URL(request.url);
      calls.push(request.method + ' ' + url.pathname + url.search);
      return upstream(url, request);
    },
  });
  t.after(async () => worker.dispose());

  return {
    calls,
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

test('lists Globex reserved IPs by their own row identity', async (t) => {
  const worker = await start(
    t,
    'globex',
    's-1vcpu-1gb',
    'nyc1',
    (url) => {
      assert.equal(url.origin, 'https://api.globex.invalid');
      if (url.pathname === '/v2/droplets/12345')
        return Response.json({
          droplet: {
            id: 12345,
            name: 'mcbp-lt-globex-fixture',
            status: 'active',
            tags: ['managed-by:monovps'],
            networks: { v4: [] },
          },
        });
      if (url.pathname === '/v2/reserved_ips')
        return Response.json({
          reserved_ips: [
            { ip: '192.0.2.10', region: { slug: 'nyc1' }, droplet: { id: 12345 } },
            { ip: '192.0.2.11', region: { slug: 'nyc1' }, droplet: null },
          ],
          meta: { total: 2 },
          links: {},
        });
      return new Response(null, { status: 404 });
    },
  );
  const response = await worker.send('GET', '/v2/reserved_ips?relay_server_id=12345');
  assert.equal(response.status, 200);
  assert.deepEqual(
    response.data.reserved_ips.map((row) => row.ip),
    ['192.0.2.10'],
  );
});

test('does not advertise the Initech storage collection as a volume list', async (t) => {
  const storage = (uuid, labels) => ({
    uuid,
    title: 'storage-' + uuid.slice(0, 8),
    type: 'normal',
    access: 'private',
    state: 'online',
    size: 10,
    labels,
    servers: { server: [] },
  });
  const worker = await start(
    t,
    'initech',
    'STARTER-1xCPU-1GB',
    'uk-lon1',
    (url) => {
      assert.equal(url.origin, 'https://api.initech.invalid');
      if (url.pathname === '/1.3/storage')
        return Response.json({
          storages: {
            storage: [
              storage('018f4039-1fd0-4cae-9f60-ea297a8480c1', [managed, { key: 'mcbp-owner', value: owner }]),
              storage('018f4039-1fd0-4cae-9f60-ea297a8480c2', []),
            ],
          },
        });
      return new Response(null, { status: 404 });
    },
  );
  const response = await worker.send('GET', '/1.3/storage');
  assert.equal(response.status, 403);
  assert.deepEqual(response.data, { error: 'path_denied' });
});
