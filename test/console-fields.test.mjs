import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createRequire } from 'node:module';
import { packBindings, relayPacks } from './packs.mjs';

/**
 * A pack may declare the fields that carry console or root-password material. The relay
 * removes every declared field from any provider answer unless `ALLOW_CONSOLE=true`,
 * because the same value arrives at a different depth in a point read and in a list row.
 * These cases boot the real Worker and prove the strip on both shapes.
 */
const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { Miniflare } = require(require.resolve('miniflare', { paths: [wrangler] }));
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));
const origin = 'https://relay.example.test';
const connectionId = 'c'.repeat(64);
const relayId = origin + '#' + connectionId;
const leaf = 'm' + 'a'.repeat(62);
const labels = { 'managed-by': 'monovps', 'mcbp-owner': leaf };
const secret = 'fixture-password-value';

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

/** One fictional labelled server whose every answer also carries password material. */
function fakeProvider() {
  const state = { calls: [] };
  const server = { id: 41, name: 'mcbp-lease-' + 'a'.repeat(31), labels, status: 'running' };
  const dispatch = async (request) => {
    const path = new URL(request.url).pathname;
    state.calls.push(request.method + ' ' + path);
    if (path === '/v1/servers' && request.method === 'GET')
      return Response.json({
        servers: [
          {
            ...server,
            password: secret,
            nested: { initial_password: secret },
            login: { credentials: { root_password: secret } },
          },
        ],
        meta: { pagination: { page: 1, per_page: 50, last_page: 1, next_page: null } },
      });
    if (path === '/v1/servers/41' && request.method === 'GET')
      return Response.json({ server: { ...server, password: secret, nested: { root_password: secret } } });
    return new Response(null, { status: 404 });
  };
  return { state, dispatch };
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
      // The passthrough reads under test belong to a panel-managed relay.
      LEASE_ONLY: 'false',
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
  async function send(method, path) {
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
      await sha256(encoder.encode('')),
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
  }
  return { fake, send };
}

const passwordPack = () => {
  const pack = structuredClone(relayPacks.acme);
  pack.runtime.consoleFields = ['/password', '/initial_password', '/root_password'];
  return pack;
};

test('declared console fields are stripped from list rows at any depth', async (t) => {
  const worker = await fixture(t, {}, passwordPack());
  const response = await worker.send('GET', '/v1/servers');
  assert.equal(response.status, 200, JSON.stringify(response.data));
  assert.equal(response.data.servers[0].id, 41);
  assert.equal(JSON.stringify(response.data).includes(secret), false);
});

test('declared console fields are stripped from an exact read', async (t) => {
  const worker = await fixture(t, {}, passwordPack());
  const response = await worker.send('GET', '/v1/servers/41');
  assert.equal(response.status, 200, JSON.stringify(response.data));
  assert.equal(JSON.stringify(response.data).includes(secret), false);
});

test('the console opt-in is the only switch that forwards the fields', async (t) => {
  const worker = await fixture(t, { ALLOW_CONSOLE: 'true' }, passwordPack());
  const response = await worker.send('GET', '/v1/servers/41');
  assert.equal(response.status, 200, JSON.stringify(response.data));
  assert.equal(response.data.server.password, secret);
});

test('a pack that declares no console fields forwards its read unchanged', async (t) => {
  const worker = await fixture(t);
  const response = await worker.send('GET', '/v1/servers/41');
  assert.equal(response.status, 200, JSON.stringify(response.data));
  assert.equal(response.data.server.password, secret);
});
