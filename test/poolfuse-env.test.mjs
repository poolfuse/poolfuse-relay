import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createRequire } from 'node:module';
import { packBindings } from './packs.mjs';

/**
 * DECISIONS.md §0: the relay reads the PoolFuse names first and keeps reading the legacy
 * MONOVPS_* and OPERATOR_EMERGENCY_TOKEN names, so an existing deployment upgrades with
 * no configuration change. These cases boot the real Worker bundle: a signed lease request
 * must be admitted identically under either name, and the local emergency reap must accept
 * the same token under either name. Nothing here contacts a PoolFuse origin.
 */
const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { Miniflare } = require(require.resolve('miniflare', { paths: [wrangler] }));
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));
const origin = 'https://relay.example.test';
const connectionId = 'c'.repeat(64);
const relayId = origin + '#' + connectionId;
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

/** A fictional provider that only ever answers on its own origin. */
function fakeProvider() {
  return async (request) => {
    const url = new URL(request.url);
    if (url.origin !== 'https://api.acme.invalid')
      throw new Error(`Relay called a non-provider origin: ${url.origin}`);
    if (url.pathname === '/v1/servers' && request.method === 'GET')
      return Response.json({
        servers: [],
        meta: { pagination: { page: 1, per_page: 50, last_page: 1, next_page: null, total_entries: 0 } },
      });
    return new Response(null, { status: 404 });
  };
}

async function fixture(t, env) {
  const keyPair = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const raw = await crypto.subtle.exportKey('raw', keyPair.publicKey);
  const keyId = await sha256(raw);
  const worker = new Miniflare({
    modules: true,
    script: bundle.text,
    compatibilityDate: '2026-03-13',
    durableObjects: { RELAY_STATE: { className: 'RelayState', useSQLite: true } },
    bindings: {
      PROVIDER: 'acme',
      ...packBindings('acme'),
      ALLOWED_PLANS: '118',
      ALLOWED_REGIONS: 'hel1',
      MAX_LEASED: '10',
      CREATES_PER_HOUR: '30',
      REQUIRED_LABEL: 'managed-by=monovps',
      SENTINEL_ID: '91',
      CLOUD_API_TOKEN: 'provider-fixture',
      ...env(raw),
    },
    outboundService: fakeProvider(),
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
    return { status: response.status, data: text ? JSON.parse(text) : null, info };
  }

  const reap = async (token) => {
    const response = await worker.dispatchFetch(new URL(emergencyPath, origin).href, {
      method: 'POST',
      headers: { [emergencyHeader]: token },
    });
    const text = await response.text();
    return { status: response.status, data: text ? JSON.parse(text) : null };
  };

  return { send, reap };
}

const poolfuseEnv = (raw) => ({
  POOLFUSE_PUBLIC_KEY: Buffer.from(raw).toString('base64'),
  POOLFUSE_CONNECTION_ID: connectionId,
  POOLFUSE_RELAY_EMERGENCY_TOKEN: 'e'.repeat(43),
});

const legacyEnv = (raw) => ({
  MONOVPS_PUBLIC_KEY: Buffer.from(raw).toString('base64'),
  MONOVPS_CONNECTION_ID: connectionId,
  OPERATOR_EMERGENCY_TOKEN: 'e'.repeat(43),
});

test('a signed request is admitted identically under the PoolFuse and legacy pin names', async (t) => {
  const pooled = await fixture(t, poolfuseEnv);
  const legacy = await fixture(t, legacyEnv);
  const pooledInfo = await pooled.send('GET', '/v1/monovps/leases');
  const legacyInfo = await legacy.send('GET', '/v1/monovps/leases');
  assert.equal(pooledInfo.status, 200, JSON.stringify(pooledInfo.data));
  assert.equal(legacyInfo.status, 200, JSON.stringify(legacyInfo.data));
  assert.deepEqual(pooledInfo.data, legacyInfo.data);

  // A request signed for a different connection pin is refused under either name.
  const rebound = await fixture(t, (raw) => ({
    POOLFUSE_PUBLIC_KEY: Buffer.from(raw).toString('base64'),
    POOLFUSE_CONNECTION_ID: 'd'.repeat(64),
  }));
  const refused = await rebound.send('GET', '/v1/monovps/leases');
  assert.equal(refused.status, 401);
});

test('the emergency reap accepts the same token under the PoolFuse and legacy names', async (t) => {
  const pooled = await fixture(t, poolfuseEnv);
  const legacy = await fixture(t, legacyEnv);
  const pooledReap = await pooled.reap('e'.repeat(43));
  const legacyReap = await legacy.reap('e'.repeat(43));
  assert.equal(pooledReap.status, 200, JSON.stringify(pooledReap.data));
  assert.equal(legacyReap.status, 200, JSON.stringify(legacyReap.data));
  const { generatedAt: pooledAt, ...pooledBody } = pooledReap.data;
  const { generatedAt: legacyAt, ...legacyBody } = legacyReap.data;
  assert.deepEqual(pooledBody, legacyBody);
  assert.equal(typeof pooledAt, 'number');
  assert.equal(typeof legacyAt, 'number');

  // Neither name admits a wrong token.
  for (const worker of [pooled, legacy]) {
    const wrong = await worker.reap('x'.repeat(43));
    assert.equal(wrong.status, 401);
  }
});

test('the PoolFuse pin name wins when both names are set', async (t) => {
  const worker = await fixture(t, (raw) => ({
    POOLFUSE_PUBLIC_KEY: Buffer.from(raw).toString('base64'),
    POOLFUSE_CONNECTION_ID: connectionId,
    // A stale legacy pin must not shadow the PoolFuse one.
    MONOVPS_PUBLIC_KEY: Buffer.from(new Uint8Array(32).fill(7)).toString('base64'),
    MONOVPS_CONNECTION_ID: 'd'.repeat(64),
  }));
  const response = await worker.send('GET', '/v1/monovps/leases');
  assert.equal(response.status, 200, JSON.stringify(response.data));
});
