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
const leasePath = '/v1/monovps/leases';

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

// The protocol is plain TypeScript, so a Node bundle can produce signing vectors.
const {
  outputFiles: [protocolBundle],
} = await build({
  stdin: {
    contents: `export { requestMessage } from './src/protocol.ts';`,
    resolveDir: new URL('..', import.meta.url).pathname,
  },
  bundle: true,
  format: 'esm',
  platform: 'node',
  write: false,
});
const { requestMessage } = await import(
  `data:text/javascript;base64,${Buffer.from(protocolBundle.contents).toString('base64')}`
);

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
      labels: {
        'managed-by': 'monovps',
        'mcbp-owner': 'm' + 'a'.repeat(62),
        'mcbp-lease': leaseId,
      },
    },
  };
};

async function fixture(t) {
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
      PROVIDER: 'acme',
      ...packBindings('acme'),
      ALLOWED_PLANS: '118',
      ALLOWED_REGIONS: 'hel1',
      MAX_SERVERS: '1',
      REQUIRED_LABEL: 'managed-by=monovps',
      SENTINEL_ID: '91',
      CLOUD_API_TOKEN: 'provider-fixture',
      MONOVPS_PUBLIC_KEY: Buffer.from(raw).toString('base64'),
      MONOVPS_CONNECTION_ID: connectionId,
    },
    outboundService: async (request) => {
      const url = new URL(request.url);
      assert.equal(url.origin, 'https://api.acme.invalid');
      calls.push(request.method + ' ' + url.pathname + url.search);
      if (url.pathname === '/v1/images/101')
        return Response.json({ image: { id: 101, type: 'system' } });
      if (url.pathname === '/v1/servers' && request.method === 'POST')
        return Response.json({ server: { ...(await request.json()), id: 41 } }, { status: 201 });
      return new Response(null, { status: 404 });
    },
  });
  t.after(async () => worker.dispose());

  async function info() {
    const response = await worker.dispatchFetch(
      new URL('/v1/info?nonce=' + crypto.randomUUID().replaceAll('-', ''), origin).href,
    );
    return { response, body: await response.json() };
  }

  async function send(method, path, data, options = {}) {
    const { body: infoBody } = await info();
    const pin = options.pin === undefined ? infoBody.policyHash : options.pin;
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
      ...(pin === null ? [] : [pin]),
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
        ...(pin === null
          ? {}
          : { 'x-monovps-policy-hash': pin }),
      },
    });
    return { status: response.status, data: await response.json() };
  }

  return { calls, info, send };
}

test('info advertises the pinned-request capability without changing its body keys', async (t) => {
  const worker = await fixture(t);
  const { response, body } = await worker.info();
  assert.equal(response.headers.get('x-monovps-policy-hash-version'), '2');
  assert.match(body.policyHash, /^[a-f0-9]{64}$/);
  assert.equal('policyHashVersion' in body, false);
});

test('a request carrying the current policy hash proceeds', async (t) => {
  const worker = await fixture(t);
  const response = await worker.send('POST', leasePath, createBody());
  assert.equal(response.status, 201);
  assert.equal(worker.calls.includes('POST /v1/servers'), true);
});

test('a request signed for another policy is rejected before provider I/O', async (t) => {
  const worker = await fixture(t);
  const response = await worker.send('POST', leasePath, createBody(), {
    pin: 'f'.repeat(64),
  });
  assert.deepEqual(response, { status: 409, data: { error: 'relay_policy_changed' } });
  assert.equal(worker.calls.length, 0);
});

test('a legacy request without the policy hash is rejected before provider I/O', async (t) => {
  const worker = await fixture(t);
  const response = await worker.send('POST', leasePath, createBody(), { pin: null });
  assert.deepEqual(response, { status: 409, data: { error: 'relay_policy_changed' } });
  assert.equal(worker.calls.length, 0);
});

test('the policy hash is part of the signed payload', async () => {
  const body = new TextEncoder().encode('{}');
  const url = new URL(leasePath, origin);
  const decode = async (message) => JSON.parse(new TextDecoder().decode(await message));
  const legacy = await decode(requestMessage('POST', url, body, '1000', 'n', relayId, 'k'));
  const pinned = await decode(
    requestMessage('POST', url, body, '1000', 'n', relayId, 'k', 'f'.repeat(64)),
  );
  assert.equal(legacy.length, 9);
  assert.deepEqual(pinned, [...legacy, 'f'.repeat(64)]);
});
