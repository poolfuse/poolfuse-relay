import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createRequire } from 'node:module';
import { gzipSync } from 'node:zlib';
import { canonicalJson, packBindings, relayPacks } from './packs.mjs';

const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { Miniflare } = require(require.resolve('miniflare', { paths: [wrangler] }));
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));
const origin = 'https://relay.example.test';
const connectionId = 'c'.repeat(64);
const relayId = origin + '#' + connectionId;
const leasePath = '/v1/monovps/leases';
const passwordSuppressionPublicKey =
  'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMchWh5gw5sp4BiWyTlPql8o2tHf1o7A0uOCJL0d6gGL';
const passwordSuppressionFingerprint = 'bc:52:4c:64:b9:99:90:dc:51:73:53:84:4e:fa:68:73';

// The bundle the Worker ships is put under test, plus a control hook that expires one lease and
// runs the alarm the way the Durable Object would. No fixture server is contacted.
const {
  outputFiles: [bundle],
} = await build({
  stdin: {
    contents: `import worker, { RelayState as State } from './src/index.ts';
      export default worker;
      export class RelayState extends State {
        async expireAndReap(leaseId) {
          this.ctx.storage.sql.exec(
            'UPDATE leases SET expiresAt = ?, nextAttemptAt = 0 WHERE leaseId = ?',
            Date.now() - 1,
            leaseId,
          );
          await this.alarm();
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

// Recovers the lease ID from a marker-based lookup, mirroring the relay's ledger selector.
function markerLeaseId(search) {
  const params = new URLSearchParams(search);
  const selector = params.get('label_selector')?.split(',');
  const label = selector?.find((s) => s.startsWith('mcbp-lease='));
  if (label) return label.slice('mcbp-lease='.length);
  const tag = params.getAll('tag_name').find((t) => t.startsWith('mcbp-lease:'));
  return tag?.slice('mcbp-lease:'.length) ?? null;
}

const sentinel = '91';
const providers = {
  acme: {
    provider: 'acme',
    plans: '118',
    regions: 'hel1',
    serverPath: '/v1/servers',
    keyPath: '/v1/ssh_keys',
    // Essential reads identity, catalog and the fixed key depend on, e.g. as the adapters issue them.
    allowed: [
      ['GET', '/v1/firewalls'],
      ['GET', '/v1/firewalls?name=mcbp-fw-0123456789abcdef0123456789abcdef&per_page=50'],
      ['GET', '/v1/firewalls?per_page=50&page=1'],
      ['GET', '/v1/pricing'],
      ['GET', '/v1/images'],
      ['GET', '/v1/placement_groups/' + sentinel],
      ['GET', '/v1/ssh_keys?name=monovps-no-password'],
    ],
    // Broad catalog, unrelated resources and any mutation beyond the fixed key stay denied.
    denied: [
      ['GET', '/v1/ssh_keys'],
      ['GET', '/v1/ssh_keys?name=other-key'],
      ['GET', '/v1/placement_groups/92'],
      ['GET', '/v1/actions/51'],
      // An unmanaged firewall name, an over-bound page size and any other selector stay
      // denied even though the egress queries above are lease-essential.
      ['GET', '/v1/firewalls?name=customer-firewall'],
      ['GET', '/v1/firewalls?name=mcbp-fw-0123456789abcdef0123456789abcdef&per_page=500'],
      ['GET', '/v1/firewalls?label_selector=mcbp-lease=laaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'],
      ['GET', '/v1/servers?label_selector=mcbp-lease=laaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa&per_page=1'],
      // Egress firewalls are lease-essential; an unmanaged firewall id still needs a
      // provider read before the relay can refuse it, so only the list is proven here.
      ['GET', '/v1/load_balancers'],
      ['GET', '/v1/primary_ips'],
      ['GET', '/v1/servers'],
      ['GET', '/v1/servers/41'],
      ['GET', '/v1/flavors'],
      ['POST', '/v1/servers', {}],
      ['POST', '/v1/volumes', {}],
      ['PUT', '/v1/servers/41', {}],
      ['DELETE', '/v1/servers/41'],
    ],
    read: (request) => {
      const { pathname } = new URL(request.url);
      if (pathname === '/v1/images/101')
        return Response.json({ image: { id: 101, type: 'system' } });
      if (pathname === '/v1/images')
        return Response.json({
          images: [],
          meta: { pagination: { total_entries: 0, next_page: null } },
        });
      if (pathname === '/v1/pricing') return Response.json({ pricing: {} });
      if (pathname === '/v1/placement_groups/' + sentinel)
        return Response.json({
          placement_group: {
            id: Number(sentinel),
            name: 'mcbp-identity-fixture',
            type: 'spread',
            labels: { 'mcbp-identity': 'identity-fixture' },
            servers: [],
          },
        });
      if (pathname === '/v1/ssh_keys/' + passwordSuppressionFingerprint)
        return Response.json({
          ssh_key: {
            id: 71,
            name: 'monovps-no-password',
            public_key: passwordSuppressionPublicKey,
          },
        });
      if (pathname === '/v1/ssh_keys')
        return Response.json({
          ssh_keys: [
            { id: 71, name: 'monovps-no-password', public_key: passwordSuppressionPublicKey },
          ],
          meta: { pagination: { total_entries: 1, next_page: null } },
        });
      return undefined;
    },
    leaseCreate: (leaseId) => ({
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
    }),
    leaseServer: (body, id) => ({ server: { ...body, id } }),
  },
  globex: {
    provider: 'globex',
    plans: 's-1vcpu-512mb-10gb',
    regions: 'nyc1',
    serverPath: '/v2/droplets',
    keyPath: '/v2/account/keys',
    allowed: [
      ['GET', '/v1/relay/account'],
      ['GET', '/v2/account'],
      ['GET', '/v2/firewalls'],
      ['GET', '/v2/firewalls?per_page=200'],
      ['GET', '/v2/tags/mcbp-fw-0123456789abcdef0123456789abcdef'],
      ['GET', '/v2/droplets?tag_name=mcbp-fw-0123456789abcdef0123456789abcdef&per_page=1'],
      ['GET', '/v2/sizes'],
      ['GET', '/v2/regions'],
      ['GET', '/v2/images?type=distribution'],
      ['GET', '/v2/images/101'],
      ['GET', '/v2/account/keys/' + passwordSuppressionFingerprint],
    ],
    denied: [
      ['GET', '/v2/account/keys'],
      ['GET', '/v2/account/keys/71'],
      ['GET', '/v2/tags'],
      ['GET', '/v2/firewalls?per_page=5000'],
      ['GET', '/v2/tags/customer-tag'],
      ['GET', '/v2/droplets?tag_name=customer-tag&per_page=1'],
      ['GET', '/v2/droplets/41/firewalls'],
      ['GET', '/v2/volumes'],
      ['GET', '/v2/droplets'],
      ['GET', '/v2/images?private=true'],
      ['GET', '/v2/droplets/41'],
      ['GET', '/v2/images'],
      ['POST', '/v2/droplets', {}],
      ['DELETE', '/v2/snapshots/61'],
    ],
    read: (request) => {
      const { pathname } = new URL(request.url);
      if (pathname === '/v2/images') return Response.json({ images: [], meta: { total: 0 } });
      if (pathname === '/v2/images/101')
        return Response.json({ image: { id: 101, type: 'distribution', public: true } });
      if (pathname === '/v2/regions') return Response.json({ regions: [], meta: { total: 0 } });
      if (pathname === '/v2/sizes')
        return Response.json({ sizes: [{ slug: 's-1vcpu-512mb-10gb' }], meta: { total: 1 } });
      if (pathname === '/v2/account')
        return Response.json({
          account: { team: { uuid: '6f1c4e0e-0c62-4c3a-9e5f-3d0b8c2f0a11' } },
        });
      if (pathname === '/v2/account/keys/' + passwordSuppressionFingerprint)
        return Response.json({
          ssh_key: {
            id: 71,
            name: 'monovps-no-password',
            public_key: passwordSuppressionPublicKey,
          },
        });
      return undefined;
    },
    leaseCreate: (leaseId) => ({
      name: 'mcbp-lease-' + leaseId.slice(1),
      size: 's-1vcpu-512mb-10gb',
      region: 'nyc1',
      image: 101,
      ssh_keys: [71],
      tags: ['managed-by:monovps', 'mcbp:' + 'a'.repeat(64), 'mcbp-lease:' + leaseId],
    }),
    leaseServer: (body, id) => ({ droplet: { ...body, id } }),
  },
};

async function fixture(t, providerKey, leaseOnly, options = {}) {
  const config = providers[providerKey];
  const keyPair = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const raw = await crypto.subtle.exportKey('raw', keyPair.publicKey);
  const keyId = await sha256(raw);
  const calls = [];
  const leases = new Map();
  const bindings = packBindings(config.provider);
  if (options.gz1)
    // The Worker's 5 KB variable form: gzip of the canonical pack, which materializes
    // object keys alphabetically and used to break the pinned membership comparison.
    bindings.RELAY_PACK =
      'gz1:' + gzipSync(Buffer.from(canonicalJson(relayPacks[config.provider]))).toString('base64');

  const worker = new Miniflare({
    modules: true,
    script: bundle.text,
    compatibilityDate: '2026-03-13',
    durableObjects: { RELAY_STATE: { className: 'RelayState', useSQLite: true } },
    bindings: {
      PROVIDER: config.provider,
      ...bindings,
      ALLOWED_PLANS: config.plans,
      ALLOWED_REGIONS: config.regions,
      MAX_SERVERS: '1',
      REQUIRED_LABEL: 'managed-by=monovps',
      SENTINEL_ID: config.provider === 'acme' ? sentinel : '',
      CLOUD_API_TOKEN: 'relay-test',
      MONOVPS_PUBLIC_KEY: Buffer.from(raw).toString('base64'),
      MONOVPS_CONNECTION_ID: connectionId,
      ...(leaseOnly === undefined
        ? {}
        : { LEASE_ONLY: typeof leaseOnly === 'string' ? leaseOnly : leaseOnly ? 'true' : 'false' }),
    },
    outboundService: async (request) => {
      const { pathname, search } = new URL(request.url);
      assert.equal(
        new URL(request.url).origin,
        config.provider === 'acme' ? 'https://api.acme.invalid' : 'https://api.globex.invalid',
      );
      assert.equal(request.headers.get('authorization'), 'Bearer relay-test');
      assert.equal(request.headers.has('x-monovps-signature'), false);
      calls.push(request.method + ' ' + pathname + search);

      // The ledger's own inventory lookup and recovery search.
      if (pathname === config.serverPath && request.method === 'GET') {
        const leaseId = markerLeaseId(search);
        if (leaseId !== null) {
          const found = leases.has(leaseId) ? [leases.get(leaseId)] : [];
          return config.provider === 'acme'
            ? Response.json({ servers: found })
            : Response.json({ droplets: found, meta: { total: found.length } });
        }
        return config.provider === 'acme'
          ? Response.json({
              servers: [],
              meta: { pagination: { total_entries: 0, next_page: null } },
            })
          : Response.json({ droplets: [], meta: { total: 0 } });
      }
      // The ledger's native provisioning POST.
      if (pathname === config.serverPath && request.method === 'POST') {
        const body = await request.json();
        const leaseId =
          config.provider === 'acme'
            ? body.labels['mcbp-lease']
            : body.tags.find((tag) => tag.startsWith('mcbp-lease:')).slice('mcbp-lease:'.length);
        const server = { ...body, id: 41 };
        leases.set(leaseId, server);
        return Response.json(config.leaseServer(body, 41), { status: 201 });
      }
      // Reaper exact-ID deletion and absence confirmation.
      if (pathname === config.serverPath + '/41' && request.method === 'DELETE') {
        leases.clear();
        return new Response(null, { status: 204 });
      }
      if (pathname === config.serverPath + '/41' && request.method === 'GET') {
        const server = [...leases.values()][0];
        return server
          ? Response.json(config.leaseServer(server, 41))
          : new Response(null, { status: 404 });
      }
      // Shared egress firewalls: the routes a lease-only relay must still serve.
      if (providerKey === 'globex' && pathname.startsWith('/v2/tags/') && request.method === 'GET')
        return Response.json({ tag: { name: pathname.slice('/v2/tags/'.length) } });
      if (providerKey === 'globex' && /^\/v2\/droplets\/\d+\/firewalls$/.test(pathname))
        return Response.json({ firewalls: [] });
      if (providerKey === 'acme' && pathname === '/v1/firewalls' && request.method === 'GET')
        return Response.json({
          firewalls: [],
          meta: { pagination: { page: 1, per_page: 50, next_page: null, total_entries: 0 } },
        });
      // A managed firewall create answers with the action the driver then polls.
      if (providerKey === 'acme' && pathname === '/v1/firewalls' && request.method === 'POST')
        return Response.json(
          { action: { id: 701, command: 'create_firewall', status: 'running' } },
          { status: 201 },
        );
      if (providerKey === 'acme' && /^\/v1\/actions\/[1-9][0-9]*$/.test(pathname))
        return Response.json({
          action: {
            id: Number(pathname.split('/').at(-1)),
            command: 'create_firewall',
            status: 'success',
          },
        });
      if (providerKey === 'globex' && pathname === '/v2/firewalls' && request.method === 'GET')
        return Response.json({ firewalls: [], links: {}, meta: { total: 0 } });
      // The one native write a lease-only relay may pass through.
      if (pathname === config.keyPath && request.method === 'POST')
        return Response.json({ ssh_key: { id: 71, ...(await request.json()) } }, { status: 201 });
      const read = config.read(request);
      if (read) return read;
      return new Response(null, { status: 404 });
    },
  });

  const control = async () =>
    (await worker.getDurableObjectNamespace('RELAY_STATE')).getByName('relay');

  t.after(async () => {
    await worker.dispose();
  });

  async function signedInfo() {
    const nonce = 'a'.repeat(32);
    const response = await worker.dispatchFetch(origin + '/v1/info?nonce=' + nonce);
    const text = await response.text();
    const info = JSON.parse(text);
    // `/v1/info` is signed by the relay's own DO-held key, not the Monovps pin.
    const imported = await crypto.subtle.importKey(
      'raw',
      Uint8Array.from(Buffer.from(info.publicKey, 'base64')),
      'Ed25519',
      false,
      ['verify'],
    );
    const signed = await crypto.subtle.verify(
      'Ed25519',
      imported,
      Uint8Array.from(Buffer.from(response.headers.get('x-monovps-signature'), 'base64')),
      new TextEncoder().encode(
        JSON.stringify([
          'monovps-relay-info-v1',
          await sha256(new TextEncoder().encode(text)),
          nonce,
          origin,
        ]),
      ),
    );
    assert.equal(signed, true, 'info response is signed by the relay');
    return info;
  }

  async function send(method, path, data, options = {}) {
    const body = data && JSON.stringify(data);
    const info = await (
      await worker.dispatchFetch(
        new URL('/v1/info?nonce=' + crypto.randomUUID().replaceAll('-', ''), origin).href,
      )
    ).json();
    const nonce = options.nonce ?? crypto.randomUUID().replaceAll('-', '');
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
      await crypto.subtle.sign('Ed25519', keyPair.privateKey, encoder.encode(message)),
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
    const text = await response.text();
    return {
      status: response.status,
      data: text ? JSON.parse(text) : null,
      errorHeader: response.headers.get('x-monovps-relay-error'),
    };
  }

  return { calls, send, signedInfo, control };
}

function leaseBody(providerKey, suffix = 'a') {
  const leaseId = 'l' + suffix.repeat(31);
  return {
    leaseId,
    requestId: 'r' + 'b'.repeat(62),
    keyLineage: 'lineage',
    ttlSeconds: 900,
    reserve: { currency: 'USD', hourlyMicros: 12_000, reservedMicros: 12_000, maxMicros: 50_000 },
    create: providers[providerKey].leaseCreate(leaseId),
  };
}

for (const providerKey of Object.keys(providers)) {
  test(`${providerKey}: lease-only is the default and only LEASE_ONLY=false opts out`, async (t) => {
    const unset = await fixture(t, providerKey);
    const unsetInfo = await unset.signedInfo();
    assert.equal(unsetInfo.guardrails.leaseOnly, true);
    const on = await (await fixture(t, providerKey, true)).signedInfo();
    assert.equal(on.guardrails.leaseOnly, true);
    // An unset variable is exactly the strict opt-in: same enforcement, same pin.
    assert.equal(unsetInfo.policyHash, on.policyHash);
    const off = await fixture(t, providerKey, false);
    const offInfo = await off.signedInfo();
    // An explicit false is byte-for-byte the pre-1.5.0 contract.
    assert.equal('leaseOnly' in offInfo.guardrails, false);
    assert.deepEqual(Object.keys(offInfo.guardrails).sort(), [
      'maxServers',
      'plans',
      'regions',
      'requiredLabel',
    ]);
    assert.equal(on.version, offInfo.version);
    assert.equal(on.provider, offInfo.provider);
    assert.equal(on.guardrails.requiredLabel, offInfo.guardrails.requiredLabel);
    // The effective guardrails are part of the policy pin.
    assert.notEqual(on.policyHash, offInfo.policyHash);
  });

  test(`${providerKey}: lease-only denies ordinary provisioning and broad account reads`, async (t) => {
    const worker = await fixture(t, providerKey, true);
    const before = worker.calls.length;
    for (const [method, path, data] of providers[providerKey].denied) {
      const response = await worker.send(method, path, data);
      assert.equal(response.status, 403, `${method} ${path} must be denied in lease-only mode`);
      // Lease-only denies directly; the existing handler may also refuse it first.
      assert.ok(
        ['relay_lease_only', 'image_catalog_only'].includes(response.data.error),
        `${method} ${path} error code ${response.data.error}`,
      );
    }
    // Guardrail-valid native creates and mutations are denied before any provider call.
    assert.equal(worker.calls.length, before);
  });

  test(`${providerKey}: lease-only allows only the exact fixed suppression public key`, async (t) => {
    const worker = await fixture(t, providerKey, true);
    const keyPath = providers[providerKey].keyPath;
    const before = worker.calls.length;
    // Any other key is a native write and stays denied even in lease-only mode.
    for (const body of [
      { name: 'mcbp-other', public_key: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIarbitrary' },
      { name: 'other-name', public_key: passwordSuppressionPublicKey },
      { name: 'monovps-no-password', public_key: passwordSuppressionPublicKey, extra: true },
    ]) {
      const response = await worker.send('POST', keyPath, body);
      // A key create of another shape is refused by the key policy itself; a lease-only
      // relay never spends a provider read or create credit on it.
      assert.deepEqual(response, {
        status: 403,
        data: { error: 'key_policy' },
        errorHeader: 'key_policy',
      });
    }
    assert.equal(worker.calls.length, before);
    // The exact fixed key under the exact fixed name is the one allowed registration.
    const accepted = await worker.send('POST', keyPath, {
      name: 'monovps-no-password',
      public_key: passwordSuppressionPublicKey,
    });
    assert.equal(accepted.status, 201, JSON.stringify(accepted));
    assert.equal(worker.calls.length, before + 1);
    // A separate provisioner key is denied.
    assert.equal(
      (
        await worker.send('POST', keyPath, {
          name: 'mcbp-provisioner',
          public_key: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIother',
        })
      ).data.error,
      'key_policy',
    );
  });

  test(`${providerKey}: lease-only allows the essential bounded reads and nothing broader`, async (t) => {
    const worker = await fixture(t, providerKey, true);
    for (const [method, path] of providers[providerKey].allowed) {
      const response = await worker.send(method, path);
      assert.notEqual(
        response.data?.error,
        'relay_lease_only',
        `${method} ${path} must be admitted`,
      );
      assert.equal(response.status, 200, `${method} ${path} must return the provider answer: ${JSON.stringify(response)}`);
    }
  });

  test(`${providerKey}: lease-only serves the attachment proof for the lease's own server only`, async (t) => {
    const worker = await fixture(t, providerKey, true);
    const request = leaseBody(providerKey);
    assert.equal((await worker.send('POST', leasePath, request)).status, 201);
    const proof =
      providerKey === 'acme' ? '/v1/servers/41' : '/v2/droplets/41/firewalls';
    assert.equal(
      (await worker.send('GET', proof)).status,
      200,
      `${proof} must be admitted for a live lease server`,
    );
    // DigitalOcean's per-droplet firewall read is bounded by the ledger: another
    // droplet id is refused. (Hetzner's exact server read is already the recovery
    // route the ledger needs, so it is not re-tested here.)
    if (providerKey === 'globex') {
      const denied = await worker.send('GET', '/v2/droplets/42/firewalls');
      assert.equal(denied.status, 403, 'a droplet the ledger does not own is denied');
      assert.equal(denied.data.error, 'relay_lease_only');
    }
  });

  test(`${providerKey}: lease-only keeps the ledger-based signed lease lifecycle`, async (t) => {
    const worker = await fixture(t, providerKey, true);
    const request = leaseBody(providerKey);
    const created = await worker.send('POST', leasePath, request);
    assert.equal(created.status, 201);
    assert.equal(created.data.lease.state, 'active');
    assert.equal(created.data.lease.serverId, '41');
    // Idempotent replay is a read of the ledger.
    assert.equal((await worker.send('POST', leasePath, request)).status, 200);
    const detail = await worker.send('GET', leasePath + '/' + request.leaseId);
    assert.equal(detail.status, 200);
    assert.equal(detail.data.lease.leaseId, request.leaseId);
    assert.equal((await worker.send('GET', providers[providerKey].serverPath + '/41')).status, 200);
    assert.equal((await worker.send('GET', providers[providerKey].serverPath + '/42')).status, 403);
    const page = await worker.send('GET', leasePath + '?state=active&limit=1');
    assert.equal(page.status, 200);
    assert.equal(page.data.leases.length, 1);
    const health = await worker.send('GET', leasePath + '/health');
    assert.equal(health.status, 200);
    assert.equal(health.data.protocol, '2.4.0');
    // Delete starts the ledger's own deletion; it is not blocked by lease-only.
    const deleted = await worker.send('DELETE', leasePath + '/' + request.leaseId);
    assert.equal(deleted.status, 202);
    assert.equal(deleted.data.lease.state, 'deleting');
    // The native provisioning POST went through the ledger, never the passthrough.
    assert.equal(
      worker.calls.filter((c) => c === 'POST ' + providers[providerKey].serverPath).length,
      1,
    );
  });

  test(`${providerKey}: lease-only keeps the autonomous reaper deleting on the deadline`, async (t) => {
    const worker = await fixture(t, providerKey, true);
    const request = leaseBody(providerKey);
    assert.equal((await worker.send('POST', leasePath, request)).status, 201);
    await (await worker.control()).expireAndReap(request.leaseId);
    const after = await worker.send('GET', leasePath + '/' + request.leaseId);
    assert.equal(after.status, 200);
    assert.equal(after.data.lease.state, 'deleted');
    assert.ok(after.data.lease.absenceConfirmedAt > 0);
    // Exact-ID delete and absence confirmation are the ledger's own provider calls.
    assert.ok(worker.calls.includes('DELETE ' + providers[providerKey].serverPath + '/41'));
    assert.ok(worker.calls.includes('GET ' + providers[providerKey].serverPath + '/41'));
  });
}

test('acme: a compact gz1 pack pins the firewall membership and polls only its own action', async (t) => {
  // A real customer relay deploys the pack gzipped as `RELAY_PACK`. The decoded pack is
  // materialized from canonical JSON (alphabetical keys), while the firewall driver
  // writes its own key order; the pinned membership must still match.
  const worker = await fixture(t, 'acme', true, { gz1: true });
  const name = 'mcbp-fw-0123456789abcdef0123456789abcdef';
  const created = await worker.send('POST', '/v1/firewalls', {
    name,
    labels: { 'mcbp-egress': name },
    rules: [],
    apply_to: [
      { type: 'label_selector', label_selector: { selector: 'mcbp-egress=' + name } },
    ],
  });
  assert.equal(created.status, 201, JSON.stringify(created));
  assert.equal(created.data.action.id, 701);
  // The action this relay recorded from the create is polled through the relay.
  const owned = await worker.send('GET', '/v1/actions/701');
  assert.equal(owned.status, 200, JSON.stringify(owned));
  // Any other action id stays denied before a provider call.
  const before = worker.calls.length;
  const unowned = await worker.send('GET', '/v1/actions/51');
  assert.equal(unowned.status, 403);
  assert.equal(unowned.data.error, 'relay_lease_only');
  assert.equal(worker.calls.length, before);
  // Membership is pinned to the firewall's own label, not an arbitrary selector.
  const mismatched = await worker.send('POST', '/v1/firewalls', {
    name,
    labels: { 'mcbp-egress': name },
    rules: [],
    apply_to: [
      {
        type: 'label_selector',
        label_selector: { selector: 'mcbp-egress=mcbp-fw-fedcba9876543210fedcba9876543210' },
      },
    ],
  });
  assert.equal(mismatched.status, 403);
  assert.equal(mismatched.data.error, 'firewall_denied');
});

test('LEASE_ONLY=false still serves the unrestricted policy for opted-out relays', async (t) => {
  const acme = await fixture(t, 'acme', false);
  // A broad read that lease-only denies is allowed only with the explicit opt-out.
  const response = await acme.send('GET', '/v1/flavors');
  assert.notEqual(response.data?.error, 'relay_lease_only');
  assert.equal((await acme.signedInfo()).guardrails.leaseOnly, undefined);
});

test('an unset LEASE_ONLY denies the same reads as LEASE_ONLY=true', async (t) => {
  const acme = await fixture(t, 'acme');
  const response = await acme.send('GET', '/v1/flavors');
  assert.equal(response.status, 403);
  assert.equal(response.data.error, 'relay_lease_only');
  assert.equal((await acme.signedInfo()).guardrails.leaseOnly, true);
});

test('only the exact string false opts out of lease-only', async (t) => {
  for (const value of ['', '0', 'no', 'off', 'TRUE', 'true']) {
    const worker = await fixture(t, 'acme', value);
    const info = await worker.signedInfo();
    assert.equal(info.guardrails.leaseOnly, true, `LEASE_ONLY=${JSON.stringify(value)}`);
    const response = await worker.send('GET', '/v1/flavors');
    assert.equal(response.data.error, 'relay_lease_only', `LEASE_ONLY=${JSON.stringify(value)}`);
  }
});
