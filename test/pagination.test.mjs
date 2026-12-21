import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import { packJson, relayPacks } from './packs.mjs';

const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { Miniflare } = require(require.resolve('miniflare', { paths: [wrangler] }));
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));

const origin = 'https://relay.example.test';
const connectionId = 'c'.repeat(64);
const relayId = origin + '#' + connectionId;
const leasePath = '/v1/monovps/leases';

// The bundle lets each fixture clamp the pack page budget through a binding, and
// exposes the ledger's alarm so a test can run the marker absence proof on demand.
const {
  outputFiles: [bundle],
} = await build({
  stdin: {
    contents: `
      import worker, { RelayState as State } from './src/index.ts';
      export default worker;
      export class RelayState extends State {
        async runDue(sql, ...bindings) {
          this.ctx.storage.sql.exec(sql, ...bindings);
          await this.alarm();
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

const sha256 = async (value) =>
  Buffer.from(await crypto.subtle.digest('SHA-256', value)).toString('hex');

const providers = {
  acme: {
    provider: 'acme',
    origin: 'https://api.acme.invalid',
    plans: '118',
    regions: 'hel1',
    serverPath: '/v1/servers',
    imagePath: '/v1/images/101',
    collection: 'servers',
    image: { image: { id: 101, type: 'system' } },
    row: (id) => ({ id, name: 'server-' + id, labels: { 'managed-by': 'monovps' } }),
    page: (rows, next, page) => ({
      servers: rows,
      meta: {
        pagination: {
          total_entries: next ? 5 : rows.length,
          last_page: next ? 3 : page,
          next_page: next ? page + 1 : null,
        },
      },
    }),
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
  },
  globex: {
    provider: 'globex',
    origin: 'https://api.globex.invalid',
    plans: 's-1vcpu-512mb-10gb',
    regions: 'nyc1',
    serverPath: '/v2/droplets',
    imagePath: '/v2/images/101',
    collection: 'droplets',
    image: { image: { id: 101, type: 'distribution', public: true } },
    row: (id) => ({ id, name: 'droplet-' + id, tags: ['managed-by:monovps'] }),
    page: (rows, next, page) => ({
      droplets: rows,
      meta: { total: next ? 5 : rows.length },
      links: {
        pages: next
          ? { next: `https://api.globex.invalid/v2/droplets?page=${page + 1}` }
          : {},
      },
    }),
    leaseCreate: (leaseId) => ({
      name: 'mcbp-lease-' + leaseId.slice(1),
      size: 's-1vcpu-512mb-10gb',
      region: 'nyc1',
      image: 101,
      ssh_keys: [71],
      tags: ['managed-by:monovps', 'mcbp:' + 'a'.repeat(64), 'mcbp-lease:' + leaseId],
    }),
  },
};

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

async function fixture(t, providerKey, options = {}) {
  const config = providers[providerKey];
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
      PROVIDER: config.provider,
      CLOUD_API_ORIGIN: relayPacks[config.provider].endpoint.origin,
      RELAY_PACK: packJson(config.provider, (pack) => {
        pack.lease.maxPages = Number(options.pageCap ?? 20);
      }),
      ALLOWED_PLANS: config.plans,
      ALLOWED_REGIONS: config.regions,
      MAX_SERVERS: '1',
      // This suite walks native lists, which lease-only mode denies.
      LEASE_ONLY: 'false',
      REQUIRED_LABEL: 'managed-by=monovps',
      SENTINEL_ID: '91',
      CLOUD_API_TOKEN: 'provider-fixture',
      MONOVPS_PUBLIC_KEY: Buffer.from(raw).toString('base64'),
      MONOVPS_CONNECTION_ID: connectionId,
    },
    outboundService: async (request) => {
      const url = new URL(request.url);
      assert.equal(url.origin, config.origin);
      calls.push(request.method + ' ' + url.pathname + url.search);
      if (url.pathname === config.imagePath && request.method === 'GET')
        return Response.json(config.image);
      if (url.pathname === config.serverPath && request.method === 'GET')
        return options.list ? options.list(url) : Response.json(config.page([config.row(1)], false, 1));
      if (url.pathname === config.serverPath && request.method === 'POST')
        return new Response(null, { status: 502 });
      return new Response(null, { status: 404 });
    },
  });
  const namespace = await worker.getDurableObjectNamespace('RELAY_STATE');
  const control = namespace.getByName('relay');
  t.after(async () => worker.dispose());

  async function send(method, path, data) {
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
  }

  const listCalls = () =>
    calls.filter((call) => call.startsWith('GET ' + config.serverPath + '?')).length;

  return { send, listCalls, calls, control };
}

for (const providerKey of Object.keys(providers)) {
  const config = providers[providerKey];

  test(`${providerKey}: walks every page of a marker-filtered list`, async (t) => {
    const worker = await fixture(t, providerKey, {
      list: (url) => {
        const page = Number(url.searchParams.get('page') ?? '1');
        const rows =
          page < 3
            ? [config.row(page * 2 - 1), config.row(page * 2)]
            : [config.row(5)];
        return Response.json(config.page(rows, page < 3, page));
      },
    });
    const response = await worker.send('GET', config.serverPath + '?per_page=2');
    assert.equal(response.status, 200);
    assert.equal(response.data[config.collection].length, 2);
    assert.equal(
      providerKey === 'acme'
        ? response.data.meta.pagination.total_entries
        : response.data.meta.total,
      5,
    );
    assert.equal(worker.listCalls(), 3);
  });

  test(`${providerKey}: a list walk that hits the page cap fails closed`, async (t) => {
    const worker = await fixture(t, providerKey, {
      pageCap: 2,
      list: (url) => {
        const page = Number(url.searchParams.get('page') ?? '1');
        return Response.json(config.page([config.row(page)], true, page));
      },
    });
    const response = await worker.send('GET', config.serverPath);
    assert.deepEqual(response, { status: 502, data: { error: 'inventory_incomplete' } });
    assert.equal(worker.listCalls(), 2);
  });

  test(`${providerKey}: an absence proof that hits the page cap fails closed`, async (t) => {
    const worker = await fixture(t, providerKey, {
      pageCap: 2,
      list: (url) => {
        const page = Number(url.searchParams.get('page') ?? '1');
        return Response.json(config.page([], true, page));
      },
    });
    const request = leaseBody(providerKey);
    assert.equal((await worker.send('POST', leasePath, request)).status, 502);
    await worker.control.runDue(
      'UPDATE leases SET nextAttemptAt = 0 WHERE leaseId = ?',
      request.leaseId,
    );
    const detail = await worker.send('GET', leasePath + '/' + request.leaseId);
    assert.equal(detail.status, 200);
    assert.equal(detail.data.lease.state, 'creating');
    assert.equal(detail.data.lease.lastError, 'provider_unavailable');
    assert.equal(worker.listCalls(), 2);
  });

  test(`${providerKey}: requests one consistent page size from the first page`, async (t) => {
    const worker = await fixture(t, providerKey, {
      list: (url) => {
        const page = Number(url.searchParams.get('page') ?? '1');
        return Response.json(config.page([config.row(page)], page < 2, page));
      },
    });
    assert.equal((await worker.send('GET', config.serverPath)).status, 200);
    const perPage = providerKey === 'acme' ? '50' : '200';
    const pageUrls = worker.calls.filter((call) => call.startsWith('GET ' + config.serverPath + '?'));
    assert.equal(pageUrls.length, 2);
    pageUrls.forEach((call, index) => {
      const query = new URL('https://fixture.test' + call.slice(4)).searchParams;
      assert.equal(query.get('page'), String(index + 1));
      assert.equal(query.get('per_page'), perPage);
    });
  });

  test(`${providerKey}: a native total beyond the rows seen fails closed`, async (t) => {
    const worker = await fixture(t, providerKey, {
      list: () =>
        Response.json(
          providerKey === 'acme'
            ? { servers: [], meta: { pagination: { total_entries: 1, last_page: 1, next_page: null } } }
            : { droplets: [], meta: { total: 1 } },
        ),
    });
    assert.deepEqual(await worker.send('GET', config.serverPath), {
      status: 502,
      data: { error: 'inventory_incomplete' },
    });
    const request = leaseBody(providerKey, 'c');
    assert.equal((await worker.send('POST', leasePath, request)).status, 502);
    await worker.control.runDue(
      'UPDATE leases SET nextAttemptAt = 0 WHERE leaseId = ?',
      request.leaseId,
    );
    const detail = await worker.send('GET', leasePath + '/' + request.leaseId);
    assert.equal(detail.status, 200);
    assert.equal(detail.data.lease.state, 'creating');
    assert.equal(detail.data.lease.lastError, 'provider_unavailable');
    assert.equal(detail.data.lease.absenceConfirmedAt, null);
  });

  test(`${providerKey}: a single page is complete without a next marker`, async (t) => {
    const worker = await fixture(t, providerKey, {
      pageCap: 2,
    });
    const response = await worker.send('GET', config.serverPath);
    assert.equal(response.status, 200);
    assert.equal(response.data[config.collection].length, 1);
    assert.equal(worker.listCalls(), 1);
  });
}
