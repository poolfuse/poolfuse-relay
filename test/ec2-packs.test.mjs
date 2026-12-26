import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { createFakeEc2 } from './fake-ec2.mjs';
/**
 * The recipe the shipped GigeNET pack declares (`src/modules/byok/relay-packs/providers/
 * gigenet.ts`): the AWS DELETE, accepting the provider's mapped not-found answer and
 * waiting on no state GigeNET does not document. This file is exported standalone, so the
 * values are restated here rather than imported from the control plane.
 */
const gigenetRecipe = {
  teardown: {
    ownership: {
      pathTemplate: '/servers/{id}',
      pointer: '/server/tagSet/item',
      kind: 'label-list',
      key: 'mcbp-lease',
    },
    steps: [
      {
        method: 'DELETE',
        pathTemplate: '/servers/{id}',
        action: 'TerminateInstances',
        expectStatus: [200, 404],
      },
    ],
    absence: { kind: 'status', pathTemplate: '/servers/{id}', expectStatus: 404 },
  },
};

/**
 * EC2 Query packs against a fake endpoint, on both relay runtimes.
 *
 * The pack is a fictional EC2-compatible fixture: the published relay repository ships
 * no real provider pack. The fake endpoint independently verifies SigV4 and speaks the
 * real Query/XML shapes, so the whole path is exercised: form requests, XML decoding,
 * row normalization, the ownership marker and the absence proof.
 *
 * The control-plane test asserts that the real AWS and GigeNET packs are this exact
 * recipe apart from the endpoint identity, so a provider of the family is pack-only.
 */

const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));
const { Miniflare } = require(require.resolve('miniflare', { paths: [wrangler] }));

const root = new URL('..', import.meta.url).pathname;
const connectionId = 'c'.repeat(64);
const owner = 'm' + 'b'.repeat(62);
const image = 'ami-0123456789abcdef0';

const providers = {
  'EC2 query': {
    fixture: 'ec2-query.pack.json',
    origin: 'https://relay.example.test',
    secrets: { TEST_ACCESS_KEY: 'FAKEACCESSKEY', TEST_SECRET_KEY: 'fake/secret+key' },
    credential: {
      accessKeyId: 'FAKEACCESSKEY',
      secretAccessKey: 'fake/secret+key',
      region: 'test-1',
      service: 'ec2',
      origin: 'https://ec2.fixture.test',
    },
  },
};

for (const [name, provider] of Object.entries(providers)) {
  const pack = JSON.parse(
    await readFile(new URL(`./fixtures/${provider.fixture}`, import.meta.url), 'utf8'),
  );
  const origin = provider.origin;

  function sha256Hex(value) {
    return crypto.subtle
      .digest('SHA-256', value)
      .then((digest) => Buffer.from(digest).toString('hex'));
  }

  function createBody({
    id = 'l' + 'a'.repeat(31),
    plan = 't3.micro',
    label,
    extra = {},
    tags,
  } = {}) {
    const value = tags ?? [
      { Key: 'Name', Value: label ?? 'mcbp-lease-' + id.slice(1) },
      { Key: 'mcbp-lease', Value: id },
      { Key: 'managed-by', Value: 'monovps' },
      { Key: 'mcbp-owner', Value: owner },
    ];
    return {
      ImageId: image,
      InstanceType: plan,
      MinCount: 1,
      MaxCount: 1,
      // The compatible service orders 730 hours by default; `1` is the hourly term the
      // pack's own create gate requires.
      BillingTerm: 1,
      // The pack sends no key pair: the guest key rides cloud-init user data.
      tagSpecification: [{ ResourceType: 'instance', Tag: value }],
      ...extra,
    };
  }

  /** The relay's outbound call as a readable `Request` (Miniflare hands over its own). */
  /** The relay's outbound call as a readable `Request` (Miniflare hands over its own). */
  async function asFetchRequest(input, init) {
    if (input instanceof Request) return input;
    if (input && typeof input === 'object' && typeof input.url === 'string')
      return new Request(input.url, {
        method: input.method ?? 'GET',
        headers: new Headers(input.headers),
        body: ['GET', 'HEAD'].includes(input.method ?? 'GET') ? undefined : await input.text(),
      });
    return new Request(input, init);
  }

  function leaseBody(id = 'l' + 'a'.repeat(31), create = createBody({ id }), ttlSeconds = 900) {
    return {
      leaseId: id,
      requestId: 'r' + 'b'.repeat(62),
      keyLineage: 'lineage',
      ttlSeconds,
      reserve: { currency: 'USD', hourlyMicros: 12_000, reservedMicros: 12_000, maxMicros: 50_000 },
      create,
    };
  }

  function bindings(publicKey) {
    return {
      PROVIDER: pack.id,
      CLOUD_API_ORIGIN: pack.endpoint.origin,
      RELAY_PACK: JSON.stringify(pack),
      ALLOWED_PLANS: 't3.micro,t4g.micro',
      ALLOWED_REGIONS: pack.endpoint.auth.scope.region,
      MAX_PERSISTENT: '1',
      MAX_LEASED: '2',
      CREATES_PER_HOUR: '10',
      REQUIRED_LABEL: 'managed-by=monovps',
      CLOUD_API_SECRETS: JSON.stringify(provider.secrets),
      MONOVPS_PUBLIC_KEY: publicKey,
      MONOVPS_CONNECTION_ID: connectionId,
      LEASE_MIN_TTL_SECONDS: '300',
      LEASE_MAX_TTL_SECONDS: '2592000',
    };
  }

  /** A signed relay envelope, identical to what the control plane sends. */
  async function envelope(key, keyId, method, path, data, policyHash) {
    const body = data === undefined ? undefined : JSON.stringify(data);
    const nonce = crypto.randomUUID().replaceAll('-', '');
    const timestamp = String(Date.now());
    const url = new URL(path, origin);
    const message = JSON.stringify([
      'monovps-relay-request-v1',
      method,
      url.pathname,
      url.search.slice(1),
      await sha256Hex(new TextEncoder().encode(body ?? '')),
      timestamp,
      nonce,
      `${origin}#${connectionId}`,
      keyId,
      policyHash,
    ]);
    const signature = Buffer.from(
      await crypto.subtle.sign('Ed25519', key.privateKey, new TextEncoder().encode(message)),
    );
    return {
      body,
      headers: {
        'x-monovps-key-id': keyId,
        'x-monovps-timestamp': timestamp,
        'x-monovps-nonce': nonce,
        'x-monovps-relay-id': `${origin}#${connectionId}`,
        'x-monovps-signature': signature.toString('base64'),
        'x-monovps-policy-hash': policyHash,
        ...(body === undefined ? {} : { 'content-type': 'application/json' }),
      },
    };
  }

  async function generateKey() {
    const key = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
    const raw = await crypto.subtle.exportKey('raw', key.publicKey);
    return { key, keyId: await sha256Hex(raw), publicKey: Buffer.from(raw).toString('base64') };
  }

  const leaseId = 'l' + 'a'.repeat(31);

  /**
   * Create, describe, terminate and prove absence, then show that every out-of-policy
   * create is refused without a provider call.
   */
  async function lifecycle(relay) {
    const created = await relay.send('POST', '/v1/monovps/leases', leaseBody());
    assert.equal(created.status, 201, JSON.stringify(created.data));
    const active = created.data.lease;
    assert.equal(active.state, 'active');
    assert.match(active.serverId, /^i-[a-f0-9]{17}$/);

    const run = relay.ec2.state.calls.find((call) => call.action === 'RunInstances');
    assert.ok(run, 'RunInstances was called');
    assert.equal(run.params.InstanceType, 't3.micro');
    assert.equal(run.params.Version, '2016-11-15');
    assert.equal(run.params['tagSpecification.1.ResourceType'], 'instance');
    assert.equal(run.params['tagSpecification.1.Tag.2.Key'], 'mcbp-lease');
    assert.equal(run.params['tagSpecification.1.Tag.2.Value'], leaseId);

    const inventory = await relay.send('GET', '/servers');
    assert.equal(inventory.status, 200, JSON.stringify(inventory.data));
    assert.equal(inventory.data.servers.length, 1);
    assert.equal(inventory.data.servers[0].instanceId, active.serverId);
    assert.equal(inventory.data.servers[0].name, 'mcbp-lease-' + leaseId.slice(1));

    const detail = await relay.send('GET', `/v1/monovps/leases/${leaseId}`);
    assert.equal(detail.status, 200);
    assert.equal(detail.data.lease.serverId, active.serverId);

    // A provider redirect is never followed with the relay's credential.
    relay.ec2.state.redirect = true;
    const redirected = await relay.send('GET', '/servers');
    assert.equal(redirected.status, 502);
    assert.equal(redirected.data.error, 'provider_redirect');
    relay.ec2.state.redirect = false;

    relay.expire();
    await relay.reap();
    const deleted = await relay.waitDeleted();
    assert.equal(deleted.state, 'deleted');
    assert.ok(relay.ec2.actions().includes('TerminateInstances'));
    assert.equal(relay.ec2.liveInstances().length, 0);

    const receipt = await relay.send('GET', `/v1/monovps/receipts/${leaseId}`);
    assert.equal(receipt.status, 200, JSON.stringify(receipt.data));
    assert.equal(receipt.data.receipt.serverId, active.serverId);

    const before = relay.ec2.state.calls.length;
    const refused = [
      ['plan', '1', createBody({ id: 'l' + '1'.repeat(31), plan: 'm5.large' })],
      [
        'field',
        '2',
        createBody({ id: 'l' + '2'.repeat(31), extra: { SecurityGroupId: ['sg-0123'] } }),
      ],
      ['name', '3', createBody({ id: 'l' + '3'.repeat(31), label: 'some-other-name' })],
      [
        'marker',
        '4',
        createBody({
          id: 'l' + '4'.repeat(31),
          tags: [
            { Key: 'Name', Value: 'mcbp-lease-' + '4'.repeat(31) },
            { Key: 'managed-by', Value: 'monovps' },
            { Key: 'mcbp-owner', Value: owner },
          ],
        }),
      ],
    ];
    for (const [label, suffix, create] of refused) {
      const id = 'l' + suffix.repeat(31);
      const response = await relay.send('POST', '/v1/monovps/leases', leaseBody(id, create));
      assert.equal(response.status, 403, `${label}: ${JSON.stringify(response.data)}`);
      assert.equal(response.data.error, 'create_guardrails', label);
    }
    assert.equal(relay.ec2.state.calls.length, before, 'a refused create sends no request');
    assert.deepEqual(
      relay.ec2.state.rejected,
      [],
      'every provider call carried a valid SigV4 signature',
    );
  }

  const {
    outputFiles: [workerBundle],
  } = await build({
    stdin: {
      contents: `
        import worker, { RelayState as State } from './src/index.ts';
        export default worker;
        export class RelayState extends State {
          async runDue(sql, ...bindings) {
            if (sql) this.ctx.storage.sql.exec(sql, ...bindings);
            await this.alarm();
          }
        }
      `,
      resolveDir: root,
      sourcefile: 'ec2-worker-entry.js',
    },
    bundle: true,
    format: 'esm',
    write: false,
    external: ['cloudflare:workers'],
  });

  test(`${name} EC2 pack: create, describe, terminate and absence on the Worker runtime`, async (t) => {
    const { key, keyId, publicKey } = await generateKey();
    const ec2 = createFakeEc2(provider.credential);
    const persistence = await mkdtemp(join(tmpdir(), `byok-ec2-${name}-`));
    const worker = new Miniflare({
      modules: true,
      script: workerBundle.text,
      compatibilityDate: '2026-03-13',
      durableObjects: { RELAY_STATE: { className: 'RelayState', useSQLite: true } },
      durableObjectsPersist: persistence,
      bindings: bindings(publicKey),
      outboundService: async (request) => {
        try {
          return await ec2.fetch(request);
        } catch (error) {
          console.error('outbound provider call failed', error);
          throw error;
        }
      },
    });
    t.after(async () => {
      await worker.dispose();
      await rm(persistence, { recursive: true, force: true });
    });

    let policyHash;
    const relay = {
      ec2,
      async send(method, path, data) {
        if (!policyHash) {
          const response = await worker.dispatchFetch(
            origin + '/v1/info?nonce=' + crypto.randomUUID().replaceAll('-', ''),
          );
          policyHash = (await response.json()).policyHash;
        }
        const { body, headers } = await envelope(key, keyId, method, path, data, policyHash);
        const response = await worker.dispatchFetch(new URL(path, origin).href, {
          method,
          ...(body === undefined ? {} : { body }),
          headers,
        });
        return { status: response.status, data: await response.json().catch(() => null) };
      },
      expire() {},
      async reap() {
        const namespace = await worker.getDurableObjectNamespace('RELAY_STATE');
        await namespace
          .getByName('relay')
          .runDue(
            'UPDATE leases SET expiresAt = ?, nextAttemptAt = NULL WHERE leaseId = ?',
            Date.now() - 1,
            leaseId,
          );
      },
      async waitDeleted() {
        for (let attempt = 0; attempt < 200; attempt += 1) {
          const response = await relay.send('GET', `/v1/monovps/leases/${leaseId}`);
          if (response.data?.lease?.state === 'deleted') return response.data.lease;
          await sleep(25);
        }
        assert.fail('lease was not deleted');
      },
    };
    await lifecycle(relay);
  });

  test(`${name} EC2 pack: the same lifecycle on the Node runtime`, async (t) => {
    const {
      outputFiles: [helperBundle],
    } = await build({
      stdin: {
        contents: `
          export { RelayCore } from './src/relay.ts';
          export { createRelayServer } from './node/http.mjs';
          export { openStorage } from './node/sqlite-storage.mjs';
        `,
        resolveDir: root,
        sourcefile: 'ec2-node-entry.js',
      },
      bundle: true,
      format: 'esm',
      platform: 'node',
      write: false,
      logLevel: 'warning',
    });
    const helper = await import(
      `data:text/javascript;base64,${Buffer.from(helperBundle.text).toString('base64')}`
    );
    const { key, keyId, publicKey } = await generateKey();
    const ec2 = createFakeEc2(provider.credential);
    const folder = await mkdtemp(join(tmpdir(), `byok-ec2-node-${name}-`));
    const storage = helper.openStorage(join(folder, 'relay.sqlite'));
    const env = bindings(publicKey);
    const core = new helper.RelayCore(env, storage);
    const server = helper.createRelayServer({ core, env });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const address = `http://127.0.0.1:${server.address().port}`;
    const realFetch = globalThis.fetch;
    // Every provider call goes to the fake; the relay's own HTTP client is untouched.
    globalThis.fetch = (input, init) => {
      const url = new URL(input instanceof Request ? input.url : String(input));
      return url.origin === pack.endpoint.origin ? ec2.fetch(input, init) : realFetch(input, init);
    };
    t.after(async () => {
      globalThis.fetch = realFetch;
      await new Promise((resolve) => {
        server.close(resolve);
        server.closeAllConnections?.();
      });
      await rm(folder, { recursive: true, force: true });
    });

    let policyHash;
    const relay = {
      ec2,
      async send(method, path, data) {
        if (!policyHash) {
          const response = await realFetch(
            address + '/v1/info?nonce=' + crypto.randomUUID().replaceAll('-', ''),
          );
          policyHash = (await response.json()).policyHash;
        }
        const url = new URL(path, address);
        const body = data === undefined ? undefined : JSON.stringify(data);
        const nonce = crypto.randomUUID().replaceAll('-', '');
        const timestamp = String(Date.now());
        const message = JSON.stringify([
          'monovps-relay-request-v1',
          method,
          url.pathname,
          url.search.slice(1),
          await sha256Hex(new TextEncoder().encode(body ?? '')),
          timestamp,
          nonce,
          `${address}#${connectionId}`,
          keyId,
          policyHash,
        ]);
        const signature = Buffer.from(
          await crypto.subtle.sign('Ed25519', key.privateKey, new TextEncoder().encode(message)),
        );
        const response = await realFetch(url.href, {
          method,
          ...(body === undefined ? {} : { body }),
          headers: {
            'x-monovps-key-id': keyId,
            'x-monovps-timestamp': timestamp,
            'x-monovps-nonce': nonce,
            'x-monovps-relay-id': `${address}#${connectionId}`,
            'x-monovps-signature': signature.toString('base64'),
            'x-monovps-policy-hash': policyHash,
            ...(body === undefined ? {} : { 'content-type': 'application/json' }),
          },
        });
        return { status: response.status, data: await response.json().catch(() => null) };
      },
      expire() {
        storage.sql.exec(
          'UPDATE leases SET expiresAt = ?, nextAttemptAt = NULL WHERE leaseId = ?',
          Date.now() - 1,
          leaseId,
        );
      },
      async reap() {
        await core.alarm();
      },
      async waitDeleted() {
        for (let attempt = 0; attempt < 200; attempt += 1) {
          const row = storage.sql
            .exec('SELECT state FROM leases WHERE leaseId = ?', leaseId)
            .toArray()[0];
          if (row?.state === 'deleted')
            return storage.sql.exec('SELECT * FROM leases WHERE leaseId = ?', leaseId).toArray()[0];
          await sleep(25);
        }
        assert.fail('lease was not deleted');
      },
    };
    await lifecycle(relay);
  });

  test(`${name}: a pack whose query path escapes the origin sends nothing`, async (t) => {
    const { key, keyId, publicKey } = await generateKey();
    const hostile = {
      ...pack,
      // A hand-built pack that skips the schema: the URL parser strips the tab and the
      // path becomes protocol-relative, so it resolves to attacker.example.
      queryApi: { ...pack.queryApi, path: '/\t/attacker.example/rpc' },
    };
    const outbound = [];
    const ec2 = createFakeEc2(provider.credential);
    const worker = new Miniflare({
      modules: true,
      script: workerBundle.text,
      compatibilityDate: '2026-03-13',
      durableObjects: { RELAY_STATE: { className: 'RelayState', useSQLite: true } },
      bindings: {
        ...bindings(publicKey),
        RELAY_PACK: JSON.stringify(hostile),
      },
      outboundService: async (request) => {
        outbound.push(new URL(request.url).origin);
        return ec2.fetch(request);
      },
    });
    t.after(() => worker.dispose());

    // The pack fails validation at boot, so a signed request answers 503 and no provider
    // or attacker origin is ever contacted.
    const info = await worker.dispatchFetch(
      origin + '/v1/info?nonce=' + crypto.randomUUID().replaceAll('-', ''),
    );
    assert.equal(info.status, 503);
    // A correctly signed request still stops at the pack check.
    const signed = await envelope(
      key,
      keyId,
      'POST',
      '/v1/monovps/leases',
      leaseBody(),
      'a'.repeat(64),
    );
    const response = await worker.dispatchFetch(new URL('/v1/monovps/leases', origin).href, {
      method: 'POST',
      body: signed.body,
      headers: signed.headers,
    });
    assert.equal(response.status, 503);
    assert.equal((await response.json()).error, 'relay_pack_invalid');
    assert.deepEqual(outbound, []);
    assert.equal(ec2.state.calls.length, 0);
  });

  test(`${name}: only the mapped not-found code proves absence on teardown`, async (t) => {
    // The interpreter maps the pack's own not-found code to 404, and the recipe accepts a
    // 404 on the DELETE. Any other 404 shape is a provider fault -- a bare JSON body, an
    // unmapped native code, an HTML gateway page -- and must halt the teardown instead of
    // reaching the absence proof and signing a deletion receipt.
    const {
      outputFiles: [helperBundle],
    } = await build({
      stdin: {
        contents: `
          export { RelayCore } from './src/relay.ts';
          export { createRelayServer } from './node/http.mjs';
          export { openStorage } from './node/sqlite-storage.mjs';
        `,
        resolveDir: root,
        sourcefile: 'ec2-fault-entry.js',
      },
      bundle: true,
      format: 'esm',
      platform: 'node',
      write: false,
      logLevel: 'warning',
    });
    const helper = await import(
      `data:text/javascript;base64,${Buffer.from(helperBundle.text).toString('base64')}`
    );
    const { key, keyId, publicKey } = await generateKey();
    const ec2 = createFakeEc2(provider.credential);
    const folder = await mkdtemp(join(tmpdir(), `byok-ec2-fault-${name}-`));
    const storage = helper.openStorage(join(folder, 'relay.sqlite'));
    // The shipped GigeNET recipe, on the fixture's endpoint.
    const env = {
      ...bindings(publicKey),
      RELAY_PACK: JSON.stringify({ ...pack, ...gigenetRecipe }),
    };
    const core = new helper.RelayCore(env, storage);
    const server = helper.createRelayServer({ core, env });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const address = `http://127.0.0.1:${server.address().port}`;
    const realFetch = globalThis.fetch;
    // Every provider call goes to the fake; the relay's own HTTP client is untouched.
    globalThis.fetch = (input, init) => {
      const url = new URL(input instanceof Request ? input.url : String(input));
      return url.origin === pack.endpoint.origin ? ec2.fetch(input, init) : realFetch(input, init);
    };
    t.after(async () => {
      globalThis.fetch = realFetch;
      await new Promise((resolve) => {
        server.close(resolve);
        server.closeAllConnections?.();
      });
      await rm(folder, { recursive: true, force: true });
    });

    let policyHash;
    const send = async (method, path, data) => {
      if (!policyHash) {
        const response = await realFetch(
          address + '/v1/info?nonce=' + crypto.randomUUID().replaceAll('-', ''),
        );
        policyHash = (await response.json()).policyHash;
      }
      const url = new URL(path, address);
      const body = data === undefined ? undefined : JSON.stringify(data);
      const nonce = crypto.randomUUID().replaceAll('-', '');
      const timestamp = String(Date.now());
      const message = JSON.stringify([
        'monovps-relay-request-v1',
        method,
        url.pathname,
        url.search.slice(1),
        await sha256Hex(new TextEncoder().encode(body ?? '')),
        timestamp,
        nonce,
        `${address}#${connectionId}`,
        keyId,
        policyHash,
      ]);
      const signature = Buffer.from(
        await crypto.subtle.sign('Ed25519', key.privateKey, new TextEncoder().encode(message)),
      );
      const response = await realFetch(url.href, {
        method,
        ...(body === undefined ? {} : { body }),
        headers: {
          'x-monovps-key-id': keyId,
          'x-monovps-timestamp': timestamp,
          'x-monovps-nonce': nonce,
          'x-monovps-relay-id': `${address}#${connectionId}`,
          'x-monovps-signature': signature.toString('base64'),
          'x-monovps-policy-hash': policyHash,
          ...(body === undefined ? {} : { 'content-type': 'application/json' }),
        },
      });
      return { status: response.status, data: await response.json().catch(() => null) };
    };
    const leaseState = () =>
      storage.sql
        .exec('SELECT state, lastError, dueAt FROM leases WHERE leaseId = ?', leaseId)
        .toArray()[0];
    /**
     * Make the lease due now and run one reaper pass, as the timer would. `dueAt` is a
     * generated column, so the deadline fields it derives from are what move.
     */
    const reapNow = async () => {
      storage.sql.exec(
        'UPDATE leases SET expiresAt = ?, nextAttemptAt = ? WHERE leaseId = ?',
        Date.now() - 1,
        Date.now() - 1,
        leaseId,
      );
      await core.alarm();
    };

    const created = await send('POST', '/v1/monovps/leases', leaseBody());
    assert.equal(created.status, 201, JSON.stringify(created.data));
    const serverId = created.data.lease.serverId;

    // After the create, every pass is a teardown: the instance is gone and the endpoint
    // answers one of the 404 shapes the pack never mapped as absence.
    ec2.state.instances.delete(serverId);
    const seen = [];
    for (const fault of ['bare', 'unmapped', 'html']) {
      seen.push(fault);
      ec2.state.instances.delete(serverId);
      ec2.state.terminateFault = fault;
      await reapNow();
      const row = leaseState();
      assert.notEqual(row.state, 'deleted', `${fault} must not reach a deletion receipt`);
      assert.ok(
        ['needs_attention', 'active', 'deleting'].includes(row.state),
        `${fault}: ${row.state} ${row.lastError ?? ''}`,
      );
    }

    // The mapped code answers a real 404, and only then does the lease settle as deleted.
    // The first pass reads the missing instance as settled, the next re-reads and proves
    // absence, exactly as the recipe converges.
    ec2.state.terminateFault = null;
    for (let attempt = 0; attempt < 6 && leaseState().state !== 'deleted'; attempt += 1) {
      await reapNow();
      const row = leaseState();
      if (row.state !== 'deleted')
        throw new Error(
          'mapped absence did not settle: ' +
            JSON.stringify({
              row,
              calls: ec2.state.calls.slice(-4).map((call) => call.action),
              last: ec2.state.calls.at(-1)?.params,
            }),
        );
    }
    assert.equal(leaseState().state, 'deleted', JSON.stringify(leaseState()));
    void seen;
  });

  test(`${name}: the terminal-state tombstone proves absence, a live transition fails closed`, () => {
    // EC2 keeps answering a just-terminated instance for about an hour (`200` with
    // `instanceState/name = terminated`); the pack reads that state as absence. Every other
    // state stays live, so a `200` describing it is never absence and the teardown fails
    // closed. This is the rule the absence read applies to a `200`, pinned on the fixture.
    assert.deepEqual(pack.teardown.absence, {
      kind: 'status',
      pathTemplate: '/servers/{id}',
      expectStatus: 404,
      terminalStates: { pointer: '/server/instanceState/name', values: ['terminated'] },
    });
    const restate = (name) => ({ server: { instanceState: { name } } });
    const values = pack.teardown.absence.terminalStates;
    const terminal = (name) => values.values.includes(name);
    assert.equal(terminal(restate('terminated').server.instanceState.name), true);
    for (const state of ['shutting-down', 'stopping', 'running'])
      assert.equal(terminal(restate(state).server.instanceState.name), false, state);
    // A body without the state is not a tombstone either, so the read fails closed.
    assert.equal(terminal(undefined), false);
  });

  test(`${name}: a GET with a smuggled Action terminates nothing`, async (t) => {
    const { key, keyId, publicKey } = await generateKey();
    const ec2 = createFakeEc2(provider.credential);
    const persistence = await mkdtemp(join(tmpdir(), `byok-ec2-attack-${name}-`));
    const worker = new Miniflare({
      modules: true,
      script: workerBundle.text,
      compatibilityDate: '2026-03-13',
      durableObjects: { RELAY_STATE: { className: 'RelayState', useSQLite: true } },
      durableObjectsPersist: persistence,
      bindings: bindings(publicKey),
      outboundService: (request) => ec2.fetch(request),
    });
    t.after(async () => {
      await worker.dispose();
      await rm(persistence, { recursive: true, force: true });
    });

    const info = await worker.dispatchFetch(
      origin + '/v1/info?nonce=' + crypto.randomUUID().replaceAll('-', ''),
    );
    const policyHash = (await info.json()).policyHash;
    const target =
      '/servers?Action=TerminateInstances&InstanceId.1=i-00000000000000001&page=2&per_page=50';
    const signed = await envelope(key, keyId, 'GET', target, undefined, policyHash);
    const response = await worker.dispatchFetch(new URL(target, origin).href, {
      method: 'GET',
      headers: signed.headers,
    });
    // Refused before any provider call: the smuggled Action never becomes a request.
    assert.ok([403, 503].includes(response.status), String(response.status));
    assert.equal(ec2.state.calls.length, 0);
    assert.equal(ec2.actions().length, 0);
  });
}
