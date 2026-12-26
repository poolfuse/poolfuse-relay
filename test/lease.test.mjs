import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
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
        async query(sql, ...bindings) {
          return this.ctx.storage.sql.exec(sql, ...bindings).toArray();
        }
        async clearAlarm() {
          await this.ctx.storage.deleteAlarm();
        }
        async failNextAlarm() {
          const storage = this.ctx.storage;
          const original = storage.setAlarm;
          storage.setAlarm = () => {
            storage.setAlarm = original;
            throw new Error('Alarm failure fixture');
          };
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

const createBody = (suffix = 'a') => {
  const leaseId = 'l' + suffix.repeat(31);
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
const detail = (input) => routes + '/' + input.leaseId;
const sha256 = async (value) =>
  Buffer.from(await crypto.subtle.digest('SHA-256', value)).toString('hex');

async function fixture(t, options = {}) {
  const key = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify']);
  const raw = await crypto.subtle.exportKey('raw', key.publicKey);
  const keyId = await sha256(raw);
  const persistence = options.persist ? await mkdtemp(join(tmpdir(), 'byok-lease-')) : undefined;
  const calls = [];
  const native = {
    server: null,
    create: null,
    delete: null,
    list: null,
    exact: null,
  };
  let worker;
  let control;

  async function start() {
    worker = new Miniflare({
      modules: true,
      script: bundle.text,
      compatibilityDate: '2026-03-13',
      durableObjects: { RELAY_STATE: { className: 'RelayState', useSQLite: true } },
      durableObjectsPersist: persistence,
      bindings: {
        PROVIDER: 'acme',
        ...packBindings('acme'),
        ALLOWED_PLANS: '118',
        ALLOWED_REGIONS: 'hel1',
        MAX_SERVERS: String(options.maxServers ?? 1),
        // The lease_managed fence guards native work, which only exists with host mode on.
        LEASE_ONLY: 'false',
        REQUIRED_LABEL: 'managed-by=monovps',
        SENTINEL_ID: '91',
        CLOUD_API_TOKEN: 'provider-fixture',
        MONOVPS_PUBLIC_KEY: Buffer.from(raw).toString('base64'),
        MONOVPS_CONNECTION_ID: connectionId,
        ...(options.minTtl ? { LEASE_MIN_TTL_SECONDS: String(options.minTtl) } : {}),
        ...(options.maxTtl ? { LEASE_MAX_TTL_SECONDS: String(options.maxTtl) } : {}),
      },
      outboundService: async (request) => {
        const url = new URL(request.url);
        assert.equal(url.origin, 'https://api.acme.invalid');
        assert.equal(request.headers.get('authorization'), 'Bearer provider-fixture');
        assert.equal(request.headers.has('x-monovps-signature'), false);
        calls.push(request.method + ' ' + url.pathname + url.search);
        if (url.pathname === '/v1/images/101')
          return Response.json({ image: { id: 101, type: 'system' } });
        if (url.pathname === servers && request.method === 'POST') {
          const body = await request.json();
          if (native.create) return native.create(body);
          native.server = { ...body, id: 41 };
          return Response.json({ server: native.server, action: { id: 51 } }, { status: 201 });
        }
        if (url.pathname === servers) {
          if (native.list) return native.list(url);
          assert.equal(url.searchParams.get('page'), '1');
          assert.equal(url.searchParams.get('per_page'), '50');
          const matches =
            url.searchParams.get('label_selector') ===
            'mcbp-lease=' + native.server?.labels['mcbp-lease'];
          return Response.json({ servers: matches && native.server ? [native.server] : [] });
        }
        if (url.pathname === servers + '/41' && request.method === 'DELETE') {
          if (native.delete) return native.delete();
          native.server = null;
          return new Response(null, { status: 204 });
        }
        if (url.pathname === servers + '/41' && request.method === 'GET') {
          if (native.exact) return native.exact();
          return native.server
            ? Response.json({ server: native.server })
            : new Response(null, { status: 404 });
        }
        return new Response(null, { status: 404 });
      },
    });
    const namespace = await worker.getDurableObjectNamespace('RELAY_STATE');
    control = namespace.getByName('relay');
  }

  await start();
  t.after(async () => {
    await worker.dispose();
    if (persistence) await rm(persistence, { recursive: true, force: true });
  });

  return {
    calls,
    native,
    get control() {
      return control;
    },
    /** Unsigned capability probe, kept separate so signed responses keep their exact shape. */
    async info() {
      const response = await worker.dispatchFetch(
        new URL('/v1/info?nonce=' + crypto.randomUUID().replaceAll('-', ''), origin).href,
      );
      return { status: response.status, data: await response.json(), headers: response.headers };
    },
    async restart() {
      await worker.dispose();
      await start();
    },
    async send(method, path, data, options = {}) {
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
          'x-monovps-signature': options.badSignature ? 'invalid' : signature.toString('base64'),
          'x-monovps-policy-hash': info.policyHash,
        },
      });
      return { status: response.status, data: await response.json() };
    },
  };
}

async function lease(worker, input) {
  const response = await worker.send('GET', detail(input));
  assert.equal(response.status, 200);
  return response.data.lease;
}

async function due(worker, input, expiresAt) {
  if (expiresAt === undefined)
    await worker.control.runDue(
      'UPDATE leases SET nextAttemptAt = 0 WHERE leaseId = ?',
      input.leaseId,
    );
  else
    await worker.control.runDue(
      'UPDATE leases SET expiresAt = ?, nextAttemptAt = 0 WHERE leaseId = ?',
      expiresAt,
      input.leaseId,
    );
}

async function health(worker) {
  const response = await worker.send('GET', routes + '/health');
  assert.equal(response.status, 200);
  return response.data;
}

async function rejects(promise, status, error) {
  assert.deepEqual(await promise, { status, data: { error } });
}

test('policy hash includes effective lease TTL limits', async (t) => {
  const defaultRelay = await fixture(t);
  const restrictedRelay = await fixture(t, { minTtl: 600 });
  const path = '/v1/info?nonce=' + '1'.repeat(32);
  const original = await defaultRelay.send('GET', path);
  const restricted = await restrictedRelay.send('GET', path);
  assert.equal(original.data.packId, 'acme');
  assert.equal(original.data.packVersion, '1.0.0');
  assert.notEqual(original.data.policyHash, restricted.data.policyHash);
});

test('advertises a narrowed lease maximum in the capability header', async (t) => {
  const worker = await fixture(t, { maxTtl: 86_400 });
  const info = await worker.info();
  assert.equal(info.status, 200);
  assert.equal(info.headers.get('x-monovps-lease-max-ttl-seconds'), '86400');
  // The bound is a header; the signed body stays readable by older control planes.
  assert.equal(info.data.leaseMaxTtlSeconds, undefined);
});

test('signs lease routes, reserves and schedules before POST, and runs a repeated dispatch once', async (t) => {
  const worker = await fixture(t);
  const input = createBody();
  const info = await worker.info();
  assert.equal(info.data.version, '2.5.0');
  // The lease bound is a capability header, not a field of the signed body.
  assert.equal(info.headers.get('x-monovps-lease-max-ttl-seconds'), '2592000');
  assert.equal(info.data.leaseMaxTtlSeconds, undefined);
  assert.deepEqual(Object.keys(info.data).sort(), [
    'guardrails',
    'keyId',
    'packId',
    'packVersion',
    'policyHash',
    'provider',
    'publicKey',
    'relayId',
    'sentinelId',
    'version',
  ]);
  let release;
  const hold = new Promise((resolve) => {
    release = resolve;
  });
  let entered;
  const providerCalled = new Promise((resolve) => {
    entered = resolve;
  });
  worker.native.create = async (body) => {
    entered();
    await hold;
    worker.native.server = { ...body, id: 41 };
    return Response.json({ server: worker.native.server }, { status: 201 });
  };
  await rejects(
    worker.send('GET', routes, undefined, { badSignature: true }),
    401,
    'invalid_signature',
  );
  await rejects(
    worker.send('POST', routes, { tooLarge: 'a'.repeat(128 * 1024) }),
    413,
    'request_too_large',
  );
  const nonce = 'd'.repeat(32);
  const first = worker.send('POST', routes, input, { nonce });
  await providerCalled;
  try {
    const before = await lease(worker, input);
    assert.equal(before.state, 'creating');
    assert.equal(before.serverId, null);
    assert.equal(before.expiresAt - before.createdAt, 900_000);
    assert.equal((await health(worker)).alarmAt, before.nextAttemptAt);
    assert.deepEqual(await worker.control.query('SELECT name, id FROM servers'), [
      { name: input.create.name, id: null },
    ]);
  } finally {
    release();
  }

  const repeated = worker.send('POST', routes, input);
  const created = await first;
  assert.equal(created.status, 201);
  const { lease: active, native } = created.data;
  assert.equal(active.state, 'active');
  assert.equal(active.serverId, '41');
  assert.deepEqual(active.reserve, input.reserve);
  assert.equal(native.server.id, 41);
  assert.deepEqual(await repeated, { status: 200, data: { lease: active } });
  await rejects(worker.send('POST', routes, input, { nonce }), 409, 'replay');
  await rejects(
    worker.send('POST', routes, { ...input, requestId: 'r' + 'c'.repeat(62) }),
    409,
    'lease_conflict',
  );
  assert.equal(worker.calls.filter((call) => call === 'POST ' + servers).length, 1);
  assert.equal((await health(worker)).alarmAt, active.expiresAt);
});

test('fails closed when alarm arming fails and allows safe retry without a stranded slot', async (t) => {
  const worker = await fixture(t);
  const input = createBody();
  await worker.control.failNextAlarm();
  await rejects(worker.send('POST', routes, input), 503, 'lease_alarm_unavailable');
  assert.equal(worker.calls.includes('POST ' + servers), false);
  assert.deepEqual(await worker.control.query('SELECT id FROM servers'), []);
  await rejects(worker.send('GET', detail(input)), 404, 'lease_not_found');
  assert.equal((await worker.send('POST', routes, input)).status, 201);
});

test('keeps a 502 create intent across restart, recovers by exact label, and reaps on a real alarm', async (t) => {
  // A Miniflare restart can take 4–5s under CI load, so the lease must outlive the boot
  // (a 3s TTL raced the restart itself and expired before health(worker) could read it).
  const worker = await fixture(t, { persist: true, minTtl: 8 });
  const input = { ...createBody(), ttlSeconds: 8 };
  worker.native.create = (body) => {
    worker.native.server = { ...body, id: 41 };
    return new Response(null, { status: 502 });
  };
  await rejects(worker.send('POST', routes, input), 502, 'create_outcome_unknown');
  assert.equal((await lease(worker, input)).state, 'creating');
  await worker.restart();
  const afterRestart = await lease(worker, input);
  assert.equal(afterRestart.state, 'creating');
  assert.equal(afterRestart.serverId, null);
  // The boot re-arm nudges the stored deadline by one millisecond; a runtime that
  // rehydrates a persisted deadline only registers a timer for a changed value.
  const rearmed = (await health(worker)).alarmAt;
  assert.ok(
    rearmed === afterRestart.expiresAt || rearmed === afterRestart.expiresAt + 1,
    String(rearmed),
  );

  // The boot re-arm nudges the deadline by one millisecond so a runtime that rehydrated
  // the stored value still registers a live timer and reaps on a real alarm, exactly as
  // production does. Poll until that alarm fires rather than mutating the deadline.
  // The window spans the widened TTL plus a slow CI boot: the restart itself consumes
  // part of it, and the reaper must still get its turn after the deadline passes.
  const until = Date.now() + 20_000;
  let row;
  do {
    await sleep(100);
    row = await lease(worker, input);
  } while (Date.now() < until && row.state !== 'deleted');
  assert.equal(row.state, 'deleted');
  assert.equal(row.serverId, '41');
  assert.ok(row.absenceConfirmedAt >= row.expiresAt);
  const selector = new URLSearchParams({
    label_selector: 'mcbp-lease=' + input.leaseId,
    page: '1',
    per_page: '50',
  });
  assert.deepEqual(worker.calls.slice(-4), [
    'GET ' + servers + '/41',
    'DELETE ' + servers + '/41',
    'GET ' + servers + '/41',
    'GET ' + servers + '?' + selector,
  ]);
  assert.deepEqual(await worker.control.query('SELECT id FROM servers'), []);
});

test('the reaper deletes a server whose ledger-owned IP is not adoptable', async (t) => {
  const worker = await fixture(t, { minTtl: 1 });
  const input = { ...createBody('d'), ttlSeconds: 1 };
  // The receipt names both Primary IPs, so the ledger owns them even though the pack's
  // adoptIf check cannot pass for an IPv6 with auto_delete:false (the fixture's primary-IP
  // read is a 404). A reaper that ignored ledger ownership would halt instead of deleting.
  worker.native.create = (body) => {
    worker.native.server = {
      ...body,
      id: 41,
      public_net: { ipv4: { id: 9 }, ipv6: { id: 10 } },
    };
    return Response.json({ server: worker.native.server, action: { id: 51 } }, { status: 201 });
  };
  assert.equal((await worker.send('POST', routes, input)).status, 201);
  await sleep(1_100);
  await due(worker, input, Date.now() - 1);
  const row = await lease(worker, input);
  assert.equal(row.state, 'deleted');
  assert.equal(worker.calls.includes('DELETE ' + servers + '/41'), true);
  // The IPv6 was authorized by the ledger row, not by an adoption read.
  assert.equal(worker.calls.includes('GET /v1/primary_ips/10'), false);
});

test('re-arms an overdue lease when the alarm was lost across a restart', async (t) => {
  const worker = await fixture(t, { persist: true, minTtl: 1 });
  const input = { ...createBody('c'), ttlSeconds: 1 };
  assert.equal((await worker.send('POST', routes, input)).status, 201);
  await worker.control.clearAlarm();
  await sleep(1_200);
  await worker.restart();
  const until = Date.now() + 7000;
  let row;
  do {
    await sleep(50);
    row = await lease(worker, input);
  } while (Date.now() < until && row.state !== 'deleted');
  assert.equal(row.state, 'deleted');
  assert.ok(
    worker.calls.some(
      (call) =>
        call.startsWith('GET ' + servers + '?') &&
        decodeURIComponent(call).includes('label_selector=mcbp-lease=' + input.leaseId),
    ),
    JSON.stringify(worker.calls),
  );
});

test('releases a slot only on complete absence, and deletes a proven server whose marker it lost', async (t) => {
  const worker = await fixture(t);
  const input = createBody();
  assert.equal((await worker.send('POST', routes, input)).status, 201);
  worker.native.delete = () => new Response(null, { status: 504 });
  worker.native.exact = () => new Response(null, { status: 404 });
  await due(worker, input, Date.now() - 1);
  const first = await lease(worker, input);
  assert.equal(first.state, 'deleting');
  assert.equal(first.deleteAttempts, 1);
  // A refused server delete is named by its answer, like a refused item delete.
  assert.equal(first.lastError, 'provider_delete_unavailable');
  assert.ok(first.nextAttemptAt - Date.now() > 29_000);
  await rejects(worker.send('POST', routes, createBody('b')), 403, 'server_limit');

  worker.native.delete = () => new Response(null, { status: 404 });
  await due(worker, input);
  assert.equal((await lease(worker, input)).lastError, 'provider_delete_pending');
  assert.deepEqual(await worker.control.query('SELECT id FROM servers'), [{ id: '41' }]);

  // The exact row still answers, but without this lease's marker. This lease was proven (it
  // was `active` on that server), so the teardown goes on and deletes it: a marker the
  // provider stopped reporting never keeps a server this lease finished on alive. What still
  // decides is the server's own absence: while the row answers, the lease stays `deleting`
  // and the slot stays counted, and only the exact `404` settles it.
  let deleted = 0;
  worker.native.server = { ...worker.native.server, labels: {} };
  worker.native.exact = () =>
    worker.native.server
      ? Response.json({ server: worker.native.server })
      : new Response(null, { status: 404 });
  worker.native.delete = () => {
    deleted += 1;
    worker.native.server = null;
    return new Response(null, { status: 204 });
  };
  await due(worker, input, Date.now() - 1);
  // The teardown settled on a delete whose answer was not proof yet: its absence read is
  // what proves it, and the alarm that follows settles the lease.
  await due(worker, input, Date.now() - 1);
  const settled = await lease(worker, input);
  // Each re-issued delete is the recipe restarting after its absence read saw a live row;
  // the exact server is absent now, so it settles, and the server it deleted is gone.
  assert.ok(deleted >= 1);
  assert.equal(settled.state, 'deleted', JSON.stringify(settled));
  // The final state names that the server went without the marker its create wrote.
  assert.equal(settled.lastError, 'teardown_server_unproven');
  assert.ok(settled.absenceConfirmedAt > 0);
  assert.deepEqual(await worker.control.query('SELECT id FROM servers'), []);
  const status = await health(worker);
  assert.equal(status.needsAttention, 0);
  assert.deepEqual(await worker.send('DELETE', detail(input)), {
    status: 200,
    data: { lease: settled },
  });
});

test('re-arms after an unexpected alarm exception and after a provider 5xx', async (t) => {
  const worker = await fixture(t);
  const input = createBody();
  assert.equal((await worker.send('POST', routes, input)).status, 201);
  const active = await lease(worker, input);
  await worker.control.query(
    `CREATE TRIGGER fail_reaper BEFORE UPDATE ON leases WHEN NEW.state = 'deleted'
      BEGIN SELECT RAISE(ABORT, 'Sync storage failure fixture'); END`,
  );
  await due(worker, input, Date.now() - 1);
  const failed = await health(worker);
  assert.equal(failed.lastReaperError, 'reaper_failed');
  assert.ok(failed.alarmAt > Date.now());
  assert.ok(failed.lastReaperRunAt >= active.createdAt);
  assert.equal(worker.native.server, null);
  const interrupted = await lease(worker, input);
  assert.equal(interrupted.state, 'deleting');
  assert.equal(interrupted.deleteAttempts, 1);
  assert.ok(interrupted.nextAttemptAt > Date.now());
  assert.deepEqual(await worker.control.query('SELECT id FROM servers'), [{ id: '41' }]);

  await worker.control.query('DROP TRIGGER fail_reaper');
  worker.native.delete = () => new Response(null, { status: 500 });
  await due(worker, input);
  const deleting = await lease(worker, input);
  assert.equal(deleting.state, 'deleting');
  assert.equal(deleting.lastError, 'provider_delete_unavailable');
  assert.equal((await health(worker)).alarmAt, deleting.nextAttemptAt);
});

test('retrying a revoked token stays overdue and keeps retrying, never parked for a person', async (t) => {
  const worker = await fixture(t);
  const input = createBody();
  assert.equal((await worker.send('POST', routes, input)).status, 201);
  worker.native.delete = () => new Response(null, { status: 401 });
  const expired = Date.now() - 300_100;
  // Every attempt is still `deleting`, names the provider answer and is overdue. The wait
  // climbs 30s, 60s, 120s, 300s, then never more than 15 minutes, for as long as the answer
  // keeps coming: the relay never stops trying to delete a server that is ours.
  const waits = [30, 60, 120, 300, 900, 900, 900, 900];
  for (const [index, seconds] of waits.entries()) {
    const start = Date.now();
    await due(worker, input, expired);
    const row = await lease(worker, input);
    assert.equal(row.state, 'deleting');
    assert.equal(row.deleteAttempts, index + 1);
    // The delete is ordered after its exact server read, so the revoked credential answers
    // that read first: a refused step is named the same way a refused delete is.
    assert.equal(row.lastError, 'provider_delete_credentials');
    assert.equal(row.overdue, true);
    assert.ok(row.nextAttemptAt >= start + seconds * 1000, `${index}: ${row.nextAttemptAt - start}`);
    assert.ok(row.nextAttemptAt <= Date.now() + seconds * 1000, `${index}: ${row.nextAttemptAt - start}`);
    // Nothing is ever settled over the server that is still there.
    assert.equal(row.absenceConfirmedAt, null);
    assert.equal(row.pruneAt, undefined);
    assert.deepEqual(await worker.control.query('SELECT id FROM servers'), [{ id: '41' }]);
  }
  assert.equal((await health(worker)).lastReaperError, 'provider_delete_credentials');
  const status = await health(worker);
  assert.equal(status.protocol, '2.5.0');
  assert.equal(status.active, 0);
  assert.equal(status.deleting, 1);
  assert.equal(status.needsAttention, 0);
});

test('a server the lease cannot prove is its own is the one lease parked for a person', async (t) => {
  const worker = await fixture(t, { minTtl: 1 });
  const input = { ...createBody('c'), ttlSeconds: 1 };
  assert.equal((await worker.send('POST', routes, input)).status, 201);
  // The server was never proven this lease's own (its create answer was never followed to
  // an `active` row), so its live marker decides — and it carries none.
  await worker.control.query('UPDATE leases SET serverProven = 0, state = ? WHERE leaseId = ?', 'creating', input.leaseId);
  worker.native.server = { ...worker.native.server, labels: {} };
  await due(worker, input, Date.now() - 1);
  const row = await lease(worker, input);
  assert.equal(row.state, 'needs_attention');
  assert.equal(row.lastError, 'teardown_ownership_lost');
  assert.deepEqual(await worker.control.query('SELECT id FROM servers'), [{ id: '41' }]);
});

test('makes only a definitive rejection plus an empty label lookup terminal and prunes it at retention', async (t) => {
  const worker = await fixture(t);
  const input = createBody();
  worker.native.create = () => new Response(null, { status: 422 });
  await rejects(worker.send('POST', routes, input), 502, 'create_outcome_unknown');
  assert.equal((await lease(worker, input)).state, 'creating');
  worker.native.list = () => new Response(null, { status: 500 });
  await due(worker, input);
  assert.equal((await lease(worker, input)).state, 'creating');
  worker.native.list = null;
  await due(worker, input);
  const beforePrune = (await worker.control.query('SELECT pruneAt FROM leases'))[0].pruneAt;
  assert.ok(beforePrune > Date.now() + 29 * 24 * 60 * 60 * 1000);
  assert.equal((await lease(worker, input)).state, 'failed');
  assert.deepEqual(await worker.control.query('SELECT id FROM servers'), []);
  assert.equal((await health(worker)).alarmAt, beforePrune);
  await worker.control.runDue('UPDATE leases SET pruneAt = 0 WHERE leaseId = ?', input.leaseId);
  await rejects(worker.send('GET', detail(input)), 404, 'lease_not_found');

  worker.native.create = () => new Response(null, { status: 429 });
  await rejects(worker.send('POST', routes, input), 502, 'create_outcome_unknown');
  await due(worker, input);
  assert.equal((await lease(worker, input)).state, 'creating');
  await due(worker, input, Date.now() - 1);
  assert.equal((await lease(worker, input)).state, 'deleted');
});

test('bounds TTLs, paginates, and rejects passthrough writes to leases before and after recovery', async (t) => {
  const worker = await fixture(t, { maxServers: 2 });
  const input = createBody();
  for (const ttlSeconds of [299, 2_592_001, 300.5, '300'])
    await rejects(worker.send('POST', routes, { ...input, ttlSeconds }), 403, 'lease_ttl');
  assert.equal(worker.calls.length, 0);
  await rejects(worker.send('POST', servers, input.create), 403, 'lease_managed');
  await rejects(
    worker.send('POST', routes, { ...input, create: { ...input.create, name: 'different' } }),
    403,
    'create_guardrails',
  );
  worker.native.create = (body) => {
    if (body.labels['mcbp-lease'] === input.leaseId) {
      worker.native.server = { ...body, id: 41 };
      return new Response(null, { status: 503 });
    }
    return Response.json({ server: { ...body, id: 42 } }, { status: 201 });
  };
  await rejects(worker.send('POST', routes, input), 502, 'create_outcome_unknown');
  const denied = [
    ['DELETE', servers + '/41', undefined],
    ['POST', servers + '/41/actions/poweroff', {}],
    ['POST', servers + '/41/actions/rebuild', { image: 101 }],
  ];
  for (const [method, path, body] of denied)
    await rejects(worker.send(method, path, body), 403, 'lease_managed');
  await due(worker, input);
  assert.equal((await lease(worker, input)).state, 'active');
  const callCount = worker.calls.length;
  for (const [method, path, body] of denied)
    await rejects(worker.send(method, path, body), 403, 'lease_managed');
  assert.equal(worker.calls.length, callCount);

  const second = { ...createBody('b'), ttlSeconds: 7200 };
  assert.equal((await worker.send('POST', routes, second)).status, 201);
  const page = await worker.send('GET', routes + '?state=active&limit=1');
  assert.equal(page.data.leases[0].leaseId, input.leaseId);
  assert.equal(page.data.nextCursor, input.leaseId);
  const last = await worker.send(
    'GET',
    routes + '?state=active&limit=1&cursor=' + page.data.nextCursor,
  );
  assert.equal(last.data.leases[0].leaseId, second.leaseId);
  assert.equal(last.data.nextCursor, null);
  await rejects(worker.send('GET', routes + '?limit=101'), 400, 'invalid_query');

  worker.native.delete = () => new Response(null, { status: 503 });
  const requested = await worker.send('DELETE', detail(input));
  assert.equal(requested.status, 202);
  assert.equal(requested.data.lease.state, 'deleting');
  const repeated = await worker.send('DELETE', detail(input));
  assert.equal(repeated.status, 202);
  assert.equal(repeated.data.lease.deleteRequestedAt, requested.data.lease.deleteRequestedAt);
});
