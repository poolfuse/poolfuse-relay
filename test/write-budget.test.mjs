import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createRequire } from 'node:module';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { packBindings } from './packs.mjs';

/**
 * The 80% daily SQLite row-write circuit breaker (`DECISIONS.md §1.8`).
 *
 * A relay that spent the whole Workers Free row-write ceiling on admission would leave
 * the TTL reaper and the local emergency reap without a writable database. These cases
 * boot the real Worker bundle and a fake provider, spend the counter with real signed
 * creates, and prove that admission stops at 80% while every teardown path still runs.
 *
 * They also prove the counter is durable: a Durable Object is evicted between requests,
 * and a sparse fleet that writes fewer than the periodic flush window must recover its
 * count instead of restarting at zero on every wake-up.
 */
const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { Miniflare } = require(require.resolve('miniflare', { paths: [wrangler] }));
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));
const origin = 'https://relay.example.test';
const providerOrigin = 'https://api.acme.invalid';
const connectionId = 'c'.repeat(64);
const relayId = origin + '#' + connectionId;
const leasePath = '/v1/monovps/leases';
const emergencyPath = '/v1/monovps/emergency/reap';
const emergencyHeader = 'x-monovps-emergency-token';
const budgetCode = 'relay_daily_write_budget_nearing_limit';
const relayRoot = new URL('..', import.meta.url).pathname;

const {
  outputFiles: [bundle],
} = await build({
  stdin: {
    contents: `import worker, { RelayState as State } from './src/index.ts';
      export default worker;
      export class RelayState extends State {
        async budget() {
          return this.core.writeBudgetStatus();
        }
        async advanceDay(now) {
          this.core.writeBudgetClock(() => now);
          this.core.leaseClock({ now: () => now });
        }
        async runDue(sql, ...bindings) {
          if (sql) this.ctx.storage.sql.exec(sql, ...bindings);
          await this.alarm();
        }
        async nonceRows() {
          return this.ctx.storage.sql.exec('SELECT COUNT(*) AS count FROM nonces').one().count;
        }
      }`,
    resolveDir: relayRoot,
  },
  bundle: true,
  format: 'esm',
  write: false,
  external: ['cloudflare:workers'],
});

// The ceiling parser is a pure function; bundle it on its own so its refusals are
// asserted directly instead of only through a Durable Object boot failure.
const {
  outputFiles: [budgetBundle],
} = await build({
  stdin: {
    contents: `export {
      dailyWriteLimit,
      defaultDailySqlWriteLimit,
      minimumDailySqlWriteLimit,
    } from './src/write-budget.ts';`,
    resolveDir: relayRoot,
  },
  bundle: true,
  format: 'esm',
  write: false,
});
const { dailyWriteLimit, defaultDailySqlWriteLimit, minimumDailySqlWriteLimit } = await import(
  'data:text/javascript;base64,' + Buffer.from(budgetBundle.text).toString('base64')
);

// The read-replay window is a pure class; bundling relay.ts alone lets the bounded-window
// cases exercise it directly, past the 4096-entry cap, without signing 4097 requests.
const {
  outputFiles: [nonceBundle],
} = await build({
  stdin: {
    contents: `export { ReadNonceWindow } from './src/relay.ts';`,
    resolveDir: relayRoot,
  },
  bundle: true,
  format: 'esm',
  write: false,
});
const { ReadNonceWindow } = await import(
  'data:text/javascript;base64,' + Buffer.from(nonceBundle.text).toString('base64')
);

const sha256 = async (value) =>
  Buffer.from(await crypto.subtle.digest('SHA-256', value)).toString('hex');
const owner = 'm' + 'a'.repeat(62);
const labels = { 'managed-by': 'monovps', 'mcbp-owner': owner };

/** The error a call refuses with, whether it throws synchronously or rejects. */
async function failure(run) {
  try {
    return { value: await run(), error: null };
  } catch (error) {
    return { value: null, error };
  }
}

/** A fictional provider: lease-marked servers, deletes that settle, nothing else. */
function fakeProvider() {
  const state = { servers: new Map(), calls: [], nextId: 41 };
  const page = (rows) =>
    Response.json({
      servers: rows,
      meta: {
        pagination: { page: 1, per_page: 50, last_page: 1, next_page: null, total_entries: rows.length },
      },
    });
  const dispatch = async (request) => {
    const url = new URL(request.url);
    if (url.origin !== providerOrigin)
      throw new Error(`Relay called a non-provider origin: ${url.origin}`);
    const path = url.pathname;
    state.calls.push(`${request.method} ${path}`);
    if (path === '/v1/images/101')
      return Response.json({ image: { id: 101, type: 'system', status: 'available' } });
    if (path === '/v1/servers' && request.method === 'GET') {
      let rows = [...state.servers.values()];
      const selector = url.searchParams.get('label_selector');
      if (selector !== null) {
        const [key, value] = selector.split('=');
        rows = rows.filter((server) => server.labels?.[key] === value);
      }
      return page(rows);
    }
    if (path === '/v1/servers' && request.method === 'POST') {
      const body = await request.json();
      const id = state.nextId++;
      const server = { ...body, id, status: 'running' };
      state.servers.set(id, server);
      return Response.json({ server, action: { id: 51 } }, { status: 201 });
    }
    const match = /^\/v1\/servers\/([1-9][0-9]*)$/.exec(path);
    if (match) {
      const id = Number(match[1]);
      if (request.method === 'GET')
        return state.servers.has(id)
          ? Response.json({ server: state.servers.get(id) })
          : new Response(null, { status: 404 });
      if (request.method === 'DELETE') {
        if (!state.servers.has(id)) return new Response(null, { status: 404 });
        state.servers.delete(id);
        return new Response(null, { status: 204 });
      }
    }
    return new Response(null, { status: 404 });
  };
  return { state, dispatch };
}

/**
 * One relay instance. `options.persist` keeps the Durable Object's SQLite and key/value
 * state on disk, so disposing the instance and starting another one over the same path
 * is the eviction this suite has to survive; `options.keyPair` keeps the client key stable
 * across that restart.
 */
async function fixture(t, env = {}, options = {}) {
  const keyPair =
    options.keyPair ?? (await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']));
  const raw = await crypto.subtle.exportKey('raw', keyPair.publicKey);
  const keyId = await sha256(raw);
  const fake = fakeProvider();
  const worker = new Miniflare({
    modules: true,
    script: bundle.text,
    compatibilityDate: '2026-03-13',
    durableObjects: { RELAY_STATE: { className: 'RelayState', useSQLite: true } },
    // Both the shared root and the Durable Object plugin path: the platform-only option
    // is what actually keeps this object's SQLite and key/value state on disk.
    ...(options.persist
      ? { persist: options.persist, durableObjectsPersist: options.persist }
      : {}),
    bindings: {
      PROVIDER: 'acme',
      ...packBindings('acme'),
      ALLOWED_PLANS: '118',
      ALLOWED_REGIONS: 'hel1',
      MAX_LEASED: '10',
      CREATES_PER_HOUR: '1000',
      REQUIRED_LABEL: 'managed-by=monovps',
      SENTINEL_ID: '91',
      CLOUD_API_TOKEN: 'provider-fixture',
      MONOVPS_PUBLIC_KEY: Buffer.from(raw).toString('base64'),
      MONOVPS_CONNECTION_ID: connectionId,
      ...env,
    },
    outboundService: fake.dispatch,
  });
  if (options.dispose !== false) t.after(async () => await worker.dispose());

  async function send(method, path, data, options = {}) {
    const body = data && JSON.stringify(data);
    const info = await (
      await worker.dispatchFetch(
        new URL('/v1/info?nonce=' + crypto.randomUUID().replaceAll('-', ''), origin).href,
      )
    ).json();
    const nonce = options.nonce ?? crypto.randomUUID().replaceAll('-', '');
    const timestamp = options.timestamp ?? String(Date.now());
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

  /** The unsigned local teardown: only the customer-held token authorizes it. */
  async function reap(headers = {}) {
    const response = await worker.dispatchFetch(new URL(emergencyPath, origin).href, {
      method: 'POST',
      headers,
    });
    const text = await response.text();
    return {
      status: response.status,
      data: text ? JSON.parse(text) : null,
      errorHeader: response.headers.get('x-monovps-relay-error'),
    };
  }

  const control = (await worker.getDurableObjectNamespace('RELAY_STATE')).getByName('relay');
  return { fake, send, reap, worker, control };
}

function leaseFor(leaseId, requestId) {
  return {
    leaseId,
    requestId,
    keyLineage: 'lineage',
    ttlSeconds: 900,
    reserve: { currency: 'USD', hourlyMicros: 12_000, reservedMicros: 12_000, maxMicros: 50_000 },
    create: {
      name: 'mcbp-lease-' + leaseId.slice(1),
      flavor: '118',
      zone: 'hel1',
      image: 101,
      ssh_keys: [12],
      labels: { ...labels, 'mcbp-lease': leaseId },
    },
  };
}

function leaseBody(suffix) {
  return leaseFor('l' + suffix.repeat(31), 'r' + suffix.repeat(62));
}

const suffixFor = (index) => '0123456789abcdef'[index];

/** A distinct lease per index, beyond the sixteen single-letter suffixes. */
function leaseAt(index) {
  const token = index.toString(16).padStart(31, '0');
  return leaseFor('l' + token, 'r' + token + token);
}

/** Create leases until the breaker refuses one; returns the admitted bodies. */
async function trip(worker, limit = 10) {
  const admitted = [];
  for (let index = 0; index < limit; index += 1) {
    const body = leaseBody(suffixFor(index));
    const response = await worker.send('POST', leasePath, body);
    if (response.status === 503) {
      assert.equal(response.data.error, budgetCode);
      return { admitted, refusal: response };
    }
    assert.equal(response.status, 201, JSON.stringify(response.data));
    admitted.push(body);
  }
  assert.fail(`the breaker never tripped after ${limit} creates`);
}

test('below 80% of the daily row-write ceiling, lease creates succeed', async (t) => {
  const worker = await fixture(t, { RELAY_DAILY_SQL_WRITE_LIMIT: '1000' });
  const first = await worker.send('POST', leasePath, leaseBody('a'));
  assert.equal(first.status, 201, JSON.stringify(first.data));
  const second = await worker.send('POST', leasePath, leaseBody('b'));
  assert.equal(second.status, 201, JSON.stringify(second.data));

  const budget = await worker.control.budget();
  assert.equal(budget.dailyWriteLimit, 1000);
  assert.equal(budget.breakerWrites, 800);
  assert.equal(budget.tripped, false);
  // Real signed creates wrote real rows through the metered seam.
  assert.ok(budget.dailyWritesUsed > 0);
  assert.ok(budget.dailyWritesUsed < budget.breakerWrites);

  const health = await worker.send('GET', leasePath + '/health');
  assert.equal(health.status, 200);
  assert.equal(health.data.dailyWriteLimit, 1000);
  assert.ok(health.data.dailyWritesUsed > 0);
  assert.equal(health.data.dailyWriteBudgetTripped, false);
});

test('at 80% it refuses new lease and persistent creates with 503 and the budget details', async (t) => {
  const worker = await fixture(t, { RELAY_DAILY_SQL_WRITE_LIMIT: '100' });
  const { admitted, refusal } = await trip(worker);
  assert.ok(admitted.length >= 1);

  assert.equal(refusal.status, 503);
  assert.equal(refusal.errorHeader, budgetCode);
  assert.equal(refusal.data.error, budgetCode);
  assert.equal(refusal.data.details.dailyWriteLimit, 100);
  assert.ok(refusal.data.details.dailyWritesUsed >= 80);
  assert.match(refusal.data.details.resetsAtUtc, /^\d{4}-\d{2}-\d{2}T00:00:00\.000Z$/);

  const budget = await worker.control.budget();
  assert.equal(budget.tripped, true);
  assert.ok(budget.dailyWritesUsed >= budget.breakerWrites);
  const health = await worker.send('GET', leasePath + '/health');
  assert.equal(health.data.dailyWriteBudgetTripped, true);

  // A replay of an already-admitted lease is still answered: it writes nothing new.
  const replay = await worker.send('POST', leasePath, admitted[0]);
  assert.equal(replay.status, 200);
  assert.equal(replay.data.lease.leaseId, admitted[0].leaseId);

  // A brand-new lease is refused, and no provider call is made for it.
  const calls = worker.fake.state.calls.length;
  const denied = await worker.send('POST', leasePath, leaseBody('f'));
  assert.equal(denied.status, 503);
  assert.equal(denied.data.error, budgetCode);
  assert.equal(worker.fake.state.calls.length, calls);
});

test('while tripped, persistent server and volume creates are refused', async (t) => {
  const worker = await fixture(t, {
    LEASE_ONLY: 'false',
    MAX_PERSISTENT: '3',
    MAX_VOLUMES: '5',
    RELAY_DAILY_SQL_WRITE_LIMIT: '100',
  });
  await trip(worker);

  const server = await worker.send('POST', '/v1/servers', {
    name: 'mcbp-persistent',
    flavor: '118',
    zone: 'hel1',
    image: 101,
    ssh_keys: [12],
    labels,
  });
  assert.equal(server.status, 503);
  assert.equal(server.data.error, budgetCode);
  assert.equal(server.data.details.dailyWriteLimit, 100);

  const volume = await worker.send('POST', '/v1/volumes', {
    name: 'mcbp-volume',
    zone: 'hel1',
    size: 10,
    labels: { 'mcbp-owner': owner },
  });
  assert.equal(volume.status, 503);
  assert.equal(volume.data.error, budgetCode);
});

test('while tripped, DELETE, the alarm reaper and the local reap still delete and confirm 404', async (t) => {
  const token = 'e'.repeat(43);
  const worker = await fixture(t, {
    OPERATOR_EMERGENCY_TOKEN: token,
    RELAY_DAILY_SQL_WRITE_LIMIT: '120',
  });
  const { admitted } = await trip(worker);
  const [first, second] = admitted;
  assert.ok(first && second, 'two leases are needed for the teardown cases');

  // 1. Signed DELETE is always admitted.
  const requested = await worker.send('DELETE', leasePath + '/' + first.leaseId);
  assert.equal(requested.status, 202, JSON.stringify(requested.data));
  await worker.control.runDue();
  const afterDelete = await worker.send('GET', leasePath + '/' + first.leaseId);
  assert.equal(afterDelete.status, 200);
  assert.equal(afterDelete.data.lease.state, 'deleted');
  assert.ok(afterDelete.data.lease.absenceConfirmedAt > 0);
  // The provider answered 404 for the exact server: the fake keeps no row for it.
  assert.equal(worker.fake.state.servers.size, admitted.length - 1);

  // 2. The TTL alarm reaper is always admitted, even with the breaker tripped.
  await worker.control.runDue(
    'UPDATE leases SET expiresAt = ?, nextAttemptAt = 0 WHERE leaseId = ?',
    Date.now() - 1000,
    second.leaseId,
  );
  const afterReap = await worker.send('GET', leasePath + '/' + second.leaseId);
  assert.equal(afterReap.status, 200);
  assert.equal(afterReap.data.lease.state, 'deleted');
  assert.ok(afterReap.data.lease.absenceConfirmedAt > 0);
  assert.equal(worker.fake.state.servers.size, admitted.length - 2);
  assert.ok(
    ![...worker.fake.state.servers.values()].some(
      (server) => server.labels?.['mcbp-lease'] === second.leaseId,
    ),
  );

  const stillTripped = await worker.control.budget();
  assert.equal(stillTripped.tripped, true);
});

test('while tripped, the local emergency reap deletes and confirms 404', async (t) => {
  const token = 'e'.repeat(43);
  const worker = await fixture(t, {
    OPERATOR_EMERGENCY_TOKEN: token,
    RELAY_DAILY_SQL_WRITE_LIMIT: '100',
  });
  const { admitted } = await trip(worker);
  assert.ok(admitted.length >= 1);
  assert.ok(worker.fake.state.servers.size >= 1);

  const reaped = await worker.reap({ [emergencyHeader]: token });
  assert.equal(reaped.status, 200, JSON.stringify(reaped.data));
  assert.equal(reaped.data.confirmed, true);
  assert.equal(reaped.data.remaining, 0);
  assert.equal(worker.fake.state.servers.size, 0);
  for (const result of reaped.data.reaped)
    assert.equal(result.conclusion, 'deleted');

  const budget = await worker.control.budget();
  assert.equal(budget.tripped, true);
});

test('the counter resets on the next UTC day', async (t) => {
  const worker = await fixture(t, { RELAY_DAILY_SQL_WRITE_LIMIT: '100' });
  await trip(worker);
  const before = await worker.control.budget();
  assert.equal(before.tripped, true);
  const usedToday = before.dailyWritesUsed;

  // 25 hours later is a new UTC day: the counter starts over and admission resumes.
  await worker.control.advanceDay(Date.now() + 25 * 60 * 60 * 1000);
  const rolled = await worker.control.budget();
  assert.equal(rolled.tripped, false);
  assert.ok(rolled.dailyWritesUsed < usedToday);
  assert.equal(rolled.dailyWritesUsed, 0);

  const created = await worker.send('POST', leasePath, leaseBody('e'));
  assert.equal(created.status, 201, JSON.stringify(created.data));
  assert.equal(created.data.lease.leaseId, leaseBody('e').leaseId);
});

test('a set ceiling must be an integer of at least 100: zero, off and unlimited are refused', async (t) => {
  // `DECISIONS.md §1.8` requires the breaker and the 20% teardown reserve it protects, so
  // a value that would switch it off (or reserve less than one teardown) is refused
  // instead of silently disabling admission control.
  for (const value of ['0', 'off', 'unlimited', 'disabled', '99', '-500', '1.5', 'lots', 'infinity'])
    assert.throws(
      () => dailyWriteLimit({ RELAY_DAILY_SQL_WRITE_LIMIT: value }),
      /RELAY_DAILY_SQL_WRITE_LIMIT must be an integer of at least 100/,
      value,
    );

  assert.equal(dailyWriteLimit({}), defaultDailySqlWriteLimit);
  assert.equal(dailyWriteLimit({ RELAY_DAILY_SQL_WRITE_LIMIT: '   ' }), defaultDailySqlWriteLimit);
  assert.equal(dailyWriteLimit({ RELAY_DAILY_SQL_WRITE_LIMIT: ' 250000 ' }), 250_000);
  assert.equal(
    dailyWriteLimit({ RELAY_DAILY_SQL_WRITE_LIMIT: String(minimumDailySqlWriteLimit) }),
    minimumDailySqlWriteLimit,
  );

  // A relay deployed with a refused ceiling fails closed: the Durable Object cannot boot,
  // so no create is served with the breaker switched off.
  for (const value of ['0', 'unlimited']) {
    const worker = await fixture(t, { RELAY_DAILY_SQL_WRITE_LIMIT: value }, { dispose: false });
    try {
      const booted = await failure(() => worker.control.budget());
      assert.ok(booted.error, `${value} booted the relay`);
      assert.match(String(booted.error.message), /RELAY_DAILY_SQL_WRITE_LIMIT/, value);

      const served = await failure(() =>
        worker.worker.dispatchFetch(new URL('/v1/info?nonce=' + 'a'.repeat(32), origin).href),
      );
      if (served.error) {
        assert.match(String(served.error.message), /RELAY_DAILY_SQL_WRITE_LIMIT/, value);
      } else {
        // The Worker reports a boot fault as unavailable; either shape fails closed.
        assert.equal(served.value.status, 503, value);
        assert.equal((await served.value.json()).error, 'relay_unavailable', value);
      }
    } finally {
      // Miniflare re-raises the boot fault from dispose; it is the refusal already asserted.
      await worker.worker.dispose().catch(() => {});
    }
  }
});

test('raising the ceiling on Workers Paid keeps admission open and reports the raised numbers', async (t) => {
  const worker = await fixture(t, { RELAY_DAILY_SQL_WRITE_LIMIT: '5000000' });
  for (const suffix of ['a', 'b', 'c']) {
    const created = await worker.send('POST', leasePath, leaseBody(suffix));
    assert.equal(created.status, 201, JSON.stringify(created.data));
  }
  const budget = await worker.control.budget();
  assert.equal(budget.dailyWriteLimit, 5_000_000);
  assert.equal(budget.breakerWrites, 4_000_000);
  assert.equal(budget.tripped, false);
  assert.ok(budget.dailyWritesUsed > 0);
  assert.ok(budget.dailyWritesUsed < budget.breakerWrites);
});

test('a sparse fleet keeps its count across evictions below the flush window and still trips', async (t) => {
  const env = { MAX_LEASED: '100', CREATES_PER_HOUR: '1000', RELAY_DAILY_SQL_WRITE_LIMIT: '1000' };
  const keyPair = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const persist = await mkdtemp(path.join(tmpdir(), 'relay-eviction-'));
  t.after(() => rm(persist, { recursive: true, force: true, maxRetries: 3 }));

  let relay = await fixture(t, env, { keyPair, persist, dispose: false });
  t.after(async () => await relay.worker.dispose());

  /** The counter as an operator sees it, over the relay's own health response. */
  const usage = async () => {
    const health = await relay.send('GET', leasePath + '/health');
    assert.equal(health.status, 200, JSON.stringify(health.data));
    return {
      used: health.data.dailyWritesUsed,
      tripped: health.data.dailyWriteBudgetTripped,
    };
  };

  /** Evict the Durable Object: dispose it and start a new one over the same storage. */
  const evict = async () => {
    await relay.worker.dispose();
    relay = await fixture(t, env, { keyPair, persist, dispose: false });
  };

  let index = 0;
  const create = async () => {
    const body = leaseAt(index);
    const created = await relay.send('POST', leasePath, body);
    assert.equal(created.status, 201, JSON.stringify(created.data));
    index += 1;
    return body;
  };

  // Three creates per instance is a fraction of the old 512-row flush window and well
  // under the 80% breaker: the count only survives if the request boundary persisted it.
  // A fresh instance would otherwise report a count near zero on every wake-up.
  for (let round = 0; round < 3; round += 1) {
    for (let count = 0; count < 3; count += 1) await create();
    const before = await usage();
    assert.equal(before.tripped, false, `round ${round}`);
    assert.ok(before.used > 0, `round ${round} counted no writes`);
    assert.ok(
      before.used < 512,
      `round ${round} must stay below the periodic flush window (${before.used})`,
    );

    await evict();
    const restored = await usage();
    // Reads no longer write a nonce row, so the new instance must report exactly the
    // persisted count: anything behind is a lost counter, which is what this catches.
    assert.ok(
      restored.used >= before.used,
      `round ${round} lost the day's count across an eviction (${before.used} -> ${restored.used})`,
    );
    assert.ok(restored.used > 40, `round ${round} restored only ${restored.used} rows`);
    assert.equal(restored.tripped, false, `round ${round}`);
  }

  // Keep admitting across further evictions until the restored count trips the breaker.
  let refusal = null;
  for (let attempt = 0; attempt < 100 && !refusal; attempt += 1) {
    const created = await relay.send('POST', leasePath, leaseAt(index));
    if (created.status === 503) {
      refusal = created;
      break;
    }
    assert.equal(created.status, 201, JSON.stringify(created.data));
    index += 1;
    if (attempt > 0 && attempt % 8 === 0) {
      const before = await usage();
      await evict();
      const restored = await usage();
      assert.ok(restored.used >= before.used, 'lost the count mid-run');
    }
  }
  assert.ok(refusal, 'the breaker never tripped');
  assert.equal(refusal.data.error, budgetCode);

  const tripped = await usage();
  assert.equal(tripped.tripped, true);
  assert.ok(tripped.used >= Math.ceil(1000 * 0.8));

  // The tripped state is durable too: a fresh instance still refuses a brand-new lease.
  await evict();
  assert.equal((await usage()).tripped, true);
  const denied = await relay.send('POST', leasePath, leaseAt(index));
  assert.equal(denied.status, 503);
  assert.equal(denied.data.error, budgetCode);
});

test('signed reads write zero nonce rows, so a read flood cannot drain the reserve', async (t) => {
  const worker = await fixture(t, { RELAY_DAILY_SQL_WRITE_LIMIT: '100' });
  const { admitted } = await trip(worker);
  assert.ok(admitted.length >= 1, 'the breaker never tripped');

  const budget = await worker.control.budget();
  assert.equal(budget.tripped, true);
  const nonceRows = await worker.control.nonceRows();

  // Every read the control plane makes after the trip: the collection, an exact lease
  // and the reaper health. None may write a row, or the reserve is not reserved at all.
  assert.equal((await worker.send('GET', leasePath)).status, 200);
  for (const body of admitted)
    assert.equal((await worker.send('GET', leasePath + '/' + body.leaseId)).status, 200);
  for (let index = 0; index < 20; index += 1) {
    const health = await worker.send('GET', leasePath + '/health');
    assert.equal(health.status, 200);
    assert.equal(health.data.dailyWriteBudgetTripped, true);
  }

  const after = await worker.control.budget();
  assert.equal(after.dailyWritesUsed, budget.dailyWritesUsed);
  assert.equal(after.tripped, true);
  assert.equal(await worker.control.nonceRows(), nonceRows);
});

test('a replayed signed read is refused in memory without a row', async (t) => {
  const worker = await fixture(t);
  const nonce = crypto.randomUUID().replaceAll('-', '');
  const timestamp = String(Date.now());
  assert.equal(
    (await worker.send('GET', leasePath, undefined, { nonce, timestamp })).status,
    200,
  );
  const nonceRows = await worker.control.nonceRows();
  const replay = await worker.send('GET', leasePath, undefined, { nonce, timestamp });
  assert.equal(replay.status, 409);
  assert.equal(replay.errorHeader, 'replay');
  assert.equal(await worker.control.nonceRows(), nonceRows);
});

test('the read nonce window is bounded at 4096 live entries and evicts only the oldest', () => {
  // `expires` derives from the signature timestamp plus the relay's 60-second skew
  // window, so a live read nonce blocks a replay for that bound plus the retention.
  const now = Date.now();
  const expires = now + 60_000 + 1;
  const window = new ReadNonceWindow();
  for (let index = 0; index < 4096; index += 1)
    assert.equal(window.admit(`nonce-${index}`, expires, now), true, `admitted ${index}`);

  // A live nonce is a replay while its own window is open.
  assert.equal(window.admit('nonce-0', expires, now), false);

  // The 4097th live nonce keeps memory at the cap by evicting exactly the oldest entry.
  assert.equal(window.admit('nonce-4096', expires, now), true);
  // The newest live nonces stay replay-protected...
  assert.equal(window.admit('nonce-4096', expires, now), false);
  // ...while the evicted oldest nonce is admitted again: the documented bounded-window risk.
  assert.equal(window.admit('nonce-0', expires, now), true, 'the oldest live nonce was evicted');

  // Closed entries are pruned on overflow instead of growing the window any further.
  const stale = new ReadNonceWindow();
  const closed = now - 60_000 - 10 * 60_000 - 1;
  for (let index = 0; index < 4096; index += 1)
    assert.equal(stale.admit(`stale-${index}`, closed, now), true);
  assert.equal(stale.admit('fresh', expires, now + 60_000), true);
  // Every stale entry's window closed, so pruning dropped all of them with the overflow.
  assert.equal(stale.admit('stale-0', closed, now + 60_000), true);
});

test('a refused create writes no nonce row and no counter row', async (t) => {
  const worker = await fixture(t, { RELAY_DAILY_SQL_WRITE_LIMIT: '100' });
  await trip(worker);

  const budget = await worker.control.budget();
  const nonceRows = await worker.control.nonceRows();
  const denied = await worker.send('POST', leasePath, leaseAt(999));
  assert.equal(denied.status, 503);
  assert.equal(denied.data.error, budgetCode);

  const after = await worker.control.budget();
  assert.equal(after.dailyWritesUsed, budget.dailyWritesUsed);
  assert.equal(after.tripped, true);
  assert.equal(await worker.control.nonceRows(), nonceRows);
});
