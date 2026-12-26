import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { packBindings } from './packs.mjs';

// The published package version the CLI prints; the source of truth is `src/protocol.ts`.
const { version: relayVersion } = await import('../src/protocol.ts');

const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));
const root = new URL('..', import.meta.url).pathname;
const scratch = await mkdtemp(join(tmpdir(), 'relay-node-'));
const connectionId = 'c'.repeat(64);

async function bundle(contents, name) {
  const {
    outputFiles: [file],
  } = await build({
    stdin: { contents, resolveDir: root, sourcefile: `${name}-entry.js` },
    bundle: true,
    format: 'esm',
    platform: 'node',
    write: false,
    logLevel: 'warning',
  });
  const path = join(scratch, `${name}.mjs`);
  await writeFile(path, file.text);
  return path;
}

const helperPath = await bundle(
  `
    export { RelayCore } from './src/relay.ts';
    export { startRelay } from './node/server.mjs';
    export { createRelayServer, relayRequestTimeoutMs } from './node/http.mjs';
    export { acquireDatabaseLock, openStorage } from './node/sqlite-storage.mjs';
    export { createClock } from './node/clock.mjs';
    export { readConfig } from './node/config.mjs';
  `,
  'relay-helper',
);
const helper = await import(pathToFileURL(helperPath).href);
const cli = await bundle(`import './node/main.mjs';\n`, 'relay-cli');

const native = 'https://api.acme.invalid';
const servers = '/v1/servers';

function sha256(value) {
  return crypto.subtle.digest('SHA-256', value).then((digest) =>
    Buffer.from(digest).toString('hex'),
  );
}

/** The fake provider records every call and never touches a real API. */
function fakeProvider() {
  const realFetch = globalThis.fetch;
  const state = {
    server: null,
    other: { id: 99, name: 'unrelated', labels: { 'managed-by': 'monovps' } },
    otherDeleted: false,
    calls: [],
  };
  const fake = async (input, init = {}) => {
    const url = new URL(input instanceof Request ? input.url : input);
    if (url.origin !== native) return realFetch(input, init);
    const method = (init.method ?? 'GET').toUpperCase();
    state.calls.push(`${method} ${url.pathname}${url.search}`);
    if (url.pathname === '/v1/images/101')
      return Response.json({ image: { id: 101, type: 'system' } });
    if (url.pathname === '/v1/primary_ips/1' || url.pathname === '/v1/primary_ips/2')
      return new Response(null, { status: 404 });
    if (url.pathname === servers && method === 'POST') {
      const body = JSON.parse(init.body);
      state.server = { ...body, id: 41, public_net: {} };
      return Response.json({ server: state.server }, { status: 201 });
    }
    if (url.pathname === servers) {
      const selector = url.searchParams.get('label_selector') ?? '';
      const owner = selector.startsWith('mcbp-lease=') ? selector.slice('mcbp-lease='.length) : null;
      const rows = [];
      if (owner && state.server?.labels?.['mcbp-lease'] === owner) rows.push(state.server);
      if (!selector && state.server) rows.push(state.server);
      return Response.json({ servers: rows, meta: { pagination: { next_page: null } } });
    }
    if (url.pathname === `${servers}/41`) {
      if (method === 'DELETE') {
        if (!state.server) return new Response(null, { status: 404 });
        state.server = null;
        return new Response(null, { status: 204 });
      }
      return state.server
        ? Response.json({ server: state.server })
        : new Response(null, { status: 404 });
    }
    if (url.pathname === `${servers}/99`) {
      if (method === 'DELETE') state.otherDeleted = true;
      return Response.json({ server: state.other });
    }
    return new Response(null, { status: 404 });
  };
  return {
    state,
    fetch: fake,
    install() {
      globalThis.fetch = fake;
    },
    restore() {
      globalThis.fetch = realFetch;
    },
  };
}

/** Deletion is only durable once the lease row and the provider both agree. */
const deleted = (setup, fake, storage = setup.storage) => async () =>
  fake.state.server === null && setup.row(storage).state === 'deleted';

async function waitFor(predicate, timeoutMs) {
  const end = Date.now() + timeoutMs;
  for (;;) {
    if (await predicate()) return true;
    if (Date.now() >= end) return false;
    await sleep(10);
  }
}

async function timerSetup(name, { offset = 0, frozen = false } = {}) {
  const folder = join(scratch, `timer-${name}`);
  await mkdir(folder, { recursive: true });
  const databasePath = join(folder, 'relay.sqlite');
  const key = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const { config } = await relayConfig(key, databasePath);
  const startedAt = Date.now();
  const startMono = 100_000;
  let frozenMono = startMono;
  const clock = helper.createClock({
    read: () => null,
    write: () => {},
    wall: () => Date.now() + offset,
    mono: () => (frozen ? frozenMono : startMono + (Date.now() - startedAt)),
    source: 'boottime',
    bootId: 'test-boot',
    log: () => {},
  });
  const storage = helper.openStorage(databasePath);
  const core = new helper.RelayCore(config.relay, storage, clock);
  const request = leaseBody(300);
  const created = await core.forward(
    nonce(),
    Date.now(),
    'POST',
    '/v1/monovps/leases',
    new TextEncoder().encode(JSON.stringify(request)),
  );
  assert.equal(created.status, 201);
  return {
    config,
    databasePath,
    request,
    storage,
    core,
    clock,
    expireAt(at) {
      storage.sql.exec(
        'UPDATE leases SET expiresAt = ?, nextAttemptAt = NULL WHERE leaseId = ?',
        at,
        request.leaseId,
      );
    },
    advance(ms) {
      frozenMono += ms;
    },
    row(target = storage) {
      return target.sql
        .exec('SELECT state FROM leases WHERE leaseId = ?', request.leaseId)
        .one();
    },
  };
}

function nonce() {
  return crypto.randomUUID().replaceAll('-', '');
}

async function relayConfig(key, databasePath, overrides = {}) {
  const keyId = await sha256(await crypto.subtle.exportKey('raw', key.publicKey));
  return {
    keyId,
    config: {
      relay: {
        PROVIDER: 'acme',
        ...packBindings('acme'),
        ALLOWED_PLANS: '118',
        ALLOWED_REGIONS: 'hel1',
        MAX_SERVERS: '2',
        REQUIRED_LABEL: 'managed-by=monovps',
        SENTINEL_ID: '91',
        CLOUD_API_TOKEN: 'provider-fixture',
        MONOVPS_PUBLIC_KEY: Buffer.from(
          await crypto.subtle.exportKey('raw', key.publicKey),
        ).toString('base64'),
        MONOVPS_CONNECTION_ID: connectionId,
        LEASE_MIN_TTL_SECONDS: '300',
        LEASE_MAX_TTL_SECONDS: '2592000',
        ...overrides,
      },
      host: '127.0.0.1',
      port: 0,
      databasePath,
      publicOrigin: undefined,
    },
  };
}

function leaseBody(ttlSeconds = 900) {
  const leaseId = 'l' + 'a'.repeat(31);
  return {
    leaseId,
    requestId: 'r' + 'b'.repeat(62),
    keyLineage: 'lineage',
    ttlSeconds,
    reserve: {
      currency: 'USD',
      hourlyMicros: 12_000,
      reservedMicros: 12_000,
      maxMicros: 50_000,
    },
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
}

async function send(relay, key, keyId, method, path, data) {
  const origin = `http://127.0.0.1:${relay.address().port}`;
  const info = await (await fetch(`${origin}/v1/info?nonce=${nonce()}`)).json();
  const body = data === undefined ? undefined : JSON.stringify(data);
  const url = new URL(path, origin);
  const timestamp = String(Date.now());
  const challenge = nonce();
  const message = JSON.stringify([
    'monovps-relay-request-v1',
    method,
    url.pathname,
    url.search.slice(1),
    await sha256(new TextEncoder().encode(body ?? '')),
    timestamp,
    challenge,
    `${origin}#${connectionId}`,
    keyId,
    info.policyHash,
  ]);
  const signature = Buffer.from(
    await crypto.subtle.sign('Ed25519', key.privateKey, new TextEncoder().encode(message)),
  );
  const response = await fetch(url.href, {
    method,
    ...(body ? { body } : {}),
    headers: {
      'x-monovps-key-id': keyId,
      'x-monovps-timestamp': timestamp,
      'x-monovps-nonce': challenge,
      'x-monovps-relay-id': `${origin}#${connectionId}`,
      'x-monovps-signature': signature.toString('base64'),
      'x-monovps-policy-hash': info.policyHash,
      ...(body ? { 'content-type': 'application/json' } : {}),
    },
  });
  return { status: response.status, data: await response.json().catch(() => null) };
}

async function lease(relay, key, keyId, leaseId) {
  const response = await send(relay, key, keyId, 'GET', `/v1/monovps/leases/${leaseId}`);
  assert.equal(response.status, 200);
  return response.data.lease;
}

function expireInDatabase(databasePath, leaseId, expiresAt) {
  const database = new DatabaseSync(databasePath);
  try {
    database
      .prepare("UPDATE leases SET expiresAt = ?, nextAttemptAt = NULL WHERE leaseId = ?")
      .run(expiresAt, leaseId);
  } finally {
    database.close();
  }
}

test.after(async () => {
  await rm(scratch, { recursive: true, force: true });
});

test('startup sweep deletes a lease whose deadline passed while the relay was down', async (t) => {
  const fake = fakeProvider();
  fake.install();
  t.after(() => fake.restore());
  const folder = join(scratch, 'sweep');
  await mkdir(folder, { recursive: true });
  const databasePath = join(folder, 'relay.sqlite');
  const key = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const { keyId, config } = await relayConfig(key, databasePath);
  const request = leaseBody();

  let relay = await helper.startRelay(config, { drainMs: 0 });
  try {
    const created = await send(relay, key, keyId, 'POST', '/v1/monovps/leases', request);
    assert.equal(created.status, 201);
    assert.equal(created.data.lease.state, 'active');
    assert.ok(fake.state.server);
  } finally {
    await relay.close();
  }

  expireInDatabase(databasePath, request.leaseId, Date.now() - 1_000);
  relay = await helper.startRelay(config, { drainMs: 0 });
  try {
    // startRelay resolves only after the sweep, before it listens.
    assert.equal(fake.state.server, null);
    assert.ok(fake.state.calls.includes('DELETE ' + servers + '/41'));
    assert.equal(fake.state.otherDeleted, false);
    const row = await lease(relay, key, keyId, request.leaseId);
    assert.equal(row.state, 'deleted');
    assert.ok(row.absenceConfirmedAt > 0);
    const health = await send(relay, key, keyId, 'GET', '/v1/monovps/leases/health');
    assert.equal(health.status, 200);
    assert.equal(health.data.protocol, '2.5.0');
    assert.equal(health.data.leaseMaxTtlSeconds, 2592000);
    assert.equal(health.data.clock.source, process.platform === 'linux' ? 'boottime' : 'hrtime');
    assert.ok(Math.abs(health.data.clock.driftMs) < 120_000);
    assert.equal(health.data.active, 0);
    assert.equal(health.data.overdue, 0);
    assert.ok(health.data.alarmAt > Date.now());
  } finally {
    await relay.close();
  }
});

test('recovers a crash between the provider delete and its receipt', async (t) => {
  const fake = fakeProvider();
  fake.install();
  t.after(() => fake.restore());
  const folder = join(scratch, 'crash');
  await mkdir(folder, { recursive: true });
  const databasePath = join(folder, 'relay.sqlite');
  const key = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const { keyId, config } = await relayConfig(key, databasePath);
  const request = leaseBody();

  let relay = await helper.startRelay(config, { drainMs: 0 });
  try {
    assert.equal((await send(relay, key, keyId, 'POST', '/v1/monovps/leases', request)).status, 201);
    // The provider delete succeeded but the relay died before recording the receipt.
    fake.state.server = null;
  } finally {
    await relay.close();
  }

  expireInDatabase(databasePath, request.leaseId, Date.now() - 1_000);
  relay = await helper.startRelay(config, { drainMs: 0 });
  try {
    const row = await lease(relay, key, keyId, request.leaseId);
    assert.equal(row.state, 'deleted');
    assert.ok(row.absenceConfirmedAt > 0);
    assert.equal(fake.state.otherDeleted, false);
    // The already-absent server is proven absent, not deleted a second time blindly.
    const calls = fake.state.calls;
    assert.ok(calls.includes('GET ' + servers + '/41'));
    assert.ok(calls.indexOf('GET ' + servers + '/41') < calls.lastIndexOf('DELETE ' + servers + '/41'));
  } finally {
    await relay.close();
  }
});

function cliEnvironment(config, databasePath) {
  return {
    PATH: process.env.PATH,
    PROVIDER: 'acme',
    ...packBindings('acme'),
    ALLOWED_PLANS: '118',
    ALLOWED_REGIONS: 'hel1',
    MAX_SERVERS: '2',
    REQUIRED_LABEL: 'managed-by=monovps',
    SENTINEL_ID: '91',
    CLOUD_API_TOKEN: 'provider-fixture',
    MONOVPS_PUBLIC_KEY: config.relay.MONOVPS_PUBLIC_KEY,
    MONOVPS_CONNECTION_ID: connectionId,
    RELAY_DB_PATH: databasePath,
    PORT: '0',
  };
}

function spawnRelay(env) {
  const child = spawn(process.execPath, [cli], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let stdout = '';
  let stderr = '';
  const ready = new Promise((resolve, reject) => {
    const timer = setTimeout(
      () => reject(new Error(`relay did not start: ${stdout} ${stderr}`)),
      15_000,
    );
    child.stdout.on('data', (chunk) => {
      stdout += chunk;
      const match = /listening on http:\/\/[^:]+:(\d+)/.exec(stdout);
      if (match) {
        clearTimeout(timer);
        resolve(Number(match[1]));
      }
    });
    child.stderr.on('data', (chunk) => {
      stderr += chunk;
    });
    child.once('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`relay exited ${code}: ${stderr}`));
    });
  });
  return { child, ready, stderr: () => stderr };
}

test('the kernel writer lock holds across real processes and dies with SIGKILL', async () => {
  const folder = join(scratch, 'single-writer');
  await mkdir(folder, { recursive: true });
  const databasePath = join(folder, 'relay.sqlite');
  const key = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const { config } = await relayConfig(key, databasePath);
  const env = cliEnvironment(config, databasePath);
  assert.equal(
    execFileSync(process.execPath, [cli, '--version'], { encoding: 'utf8' }).trim(),
    // The CLI reports the relay protocol version the build speaks.
    'poolfuse relay ' + relayVersion,
  );

  const first = spawnRelay(env);
  const port = await first.ready;
  assert.equal((await fetch(`http://127.0.0.1:${port}/healthz`)).status, 200);

  // A second real process cannot get the lock while the first one lives.
  assert.throws(
    () => execFileSync(process.execPath, [cli], { env, encoding: 'utf8', timeout: 15_000 }),
    (error) => {
      assert.equal(error.status, 1);
      assert.match(error.stderr, /already in use/);
      return true;
    },
  );

  // The kernel drops the lock when the holder dies, even on SIGKILL.
  first.child.kill('SIGKILL');
  await once(first.child, 'exit');
  const second = spawnRelay(env);
  const nextPort = await second.ready;
  assert.equal((await fetch(`http://127.0.0.1:${nextPort}/healthz`)).status, 200);
  second.child.kill('SIGTERM');
  await once(second.child, 'exit');
});

test('refuses a corrupted database and releases its writer lock', async () => {
  const folder = join(scratch, 'corrupt');
  await mkdir(folder, { recursive: true });
  const databasePath = join(folder, 'relay.sqlite');
  await writeFile(databasePath, 'this is not a sqlite database');
  const key = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const { config } = await relayConfig(key, databasePath);
  await assert.rejects(helper.startRelay(config), /not a database|integrity/i);
  const lock = helper.acquireDatabaseLock(databasePath);
  lock.release();
});

test('the node SQL cursor reports rowsWritten exactly like the Durable Object cursor', (t) => {
  const storage = helper.openStorage(':memory:');
  t.after(() => storage.close());
  const sql = storage.sql;
  // DDL changes no rows, exactly as the platform reports it.
  assert.equal(sql.exec('CREATE TABLE changes_test (id INTEGER PRIMARY KEY, v TEXT)').rowsWritten, 0);
  assert.equal(sql.exec('INSERT INTO changes_test (v) VALUES (?)', 'a').rowsWritten, 1);
  assert.equal(
    sql.exec('INSERT INTO changes_test (v) VALUES (?), (?)', 'b', 'c').rowsWritten,
    2,
  );
  assert.equal(sql.exec('UPDATE changes_test SET v = ? WHERE id > ?', 'z', 0).rowsWritten, 3);
  assert.equal(sql.exec('DELETE FROM changes_test WHERE id = ?', 1).rowsWritten, 1);
  assert.equal(sql.exec('SELECT COUNT(*) AS count FROM changes_test').rowsWritten, 0);
  // A statement that matched nothing wrote nothing.
  assert.equal(
    sql.exec('INSERT OR IGNORE INTO changes_test (id, v) VALUES (?, ?)', 2, 'dup').rowsWritten,
    0,
  );
});

test('the ledger deletes on its own clock and an uncorroborated wall jump is not enough', async (t) => {
  const fake = fakeProvider();
  fake.install();
  t.after(() => fake.restore());
  const folder = join(scratch, 'clock');
  await mkdir(folder, { recursive: true });
  const databasePath = join(folder, 'relay.sqlite');
  const key = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const { config } = await relayConfig(key, databasePath);
  const request = leaseBody(300);

  let wall = 1_700_000_000_000;
  let mono = 10_000_000;
  const clock = helper.createClock({
    read: () => null,
    write: () => {},
    wall: () => wall,
    mono: () => mono,
    source: 'boottime',
    bootId: 'test-boot',
    log: () => {},
  });
  const storage = helper.openStorage(databasePath);
  t.after(() => storage.close());
  const core = new helper.RelayCore(config.relay, storage, clock);

  const created = await core.forward(
    nonce(),
    Date.now(),
    'POST',
    '/v1/monovps/leases',
    new TextEncoder().encode(JSON.stringify(request)),
  );
  assert.equal(created.status, 201);
  const { lease: receipt } = await created.json();
  assert.equal(receipt.expiresAt, wall + 300_000);
  assert.ok(fake.state.server);
  // The request timestamp is not corroborated by this deliberately fake wall clock.
  assert.equal(clock.status().correctedAt, null);

  // One second before the deadline on the relay's own clock: nothing is deleted.
  mono += 299_000;
  await core.alarm();
  assert.ok(fake.state.server);

  // A ten-day forward wall-clock jump alone must not bring the deadline forward.
  wall += 10 * 24 * 60 * 60 * 1_000;
  await core.alarm();
  assert.ok(fake.state.server);
  assert.equal(clock.status().correctedAt, null);

  // Only real elapsed time does, and then the server is deleted.
  mono += 2_000;
  await core.alarm();
  assert.equal(fake.state.server, null);
  const row = storage.sql
    .exec('SELECT state, absenceConfirmedAt FROM leases WHERE leaseId = ?', request.leaseId)
    .one();
  assert.equal(row.state, 'deleted');
  assert.ok(row.absenceConfirmedAt > 0);
  // The wall jump was never accepted as a clock correction.
  assert.equal(clock.status().correctedAt, null);
});

test('the clock follows boot time through suspend and reports a persistent drift once', () => {
  let wall = 1_000_000;
  let mono = 10_000;
  let anchor;
  const logs = [];
  const clock = helper.createClock({
    read: () => null,
    write: (value) => {
      anchor = value;
    },
    wall: () => wall,
    mono: () => mono,
    source: 'boottime',
    bootId: 'test-boot',
    log: (message) => logs.push(message),
  });
  assert.equal(clock.now(), 1_000_000);

  // Five hours of suspend: boot time advances, hrtime would not.
  wall += 5 * 60 * 60 * 1_000;
  mono += 5 * 60 * 60 * 1_000;
  assert.equal(clock.now(), 1_000_000 + 5 * 60 * 60 * 1_000);

  // A backward wall jump never moves lease time backwards.
  wall -= 2_000_000;
  assert.equal(clock.now(), 1_000_000 + 5 * 60 * 60 * 1_000);

  // The wall clock is now far ahead of the projection (an NTP correction was not yet
  // corroborated). It is reported once, but lease time does not move.
  wall += 2_000_000 + 5 * 60 * 60 * 1_000;
  const before = clock.now();
  const status = clock.status();
  clock.status();
  clock.status();
  assert.equal(clock.now(), before);
  assert.ok(status.driftMs > 5 * 60 * 60 * 1_000 - 2_000);
  assert.equal(logs.length, 1);

  // A restart without evidence keeps the same (behind) projection.
  const beforeRestart = clock.now();
  mono += 60_000;
  wall += 60_000;
  const restarted = helper.createClock({
    read: () => anchor,
    write: () => {},
    wall: () => wall,
    mono: () => mono,
    source: 'boottime',
    bootId: 'test-boot',
    log: () => {},
  });
  assert.equal(restarted.now(), beforeRestart + 60_000);
  assert.ok(restarted.status().driftMs > 5 * 60 * 60 * 1_000 - 3_000);

  if (process.platform === 'linux') {
    const real = helper.createClock({ read: () => null, write: () => {}, log: () => {} });
    assert.equal(real.status().source, 'boottime');
  }
});

test('a corroborated NTP correction is accepted and survives a restart', () => {
  const trueNow = 1_800_000_000_000;
  let wall = trueNow - 5 * 60 * 60 * 1_000;
  let mono = 50_000;
  let anchor;
  const clock = helper.createClock({
    read: () => null,
    write: (value) => {
      anchor = value;
    },
    wall: () => wall,
    mono: () => mono,
    source: 'boottime',
    bootId: 'test-boot',
    log: () => {},
  });
  const start = clock.now();
  assert.equal(start, trueNow - 5 * 60 * 60 * 1_000);

  mono += 10_000;
  wall += 10_000;
  assert.equal(clock.now(), start + 10_000);

  // NTP corrects the wall clock forward; without evidence the projection stays behind.
  wall = trueNow;
  assert.equal(clock.now(), start + 10_000);
  assert.ok(clock.status().driftMs > 5 * 60 * 60 * 1_000 - 20_000);

  // A signature-verified request timestamp agrees with the wall clock, so it re-anchors.
  assert.equal(clock.observe(trueNow - 200), true);
  assert.ok(Math.abs(clock.now() - trueNow) < 1_000);
  const status = clock.status();
  assert.ok(Math.abs(status.driftMs) < 1_000);
  assert.equal(status.correctedAt, trueNow - 200);
  assert.equal(anchor.wall, trueNow);

  // One hour later, still on the same boot, a restart continues the corrected timeline.
  mono += 60 * 60 * 1_000;
  wall += 60 * 60 * 1_000;
  const restarted = helper.createClock({
    read: () => anchor,
    write: () => {},
    wall: () => wall,
    mono: () => mono,
    source: 'boottime',
    bootId: 'test-boot',
    log: () => {},
  });
  assert.ok(Math.abs(restarted.now() - (trueNow + 60 * 60 * 1_000)) < 1_000);
  assert.ok(Math.abs(restarted.status().driftMs) < 1_000);
});

test('a forward wall jump contradicted by the signed timestamp is refused', () => {
  let wall = 1_000_000;
  let mono = 10_000;
  let anchor;
  const clock = helper.createClock({
    read: () => null,
    write: (value) => {
      anchor = value;
    },
    wall: () => wall,
    mono: () => mono,
    source: 'boottime',
    bootId: 'test-boot',
    log: () => {},
  });
  const trusted = clock.now();

  // The signed timestamp says the trusted time is still current. A large wall jump
  // must not move lease time forward, and the evidence cannot corroborate it.
  wall += 10 * 24 * 60 * 60 * 1_000;
  assert.equal(clock.observe(trusted), false);
  assert.equal(clock.observe(trusted + 30_000), false);
  assert.equal(clock.now(), trusted);
  assert.equal(clock.status().correctedAt, null);

  // Even a small wall jump is refused when the signed timestamp contradicts it.
  wall = trusted + 30_000;
  assert.equal(clock.observe(trusted), false);
  assert.equal(clock.now(), trusted);
  assert.equal(anchor.wall, trusted);

  // A restart keeps the trusted projection, not the contradicted wall clock.
  mono += 60_000;
  wall += 60_000;
  const restarted = helper.createClock({
    read: () => anchor,
    write: () => {},
    wall: () => wall,
    mono: () => mono,
    source: 'boottime',
    bootId: 'test-boot',
    log: () => {},
  });
  assert.equal(restarted.now(), trusted + 60_000);
});

test('a monotonic reset (reboot) adopts the wall clock', () => {
  const clock = helper.createClock({
    read: () => ({ v: 2, source: 'boottime', wall: 5_000_000, mono: 9_000_000 }),
    write: () => {},
    wall: () => 5_100_000,
    mono: () => 1_000,
    source: 'boottime',
    bootId: 'test-boot',
    log: () => {},
  });
  assert.equal(clock.now(), 5_100_000);
});

test('a persisted uptime anchor is adopted only on the same boot_id', () => {
  let anchor;
  let mono = 1_000;
  let wall = 10_000_000;
  const first = helper.createClock({
    read: () => null,
    write: (value) => {
      anchor = value;
    },
    wall: () => wall,
    mono: () => mono,
    source: 'boottime',
    bootId: 'boot-a',
    log: () => {},
  });
  assert.equal(first.now(), wall);
  assert.equal(anchor.bootId, 'boot-a');

  // Same kernel: the uptime belongs to the stored anchor, so the projection continues.
  mono += 30_000;
  wall += 30_000;
  const sameBoot = helper.createClock({
    read: () => anchor,
    write: () => {},
    wall: () => wall,
    mono: () => mono,
    source: 'boottime',
    bootId: 'boot-a',
    log: () => {},
  });
  assert.equal(sameBoot.now(), wall);

  // A different boot_id with a much larger uptime is exactly the container/volume-move
  // case: the stale anchor must be rejected instead of jumping lease time forward.
  mono = 9_000_000;
  wall = 15_000_000;
  const moved = helper.createClock({
    read: () => anchor,
    write: () => {},
    wall: () => wall,
    mono: () => mono,
    source: 'boottime',
    bootId: 'boot-b',
    log: () => {},
  });
  assert.equal(moved.now(), wall);
  assert.ok(moved.now() < anchor.wall + (mono - anchor.mono));
});

test('a pre-boot-id anchor is never adopted, even when the uptime looks larger', () => {
  const clock = helper.createClock({
    read: () => ({ v: 2, source: 'boottime', wall: 1_000_000, mono: 10_000 }),
    write: () => {},
    wall: () => 5_000_000,
    mono: () => 9_000_000,
    source: 'boottime',
    bootId: 'boot-a',
    log: () => {},
  });
  assert.equal(clock.now(), 5_000_000);
});

function hangFirstProvider() {
  const provider = fakeProvider();
  const realFetch = globalThis.fetch;
  let hang = true;
  const fetch = (input, init = {}) => {
    const url = new URL(input instanceof Request ? input.url : input);
    if (url.origin !== native) return realFetch(input, init);
    if (!hang) return provider.fetch(input, init);
    hang = false;
    return new Promise((_, reject) => {
      const signal = init.signal;
      const abort = () => reject(new DOMException('Aborted', 'AbortError'));
      if (signal?.aborted) abort();
      else signal?.addEventListener('abort', abort, { once: true });
    });
  };
  return {
    state: provider.state,
    install() {
      globalThis.fetch = fetch;
    },
    restore() {
      globalThis.fetch = realFetch;
    },
  };
}

test('the real timer reaps when the lease clock is ahead of the wall clock', async (t) => {
  const fake = fakeProvider();
  fake.install();
  t.after(() => fake.restore());
  const setup = await timerSetup('ahead', { offset: 60 * 60 * 1_000 });
  t.after(() => setup.storage.close());
  setup.expireAt(setup.clock.now() + 150);
  setup.storage.start(() => setup.core.alarm(), { now: () => setup.clock.now() });
  assert.ok(
    await waitFor(deleted(setup, fake), 5_000),
    'ahead clock: lease was not deleted by the timer',
  );
  assert.equal(setup.row().state, 'deleted');
});

test('the real timer reaps when the lease clock is behind the wall clock', async (t) => {
  const fake = fakeProvider();
  fake.install();
  t.after(() => fake.restore());
  const setup = await timerSetup('behind', { offset: -60 * 60 * 1_000 });
  t.after(() => setup.storage.close());
  setup.expireAt(setup.clock.now() + 150);
  setup.storage.start(() => setup.core.alarm(), { now: () => setup.clock.now() });
  assert.ok(
    await waitFor(deleted(setup, fake), 5_000),
    'behind clock: lease was not deleted by the timer',
  );
  assert.equal(setup.row().state, 'deleted');
});

test('an early timer fire re-arms and still deletes the lease', async (t) => {
  const fake = fakeProvider();
  fake.install();
  t.after(() => fake.restore());
  const setup = await timerSetup('early', { frozen: true });
  t.after(() => setup.storage.close());
  setup.expireAt(setup.clock.now() + 120);
  setup.storage.start(() => setup.core.alarm(), { now: () => setup.clock.now() });

  // The timer fires at 120 ms while the clock is frozen, so nothing is due yet.
  await sleep(250);
  assert.ok(fake.state.server, 'early fire must not delete before the deadline');
  assert.notEqual(await setup.storage.getAlarm(), null, 'early fire must re-arm');

  setup.advance(1_000);
  assert.ok(
    await waitFor(deleted(setup, fake), 5_000),
    'early fire: lease was not deleted after the clock advanced',
  );
  assert.equal(setup.row().state, 'deleted');
});

test('a throwing alarm handler re-arms with a short backoff and still deletes', async (t) => {
  const fake = fakeProvider();
  fake.install();
  t.after(() => fake.restore());
  const setup = await timerSetup('throw');
  t.after(() => setup.storage.close());
  setup.expireAt(setup.clock.now() - 1_000);
  let fail = true;
  setup.storage.start(
    async () => {
      if (fail) {
        fail = false;
        throw new Error('fixture alarm failure');
      }
      await setup.core.alarm();
    },
    { now: () => setup.clock.now() },
  );

  await sleep(200);
  assert.ok(fake.state.server, 'the failed run must not delete');
  const armed = await setup.storage.getAlarm();
  assert.ok(armed !== null && armed >= setup.clock.now() + 500, 'must re-arm after a throw');
  assert.ok(
    await waitFor(deleted(setup, fake), 5_000),
    'retry after a throw did not delete the lease',
  );
  assert.equal(setup.row().state, 'deleted');
});

test('the timer delay is clamped to MAX_TIMER_MS', async (t) => {
  const fake = fakeProvider();
  fake.install();
  t.after(() => fake.restore());
  const setup = await timerSetup('clamp');
  t.after(() => setup.storage.close());
  setup.expireAt(setup.clock.now() + 400);
  setup.storage.start(() => setup.core.alarm(), { now: () => setup.clock.now() });
  await setup.storage.setAlarm(setup.clock.now() + 2 ** 31 + 10_000);
  assert.equal(setup.storage.schedulerStatus().delayMs, 2 ** 31 - 1);
  // A normal deadline still re-arms and deletes after the clamp.
  await setup.storage.setAlarm(setup.clock.now() + 200);
  assert.ok(await waitFor(deleted(setup, fake), 5_000));
  assert.equal(setup.row().state, 'deleted');
});

test('deletion and its receipt commit in one transaction', async (t) => {
  const fake = fakeProvider();
  fake.install();
  t.after(() => fake.restore());
  const setup = await timerSetup('txn');
  t.after(() => setup.storage.close());
  setup.expireAt(setup.clock.now() - 1_000);
  setup.storage.sql.exec(
    `CREATE TRIGGER block_receipt BEFORE INSERT ON receipts
     BEGIN SELECT RAISE(ABORT, 'receipt blocked'); END`,
  );
  await setup.core.alarm();
  assert.notEqual(setup.row().state, 'deleted');
  assert.equal(
    Number(setup.storage.sql.exec('SELECT COUNT(*) AS count FROM receipts').one().count),
    0,
  );
  setup.storage.sql.exec('DROP TRIGGER block_receipt');
  setup.storage.sql.exec(
    'UPDATE leases SET nextAttemptAt = ? WHERE leaseId = ?',
    setup.clock.now() - 1_000,
    setup.request.leaseId,
  );
  await setup.core.alarm();
  assert.equal(setup.row().state, 'deleted');
  assert.equal(
    Number(setup.storage.sql.exec('SELECT COUNT(*) AS count FROM receipts').one().count),
    1,
  );
});

test('a restart after the alarm was cleared recomputes it from the ledger', async (t) => {
  const fake = fakeProvider();
  fake.install();
  t.after(() => fake.restore());
  const setup = await timerSetup('crash');
  t.after(() => setup.storage.close());
  setup.expireAt(setup.clock.now() - 1_000);
  // A crash after the alarm was consumed but before the handler ran leaves no alarm.
  await setup.storage.deleteAlarm();
  setup.storage.close();

  const storage = helper.openStorage(setup.databasePath);
  t.after(() => storage.close());
  assert.equal(await storage.getAlarm(), null);
  const core = new helper.RelayCore(setup.config.relay, storage, setup.clock);
  storage.start(() => core.alarm(), { now: () => setup.clock.now() });
  assert.notEqual(await storage.getAlarm(), null, 'start must recompute the alarm');
  assert.ok(
    await waitFor(deleted(setup, fake, storage), 5_000),
    'the recomputed alarm did not delete the lease',
  );
  assert.equal(setup.row(storage).state, 'deleted');
});

test('a storage fault consuming the alarm retries in memory and still deletes', async (t) => {
  const fake = fakeProvider();
  fake.install();
  t.after(() => fake.restore());
  const setup = await timerSetup('clear-fault');
  t.after(() => setup.storage.close());
  setup.expireAt(setup.clock.now() - 1_000);
  const clear = setup.storage.clearAlarmSync.bind(setup.storage);
  let fault = true;
  setup.storage.clearAlarmSync = () => {
    if (fault) {
      fault = false;
      throw new Error('fixture clear failure');
    }
    return clear();
  };
  setup.storage.start(() => setup.core.alarm(), { now: () => setup.clock.now() });

  await sleep(200);
  assert.ok(fake.state.server, 'a failed clear must not delete');
  assert.ok(setup.storage.schedulerStatus().armed, 'the in-memory retry must be armed');
  assert.ok(
    await waitFor(deleted(setup, fake), 8_000),
    'the retry after a clear failure did not delete the lease',
  );
  assert.equal(setup.row().state, 'deleted');
});

test('a failed retry persistence still retries in memory and deletes', async (t) => {
  const fake = fakeProvider();
  fake.install();
  t.after(() => fake.restore());
  const setup = await timerSetup('persist-fault');
  t.after(() => setup.storage.close());
  setup.expireAt(setup.clock.now() - 1_000);
  let handlerFault = true;
  setup.storage.start(
    async () => {
      if (handlerFault) {
        handlerFault = false;
        throw new Error('fixture handler failure');
      }
      await setup.core.alarm();
    },
    { now: () => setup.clock.now() },
  );
  // Fail only the retry persistence, after the initial alarm was armed.
  const put = setup.storage.metaPutSync.bind(setup.storage);
  let persistFault = true;
  setup.storage.metaPutSync = (key, value) => {
    if (key === 'alarm' && persistFault) {
      persistFault = false;
      throw new Error('fixture disk failure');
    }
    return put(key, value);
  };

  await sleep(300);
  assert.ok(fake.state.server, 'a failed run must not delete');
  assert.ok(
    setup.storage.schedulerStatus().armed,
    'the retry must be armed even though persistence failed',
  );
  assert.ok(
    await waitFor(deleted(setup, fake), 8_000),
    'the in-memory retry did not delete the lease',
  );
  assert.equal(setup.row().state, 'deleted');
});

test('running stays true when a request arms a second timer during a run', async (t) => {
  const fake = fakeProvider();
  fake.install();
  t.after(() => fake.restore());
  const setup = await timerSetup('running');
  t.after(() => setup.storage.close());
  setup.expireAt(setup.clock.now() + 50);
  let observed;
  setup.storage.start(
    async () => {
      await setup.storage.setAlarm(setup.clock.now() + 60_000);
      observed = setup.storage.schedulerStatus();
      await setup.core.alarm();
    },
    { now: () => setup.clock.now() },
  );

  assert.ok(await waitFor(() => observed !== undefined, 5_000));
  assert.equal(observed.running, true);
  assert.equal(observed.armed, true);
  assert.ok(await waitFor(deleted(setup, fake), 5_000));
  assert.equal(setup.row().state, 'deleted');
});

test('the startup sweep is bounded to 10s and the timer takes over', async (t) => {
  const folder = join(scratch, 'sweep-budget');
  await mkdir(folder, { recursive: true });
  const databasePath = join(folder, 'relay.sqlite');
  const key = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const { config } = await relayConfig(key, databasePath);
  const seeded = helper.openStorage(databasePath);
  new helper.RelayCore(config.relay, seeded);
  const now = Date.now();
  for (let index = 1; index <= 4; index += 1) {
    const digit = String(index);
    seeded.sql.exec(
      `INSERT INTO leases (leaseId, requestId, keyLineage, serverName, serverId, state,
        createdAt, expiresAt, reserve) VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?)`,
      'l' + digit.repeat(31),
      'r' + digit.repeat(62),
      'lineage',
      'mcbp-lease-' + digit.repeat(31),
      '41',
      now - 2_000,
      now - 1_000,
      JSON.stringify({ currency: 'USD', hourlyMicros: 1, reservedMicros: 1, maxMicros: 1 }),
    );
  }
  seeded.close();

  const provider = hangFirstProvider();
  provider.install();
  let relay;
  try {
    const started = Date.now();
    relay = await helper.startRelay(config, { drainMs: 0 });
    const elapsed = Date.now() - started;
    assert.ok(elapsed >= 9_500, `sweep returned before its 10s budget: ${elapsed}ms`);
    assert.ok(elapsed < 16_000, `sweep exceeded its 10s budget: ${elapsed}ms`);

    const health = await fetch(`http://127.0.0.1:${relay.address().port}/healthz`);
    assert.equal(health.status, 200);
    assert.ok(
      await waitFor(async () => (await relay.storage.getAlarm()) !== null, 5_000),
      'the timer must have work left',
    );
    await waitFor(async () => !relay.storage.schedulerStatus().running, 5_000);
  } finally {
    provider.restore();
    await relay?.close();
  }
});

test('a non-lease create releases its slot when the token store fails', async (t) => {
  const folder = join(scratch, 'token-failure');
  await mkdir(folder, { recursive: true });
  const databasePath = join(folder, 'relay.sqlite');
  const key = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const { config } = await relayConfig(key, databasePath, {
    MAX_PERSISTENT: '1',
    // A native create is host-mode work; lease-only is the relay default.
    LEASE_ONLY: 'false',
  });
  const fake = fakeProvider();
  fake.install();
  t.after(() => fake.restore());
  const storage = helper.openStorage(databasePath);
  let fail = true;
  let calls = 0;
  const core = new helper.RelayCore(
    {
      ...config.relay,
      CLOUD_API_TOKEN_STORE: {
        async get() {
          calls += 1;
          // The image read succeeds; the create POST fails after the slot is reserved.
          if (fail && calls > 1) throw new Error('network down');
          return 'provider-fixture';
        },
      },
    },
    storage,
  );
  t.after(() => storage.close());
  const body = {
    name: 'mcbp-native',
    flavor: '118',
    zone: 'hel1',
    image: 101,
    ssh_keys: [12],
    labels: { 'managed-by': 'monovps', 'mcbp-owner': 'm' + 'a'.repeat(62) },
  };
  const send = () =>
    core.forward(nonce(), Date.now(), 'POST', servers, new TextEncoder().encode(JSON.stringify(body)));
  const failed = await send();
  assert.equal(failed.status, 502);
  fail = false;
  const retried = await send();
  assert.equal(retried.status, 201);
  const slots = storage.sql.exec('SELECT COUNT(*) AS count FROM servers').one().count;
  assert.equal(Number(slots), 1);
});

test('a missing pack still boots and the reaper deletes a stored lease', async (t) => {
  const folder = join(scratch, 'missing-pack');
  await mkdir(folder, { recursive: true });
  const databasePath = join(folder, 'relay.sqlite');
  const key = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const { config } = await relayConfig(key, databasePath);
  const leaseId = 'l' + 'a'.repeat(31);
  const seeded = helper.openStorage(databasePath);
  const core = new helper.RelayCore(config.relay, seeded);
  await core.packStatus();
  const now = Date.now();
  seeded.sql.exec(
    `INSERT INTO leases (leaseId, requestId, keyLineage, serverName, serverId, state,
      createdAt, expiresAt, reserve, provider) VALUES (?, ?, ?, ?, ?, 'active', ?, ?, ?, 'acme')`,
    leaseId,
    'r' + 'b'.repeat(62),
    'lineage',
    'mcbp-lease-' + leaseId.slice(1),
    '41',
    now - 2_000,
    now - 1_000,
    JSON.stringify({ currency: 'USD', hourlyMicros: 1, reservedMicros: 1, maxMicros: 1 }),
  );
  const hash = seeded.sql.exec('SELECT hash FROM relay_packs LIMIT 1').one().hash;
  seeded.sql.exec('INSERT INTO lease_packs (leaseId, packHash) VALUES (?, ?)', leaseId, hash);
  seeded.close();

  const fake = fakeProvider();
  fake.state.server = {
    id: 41,
    name: 'mcbp-lease-' + leaseId.slice(1),
    labels: { 'managed-by': 'monovps', 'mcbp-lease': leaseId },
    public_net: {},
  };
  fake.install();
  const relay = await helper.startRelay({
    ...config,
    relay: { ...config.relay, RELAY_PACK: undefined },
  }, { drainMs: 0 });
  try {
    const health = await fetch(`http://127.0.0.1:${relay.address().port}/healthz`);
    assert.equal(health.status, 503);
    const info = await fetch(
      `http://127.0.0.1:${relay.address().port}/v1/info?nonce=${'a'.repeat(32)}`,
    );
    assert.equal(info.status, 503);
    assert.equal((await info.json()).error, 'relay_pack_invalid');
    assert.ok(
      await waitFor(
        () =>
          fake.state.server === null &&
          relay.storage.sql
            .exec('SELECT state FROM leases WHERE leaseId = ?', leaseId)
            .toArray()[0]?.state === 'deleted',
        5_000,
      ),
    );
    const row = relay.storage.sql
      .exec('SELECT state FROM leases WHERE leaseId = ?', leaseId)
      .toArray()[0];
    assert.equal(row.state, 'deleted');
  } finally {
    fake.restore();
    await relay.close();
  }
});

test('healthz fails only for an unreadable ledger or a stalled reaper', async (t) => {
  const fake = fakeProvider();
  fake.install();
  t.after(() => fake.restore());
  const folder = join(scratch, 'health');
  await mkdir(folder, { recursive: true });
  const databasePath = join(folder, 'relay.sqlite');
  const key = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const { config } = await relayConfig(key, databasePath);
  const relay = await helper.startRelay(config, { drainMs: 0 });
  const health = async () => {
    const response = await fetch(`http://127.0.0.1:${relay.address().port}/healthz`);
    return { status: response.status, body: await response.json() };
  };
  try {
    assert.deepEqual(await health(), { status: 200, body: { status: 'ok' } });

    // A halted lease is not a reason to restart the container.
    const leaseId = 'l' + '9'.repeat(31);
    relay.storage.sql.exec(
      `INSERT INTO leases (leaseId, requestId, keyLineage, serverName, serverId, state,
        createdAt, expiresAt, absenceConfirmedAt, reserve, pruneAt)
        VALUES (?, ?, 'lineage', ?, ?, 'needs_attention', ?, ?, NULL, ?, ?)`,
      leaseId,
      'r' + '9'.repeat(62),
      'mcbp-lease-' + leaseId.slice(1),
      '99',
      Date.now() - 600_000,
      Date.now() - 600_000,
      JSON.stringify({ currency: 'USD', hourlyMicros: 1, reservedMicros: 1, maxMicros: 1 }),
      Date.now() + 3_600_000,
    );
    await sleep(300);
    assert.deepEqual(await health(), { status: 200, body: { status: 'ok' } });

    // A due lease with no timer and no run is a stall.
    relay.storage.sql.exec(
      `UPDATE leases SET state = 'active', pruneAt = NULL, nextAttemptAt = NULL,
        expiresAt = ? WHERE leaseId = ?`,
      Date.now() - 600_000,
      leaseId,
    );
    await relay.storage.deleteAlarm();
    assert.deepEqual(await health(), { status: 503, body: { status: 'unavailable' } });

    // A stored alarm without a local timer is the original stall, not health.
    relay.storage.metaPutSync('alarm', Date.now() - 600_000);
    relay.storage.disarm();
    assert.deepEqual(await health(), { status: 503, body: { status: 'unavailable' } });

    // An armed timer that would fire beyond the stall window is still a stall.
    await relay.storage.setAlarm(Date.now() + 10 * 60_000);
    assert.deepEqual(await health(), { status: 503, body: { status: 'unavailable' } });

    // A timer armed to fire inside the window is healthy.
    await relay.storage.setAlarm(Date.now() + 1_000);
    assert.deepEqual(await health(), { status: 200, body: { status: 'ok' } });
    await relay.storage.deleteAlarm();

    // An unreadable ledger is not healthy either.
    relay.storage.close();
    assert.deepEqual(await health(), { status: 503, body: { status: 'unavailable' } });
  } finally {
    await relay.close();
  }
});

test('the Node server derives its request window from the pack create budget', () => {
  // A lease create answers only after the provider settles disk, cloud-config and boot. The
  // window is derived from the pack's own create budget, never a fixed 60 s deadline (live
  // 2026-12-20: the create outlived it and the caller saw an abort while the server existed),
  // and the schema's own ceilings bound it.
  assert.equal(helper.relayRequestTimeoutMs(null), 60_000);
  assert.ok(
    helper.relayRequestTimeoutMs({
      lease: { createFollowUp: { maxPolls: 60, pollIntervalMs: 1_000 } },
    }) > 60_000,
  );
  assert.equal(
    helper.relayRequestTimeoutMs({
      lease: {
        createFollowUp: { maxPolls: 10, pollIntervalMs: 1_000 },
        postCreate: [{ waitFor: { timeoutSeconds: 180 } }, { waitFor: { timeoutSeconds: 120 } }],
      },
    }),
    10 * 16_000 + 300_000 + 60_000,
  );
  assert.equal(
    helper.relayRequestTimeoutMs({ lease: { postCreate: [{ waitFor: { timeoutSeconds: 3_600 } }] } }),
    3_600_000,
  );
});

test('the clock logs a wall clock that is behind the projection once', () => {
  let wall = 1_000_000;
  let mono = 10_000;
  const logs = [];
  const clock = helper.createClock({
    read: () => null,
    write: () => {},
    wall: () => wall,
    mono: () => mono,
    source: 'boottime',
    bootId: 'test-boot',
    log: (message) => logs.push(message),
  });
  wall -= 10_000;
  clock.status();
  clock.status();
  assert.equal(logs.length, 1);
  assert.match(logs[0], /wall clock is 10s behind the lease clock/);
  const before = clock.now();
  mono += 1_000;
  assert.equal(clock.now(), before + 1_000);
});

async function healthServer(core, env) {
  const server = helper.createRelayServer({ core, env });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  return {
    async status() {
      const response = await fetch(`${origin}/healthz`);
      return { status: response.status, body: await response.json() };
    },
    close: () =>
      new Promise((resolve) => {
        server.close(resolve);
        server.closeAllConnections?.();
      }),
  };
}

function seedLease(storage, { leaseId, state, expiresAt, nextAttemptAt = null, serverId = '41' }) {
  storage.sql.exec(
    `INSERT INTO leases (leaseId, requestId, keyLineage, serverName, serverId, state,
      createdAt, expiresAt, nextAttemptAt, reserve)
      VALUES (?, ?, 'lineage', ?, ?, ?, ?, ?, ?, ?)`,
    leaseId,
    'r' + leaseId.slice(1),
    'mcbp-lease-' + leaseId.slice(1),
    serverId,
    state,
    expiresAt - 1_000,
    expiresAt,
    nextAttemptAt,
    JSON.stringify({ currency: 'USD', hourlyMicros: 1, reservedMicros: 1, maxMicros: 1 }),
  );
}

test('a handler failing forever becomes unhealthy after the stall window', async (t) => {
  const folder = join(scratch, 'health-failing');
  await mkdir(folder, { recursive: true });
  const databasePath = join(folder, 'relay.sqlite');
  const key = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const { config } = await relayConfig(key, databasePath);
  let now = 1_700_000_000_000;
  const clock = { now: () => now };
  const storage = helper.openStorage(databasePath);
  const core = new helper.RelayCore(config.relay, storage, clock);
  const leaseId = 'l' + '7'.repeat(31);
  seedLease(storage, {
    leaseId,
    state: 'active',
    expiresAt: now - 10 * 60_000,
    serverId: '41',
  });
  storage.start(
    () => {
      throw new Error('always failing');
    },
    { now: () => now },
  );
  const server = await healthServer(core, config.relay);
  try {
    assert.ok(await waitFor(() => storage.schedulerStatus().failingSince !== null, 2_000));
    assert.deepEqual(await server.status(), { status: 200, body: { status: 'ok' } });

    now += 3 * 60_000;
    assert.deepEqual(await server.status(), {
      status: 503,
      body: { status: 'unavailable' },
    });

    // A successful run clears the failure streak and the lease is deleted normally.
    const fake = fakeProvider();
    fake.install();
    t.after(() => fake.restore());
    storage.stop();
    storage.start(() => core.alarm(), { now: () => now });
    assert.ok(await waitFor(() => storage.schedulerStatus().failingSince === null, 5_000));
    assert.ok(
      await waitFor(
        async () =>
          fake.state.server === null &&
          storage.sql.exec('SELECT state FROM leases WHERE leaseId = ?', leaseId).toArray()[0]
            ?.state === 'deleted',
        5_000,
      ),
    );
    assert.deepEqual(await server.status(), { status: 200, body: { status: 'ok' } });
  } finally {
    await server.close();
    storage.close();
  }
});

test('a provider error the ledger records is not a handler failure', async (t) => {
  const fake = fakeProvider();
  const realFetch = globalThis.fetch;
  const unauthorized = (input, init = {}) => {
    const url = new URL(input instanceof Request ? input.url : input);
    if (url.origin !== native) return realFetch(input, init);
    return new Response(null, { status: 401 });
  };
  globalThis.fetch = unauthorized;
  t.after(() => {
    globalThis.fetch = realFetch;
  });
  const folder = join(scratch, 'health-provider');
  await mkdir(folder, { recursive: true });
  const databasePath = join(folder, 'relay.sqlite');
  const key = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const { config } = await relayConfig(key, databasePath);
  let now = Date.now();
  const clock = { now: () => now };
  const storage = helper.openStorage(databasePath);
  const core = new helper.RelayCore(config.relay, storage, clock);
  const leaseId = 'l' + '6'.repeat(31);
  seedLease(storage, { leaseId, state: 'active', expiresAt: now - 10 * 60_000 });
  storage.start(() => core.alarm(), { now: () => now });
  const server = await healthServer(core, config.relay);
  try {
    assert.ok(
      await waitFor(
        () =>
          storage.sql
            .exec('SELECT lastError FROM leases WHERE leaseId = ?', leaseId)
            .toArray()[0]?.lastError === 'provider_unauthorized',
        5_000,
      ),
    );
    assert.equal(storage.schedulerStatus().failingSince, null);
    // Keep the lease visibly overdue while the ledger's recorded error stands.
    storage.sql.exec(
      'UPDATE leases SET nextAttemptAt = ? WHERE leaseId = ?',
      now - 10 * 60_000,
      leaseId,
    );
    assert.deepEqual(await server.status(), { status: 200, body: { status: 'ok' } });
  } finally {
    await server.close();
    storage.close();
    fake.restore();
  }
});

test('a NULL dueAt row cannot stop the scheduler from deleting a valid lease', async (t) => {
  const fake = fakeProvider();
  fake.install();
  t.after(() => fake.restore());
  const setup = await timerSetup('null-due');
  t.after(() => setup.storage.close());
  setup.expireAt(setup.clock.now() - 1_000);
  const brokenId = 'l' + '5'.repeat(31);
  // `deleting` with no nextAttemptAt makes the generated dueAt NULL.
  seedLease(setup.storage, {
    leaseId: brokenId,
    state: 'deleting',
    expiresAt: setup.clock.now() - 1_000,
    nextAttemptAt: null,
    serverId: '77',
  });
  assert.equal(
    await setup.storage.nextDueAt(),
    setup.storage.sql
      .exec('SELECT dueAt FROM leases WHERE leaseId = ?', setup.request.leaseId)
      .one().dueAt,
  );
  setup.storage.start(() => setup.core.alarm(), { now: () => setup.clock.now() });
  assert.ok(
    await waitFor(deleted(setup, fake), 5_000),
    'the valid lease was not deleted while a NULL dueAt row existed',
  );
  assert.equal(setup.row().state, 'deleted');
});

test('readConfig treats a blank bound as unset', () => {
  // Wrangler and `docker run --env NAME=` deliver an empty string. It must keep the
  // default (lease-only, five volumes, 500 GB), never become a zero bound.
  const { relay, limits } = helper.readConfig({
    PROVIDER: 'acme',
    CLOUD_API_ORIGIN: 'https://api.acme.invalid',
    ALLOWED_PLANS: '118',
    ALLOWED_REGIONS: 'hel1',
    REQUIRED_LABEL: 'managed-by=monovps',
    MONOVPS_PUBLIC_KEY: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
    MONOVPS_CONNECTION_ID: 'c'.repeat(64),
    CLOUD_API_TOKEN: 'provider-fixture',
    LEASE_ONLY: '',
    MAX_PERSISTENT: '',
    MAX_LEASED: ' ',
    CREATES_PER_HOUR: '',
    MAX_VOLUMES: '',
    MAX_VOLUME_GB: '  ',
    MAX_HOURLY_MICRO_USD: '',
    ALLOW_CONSOLE: '',
    RELAY_DAILY_SQL_WRITE_LIMIT: '',
  });
  assert.equal(relay.LEASE_ONLY, 'true');
  assert.equal(relay.MAX_PERSISTENT, '0');
  assert.equal(relay.MAX_VOLUMES, '5');
  assert.equal(relay.MAX_VOLUME_GB, '500');
  assert.equal(relay.MAX_HOURLY_MICRO_USD, undefined);
  assert.equal(relay.ALLOW_CONSOLE, undefined);
  assert.equal(relay.RELAY_DAILY_SQL_WRITE_LIMIT, undefined);
  assert.equal(limits.maxLeased, 10);
  assert.equal(limits.createsPerHour, 30);
});

test('readConfig forwards the operator organization and treats a blank one as unset', () => {
  // The pack's `{organization}` is filled only from this env value, so the Node runtime
  // must carry it through exactly as the Worker does; a blank bound is unset.
  const base = {
    PROVIDER: 'acme',
    CLOUD_API_ORIGIN: 'https://api.acme.invalid',
    ALLOWED_PLANS: '118',
    ALLOWED_REGIONS: 'hel1',
    REQUIRED_LABEL: 'managed-by=monovps',
    MONOVPS_PUBLIC_KEY: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
    MONOVPS_CONNECTION_ID: 'c'.repeat(64),
    CLOUD_API_TOKEN: 'provider-fixture',
  };
  const organization = '33333333-3333-4333-8333-333333333333';
  assert.equal(helper.readConfig({ ...base, ACCOUNT_ORGANIZATION: organization }).relay.ACCOUNT_ORGANIZATION, organization);
  assert.equal(helper.readConfig({ ...base, ACCOUNT_ORGANIZATION: '  ' }).relay.ACCOUNT_ORGANIZATION, undefined);
  assert.equal(helper.readConfig(base).relay.ACCOUNT_ORGANIZATION, undefined);
});

test('readConfig reads the PoolFuse names and falls back to the legacy names', () => {
  const base = {
    PROVIDER: 'acme',
    CLOUD_API_ORIGIN: 'https://api.acme.invalid',
    ALLOWED_PLANS: '118',
    ALLOWED_REGIONS: 'hel1',
    REQUIRED_LABEL: 'managed-by=monovps',
    CLOUD_API_TOKEN: 'provider-fixture',
  };
  const publicKey = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=';
  const pooled = helper.readConfig({
    ...base,
    POOLFUSE_PUBLIC_KEY: publicKey,
    POOLFUSE_CONNECTION_ID: 'c'.repeat(64),
    POOLFUSE_RELAY_EMERGENCY_TOKEN: 'p'.repeat(43),
  });
  const legacy = helper.readConfig({
    ...base,
    MONOVPS_PUBLIC_KEY: publicKey,
    MONOVPS_CONNECTION_ID: 'c'.repeat(64),
    OPERATOR_EMERGENCY_TOKEN: 'p'.repeat(43),
  });
  const preRename = helper.readConfig({
    ...base,
    MONOVPS_PUBLIC_KEY: publicKey,
    MONOVPS_CONNECTION_ID: 'c'.repeat(64),
    MONOVPS_RELAY_EMERGENCY_TOKEN: 'p'.repeat(43),
  });
  for (const config of [pooled, legacy, preRename]) {
    assert.equal(config.relay.POOLFUSE_PUBLIC_KEY, publicKey);
    assert.equal(config.relay.POOLFUSE_CONNECTION_ID, 'c'.repeat(64));
    assert.equal(config.relay.POOLFUSE_RELAY_EMERGENCY_TOKEN, 'p'.repeat(43));
  }
  const limited = helper.readConfig({
    ...base,
    POOLFUSE_PUBLIC_KEY: publicKey,
    POOLFUSE_CONNECTION_ID: 'c'.repeat(64),
    RELAY_DAILY_SQL_WRITE_LIMIT: ' 250000 ',
  });
  assert.equal(limited.relay.RELAY_DAILY_SQL_WRITE_LIMIT, ' 250000 ');
  // The PoolFuse names win when both are set.
  const both = helper.readConfig({
    ...base,
    POOLFUSE_PUBLIC_KEY: publicKey,
    POOLFUSE_CONNECTION_ID: 'c'.repeat(64),
    MONOVPS_PUBLIC_KEY: 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=',
    MONOVPS_CONNECTION_ID: 'd'.repeat(64),
  });
  assert.equal(both.relay.POOLFUSE_PUBLIC_KEY, publicKey);
  assert.equal(both.relay.POOLFUSE_CONNECTION_ID, 'c'.repeat(64));
  // Neither name means a misconfigured relay fails at start, naming the PoolFuse variable.
  assert.throws(
    () => helper.readConfig({ ...base, POOLFUSE_CONNECTION_ID: 'c'.repeat(64) }),
    /POOLFUSE_PUBLIC_KEY is required/,
  );
});
