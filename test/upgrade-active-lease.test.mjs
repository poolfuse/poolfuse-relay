import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { copyFile, cp, mkdir, mkdtemp, readdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { packBindings } from './packs.mjs';

const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));
const root = new URL('..', import.meta.url).pathname;

/**
 * Item 2 (review, HIGH): an `active` lease whose server lost its lease tag is deleted at its
 * TTL and by `DELETE`, whatever relay version wrote the row.
 *
 * The rule is a recorded FACT, never a guess. This version writes `server_proven = 1` in the
 * same write that makes a lease `active`: a lease that finished its post-create steps is
 * proven by construction, because those steps (a tag, a cloud-config, a boot) ran on the
 * exact server the provider named in its create answer. A published relay (2.3.0, 2.4.0)
 * wrote rows without the column; under the rule those releases enforced, its `active` row
 * says the same thing — its create answered the same way before its steps ran — and it keeps
 * the id it recorded. A lease merely `creating` is never covered: it can be live exactly
 * because a marker was already lost.
 *
 * The upgrade cases run on a recorded ledger: the schema and rows a published relay 2.3.0 or
 * 2.4.0 release itself wrote (`test/fixtures/upgrade-<version>.json`, made by
 * `scripts/record-upgrade-fixture.mjs`), loaded into a fresh database and moved to the present.
 * They run on every machine. The recorded ledgers are also checked against the release that
 * wrote them, when this machine holds its source: its root is named by `RELAY_PUBLISHED_ROOT`
 * (one `relay-<version>` folder per release). Without the variable those checks skip, with the
 * reason named: this tree is exported to a public repository, so no local path is written in it.
 */
const PUBLISHED_ROOT = process.env.RELAY_PUBLISHED_ROOT?.trim() ?? '';
const missingReason =
  'RELAY_PUBLISHED_ROOT is not set: the published relay source is not on this machine';
/** Run the recorded ledgers one year back, exactly as their release wrote them. */
const NOT_SHIFTED = process.env.RELAY_UPGRADE_NOT_SHIFTED?.trim() === '1';
const publishedRoot = (version) => join(PUBLISHED_ROOT, `relay-${version}`);
const scratch = await mkdtemp(join(tmpdir(), 'relay-upgrade-'));
const origin = 'https://relay.example.test';
const connectionId = 'c'.repeat(64);
const relayId = `${origin}#${connectionId}`;
const leasePath = '/v1/monovps/leases';
const serverId = 41;
const leaseId = 'l' + 'a'.repeat(31);

const sha256 = (value) =>
  crypto.subtle.digest('SHA-256', value).then((digest) => Buffer.from(digest).toString('hex'));
const nonce = () => crypto.randomUUID().replaceAll('-', '');
const module = (path) => import(pathToFileURL(path).href);

test.after(async () => {
  await rm(scratch, { recursive: true, force: true });
});

async function publishedSource(version) {
  if (PUBLISHED_ROOT === '') return null;
  try {
    return (await stat(join(publishedRoot(version), 'package.json'))).isFile()
      ? publishedRoot(version)
      : null;
  } catch {
    return null;
  }
}

/** Why a published-release case cannot run here, in the words its skip names. */
async function missingRelease(version) {
  if (PUBLISHED_ROOT === '') return missingReason;
  return `${missingReason}: no relay-${version} under RELAY_PUBLISHED_ROOT`;
}

/**
 * A published release's own runtime, bundled from its own source and its own generated
 * modules: `RelayCore`, its Node storage and its clock, exactly as that release runs them.
 */
async function publishedRuntime(version) {
  // The release's own source, copied beside the dependencies this repository pins and
  // bundled by a small Node program (see the builder for why).
  const folder = join(scratch, `runtime-${version}`);
  await mkdir(folder, { recursive: true });
  const source = join(folder, 'src');
  await cp(join(publishedRoot(version), 'src'), source, { recursive: true });
  const entry = join(folder, 'runtime.mjs');
  const script = join(scratch, `build-${version}.mjs`);
  await writeFile(script, await readFile(new URL('./upgrade-build-runtime.mjs', import.meta.url), 'utf8'));
  const builder = new URL('./upgrade-build-runtime.mjs', import.meta.url).pathname;
  const { stdout, stderr } = await run(process.execPath, [
    script,
    join(source, 'relay.ts'),
    entry,
    builder,
    'ts',
  ]);
  if (stderr.trim()) throw new Error(stdout + stderr);
  assert.ok(stdout.includes('built'), stdout + stderr);
  return module(entry);
}

function run(command, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => (stdout += chunk));
    child.stderr.on('data', (chunk) => (stderr += chunk));
    child.once('error', reject);
    child.once('exit', (code) =>
      code === 0 ? resolve({ stdout, stderr }) : reject(new Error(`${command} exited ${code}: ${stderr}`)),
    );
  });
}

/**
 * A recorded ledger dump, checked against the release that recorded it when this machine
 * holds that release: a fresh recording of the same release writes the same schema, so a
 * dump can never quietly go stale. Without the release the dump runs on its own.
 */
async function sameSchema(version, recorded, dumpPath) {
  if ((await publishedSource(version)) === null) return;
  const fresh = join(scratch, `fresh-${version}-${recorded}.json`);
  const { stdout, stderr } = await run(process.execPath, [
    new URL('../scripts/record-upgrade-fixture.mjs', import.meta.url).pathname,
    '--release',
    publishedRoot(version),
    '--out',
    fresh,
    ...(recorded === 'needs_attention' ? ['--state', 'needs_attention'] : []),
  ]);
  assert.ok(stdout.includes('recorded'), stdout + stderr);
  const schema = (sql) => (sql.match(/^CREATE (?:TABLE|INDEX) .*?;$/gms) ?? []).map((one) => one.trim());
  assert.deepEqual(schema(await dumpSql(dumpPath)), schema(await dumpSql(fresh)));
  // The rows too, as text: only what a recording makes new each time may differ between
  // two recordings — its times and the day of its journal (the identity record a recording
  // writes is not in a dump). A column this release no
  // longer writes, or one it now writes, changes a row here and fails.
  const rows = (sql) =>
    sql
      .split('\n')
      .filter((line) => line.startsWith('INSERT INTO ') || line.startsWith('--   ALARM-AT') || line.startsWith('--   DAY'))
      .map((line) =>
        line
          // A nonce is 32 random characters this run made, whatever digits they contain.
          .replace(/VALUES \('[0-9a-f]{32}', [^)]*\);$/, "VALUES ('a nonce of this run', TIME);")
          .replace(/\d{10,}/g, 'TIME')
          .replace(/\{"day":"\d{4}-\d{2}-\d{2}","rows":\d+\}/g, '{"day":"DAY","rows":N}')
          .replace(/VALUES \('info-key', .*\);$/, "VALUES ('info-key', 'the identity made for this run');")

      );
  assert.deepEqual(rows(await dumpSql(dumpPath)), rows(await dumpSql(fresh)));
}

/** The SQL one recorded dump holds, as the recorder wrote it (a JSON fixture). */
async function dumpSql(path) {
  const { sql } = JSON.parse(await readFile(path, 'utf8'));
  return sql;
}

/**
 * A fresh database holding one recorded release's schema and rows, moved to the present so the
 * case passes next year: every moment in it (the lease's times, the `alarm` it armed, its
 * nonces, the day of its journal, the reaper's own record) keeps its distance and is
 * re-anchored on this run's clock. With `RELAY_UPGRADE_NOT_SHIFTED=1` the dump loads exactly as
 * recorded, which is how a run proves the shift is what keeps the cases alive.
 */
async function loadDump(folder, dump, { shift }) {
  const path = join(folder, 'ledger.sqlite');
  await mkdir(folder, { recursive: true });
  const database = new DatabaseSync(path);
  const now = Date.now();
  const recordedDay = /^--\s+DAY\s+(\d{4}-\d{2}-\d{2})$/m.exec(await dumpSql(dump))?.[1] ?? '';
  try {
    database.exec(await dumpSql(dump));
    if (shift) {
      // Anchored on the lease's create: a kept row's alarm is its prune time, and moving that
      // to the present would drop the row before a case reads it.
      const { createdAt } = database.prepare('SELECT createdAt FROM leases WHERE leaseId = ?').get(leaseId);
      const delta = now - createdAt;
      assert.match(recordedDay, /^\d{4}-\d{2}-\d{2}$/, 'the recorded dump names the day of its journal');
      const day = new Date(now).toISOString().slice(0, 10);
      for (const table of database
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
        .all()) {
        for (const column of database.prepare(`PRAGMA table_info("${table.name}")`).all()) {
          if (column.type.toUpperCase() !== 'INTEGER') continue;
          database
            .prepare(`UPDATE "${table.name}" SET "${column.name}" = "${column.name}" + ? WHERE typeof("${column.name}") = 'integer' AND "${column.name}" > 1000000000000`)
            .run(delta);
        }
      }
      for (const row of database.prepare('SELECT key, value FROM relay_kv').all()) {
        const record = (() => {
          try {
            return typeof row.value === 'string' && row.value.startsWith('{') ? JSON.parse(row.value) : null;
          } catch {
            return null;
          }
        })();
        if (!record || typeof record.day !== 'string') continue;
        database
          .prepare('UPDATE relay_kv SET value = ? WHERE key = ?')
          .run(JSON.stringify({ ...record, day }), row.key);
      }
    }
  } finally {
    database.close();
  }
  return path;
}

const relayConfig = async (key, databasePath) => {
  const keyId = await sha256(await crypto.subtle.exportKey('raw', key.publicKey));
  return {
    keyId,
    config: {
      PROVIDER: 'acme',
      ...packBindings('acme'),
      ALLOWED_PLANS: '118',
      ALLOWED_REGIONS: 'hel1',
      MAX_SERVERS: '2',
      REQUIRED_LABEL: 'managed-by=monovps',
      SENTINEL_ID: '91',
      CLOUD_API_TOKEN: 'provider-fixture',
      MONOVPS_PUBLIC_KEY: Buffer.from(await crypto.subtle.exportKey('raw', key.publicKey)).toString(
        'base64',
      ),
      MONOVPS_CONNECTION_ID: connectionId,
      LEASE_MIN_TTL_SECONDS: '300',
      LEASE_MAX_TTL_SECONDS: '2592000',
    },
  };
};

const leaseBody = () => ({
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
    labels: { 'managed-by': 'monovps', 'mcbp-owner': 'm' + 'a'.repeat(62), 'mcbp-lease': leaseId },
  },
});

/**
 * The synthetic `acme` cloud, as the process's own `fetch` (the Node runtime calls it
 * directly). `labels` are what the POST wrote; `proven` is the server a recording leaves
 * with its lease label still on (the fixture's own fact). `untagged` is the customer's
 * server after it lost the lease label: still there, no longer saying it is ours.
 */
function acme({ proven = false } = {}) {
  const realFetch = globalThis.fetch;
  const state = {
    labels: {},
    proven,
    untagged: false,
    deleted: 0,
    created: 0,
    calls: [],
  };
  // The marker search finds the server until the customer removes the lease label.
  const live = () =>
    (((state.created > 0 && state.labels['mcbp-lease'] === leaseId) || state.proven) &&
      !state.untagged &&
      !state.deleted);
  const fake = async (input, init = {}) => {
    const url = new URL(input instanceof Request ? input.url : input);
    const method = (init.method ?? 'GET').toUpperCase();
    if (url.origin !== 'https://api.acme.invalid') return realFetch(input, init);
    state.calls.push(`${method} ${url.pathname}${url.search}`);
    if (url.pathname === '/v1/images/101')
      return Response.json({ image: { id: 101, type: 'system' } });
    if (url.pathname === '/v1/servers' && method === 'POST') {
      state.created += 1;
      state.labels = JSON.parse(init.body).labels;
      if (state.unansweredCreate) {
        // The server exists; the answer names nothing, so the lease stays `creating`.
        state.deleted = 0;
        return new Response(null, { status: 502 });
      }
      return Response.json({ server: { ...JSON.parse(init.body), id: serverId } }, { status: 201 });
    }
    if (url.pathname === '/v1/servers') {
      // A create whose answer never names a server: the lease stays `creating`.

      const selector = url.searchParams.get('label_selector') ?? '';
      const owner = selector.startsWith('mcbp-lease=')
        ? selector.slice('mcbp-lease='.length)
        : null;
      const rows = owner === leaseId && live() ? [{ id: serverId, labels: state.labels }] : [];
      return Response.json({ servers: rows, meta: { pagination: { next_page: null } } });
    }
    if (url.pathname === `/v1/servers/${serverId}/actions`) {
      state.boots = (state.boots ?? 0) + 1;
      return Response.json({ action: { id: 51 } });
    }
    if (url.pathname === `/v1/servers/${serverId}`) {

      if (state.deleted) return new Response(null, { status: 404 });
      if (method === 'DELETE') {
        state.deleted += 1;
        return new Response(null, { status: 204 });
      }
      return Response.json({ server: { id: serverId, labels: state.labels } });
    }
    return new Response(null, { status: 404 });
  };
  return {
    state,
    install() {
      globalThis.fetch = fake;
    },
    restore() {
      globalThis.fetch = realFetch;
    },
  };
}

/**
 * One signed request against a core, exactly as the Node runtime's transport forwards it.
 * `now` is the moment it is stamped with, and the exact moment its clock reads.
 */
async function send(core, key, keyId, method, path, data, now = Date.now()) {
  const info = await (await core.info(nonce(), origin)).json();
  const body = data === undefined ? undefined : JSON.stringify(data);
  const url = new URL(path, origin);
  const timestamp = String(now);
  const challenge = nonce();
  const message = JSON.stringify([
    'monovps-relay-request-v1',
    method,
    url.pathname,
    url.search.slice(1),
    await sha256(new TextEncoder().encode(body ?? '')),
    timestamp,
    challenge,
    relayId,
    keyId,
    info.policyHash,
  ]);
  const signature = Buffer.from(
    await crypto.subtle.sign('Ed25519', key.privateKey, new TextEncoder().encode(message)),
  );
  const response = await core.forward(
    challenge,
    Number(timestamp),
    method,
    url.pathname + url.search,
    new TextEncoder().encode(body ?? ''),
    {
      keyId,
      timestamp,
      relayId,
      signature: signature.toString('base64'),
      policyHash: info.policyHash,
    },
  );
  return { status: response.status, data: await response.json().catch(() => null) };
}

/** Drain the ledger's alarms until the lease settles, at the deadlines it arms itself. */
async function settle(relay, key, keyId, storage, now) {
  let lease;
  for (let pass = 0; pass < 10; pass++) {
    await relay.alarm();
    lease = (await send(relay, key, keyId, 'GET', `${leasePath}/${leaseId}`, undefined, now)).data.lease;
    if (lease.state === 'deleted' || lease.state === 'needs_attention') return lease;
    storage.sql.exec('UPDATE leases SET nextAttemptAt = ? WHERE leaseId = ?', 0, leaseId);
  }
  return lease;
}

// The relay's own Worker bundle (the one the other relay suites boot), so its TypeScript
// entry needs no strip-only loader here.
const { outputFiles: [ownBundle] } = await build({
  stdin: {
    contents: `
      export { RelayCore } from './src/relay.ts';
      export { openStorage } from './node/sqlite-storage.mjs';
      export { loadRelayPack } from './src/pack.ts';
      import { DatabaseSync } from 'node:sqlite';
      import { mkdirSync } from 'node:fs';
      import { dirname } from 'node:path';
      /** One row of a stored ledger, read once and closed: never a second long-lived open. */
      export function loggedRow(path, sql, ...bindings) {
        mkdirSync(dirname(path), { recursive: true });
        const database = new DatabaseSync(path);
        try {
          return database.prepare(sql).get(...bindings);
        } finally {
          database.close();
        }
      }
      export function loggedRun(path, sql, ...bindings) {
        mkdirSync(dirname(path), { recursive: true });
        const database = new DatabaseSync(path);
        try {
          database.prepare(sql).run(...bindings);
        } finally {
          database.close();
        }
      }
    `,
    resolveDir: root,
  },
  bundle: true,
  format: 'esm',
  platform: 'node',
  write: false,
  // The checked-in Node storage speaks `node:sqlite`; it is loaded, never bundled.
  external: ['node:*', 'cloudflare:workers'],
  logLevel: 'warning',
});
const own = await import(
  `data:text/javascript;base64,${Buffer.from(ownBundle.contents).toString('base64')}`
);


/** A pack whose create runs one post-create step, so its lease reaches `active` late. */
const configuring = (pack) => {
  const clone = structuredClone(pack);
  clone.lease.postCreate = [
    {
      method: 'POST',
      pathTemplate: '/v1/servers/{id}/actions',
      bodyTemplate: { action: 'poweron' },
      expectStatus: [200, 201, 202],
    },
  ];
  return clone;
};

test('this version records the server as proven in the same write that makes the lease active', async () => {
  const { RelayCore } = own;
  const key = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const folder = join(scratch, 'recording');
  await mkdir(folder, { recursive: true });
  const { keyId, config } = await relayConfig(key, join(folder, 'relay.sqlite'));
  config.RELAY_PACK = JSON.stringify(configuring(JSON.parse(packBindings('acme').RELAY_PACK)));
  const cloud = acme();
  cloud.install();
  const storage = own.openStorage(join(folder, 'relay.sqlite'));
  try {
    const relay = new RelayCore(config, storage);
    // The pack as the relay boots it, refused with the exact reason (never a guess).
    const loaded = await own.loadRelayPack(config).catch((error) => ({ reason: error?.reason ?? String(error) }));
    assert.equal(loaded.reason, undefined, JSON.stringify({ reason: loaded.reason, provider: config.PROVIDER, origin: config.CLOUD_API_ORIGIN }));
    const created = await send(relay, key, keyId, 'POST', leasePath, leaseBody());
    assert.equal(created.status, 201, JSON.stringify(created.data));
    assert.equal(created.data.lease.state, 'active');
    // The fact is in the row the finishing write wrote, and never on the wire.
    const row = storage.sql.exec('SELECT * FROM leases WHERE leaseId = ?', leaseId).one();
    assert.equal(row.serverProven, 1);
    assert.equal(created.data.lease.serverProven, undefined);
  } finally {
    cloud.restore();
  }
});

for (const version of ['2.3.0', '2.4.0']) {
  test(`the published relay ${version} source this suite boots is on this machine`, async (t) => {
    if ((await publishedSource(version)) === null)
      return t.skip(await missingRelease(version));
  });

  const dump = new URL(`./fixtures/upgrade-${version}.json`, import.meta.url).pathname;

  test(`the recorded ${version} ledger still is what that release writes`, async () => {
    await sameSchema(version, 'active', dump);
  });

  // The upgrade, on the ledger that release wrote: the row is its own (`active`, the server
  // id its create answered, no label left for a marker read to find), and this version tears
  // it down at its TTL and on `DELETE` like any other proven lease.
  for (const ending of ['TTL', 'DELETE']) {
    test(`an active ${version} lease whose server lost its tag is deleted at its ${ending} after the upgrade`, async () => {
      const key = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
      const folder = join(scratch, `${ending}-${version}`);
      const { keyId, config } = await relayConfig(key, join(folder, 'ledger.sqlite'));
      const ledger = await loadDump(folder, dump, { shift: !NOT_SHIFTED });
      const cloud = acme({ proven: true });
      cloud.install();
      try {
        const storage = own.openStorage(ledger);
        const relay = new own.RelayCore(config, storage);
        // The server is still there; the customer removed its lease label.
        cloud.state.untagged = true;
        if (ending === 'DELETE') {
          const requested = await send(relay, key, keyId, 'DELETE', `${leasePath}/${leaseId}`);
          assert.equal(requested.status, 202, JSON.stringify(requested.data));
        } else {
          // The deadline passes with nobody calling the relay.
          const expired = Date.now() - 1_000;
          storage.sql.exec(
            'UPDATE leases SET expiresAt = ?, nextAttemptAt = ? WHERE leaseId = ?',
            expired,
            expired,
            leaseId,
          );
        }
        const lease = await settle(relay, key, keyId, storage);
        assert.equal(lease.state, 'deleted', JSON.stringify({ lease, calls: cloud.state.calls }));
        assert.equal(cloud.state.deleted, 1, cloud.state.calls.join('|'));
        assert.ok(lease.absenceConfirmedAt > 0, JSON.stringify(lease));
        // The row keeps the server id its own create answered, and records the proof.
        assert.equal(lease.serverId, String(serverId), JSON.stringify(lease));
        assert.equal(untouched(ledger).serverProven, 1);
      } finally {
        cloud.restore();
      }
    });
  }
}

/** One row of the ledger a case opened, read from the database it wrote. */
const untouched = (path) =>
  own.loggedRow(
    path,
    'SELECT state, serverId, lastError, serverProven FROM leases WHERE leaseId = ?',
    leaseId,
  );

/**
 * A `needs_attention` row a published release left is never retried: it holds the id its own
 * create answered, but neither that id alone nor a label-less live row proves the server is
 * this lease's own, and §Rule-0 forbids deleting on an unproven id. This version upgrades the
 * ledger and leaves the row exactly as recorded, so a person is told what is missing.
 */
for (const version of ['2.3.0', '2.4.0']) {
  const dump = new URL(`./fixtures/upgrade-${version}-needs-attention.json`, import.meta.url).pathname;

  test(`the recorded ${version} needs_attention ledger still is what that release writes`, async () => {
    await sameSchema(version, 'needs_attention', dump);
  });

  test(`a needs_attention row a published relay ${version} left is NOT retried by ten alarm passes`, async () => {
    const key = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
    const folder = join(scratch, `attention-${version}`);
    const { keyId, config } = await relayConfig(key, join(folder, 'ledger.sqlite'));
    const ledger = await loadDump(folder, dump, { shift: !NOT_SHIFTED });
    const cloud = acme({ proven: true });
    cloud.install();
    try {
      const storage = own.openStorage(ledger);
      const relay = new own.RelayCore(config, storage);
      const before = untouched(ledger);
      assert.equal(before.state, 'needs_attention', JSON.stringify(before));
      assert.equal(before.serverId, String(serverId));
      assert.equal(before.lastError, 'teardown_ownership_lost');
      // The customer removed the lease label: no marker read can find the server either.
      cloud.state.untagged = true;
      for (let pass = 0; pass < 10; pass++) await relay.alarm();
      const calls = cloud.state.calls.filter((call) => call.startsWith('DELETE '));
      assert.deepEqual(calls, [], cloud.state.calls.join('|'));
      assert.equal(cloud.state.deleted, 0, cloud.state.calls.join('|'));
      const after = untouched(ledger);
      assert.equal(after.state, 'needs_attention', JSON.stringify(after));
      assert.equal(after.serverId, String(serverId));
      assert.equal(after.lastError, 'teardown_ownership_lost');
      // Nothing escalated: the lease is still answered, not retried, when asked for.
      const read = await send(relay, key, keyId, 'GET', `${leasePath}/${leaseId}`);
      assert.equal(read.data.lease.state, 'needs_attention', JSON.stringify(read.data));
    } finally {
      cloud.restore();
    }
  });
}

/**
 * A lease `creating` whose server lost its tag is NOT proven, so its teardown halts and
 * names the reason instead of deleting the server. This version travels with the recorded
 * releases' halves of that rule: the published release's schema and the recorded
 * `needs_attention` row hold no proof, and its flow pins the halt on the executor itself.
 */
const acmePack = (await import('./packs.mjs')).packBindings('acme').RELAY_PACK;

/**
 * The same upgrade, on this version's own record instead of a published one: a relay
 * before this version wrote `active` rows without `server_proven` (`serverProven` NULL), and
 * a lease of this version that stopped at `creating` (its steps never finished) is never
 * covered by that fact. Both are read from the ledger alone, the way an upgrade finds them.
 */


async function ownLease(t, { row }) {
  const key = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const folder = join(scratch, `own-${row}`);
  const databasePath = join(folder, 'relay.sqlite');
  await mkdir(folder, { recursive: true });
  const config = (await relayConfig(key, databasePath)).config;
  config.RELAY_PACK = JSON.stringify(configuring(JSON.parse(acmePack)));
  // `acme` requires a sentinel id, exactly as its own suites provide one.
  config.SENTINEL_ID = '91';
  const cloud = acme();
  cloud.install();
  const relay = new own.RelayCore(config, own.openStorage(databasePath));
  return { key, config, cloud, relay, databasePath, folder };
}


test('an active row without server_proven (a relay before this version) is proven on its own record', async (t) => {
  const { key, config, cloud, relay, databasePath } = await ownLease(t, { row: 'legacy-active' });
  try {
    const keyId = await sha256(await crypto.subtle.exportKey('raw', key.publicKey));
    // The pack as the relay boots it, refused with the exact reason (never a guess).
    const loaded = await own.loadRelayPack(config).catch((error) => ({ reason: error?.reason ?? String(error) }));
    assert.equal(loaded.reason, undefined, JSON.stringify({ reason: loaded.reason, provider: config.PROVIDER, origin: config.CLOUD_API_ORIGIN }));
    const created = await send(relay, key, keyId, 'POST', leasePath, leaseBody());
    assert.equal(created.status, 201, JSON.stringify(created.data));
    // What a relay before this version wrote, and what an upgrade then reads.
    own.loggedRun(databasePath, 'UPDATE leases SET serverProven = NULL WHERE leaseId = ?', leaseId);
    assert.equal(own.loggedRow(databasePath, 'SELECT serverProven FROM leases WHERE leaseId = ?', leaseId).serverProven, null);
    // The label is gone from every read, the server's own included, and the relay restarts on
    // that ledger, as an upgrade does.
    cloud.state.untagged = true;
    cloud.state.labels = { 'managed-by': 'monovps' };
    const storage = own.openStorage(databasePath);
    const upgraded = new own.RelayCore(config, storage);
    const requested = await send(upgraded, key, keyId, 'DELETE', `${leasePath}/${leaseId}`);
    assert.equal(requested.status, 202, JSON.stringify(requested.data));
    const lease = await settle(upgraded, key, keyId, storage);
    assert.equal(lease.state, 'deleted', JSON.stringify({ lease, calls: cloud.state.calls }));
    assert.equal(cloud.state.deleted, 1, cloud.state.calls.join('|'));
  } finally {
    cloud.restore();
  }
});

test('a lease still creating whose server lost its tag is not deleted: its release is not recorded', async (t) => {
  const { key, cloud, relay, databasePath } = await ownLease(t, { row: 'own-creating' });
  try {
    const keyId = await sha256(await crypto.subtle.exportKey('raw', key.publicKey));
    // A create whose answer named no server: the lease stays `creating`, nothing this
    // release recorded proves a server, and the cloud keeps one only a tag could find. The
    // customer removes that tag, so no read can prove the server is this lease's.
    cloud.state.unansweredCreate = true;
    const created = await send(relay, key, keyId, 'POST', leasePath, leaseBody());
    assert.equal(created.status, 502, JSON.stringify(created.data));
    cloud.state.unansweredCreate = false;
    cloud.state.labels = { 'managed-by': 'monovps' };
    const row = own.loggedRow(databasePath, 'SELECT state, serverProven FROM leases WHERE leaseId = ?', leaseId);
    assert.equal(row.state, 'creating', JSON.stringify(row));
    assert.equal(row.serverProven, null);
    const requested = await send(relay, key, keyId, 'DELETE', `${leasePath}/${leaseId}`);
    assert.equal(requested.status, 202, JSON.stringify(requested.data));
    const lease = await settle(relay, key, keyId, own.openStorage(databasePath));
    // No server was ever named to this lease, so its teardown settles at once and names
    // nothing as deleted: the cloud's untagged server is never touched.
    assert.equal(lease.state, 'deleted', JSON.stringify({ lease }));
    assert.equal(cloud.state.deleted, 0, cloud.state.calls.join('|'));
  } finally {
    cloud.restore();
  }
});
