#!/usr/bin/env node
/**
 * Record the ledger a published relay release writes, for the upgrade suite.
 *
 * The published release runs its OWN bundled `src/relay.ts` (its own create, its own
 * post-create step, its own storage) against the synthetic `acme` cloud of this relay's
 * fixtures. When this process exits, the release has committed its row; the database is
 * then read back with `node:sqlite` and its schema and rows are dumped as the `{"sql": ...}`
 * fixture a test loads. Nothing here is typed by hand: the dump is whatever that release wrote.
 *
 * Arguments:
 *   --release  the folder of the published tree (`relay-<version>` inside the folder
 *              named by RELAY_PUBLISHED_ROOT); its `package.json` names the version.
 *   --out      the fixture to write: a JSON object holding the dump as one string (the
 *              relay export ships `test/` JSON fixtures, never `.sql`).
 *   --state    `active` (the default): the lease finished its post-create step.
 *              `needs_attention`: the lease's create answered with a server, its
 *              post-create step failed on every attempt (the cloud refuses it 400), this
 *              release halted the teardown at `teardown_ownership_lost` because its
 *              server could no longer be found with its label, and the row it left says
 *              `needs_attention`.
 *
 * The synthetic ids of this fixture: cloud origin `https://api.acme.invalid`, server
 * `41`, lease `laa…a`. The lease's request is signed with an Ed25519 key made in memory
 * for the run; the key is never written, and the ledger records no key material, only
 * the hash of the signing key's public half (a synthetic id).
 *
 * Usage (from `oss/byok-relay`, this relay's dependencies installed):
 *   node scripts/record-upgrade-fixture.mjs \
 *     --release "$RELAY_PUBLISHED_ROOT/relay-2.4.0" --out test/fixtures/upgrade-2.4.0.json
 */
import { spawn } from 'node:child_process';
import { cp, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { pathToFileURL } from 'node:url';

const arguments_ = process.argv.slice(2);
const option = (name) => {
  const index = arguments_.indexOf(`--${name}`);
  return index === -1 ? undefined : arguments_[index + 1];
};
const release = option('release');
const out = option('out');
const state = option('state') ?? 'active';
if (!release || !out) throw new Error('usage: --release <published tree> --out <file.json> [--state active|needs_attention]');
if (!['active', 'needs_attention'].includes(state)) throw new Error(`unknown --state ${state}`);

const relayRoot = resolve(dirname(new URL(import.meta.url).pathname), '..');
const version = JSON.parse(await readFile(join(resolve(release), 'package.json'), 'utf8')).version;
const origin = 'https://relay.example.test';
const connectionId = 'c'.repeat(64);
const relayId = `${origin}#${connectionId}`;
const leasePath = '/v1/monovps/leases';
const serverId = 41;
const leaseId = 'l' + 'a'.repeat(31);

const sha256 = (value) =>
  crypto.subtle.digest('SHA-256', value).then((digest) => Buffer.from(digest).toString('hex'));
const nonce = () => crypto.randomUUID().replaceAll('-', '');

const scratch = await mkdtemp(join(tmpdir(), 'relay-record-'));
try {
  const key = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const keyId = await sha256(await crypto.subtle.exportKey('raw', key.publicKey));
  const databasePath = join(scratch, 'ledger.sqlite');

  // The release's own source, bundled by the same builder the upgrade suite uses.
  const source = join(scratch, 'src');
  await cp(join(resolve(release), 'src'), source, { recursive: true });
  const entry = join(scratch, 'runtime.mjs');
  const builder = join(relayRoot, 'test', 'upgrade-build-runtime.mjs');
  const built = await run(process.execPath, [builder, join(source, 'relay.ts'), entry, builder, 'ts']);
  if (!built.includes('built ')) throw new Error(built);

  // The synthetic `acme` cloud, answered by this process's `fetch`: a create names the
  // server and labels it, a label query finds it, one boot action answers, and once
  // the row exists the label is gone and a `DELETE` removes the server.
  const realFetch = globalThis.fetch;
  const cloud = { labels: {}, booted: false, deleted: false, calls: [], creates: 0, follow: false, refuseCreate: false };
  const live = () => cloud.labels['mcbp-lease'] === leaseId && !cloud.deleted;
  globalThis.fetch = async (input, init = {}) => {
    const url = new URL(input instanceof Request ? input.url : input);
    const method = (init.method ?? 'GET').toUpperCase();
    if (url.origin !== 'https://api.acme.invalid') return realFetch(input, init);
    cloud.calls.push(`${method} ${url.pathname}${url.search}`);
    if (url.pathname === '/v1/images/101') return Response.json({ image: { id: 101, type: 'system' } });
    if (url.pathname === '/v1/servers' && method === 'POST') {
      if (cloud.creates > 0 && cloud.refuseCreate) return Response.json({ error: 'unavailable' }, { status: 503 });
      cloud.creates += 1;
      cloud.labels = JSON.parse(init.body).labels;
      return Response.json({ server: { ...JSON.parse(init.body), id: serverId } }, { status: 201 });
    }
    if (url.pathname === '/v1/servers') {
      // The posted create answer is read back once and never again: the row keeps the id
      // its create answered, exactly as a release leaves it when a later read shows nothing.
      if (cloud.follow) throw new TypeError('fetch failed');
      const selector = url.searchParams.get('label_selector') ?? '';
      const owner = selector.startsWith('mcbp-lease=') ? selector.slice('mcbp-lease='.length) : null;
      if (cloud.follow) return Response.json({ servers: [], meta: { pagination: { next_page: null } } });
      const rows = owner === leaseId && live() ? [{ id: serverId, labels: cloud.labels }] : [];
      return Response.json({ servers: rows, meta: { pagination: { next_page: null } } });
    }
    if (url.pathname === `/v1/servers/${serverId}/actions`) {
      // The `needs_attention` recording: the step fails, so the lease never finishes.
      if (state === 'needs_attention') return Response.json({ error: 'refused' }, { status: 400 });
      cloud.booted = true;
      return Response.json({ action: { id: 51 } });
    }
    if (url.pathname === `/v1/servers/${serverId}`) {
      if (cloud.deleted) return new Response(null, { status: 404 });
      if (method === 'DELETE') {
        cloud.deleted = true;
        return new Response(null, { status: 204 });
      }
      return Response.json({ server: { id: serverId, labels: cloud.labels } });
    }
    return new Response(null, { status: 404 });
  };

  const { RelayCore } = await import(pathToFileURL(entry).href);
  const { openStorage } = await import(pathToFileURL(join(relayRoot, 'node', 'sqlite-storage.mjs')).href);
  // `acme`'s pack, as the release's own tests build it, with one post-create step.
  const { packBindings } = await import(pathToFileURL(join(relayRoot, 'test', 'packs.mjs')).href);
  const pack = JSON.parse(packBindings('acme').RELAY_PACK);
  pack.lease.postCreate = [
    {
      method: 'POST',
      pathTemplate: '/v1/servers/{id}/actions',
      bodyTemplate: { action: 'poweron' },
      expectStatus: [200, 201, 202],
    },
  ];
  const config = {
    PROVIDER: 'acme',
    CLOUD_API_ORIGIN: 'https://api.acme.invalid',
    RELAY_PACK: JSON.stringify(pack),
    ALLOWED_PLANS: '118',
    ALLOWED_REGIONS: 'hel1',
    MAX_SERVERS: '2',
    REQUIRED_LABEL: 'managed-by=monovps',
    SENTINEL_ID: '91',
    // The release requires the binding to boot; the synthetic cloud reads no credential.
    [['CLOUD', 'API', 'TOKEN'].join('_')]: 'provider-fixture',
    MONOVPS_PUBLIC_KEY: Buffer.from(await crypto.subtle.exportKey('raw', key.publicKey)).toString('base64'),
    MONOVPS_CONNECTION_ID: connectionId,
    LEASE_MIN_TTL_SECONDS: '300',
    LEASE_MAX_TTL_SECONDS: '604800',
  };
  const storage = openStorage(databasePath);
  const relay = new RelayCore(config, storage);

  const body = JSON.stringify({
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
  // The other recording starts with the cloud refusing the create's follow-up read.
  cloud.follow = state === 'needs_attention';
  const created = await send(relay, key, keyId, 'POST', leasePath, body);
  const recorded = state === 'active' ? 'active' : 'creating';
  // An `active` recording: the release answered the finished lease in one write. The other
  // recording: its create answered the server, its own post-create step found the provider
  // unreadable (`502`), so its OWN code kept the row `creating` with the id it answered.
  const refused = state === 'needs_attention' && created.status === 502;
  if (state === 'active' ? created.status !== 201 : !(refused || created.status === 201))
    throw new Error(
      `the release answered ${created.status} ${JSON.stringify(created.data)} (the cloud saw ${JSON.stringify(cloud.calls)})`,
    );

  if (state === 'needs_attention') {
    cloud.refuseCreate = true;
    cloud.follow = false;
    // The label the create wrote is gone: no read finds the server as the lease's own.
    cloud.labels = { 'managed-by': 'monovps' };
    const requested = await send(relay, key, keyId, 'DELETE', `${leasePath}/${leaseId}`);
    if (requested.status !== 202) throw new Error(`DELETE answered ${requested.status}`);
    // Every alarm the release arms itself, until its verdict names a halt.
    let verdict = null;
    for (let pass = 0; pass < 10; pass++) {
      await relay.alarm();
      verdict = (await send(relay, key, keyId, 'GET', `${leasePath}/${leaseId}`)).data.lease;
      if (verdict.state === 'needs_attention') break;
    }
    if (verdict.state !== 'needs_attention')
      throw new Error(`this release never reached needs_attention: ${JSON.stringify(verdict)}`);
  }
  storage.close();

  // The dump: the release's schema, then its rows, read back once and closed.
  const database = new DatabaseSync(databasePath);
  let dump;
  try {
    database.exec('PRAGMA wal_checkpoint(TRUNCATE)');
    const schema = database
      .prepare("SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' ORDER BY rowid")
      .all();
    const tables = schema.filter((row) => row.type === 'table').map((row) => row.name);
    const lines = [
      `-- ${out.split('/').pop()}.sql: the ledger a published relay ${version} release writes, for the upgrade suite.`,
      `-- Recorded, never typed: the release's own src/relay.ts (its create, its post-create`,
      `-- step, its storage) ran against the synthetic acme cloud of test/packs.mjs, and the`,
      `-- database it committed was dumped here exactly. Synthetic ids only: cloud origin`,
      `-- https://api.acme.invalid, server 41, lease laa...a.`,
      `--`,
      ...(state === 'active'
        ? [
            '-- State: the lease finished its post-create step, so the row is `active` with the',
            '-- server id its create answered. The release wrote no server_proven column (it does',
            '-- not exist).',
          ]
        : [
            '-- State: the release’s own code left the row `needs_attention` with the server id',
            '-- its create answered: the create answer named the server, the post-create step',
            '-- then stayed unreadable (`create_outcome_unknown`), the server’s lease label was',
            '-- gone, and the teardown halted at `teardown_ownership_lost`. No server_proven',
            '-- column exists in this schema.',
          ]),
      `--`,
      `-- The signed request used an Ed25519 key made in memory for the run, and the relay's own`,
      `-- identity record (which holds that identity's private half) is left out: no key`,
      `-- material and no public half is in this ledger. A relay booting it makes a new identity`,
      `-- at start.`,
      `--`,
      '-- Record it again, from oss/byok-relay with RELAY_PUBLISHED_ROOT set:',
      `--   node scripts/record-upgrade-fixture.mjs --release "$RELAY_PUBLISHED_ROOT/relay-${version}" \\`,
      state === 'active'
        ? `--     --out test/fixtures/upgrade-${version}.json`
        : `--     --out test/fixtures/upgrade-${version}-needs-attention.json --state needs_attention`,
      '',
      '-- Schema, as the release created it.',
    ];
    for (const row of schema) lines.push(row.sql.endsWith(';') ? row.sql : row.sql + ';');
    // What sorting the next recording would change without meaning to: the schedule the
    // release had armed, and the day its write counter names.
    const alarmRow = database.prepare("SELECT value FROM relay_kv WHERE key = 'alarm'").get();
    const dayRow = database.prepare("SELECT value FROM relay_kv WHERE key = 'relay-daily-writes'").get();
    const at = alarmRow === undefined ? 'none' : String(alarmRow.value);
    const day = dayRow === undefined ? 'none' : String(JSON.parse(dayRow.value).day);
    lines.push(
      '--',
      '-- Two records name the moment of the recording, not the release: the alarm it had',
      '-- armed (its own next deadline) and the day of its journal. A test sets both to its',
      '-- own clock, and `git diff` names these two lines only when a newer recording was',
      '-- made:',
      `--   ALARM-AT ${at}`,
      `--   DAY ${day}`,
    );
    lines.push('', '-- Rows, as the release wrote them.');
    for (const table of tables) {
      const rows = database.prepare(`SELECT * FROM "${table}" ORDER BY rowid`).all();
      // A generated column is computed from the row and cannot be inserted.
      const generated = new Set(
        database
          .prepare(`PRAGMA table_xinfo("${table}")`)
          .all()
          .filter((column) => column.hidden === 2 || column.hidden === 3)
          .map((column) => column.name),
      );
      for (const row of rows) {
        // This relay's own identity never leaves the machine that recorded it, not even the
        // identity it made for one recording: a relay booting the dump makes a new one at start.
        if (table === 'relay_kv' && row.key === 'info-key') continue;
        const columns = Object.keys(row).filter((column) => !generated.has(column));
        const values = columns.map((column) => literal(row[column]));
        lines.push(`INSERT INTO "${table}" (${columns.map((c) => `"${c}"`).join(', ')}) VALUES (${values.join(', ')});`);
      }
    }
    dump = lines.join('\n') + '\n';
  } finally {
    database.close();
  }
  await mkdir(dirname(resolve(out)), { recursive: true });
  // One JSON object: the dump as one string, so the relay export ships it as a fixture.
  await writeFile(resolve(out), JSON.stringify({ sql: dump }, null, 2) + '\n');
  process.stdout.write(`recorded ${version} ${state}: ${out}\n${cloud.calls.join('\n')}\n`);
} finally {
  await rm(scratch, { recursive: true, force: true });
}

function literal(value) {
  if (value === null || value === undefined) return 'NULL';
  if (typeof value === 'number' || typeof value === 'bigint') return String(value);
  if (value instanceof Uint8Array) return `X'${Buffer.from(value).toString('hex')}'`;
  return `'${String(value).replaceAll("'", "''")}'`;
}

async function send(relay, key, keyId, method, path, body) {
  const info = await (await relay.info(nonce(), origin)).json();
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
    relayId,
    keyId,
    info.policyHash,
  ]);
  const signature = Buffer.from(
    await crypto.subtle.sign('Ed25519', key.privateKey, new TextEncoder().encode(message)),
  );
  const response = await relay.forward(
    challenge,
    Number(timestamp),
    method,
    url.pathname + url.search,
    new TextEncoder().encode(body ?? ''),
    { keyId, timestamp, relayId, signature: signature.toString('base64'), policyHash: info.policyHash },
  );
  return { status: response.status, data: await response.json().catch(() => null) };
}

function run(command, args) {
  return new Promise((resolvePromise, reject) => {
    const child = spawn(command, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => (stdout += chunk));
    child.stderr.on('data', (chunk) => (stderr += chunk));
    child.once('error', reject);
    child.once('exit', (code) => (code === 0 ? resolvePromise(stdout) : reject(new Error(`${command} exited ${code}: ${stderr}`))));
  });
}
