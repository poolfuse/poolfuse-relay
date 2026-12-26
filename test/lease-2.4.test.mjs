import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import { packBindings } from './packs.mjs';

/**
 * Relay 2.4.0 serves a signed deadline extension. The relay owns the teardown alarm, so it is
 * the only authority on when a lease dies: `POST .../extend` moves that alarm by a signed
 * increment, idempotent on the request id. A negative increment is an UNDO and must name the
 * forward move it reverses in `undoes`; the relay applies it only while that move is still the
 * last one the lease applied, so an undo can never lower a deadline on its own authority.
 * Every case here is the synthetic `acme` pack; the only origin is `example.test`.
 */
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
        async query(sql, ...bindings) {
          return this.ctx.storage.sql.exec(sql, ...bindings).toArray();
        }
        async leaseRow(leaseId) {
          return this.ctx.storage.sql
            .exec('SELECT * FROM leases WHERE leaseId = ?', leaseId)
            .toArray()[0];
        }
        async alarmAt() {
          return this.ctx.storage.getAlarm();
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

const createBody = (suffix = 'a') => {
  const leaseId = 'l' + suffix.repeat(31);
  return {
    leaseId,
    requestId: 'r' + 'b'.repeat(62),
    keyLineage: 'lineage',
    // A one-day lease, so a bounded extension has room to move inside the window.
    ttlSeconds: 86_400,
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
const extendPath = (input) => detail(input) + '/extend';
let requestSeq = 0;
const requestId = () => 'r' + (++requestSeq).toString(16).padStart(62, '0');

async function fixture(t, { advertise = true } = {}) {
  const key = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify']);
  const raw = await crypto.subtle.exportKey('raw', key.publicKey);
  const keyId = await sha256(raw);
  let worker;
  let control;
  const native = { delete: null };
  worker = new Miniflare({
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
      MAX_LEASED: '10',
      LEASE_ONLY: 'false',
      REQUIRED_LABEL: 'managed-by=monovps',
      SENTINEL_ID: '91',
      CLOUD_API_TOKEN: 'provider-fixture',
      MONOVPS_PUBLIC_KEY: Buffer.from(raw).toString('base64'),
      MONOVPS_CONNECTION_ID: connectionId,
      ...(advertise ? {} : { LEASE_EXTENSIONS: 'false' }),
    },
    outboundService: async (request) => {
      const url = new URL(request.url);
      assert.equal(url.origin, 'https://api.acme.invalid');
      if (url.pathname === '/v1/images/101')
        return Response.json({ image: { id: 101, type: 'system' } });
      if (url.pathname === servers && request.method === 'POST') {
        const body = await request.json();
        return Response.json({ server: { ...body, id: 41 } }, { status: 201 });
      }
      if (url.pathname === servers + '/41' && request.method === 'DELETE') {
        if (native.delete) return native.delete();
        return new Response(null, { status: 204 });
      }
      return new Response(null, { status: 404 });
    },
  });
  control = (await worker.getDurableObjectNamespace('RELAY_STATE')).getByName('relay');
  t.after(async () => {
    await worker.dispose();
  });
  return {
    native,
    get control() {
      return control;
    },
    async info() {
      const response = await worker.dispatchFetch(
        new URL('/v1/info?nonce=' + crypto.randomUUID().replaceAll('-', ''), origin).href,
      );
      return { status: response.status, data: await response.json(), headers: response.headers };
    },
    async send(method, path, data) {
      const body = data === undefined ? undefined : JSON.stringify(data);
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
        ...(body === undefined ? {} : { body }),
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
      return { status: response.status, data: text ? JSON.parse(text) : null };
    },
  };
}

async function active(worker, input) {
  const created = await worker.send('POST', routes, input);
  assert.equal(created.status, 201, JSON.stringify(created.data));
  assert.equal(created.data.lease.state, 'active');
  assert.equal(created.data.lease.serverId, '41');
  return created.data.lease;
}

test('advertises the extension capability with the current relay protocol', async (t) => {
  const worker = await fixture(t);
  const info = await worker.info();
  assert.equal(info.status, 200);
  assert.equal(info.data.version, '2.5.0');
  // The capability is a header, so the signed body keeps its 1.x shape.
  assert.equal(info.headers.get('x-monovps-lease-extend-seconds'), '2592000');
  assert.equal(info.data.leaseExtendSeconds, undefined);
});

test('an extension moves the alarm and the lease deadline by the signed increment', async (t) => {
  const worker = await fixture(t);
  const input = createBody();
  const created = await active(worker, input);
  assert.equal((await worker.control.alarmAt()), created.expiresAt);
  const extended = await worker.send('POST', extendPath(input), {
    requestId: requestId(),
    extendBySeconds: 3600,
  });
  assert.equal(extended.status, 200, JSON.stringify(extended.data));
  assert.equal(extended.data.lease.expiresAt, created.expiresAt + 3_600_000);
  assert.equal(extended.data.lease.createdAt, created.createdAt);
  // The relay's own teardown alarm moves with it: this is what makes the extension real.
  assert.equal((await worker.control.alarmAt()), created.expiresAt + 3_600_000);
  assert.equal((await worker.control.leaseRow(input.leaseId)).expiresAt, created.expiresAt + 3_600_000);
  // The replay key is bookkeeping, never part of the lease's wire shape.
  assert.equal(Object.hasOwn(extended.data.lease, 'lastExtendRequestId'), false);
  assert.equal(Object.hasOwn(extended.data.lease, 'last_extend_request_id'), false);
  const read = await worker.send('GET', detail(input));
  assert.equal(read.data.lease.expiresAt, created.expiresAt + 3_600_000);
});

test('an undo reverses exactly its forward move and lands back on the prior deadline', async (t) => {
  const worker = await fixture(t);
  const input = createBody();
  const created = await active(worker, input);
  const forward = requestId();
  assert.equal(
    (await worker.send('POST', extendPath(input), { requestId: forward, extendBySeconds: 3600 }))
      .status,
    200,
  );
  const reverted = await worker.send('POST', extendPath(input), {
    requestId: requestId(),
    extendBySeconds: -3600,
    undoes: forward,
  });
  assert.equal(reverted.status, 200, JSON.stringify(reverted.data));
  assert.equal(reverted.data.lease.expiresAt, created.expiresAt);
  assert.equal((await worker.control.alarmAt()), created.expiresAt);
  // A second, independent forward moves from where the undo left the deadline, and its undo
  // reverses only that move: the arithmetic is exact in both directions.
  const second = requestId();
  assert.equal(
    (await worker.send('POST', extendPath(input), { requestId: second, extendBySeconds: 1800 }))
      .status,
    200,
  );
  const partial = await worker.send('POST', extendPath(input), {
    requestId: requestId(),
    extendBySeconds: -1800,
    undoes: second,
  });
  assert.equal(partial.status, 200);
  assert.equal(partial.data.lease.expiresAt, created.expiresAt);
  // The undo's own key is recorded, so a replay of it is a replay and not a second shrink.
  const replay = await worker.send('POST', extendPath(input), {
    requestId: (await worker.control.leaseRow(input.leaseId)).lastExtendRequestId,
    extendBySeconds: -1800,
    undoes: second,
  });
  assert.equal(replay.status, 200);
  assert.equal(replay.data.lease.expiresAt, created.expiresAt);
});

test('an undo whose move is not the last one applied changes nothing', async (t) => {
  const worker = await fixture(t);
  const input = createBody();
  const created = await active(worker, input);
  const first = requestId();
  const later = requestId();
  assert.equal(
    (await worker.send('POST', extendPath(input), { requestId: first, extendBySeconds: 1800 }))
      .status,
    200,
  );
  assert.equal(
    (await worker.send('POST', extendPath(input), { requestId: later, extendBySeconds: 600 }))
      .status,
    200,
  );
  const moved = created.expiresAt + 2_400_000;
  assert.equal((await worker.control.leaseRow(input.leaseId)).expiresAt, moved);
  // The undo names the first move, which is no longer the last one: it must not shrink the
  // deadline, and must not claim to have moved anything.
  const stale = await worker.send('POST', extendPath(input), {
    requestId: requestId(),
    extendBySeconds: -1800,
    undoes: first,
  });
  assert.equal(stale.status, 200, JSON.stringify(stale.data));
  assert.equal(stale.data.lease.expiresAt, moved);
  assert.equal((await worker.control.leaseRow(input.leaseId)).expiresAt, moved);
  assert.equal((await worker.control.alarmAt()), moved);
  // The applied move is still the one the ledger names, so undoing IT still works.
  assert.equal((await worker.control.leaseRow(input.leaseId)).lastExtendRequestId, later);
});

test('an undo for a forward move this relay never applied is a no-op', async (t) => {
  const worker = await fixture(t);
  const input = createBody();
  const created = await active(worker, input);
  // The forward was refused (or never arrived); only its undo does. Without the condition this
  // would subtract itself from the original deadline and reap the server early.
  const refused = await worker.send('POST', extendPath(input), {
    requestId: requestId(),
    extendBySeconds: 30 * 24 * 60 * 60,
  });
  assert.equal(refused.status, 409);
  assert.equal(refused.data.error, 'lease_ttl');
  const undo = await worker.send('POST', extendPath(input), {
    requestId: requestId(),
    extendBySeconds: -3_600,
    undoes: requestId(),
  });
  assert.equal(undo.status, 200, JSON.stringify(undo.data));
  assert.equal(undo.data.lease.expiresAt, created.expiresAt);
  assert.equal((await worker.control.leaseRow(input.leaseId)).expiresAt, created.expiresAt);
  assert.equal((await worker.control.alarmAt()), created.expiresAt);
});

test('an undo is idempotent on its own request id', async (t) => {
  const worker = await fixture(t);
  const input = createBody();
  const created = await active(worker, input);
  const forward = requestId();
  await worker.send('POST', extendPath(input), { requestId: forward, extendBySeconds: 3600 });
  const undo = { requestId: requestId(), extendBySeconds: -3600, undoes: forward };
  const once = await worker.send('POST', extendPath(input), undo);
  assert.equal(once.status, 200, JSON.stringify(once.data));
  assert.equal(once.data.lease.expiresAt, created.expiresAt);
  const twice = await worker.send('POST', extendPath(input), undo);
  assert.equal(twice.status, 200);
  assert.equal(twice.data.lease.expiresAt, created.expiresAt);
  assert.equal((await worker.control.leaseRow(input.leaseId)).expiresAt, created.expiresAt);
  assert.equal((await worker.control.alarmAt()), created.expiresAt);
});

test('a replayed extension is idempotent on its request id', async (t) => {
  const worker = await fixture(t);
  const input = createBody();
  const created = await active(worker, input);
  const request = { requestId: requestId(), extendBySeconds: 3600 };
  const first = await worker.send('POST', extendPath(input), request);
  assert.equal(first.status, 200);
  const replay = await worker.send('POST', extendPath(input), request);
  assert.equal(replay.status, 200);
  // The second answer is the recorded lease, not a second move.
  assert.equal(replay.data.lease.expiresAt, first.data.lease.expiresAt);
  assert.equal(replay.data.lease.expiresAt, created.expiresAt + 3_600_000);
  assert.equal((await worker.control.alarmAt()), created.expiresAt + 3_600_000);
  // A different request moves again, from the current deadline.
  const next = await worker.send('POST', extendPath(input), {
    requestId: requestId(),
    extendBySeconds: 600,
  });
  assert.equal(next.data.lease.expiresAt, created.expiresAt + 4_200_000);
});

test('refuses a deleting, deleted or expired lease', async (t) => {
  const worker = await fixture(t);
  const input = createBody();
  const created = await active(worker, input);
  // Tearing down: D1 asked for the delete, so the lease cannot be kept alive. The delete is
  // held open (the provider never answers it) so the lease stays `deleting`, not `deleted`.
  worker.native.delete = () => new Promise(() => {});
  assert.equal((await worker.send('DELETE', detail(input))).status, 202);
  assert.equal((await worker.control.leaseRow(input.leaseId)).state, 'deleting');
  const deleting = await worker.send('POST', extendPath(input), {
    requestId: requestId(),
    extendBySeconds: 600,
  });
  assert.equal(deleting.status, 409);
  assert.equal(deleting.data.error, 'lease_extend_conflict');
  assert.equal((await worker.control.leaseRow(input.leaseId)).expiresAt, created.expiresAt);

  // A reaped lease is terminal: its alarm is gone, so nothing may move it.
  const second = {
    ...createBody('b'),
    leaseId: 'l' + 'b'.repeat(31),
    requestId: 'r' + 'd'.repeat(62),
  };
  const created2 = await active(worker, second);
  await worker.control.query(
    'UPDATE leases SET state = ?, pruneAt = ? WHERE leaseId = ?',
    'deleted',
    Date.now() + 3_600_000,
    second.leaseId,
  );
  const deleted = await worker.send('POST', extendPath(second), {
    requestId: requestId(),
    extendBySeconds: 600,
  });
  assert.equal(deleted.status, 409);
  assert.equal(deleted.data.error, 'lease_extend_conflict');
  assert.equal((await worker.control.leaseRow(second.leaseId)).expiresAt, created2.expiresAt);

  // A lease past its own deadline is a delete, not an extension.
  const third = {
    ...createBody('c'),
    leaseId: 'l' + 'c'.repeat(31),
    requestId: 'r' + 'e'.repeat(62),
  };
  const created3 = await active(worker, third);
  await worker.control.query(
    'UPDATE leases SET expiresAt = ? WHERE leaseId = ?',
    created3.expiresAt - 86_400_000 * 2,
    third.leaseId,
  );
  const expired = await worker.send('POST', extendPath(third), {
    requestId: requestId(),
    extendBySeconds: 600,
  });
  assert.equal(expired.status, 409);
  assert.equal(expired.data.error, 'lease_expired');
});

test('refuses a move outside the advertised TTL window and a malformed body', async (t) => {
  const worker = await fixture(t);
  const input = createBody();
  const created = await active(worker, input);
  const over = await worker.send('POST', extendPath(input), {
    requestId: requestId(),
    extendBySeconds: 2_592_001,
  });
  assert.equal(over.status, 400);
  assert.equal(over.data.error, 'invalid_body');
  const zero = await worker.send('POST', extendPath(input), {
    requestId: requestId(),
    extendBySeconds: 0,
  });
  assert.equal(zero.status, 400);
  const unknown = await worker.send('POST', extendPath(input), { extendBySeconds: 600 });
  assert.equal(unknown.status, 400);
  // An undo must name the move it reverses, and only an undo may name one.
  const unlabelled = await worker.send('POST', extendPath(input), {
    requestId: requestId(),
    extendBySeconds: -600,
  });
  assert.equal(unlabelled.status, 400);
  assert.equal(unlabelled.data.error, 'invalid_body');
  const malformedUndo = await worker.send('POST', extendPath(input), {
    requestId: requestId(),
    extendBySeconds: -600,
    undoes: 'not-a-request-id',
  });
  assert.equal(malformedUndo.status, 400);
  const forwardWithUndo = await worker.send('POST', extendPath(input), {
    requestId: requestId(),
    extendBySeconds: 600,
    undoes: requestId(),
  });
  assert.equal(forwardWithUndo.status, 400);
  assert.equal(forwardWithUndo.data.error, 'invalid_body');
  // None of those refusals moved anything.
  const untouched = await worker.control.leaseRow(input.leaseId);
  assert.equal(untouched.expiresAt, created.expiresAt);
  assert.equal(await worker.control.alarmAt(), created.expiresAt);
  // A move that would push the deadline past the window the relay advertises is refused.
  const window = await worker.send('POST', extendPath(input), {
    requestId: requestId(),
    extendBySeconds: 30 * 24 * 60 * 60 - 86_400 + 1,
  });
  assert.equal(window.status, 409);
  assert.equal(window.data.error, 'lease_ttl');
});

test('a relay without the capability still refuses /extend', async (t) => {
  const worker = await fixture(t, { advertise: false });
  const info = await worker.info();
  assert.equal(info.headers.get('x-monovps-lease-extend-seconds'), null);
  const input = createBody();
  const created = await active(worker, input);
  const refused = await worker.send('POST', extendPath(input), {
    requestId: requestId(),
    extendBySeconds: 600,
  });
  // The capability is what gates the control plane, and the route is what refuses the move a
  // control plane that ignored it would send: nothing changed.
  assert.equal(refused.status, 403);
  assert.equal(refused.data.error, 'path_denied');
  assert.equal((await worker.control.leaseRow(input.leaseId)).expiresAt, created.expiresAt);
});
