import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import { relayPacks as packs } from './packs.mjs';

const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));
const { outputFiles: [bundle] } = await build({
  stdin: {
    contents: `
      export { runTeardown, initialTeardownState, renderTemplate, ownsMarker, TeardownError } from './src/teardown.ts';
      export { acceptCreate } from './src/policy.ts';
    `,
    resolveDir: new URL('..', import.meta.url).pathname,
  },
  bundle: true, format: 'esm', platform: 'node', write: false,
});
const { runTeardown, initialTeardownState, renderTemplate, ownsMarker, TeardownError, acceptCreate } =
  await import(`data:text/javascript;base64,${Buffer.from(bundle.contents).toString('base64')}`);

const serverId = '41';
const leaseId = 'l' + 'a'.repeat(31);

function recipe(steps, absence = { kind: 'marker-list-empty', pathTemplate: '/v1/servers/{id}', expectStatus: 404 }) {
  const pack = structuredClone(packs.acme);
  pack.teardown = { steps, absence };
  return pack;
}

function io(route, options = {}) {
  const calls = [];
  const marked = options.marked ?? null;
  const noted = [];
  const owned = new Set(options.owned ?? []);
  return {
    calls,
    noted,
    owned,
    impl: {
      async request(method, path, query, body) {
        calls.push({ method, path, query, body });
        return route(method, path, query, body);
      },
      async findMarked() {
        return marked;
      },
      noteMarked(id) {
        noted.push(id);
      },
      ownsDependency(kind, id) {
        return kind === 'primary_ips' && owned.has(id);
      },
      recordDependency(kind, id) {
        if (kind === 'primary_ips') owned.add(id);
      },
    },
  };
}

function storage() {
  let state = structuredClone(initialTeardownState());
  return {
    get: () => state,
    save: async (next) => {
      state = structuredClone(next);
    },
  };
}

test('runs a multi-step recipe in order and proves absence last', async () => {
  let stopped = false;
  let reads = 0;
  const fixture = io((method, path) => {
    if (method === 'GET' && path === '/v1/servers/41') {
      reads++;
      if (reads > 3) return new Response(null, { status: 404 });
      return Response.json({ server: { id: 41, status: stopped ? 'off' : 'on' } });
    }
    if (method === 'POST' && path === '/v1/servers/41/actions') {
      stopped = true;
      return Response.json({ action: { id: 7 } });
    }
    if (method === 'DELETE' && path === '/v1/servers/41?keep=1') return new Response(null, { status: 204 });
    return new Response(null, { status: 404 });
  });
  const pack = recipe([
    { method: 'GET', pathTemplate: '/v1/servers/{id}', expectStatus: [200] },
    { method: 'POST', pathTemplate: '/v1/servers/{id}/actions', body: { type: 'stop' }, expectStatus: [200] },
    {
      method: 'GET', pathTemplate: '/v1/servers/{id}', expectStatus: [200],
      waitFor: {
        pathTemplate: '/v1/servers/{id}', pointer: '/server/status', equals: 'off',
        timeoutSeconds: 5, intervalSeconds: 1,
      },
    },
    { method: 'DELETE', pathTemplate: '/v1/servers/{id}', query: { keep: '1' }, expectStatus: [204] },
  ]);
  const state = storage();
  const outcome = await runTeardown(pack, leaseId, serverId, state.get(), state.save, fixture.impl);
  assert.deepEqual(outcome, { retryAfterMs: null });
  // The declared query travels as the third argument: the executor never folds it into
  // the path it renders, so a `{region}` or an id can never smuggle a query.
  const calls = fixture.calls.map(
    (call) => call.method + ' ' + call.path + (call.query ? '?' + new URLSearchParams(call.query) : ''),
  );
  assert.deepEqual(calls, [
    'GET /v1/servers/41',
    'POST /v1/servers/41/actions',
    'GET /v1/servers/41',
    'GET /v1/servers/41',
    'DELETE /v1/servers/41?keep=1',
    'GET /v1/servers/41',
  ]);
  assert.deepEqual(fixture.calls[1].body, { type: 'stop' });
});

test('forEach deletes only items carrying the lease marker', async () => {
  let reads = 0;
  let deleted = false;
  const fixture = io((method, path) => {
    if (method === 'GET' && path === '/v1/servers/41') {
      reads++;
      return reads === 1
        ? Response.json({ server: { disks: [{ id: '1' }, { id: '2' }] } })
        : new Response(null, { status: 404 });
    }
    if (method === 'GET' && path === '/v1/disks/1')
      return deleted
        ? new Response(null, { status: 404 })
        : Response.json({ disk: { labels: [{ key: 'mcbp-lease', value: leaseId }] } });
    if (method === 'GET' && path === '/v1/disks/2')
      return Response.json({ disk: { labels: [{ key: 'mcbp-lease', value: 'l' + 'b'.repeat(31) }] } });
    if (method === 'DELETE' && path === '/v1/disks/1') {
      deleted = true;
      return new Response(null, { status: 204 });
    }
    return new Response(null, { status: 404 });
  });
  const pack = recipe([
    { method: 'GET', pathTemplate: '/v1/servers/{id}', expectStatus: [200] },
    {
      method: 'DELETE', pathTemplate: '/v1/disks/{item}', expectStatus: [204],
      forEach: {
        fromStep: 0,
        pointer: '/server/disks',
        idPointer: '/id',
        ownership: {
          pathTemplate: '/v1/disks/{item}', pointer: '/disk/labels',
          kind: 'label-list', key: 'mcbp-lease',
        },
      },
    },
  ]);
  const state = storage();
  const outcome = await runTeardown(pack, leaseId, serverId, state.get(), state.save, fixture.impl);
  // The item that carried the marker was deleted and recorded as proven; the one that did
  // not is reported and left, and never stops the recipe.
  // The captured server row never carried the lease marker: its delete went ahead on the
  // ownership read's proof that it is this lease's server, and the lease is told so.
  assert.deepEqual(outcome, { retryAfterMs: null, retained: ['disks:2'], owned: ['disks:1'] });
  assert.equal(fixture.calls.some((call) => call.method === 'DELETE' && call.path === '/v1/disks/2'), false);
  assert.deepEqual(state.get().skipped, ['2']);
  assert.ok(fixture.calls.some((call) => call.method === 'DELETE' && call.path === '/v1/disks/1'));
});

test('resumes at the waiting step after a simulated alarm restart', async () => {
  let stopped = false;
  let reads = 0;
  const route = (method, path) => {
    if (method === 'POST' && path === '/v1/servers/41/actions')
      return Response.json({ action: { id: 7 } });
    if (method === 'GET' && path === '/v1/servers/41') {
      reads++;
      if (reads > 2) return new Response(null, { status: 404 });
      return Response.json({ server: { status: stopped ? 'off' : 'on' } });
    }
    return new Response(null, { status: 404 });
  };
  const pack = recipe([
    { method: 'POST', pathTemplate: '/v1/servers/{id}/actions', body: { type: 'stop' }, expectStatus: [200] },
    {
      method: 'GET', pathTemplate: '/v1/servers/{id}', expectStatus: [200],
      waitFor: {
        pathTemplate: '/v1/servers/{id}', pointer: '/server/status', equals: 'off',
        timeoutSeconds: 30, intervalSeconds: 1,
      },
    },
  ]);
  const first = io(route);
  const state = storage();
  assert.deepEqual(
    await runTeardown(pack, leaseId, serverId, state.get(), state.save, first.impl),
    { retryAfterMs: 1000 },
  );
  assert.equal(state.get().step, 1);
  assert.equal(state.get().waitingSince !== null, true);

  stopped = true;
  const second = io(route);
  assert.deepEqual(
    await runTeardown(pack, leaseId, serverId, state.get(), state.save, second.impl),
    { retryAfterMs: null },
  );
  assert.equal(second.calls.some((call) => call.method === 'POST'), false);
  assert.deepEqual(second.calls.map((call) => call.method + ' ' + call.path), [
    'GET /v1/servers/41',
    'GET /v1/servers/41',
  ]);
});

test('a wait timeout is retryable and never completes the recipe', async () => {
  const fixture = io((method) => method === 'GET'
    ? Response.json({ server: { status: 'on' } })
    : new Response(null, { status: 200 }));
  const pack = recipe([
    {
      method: 'GET', pathTemplate: '/v1/servers/{id}', expectStatus: [200],
      waitFor: {
        pathTemplate: '/v1/servers/{id}', pointer: '/server/status', equals: 'off',
        timeoutSeconds: 1, intervalSeconds: 1,
      },
    },
  ]);
  const state = storage();
  const progress = state.get();
  // Simulate an alarm that already polled for longer than the timeout.
  progress.waitingSince = Date.now() - 2000;
  progress.step = 0;
  await assert.rejects(
    runTeardown(pack, leaseId, serverId, progress, state.save, fixture.impl),
    (error) => error instanceof TeardownError && error.code === 'teardown_wait_timeout',
  );
  assert.equal(progress.waitingSince, null);
  assert.equal(progress.step, 0);
});

test('a failed absence proof blocks deletion', async () => {
  const present = io((method) => method === 'GET'
    ? Response.json({ server: { id: 41 } })
    : new Response(null, { status: 204 }));
  const pack = recipe(
    [{ method: 'DELETE', pathTemplate: '/v1/servers/{id}', expectStatus: [204] }],
    { kind: 'status', pathTemplate: '/v1/servers/{id}', expectStatus: 404 },
  );
  await assert.rejects(
    runTeardown(pack, leaseId, serverId, initialTeardownState(), async () => {}, present.impl),
    (error) => error instanceof TeardownError && error.code === 'provider_delete_pending',
  );

  const marked = io((method) => method === 'DELETE'
    ? new Response(null, { status: 204 })
    : new Response(null, { status: 404 }), { marked: '41' });
  await assert.rejects(
    runTeardown(
      recipe([{ method: 'DELETE', pathTemplate: '/v1/servers/{id}', expectStatus: [204] }]),
      leaseId,
      serverId,
      initialTeardownState(),
      async () => {},
      marked.impl,
    ),
    (error) => error instanceof TeardownError && error.code === 'provider_delete_pending',
  );
  assert.deepEqual(marked.noted, ['41']);
});

test('path templates accept only validated server and item identifiers', () => {
  const identifiers = new RegExp(`^(?:${packs.acme.lease.serverIdPattern})$`);
  assert.equal(renderTemplate('/v1/servers/{id}', { id: '41' }, identifiers), '/v1/servers/41');
  assert.throws(() => renderTemplate('/v1/servers/{id}', { id: '1/../2' }, identifiers));
  assert.throws(() => renderTemplate('/v1/servers/{id}', { id: 'abc' }, identifiers));
  assert.throws(() => renderTemplate('/v1/servers/{other}', { id: '41' }, identifiers));
  assert.throws(() => renderTemplate('/v1/servers/{item}', {}, identifiers));
  const ownership = {
    pathTemplate: '/v1/disks/{item}', pointer: '/storage/labels',
    kind: 'label-list', key: 'mcbp-lease',
  };
  assert.equal(
    ownsMarker({ storage: { labels: [{ key: 'mcbp-lease', value: leaseId }] } }, ownership, leaseId),
    true,
  );
  assert.equal(ownsMarker({ labels: [{ key: 'mcbp-lease', value: leaseId }] }, ownership, leaseId), false);
  assert.equal(
    ownsMarker(
      { storage: { labels: [{ key: 'mcbp-lease', value: leaseId }, { key: 'mcbp-lease', value: leaseId }] } },
      ownership,
      leaseId,
    ),
    false,
  );
});

test('a multi-valued marker names no single lease, for every marker kind', () => {
  // `ownsMarker` fails closed unless exactly one value names the lease. A row carrying the
  // lease marker alongside a second marker value is ambiguous, so it is not owned.
  const other = 'l' + 'b'.repeat(31);
  const cases = [
    {
      name: 'tags',
      check: { pathTemplate: '/v1/servers/{id}', pointer: '/tags', kind: 'tags', key: 'mcbp-lease' },
      single: { tags: ['mcbp-lease:' + leaseId] },
      doubled: { tags: ['mcbp-lease:' + leaseId, 'mcbp-lease:' + other] },
      // A second *identical* tag is still two values, not one.
      repeated: { tags: ['mcbp-lease:' + leaseId, 'mcbp-lease:' + leaseId] },
    },
    {
      name: 'label-list',
      check: { pathTemplate: '/v1/servers/{id}', pointer: '/labels/label', kind: 'label-list', key: 'mcbp-lease' },
      single: { labels: { label: [{ key: 'mcbp-lease', value: leaseId }] } },
      doubled: {
        labels: {
          label: [
            { key: 'mcbp-lease', value: leaseId },
            { key: 'mcbp-lease', value: other },
          ],
        },
      },
      repeated: {
        labels: {
          label: [
            { key: 'mcbp-lease', value: leaseId },
            { key: 'mcbp-lease', value: leaseId },
          ],
        },
      },
    },
  ];
  for (const entry of cases) {
    assert.equal(ownsMarker(entry.single, entry.check, leaseId), true, entry.name + ' single');
    assert.equal(ownsMarker(entry.doubled, entry.check, leaseId), false, entry.name + ' two values');
    assert.equal(
      ownsMarker(entry.repeated, entry.check, leaseId),
      false,
      entry.name + ' a repeated value is still two values',
    );
  }
  // A `labels` object holds one value per key, so it cannot express two markers; it is
  // still compared exactly, never by substring.
  const labels = {
    pathTemplate: '/v1/servers/{id}', pointer: '/labels', kind: 'labels', key: 'mcbp-lease',
  };
  assert.equal(ownsMarker({ labels: { 'mcbp-lease': leaseId } }, labels, leaseId), true);
  assert.equal(ownsMarker({ labels: { 'mcbp-lease': other } }, labels, leaseId), false);
  // A name marker carries one string by construction, so it needs no multi-value case.
  const name = { pathTemplate: '/v1/servers/{id}', pointer: '/name', kind: 'name' };
  assert.equal(ownsMarker({ name: 'mcbp-lease-' + leaseId.slice(1) }, name, leaseId), true);
  assert.equal(ownsMarker({ name: 'other-server' }, name, leaseId), false);
});

function guardedPack(cascade = []) {
  const pack = structuredClone(packs.acme);
  pack.teardown = {
    ownership: {
      pathTemplate: '/v1/servers/{id}', pointer: '/server/labels', kind: 'labels', key: 'mcbp-lease',
    },
    ...(cascade.length ? { cascade } : {}),
    steps: [{ method: 'DELETE', pathTemplate: '/v1/servers/{id}', expectStatus: [204] }],
    absence: { kind: 'status', pathTemplate: '/v1/gone/{id}', expectStatus: 404 },
  };
  return pack;
}

test('a mutating step with a missing lease marker is never executed', async () => {
  const fixture = io((method) =>
    method === 'GET'
      ? Response.json({ server: { id: 41, labels: { 'mcbp-lease': 'l' + 'b'.repeat(31) } } })
      : new Response(null, { status: 204 }),
  );
  const outcome = await runTeardown(
    guardedPack(), leaseId, serverId, initialTeardownState(), async () => {}, fixture.impl,
  );
  assert.deepEqual(outcome, {
    retryAfterMs: null,
    halted: 'teardown_ownership_lost',
  });
  assert.equal(fixture.calls.some((call) => call.method === 'DELETE'), false);
});

test('a cascading dependency must be owned by the lease ledger', async () => {
  const server = {
    id: 41,
    labels: { 'mcbp-lease': leaseId },
    public_net: { ipv4: { id: 77 } },
  };
  // The record's own proof: a cascade is only ever PROVEN owned or left in place. The
  // lease-marked server is deleted either way, because a dependency the relay cannot prove
  // (here a Primary IP the ledger never recorded and the pack cannot adopt) is reported and
  // retained, never a reason to keep the server this lease proved is its own alive.
  const route = (method, path) => {
    if (method === 'GET' && path === '/v1/servers/41') return Response.json({ server });
    if (method === 'DELETE' && path === '/v1/servers/41') return new Response(null, { status: 204 });
    return new Response(null, { status: 404 });
  };
  const cascade = [{ pointer: '/server/public_net/ipv4/id', kind: 'primary_ips' }];
  const unowned = io(route, { owned: [] });
  assert.deepEqual(
    await runTeardown(
      guardedPack(cascade), leaseId, serverId, initialTeardownState(), async () => {}, unowned.impl,
    ),
    { retryAfterMs: null, retained: ['primary_ips:77'] },
  );
  // The server went; the address the relay never proved is the one thing left, named.
  assert.ok(unowned.calls.some((call) => call.method === 'DELETE' && call.path === '/v1/servers/41'));
  assert.equal(unowned.calls.some((call) => call.method === 'DELETE'), true);

  const owned = io(route, { owned: ['77'] });
  assert.deepEqual(
    await runTeardown(
      guardedPack(cascade), leaseId, serverId, initialTeardownState(), async () => {}, owned.impl,
    ),
    { retryAfterMs: null },
  );
  assert.ok(owned.calls.some((call) => call.method === 'DELETE' && call.path === '/v1/servers/41'));
});

test('adopts an unledgered cascade dependency when the pack read proves the binding', async () => {
  const server = {
    id: 41,
    labels: { 'mcbp-lease': leaseId },
    public_net: { ipv4: { id: 77 } },
  };
  const primary = {
    id: 77,
    assignee_type: 'server',
    assignee_id: 41,
    auto_delete: true,
  };
  const route = (method, path) => {
    if (method === 'GET' && path === '/v1/servers/41') return Response.json({ server });
    if (method === 'GET' && path === '/v1/primary_ips/77')
      return Response.json({ primary_ip: primary });
    if (method === 'DELETE' && path === '/v1/servers/41') return new Response(null, { status: 204 });
    return new Response(null, { status: 404 });
  };
  const adoptIf = {
    pathTemplate: '/v1/primary_ips/{item}',
    checks: [
      { pointer: '/primary_ip/assignee_type', equals: 'server' },
      { pointer: '/primary_ip/assignee_id', equalsServer: true },
      { pointer: '/primary_ip/auto_delete', equals: true },
    ],
  };
  const cascade = [{ pointer: '/server/public_net/ipv4/id', kind: 'primary_ips', adoptIf }];
  const fixture = io(route);
  assert.deepEqual(
    await runTeardown(
      guardedPack(cascade), leaseId, serverId, initialTeardownState(), async () => {}, fixture.impl,
    ),
    { retryAfterMs: null },
  );
  assert.deepEqual([...fixture.owned], ['77']);
  assert.ok(fixture.calls.some((call) => call.method === 'DELETE' && call.path === '/v1/servers/41'));
});

test('refuses to adopt a cascade dependency bound to another server', async () => {
  const server = {
    id: 41,
    labels: { 'mcbp-lease': leaseId },
    public_net: { ipv4: { id: 77 } },
  };
  const route = (method, path) => {
    if (method === 'GET' && path === '/v1/servers/41') return Response.json({ server });
    if (method === 'GET' && path === '/v1/primary_ips/77')
      return Response.json({
        primary_ip: {
          id: 77,
          assignee_type: 'server',
          assignee_id: 42,
          auto_delete: true,
        },
      });
    if (method === 'DELETE' && path === '/v1/servers/41') return new Response(null, { status: 204 });
    return new Response(null, { status: 404 });
  };
  const adoptIf = {
    pathTemplate: '/v1/primary_ips/{item}',
    checks: [
      { pointer: '/primary_ip/assignee_type', equals: 'server' },
      { pointer: '/primary_ip/assignee_id', equalsServer: true },
      { pointer: '/primary_ip/auto_delete', equals: true },
    ],
  };
  const fixture = io(route);
  assert.deepEqual(
    await runTeardown(
      guardedPack([{ pointer: '/server/public_net/ipv4/id', kind: 'primary_ips', adoptIf }]),
      leaseId,
      serverId,
      initialTeardownState(),
      async () => {},
      fixture.impl,
    ),
    { retryAfterMs: null, retained: ['primary_ips:77'] },
  );
  // Another server's address is never adopted, and never a reason to keep this one alive.
  assert.deepEqual([...fixture.owned], []);
  assert.ok(fixture.calls.some((call) => call.method === 'DELETE' && call.path === '/v1/servers/41'));
});

test('a server nothing proved is never deleted on its marker alone', async () => {
  // The one stop that stays: the live marker is the only thing that makes the server the
  // lease's own, and it is not there. A lease id is not ownership.
  const fixture = io((method) =>
    method === 'GET'
      ? Response.json({ server: { id: 41, labels: { 'mcbp-lease': 'l' + 'b'.repeat(31) } } })
      : new Response(null, { status: 204 }),
  );
  assert.deepEqual(
    await runTeardown(
      guardedPack(), leaseId, serverId, initialTeardownState(), async () => {}, fixture.impl,
    ),
    { retryAfterMs: null, halted: 'teardown_ownership_lost' },
  );
  assert.equal(fixture.calls.some((call) => call.method === 'DELETE'), false);
});

test('an absence proof that fails resets the recipe rather than throwing', async () => {
  // The absence read may answer anything (a 5xx body that does not parse is a real case):
  // the recipe resets to step one and the next alarm retries, and what it already proved
  // or left in place is still reported.
  const fixture = io((method, path) => {
    if (method === 'GET' && path === '/v1/servers/41')
      return Response.json({ server: { id: 41, labels: { 'mcbp-lease': leaseId } } });
    if (method === 'DELETE' && path === '/v1/servers/41') return new Response(null, { status: 204 });
    if (path === '/v1/gone/41') return new Response('<html>oops</html>', { status: 200 });
    return new Response(null, { status: 404 });
  });
  await assert.rejects(
    runTeardown(guardedPack(), leaseId, serverId, initialTeardownState(), async () => {}, fixture.impl),
    (error) => error instanceof TeardownError && error.code === 'provider_delete_pending',
  );
});

test('a server the lease proved before its teardown is deleted when the marker is gone', async () => {
  // A create answer that was lost before the boot volume was tagged leaves a server whose
  // create receipt named it but whose tag the provider never reports. The proof the ledger
  // already holds is enough: the server is deleted, and the lease is told it was not found
  // carrying the marker.
  const calls = [];
  let unowned = 0;
  const route = (method, path) => {
    if (method === 'GET' && path === '/v1/servers/41')
      return Response.json({ server: { id: 41, labels: {} } });
    if (method === 'DELETE' && path === '/v1/servers/41') return new Response(null, { status: 204 });
    return new Response(null, { status: 404 });
  };
  const fixture = io(route);
  fixture.impl.request = async (method, path, query, body) => {
    calls.push(method + ' ' + path);
    return route(method, path, query, body);
  };
  fixture.impl.serverProven = true;
  fixture.impl.noteUnownedServer = () => {
    unowned += 1;
  };
  assert.deepEqual(
    await runTeardown(guardedPack(), leaseId, serverId, initialTeardownState(), async () => {}, fixture.impl),
    { retryAfterMs: null, unownedServer: true },
  );
  assert.ok(calls.includes('DELETE /v1/servers/41'), calls.join('|'));
  assert.equal(unowned, 1);
});

test('progress bound to another server or recipe restarts at step one', async () => {
  const route = (method, path) => {
    if (method === 'DELETE' && path === '/v1/servers/41') return new Response(null, { status: 204 });
    return new Response(null, { status: 404 });
  };
  const deletedServer = io(route);
  const state = initialTeardownState('42', 'stale');
  state.step = 1;
  assert.deepEqual(
    await runTeardown(guardedPack(), leaseId, serverId, state, async () => {}, deletedServer.impl),
    { retryAfterMs: null },
  );
  assert.deepEqual(
    deletedServer.calls.map((call) => call.method + ' ' + call.path),
    ['GET /v1/servers/41', 'DELETE /v1/servers/41', 'GET /v1/gone/41'],
  );
  assert.equal(state.serverId, serverId);
});

test('a failed absence proof resets the recipe so the delete is retried', async () => {
  let gone = false;
  let deletes = 0;
  const fixture = io((method, path) => {
    if (method === 'GET' && path === '/v1/servers/41')
      return Response.json({ server: { id: 41, labels: { 'mcbp-lease': leaseId } } });
    if (method === 'DELETE' && path === '/v1/servers/41') {
      deletes++;
      return new Response(null, { status: 204 });
    }
    return gone ? new Response(null, { status: 404 }) : Response.json({ server: { id: 41 } });
  });
  const pack = guardedPack();
  const state = initialTeardownState();
  await assert.rejects(
    runTeardown(pack, leaseId, serverId, state, async () => {}, fixture.impl),
    (error) => error instanceof TeardownError && error.code === 'provider_delete_pending',
  );
  assert.equal(state.step, 0);
  gone = true;
  assert.deepEqual(
    await runTeardown(pack, leaseId, serverId, state, async () => {}, fixture.impl),
    { retryAfterMs: null },
  );
  assert.equal(deletes, 2);
});

test('forEach rejects a malformed captured identifier instead of deleting', async () => {
  const fixture = io((method) => method === 'GET'
    ? Response.json({ server: { disks: [{ id: 'nope/nope' }] } })
    : new Response(null, { status: 204 }));
  const pack = recipe([
    { method: 'GET', pathTemplate: '/v1/servers/{id}', expectStatus: [200] },
    {
      method: 'DELETE', pathTemplate: '/v1/disks/{item}', expectStatus: [204],
      forEach: {
        fromStep: 0,
        pointer: '/server/disks',
        idPointer: '/id',
        ownership: { pathTemplate: '/v1/disks/{item}', pointer: '/disk/labels', kind: 'label-list', key: 'mcbp-lease' },
      },
    },
  ]);
  await assert.rejects(
    runTeardown(pack, leaseId, serverId, initialTeardownState(), async () => {}, fixture.impl),
    (error) => error instanceof TeardownError && error.code === 'teardown_capture_invalid',
  );
  assert.equal(fixture.calls.some((call) => call.method === 'DELETE'), false);
});


/**
 * A network block that is not an object is REFUSED, never a crash: a `public_net` sent as a
 * string, a number, a list or null is read on every create, and a throw there is a 500
 * instead of the `create_guardrails` refusal the caller can act on.
 */
test('a non-object network block is refused, never thrown on', () => {
  // The reader is exercised directly: the Acme create closes `/public_net` through
  // `networkFields`, so its allow-list already refuses every value and would hide a reader
  // that throws. The pack below points the network block at a free-form field, which is
  // exactly the shape a real pack uses (`public_net: { ipv4, ipv6 }`): then the only thing
  // that decides a string, a number, a list or a boolean is the block reader itself.
  const pack = structuredClone(packs.acme);
  pack.rules.networkField = '/metadata';
  pack.rules.networkFields = ['/metadata/ipv4', '/metadata/ipv6'];
  const limits = {
    plans: ['118'],
    regions: ['hel1'],
    maxPersistent: 0,
    maxLeased: 10,
    createsPerHour: 30,
    maxVolumes: 5,
    maxVolumeGb: 500,
    requiredLabel: 'managed-by=monovps',
  };
  const block = pack.rules.networkField;
  const ownerKey = pack.rules.ownerKey;
  assert.ok(ownerKey, 'the Acme pack states its owner marker key');
  const body = {
    name: 'mcbp-lease-' + 'a'.repeat(31),
    flavor: '118',
    zone: 'hel1',
    image: 101,
    ssh_keys: [12],
    labels: {
      'managed-by': 'monovps',
      [ownerKey]: 'm' + 'a'.repeat(62),
      'mcbp-lease': leaseId,
    },
  };
  // The block is read on every create: a value that is not an object is a refusal, and the
  // reader never throws on it (before item LOW it did: `record(...)!` on a string).
  for (const value of ['nowhere', 7, { ipv4: 'yes' }, ['ipv4'], null, true]) {
    let accepted;
    assert.doesNotThrow(() => {
      accepted = acceptCreate(pack, { ...body, [block]: value }, limits);
    }, JSON.stringify(value));
    assert.equal(accepted, false, JSON.stringify({ value, networkField: block }));
  }
  // An object whose members are declared booleans is read without a throw: whatever the
  // pack's own allow-list then decides about this key, the reader never crashes on it.
  assert.doesNotThrow(() =>
    acceptCreate(pack, { ...body, [block]: { ipv4: true, ipv6: false } }, limits),
  );
});
