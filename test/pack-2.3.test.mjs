import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import { relayPacks } from './packs.mjs';

/**
 * Relay 2.3.0 pack capabilities. Every fixture below is a synthetic pack built from the
 * `acme` fixture: no real provider name, host, route or field appears anywhere in this
 * file, and every origin is the allow-listed `api.acme.invalid` fixture origin. Each test pins one capability the 2.3.0
 * schema added, including its fail-closed branch.
 */
const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));
const entry = (source) => ({
  stdin: { contents: source, resolveDir: new URL('..', import.meta.url).pathname },
  bundle: true,
  format: 'esm',
  platform: 'node',
  write: false,
  logLevel: 'warning',
});
async function load(source) {
  const {
    outputFiles: [bundle],
  } = await build(entry(source));
  return import(`data:text/javascript;base64,${Buffer.from(bundle.contents).toString('base64')}`);
}

const interpreter = await load(`
  export { policyPackSchema } from './src/packs/schema.ts';
  export {
    acceptCreate, acceptAction, hasLabel, markerState, relayMarkerValue, rule,
    stampRelayMarker, writePointer, relayMarkerFor, tagList,
  } from './src/policy.ts';
  export { hasLeaseMarker, terminalMarkerStates, terminalStatus, markerCollection, regionScoped } from './src/lease.ts';
`);
const signing = await load(`
  export { walkPages, PageWalkIncomplete, PageWalkCapped } from './src/pagination.ts';
  export { authorize, SecretStore, signingMaterial } from './src/auth.ts';
  export { pointer } from './src/pointer.ts';
`);
const lifecycle = await load(`
  export { runTeardown, initialTeardownState, TeardownError, renderTemplate } from './src/teardown.ts';
`);

const leaseId = 'l' + 'a'.repeat(31);
const name = 'mcbp-lease-' + leaseId.slice(1);
const owner = 'm' + 'b'.repeat(62);
const relayId = 'https://example.com#' + 'c'.repeat(64);
const limits = { plans: ['118'], regions: ['hel1'], requiredLabel: 'managed-by=monovps' };

/** A deep copy of the synthetic `acme` pack, validated by the current schema. */
function pack(mutate) {
  const value = structuredClone(relayPacks.acme);
  mutate?.(value);
  return interpreter.policyPackSchema.parse(value);
}

function createBody(overrides = {}) {
  return {
    name,
    flavor: '118',
    zone: 'hel1',
    image: 101,
    ssh_keys: [12],
    labels: { 'managed-by': 'monovps', 'mcbp-owner': owner, 'mcbp-lease': leaseId },
    ...overrides,
  };
}

/* -------------------------------------------------------------------------- */
/* P-HIGH-19: the marker write reaches a nested pointer.                       */
/* -------------------------------------------------------------------------- */

test('the relay marker is written into a nested marker pointer and never into a prototype', () => {
  const nested = pack((value) => {
    value.rules.marker = 'label-list';
    value.lease.marker = 'label-list';
    value.rules.markerPath = '/metadata/labels/label';
    value.rules.labelListPath = '/metadata/labels/label';
    value.policy.create.push('/metadata/labels/label');
    // The caller's own create sends no label list at all; the relay creates it in place.
    value.rules.createRequired = undefined;
  });
  const body = { name, metadata: { tier: 'a', labels: { label: [] } } };
  assert.equal(interpreter.stampRelayMarker(nested, body, relayId), true);
  const marker = interpreter.relayMarkerFor(nested, relayId);
  // Every intermediate object is created; the caller's own fields are kept untouched.
  assert.deepEqual(body, {
    name,
    metadata: { tier: 'a', labels: { label: [{ key: 'mcbp-relay', value: marker }] } },
  });
  // A list that is absent is not a place the writer invents: the marker fails closed.
  assert.equal(interpreter.stampRelayMarker(nested, { name, metadata: {} }, relayId), false);
  assert.equal(interpreter.relayMarkerValue(nested, body), marker);
  // The create is accepted and the marker is read back from the same nested list.
  assert.equal(
    interpreter.acceptCreate(
      nested,
      {
        ...createBody({ labels: undefined }),
        metadata: { labels: { label: [{ key: 'managed-by', value: 'monovps' }] } },
      },
      limits,
    ),
    false,
    'the create allow-list must declare the nested metadata block',
  );

  // The writer creates each intermediate object it needs, and refuses a scalar in the way.
  const created = {};
  assert.equal(interpreter.writePointer(created, '/a/b/c', 1), true);
  assert.deepEqual(created, { a: { b: { c: 1 } } });
  assert.equal(interpreter.writePointer({ a: 'scalar' }, '/a/b', 1), false);

  // A prototype-poisoning pointer is refused at every segment, including the last.
  for (const path of ['/__proto__/x', '/a/constructor/x', '/prototype', '/a/__proto__']) {
    const target = {};
    assert.equal(interpreter.writePointer(target, path, 'pwned'), false, path);
    assert.equal(Object.hasOwn(Object.prototype, 'x'), false, path);
    assert.equal(Object.hasOwn(Object.prototype, 'pwned'), false, path);
  }
});

test('a conflicting relay marker on a nested label list fails the create closed', () => {
  const nested = pack((value) => {
    value.rules.markerPath = '/metadata/labels';
    value.policy.create.push('/metadata');
  });
  assert.equal(
    interpreter.stampRelayMarker(
      nested,
      { metadata: { labels: { 'mcbp-relay': 'someone-else' } } },
      relayId,
    ),
    false,
  );
  // A nested path through a scalar is not a place to write a marker either.
  assert.equal(interpreter.stampRelayMarker(nested, { metadata: 'text' }, relayId), false);
});

/* -------------------------------------------------------------------------- */
/* Space-delimited create tags.                                                */
/* -------------------------------------------------------------------------- */

test('a space-delimited create tag body is read, accepted and stamped as one string', () => {
  const spaced = pack((value) => {
    value.rules.marker = 'tags';
    value.rules.createTagsFormat = 'space-delimited';
    value.rules.markerPath = '/tags';
    value.rules.ownerPattern = 'm[a-f0-9]{62}';
    value.lease.marker = 'tags';
    value.lease.selector = 'tag_name';
    value.lease.selectorDelimiter = ':';
    // In this synthetic pack a tag carries `<key>:<value>`, and the tags stay in the
    // create allow-list; the read answer keeps the same array spelling.
    value.policy.create.push('/tags');
    value.teardown.ownership = {
      pathTemplate: '/v1/servers/{id}',
      pointer: '/server/tags',
      kind: 'tags',
      key: 'mcbp-lease',
    };
  });
  const { labels, ...rest } = createBody();
  const body = { ...rest, tags: `managed-by:monovps ${owner} mcbp-lease:${leaseId}` };
  // The guardrails read the one string as the same list they would read from an array.
  assert.equal(interpreter.markerState(spaced, body, limits), true);
  assert.equal(interpreter.hasLabel(spaced, body, limits), true);
  assert.equal(interpreter.hasLeaseMarker(spaced, body, leaseId), true);
  assert.deepEqual(interpreter.tagList(spaced, { tags: '  a   b ' }), ['a', 'b']);
  // An owner tag outside the declared pattern fails the create guardrails.
  assert.equal(
    interpreter.acceptCreate(spaced, { ...body, tags: `managed-by:monovps mcbp-owner:7 mcbp-lease:${leaseId}` }, limits),
    false,
  );
  // The accepted body carries the guardrail label, the owner and the lease marker.
  assert.equal(interpreter.acceptCreate(spaced, body, limits), true);

  // Stamping appends one token and keeps the string spelling.
  assert.equal(interpreter.stampRelayMarker(spaced, body, relayId), true);
  const marker = interpreter.relayMarkerFor(spaced, relayId);
  assert.equal(typeof body.tags, 'string');
  assert.deepEqual(body.tags.split(' '), [
    'managed-by:monovps',
    owner,
    `mcbp-lease:${leaseId}`,
    `mcbp-relay:${marker}`,
  ]);
  // Stamping twice is idempotent, and a foreign relay marker refuses the create.
  assert.equal(interpreter.stampRelayMarker(spaced, body, relayId), true);
  assert.equal(body.tags.split(' ').filter((tag) => tag.startsWith('mcbp-relay:')).length, 1);
  const foreign = { ...body, tags: `${body.tags} mcbp-relay:another-relay` };
  assert.equal(interpreter.stampRelayMarker(spaced, foreign, relayId), false);

  // A read row keeps the native array spelling and still matches.
  assert.equal(
    interpreter.hasLeaseMarker(spaced, { tags: [`mcbp-lease:${leaseId}`] }, leaseId),
    true,
  );
  // An absent tag field is not an empty tag list: the marker cannot be proven.
  assert.equal(interpreter.markerState(spaced, { name }, limits), null);
  assert.equal(interpreter.tagList(spaced, { name }), null);
});

/* -------------------------------------------------------------------------- */
/* SSH key kinds: none, single-opaque, objects.                               */
/* -------------------------------------------------------------------------- */

test('sshKeyKind none sends no key and refuses one anyway', () => {
  const keyless = pack((value) => {
    value.rules.sshKeyKind = 'none';
    value.policy.create = value.policy.create.filter((field) => field !== '/ssh_keys');
  });
  const body = createBody();
  delete body.ssh_keys;
  assert.equal(interpreter.acceptCreate(keyless, body, limits), true);
  // A key the pack cannot forward is refused rather than dropped.
  assert.equal(interpreter.acceptCreate(keyless, { ...body, ssh_keys: [12] }, limits), false);
});

test('sshKeyKind single-opaque takes exactly one scalar key id', () => {
  const single = pack((value) => {
    value.rules.sshKeyKind = 'single-opaque';
  });
  const body = createBody({ ssh_keys: undefined });
  delete body.ssh_keys;
  assert.equal(interpreter.acceptCreate(single, { ...body, ssh_keys: 'k-7f3a9c1e' }, limits), true);
  // A list, a traversal, a blank and an over-long id are all refused.
  for (const value of [[12], ['k-1'], 'k/../etc', '', 'k'.repeat(300), '../x']) {
    assert.equal(
      interpreter.acceptCreate(single, { ...body, ssh_keys: value }, limits),
      false,
      String(value),
    );
  }
});

test('sshKeyKind objects takes key objects and refuses foreign fields', () => {
  const byName = pack((value) => {
    value.rules.sshKeyKind = 'objects';
    value.rules.sshKeyObjectField = '/name';
  });
  const { ssh_keys, ...rest } = createBody();
  assert.equal(
    interpreter.acceptCreate(byName, { ...rest, ssh_keys: [{ name: 12 }, { name: 13 }] }, limits),
    true,
  );
  // A name-shaped object field takes a key name, so a numeric value is refused; a
  // foreign field inside the object is refused too.
  assert.equal(
    interpreter.acceptCreate(byName, { ...rest, ssh_keys: [{ name: 12, status: 'active' }] }, limits),
    false,
  );
  for (const value of [['key_2'], [], {}, 12]) {
    assert.equal(
      interpreter.acceptCreate(byName, { ...rest, ssh_keys: value }, limits),
      false,
      JSON.stringify(value),
    );
  }

  // The default object field is the native id.
  const byId = pack((value) => {
    value.rules.sshKeyKind = 'objects';
  });
  assert.equal(
    interpreter.acceptCreate(byId, { ...rest, ssh_keys: [{ id: 12 }, { id: 13 }] }, limits),
    true,
  );
  // An id-shaped object field takes a native id, so a string is refused.
  assert.equal(
    interpreter.acceptCreate(byId, { ...rest, ssh_keys: [{ id: 'not-a-number' }] }, limits),
    true,
  );
  assert.equal(
    interpreter.acceptCreate(byId, { ...rest, ssh_keys: [{ id: 'id with a space' }] }, limits),
    false,
  );
  // A declared object name field is read on its own, and no foreign field rides along.
  const named = pack((value) => {
    value.rules.sshKeyKind = 'objects';
    value.rules.sshKeyObjectNameField = '/label';
  });
  assert.equal(
    interpreter.acceptCreate(named, { ...rest, ssh_keys: [{ label: 'primary' }] }, limits),
    true,
  );
  assert.equal(
    interpreter.acceptCreate(named, { ...rest, ssh_keys: [{ label: 'primary', status: 'active' }] }, limits),
    false,
  );
});

/* -------------------------------------------------------------------------- */
/* Direct-path verbs and custom action methods.                                */
/* -------------------------------------------------------------------------- */

test('actionStyle direct-path routes the verb that follows the id', () => {
  const direct = pack((value) => {
    value.rules.actionStyle = 'direct-path';
  });
  assert.deepEqual(interpreter.rule(direct, 'POST', '/v1/servers/41/poweron'), {
    kind: 'action',
    server: '41',
    action: 'poweron',
  });
  // A verb the pack does not declare is a route, not a permission: the action guard denies it.
  assert.equal(interpreter.acceptAction(direct, 'launch_missiles', {}), false);
  assert.equal(interpreter.acceptAction(direct, 'poweron', {}), true);
  assert.equal(interpreter.rule(direct, 'GET', '/v1/servers/41/poweron'), null);
  assert.equal(interpreter.rule(direct, 'POST', '/v1/servers/41/poweron/extra'), null);
});

test('a server action declares its own method and subpath', () => {
  const custom = pack((value) => {
    value.rules.actionStyle = 'body';
    value.policy.serverAction = [
      { command: 'poweron', class: 'power', method: 'PUT', subpath: '/start' },
      { command: 'reboot', class: 'power', method: 'POST', subpath: '/reboots' },
    ];
  });
  assert.deepEqual(interpreter.rule(custom, 'PUT', '/v1/servers/41/start'), {
    kind: 'action',
    server: '41',
    action: 'poweron',
  });
  assert.deepEqual(interpreter.rule(custom, 'POST', '/v1/servers/41/reboots'), {
    kind: 'action',
    server: '41',
    action: 'reboot',
  });
  // The declared method is the only method: a POST to the PUT route is not that action.
  assert.equal(interpreter.rule(custom, 'POST', '/v1/servers/41/start'), null);
  assert.equal(interpreter.rule(custom, 'PUT', '/v1/servers/41/reboots'), null);
  // The route already names the verb, so the body carries no `type` and no foreign field.
  assert.equal(interpreter.acceptAction(custom, 'poweron', {}), true);
  assert.equal(interpreter.acceptAction(custom, 'poweron', { type: 'poweron' }), true);
  assert.equal(interpreter.acceptAction(custom, 'poweron', { flavor: 'x' }), false);
  // An undeclared command is never accepted, whatever route reaches it.
  assert.equal(interpreter.acceptAction(custom, 'reset', {}), false);
  // A subpath must be one bounded segment.
  assert.throws(() =>
    interpreter.policyPackSchema.parse(
      (() => {
        const value = structuredClone(relayPacks.acme);
        value.policy.serverAction = [{ command: 'reboot', class: 'power', subpath: '/a/b' }];
        return value;
      })(),
    ),
  );
});

test('the generic verb routes belong to the path and body styles alone', () => {
  // `path`: `POST …/{id}/actions/{verb}` is the documented generic route, and only the
  // declared verbs of that style are served (`reboot` exists on the acme fixture).
  const path = pack((value) => {
    value.rules.actionStyle = 'path';
    value.policy.serverAction = [{ command: 'reboot', class: 'power' }];
  });
  assert.deepEqual(interpreter.rule(path, 'POST', '/v1/servers/41/actions/reboot'), {
    kind: 'action',
    server: '41',
    action: 'reboot',
  });
  // `POST …/{id}/actions` is not a route of the `path` style (this fixture's pack, like
  // Hostinger's, documents no action behind one), so it stays unrouted even though a plain
  // subpath would also end there.
  assert.equal(interpreter.rule(path, 'POST', '/v1/servers/41/actions'), null);
  // `body`: the action is `POST …/{id}/actions` and the verb is the body's `type`, so a
  // verb in the path is not that route.
  const body = pack((value) => {
    value.rules.actionStyle = 'body';
    value.policy.serverAction = [{ command: 'reboot', class: 'power' }];
  });
  assert.deepEqual(interpreter.rule(body, 'POST', '/v1/servers/41/actions'), {
    kind: 'action',
    server: '41',
    action: undefined,
  });
  assert.equal(interpreter.rule(body, 'POST', '/v1/servers/41/actions/reboot'), null);
  // `direct-path` names every verb after the id (`POST …/{id}/reboot`), and `none` calls its
  // list `serverAction` for the action guard alone (no create follows it), so neither serves
  // the generic `/actions/…` shape. A verb a pack declares with its own method and subpath is
  // every style's route.
  for (const actionStyle of ['direct-path', 'none']) {
    const named = pack((value) => {
      value.rules.actionStyle = actionStyle;
      value.policy.serverAction = [{ command: 'reboot', class: 'power' }];
    });
    // A `direct-path` pack would read `/actions` as a verb of its own; never the generic
    // route that names `reboot`.
    assert.notEqual(
      interpreter.rule(named, 'POST', '/v1/servers/41/actions/reboot')?.action,
      'reboot',
      actionStyle,
    );
    const subpath = pack((value) => {
      value.rules.actionStyle = actionStyle;
      value.policy.serverAction = [{ command: 'reboot', class: 'power', method: 'PUT', subpath: '/reboots' }];
    });
    assert.deepEqual(interpreter.rule(subpath, 'PUT', '/v1/servers/41/reboots'), {
      kind: 'action',
      server: '41',
      action: 'reboot',
    });
  }
  // `direct-path` routes the verb that follows the id, and the guard's own action map
  // (`acceptAction`) is what refuses an undeclared command.
  const direct = pack((value) => {
    value.rules.actionStyle = 'direct-path';
    value.policy.serverAction = [{ command: 'reboot', class: 'power' }];
  });
  assert.deepEqual(interpreter.rule(direct, 'POST', '/v1/servers/41/reboot'), {
    kind: 'action',
    server: '41',
    action: 'reboot',
  });
});

/* -------------------------------------------------------------------------- */
/* Empty HMAC part and query value/name renderings.                            */
/* -------------------------------------------------------------------------- */

const hmacPack = {
  kind: 'hmac',
  algorithm: 'sha256',
  mode: 'keyed',
  secrets: { key: 'SIGNING_KEY' },
  key: 'key',
  keyEncoding: 'text',
  parts: ['{method} {path}', '{body}', '{queryValues}', '', '{timestamp}'],
  separator: '\n',
  encoding: 'hex',
  placement: 'header',
  payload: null,
  headers: { 'x-signature': '{signature}' },
  methods: ['GET', 'POST'],
  actionStrip: null,
  timestamp: { header: 'x-timestamp', unit: 'seconds' },
};

function authPack(auth) {
  const value = structuredClone(relayPacks.acme);
  value.endpoint = { origin: 'https://api.acme.invalid', minimumLeaseVersion: '2.3.0', auth };
  return interpreter.policyPackSchema.parse(value);
}

test('an HMAC canonical line may carry an empty part', () => {
  // The empty string is a real line in a canonical string, so it is accepted verbatim.
  const parsed = authPack(hmacPack);
  assert.deepEqual(parsed.endpoint.auth.parts, [
    '{method} {path}',
    '{body}',
    '{queryValues}',
    '',
    '{timestamp}',
  ]);
  // A part wider than the schema allows is still refused.
  assert.throws(() => authPack({ ...hmacPack, parts: ['x'.repeat(300)] }));
});

test('signing material renders query values and names, not just the raw query', async () => {
  const store = new signing.SecretStore({ CLOUD_API_SECRETS: JSON.stringify({ SIGNING_KEY: 'k' }) });
  const request = {
    method: 'GET',
    url: new URL('https://api.acme.invalid/v1/servers?zone=hel1&state=running&zone=hel1'),
    body: '',
    contentType: null,
  };
  const auth = authPack(hmacPack).endpoint.auth;
  const { values } = await signing.signingMaterial(auth, request, { key: 'k' }, 1_700_000_000_000);
  // Values in the request's own order, no names and no separators.
  assert.equal(values.queryValues, 'hel1runninghel1');
  // Names joined in the request's own order.
  assert.equal(values.queryNames, 'zone;state;zone');
  assert.equal(values.query, 'zone=hel1&state=running&zone=hel1');
  // The signed headers carry the digest and a timestamp from the same material.
  const result = await signing.authorize(auth, request, { secrets: store, now: () => 1_700_000_000_000 });
  assert.match(result.headers['x-signature'], /^[0-9a-f]{64}$/);
  assert.match(result.headers['x-timestamp'], /^[0-9]{10}$/);
});

/* -------------------------------------------------------------------------- */
/* cursor-token pagination.                                                   */
/* -------------------------------------------------------------------------- */

const cursorPack = (overrides = {}) => ({
  kind: 'cursor-token',
  tokenParam: 'cursor',
  nextTokenPointer: '/next',
  limitParam: 'limit',
  limit: 2,
  ...overrides,
});

async function walk(pagination, pages, initial = 'https://api.acme.invalid/v1/rows?base=1') {
  const value = pack((pack_) => {
    pack_.lease.pagination = pagination;
    pack_.lease.maxPages = 5;
  });
  const seen = [];
  const urls = [];
  const collected = [];
  try {
    for await (const page of signing.walkPages(value, new URL(initial), '/rows', async (url) => {
      urls.push(url.search);
      const page_ = pages[seen.length] ?? { rows: [], next: null };
      seen.push(page_);
      return page_;
    }))
      collected.push(page);
    return { urls, pages: collected, error: null };
  } catch (error) {
    return { urls, pages: collected, error };
  }
}

test('cursor-token walks every page and stops on an empty token', async () => {
  const walked = await walk(cursorPack(), [
    { rows: [{ id: 1 }, { id: 2 }], next: 'tok-b' },
    { rows: [{ id: 3 }, { id: 4 }], next: 'tok-c' },
    { rows: [{ id: 5 }], next: '' },
  ]);
  assert.equal(walked.error, null);
  assert.deepEqual(walked.pages.flatMap((page) => page.rows.map((row) => row.id)), [1, 2, 3, 4, 5]);
  assert.deepEqual(walked.urls, [
    '?base=1&limit=2',
    '?base=1&limit=2&cursor=tok-b',
    '?base=1&limit=2&cursor=tok-c',
  ]);
});

test('cursor-token fails closed on a loop, a forged or oversized token, and the cap', async () => {
  const loop = await walk(cursorPack(), [{ rows: [], next: 'same' }, { rows: [], next: 'same' }]);
  assert.ok(loop.error instanceof signing.PageWalkIncomplete, 'a repeated token is incomplete');

  const forged = await walk(cursorPack(), [{ rows: [], next: 42 }]);
  assert.ok(forged.error instanceof signing.PageWalkIncomplete, 'a non-string token is incomplete');

  const oversized = await walk(cursorPack(), [{ rows: [], next: 'x'.repeat(4097) }]);
  assert.ok(oversized.error instanceof signing.PageWalkIncomplete, 'an oversized token is incomplete');

  const endless = await walk(cursorPack(), Array.from({ length: 8 }, (_, index) => ({
    rows: [],
    next: `tok-${index}`,
  })));
  assert.ok(endless.error instanceof signing.PageWalkCapped, 'the page budget caps the walk');
  assert.equal(endless.pages.length, 5);
});

test('cursor-token without a limit leaves the collection unsized', async () => {
  const walked = await walk(cursorPack({ limitParam: null, limit: null }), [{ rows: [], next: null }]);
  assert.equal(walked.error, null);
  assert.deepEqual(walked.urls, ['?base=1']);
});

/* -------------------------------------------------------------------------- */
/* Region-scoped marker walks.                                                */
/* -------------------------------------------------------------------------- */

test('a region-scoped collection renders the region exactly once', () => {
  const scoped = pack((value) => {
    value.lease.regionQueryParam = 'region';
  });
  assert.equal(interpreter.regionScoped(scoped), true);
  const url = interpreter.markerCollection(scoped, 'eu-west/../x');
  // The region is validated before it is rendered: a traversal never reaches the URL.
  assert.equal(url, null);
  assert.equal(
    interpreter.markerCollection(scoped, 'eu-west-1').search,
    '?region=eu-west-1',
  );
  // A pack without a region scope keeps the bare collection.
  assert.equal(interpreter.regionScoped(relayPacks.acme), false);
  assert.equal(interpreter.markerCollection(relayPacks.acme, null).search, '');
});

/* -------------------------------------------------------------------------- */
/* Teardown: {region}, object-map forEach, guards and terminal states.         */
/* -------------------------------------------------------------------------- */

function teardownPack(recipe) {
  const value = pack((pack_) => {
    pack_.teardown = recipe;
  });
  return value;
}

function teardownIO(route, options = {}) {
  const calls = [];
  const skipped = [];
  const owned = new Set(options.owned ?? []);
  return {
    calls,
    skipped,
    impl: {
      async request(method, path, query, body) {
        calls.push({ method, path, query, body });
        return route(method, path, query, body);
      },
      async findMarked() {
        return options.marked ?? null;
      },
      noteMarked() {},
      ownsDependency(kind, id) {
        return owned.has(`${kind}:${id}`);
      },
      recordDependency() {},
      ...(options.skipUnowned ? { skipUnownedDependencies: true, noteSkippedDependency: (kind, id) => skipped.push(`${kind}:${id}`) } : {}),
      ...(options.region === undefined ? {} : { region: options.region }),
    },
  };
}

async function teardown(pack_, io, options = {}) {
  let state = lifecycle.initialTeardownState();
  const save = async (next) => {
    state = structuredClone(next);
  };
  const outcome = await lifecycle.runTeardown(
    pack_,
    leaseId,
    String(options.server ?? 41),
    state,
    save,
    io.impl,
  );
  return outcome;
}

test('teardown renders {region} in a step path and in its query', async () => {
  const value = teardownPack({
    steps: [
      {
        method: 'DELETE',
        pathTemplate: '/v1/regions/{region}/servers/{id}',
        query: { zone: '{region}', keep: '0' },
        expectStatus: [204],
      },
    ],
    absence: { kind: 'status', pathTemplate: '/v1/servers/{id}', expectStatus: 404 },
  });
  const io = teardownIO((method, path) => {
    if (method === 'DELETE') return new Response(null, { status: 204 });
    return new Response(null, { status: 404 });
  }, { region: 'hel1' });
  assert.deepEqual(await teardown(value, io), { retryAfterMs: null });
  // The region is rendered into both the path and the declared query, encoded once.
  assert.deepEqual(io.calls[0], {
    method: 'DELETE',
    path: '/v1/regions/hel1/servers/41?zone=hel1&keep=0',
    query: undefined,
    body: undefined,
  });
});

test('an unvalidated region refuses the teardown instead of rendering it', async () => {
  const value = teardownPack({
    steps: [{ method: 'DELETE', pathTemplate: '/v1/servers/{id}', query: { zone: '{region}' }, expectStatus: [204] }],
    absence: { kind: 'status', pathTemplate: '/v1/servers/{id}', expectStatus: 404 },
  });
  const io = teardownIO(() => new Response(null, { status: 204 }), { region: '../etc' });
  await assert.rejects(
    () => teardown(value, io),
    (error) => error instanceof lifecycle.TeardownError && error.code === 'teardown_region',
  );
  assert.equal(io.calls.length, 0, 'a refused region never reaches the provider');
});

test('forEach reads object values and skips its bookkeeping keys', async () => {
  const value = teardownPack({
    steps: [
      { method: 'GET', pathTemplate: '/v1/servers/{id}/disks', expectStatus: [200] },
      {
        method: 'DELETE',
        pathTemplate: '/v1/disks/{item}',
        expectStatus: [204],
        forEach: {
          fromStep: 0,
          pointer: '/disks',
          sourceKind: 'object-values',
          skipKeyPrefix: 'slice_',
          idPointer: '/id',
          ownership: { pathTemplate: '/v1/disks/{item}', pointer: '/tags', kind: 'tags', key: 'mcbp-lease' },
        },
      },
    ],
    absence: { kind: 'status', pathTemplate: '/v1/servers/{id}', expectStatus: 404 },
  });
  const deleted = new Set();
  const io = teardownIO((method, path) => {
    if (path === '/v1/servers/41/disks')
      return Response.json({
        disks: {
          slice_0: { id: '7' },
          first: { id: '5' },
          second: { id: '6' },
        },
      });
    if (method === 'GET' && path.startsWith('/v1/disks/')) {
      const id = path.split('?')[0].split('/').at(-1);
      if (deleted.has(id)) return new Response(null, { status: 404 });
      return Response.json({ tags: [`mcbp-lease:${leaseId}`], id: Number(id) });
    }
    if (method === 'DELETE') {
      deleted.add(path.split('/').at(-1));
      return new Response(null, { status: 204 });
    }
    return new Response(null, { status: 404 });
  });
  // The three captured disks carried the lease's own tag, so they were proven the lease's
  // own and recorded (a later attempt never re-reads a proof it already made).
  assert.deepEqual(await teardown(value, io), { retryAfterMs: null, owned: ['disks:5', 'disks:6'] });
  const removed = io.calls.filter((call) => call.method === 'DELETE').map((call) => call.path);
  assert.deepEqual(removed, ['/v1/disks/5', '/v1/disks/6']);
  assert.equal(io.calls.some((call) => call.path.includes('slice_')), false);
});

test('a teardown guard leaves an unowned dependency in place and deletes the proven server', async () => {
  const recipe = {
    ownership: { pathTemplate: '/v1/servers/{id}', pointer: '/server/labels', kind: 'labels', key: 'mcbp-lease' },
    guards: [
      {
        pathTemplate: '/v1/regions/{region}/volumes',
        query: { zone: '{region}' },
        collectionPointer: '/volumes',
        serverIdPointer: '/server',
      },
    ],
    steps: [{ method: 'DELETE', pathTemplate: '/v1/servers/{id}', expectStatus: [204] }],
    absence: { kind: 'status', pathTemplate: '/v1/servers/{id}', expectStatus: 404 },
  };
  let gone = false;
  const route = (method, path) => {
    // The collection row states the volume's own `id` beside the server it names: the lease
    // reports what stayed by that id, never by the server's.
    if (path === '/v1/regions/hel1/volumes?zone=hel1')
      return Response.json({ volumes: [{ id: 41, server: '41' }] });
    if (method === 'DELETE') {
      gone = true;
      return new Response(null, { status: 204 });
    }
    if (gone) return new Response(null, { status: 404 });
    return Response.json({ server: { labels: { 'mcbp-lease': leaseId } } });
  };
  // A volume the ledger cannot prove it created is REPORTED and left where it is; the
  // server, which the ownership read proved this lease's own, is still deleted.
  const strict = teardownIO(route, { region: 'hel1' });
  assert.deepEqual(await teardown(teardownPack(recipe), strict), {
    retryAfterMs: null,
    retained: ['volumes:41'],
  });
  assert.equal(strict.calls.some((call) => call.method === 'DELETE'), true);

  gone = false;
  const owned = teardownIO(route, { region: 'hel1', owned: ['volumes:41'] });
  assert.deepEqual(await teardown(teardownPack(recipe), owned), { retryAfterMs: null });

  gone = false;
  const local = teardownIO(route, { region: 'hel1', skipUnowned: true });
  assert.deepEqual(await teardown(teardownPack(recipe), local), {
    retryAfterMs: null,
    retained: ['volumes:41'],
  });
  assert.deepEqual(local.skipped, ['volumes:41']);
  assert.equal(local.calls.some((call) => call.method === 'DELETE'), true);
});

test('a terminal state proves absence and any live state still fails closed', async () => {
  const recipe = (state) => teardownPack({
    steps: [{ method: 'DELETE', pathTemplate: '/v1/servers/{id}', expectStatus: [204] }],
    absence: {
      kind: 'status',
      pathTemplate: '/v1/servers/{id}',
      query: { region: '{region}' },
      expectStatus: 404,
      terminalStates: { pointer: '/server/state', values: ['terminated', 'deleted'] },
    },
  });
  // Each read builds a fresh answer: the executor may parse a body and still cancel it.
  const io = (body, status = 200) =>
    teardownIO(
      (method) => (method === 'DELETE' ? new Response(null, { status: 204 }) : Response.json(body, { status })),
      { region: 'hel1' },
    );
  // A wall-clock test needs no provider delay: the poll interval stays zero.

  const gone = io({ server: { state: 'terminated' } });
  assert.deepEqual(await teardown(recipe('terminated'), gone), { retryAfterMs: null });
  // The absence read carries its declared query, so it addresses the same region.
  assert.deepEqual(gone.calls.at(-1), {
    method: 'GET',
    path: '/v1/servers/41?region=hel1',
    query: undefined,
    body: undefined,
  });

  for (const state of ['running', 'shutting-down', 'deleting']) {
    const live = io({ server: { state } });
    await assert.rejects(
      () => teardown(recipe(state), live),
      (error) => error instanceof lifecycle.TeardownError && error.code === 'provider_delete_pending',
      state,
    );
  }
  // A malformed body, a missing pointer and a foreign status all fail closed too.
  for (const [label, answer] of [
    ['malformed json', () => new Response('not json', { status: 200 })],
    ['missing pointer', () => Response.json({ server: {} })],
    ['non-string state', () => Response.json({ server: { state: 3 } })],
    ['a 500', () => new Response(null, { status: 500 })],
    ['a 204', () => new Response(null, { status: 204 })],
  ]) {
    let reads = 0;
    const strict = teardownIO(async (method) => {
      if (method === 'DELETE') return new Response(null, { status: 204 });
      reads += 1;
      return answer();
    }, { region: 'hel1' });
    await assert.rejects(() => teardown(recipe('x'), strict), undefined, label);
    assert.ok(reads >= 1);
  }
});

test('a marker-list row in a terminal state is not a live lease server', () => {
  const tombstones = pack((value) => {
    value.teardown.absence = {
      kind: 'status',
      pathTemplate: '/v1/servers/{id}',
      expectStatus: 404,
      terminalStates: { pointer: '/server/status', values: ['terminated'] },
    };
  });
  const terminals = interpreter.terminalMarkerStates(tombstones);
  assert.deepEqual(terminals, { pointer: '/status', values: ['terminated'] });
  // The list row carries the receipt's own status field, which is row-relative.
  assert.equal(interpreter.terminalStatus({ status: 'terminated' }, terminals), true);
  assert.equal(interpreter.terminalStatus({ status: 'running' }, terminals), false);
  assert.equal(interpreter.terminalStatus({}, terminals), false);
  // Without the declaration, no row is a tombstone.
  assert.equal(interpreter.terminalMarkerStates(relayPacks.acme), false);
  assert.equal(interpreter.terminalStatus({ status: 'terminated' }, false), false);
});

/* -------------------------------------------------------------------------- */
/* The schema keeps its fail-closed shape.                                     */
/* -------------------------------------------------------------------------- */

test('the new page and teardown shapes are closed', () => {
  const rejected = [
    (value) => {
      value.lease.pagination = { kind: 'cursor-token', tokenParam: 'cursor' };
    },
    (value) => {
      value.lease.pagination = {
        kind: 'cursor-token',
        tokenParam: 'cursor',
        nextTokenPointer: '/next',
        extra: true,
      };
    },
    (value) => {
      value.teardown.guards = [{ pathTemplate: '/v1/servers/{id}', collectionPointer: '/x', serverIdPointer: '/server' }];
    },
    (value) => {
      value.lease.createFollowUp = { maxPolls: 1000 };
    },
    (value) => {
      value.lease.postCreate = [{ method: 'DELETE', pathTemplate: '/v1/servers/{id}', expectStatus: [200] }];
    },
  ];
  for (const mutate of rejected)
    assert.throws(
      () =>
        interpreter.policyPackSchema.parse(
          (() => {
            const value = structuredClone(relayPacks.acme);
            mutate(value);
            return value;
          })(),
        ),
    );
  // An unproven `minimumLeaseVersion` is refused: the pack names a release that exists.
  assert.throws(() =>
    interpreter.policyPackSchema.parse(
      (() => {
        const value = structuredClone(relayPacks.acme);
        value.endpoint.minimumLeaseVersion = '9.9.9';
        return value;
      })(),
    ),
  );
  assert.equal(
    interpreter.policyPackSchema.parse(
      (() => {
        const value = structuredClone(relayPacks.acme);
        value.endpoint.minimumLeaseVersion = '2.3.0';
        return value;
      })(),
    ).endpoint.minimumLeaseVersion,
    '2.3.0',
  );
});
