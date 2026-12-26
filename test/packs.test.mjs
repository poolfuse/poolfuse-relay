import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'node:test';

const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));
import { leaseMarkerValue, relayPacks as packs, relayPackHash } from './packs.mjs';
const { outputFiles: [bundle] } = await build({
  stdin: {
    contents: `
      export { hashConfig } from './src/protocol.ts';
      export { acceptCreate, isConsoleAction, isRecoveryAction, markerLabels, nativeServerId, guardrails, rule, samePath, relayMarkerFor } from './src/policy.ts';
      export { policyPackSchema } from './src/packs/schema.ts';
      export { decodeRelayPack, RelayPackError } from './src/pack.ts';
    `,
    resolveDir: new URL('..', import.meta.url).pathname,
  },
  bundle: true, format: 'esm', platform: 'node', write: false,
});
const {
  hashConfig,
  policyPackSchema,
  acceptCreate,
  markerLabels,
  nativeServerId,
  guardrails,
  rule,
  samePath,
  isConsoleAction,
  isRecoveryAction,
  decodeRelayPack,
  RelayPackError,
  relayMarkerFor,
} = await import(`data:text/javascript;base64,${Buffer.from(bundle.contents).toString('base64')}`);
const hashPolicy = (pack, limits) => hashConfig({ pack, limits });

test('reads the lease id from a name marker so a marked row is found and reported', () => {
  const id = 'l' + 'a'.repeat(31);
  assert.equal(leaseMarkerValue(packs.umbrella, { name: 'mcbp-lease-' + id.slice(1) }), id);
  assert.equal(leaseMarkerValue(packs.umbrella, { name: 'persistent-server' }), null);
});

test('the checked-in packs parse and each policy shape is preserved', () => {
  for (const [provider, pack] of Object.entries(packs)) {
    assert.equal(pack.id, provider);
    assert.equal(pack.version, '1.0.0');
    assert.deepEqual(policyPackSchema.parse(pack), pack);
  }
});

test('decodes a gz1 pack and refuses one that expands past the cap', async () => {
  const { gzipSync } = await import('node:zlib');
  const compact = 'gz1:' + gzipSync(Buffer.from(JSON.stringify(packs.acme))).toString('base64');
  assert.deepEqual(await decodeRelayPack(compact), packs.acme);
  // 300 KB of the same byte gzips to a few hundred bytes but must not be buffered.
  const bomb = 'gz1:' + gzipSync(Buffer.alloc(300 * 1024, 0x61)).toString('base64');
  await assert.rejects(decodeRelayPack(bomb), (error) => {
    assert.ok(error instanceof RelayPackError);
    assert.equal(error.reason, 'parse');
    return true;
  });
});

test('invalid pack endpoint, regex, and lease strategy fail validation', () => {
  const pack = packs.acme;
  assert.throws(() => policyPackSchema.parse({ ...pack, endpoint: { ...pack.endpoint, origin: 'http://example.com' } }));
  assert.throws(() => policyPackSchema.parse({ ...pack, policy: { ...pack.policy, read: ['['] } }));
  assert.throws(() => policyPackSchema.parse({ ...pack, lease: { ...pack.lease, marker: 'unknown' } }));
  const legacyRecovery = structuredClone(pack);
  legacyRecovery.rules.recovery = { snapshotCommands: ['create_image'] };
  assert.throws(() => policyPackSchema.parse(legacyRecovery));
  const invalidMatcher = structuredClone(pack);
  delete invalidMatcher.runtime.dependencies.find((item) => item.kind === 'floating_ips').matches[1].serverField;
  assert.throws(() => policyPackSchema.parse(invalidMatcher));
});

test('pack JSON locations must be RFC 6901 pointers', () => {
  const invalid = [
    (pack) => { pack.rules.planField = 'flavor'; },
    (pack) => { pack.runtime.dependencies[0].collection = 'primary_ips'; },
    (pack) => { pack.runtime.dependencies[0].matches[0].field = 'assignee_id'; },
    (pack) => { pack.lease.serverCollection = '/servers/~2'; },
    (pack) => { pack.receipt.addresses = ['public_net/ipv4/id']; },
    (pack) => { pack.policy.create = ['name']; },
    (pack) => { pack.policy.volumeCreate = ['size']; },
    (pack) => { pack.rules.actionFields.rebuild = ['image']; },
  ];
  for (const mutate of invalid) {
    const pack = structuredClone(packs.acme);
    mutate(pack);
    assert.throws(() => policyPackSchema.parse(pack), undefined, mutate.toString());
  }
});

test('relay interpreter does not branch on provider literals', async () => {
  const { readdir, readFile } = await import('node:fs/promises');
  const src = new URL('../src/', import.meta.url);
  async function scan(dir) {
    for (const file of await readdir(dir, { withFileTypes: true })) {
      const path = new URL(file.name + (file.isDirectory() ? '/' : ''), dir);
      if (file.isDirectory()) await scan(path);
      else if (file.isFile() && (file.name.endsWith('.ts') || file.name.endsWith('.mjs'))) {
        const source = await readFile(path, 'utf8');
        // Comments may explain a provider; code and literals may not name one.
        const code = source.replaceAll(/\/\*[\s\S]*?\*\//g, '').replaceAll(/\/\/.*$/gm, '');
        assert.doesNotMatch(code, /['"`](?:acme|globex|initech)['"`]/i, path.pathname);
        // The relay's own protocol routes are not upstream provider paths.
        const nativeOnly = code.replaceAll('/v1/info', '').replaceAll('/v1/relay/account', '').replaceAll('/v1/monovps/leases', '').replaceAll('/v1/monovps/receipts', '').replaceAll('/v1/monovps/emergency/reap', '');
        assert.doesNotMatch(nativeOnly, /droplet|flavor|public_net|\/v2\/|\/v1\/|resource_type|reserved_ip/i, path.pathname);
      }
    }
  }
  await scan(src);
  await scan(new URL('../node/', import.meta.url));
});


test('action classes, not action names, decide what the relay gates', () => {
  // The same classes gate any name a future pack chooses, because the pack must classify
  // every action it declares.
  const renamed = structuredClone(packs.acme);
  renamed.policy.serverAction = [
    { command: 'get_remote_access', class: 'console' },
    { command: 'lish', class: 'console' },
    { command: 'serial', class: 'console' },
    { command: 'rescue', class: 'rescue' },
    { command: 'reset_password', class: 'password' },
    { command: 'change_root_password', class: 'password' },
    { command: 'attach_iso', class: 'iso' },
    { command: 'create_image', class: 'disk' },
    { command: 'poweroff', class: 'power' },
  ];
  for (const name of [
    'get_remote_access',
    'lish',
    'serial',
    'rescue',
    'reset_password',
    'change_root_password',
    'attach_iso',
  ])
    assert.equal(isConsoleAction(renamed, name), true, name);
  assert.equal(isRecoveryAction(renamed, 'create_image'), true);
  for (const name of ['poweroff', 'unknown_action', '', undefined])
    assert.equal(isConsoleAction(renamed, name), false, String(name));
  assert.equal(isConsoleAction(renamed, 'create_image'), false);
});

test('a pack must classify every action from the closed class set', () => {
  const missing = structuredClone(packs.acme);
  missing.policy.serverAction = ['poweroff'];
  assert.throws(() => policyPackSchema.parse(missing));
  const unknown = structuredClone(packs.acme);
  unknown.policy.serverAction = [{ command: 'poweroff', class: 'execute' }];
  assert.throws(() => policyPackSchema.parse(unknown));
  const duplicate = structuredClone(packs.acme);
  duplicate.policy.serverAction = [
    { command: 'poweroff', class: 'power' },
    { command: 'poweroff', class: 'console' },
  ];
  assert.throws(() => policyPackSchema.parse(duplicate));
});

test('a blank bound is unset, not zero', () => {
  const base = {
    ALLOWED_PLANS: '118',
    ALLOWED_REGIONS: 'fsn1',
    REQUIRED_LABEL: 'managed-by=monovps',
  };
  const limits = guardrails({
    ...base,
    LEASE_ONLY: 'false',
    MAX_PERSISTENT: '',
    MAX_LEASED: ' ',
    CREATES_PER_HOUR: '',
    MAX_VOLUMES: '',
    MAX_VOLUME_GB: '  ',
    MAX_HOURLY_MICRO_USD: '',
  });
  // Wrangler and `docker run --env NAME=` hand through an empty string, which must not
  // silently become "zero persistent servers" or "zero volumes".
  assert.equal(limits.maxPersistent, 3);
  assert.equal(limits.maxLeased, 10);
  assert.equal(limits.createsPerHour, 30);
  assert.equal(limits.maxVolumes, 5);
  assert.equal(limits.maxVolumeGb, 500);
  assert.equal(limits.maxHourlyMicros, undefined);
  // A blank MAX_SERVERS is not a legacy alias either.
  assert.equal(guardrails({ ...base, MAX_SERVERS: '' }).maxPersistent, 0);
});

test('MAX_SERVERS is an alias only when both split caps are absent', () => {
  const base = {
    ALLOWED_PLANS: '118',
    ALLOWED_REGIONS: 'fsn1',
    REQUIRED_LABEL: 'managed-by=monovps',
  };
  expectLimits(guardrails({ ...base, MAX_SERVERS: '1' }), 1, 1, 30);
  expectLimits(guardrails({ ...base, MAX_SERVERS: '1', MAX_PERSISTENT: '3' }), 3, 10, 30);
  // An unset persistent cap follows lease-only: 0 by default, 3 once opted out.
  expectLimits(guardrails({ ...base, MAX_SERVERS: '1', MAX_LEASED: '4' }), 0, 4, 30);
  expectLimits(
    guardrails({ ...base, MAX_SERVERS: '1', MAX_LEASED: '4', LEASE_ONLY: 'false' }),
    3,
    4,
    30,
  );
});

function expectLimits(limits, persistent, leased, creates) {
  assert.equal(limits.maxPersistent, persistent);
  assert.equal(limits.maxLeased, leased);
  assert.equal(limits.createsPerHour, creates);
}

test('typed create refusals are declared by the pack, not the interpreter', () => {
  const errors = packs.acme.rules.createErrors;
  assert.ok(Array.isArray(errors) && errors.length > 0);
  assert.deepEqual(
    errors.filter((rule) => rule.values.includes('out_of_stock')).map((rule) => rule.as),
    ['provider_capacity', 'provider_capacity', 'provider_capacity'],
  );
  assert.deepEqual(
    errors.filter((rule) => rule.values.includes('plan_quota_exceeded')).map((rule) => rule.as),
    ['provider_quota', 'provider_quota', 'provider_quota'],
  );
  const invalid = structuredClone(packs.acme);
  invalid.rules.createErrors[0].as = 'provider_other';
  assert.throws(() => policyPackSchema.parse(invalid));
});

test('create ownership rules reject missing and malformed markers', () => {
  const limits = { plans: ['small'], regions: ['region'], requiredLabel: 'team=one', maxPersistent: 1, maxLeased: 1, createsPerHour: 30 };
  const common = { name: 'server-one', image: 1, ssh_keys: [1] };
  const cases = [
    ['acme', { ...common, flavor: 'small', zone: 'region', labels: { team: 'one', 'mcbp-owner': 'm' + 'a'.repeat(62) } }, 'labels'],
    ['globex', { ...common, size: 'small', region: 'region', tags: ['team:one', 'mcbp:' + 'a'.repeat(64)] }, 'tags'],
  ];
  for (const [provider, body, marker] of cases) {
    assert.equal(acceptCreate(packs[provider], body, limits), true);
    assert.equal(acceptCreate(packs[provider], { ...body, [marker]: marker === 'labels' ? { team: 'one', 'mcbp-owner': 'invalid' } : ['team:one', 'mcbp:invalid'] }, limits), false);
  }
});

test('Initech pack mirrors adapter create, pagination, and teardown data', () => {
  const pack = packs.initech;
  assert.equal(pack.endpoint.origin, 'https://api.initech.invalid');
  assert.equal(pack.endpoint.authStyle, 'bearer');
  assert.equal(pack.lease.createRoot, '/server');
  assert.equal(pack.lease.selector, null);
  assert.deepEqual(pack.lease.pagination, {
    kind: 'offset-limit', offsetParam: 'offset', limitParam: 'limit', limit: 100,
  });
  assert.equal(pack.receipt.name, '/hostname');
  assert.equal(pack.rules.imageField, '/storage_devices/storage_device/0/storage');
  assert.equal(pack.teardown.steps.length, 5);
  assert.deepEqual(pack.teardown.steps[3].query, { storages: '0' });
  assert.equal(pack.teardown.steps[4].forEach.ownership.key, 'mcbp-lease');
  assert.equal(pack.teardown.absence.kind, 'marker-list-empty');
});

test('Initech create admission rejects unknown fields, markers, and guardrail escapes', () => {
  const limits = {
    plans: ['STARTER-1xCPU-1GB'], regions: ['uk-lon1'],
    requiredLabel: 'managed-by=monovps', maxPersistent: 1, maxLeased: 1, createsPerHour: 30,
  };
  const base = {
    zone: 'uk-lon1',
    plan: 'STARTER-1xCPU-1GB',
    title: 'mcbp-lease-' + 'a'.repeat(31),
    hostname: 'mcbp-lease-' + 'a'.repeat(31),
    labels: {
      label: [
        { key: 'managed-by', value: 'monovps' },
        { key: 'mcbp-owner', value: 'mcbp-' + 'a'.repeat(64) },
        { key: 'mcbp-lease', value: 'l' + 'a'.repeat(31) },
      ],
    },
    login_user: { ssh_keys: { ssh_key: ['ssh-ed25519 ' + 'A'.repeat(32)] } },
    storage_devices: {
      storage_device: [{ storage: '01000000-0000-4000-8000-000020070100' }],
    },
  };
  assert.equal(acceptCreate(packs.initech, base, limits), true);
  assert.equal(acceptCreate(packs.initech, { ...base, unknown: true }, limits), false);
  const withoutOwner = structuredClone(base);
  withoutOwner.labels.label = withoutOwner.labels.label.filter((label) => label.key !== 'mcbp-owner');
  assert.equal(acceptCreate(packs.initech, withoutOwner, limits), false);
  assert.equal(acceptCreate(packs.initech, base, { ...limits, plans: ['DEV-1xCPU-1GB'] }), false);
  assert.equal(acceptCreate(packs.initech, base, { ...limits, regions: ['de-fra1'] }), false);
  // A declared nested pointer closes the object beneath it: an undeclared child of
  // `login_user`, `networking`, `storage_devices` or `metadata` is refused, not ignored.
  const nested = [
    { ...base, login_user: { ...base.login_user, password: 'x' } },
    { ...base, login_user: { ssh_keys: { ssh_key: ['ssh-ed25519 ' + 'A'.repeat(32)], extra: [] } } },
    { ...base, storage_devices: { ...base.storage_devices, extra: [] } },
    { ...base, storage_devices: { storage_device: [{ storage: '01000000-0000-4000-8000-000020070100', sneaky: 1 }] } },
    { ...base, networking: { interfaces: { interface: [], extra: true } } },
  ];
  for (const body of nested) assert.equal(acceptCreate(packs.initech, body, limits), false);
});

test('teardown recipes reject unknown placeholders and future forEach sources', () => {
  const pack = structuredClone(packs.initech);
  pack.teardown.steps[0].pathTemplate = '/1.3/server/{other}';
  assert.throws(() => policyPackSchema.parse(pack));
  const future = structuredClone(packs.initech);
  future.teardown.steps[0].forEach = {
    fromStep: 0,
    pointer: '/server/storage_devices/storage_device',
    idPointer: '/storage',
    ownership: future.teardown.steps[4].forEach.ownership,
  };
  future.teardown.steps[0].pathTemplate = '/1.3/storage/{item}';
  assert.throws(() => policyPackSchema.parse(future));
});

test('policy hash covers full pack and guardrails with canonical object keys', async () => {
  const pack = packs.acme;
  const limits = { plans: ['one'], regions: ['two'] };
  const hash = await hashPolicy(pack, limits);
  assert.equal(await relayPackHash(pack), await relayPackHash(structuredClone(pack)));
  assert.equal(hash, await hashPolicy(Object.fromEntries(Object.entries(pack).reverse()), { regions: ['two'], plans: ['one'] }));
  const leaves = (value, path = []) => value !== null && typeof value === 'object'
    ? Object.entries(value).flatMap(([key, item]) => leaves(item, [...path, key]))
    : [path];
  for (const path of leaves(pack)) {
    const changed = structuredClone(pack);
    let parent = changed;
    for (const key of path.slice(0, -1)) parent = parent[key];
    const key = path.at(-1);
    const value = parent[key];
    parent[key] = typeof value === 'boolean' ? !value : typeof value === 'number' ? value + 1 : `${value}-changed`;
    assert.notEqual(hash, await hashPolicy(changed, limits), path.join('.'));
  }
  assert.notEqual(hash, await hashPolicy(pack, { ...limits, plans: ['other'] }));
});

test('server identifiers obey the declared native type and format', () => {
  const cases = [
    ['acme', { id: 42 }, '42'],
    ['globex', { id: 42 }, '42'],
    ['initech', { uuid: '00379b3f-ad4d-4b3c-ab0a-4ed9df646cbd' }, '00379b3f-ad4d-4b3c-ab0a-4ed9df646cbd'],
  ];
  for (const [provider, value, expected] of cases) {
    assert.equal(nativeServerId(packs[provider], value), expected);
    const wrong = provider === 'initech' ? { uuid: 42 } : { id: '42' };
    assert.equal(nativeServerId(packs[provider], wrong), null);
    assert.equal(nativeServerId(packs[provider], provider === 'initech' ? { uuid: -1 } : { id: -1 }), null);
  }
});

test('label-list ownership rejects duplicate or malformed keys', () => {
  const rules = packs.acme.rules;
  const prior = rules.marker;
  rules.marker = 'label-list';
  try {
    assert.equal(markerLabels(packs.acme, { labels: { label: [{ key: 'owner', value: 'one' }] } }).owner, 'one');
    assert.equal(markerLabels(packs.acme, { labels: { label: [{ key: 'owner', value: 'one' }, { key: 'owner', value: 'two' }] } }), null);
    assert.equal(markerLabels(packs.acme, { labels: { label: [{ key: 'owner' }] } }), null);
  } finally { rules.marker = prior; }
});

test('resource collections are declared per kind and cover every dependency', () => {
  const missingRowId = structuredClone(packs.globex);
  delete missingRowId.runtime.resources.find((item) => item.kind === 'reserved_ips').rowId;
  assert.throws(() => policyPackSchema.parse(missingRowId));
  const undeclared = structuredClone(packs.acme);
  undeclared.runtime.dependencies.push({ kind: 'unknown', requireMarker: false, matches: [{ strategy: 'field', field: '/server' }] });
  assert.throws(() => policyPackSchema.parse(undeclared));
  const volumes = packs.initech.runtime.resources.find((item) => item.kind === 'volumes');
  assert.equal(volumes.collection, '/storages/storage');
  assert.equal(volumes.response, '/storages/storage');
  assert.equal(volumes.labelPath, '/labels');
  assert.equal(packs.globex.runtime.resources.find((item) => item.kind === 'reserved_ips').rowId, '/ip');
});

test('a create route is compared with the rest of the collection routes', () => {
  const pack = packs.hooli;
  // The pack declares `createPath: '/v1/orders'`; the same route with a trailing slash
  // is the same route, exactly as `serverPath` treats it.
  assert.deepEqual(rule(pack, 'POST', '/v1/orders'), { kind: 'create' });
  assert.deepEqual(rule(pack, 'POST', '/v1/orders/'), { kind: 'create' });
  assert.equal(rule(pack, 'POST', '/v1/servers'), null);
  assert.equal(samePath('/v1/orders/', '/v1/orders'), true);
});

test('the relay marker is truncated to the pack limit and never beyond 63 characters', () => {
  // A 64-hex info key id is the identity every create stamps and every absence statement
  // compares. The default cap is 63 (Hetzner's label-value ceiling), so a pack that says
  // nothing still produces a value Hetzner accepts.
  const identity = 'a'.repeat(64);
  assert.equal(relayMarkerFor(packs.acme, identity), 'a'.repeat(63));
  // A pack for a provider with a smaller native cap truncates further.
  const narrow = structuredClone(packs.acme);
  narrow.rules.relayMarkerValueMax = 40;
  assert.equal(relayMarkerFor(narrow, identity), 'a'.repeat(40));
  // A larger declared limit is still clamped at 63: the marker must be identical on every
  // provider, and no provider benefits from a longer one.
  const wide = structuredClone(packs.acme);
  wide.rules.relayMarkerValueMax = 255;
  assert.equal(relayMarkerFor(wide, identity), 'a'.repeat(63));
  // A malformed limit is a pack bug, not a silent fallback.
  const zero = structuredClone(packs.acme);
  zero.rules.relayMarkerValueMax = 0;
  assert.throws(() => relayMarkerFor(zero, identity), /Invalid relay marker max/);
});
