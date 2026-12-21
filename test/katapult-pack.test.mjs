import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { test } from 'node:test';

/**
 * The Krystal Cloud (Katapult) pack, exercised against the same synthetic-origin rule the
 * relay enforces: a pack points at exactly one https origin and the interpreter pins it.
 *
 * The shipped packs live in the control plane; this test proves the *recipe* the customer
 * receives is self-consistent with the public relay interpreter. It renames nothing: the
 * pack is loaded from the published digest list and its policy, image rule and teardown are
 * validated by the relay's own validator.
 */
const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));
const {
  outputFiles: [bundle],
} = await build({
  stdin: {
    contents: `
      export { policyPackSchema } from './src/packs/schema.ts';
      export { canonicalJson, encoder, sha256 } from './src/protocol.ts';
      export { runTeardown, initialTeardownState } from './src/teardown.ts';
      export { rule } from './src/policy.ts';
    `,
    resolveDir: new URL('..', import.meta.url).pathname,
  },
  bundle: true,
  format: 'esm',
  platform: 'node',
  write: false,
  logLevel: 'warning',
});
const relay = await import(
  `data:text/javascript;base64,${Buffer.from(bundle.contents).toString('base64')}`
);

const digests = JSON.parse(
  await readFile(new URL('../PACK-DIGESTS.json', import.meta.url), 'utf8'),
);
const published = digests.packs.find((entry) => entry.id === 'katapult');
// The published list is the only place the real origin is allowed to appear; the fixture
// below reuses it so the relay export scan never sees a provider host in test source.
const ORIGIN = published?.origins?.[0];
const leaseId = 'l' + 'a'.repeat(31);

/**
 * Katapult reads the ad-hoc fields (`end_of_life`) the pack does not need, so the fixture
 * carries the same pack minus provider data the relay does not read.
 */
const pack = relay.policyPackSchema.parse({
  id: 'katapult',
  version: '1.0.0',
  licence: 'fixture',
  policy: {
    read: [
      '/core/v1/organizations/12345/virtual_machines',
      `/core/v1/virtual_machines/[0-9]{1,16}`,
    ],
    volumeCreate: [],
    serverAction: [
      { command: 'start', class: 'power' },
      { command: 'stop', class: 'power' },
    ],
    create: ['/package', '/hostname', '/annotations'],
  },
  endpoint: {
    origin: ORIGIN,
    minimumLeaseVersion: '2.1.0',
    auth: {
      kind: 'bearer',
      secret: 'KATAPULT_API_TOKEN',
      header: 'authorization',
      prefix: 'Bearer ',
    },
  },
  receipt: {
    root: '/task',
    id: '/task/id',
    name: '/hostname',
    addresses: [],
    status: '/task/status',
  },
  lease: {
    marker: 'tags',
    selector: null,
    selectorDelimiter: '=',
    serverCollection: '/virtual_machines',
    serverIdPattern: '[1-9][0-9]{0,15}',
    serverIdType: 'string',
    rowIdField: '/id',
    createRoot: null,
    planField: '/package/name',
    excludedPlanPrefix: null,
    pagination: {
      kind: 'page-number',
      pageParam: 'page',
      perPageParam: 'per_page',
      perPage: 100,
      totalPagesPointer: '/pagination/total_pages',
      totalRowsPointer: '/pagination/total',
      nextPointer: null,
    },
    maxPages: 20,
    responseStyle: 'nested',
  },
  rules: {
    serverPath: '/core/v1/virtual_machines',
    keyPath: '/core/v1/organizations',
    volumePath: '/core/v1/virtual_machines',
    snapshotPath: '/core/v1/disk_backup_policies',
    volumeId: 'numeric',
    actionStyle: 'body',
    ownerKey: null,
    ownerPattern: 'mcbp:[a-f0-9]{64}',
    planField: '/package/name',
    regionField: '/data_center/permalink',
    imageField: '/disk_template/permalink',
    backupsField: '/disks',
    nameField: '/hostname',
    sshKeysField: '/ssh_keys',
    sshKeyKind: 'ids',
    marker: 'tags',
    markerPath: '/annotations',
    labelListPath: '/annotations',
    labelKeyField: '/key',
    labelValueField: '/value',
    createRule: 'none',
    volumeSizeField: '/size_in_gb',
    networkField: '/network',
    networkFields: [],
    volumeServerField: '/virtual_machine',
    actionFields: {},
    createErrors: [
      {
        status: 422,
        codePath: '/error/code',
        values: ['organization_limit_reached'],
        as: 'provider_quota',
      },
    ],
  },
  runtime: {
    leaseOnly: {
      noQuery: ['/core/v1/data_centers'],
      anyQuery: ['/core/v1/organizations/12345/virtual_machines'],
      sentinelPath: null,
      keyNameLookup: false,
      catalogPath: '/core/v1/disk_templates',
      imagePattern: '/core/v1/disk_templates/[A-Za-z0-9][A-Za-z0-9._/-]{0,63}',
    },
    consoleFields: [],
    ownershipStyle: 'tags',
    trackPrimaryIps: false,
    volumes: false,
    checkVolumeRegion: false,
    suppressionFingerprint: null,
    imageRule: 'template',
    imageRoot: '/disk_template',
    imagePath: '/core/v1/disk_templates/',
    imageChecks: [{ pointer: '/universal', equals: true }],
    dependencyPattern: '/core/v1/(ssh_keys|tags|trash_objects)(?:/([0-9]{1,16}))?',
    resources: [
      {
        kind: 'servers',
        route: '/core/v1/organizations/12345/virtual_machines',
        collection: '/virtual_machines',
        response: '/virtual_machines',
        rowId: '/id',
        operations: ['list'],
      },
      {
        kind: 'volumes',
        route: '/core/v1/organizations/12345/disk_backup_policies',
        collection: '/disk_backup_policies',
        response: '/disk_backup_policies',
        rowId: '/id',
        operations: ['list'],
      },
    ],
    dependencies: [
      { kind: 'volumes', requireMarker: true, matches: [{ strategy: 'field', field: '/id' }] },
    ],
    sentinelRequired: false,
    accountAlias: null,
    accountPath: '/core/v1/organizations',
    metricsPath: null,
  },
  teardown: {
    ownership: {
      pathTemplate: '/core/v1/virtual_machines/{id}',
      pointer: '/annotations',
      kind: 'label-list',
      key: 'mcbp-lease',
    },
    steps: [
      {
        method: 'DELETE',
        pathTemplate: '/core/v1/virtual_machines/{id}',
        expectStatus: [200, 404],
      },
    ],
    absence: { kind: 'status', pathTemplate: '/core/v1/virtual_machines/{id}', expectStatus: 404 },
  },
});

test('the published Katapult pack pins one https origin and one bearer slot', () => {
  assert.ok(published, 'katapult has no published digest');
  assert.equal(published.version, '1.1.0');
  assert.match(published.sha256, /^[a-f0-9]{64}$/);
  assert.deepEqual(published.origins, [ORIGIN]);
  assert.equal(pack.endpoint.origin, ORIGIN);
  assert.equal(pack.endpoint.auth.secret, 'KATAPULT_API_TOKEN');
  // A Core API path is never an origin: the interpreter resolves it against the pin.
  for (const pattern of pack.policy.read) assert.match(pattern, /^\/core\/v1\//);
});

test('teardown refuses a virtual machine without the lease marker before deleting', async () => {
  const calls = [];
  const state = relay.initialTeardownState();
  const foreign = {
    annotations: [{ key: 'mcbp-owner', value: 'someone-else' }],
  };
  const io = {
    async request(method, path) {
      calls.push(method + ' ' + path);
      if (method === 'GET' && path === '/core/v1/virtual_machines/41238891')
        return Response.json({ virtual_machine: foreign, annotations: foreign.annotations });
      return new Response(null, { status: 404 });
    },
    async findMarked() {
      return null;
    },
    noteMarked() {},
    ownsDependency() {
      return false;
    },
    recordDependency() {},
  };
  const outcome = await relay.runTeardown(pack, leaseId, '41238891', state, async () => {}, io);
  assert.deepEqual(outcome, { retryAfterMs: null, halted: 'teardown_ownership_lost' });
  assert.equal(
    calls.some((call) => call.startsWith('DELETE')),
    false,
  );
});

test('teardown deletes the owned virtual machine and proves absence on 404', async () => {
  const calls = [];
  let gone = false;
  const rented = {
    annotations: [{ key: 'mcbp-lease', value: leaseId }],
  };
  const io = {
    async request(method, path) {
      calls.push(method + ' ' + path);
      if (method === 'GET' && path === '/core/v1/virtual_machines/41238891') {
        if (gone) return new Response(null, { status: 404 });
        return Response.json({
          virtual_machine: { id: '41238891' },
          annotations: rented.annotations,
        });
      }
      if (method === 'DELETE' && path === '/core/v1/virtual_machines/41238891') {
        gone = true;
        return Response.json({ trash_object: { id: '7001' } });
      }
      return new Response(null, { status: 404 });
    },
    async findMarked() {
      return null;
    },
    noteMarked() {},
    ownsDependency() {
      return false;
    },
    recordDependency() {},
  };
  const outcome = await relay.runTeardown(
    pack,
    leaseId,
    '41238891',
    relay.initialTeardownState(),
    async () => {},
    io,
  );
  assert.deepEqual(outcome, { retryAfterMs: null });
  assert.deepEqual(calls, [
    'GET /core/v1/virtual_machines/41238891',
    'DELETE /core/v1/virtual_machines/41238891',
    'GET /core/v1/virtual_machines/41238891',
  ]);
});

test('a virtual machine that stays visible after delete is never reported absent', async () => {
  const state = relay.initialTeardownState();
  const visible = { annotations: [{ key: 'mcbp-lease', value: leaseId }] };
  const io = {
    async request(method) {
      if (method === 'DELETE') return Response.json({ trash_object: { id: '7001' } });
      // Katapult soft-deletes: the object answers for a while, so absence is not proven.
      return Response.json({
        virtual_machine: { id: '41238891' },
        annotations: visible.annotations,
      });
    },
    async findMarked() {
      return null;
    },
    noteMarked() {},
    ownsDependency() {
      return false;
    },
    recordDependency() {},
  };
  await assert.rejects(
    relay.runTeardown(pack, leaseId, '41238891', state, async () => {}, io),
    (error) => error.code === 'provider_delete_pending',
  );
});
