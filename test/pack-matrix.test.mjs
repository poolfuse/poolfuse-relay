// The control plane's relay pack matrix (generated from its verified provider truth JSON,
// a spec this public repository does not ship) reduced to what the pack schema must express
// for every enabled provider. Each row builds a minimal pack from its capabilities only: marker
// style, pagination, auth header, create shape. A row that the schema cannot express
// fails here instead of surfacing one pack at a time.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import { source } from './synthetic-packs.mjs';

const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));
const {
  outputFiles: [bundle],
} = await build({
  stdin: {
    contents: `export { policyPackSchema } from '../src/packs/schema.ts';`,
    resolveDir: new URL('.', import.meta.url).pathname,
  },
  bundle: true,
  format: 'esm',
  platform: 'node',
  write: false,
  logLevel: 'warning',
});
const { policyPackSchema } = await import(
  `data:text/javascript;base64,${Buffer.from(bundle.contents).toString('base64')}`
);

/**
 * `marker` is the ownership field style (`labels`, `tags`, `label-list` or `name`, where
 * `name` is one string field carrying the lease name). `pagination` is the native list
 * shape. `auth` is a static header; signing and token-exchange families are relay
 * releases of their own and appear here as `blocker`.
 */
const rows = [
  // Enabled providers, from config/runtime/providers.production.json.
  {
    provider: 'hetzner',
    marker: 'labels',
    pagination: 'page-number',
    auth: { header: 'authorization', prefix: 'Bearer ' },
  },
  {
    provider: 'digitalocean',
    marker: 'tags',
    pagination: 'page-number',
    auth: { header: 'authorization', prefix: 'Bearer ' },
  },
  {
    provider: 'linode',
    marker: 'tags',
    pagination: 'page-number',
    auth: { header: 'authorization', prefix: 'Bearer ' },
  },
  {
    provider: 'cherry',
    marker: 'tags',
    pagination: 'offset-limit',
    auth: { header: 'authorization', prefix: 'Bearer ' },
  },
  {
    provider: 'fotbo',
    marker: 'name',
    pagination: 'page-number',
    auth: { header: 'authorization', prefix: 'App-Token ' },
  },
  {
    provider: 'dataforest',
    marker: 'name',
    pagination: 'page-number',
    auth: { header: 'authorization', prefix: 'Bearer ' },
  },
  {
    provider: 'virtua',
    marker: 'name',
    pagination: 'none',
    auth: { header: 'authorization', prefix: 'Bearer ' },
  },
  {
    // CubePath's only durable marker is a single `label` string written at create.
    provider: 'cubepath',
    marker: 'name',
    markerField: '/label',
    pagination: 'offset-limit',
    auth: { header: 'x-api-key', prefix: '' },
  },
  {
    // RareCloud stores the ownership marker in `tags` on the order body and returns it on
    // every service read (capmatrix/rarecloud.openapi.json POST /services `tags`;
    // library/rarecloud/endpoints.md:47,53). The hostname is mutable and not unique.
    provider: 'rarecloud',
    marker: 'tags',
    markerField: '/tags',
    pagination: 'none',
    auth: { header: 'authorization', prefix: 'Bearer ' },
  },
  {
    provider: 'mythic',
    marker: 'name',
    pagination: 'none',
    auth: { header: 'authorization', prefix: 'Bearer ' },
    blocker: 'auth family: OAuth 2.0 client-credentials exchange at a second origin',
  },
  {
    provider: 'lunanode',
    marker: 'name',
    pagination: 'none',
    auth: { header: 'authorization', prefix: 'Bearer ' },
    blocker: 'auth family: SHA512-HMAC signed form POST over an RPC category/action path',
  },
  {
    provider: 'xzone',
    marker: 'name',
    pagination: 'offset-limit',
    auth: { header: 'authorization', prefix: 'Bearer ' },
    blocker: 'auth family: HMAC-SHA256 signing on every write request',
  },
];

const markerFields = {
  labels: '/labels',
  tags: '/tags',
  'label-list': '/labels/label',
  name: '/name',
};

function minimalPack(row) {
  const pack = structuredClone(source.umbrella);
  const field = row.markerField ?? markerFields[row.marker];
  pack.id = row.provider;
  pack.endpoint = {
    // The row's own origin is irrelevant to the schema; one fictional host keeps the
    // public export scan's allowlist short.
    origin: 'https://api.acme.invalid',
    minimumLeaseVersion: '2.0.0',
    authHeader: row.auth.header,
    authPrefix: row.auth.prefix,
    authStyle: 'bearer',
  };
  pack.runtime = {
    ...pack.runtime,
    ownershipStyle: row.marker,
    resources: [{ kind: 'servers', route: '/v1/servers', collection: '/servers', response: '/servers', rowId: '/id', operations: ['list'] }],
    dependencies: [],
  };
  pack.rules = {
    ...pack.rules,
    marker: row.marker,
    markerPath: row.marker === 'name' ? field : field,
    labelListPath: field,
  };
  pack.lease = {
    ...pack.lease,
    marker: row.marker,
    selector: row.marker === 'labels' ? 'label_selector' : row.marker === 'tags' ? 'tag_name' : null,
    selectorDelimiter: row.marker === 'tags' ? ':' : '=',
    pagination:
      row.pagination === 'page-number'
        ? { kind: 'page-number', pageParam: 'page', perPageParam: 'per_page', perPage: 50, totalPagesPointer: null, totalRowsPointer: null, nextPointer: null }
        : row.pagination === 'offset-limit'
          ? { kind: 'offset-limit', offsetParam: 'offset', limitParam: 'limit', limit: 100 }
          : { kind: 'none' },
  };
  pack.teardown = {
    ...pack.teardown,
    ownership: {
      pathTemplate: '/v1/servers/{id}',
      pointer: '/server' + field,
      kind: row.marker,
      ...(row.marker === 'name' ? {} : { key: 'mcbp-lease' }),
    },
  };
  return pack;
}

test('every enabled provider row of the pack matrix is expressible in the pack schema', () => {
  const enabled = [
    'fotbo',
    'digitalocean',
    'hetzner',
    'linode',
    'mythic',
    'lunanode',
    'cherry',
    'dataforest',
    'xzone',
    'virtua',
    'cubepath',
    'rarecloud',
  ];
  assert.deepEqual(rows.map((row) => row.provider).sort(), [...enabled].sort());
  for (const row of rows) {
    const parsed = policyPackSchema.safeParse(minimalPack(row));
    assert.ok(
      parsed.success,
      `${row.provider}: ${parsed.success ? '' : JSON.stringify(parsed.error.issues)}`,
    );
    // A non-auth blocker is a schema gap and must not be recorded as acceptable.
    if (row.blocker !== undefined)
      assert.match(row.blocker, /^auth family: /, `${row.provider} blocker is not an auth family`);
  }
});

test('the name marker rejects a native selector and a volume surface', () => {
  const pack = minimalPack(rows.find((row) => row.provider === 'fotbo'));
  for (const mutate of [
    (value) => {
      value.lease.selector = 'tag';
    },
    (value) => {
      value.runtime.volumes = true;
    },
    (value) => {
      value.rules.marker = 'tags';
    },
  ]) {
    const copy = structuredClone(pack);
    mutate(copy);
    assert.equal(policyPackSchema.safeParse(copy).success, false);
  }
});

test('a static header name and prefix are data, not relay code', () => {
  const pack = minimalPack(rows.find((row) => row.provider === 'fotbo'));
  assert.equal(pack.endpoint.authHeader, 'authorization');
  assert.equal(pack.endpoint.authPrefix, 'App-Token ');
  const custom = minimalPack(rows.find((row) => row.provider === 'cubepath'));
  assert.equal(custom.endpoint.authHeader, 'x-api-key');
  assert.equal(custom.endpoint.authPrefix, '');
});

test('the name marker is a fence, not a label exemption', () => {
  const base = () => structuredClone(source.umbrella);
  const invalid = (mutate, name) => {
    const pack = base();
    mutate(pack);
    const parsed = policyPackSchema.safeParse(pack);
    assert.equal(parsed.success, false, name);
    return parsed.success ? [] : parsed.error.issues.map((issue) => issue.message);
  };
  assert.ok(invalid((pack) => delete pack.rules.ownershipNamePrefix, 'no prefix').some((m) => m.includes('ownership name prefix')));
  assert.ok(invalid((pack) => (pack.rules.ownershipNamePrefix = '^tenant-'), 'prefix misses the lease name').some((m) => m.includes('must match a lease server name')));
  assert.ok(invalid((pack) => delete pack.teardown.ownership, 'no teardown ownership').some((m) => m.includes('teardown ownership')));
  assert.ok(invalid((pack) => (pack.teardown.ownership.kind = 'labels'), 'teardown marker mismatch').some((m) => m.includes('Teardown ownership')));
});

test('pack patterns refuse exponential backtracking', () => {
  for (const shape of ['(a+)+b', '(a*)*', '(?:x+|y+){2,}']) {
    const pack = structuredClone(source.umbrella);
    pack.rules.ownerPattern = shape;
    const parsed = policyPackSchema.safeParse(pack);
    assert.equal(parsed.success, false, shape);
    assert.ok(
      parsed.success ? false : parsed.error.issues.some((issue) => issue.message.includes('backtrack')),
      shape,
    );
  }
  // A bounded repetition inside a bounded group stays legal.
  const bounded = structuredClone(source.umbrella);
  bounded.rules.ownerPattern = 'a+(?:b{0,15})?';
  assert.equal(policyPackSchema.safeParse(bounded).success, true);
});

test('a bare response body is only legal with the array response style', () => {
  const bare = structuredClone(source.umbrella);
  bare.runtime.resources = [{ kind: 'servers', route: '/v1/servers', collection: '', response: '', rowId: '/id', operations: ['list'] }];
  bare.lease.serverCollection = '';
  bare.lease.responseStyle = 'nested';
  assert.equal(policyPackSchema.safeParse(bare).success, false);

  const wrapped = structuredClone(source.umbrella);
  wrapped.lease.responseStyle = 'array';
  assert.equal(policyPackSchema.safeParse(wrapped).success, false);
});

test('an image read may address the document itself', () => {
  const pack = structuredClone(source.umbrella);
  pack.runtime.imageRoot = '';
  assert.equal(policyPackSchema.safeParse(pack).success, true);
});
