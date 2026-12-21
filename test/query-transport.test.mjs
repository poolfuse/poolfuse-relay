import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'node:test';

const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));

/**
 * The query transport and the XML decoder, at the seam the interpreter uses. The pack is
 * an EC2-shaped fixture; the assertions are the request the relay would send.
 */
const {
  outputFiles: [bundle],
} = await build({
  stdin: {
    contents: `
      export { queryOperation, queryRequest, normalizeQueryAnswer, resolveQueryPath } from '../src/query.ts';
      export { walkPages, PageWalkIncomplete } from '../src/pagination.ts';
      export { xmlToJson } from '../src/xml.ts';
      export { readCappedText, maxProviderBody, ProviderBodyTooLarge } from '../src/http.ts';
      export { policyPackSchema } from '../src/packs/schema.ts';
    `,
    resolveDir: new URL('.', import.meta.url).pathname,
    sourcefile: 'query-entry.js',
  },
  bundle: true,
  format: 'esm',
  platform: 'node',
  write: false,
  logLevel: 'warning',
});
const transport = await import(
  `data:text/javascript;base64,${Buffer.from(bundle.text).toString('base64')}`
);

const pack = transport.policyPackSchema.parse({
  id: 'fixture',
  version: '1.0.0',
  licence: 'test fixture',
  endpoint: {
    origin: 'https://ec2.fixture.test',
    minimumLeaseVersion: '2.1.0',
    auth: {
      kind: 'sigv4',
      algorithm: 'AWS4-HMAC-SHA256',
      scope: { region: 'test-1', service: 'ec2' },
      timestamp: { header: 'x-amz-date', format: 'amz' },
      accessKeyId: 'TEST_ACCESS_KEY',
      secretAccessKey: 'TEST_SECRET_KEY',
      sessionToken: null,
      contentSha256Header: false,
      signedHeaders: null,
      canonicalPath: null,
    },
    bodyEncoding: 'form',
    responseEncoding: 'xml',
  },
  policy: { read: ['/servers'], volumeCreate: [], serverAction: [{ command: 'reboot', class: 'power' }], create: ['/ImageId'] },
  runtime: {
    leaseOnly: { noQuery: [], anyQuery: [], sentinelPath: null, keyNameLookup: false, catalogPath: null, imagePattern: null },
    ownershipStyle: 'labels',
    trackPrimaryIps: false,
    volumes: false,
    consoleFields: [],
    checkVolumeRegion: false,
    suppressionFingerprint: null,
    imageRule: 'public-flag',
    imagePath: '/images/',
    imageIdPattern: 'ami-[a-f0-9]{8,17}',
    sentinelRequired: false,
    accountAlias: null,
    accountPath: null,
    metricsPath: null,
    dependencyPattern: '^/(volumes)$',
    resources: [
      { kind: 'servers', route: '/servers', collection: '/servers', response: '/servers', rowId: '/instanceId', operations: ['list', 'read'] },
      { kind: 'volumes', route: '/volumes', collection: '/volumes', response: '/volumes', rowId: '/volumeId', operations: ['list'] },
    ],
    dependencies: [{ kind: 'volumes', requireMarker: false, matches: [{ strategy: 'array', field: '/attachmentSet/item/instanceId' }] }],
  },
  rules: {
    serverPath: '/servers', keyPath: '/keys', volumePath: '/volumes', snapshotPath: '/snapshots/',
    volumeId: 'numeric', actionStyle: 'body', ownerKey: 'mcbp-owner', ownerPattern: '^m[a-f0-9]{62}$',
    planField: '/InstanceType', regionField: null, imageField: '/ImageId', backupsField: '/Backups',
    nameField: '/name', sshKeysField: '/KeyName', sshKeyKind: 'name', marker: 'label-list',
    markerPath: '/tagSet/item', labelListPath: '/tagSet/item', labelKeyField: '/key', labelValueField: '/value',
    createRule: 'none', volumeSizeField: '/Size', networkField: '/NetworkInterface', networkFields: [],
    volumeServerField: '/InstanceId', actionFields: {},
  },
  receipt: { root: '/server', id: '/instanceId', name: '/name', addresses: ['/privateIpAddress'], status: '/instanceState/name' },
  lease: {
    marker: 'label-list', selector: null, selectorDelimiter: '=', serverCollection: '/servers',
    serverIdPattern: 'i-[a-f0-9]{8,17}', serverIdType: 'string', rowIdField: '/instanceId', createRoot: null,
    planField: '/InstanceType', excludedPlanPrefix: null, pagination: { kind: 'none' }, maxPages: 1,
    responseStyle: 'nested',
  },
  teardown: {
    steps: [{ method: 'DELETE', pathTemplate: '/servers/{id}', action: 'TerminateInstances', expectStatus: [200] }],
    absence: { kind: 'status', pathTemplate: '/servers/{id}', expectStatus: 404 },
  },
  queryApi: {
    path: '/',
    common: { Version: '2016-11-15' },
    actionParam: 'Action',
    actions: { create: 'RunInstances', read: 'DescribeInstances', list: 'DescribeInstances', delete: 'TerminateInstances', imageRead: 'DescribeImages' },
    ids: { read: 'InstanceId.1', delete: 'InstanceId.1', imageRead: 'ImageId.1' },
    nameTag: null,
    rows: {
      single: { create: '/RunInstancesResponse/instancesSet/item/0', read: '/DescribeInstancesResponse/reservationSet/item/0/instancesSet/item/0' },
      list: [{ pointer: '/DescribeInstancesResponse/reservationSet/item', rows: '/instancesSet/item' }],
      nameTag: null,
      image: { pointer: '/DescribeImagesResponse/imagesSet/item/0', id: '/imageId', public: '/isPublic' },
    },
    errors: { code: '/Response/Errors/Error/Code', notFound: ['InvalidInstanceID.NotFound'] },
    lists: ['item'],
  },
});

test('a recipe step addresses the image parameter on an image route', () => {
  // An image-targeted step names an action, so no interpreter operation is inferred; the
  // route still decides which parameter carries the id.
  const image = transport.queryRequest(pack, {
    method: 'GET',
    url: new URL('https://ec2.fixture.test/images/ami-0123456789abcdef0'),
    body: undefined,
    explicit: 'DescribeImages',
  });
  const form = new URLSearchParams(image.body);
  assert.equal(form.get('Action'), 'DescribeImages');
  assert.equal(form.get('ImageId.1'), 'ami-0123456789abcdef0');
  assert.equal(form.has('InstanceId.1'), false);

  // A server route keeps the instance parameter for the same explicit-action path.
  const server = transport.queryRequest(pack, {
    method: 'GET',
    url: new URL('https://ec2.fixture.test/servers/i-00000000000000001'),
    body: undefined,
    explicit: 'DescribeInstances',
  });
  const serverForm = new URLSearchParams(server.body);
  assert.equal(serverForm.get('InstanceId.1'), 'i-00000000000000001');
  assert.equal(serverForm.has('ImageId.1'), false);

  // Operations that address no id send none.
  const list = transport.queryRequest(pack, {
    method: 'GET',
    url: new URL('https://ec2.fixture.test/servers'),
    body: undefined,
  });
  assert.equal(new URLSearchParams(list.body).has('InstanceId.1'), false);
  const create = transport.queryRequest(pack, {
    method: 'POST',
    url: new URL('https://ec2.fixture.test/servers'),
    body: { ImageId: 'ami-0123456789abcdef0' },
  });
  const createForm = new URLSearchParams(create.body);
  assert.equal(createForm.get('Action'), 'RunInstances');
  assert.equal(createForm.get('ImageId'), 'ami-0123456789abcdef0');
  assert.equal(createForm.get('Version'), '2016-11-15');
});

test('the XML decoder reads entities, numeric references and a bare ampersand', () => {
  const decoded = transport.xmlToJson(
    '<?xml version="1.0"?><Root><Text>A &amp; B &lt; C &#65; &#x42; D & E "quoted" &apos;</Text>' +
      '<List><item><id>1</id></item></List></Root>',
    ['item'],
  );
  assert.equal(decoded.Root.Text, 'A & B < C A B D & E "quoted" \'');
  // A declared list name is an array even with one entry.
  assert.deepEqual(decoded.Root.List.item, [{ id: '1' }]);

  // A single entry of an undeclared element stays an object.
  assert.deepEqual(transport.xmlToJson('<Root><one><a>1</a></one></Root>'), {
    Root: { one: { a: '1' } },
  });

  // Markup declarations remain refused (no DTD, no entity definitions).
  assert.throws(() => transport.xmlToJson('<!DOCTYPE x [<!ENTITY y "z">]><Root/>'), /declarations/);
});

test('the answer normalizer only injects a name through the declared tag', () => {
  const withName = {
    ...pack,
    queryApi: {
      ...pack.queryApi,
      rows: {
        ...pack.queryApi.rows,
        nameTag: { pointer: '/tagSet/item', key: 'Name', keyField: '/key', valueField: '/value' },
      },
    },
  };
  const normalized = transport.normalizeQueryAnswer(withName.queryApi, 'read', {
    DescribeInstancesResponse: {
      reservationSet: { item: [{ instancesSet: { item: [{ instanceId: 'i-1', tagSet: { item: [{ key: 'Name', value: 'mcbp-lease-a' }] } }] } }] },
    },
  });
  assert.equal(normalized.server.name, 'mcbp-lease-a');
  // A duplicate name is not injected, so the reservation check fails closed.
  const duplicate = transport.normalizeQueryAnswer(withName.queryApi, 'read', {
    DescribeInstancesResponse: {
      reservationSet: { item: [{ instancesSet: { item: [{ instanceId: 'i-1', tagSet: { item: [
        { key: 'Name', value: 'a' },
        { key: 'Name', value: 'b' },
      ] } }] } }] },
    },
  });
  assert.equal(duplicate.server.name, undefined);
});

test('a query path that resolves off-origin is refused, not followed', () => {
  const origin = 'https://ec2.fixture.test';
  // The URL parser strips tab, CR and LF: these all resolve to attacker.example.
  for (const path of ['/\t/attacker.example/rpc', '/\r/attacker.example/rpc', '/\n/attacker.example/rpc', '//attacker.example/rpc']) {
    assert.throws(() => transport.resolveQueryPath(origin, path), /escapes/, JSON.stringify(path));
  }
  assert.equal(transport.resolveQueryPath(origin, '/rpc').href, 'https://ec2.fixture.test/rpc');
});

test('the pack schema refuses a query path carrying whitespace or control characters', () => {
  for (const path of ['/\t/attacker.example/rpc', '/\r/attacker.example/rpc', '/\n/attacker.example/rpc', '/rpc\u0000', '/rpc\u007f']) {
    assert.throws(() => transport.policyPackSchema.parse({ ...pack, queryApi: { ...pack.queryApi, path } }), /Invalid query path/, JSON.stringify(path));
  }
  // A protocol-relative path was already refused before this change.
  assert.throws(() => transport.policyPackSchema.parse({ ...pack, queryApi: { ...pack.queryApi, path: '//attacker.example/rpc' } }), /Invalid query path/);
  assert.doesNotThrow(() => transport.policyPackSchema.parse({ ...pack, queryApi: { ...pack.queryApi, path: '/' } }));
});

test('the pack schema refuses query parameters that carry two meanings in any case', () => {
  // The action, common and id parameters travel in one form. A pack that reuses a native
  // parameter for an id and for a common value (or for the action) would send one value
  // where the interpreter expects two, so the schema refuses it before any request.
  const hostile = (queryApi) =>
    transport.policyPackSchema.parse({ ...pack, queryApi: { ...pack.queryApi, ...queryApi } });

  // `common` colliding (case-insensitively) with each addressed id: read, delete, imageRead.
  for (const commonKey of ['InstanceId.1', 'instanceid.1', 'INSTANCEID.1', 'ImageId.1', 'imageid.1']) {
    assert.throws(
      () => hostile({ common: { Version: '2016-11-15', [commonKey]: 'x' } }),
      /collide/i,
      commonKey,
    );
  }
  // `actionParam` colliding (case-insensitively) with each addressed id.
  for (const actionParam of ['InstanceId.1', 'imageId.1', 'IMAGEID.1']) {
    assert.throws(() => hostile({ actionParam }), /collide/i, actionParam);
  }
  // `actionParam` colliding (case-insensitively) with a `common` key.
  for (const commonKey of ['Action', 'ACTION', 'action']) {
    assert.throws(() => hostile({ common: { [commonKey]: 'x' } }), /collide/i, commonKey);
  }
  // A read and a delete may address the same native parameter: distinct ids need not differ.
  assert.doesNotThrow(() =>
    hostile({ ids: { read: 'InstanceId.1', delete: 'InstanceId.1', imageRead: 'ImageId.1' } }),
  );
});

test('a provider next link to another origin is refused before the next fetch', async () => {
  for (const next of [
    'https://attacker.example/servers?cursor=2',
    '/\t/attacker.example/servers?cursor=2',
    '//attacker.example/servers?cursor=2',
  ]) {
    const pages = {
      ...pack,
      lease: {
        ...pack.lease,
        pagination: { kind: 'cursor-link', nextLinkPointer: '/next', cursorParams: ['cursor'] },
      },
    };
    let calls = 0;
    const fetchPage = async () => {
      calls += 1;
      return { servers: [], next };
    };
    const walk = async () => {
      for await (const page of transport.walkPages(
        pages,
        new URL('https://ec2.fixture.test/servers?cursor=1'),
        '/servers',
        fetchPage,
      ))
        void page;
    };
    await assert.rejects(walk, transport.PageWalkIncomplete, next);
    assert.equal(calls, 1, 'the hijacked link was never fetched');
  }
});

test('caller query parameters are refused, so a smuggled Action can never be appended', () => {
  const target = 'https://ec2.fixture.test/servers';
  const body = { ImageId: 'ami-0123456789abcdef0' };
  for (const search of [
    '?Action=TerminateInstances&InstanceId.1=i-00000000000000001',
    '?action=TerminateInstances',
    '?ACTION=TerminateInstances',
    '?Version=2010-01-01',
    '?Version=2010-01-01&version=2010-01-01',
    '?page=2&per_page=50',
    '?Action=DescribeInstances&Action=TerminateInstances',
  ]) {
    assert.throws(
      () =>
        transport.queryRequest(pack, {
          method: 'GET',
          url: new URL(target + search),
          body: undefined,
        }),
      /Unexpected query parameters/,
      search,
    );
  }

  // A body cannot claim a name the pack owns either, in any case.
  for (const name of ['Action', 'action', 'Version', 'version']) {
    assert.throws(
      () =>
        transport.queryRequest(pack, {
          method: 'POST',
          url: new URL(target),
          body: { ...body, [name]: 'TerminateInstances' },
        }),
      /Reserved query parameter/,
      name,
    );
  }

  // The pack's own values win, exactly once each, in a clean request.
  const create = transport.queryRequest(pack, { method: 'POST', url: new URL(target), body });
  const form = new URLSearchParams(create.body);
  assert.deepEqual(form.getAll('Action'), ['RunInstances']);
  assert.deepEqual(form.getAll('Version'), ['2016-11-15']);
  assert.equal([...form.keys()].filter((key) => key.toLowerCase() === 'action').length, 1);
});

test('a provider answer is read through a size cap, never buffered without bound', async () => {
  const ok = await transport.readCappedText(new Response('hello'));
  assert.equal(ok, 'hello');

  // Exactly at the cap is allowed; one byte over is refused.
  const exact = new Response('x'.repeat(16));
  assert.equal((await transport.readCappedText(exact, 16)).length, 16);
  await assert.rejects(
    () => transport.readCappedText(new Response('x'.repeat(17)), 16),
    transport.ProviderBodyTooLarge,
  );
  assert.ok(transport.maxProviderBody >= 1024 * 1024);
});
