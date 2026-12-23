// Catalog-base addressing: a pack that follows an OpenStack service catalog addresses its
// routes at the endpoint the token names, and the relay joins the route onto that base. The
// three base shapes a live catalog really publishes (Nova's `/v2.1`, Cinder's
// `/v3/<project>`, and a bare origin) are joined here through the relay's own `withBase`.
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'node:test';

const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));

const {
  outputFiles: [bundle],
} = await build({
  stdin: {
    contents: `export { withBase, VERSION_SEGMENT, PROJECT_SEGMENT } from '../src/relay.ts';`,
    resolveDir: new URL('.', import.meta.url).pathname,
  },
  bundle: true,
  format: 'esm',
  platform: 'node',
  write: false,
  external: ['cloudflare:workers'],
  logLevel: 'warning',
});
const { withBase } = await import(
  `data:text/javascript;base64,${Buffer.from(bundle.text).toString('base64')}`
);

const HOST = 'https://catalog.example.test:8776';
const PROJECT =
  '6'.repeat(8) +
  '-' +
  '6'.repeat(4) +
  '-' +
  '6'.repeat(4) +
  '-' +
  '6'.repeat(4) +
  '-' +
  '6'.repeat(12);
const VOLUMES = '/v3/' + PROJECT + '/volumes';
const joined = (base, target, search = '') =>
  withBase(new URL(base), new URL(target + search, 'https://relay.example.test')).href;

test('a Nova base (/v2.1) takes a route that repeats no version unchanged', () => {
  assert.equal(
    joined('https://catalog.example.test:8774/v2.1', '/servers'),
    'https://catalog.example.test:8774/v2.1/servers',
  );
  // A route that carries the version itself is not prefixed a second time.
  assert.equal(
    joined('https://catalog.example.test:8774/v2.1', '/v2.1/servers'),
    'https://catalog.example.test:8774/v2.1/servers',
  );
  assert.equal(
    joined('https://catalog.example.test:8774/v2.1/', '/v2.1/servers'),
    'https://catalog.example.test:8774/v2.1/servers',
  );
});

test('a Cinder base (/v3/<project>) never double-prefixes a project route', () => {
  assert.equal(joined(HOST + '/v3/' + PROJECT, VOLUMES), HOST + VOLUMES);
  assert.notEqual(joined(HOST + '/v3/' + PROJECT, VOLUMES), HOST + '/v3/' + PROJECT + VOLUMES);
  assert.equal(joined(HOST + '/v3/' + PROJECT, VOLUMES + '/1'), HOST + VOLUMES + '/1');
  // The project id belongs to the base, and the query survives the join.
  assert.equal(
    joined(HOST + '/v3/' + PROJECT, VOLUMES, '?limit=100'),
    HOST + VOLUMES + '?limit=100',
  );
  // A route under no version (a catalog-relative read) keeps the whole base.
  assert.equal(
    joined(HOST + '/v3/' + PROJECT, '/extensions'),
    HOST + '/v3/' + PROJECT + '/extensions',
  );
});

test('a bare host keeps only the route, whichever version it opens with', () => {
  assert.equal(
    joined('https://catalog.example.test:9696', '/v1/servers'),
    'https://catalog.example.test:9696/v1/servers',
  );
  assert.equal(
    joined('https://catalog.example.test:9696', VOLUMES),
    'https://catalog.example.test:9696' + VOLUMES,
  );
  assert.equal(
    joined('https://catalog.example.test', '/servers'),
    'https://catalog.example.test/servers',
  );
});

test('a base the route does not repeat keeps its own prefix and version', () => {
  // Nova's version is repeated only by a route that opens with the same version.
  assert.equal(
    joined('https://catalog.example.test:8774/v2.1', '/v3/servers'),
    'https://catalog.example.test:8774/v2.1/v3/servers',
  );
  // A deployment's own sub-path is addressing, never the version segment.
  assert.equal(
    joined('https://catalog.example.test/identity/v2.1', '/servers'),
    'https://catalog.example.test/identity/v2.1/servers',
  );
});
