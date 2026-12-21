import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'node:test';
import { relayPacks as packs } from './packs.mjs';

const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));
const {
  outputFiles: [bundle],
} = await build({
  stdin: {
    contents: `export { policyPackSchema } from './src/packs/schema.ts';
      export { walkPages, PageWalkIncomplete, PageWalkCapped } from './src/pagination.ts';`,
    resolveDir: new URL('..', import.meta.url).pathname,
  },
  bundle: true,
  format: 'esm',
  platform: 'node',
  write: false,
});
const { policyPackSchema, walkPages, PageWalkIncomplete, PageWalkCapped } = await import(
  `data:text/javascript;base64,${Buffer.from(bundle.contents).toString('base64')}`
);

const origin = 'https://api.acme.invalid';

test('path templates reject traversal, query, fragments and encoded separators', () => {
  const templates = [
    '/v1/../servers/{id}',
    '/v1/%2e%2e/servers/{id}',
    '/v1/%2E/servers/{id}',
    '/v1/%2fservers/{id}',
    '/v1/servers/{id}?page=2',
    '/v1/servers/{id}#fragment',
    '/v1/servers/{id}%3f',
    '/v1/servers/{id}%23',
    '/v1//servers/{id}',
    '/v1\\servers\\{id}',
    'v1/servers/{id}',
    '/v1/servers/{other}',
    '/v1/servers/{id} ',
  ];
  for (const template of templates) {
    const pack = structuredClone(packs.acme);
    pack.teardown.steps[0].pathTemplate = template;
    assert.throws(() => policyPackSchema.parse(pack), undefined, template);
  }
  const valid = structuredClone(packs.acme);
  assert.doesNotThrow(() => policyPackSchema.parse(valid));
});

test('cursor links may only change a declared pagination parameter', async () => {
  packs.acme.lease.pagination = {
    kind: 'cursor-link',
    nextLinkPointer: '/links/next',
    cursorParams: ['cursor'],
  };
  const walk = async (initial, next) => {
    const fetches = [];
    try {
      for await (const _ of walkPages(packs.acme, new URL(initial), '/servers', async (url) => {
        fetches.push(url.href);
        return { servers: [{ id: 1 }], links: { next: fetches.length === 1 ? next : null } };
      }));
      return { fetches };
    } catch (error) {
      return { fetches, error };
    }
  };

  const base = `${origin}/v1/servers?cursor=1&page_size=50`;
  const accepted = await walk(base, `${origin}/v1/servers?cursor=2&page_size=50`);
  assert.equal(accepted.error, undefined);
  assert.deepEqual(accepted.fetches, [
    base,
    `${origin}/v1/servers?cursor=2&page_size=50`,
  ]);

  for (const next of [
    'https://attacker.example/v1/servers?cursor=2&page_size=50',
    `${origin}/v1/images?cursor=2&page_size=50`,
    `${origin}/v1/servers?cursor=2&page_size=50&evil=1`,
    `${origin}/v1/servers?cursor=2&page_size=100`,
    `${origin}/v1/servers?cursor=2&page_size=50#fragment`,
  ]) {
    const result = await walk(base, next);
    assert.ok(result.error instanceof PageWalkIncomplete, next);
  }
});

test('cursor-link pagination must declare its variable parameters', () => {
  const pack = structuredClone(packs.acme);
  pack.lease.pagination = { kind: 'cursor-link', nextLinkPointer: '/links/next' };
  assert.throws(() => policyPackSchema.parse(pack));
  assert.equal(typeof PageWalkCapped, 'function');
});
