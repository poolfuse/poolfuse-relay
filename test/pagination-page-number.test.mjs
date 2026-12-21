import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'node:test';

/**
 * `page-number` paging without a continuation pointer. A walk that is handed only native
 * page and row totals (`/pages`, `/results`, `/total_count`) — or no total at all — must
 * advance while a total still owes rows, close on the last page, and fail closed: never loop
 * on an empty page, never pass the page budget, and never treat a non-count total as one.
 *
 * Every fixture is synthetic: the host is the allow-listed `api.acme.invalid` origin, and
 * the walker under test is the real `oss/byok-relay/src/pagination.ts`.
 */
const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));
const {
  outputFiles: [bundle],
} = await build({
  stdin: {
    contents: `export { walkPages, PageWalkIncomplete, PageWalkCapped } from './src/pagination.ts';`,
    resolveDir: new URL('..', import.meta.url).pathname,
  },
  bundle: true,
  format: 'esm',
  platform: 'node',
  write: false,
  logLevel: 'warning',
});
const { walkPages, PageWalkIncomplete, PageWalkCapped } = await import(
  `data:text/javascript;base64,${Buffer.from(bundle.contents).toString('base64')}`
);

const initial = 'https://api.acme.invalid/v1/servers?page=1';

function numbered({
  nextPointer = null,
  totalPagesPointer = null,
  totalRowsPointer = null,
  perPage = 2,
  maxPages = 5,
} = {}) {
  return {
    lease: {
      pagination: {
        kind: 'page-number',
        pageParam: 'page',
        perPageParam: 'per_page',
        perPage,
        totalPagesPointer,
        totalRowsPointer,
        nextPointer,
      },
      maxPages,
    },
  };
}

async function walk(pack, pages, pointer = '/servers') {
  const fetched = [];
  const collected = [];
  let data;
  try {
    for await (data of walkPages(pack, new URL(initial), pointer, async (url) => {
      fetched.push(url.searchParams.get('page'));
      const index = fetched.length - 1;
      const entry = pages[index];
      if (entry === undefined) throw new Error('unexpected page fetch: ' + url.search);
      return typeof entry === 'function' ? entry(url) : entry;
    }))
      collected.push(data);
    return { fetched, pages: collected, error: null };
  } catch (error) {
    return { fetched, pages: collected, error };
  }
}

const ids = (result) =>
  result.pages.flatMap((page) => (page.servers ?? []).map((row) => row.id));

test('a native page and row total advance the walk and complete', async () => {
  const result = await walk(
    numbered({ totalPagesPointer: '/pages', totalRowsPointer: '/results' }),
    [
      { data: [{ id: 1 }, { id: 2 }], pages: 2, results: 2 },
      { data: [{ id: 3 }, { id: 4 }], pages: 2, results: 2 },
    ],
    '/data',
  );
  assert.equal(result.error, null);
  assert.deepEqual(result.fetched, ['1', '2']);
  assert.deepEqual(result.pages.flatMap((page) => page.data.map((row) => row.id)), [1, 2, 3, 4]);
});

test('a native row total alone advances until every advertised row is read', async () => {
  const result = await walk(numbered({ totalRowsPointer: '/total_count' }), [
    { servers: [{ id: 1 }, { id: 2 }], total_count: 3 },
    { servers: [{ id: 3 }], total_count: 3 },
  ]);
  assert.equal(result.error, null);
  assert.deepEqual(result.fetched, ['1', '2']);
  assert.deepEqual(ids(result), [1, 2, 3]);
});

test('a total reached on the first page closes the walk', async () => {
  const byRows = await walk(numbered({ totalRowsPointer: '/total_count' }), [
    { servers: [{ id: 1 }, { id: 2 }], total_count: 2 },
  ]);
  assert.equal(byRows.error, null);
  assert.deepEqual(byRows.fetched, ['1']);

  for (const pages of [1, 0, '1']) {
    const byPages = await walk(numbered({ totalPagesPointer: '/pages' }), [
      { servers: [{ id: 1 }], pages },
    ]);
    assert.equal(byPages.error, null, `pages: ${String(pages)}`);
    assert.deepEqual(byPages.fetched, ['1']);
  }
});

test('with no total and no continuation, a full page asks for the next one', async () => {
  const result = await walk(numbered({ perPage: 2 }), [
    { servers: [{ id: 1 }, { id: 2 }] },
    { servers: [{ id: 3 }] },
  ]);
  assert.equal(result.error, null);
  assert.deepEqual(result.fetched, ['1', '2']);
  assert.deepEqual(ids(result), [1, 2, 3]);

  for (const rows of [[{ id: 1 }], []]) {
    const single = await walk(numbered({ perPage: 2 }), [{ servers: rows }]);
    assert.equal(single.error, null);
    assert.deepEqual(single.fetched, ['1']);
  }
});

test('a bare collection full page is advanced, and an empty last page closes it', async () => {
  const result = await walk(numbered({ perPage: 2 }), [[{ id: 1 }, { id: 2 }], []], '');
  assert.equal(result.error, null);
  assert.deepEqual(result.fetched, ['1', '2']);
  assert.deepEqual(result.pages.flatMap((page) => page.map((row) => row.id)), [1, 2]);
});

test('an empty page that still owes a page fails closed', async () => {
  const byTotal = await walk(numbered({ totalRowsPointer: '/total_count' }), [
    { servers: [{ id: 1 }, { id: 2 }], total_count: 3 },
    { servers: [], total_count: 3 },
  ]);
  assert.ok(byTotal.error instanceof PageWalkIncomplete, 'rows owed, none delivered');

  const omitted = await walk(numbered({ totalRowsPointer: '/total_count' }), [
    { servers: [{ id: 1 }, { id: 2 }], total_count: 3 },
    { total_count: 3 },
  ]);
  assert.ok(omitted.error instanceof PageWalkIncomplete, 'an omitted collection owes rows');

  const bare = await walk(
    numbered({ totalRowsPointer: '/total_count' }),
    [{ servers: '', total_count: 1 }],
    '',
  );
  assert.ok(bare.error instanceof PageWalkIncomplete, 'a bare collection must be an array');
});

test('a total that is not a safe non-negative count fails closed', async () => {
  for (const pages of ['2abc', '1e3', ' 2', '', -1, 1.5, 2 ** 60, true]) {
    const result = await walk(numbered({ totalPagesPointer: '/pages' }), [
      { servers: [{ id: 1 }], pages },
    ]);
    assert.ok(result.error instanceof PageWalkIncomplete, `pages: ${JSON.stringify(pages)}`);
    assert.deepEqual(result.fetched, ['1']);
  }
  for (const total of ['3abc', '', -1, 0.5, 2 ** 60]) {
    const result = await walk(numbered({ totalRowsPointer: '/total_count' }), [
      { servers: [{ id: 1 }], total_count: total },
    ]);
    assert.ok(result.error instanceof PageWalkIncomplete, `total: ${JSON.stringify(total)}`);
  }
});

test('a walk still owing a page at the budget is capped, not complete', async () => {
  const byTotal = await walk(numbered({ totalRowsPointer: '/total_count', maxPages: 2 }), [
    { servers: [{ id: 1 }, { id: 2 }], total_count: 5 },
    { servers: [{ id: 3 }, { id: 4 }], total_count: 5 },
  ]);
  assert.ok(byTotal.error instanceof PageWalkCapped);
  assert.deepEqual(byTotal.fetched, ['1', '2']);

  const byPageSize = await walk(numbered({ perPage: 2, maxPages: 2 }), [
    { servers: [{ id: 1 }, { id: 2 }] },
    { servers: [{ id: 3 }, { id: 4 }] },
  ]);
  assert.ok(byPageSize.error instanceof PageWalkCapped);

  const byPages = await walk(numbered({ totalPagesPointer: '/pages', maxPages: 1 }), [
    { servers: [{ id: 1 }], pages: 2 },
  ]);
  assert.ok(byPages.error instanceof PageWalkCapped);
  assert.deepEqual(byPages.fetched, ['1']);
});

test('an explicit null continuation ends a promised-pointer walk', async () => {
  const result = await walk(
    numbered({ nextPointer: '/next', totalRowsPointer: '/total_count' }),
    [
      { servers: [{ id: 1 }], total_count: 2, next: 2 },
      { servers: [{ id: 2 }], total_count: 2, next: null },
    ],
  );
  assert.equal(result.error, null);
  assert.deepEqual(result.fetched, ['1', '2']);
  assert.deepEqual(ids(result), [1, 2]);
});

test('a single page with no total and no continuation is complete', async () => {
  const result = await walk(
    numbered({ totalPagesPointer: '/pages', totalRowsPointer: '/total_count' }),
    [{ servers: [{ id: 1 }], pages: 1, total_count: 1 }],
  );
  assert.equal(result.error, null);
  assert.deepEqual(result.fetched, ['1']);
});
