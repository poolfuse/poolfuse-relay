import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'node:test';

const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));
const { outputFiles: [bundle] } = await build({
  entryPoints: [new URL('../src/pointer.ts', import.meta.url).pathname],
  bundle: true, format: 'esm', platform: 'node', write: false,
});
const { pointer } = await import(`data:text/javascript;base64,${Buffer.from(bundle.contents).toString('base64')}`);

test('resolves escaped tokens and array indices without inherited properties', () => {
  const input = { 'a/b': { '~key': [{ value: 7 }] } };
  assert.equal(pointer(input, '/a~1b/~0key/0/value'), 7);
  assert.equal(pointer(input, ''), input);
  for (const path of ['/a~2b', 'a/b', '/a~1b/~0key/00', '/constructor', '/__proto__'])
    assert.equal(pointer(input, path), undefined);
});
