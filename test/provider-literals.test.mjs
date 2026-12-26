import assert from 'node:assert/strict';
import { readdir, readFile } from 'node:fs/promises';
import { test } from 'node:test';

/**
 * §8 test 9. The relay ships no provider knowledge: no quoted provider name and no
 * native field or route outside a test fixture. This test is self-contained so the
 * published relay repository can run it.
 */
test('the relay source carries no provider literals or native routes', async () => {
  const root = new URL('..', import.meta.url);
  async function scan(dir) {
    for (const entry of await readdir(dir, { withFileTypes: true })) {
      const path = new URL(entry.name + (entry.isDirectory() ? '/' : ''), dir);
      if (entry.isDirectory()) {
        await scan(path);
        continue;
      }
      if (!entry.isFile() || (!entry.name.endsWith('.ts') && !entry.name.endsWith('.mjs')))
        continue;
      const source = await readFile(path, 'utf8');
      const code = source
        .replaceAll(/\/\*[\s\S]*?\*\//g, '')
        .replaceAll(/\/\/.*$/gm, '');
      assert.doesNotMatch(
        code,
        /['"`](?:acme|globex|initech)['"`]/i,
        path.pathname,
      );
      const nativeOnly = code
        .replaceAll('/v1/info', '')
        .replaceAll('/v1/relay/account', '')
        .replaceAll('/v1/monovps/leases', '')
        .replaceAll('/v1/monovps/receipts', '')
        .replaceAll('/v1/monovps/emergency/reap', '');
      assert.doesNotMatch(
        nativeOnly,
        /droplet|flavor|public_net|\/v2\/|\/v1\/|resource_type|reserved_ip/i,
        path.pathname,
      );
    }
  }
  await scan(new URL('../src/', import.meta.url));
  await scan(new URL('../node/', import.meta.url));
});
