import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { test } from 'node:test';

const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));
const scratch = await mkdtemp(join(tmpdir(), 'relay-release-'));

// This file ships as the exported repository's `test/release.test.mjs`, where
// the relay sources sit next to it; in this repository it lives under
// scripts/relay-release and must resolve oss/byok-relay. Pick whichever layout
// is on disk instead of hardcoding one of them.
const relaySource = [
  new URL('../../oss/byok-relay/', import.meta.url),
  new URL('../', import.meta.url),
].find((candidate) => existsSync(join(fileURLToPath(candidate), 'src/policy.ts')));
if (!relaySource) throw new Error('cannot locate the relay sources next to this test');

// The exported checkout ships TypeScript sources; bundle them the way the Node
// runtime's build does, then exercise the same pure policy and protocol code.
const {
  outputFiles: [bundle],
} = await build({
  stdin: {
    contents: `
      export { guardrails } from './src/policy.ts';
      export { requestMessage } from './src/protocol.ts';
    `,
    resolveDir: fileURLToPath(relaySource),
  },
  bundle: true,
  format: 'esm',
  platform: 'node',
  write: false,
});
const path = join(scratch, 'release-fixture.mjs');
await writeFile(path, bundle.text);
const { guardrails, requestMessage } = await import(pathToFileURL(path).href);

test.after(async () => {
  await rm(scratch, { recursive: true, force: true });
});

test('binds the method, target, body digest and relay identity into the signature', async () => {
  const body = new TextEncoder().encode('{"name":"relay-fixture"}');
  const url = new URL('/v1/servers?page=2', 'https://api.acme.invalid');
  const message = await requestMessage('POST', url, body, '1000', 'nonce', 'relay', 'key');
  assert.deepEqual(JSON.parse(new TextDecoder().decode(message)), [
    'monovps-relay-request-v1',
    'POST',
    '/v1/servers',
    'page=2',
    createHash('sha256').update(body).digest('hex'),
    '1000',
    'nonce',
    'relay',
    'key',
  ]);
});

test('applies placement, split count, volume and price guardrails', () => {
  const config = {
    ALLOWED_PLANS: '118',
    ALLOWED_REGIONS: 'fsn1',
    REQUIRED_LABEL: 'managed-by=monovps',
    MAX_SERVERS: '1',
  };
  assert.deepEqual(guardrails(config), {
    plans: ['118'],
    regions: ['fsn1'],
    requiredLabel: 'managed-by=monovps',
    maxPersistent: 1,
    maxLeased: 1,
    createsPerHour: 30,
    maxVolumes: 5,
    maxVolumeGb: 500,
    // Lease-only is the default; only the exact string false opts out.
    leaseOnly: true,
  });
  assert.throws(
    () => guardrails({ ...config, MAX_PERSISTENT: '101' }),
    /Invalid guardrails/,
  );
  assert.deepEqual(
    guardrails({ ...config, MAX_PERSISTENT: '3', MAX_LEASED: '10', CREATES_PER_HOUR: '30' }),
    {
      plans: ['118'],
      regions: ['fsn1'],
      requiredLabel: 'managed-by=monovps',
      maxPersistent: 3,
      maxLeased: 10,
      createsPerHour: 30,
      maxVolumes: 5,
      maxVolumeGb: 500,
      leaseOnly: true,
    },
  );
  assert.deepEqual(
    guardrails({
      ...config,
      LEASE_ONLY: 'false',
      MAX_VOLUMES: '2',
      MAX_VOLUME_GB: '40',
      MAX_HOURLY_MICRO_USD: '12000',
      ALLOW_CONSOLE: 'true',
    }),
    {
      plans: ['118'],
      regions: ['fsn1'],
      requiredLabel: 'managed-by=monovps',
      maxPersistent: 1,
      maxLeased: 1,
      createsPerHour: 30,
      maxVolumes: 2,
      maxVolumeGb: 40,
      maxHourlyMicros: 12_000,
      allowConsole: true,
    },
  );
  for (const invalid of [
    { MAX_VOLUMES: '101' },
    { MAX_VOLUMES: '-1' },
    { MAX_VOLUME_GB: '0' },
    { MAX_VOLUME_GB: '65537' },
    { MAX_HOURLY_MICRO_USD: '0' },
    { MAX_HOURLY_MICRO_USD: '1.5' },
    { MAX_HOURLY_MICRO_USD: '100000001' },
  ])
    assert.throws(() => guardrails({ ...config, ...invalid }), /Invalid guardrails/, JSON.stringify(invalid));
});
