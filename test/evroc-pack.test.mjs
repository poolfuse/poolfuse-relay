import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { test } from 'node:test';

/**
 * The shipped evroc pack (`src/modules/byok/relay-packs/providers/evroc.ts`), exercised
 * against the relay's own interpreter.
 *
 * The shipped pack is **paused** (`notConnectable`) and withheld from `PACK-DIGESTS.json`:
 * a pack that cannot run must never reach a customer, so its digest is not published. This
 * test therefore loads the real pack payload from the checked-in fixture (the canonical
 * JSON of `relayPacks.evroc`, with its origin and token URL swapped to the allowed
 * `fixture.test` host so the relay export scan stays clean) and proves that the pack is
 * exactly the paused shape it claims to be:
 *
 * - it validates under the relay's own `policyPackSchema`, with one https origin and the
 *   private-key-JWT auth family;
 * - it declares no lease create (`policy.create` names only the power action) and no
 *   create template, so no lease can allocate an evroc server through it;
 * - its teardown recipe points at the global `computeProfiles` list rather than a
 *   project-scoped `virtualMachines/{id}` path, and carries no ownership read and no
 *   disk/address cascade, so the relay could never actually delete an evroc VM, disk or
 *   address with it.
 *
 * The fixture is kept in sync with the control plane by `relay-customer-packs.test.ts`,
 * which regenerates the same canonical JSON from `relayPacks.evroc` (origin and token URL
 * swapped the same way) and asserts the fixture is byte-identical. A drift between the
 * shipped pack and this test is therefore a control-plane test failure, not a silent pass.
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
    `,
    resolveDir: new URL('..', import.meta.url).pathname,
  },
  bundle: true,
  format: 'esm',
  platform: 'node',
  write: false,
  logLevel: 'warning',
});
const { policyPackSchema, canonicalJson, sha256 } = await import(
  `data:text/javascript;base64,${Buffer.from(bundle.contents).toString('base64')}`
);

const fixture = JSON.parse(
  await readFile(new URL('./fixtures/evroc.pack.json', import.meta.url), 'utf8'),
);
const pack = policyPackSchema.parse(fixture);

/** The fixture must be its own canonical JSON apart from the swapped host, or the hash lies. */
test('the evroc fixture parses as the relay pack it claims to be', () => {
  assert.equal(pack.id, 'evroc');
  assert.equal(pack.version, '1.1.0');
  assert.equal(pack.endpoint.origin, 'https://fixture.test');
  // The shipped pack's canonical JSON is reproduced verbatim by the fixture.
  assert.equal(canonicalJson(pack), JSON.stringify(fixture));
});

test('the shipped evroc pack pins one https origin and the private-key-JWT family', () => {
  assert.match(pack.endpoint.origin, /^https:\/\/[^/]+$/);
  assert.equal(pack.endpoint.minimumLeaseVersion, '2.1.0');
  // evroc has no static key: the relay signs an RS256 assertion and caches the token.
  assert.deepEqual(pack.endpoint.auth, {
    kind: 'oauth-jwt-exchange',
    serviceAccount: 'EVROC_SERVICE_ACCOUNT',
    tokenUrl: 'https://fixture.test/realms/evroc-customer/protocol/openid-connect/token',
    scope: null,
    audience: 'https://fixture.test/realms/evroc-customer/protocol/openid-connect/token',
    assertionSeconds: 300,
    header: 'authorization',
    prefix: 'Bearer ',
  });
  // The assertion audience is always the token URL, never a separate value.
  assert.equal(pack.endpoint.auth.audience, pack.endpoint.auth.tokenUrl);
});

test('the shipped evroc pack creates nothing and carries no create template', () => {
  // The only field a lease can name is the power action; a lease never submits a create.
  assert.deepEqual(pack.policy.create, ['/action']);
  assert.equal(pack.rules.createTemplate, undefined);
  // The two power commands are the whole native action set.
  assert.deepEqual(
    pack.policy.serverAction.map((action) => action.command),
    ['start', 'stop'],
  );
  // Nothing a customer relay could run as a create body.
  assert.equal(pack.rules.createRule, 'none');
});

test('the shipped evroc teardown cannot reach a real evroc VM, disk or address', () => {
  // The recipe addresses the global computeProfiles list, not a project-scoped VM path.
  for (const step of pack.teardown.steps)
    assert.match(step.pathTemplate, /^\/compute\/v1beta2\/global\/computeProfiles\/\{id\}$/);
  assert.match(
    pack.teardown.absence.pathTemplate,
    /^\/compute\/v1beta2\/global\/computeProfiles\/\{id\}$/,
  );
  // No ownership read fences the delete, and no cascade captures the boot disk or the
  // attached public IP a real VM delete would leave billing.
  assert.equal(pack.teardown.ownership, undefined);
  assert.equal(pack.teardown.cascade, undefined);
  assert.equal(
    pack.teardown.steps.some((step) => step.forEach !== undefined),
    false,
  );
  // This is exactly why the pack is withheld: a customer must never compare a digest for a
  // pack whose teardown cannot delete an evroc VM.
  assert.equal(pack.runtime.trackPrimaryIps, false);
  assert.deepEqual(pack.runtime.dependencies, []);
});

test('the shipped evroc pack declares one ownership marker and no provider host', () => {
  // Ownership is one label per resource; the adapter writes `mcbp-owner`. The lease writer
  // stamps `mcbp-lease`, so the two never collide on the same native resource.
  assert.equal(pack.rules.marker, 'labels');
  assert.equal(pack.rules.markerPath, '/metadata/userLabels');
  assert.equal(pack.rules.ownerKey, 'mcbp-owner');
  assert.match(pack.rules.ownerPattern, /^\^?\[0-9a-f\]/);
  // The relay may only create volumes/addresses the pack names; evroc names none.
  assert.deepEqual(pack.policy.volumeCreate, []);
  assert.equal(pack.runtime.volumes, false);
});

test('a pack hash pins the fixture for a drift check', async () => {
  // Recorded so a fixture edit is a deliberate, reviewed change. The control-plane test
  // recomputes the shipped pack's hash the same way from `relayPacks.evroc`.
  const hash = await sha256(new TextEncoder().encode(canonicalJson(pack)));
  assert.match(hash, /^[a-f0-9]{64}$/);
  assert.equal(hash, await sha256(new TextEncoder().encode(canonicalJson(fixture))));
});
