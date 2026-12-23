import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { test } from 'node:test';

/**
 * F3: the token-exchange host is pinned like every other exchange.
 *
 * `authorize` sent a Keystone credential to `tokenOrigin` after checking only the
 * deployment's origin allowlist, so a pin that named a private literal would receive the
 * credential. Every exchange family now goes through `pinned()`, which checks the literal
 * with `isPrivateHost` as well; this file proves the Keystone identity host is one of them.
 */
const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));

const {
  outputFiles: [bundle],
} = await build({
  stdin: {
    contents: `export { authorize, AccessTokenCache, SecretStore, originPolicy } from '../src/auth.ts';`,
    resolveDir: new URL('.', import.meta.url).pathname,
    sourcefile: 'token-exchange-entry.js',
  },
  bundle: true,
  format: 'esm',
  platform: 'node',
  write: false,
  logLevel: 'warning',
});
const { authorize, AccessTokenCache, SecretStore, originPolicy } = await import(
  `data:text/javascript;base64,${Buffer.from(bundle.text).toString('base64')}`
);

const recorded = JSON.parse(
  await readFile(
    new URL('./fixtures/keystone-application-credential.json', import.meta.url),
    'utf8',
  ),
);
const HOST = 'keystone.openstack.example.test';
const PROJECT = recorded.applicationCredentialToken.token.project.id;
const CATALOG_ORIGINS = [
  'https://' + HOST + ':8774',
  'https://' + HOST + ':9292',
  'https://' + HOST + ':9696',
  'https://' + HOST + ':8776',
].join(',');

const applicationCredential = {
  applicationCredentialId: 'ab'.repeat(16),
  applicationCredentialSecret: 'fixture-application-credential-secret-0001',
  projectId: PROJECT,
};

const serversRequest = (path = '/servers') => ({
  method: 'GET',
  url: new URL('https://' + HOST + ':5000' + path),
  body: '',
  contentType: null,
});

/** The recorded token, answered by a fake identity endpoint. */
const identity = (calls) => async (url, init) => {
  calls.push(String(url));
  return new Response(JSON.stringify(recorded.applicationCredentialToken), {
    status: 201,
    headers: { 'x-subject-token': 'fixture-subject-token' },
  });
};

const store = (secrets) => new SecretStore({ CLOUD_API_SECRETS: JSON.stringify(secrets) });

const keystoneAuth = {
  kind: 'keystone-v3',
  secret: 'LEAFCLOUD_KEYSTONE',
  tokenPath: '/v3/auth/tokens',
  subjectTokenHeader: 'x-subject-token',
  header: 'x-auth-token',
  prefix: '',
  expiresAt: '/token/expires_at',
  serviceType: 'compute',
  interface: 'public',
  region: 'europe-nl',
  catalogOrigin: false,
};

test('the identity host is pinned like every other exchange, so a private tokenOrigin never gets the credential', async () => {
  // A deployment can pin a host, but a pin never overrides the literal check: an
  // allowlisted private address (here the link-local metadata address) must not receive
  // the application credential. The same helper guards the other exchange families.
  const calls = [];
  const privateOrigin = 'https://169.254.169.254:5000';
  const origins = originPolicy({
    CLOUD_API_ORIGIN: 'https://' + HOST + ':5000',
    TOKEN_ORIGIN: privateOrigin,
    CATALOG_ORIGINS,
  });
  // The pin itself accepts the host; it is the private-address check that refuses it.
  assert.ok(origins.tokenOrigins.has(privateOrigin));
  await assert.rejects(
    () =>
      authorize(
        { ...keystoneAuth, tokenOrigin: privateOrigin },
        serversRequest(),
        {
          secrets: store({ LEAFCLOUD_KEYSTONE: JSON.stringify(applicationCredential) }),
          tokens: new AccessTokenCache(() => 1_700_000_000_000),
          origins,
          packHash: 'a'.repeat(64),
          now: () => 1_700_000_000_000,
          fetch: identity(calls),
        },
      ),
    /credentials/,
  );
  assert.deepEqual(calls, [], 'nothing leaves the relay for a private identity host');
});

