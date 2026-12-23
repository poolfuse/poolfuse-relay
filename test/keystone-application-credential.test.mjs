import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { test } from 'node:test';

const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));

/**
 * The Keystone v3 `application_credential` grant (Relay 2.4.0) and per-service catalog
 * routing, driven through `authorize` with a recorded OpenStack token shape
 * (`./fixtures/keystone-application-credential.json`: four services, three different
 * endpoint origins, and an application-credential token whose `user` is `null`). The
 * fixture's hosts are stand-ins at a documentation domain, exactly like every other auth
 * fixture in this directory.
 *
 * Nothing here talks to a provider: the identity endpoint and every catalog endpoint are
 * fakes asserted on their exact URL.
 */
const {
  outputFiles: [bundle],
} = await build({
  stdin: {
    contents: `
      export { authorize, invalidateToken, isPrivateHost, AccessTokenCache, SecretStore, originPolicy } from '../src/auth.ts';
      export { policyPackSchema } from '../src/packs/schema.ts';
    `,
    resolveDir: new URL('.', import.meta.url).pathname,
    sourcefile: 'keystone-ac-entry.js',
  },
  bundle: true,
  format: 'esm',
  platform: 'node',
  write: false,
  logLevel: 'warning',
});
const auth = await import(
  `data:text/javascript;base64,${Buffer.from(bundle.text).toString('base64')}`
);

const recorded = JSON.parse(
  await readFile(
    new URL('./fixtures/keystone-application-credential.json', import.meta.url),
    'utf8',
  ),
);
const PROJECT = recorded.applicationCredentialToken.token.project.id;
const HOST = 'keystone.openstack.example.test';
const CATALOG_ORIGINS = [
  'https://' + HOST + ':8774',
  'https://' + HOST + ':9292',
  'https://' + HOST + ':9696',
  'https://' + HOST + ':8776',
].join(',');

/** The auth object a catalog-following pack declares (the same shape the control plane emits). */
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
  catalogOrigin: true,
  catalogOrigins: CATALOG_ORIGINS.split(','),
  serviceEndpoints: [
    { type: 'network', prefix: '/networks' },
    { type: 'network', prefix: '/ports' },
    { type: 'network', prefix: '/floatingips' },
    { type: 'network', prefix: '/security-groups' },
    { type: 'image', prefix: '/images' },
    { type: 'volumev3', prefix: '/volumes' },
  ],
};

const applicationCredential = {
  applicationCredentialId: 'ab'.repeat(16),
  applicationCredentialSecret: 'fixture-application-credential-secret-0001',
  projectId: PROJECT,
};

function store(secrets) {
  return new auth.SecretStore({ CLOUD_API_SECRETS: JSON.stringify(secrets) });
}

function dependencies(
  secrets,
  { fetch, tokens, at = 1_700_000_000_000, packHash = 'a'.repeat(64) } = {},
) {
  const now = () => at;
  return {
    secrets: store(secrets),
    tokens: tokens ?? new auth.AccessTokenCache(now),
    origins: auth.originPolicy({
      CLOUD_API_ORIGIN: 'https://' + HOST + ':5000',
      CATALOG_ORIGINS,
    }),
    packHash,
    now,
    fetch: fetch ?? (() => Promise.reject(new Error('unexpected fetch'))),
  };
}

/** The identity endpoint answers the recorded token; every other URL is recorded and 500s. */
function identity(calls, token = recorded.applicationCredentialToken) {
  return async (url, init) => {
    calls.push({ url: String(url), body: String(init?.body ?? '') });
    if (String(url).endsWith('/v3/auth/tokens'))
      return new Response(JSON.stringify(token), {
        status: 201,
        headers: { 'x-subject-token': 'fixture-subject-token' },
      });
    return new Response('unexpected', { status: 500 });
  };
}

const serversRequest = (path = '/servers') => ({
  method: 'GET',
  url: new URL('https://' + HOST + ':5000' + path),
  body: '',
  contentType: null,
});

test('the application credential exchanges with methods: ["application_credential"] and no scope', async () => {
  const calls = [];
  const result = await auth.authorize(
    keystoneAuth,
    serversRequest(),
    dependencies(
      { LEAFCLOUD_KEYSTONE: JSON.stringify(applicationCredential) },
      { fetch: identity(calls) },
    ),
  );
  assert.equal(calls.length, 1);
  assert.equal(calls[0].url, `https://${HOST}:5000/v3/auth/tokens`);
  const body = JSON.parse(calls[0].body);
  assert.deepEqual(body, {
    auth: {
      identity: {
        methods: ['application_credential'],
        application_credential: {
          id: applicationCredential.applicationCredentialId,
          secret: applicationCredential.applicationCredentialSecret,
        },
      },
    },
  });
  // The token travels in the pack's header; every address comes from the catalog.
  assert.deepEqual(result.headers, { 'x-auth-token': 'fixture-subject-token' });
  assert.equal(result.base.href, `https://${HOST}:8774/v2.1`);
});

test('each service route is joined onto its OWN catalog endpoint, never the compute one', async () => {
  const calls = [];
  const deps = dependencies(
    { LEAFCLOUD_KEYSTONE: JSON.stringify(applicationCredential) },
    { fetch: identity(calls) },
  );
  const cases = [
    ['/servers', `https://${HOST}:8774/v2.1`],
    ['/servers/' + '10000000-0000-4000-8000-000000000001', `https://${HOST}:8774/v2.1`],
    ['/flavors/detail', `https://${HOST}:8774/v2.1`],
    ['/networks', `https://${HOST}:9696`],
    ['/ports', `https://${HOST}:9696`],
    ['/ports/' + '10000000-0000-4000-8000-000000000002', `https://${HOST}:9696`],
    ['/floatingips', `https://${HOST}:9696`],
    ['/security-groups', `https://${HOST}:9696`],
    ['/images/' + '10000000-0000-4000-8000-000000000006', `https://${HOST}:9292`],
    ['/volumes', `https://${HOST}:8776/v3/` + PROJECT],
  ];
  for (const [path, expected] of cases) {
    const result = await auth.authorize(keystoneAuth, serversRequest(path + '?limit=100'), deps);
    // `URL#href` serialises an origin-only base with its trailing slash; both spellings are
    // the same address the relay joins a route onto (`withBase` strips it).
    assert.equal(result.base.href.replace(/\/$/, ''), expected, path);
  }
  // One exchange serves every route.
  assert.equal(calls.filter((call) => call.url.endsWith('/v3/auth/tokens')).length, 1);
});

test('a route under no declared service prefix stays on the compute endpoint', async () => {
  // Nova's own core routes (`/os-keypairs`) are not in the service map; they belong to the
  // `serviceType` endpoint the catalog also names, never to Neutron or Glance.
  const result = await auth.authorize(
    keystoneAuth,
    serversRequest('/os-keypairs'),
    dependencies(
      { LEAFCLOUD_KEYSTONE: JSON.stringify(applicationCredential) },
      { fetch: identity([]) },
    ),
  );
  assert.equal(result.base.href, `https://${HOST}:8774/v2.1`);
});

test('a declared service with no single endpoint in the catalog refuses the pack', async () => {
  // The recorded token's `internal`/`admin` endpoints are RFC 1918 addresses and its
  // public ones are the four origins; a catalog that stops naming the network service
  // cannot serve a lease teardown, so the exchange fails closed.
  const withoutNetwork = structuredClone(recorded.applicationCredentialToken);
  withoutNetwork.token.catalog = withoutNetwork.token.catalog.filter(
    (service) => service.type !== 'network',
  );
  await assert.rejects(
    () =>
      auth.authorize(
        keystoneAuth,
        serversRequest('/ports'),
        dependencies(
          { LEAFCLOUD_KEYSTONE: JSON.stringify(applicationCredential) },
          { fetch: identity([], withoutNetwork) },
        ),
      ),
    /authorization failed/,
  );
});

test('the token cache key digests the secret value, never carrying it', async () => {
  const writes = [];
  const tokens = {
    read: () => null,
    write: (key, value, ttl) => writes.push({ key, value, ttl }),
    clear: () => undefined,
  };
  await auth.authorize(
    keystoneAuth,
    serversRequest(),
    dependencies(
      { LEAFCLOUD_KEYSTONE: JSON.stringify(applicationCredential) },
      { fetch: identity([]), tokens },
    ),
  );
  assert.equal(writes.length, 1);
  assert.ok(!writes[0].key.includes(applicationCredential.applicationCredentialSecret));
  assert.ok(!writes[0].key.includes(applicationCredential.applicationCredentialId));
  const digest = [
    ...new Uint8Array(
      await crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode(JSON.stringify(applicationCredential)),
      ),
    ),
  ]
    .map((byte) => byte.toString(16).padStart(2, '0'))
    .join('');
  assert.ok(writes[0].key.includes(digest), 'the key is the SHA-256 digest of the secret');
});

test('a rotated secret in the same slot never reuses the previous token', async () => {
  const cache = new auth.AccessTokenCache(() => 1_700_000_000_000);
  const exchanges = [];
  const fetch = async (url, init) => {
    exchanges.push(JSON.parse(String(init.body)).auth.identity.application_credential.secret);
    return new Response(JSON.stringify(recorded.applicationCredentialToken), {
      status: 201,
      headers: { 'x-subject-token': 'token-' + exchanges.length },
    });
  };
  const rotated = {
    ...applicationCredential,
    // A rotated fixture secret, not the recorded one: low entropy, so a real credential in
    // this file is still reported.
    applicationCredentialSecret: 'rotated-fixture-secret-000000',
  };
  const first = await auth.authorize(
    keystoneAuth,
    serversRequest(),
    dependencies(
      { LEAFCLOUD_KEYSTONE: JSON.stringify(applicationCredential) },
      { fetch, tokens: cache },
    ),
  );
  const again = await auth.authorize(
    keystoneAuth,
    serversRequest(),
    dependencies(
      { LEAFCLOUD_KEYSTONE: JSON.stringify(applicationCredential) },
      { fetch, tokens: cache },
    ),
  );
  const changed = await auth.authorize(
    keystoneAuth,
    serversRequest(),
    dependencies({ LEAFCLOUD_KEYSTONE: JSON.stringify(rotated) }, { fetch, tokens: cache }),
  );
  assert.deepEqual(exchanges, [
    applicationCredential.applicationCredentialSecret,
    rotated.applicationCredentialSecret,
  ]);
  assert.equal(first.headers['x-auth-token'], 'token-1');
  assert.equal(again.headers['x-auth-token'], 'token-1');
  assert.equal(changed.headers['x-auth-token'], 'token-2');
});

test('the password grant keeps its exact body and single-endpoint routing', async () => {
  const calls = [];
  const result = await auth.authorize(
    { ...keystoneAuth, serviceEndpoints: undefined, interface: 'public', region: 'europe-nl' },
    {
      method: 'GET',
      url: new URL('https://' + HOST + ':5000/servers'),
      body: '',
      contentType: null,
    },
    dependencies(
      {
        LEAFCLOUD_KEYSTONE: JSON.stringify({
          username: 'cloud-user',
          password: 'correct-horse-battery',
        }),
      },
      {
        fetch: async (url, init) => {
          calls.push({ url: String(url), body: String(init?.body ?? '') });
          return new Response(JSON.stringify(recorded.applicationCredentialToken), {
            status: 201,
            headers: { 'x-subject-token': 'password-token' },
          });
        },
      },
    ),
  );
  const body = JSON.parse(calls[0].body);
  assert.deepEqual(body.auth.identity.methods, ['password']);
  assert.equal(body.auth.identity.password.user.name, 'cloud-user');
  // No per-service map: the single compute endpoint serves every route.
  assert.equal(result.base.href, `https://${HOST}:8774/v2.1`);
});

test('a secret carrying both grants, or a malformed application credential, fails closed before any request', async () => {
  const calls = [];
  const fetch = identity(calls);
  for (const secret of [
    { ...applicationCredential, username: 'both', password: 'both-grants-secret' },
    {
      applicationCredentialId: 'short',
      applicationCredentialSecret: applicationCredential.applicationCredentialSecret,
    },
    { applicationCredentialId: applicationCredential.applicationCredentialId },
    {
      applicationCredentialId: applicationCredential.applicationCredentialId,
      applicationCredentialSecret: 'x',
    },
    {
      applicationCredentialId: applicationCredential.applicationCredentialId,
      applicationCredentialSecret: 'has\r\nbreak',
    },
  ]) {
    await assert.rejects(
      () =>
        auth.authorize(
          keystoneAuth,
          serversRequest(),
          dependencies({ LEAFCLOUD_KEYSTONE: JSON.stringify(secret) }, { fetch }),
        ),
      /credentials/,
    );
  }
  assert.deepEqual(calls, [], 'no credential leaves the relay');
});

test('a rejected application credential answers provider_auth_failed, never a token', async () => {
  await assert.rejects(
    () =>
      auth.authorize(
        keystoneAuth,
        serversRequest(),
        dependencies(
          { LEAFCLOUD_KEYSTONE: JSON.stringify(applicationCredential) },
          {
            fetch: async () =>
              new Response(JSON.stringify(recorded.rejected.body), {
                status: recorded.rejected.status,
              }),
          },
        ),
      ),
    /authorization failed/,
  );
});

test('a revoked token costs exactly one re-authentication, then the 401 stands', async () => {
  // The relay lets each forwarded request take ONE more exchange after a 401 and never a
  // second (`renewed` in `ask`); this pins the primitive that bound rests on: an
  // invalidated token is re-exchanged exactly once, and a cached token serves every read in
  // between without a new exchange. Two exchanges total, never a loop.
  const cache = new auth.AccessTokenCache(() => 1_700_000_000_000);
  const exchanges = [];
  const fetch = async (url, init) => {
    if (String(url).endsWith('/v3/auth/tokens')) {
      exchanges.push(JSON.parse(String(init.body)).auth.identity.application_credential.id);
      return new Response(JSON.stringify(recorded.applicationCredentialToken), {
        status: 201,
        headers: { 'x-subject-token': 'token-' + exchanges.length },
      });
    }
    return new Response(null, { status: 401 });
  };
  const deps = dependencies(
    { LEAFCLOUD_KEYSTONE: JSON.stringify(applicationCredential) },
    { fetch, tokens: cache },
  );
  // One exchange, then two reads: the second read reuses the token the first one earned.
  const first = await auth.authorize(keystoneAuth, serversRequest('/volumes'), deps);
  const second = await auth.authorize(keystoneAuth, serversRequest('/volumes'), deps);
  assert.equal(exchanges.length, 1, 'one exchange serves the cache');
  assert.equal(first.headers['x-auth-token'], 'token-1');
  assert.equal(second.headers['x-auth-token'], 'token-1');
  assert.equal(second.base?.href, first.base?.href);
  // The 401 path: invalidate once, and the next call exchanges exactly one more token.
  await auth.invalidateToken(keystoneAuth, deps);
  const third = await auth.authorize(keystoneAuth, serversRequest('/volumes'), deps);
  assert.equal(exchanges.length, 2, 'a revoked token costs exactly one more exchange');
  assert.equal(third.headers['x-auth-token'], 'token-2');
});

test('a catalog origin written as v4-mapped IPv6 is refused by the pack schema boundary', async () => {
  // The review's pack: `catalogOrigins: ["https://[::ffff:169.254.169.254]"]`, which the URL
  // parser normalises to `[::ffff:a9fe:a9fe]`. The literal check now refuses it by bytes.
  // Every spelling the parser normalises to, including the dotted one a human would write.
  for (const host of [
    '[::ffff:a9fe:a9fe]',
    '[::ffff:169.254.169.254]',
    '[64:ff9b::a9fe:a9fe]',
    '[64:ff9b::169.254.169.254]',
  ]) {
    assert.equal(auth.isPrivateHost(new URL('https://' + host).hostname), true, host);
    // The deployment pin accepts the literal (it is a well-formed https origin); the check
    // that refuses it is the private-address one inside `catalogEndpoint`.
    const normalised = new URL('https://' + host).origin;
    const origins = auth.originPolicy({
      CLOUD_API_ORIGIN: 'https://' + HOST + ':5000',
      CATALOG_ORIGINS: [CATALOG_ORIGINS, normalised].join(','),
    });
    assert.ok(origins.catalogOrigins.has(normalised), host);
    await assert.rejects(
      () =>
        auth.authorize(
          keystoneAuth,
          serversRequest('/networks'),
          {
            secrets: store({ LEAFCLOUD_KEYSTONE: JSON.stringify(applicationCredential) }),
            tokens: new auth.AccessTokenCache(() => 1_700_000_000_000),
            origins,
            packHash: 'a'.repeat(64),
            now: () => 1_700_000_000_000,
            // The catalog names only the private host, so no service resolves.
            fetch: async () =>
              Response.json(
                {
                  token: {
                    expires_at: new Date(1_700_000_600_000).toISOString(),
                    project: { id: PROJECT },
                    catalog: [
                      {
                        type: 'compute',
                        endpoints: [{ interface: 'public', region: 'europe-nl', url: normalised + '/v2.1' }],
                      },
                      {
                        type: 'network',
                        endpoints: [{ interface: 'public', region: 'europe-nl', url: normalised }],
                      },
                    ],
                  },
                },
                { status: 201, headers: { 'x-subject-token': 'keystone-token' } },
              ),
          },
        ),
      /authorization failed/,
      host,
    );
  }
});
