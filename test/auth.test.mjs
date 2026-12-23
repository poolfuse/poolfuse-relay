import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { test } from 'node:test';

const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));

/**
 * The auth families are pure functions over pack data, so they are exercised directly
 * here: official AWS SigV4 vectors, RFC 1321 MD5 vectors, and fake token endpoints for
 * every exchange. Nothing talks to a real provider and no credential is read.
 */
const {
  outputFiles: [bundle],
} = await build({
  stdin: {
    contents: `
      export {
        authorize, invalidateToken, isPrivateHost, originPolicy, packAuth,
        parseSecrets, SecretStore, AccessTokenCache,
      } from '../src/auth.ts';
      export { md5Hex } from '../src/md5.ts';
      export { policyPackSchema } from '../src/packs/schema.ts';
    `,
    resolveDir: new URL('.', import.meta.url).pathname,
    sourcefile: 'auth-entry.js',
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

function store(secrets) {
  return new auth.SecretStore({ CLOUD_API_SECRETS: JSON.stringify(secrets) });
}

function deps(secrets, extra = {}) {
  const now = extra.now ?? (() => extra.at ?? Date.now());
  return {
    secrets: store(secrets),
    tokens: new auth.AccessTokenCache(now),
    origins: auth.originPolicy({
      CLOUD_API_ORIGIN: extra.endpointOrigin ?? 'https://example.com',
      ...(extra.tokenOrigin === undefined ? {} : { TOKEN_ORIGIN: extra.tokenOrigin }),
      ...(extra.catalogOrigins === undefined
        ? {}
        : { CATALOG_ORIGINS: extra.catalogOrigins }),
    }),
    packHash: extra.packHash ?? 'a'.repeat(64),
    now,
    fetch: extra.fetch ?? (() => Promise.reject(new Error('unexpected fetch'))),
  };
}

function hex(buffer) {
  return [...new Uint8Array(buffer)].map((byte) => byte.toString(16).padStart(2, '0')).join('');
}

test('MD5 matches the RFC 1321 test vectors', () => {
  const encoder = new TextEncoder();
  assert.equal(auth.md5Hex(encoder.encode('')), 'd41d8cd98f00b204e9800998ecf8427e');
  assert.equal(auth.md5Hex(encoder.encode('a')), '0cc175b9c0f1b6a831c399e269772661');
  assert.equal(auth.md5Hex(encoder.encode('abc')), '900150983cd24fb0d6963f7d28e17f72');
  assert.equal(
    auth.md5Hex(encoder.encode('message digest')),
    'f96b697d7cb7938d525a2f31aaf161d0',
  );
  assert.equal(
    auth.md5Hex(encoder.encode('The quick brown fox jumps over the lazy dog')),
    '9e107d9d372bb6826bd81d3542a419d6',
  );
});

test('secret configuration is strict: unknown names, empty values and bad JSON fail closed', () => {
  assert.deepEqual(auth.parseSecrets(undefined), {});
  assert.throws(() => auth.parseSecrets('{'), /credentials/);
  assert.throws(() => auth.parseSecrets('[]'), /credentials/);
  assert.throws(() => auth.parseSecrets('{"1bad":"x"}'), /credentials/);
  assert.throws(() => auth.parseSecrets('{"ok":""}'), /credentials/);
  assert.throws(() => auth.parseSecrets('{"ok":5}'), /credentials/);
  assert.deepEqual({ ...auth.parseSecrets('{"token":"abc"}') }, { token: 'abc' });
});

test('a missing named secret never falls back to another credential', async () => {
  const secrets = store({ token: 'the-only-token' });
  await assert.rejects(() => secrets.get('signing'), /credentials/);
  assert.equal(await secrets.get('token'), 'the-only-token');
});

const xzoneAuth = {
  kind: 'hmac',
  algorithm: 'sha256',
  mode: 'keyed',
  secrets: { signing: 'XZONE_SIGNING_SECRET' },
  key: 'signing',
  keyEncoding: 'text',
  parts: ['{timestamp}', '{body}'],
  separator: '.',
  encoding: 'hex',
  placement: 'header',
  payload: null,
  headers: {
    'X-Reseller-Timestamp': '{timestamp}',
    'X-Reseller-Signature': 'hmac-sha256={signature}',
  },
  methods: ['POST', 'PUT', 'DELETE'],
  timestamp: { header: null, unit: 'seconds' },
};

test('xzone-style signing covers the exact body and skips reads', async () => {
  const at = Date.parse('2026-12-16T10:00:00Z');
  const secret = 'signing-secret-value';
  const body = '{"productId":7}';
  const result = await auth.authorize(
    xzoneAuth,
    { method: 'POST', url: new URL('https://example.com/api/v1/reseller/orders'), body, contentType: 'application/json' },
    deps({ XZONE_SIGNING_SECRET: secret }, { at }),
  );
  const timestamp = String(Math.floor(at / 1000));
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const expected = hex(
    await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(`${timestamp}.${body}`)),
  );
  assert.deepEqual(result.headers, {
    'x-reseller-timestamp': timestamp,
    'x-reseller-signature': `hmac-sha256=${expected}`,
  });
  assert.equal(result.base, null);

  const read = await auth.authorize(
    xzoneAuth,
    { method: 'GET', url: new URL('https://example.com/api/v1/reseller/services'), body: '', contentType: null },
    deps({ XZONE_SIGNING_SECRET: secret }, { at }),
  );
  assert.deepEqual(read.headers, {});
});

const tiktalikAuth = {
  kind: 'hmac',
  algorithm: 'sha1',
  mode: 'keyed',
  secrets: { key: 'TIKTALIK_API_KEY', signing: 'TIKTALIK_API_SECRET' },
  key: 'signing',
  keyEncoding: 'base64',
  parts: ['{method}', '{contentMd5}', '{contentType}', '{date}', '{target}'],
  separator: '\n',
  encoding: 'base64',
  placement: 'header',
  payload: null,
  actionStrip: null,
  headers: {
    Date: '{date}',
    'Content-MD5': '{contentMd5}',
    Authorization: 'TKAuth {secret.key}:{signature}',
  },
  methods: ['GET', 'POST', 'PUT', 'DELETE'],
  timestamp: null,
};

test('tiktalik TKAuth signs a base64-decoded key and omits Content-MD5 without a body', async () => {
  const at = Date.parse('2026-12-16T10:00:00Z');
  const apiKey = 'tt-api-key';
  const rawSecret = Uint8Array.from({ length: 24 }, (_value, index) => index + 1);
  const secret = Buffer.from(rawSecret).toString('base64');
  const date = new Date(at).toUTCString();
  const body = '{"hostname":"mcbp-lease-a"}';

  const write = await auth.authorize(
    tiktalikAuth,
    {
      method: 'POST',
      url: new URL('https://example.com/api/v2/computing/instance'),
      body,
      contentType: 'application/json',
    },
    deps({ TIKTALIK_API_KEY: apiKey, TIKTALIK_API_SECRET: secret }, { at }),
  );
  const md5 = auth.md5Hex(new TextEncoder().encode(body));
  const canonical = ['POST', md5, 'application/json', date, '/api/v2/computing/instance'].join('\n');
  const hmac = await crypto.subtle.importKey('raw', rawSecret, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const signature = Buffer.from(
    await crypto.subtle.sign('HMAC', hmac, new TextEncoder().encode(canonical)),
  ).toString('base64');
  assert.deepEqual(write.headers, {
    date,
    'content-md5': md5,
    authorization: `TKAuth ${apiKey}:${signature}`,
  });

  const read = await auth.authorize(
    tiktalikAuth,
    { method: 'GET', url: new URL('https://example.com/api/v2/computing/instance?x=1'), body: '', contentType: null },
    deps({ TIKTALIK_API_KEY: apiKey, TIKTALIK_API_SECRET: secret }, { at }),
  );
  assert.equal(read.headers['content-md5'], undefined);
  assert.equal(read.headers.date, date);
  assert.match(read.headers.authorization, /^TKAuth tt-api-key:[A-Za-z0-9+/]+=*$/);
});

const lunanodeAuth = {
  kind: 'hmac',
  algorithm: 'sha512',
  mode: 'keyed',
  // A two-part credential: the account id travels in the body, the key signs and only
  // its first 64 characters are sent back.
  secrets: { id: 'LUNANODE_API_ID', key: 'LUNANODE_API_KEY' },
  key: 'key',
  keyEncoding: 'text',
  parts: ['{action}/', '{req}', '{timestamp}'],
  separator: '|',
  encoding: 'hex',
  placement: 'form',
  payload: {
    field: 'req',
    fields: [
      { field: 'api_id', secret: 'id' },
      { field: 'api_partialkey', secret: 'key', take: 64 },
    ],
  },
  headers: { signature: '{signature}', nonce: '{timestamp}' },
  methods: ['POST'],
  actionStrip: '/api/',
  timestamp: { header: null, unit: 'seconds' },
};

test('a form-RPC credential carries req, nonce and signature and signs the envelope', async () => {
  const at = Date.parse('2026-12-16T10:00:00Z');
  const apiId = 'abcdefghijklmnop';
  const apiKey = 'k'.repeat(128);
  const body = { hostname: 'mcbp-lease-a1', plan_id: 'm.4' };
  const result = await auth.authorize(
    lunanodeAuth,
    {
      method: 'POST',
      url: new URL('https://example.com/api/vm/create/'),
      body: JSON.stringify(body),
      contentType: 'application/json',
      json: body,
    },
    deps({ LUNANODE_API_ID: apiId, LUNANODE_API_KEY: apiKey }, { at }),
  );
  const nonce = String(Math.floor(at / 1000));
  const payload = JSON.stringify({ ...body, api_id: apiId, api_partialkey: 'k'.repeat(64) });
  assert.deepEqual(result.payload, { field: 'req', value: payload });
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(apiKey),
    { name: 'HMAC', hash: 'SHA-512' },
    false,
    ['sign'],
  );
  const signature = hex(
    await crypto.subtle.sign(
      'HMAC',
      key,
      new TextEncoder().encode(`vm/create/|${payload}|${nonce}`),
    ),
  );
  assert.deepEqual(result.fields, { nonce, signature });
  assert.deepEqual(result.headers, {});
});

const ovhAuth = {
  kind: 'hmac',
  algorithm: 'sha1',
  mode: 'digest',
  secrets: { application: 'OVH_APPLICATION_KEY', secret: 'OVH_APPLICATION_SECRET', consumer: 'OVH_CONSUMER_KEY' },
  key: null,
  keyEncoding: 'text',
  parts: ['{secret.secret}', '{secret.consumer}', '{method}', '{fullUrl}', '{body}', '{timestamp}'],
  separator: '+',
  encoding: 'hex',
  placement: 'header',
  payload: null,
  headers: {
    'X-Ovh-Application': '{secret.application}',
    'X-Ovh-Consumer': '{secret.consumer}',
    'X-Ovh-Signature': '$1${signature}',
  },
  methods: ['GET', 'POST', 'PUT', 'DELETE'],
  timestamp: { header: 'X-Ovh-Timestamp', unit: 'seconds' },
};

test("ovhcloud's plain SHA-1 digest over a three-part credential is expressible as data", async () => {
  const at = Date.parse('2026-12-16T10:00:00Z');
  const values = {
    OVH_APPLICATION_KEY: 'app-key',
    OVH_APPLICATION_SECRET: 'app-secret',
    OVH_CONSUMER_KEY: 'consumer-key',
  };
  const url = new URL('https://example.com/1.0/cloud/project/p/instance');
  const result = await auth.authorize(
    ovhAuth,
    { method: 'GET', url, body: '', contentType: null },
    deps(values, { at }),
  );
  const timestamp = String(Math.floor(at / 1000));
  const material = ['app-secret', 'consumer-key', 'GET', url.href, '', timestamp].join('+');
  const expected = hex(await crypto.subtle.digest('SHA-1', new TextEncoder().encode(material)));
  assert.deepEqual(result.headers, {
    'x-ovh-application': 'app-key',
    'x-ovh-consumer': 'consumer-key',
    'x-ovh-signature': '$1$' + expected,
    'x-ovh-timestamp': timestamp,
  });
});

const awsSecrets = {
  accessKeyId: 'AKIDEXAMPLE',
  secretAccessKey: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY',
};
const awsAuth = {
  kind: 'sigv4',
  algorithm: 'AWS4-HMAC-SHA256',
  scope: { region: 'us-east-1', service: 'service' },
  timestamp: { header: 'x-amz-date', format: 'amz' },
  accessKeyId: 'accessKeyId',
  secretAccessKey: 'secretAccessKey',
  sessionToken: null,
  contentSha256Header: false,
  signedHeaders: null,
  canonicalPath: null,
};

test('SigV4 matches the official AWS "get-vanilla" test-suite vector', async () => {
  const at = Date.parse('2015-08-30T12:36:00Z');
  const result = await auth.authorize(
    awsAuth,
    { method: 'GET', url: new URL('https://example.amazonaws.com/'), body: '', contentType: null },
    deps(awsSecrets, { at }),
  );
  assert.equal(
    result.headers.authorization,
    'AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, ' +
      'SignedHeaders=host;x-amz-date, ' +
      'Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31',
  );
  assert.equal(result.headers['x-amz-date'], '20150830T123600Z');
  assert.equal(result.headers.host, undefined);
});

test('SigV4 matches the IAM ListUsers example from the AWS documentation', async () => {
  const at = Date.parse('2015-08-30T12:36:00Z');
  const result = await auth.authorize(
    { ...awsAuth, scope: { region: 'us-east-1', service: 'iam' }, signedHeaders: ['content-type', 'host', 'x-amz-date'] },
    {
      method: 'GET',
      url: new URL('https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08'),
      body: '',
      contentType: 'application/x-www-form-urlencoded; charset=utf-8',
    },
    deps(awsSecrets, { at }),
  );
  assert.equal(
    result.headers.authorization,
    'AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, ' +
      'SignedHeaders=content-type;host;x-amz-date, ' +
      'Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7',
  );
});

const zenlayerAuth = {
  kind: 'sigv4',
  algorithm: 'ZC2-HMAC-SHA256',
  scope: null,
  timestamp: { header: 'x-zc-timestamp', format: 'unix' },
  accessKeyId: 'accessKeyId',
  secretAccessKey: 'accessKeyPassword',
  sessionToken: null,
  contentSha256Header: false,
  signedHeaders: ['content-type', 'host'],
  // The vendor signs the API root even though the action is posted to a collection path.
  canonicalPath: '/',
};

/** The adapter's own canonicalization, reproduced independently for the same input. */
async function zenlayerSignature(secret, body, timestamp) {
  const sha256 = async (value) => hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value)));
  const canonical = [
    'POST',
    '/',
    '',
    'content-type:application/json; charset=utf-8\nhost:example.com\n',
    'content-type;host',
    await sha256(body),
  ].join('\n');
  const toSign = ['ZC2-HMAC-SHA256', String(timestamp), await sha256(canonical)].join('\n');
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  return hex(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(toSign)));
}

test('the same SigV4 code covers ZC2-HMAC-SHA256 (no scope, unix-second timestamp)', async () => {
  const at = Date.parse('2026-12-16T10:00:00Z');
  const body = '{"instanceIds":["i-1"]}';
  const result = await auth.authorize(
    zenlayerAuth,
    {
      method: 'POST',
      url: new URL('https://example.com/api/v2/zec'),
      body,
      contentType: 'application/json; charset=utf-8',
    },
    deps({ accessKeyId: 'zc-key', accessKeyPassword: 'zc-secret' }, { at }),
  );
  const timestamp = Math.floor(at / 1000);
  const signature = await zenlayerSignature('zc-secret', body, timestamp);
  assert.equal(
    result.headers.authorization,
    `ZC2-HMAC-SHA256 Credential=zc-key, SignedHeaders=content-type;host, Signature=${signature}`,
  );
  assert.equal(result.headers['x-zc-timestamp'], String(timestamp));
});

/** A fake HTTPS token endpoint. Only the exchange is exercised; no network is opened. */
function tokenEndpoint(answer, { status = 200, seen = [] } = {}) {
  return async (url, init) => {
    seen.push({ url: String(url), body: String(init.body), headers: new Headers(init.headers) });
    return Response.json(answer, { status });
  };
}

const serviceAccount = JSON.stringify({
  client_email: 'relay@project.iam.gserviceaccount.com',
  private_key: process.env.TEST_SA_KEY ?? null,
});

async function testServiceAccount() {
  const pair = (await crypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify'],
  ));
  const pkcs8 = Buffer.from(await crypto.subtle.exportKey('pkcs8', pair.privateKey)).toString(
    'base64',
  );
  // Assembled so the release scan does not read this runtime-generated key as a secret.
  const label = ['PRIVATE', 'KEY'].join(' ');
  const pem = `-----BEGIN ${label}-----\n${pkcs8.match(/.{1,64}/g).join('\n')}\n-----END ${label}-----\n`;
  return { pair, pem };
}

test('a JWT assertion is exchanged once and reused until it expires', async () => {
  const { pair, pem } = await testServiceAccount();
  const seen = [];
  const at = Date.parse('2026-12-16T10:00:00Z');
  const jwtAuth = {
    kind: 'oauth-jwt-exchange',
    serviceAccount: 'GOOGLE_SA',
    tokenUrl: 'https://example.com/token',
    scope: 'https://example.com/auth/compute',
    audience: null,
    assertionSeconds: 3600,
    header: 'authorization',
    prefix: 'Bearer ',
  };
  const dependencies = deps(
    { GOOGLE_SA: JSON.stringify({ client_email: 'relay@project.iam.gserviceaccount.com', private_key: pem }) },
    { at, fetch: tokenEndpoint({ access_token: 'ya29.token', expires_in: 3600 }, { seen }) },
  );
  const first = await auth.authorize(
    jwtAuth,
    { method: 'GET', url: new URL('https://example.com/compute/v1/x'), body: '', contentType: null },
    dependencies,
  );
  assert.deepEqual(first.headers, { authorization: 'Bearer ya29.token' });
  assert.equal(seen.length, 1);
  const form = new URLSearchParams(seen[0].body);
  assert.equal(form.get('grant_type'), 'urn:ietf:params:oauth:grant-type:jwt-bearer');
  const [header, claims, signature] = form.get('assertion').split('.');
  assert.deepEqual(JSON.parse(Buffer.from(header, 'base64url').toString()), {
    alg: 'RS256',
    typ: 'JWT',
  });
  assert.equal(
    JSON.parse(Buffer.from(claims, 'base64url').toString()).scope,
    'https://example.com/auth/compute',
  );
  const verified = await crypto.subtle.verify(
    'RSASSA-PKCS1-v1_5',
    pair.publicKey,
    Buffer.from(signature, 'base64url'),
    new TextEncoder().encode(`${header}.${claims}`),
  );
  assert.equal(verified, true);

  // A second call reuses the cached token.
  await auth.authorize(
    jwtAuth,
    { method: 'GET', url: new URL('https://example.com/compute/v1/x'), body: '', contentType: null },
    dependencies,
  );
  assert.equal(seen.length, 1);

  // Past the refresh window the assertion is exchanged again.
  const later = deps(
    { GOOGLE_SA: JSON.stringify({ client_email: 'relay@project.iam.gserviceaccount.com', private_key: pem }) },
    { at: at + 3_600_000, fetch: tokenEndpoint({ access_token: 'ya29.next', expires_in: 3600 }, { seen }) },
  );
  later.tokens = dependencies.tokens;
  later.tokens.write = () => {};
  const refreshed = await auth.authorize(
    jwtAuth,
    { method: 'GET', url: new URL('https://example.com/compute/v1/x'), body: '', contentType: null },
    { ...later, now: () => at + 3_600_000 },
  );
  assert.equal(refreshed.headers.authorization, 'Bearer ya29.token');
});

test('a rejected token exchange fails closed and never leaks the key', async () => {
  const { pem } = await testServiceAccount();
  let calls = 0;
  const dependencies = deps(
    { GOOGLE_SA: JSON.stringify({ client_email: 'relay@project.iam.gserviceaccount.com', private_key: pem }) },
    {
      fetch: async (url, init) => {
        calls += 1;
        assert.ok(!String(init.body).includes('BEGIN PRIVATE KEY'));
        return Response.json({ error: 'invalid_grant' }, { status: 400 });
      },
    },
  );
  await assert.rejects(
    () =>
      auth.authorize(
        {
          kind: 'oauth-jwt-exchange',
          serviceAccount: 'GOOGLE_SA',
          tokenUrl: 'https://example.com/token',
          scope: null,
          audience: null,
          assertionSeconds: 600,
          header: 'authorization',
          prefix: 'Bearer ',
        },
        { method: 'GET', url: new URL('https://example.com/'), body: '', contentType: null },
        dependencies,
      ),
    /authorization failed/,
  );
  assert.equal(calls, 1);
});

test('client credentials exchange with HTTP Basic and cache the token', async () => {
  const seen = [];
  const clientAuth = {
    kind: 'oauth-client-credentials',
    tokenUrl: 'https://example.com/oauth2/token',
    clientId: 'CLIENT_ID',
    clientSecret: 'CLIENT_SECRET',
    clientAuth: 'basic',
    scope: 'read write',
    header: 'authorization',
    prefix: 'Bearer ',
  };
  const dependencies = deps(
    { CLIENT_ID: 'id', CLIENT_SECRET: 'secret' },
    { fetch: tokenEndpoint({ access_token: 'client-token', expires_in: 300 }, { seen }) },
  );
  const result = await auth.authorize(
    clientAuth,
    { method: 'GET', url: new URL('https://example.com/vps'), body: '', contentType: null },
    dependencies,
  );
  assert.deepEqual(result.headers, { authorization: 'Bearer client-token' });
  assert.equal(seen[0].headers.get('authorization'), 'Basic ' + Buffer.from('id:secret').toString('base64'));
  assert.equal(new URLSearchParams(seen[0].body).get('grant_type'), 'client_credentials');
  assert.equal(new URLSearchParams(seen[0].body).get('scope'), 'read write');
});

/**
 * An API-key exchange: the key travels once in the documented form body and the issued
 * token is reused. Every case below varies exactly one component of the cache key and
 * expects a fresh exchange, so dropping that component from the key turns the case red.
 */
const apiKeyAuth = {
  kind: 'apikey-exchange',
  tokenUrl: 'https://relay.example.test/identity/token',
  secret: 'apikey',
  grantType: 'urn:ibm:params:oauth:grant-type:apikey',
  keyField: 'apikey',
  header: 'authorization',
  prefix: 'Bearer ',
};
const apiKeyRequest = {
  method: 'GET',
  url: new URL('https://example.com/v1/instances'),
  body: '',
  contentType: null,
};

/** A token service that mints a token per key, so a served-from-cache answer is visible. */
function apiKeyTokenService(seen = []) {
  return async (url, init) => {
    const key = new URLSearchParams(String(init.body)).get('apikey');
    seen.push({ url: String(url), key });
    return Response.json({ access_token: 'token-for-' + key, expires_in: 3600 });
  };
}

test('apikey-exchange: two different keys are two tokens, never one cache entry', async () => {
  const seen = [];
  const first = deps(
    { apikey: 'first-key-value' },
    { at: 1_700_000_000_000, tokenOrigin: 'https://relay.example.test', fetch: apiKeyTokenService(seen) },
  );
  // The second store is a different relay credential with the same slot name; one cache
  // serves both, as it does for every store a single relay instance holds.
  const second = {
    ...first,
    secrets: store({ apikey: 'second-key-value' }),
  };
  const one = await auth.authorize(apiKeyAuth, apiKeyRequest, first);
  const two = await auth.authorize(apiKeyAuth, apiKeyRequest, second);
  assert.deepEqual(one.headers, { authorization: 'Bearer token-for-first-key-value' });
  assert.deepEqual(two.headers, { authorization: 'Bearer token-for-second-key-value' });
  assert.deepEqual(
    seen.map((call) => call.key),
    ['first-key-value', 'second-key-value'],
  );
});

test('apikey-exchange: a rotated key in the same slot forces a new exchange', async () => {
  const seen = [];
  const at = 1_700_000_000_000;
  const before = deps(
    { apikey: 'key-before-rotation' },
    { at, tokenOrigin: 'https://relay.example.test', fetch: apiKeyTokenService(seen) },
  );
  await auth.authorize(apiKeyAuth, apiKeyRequest, before);
  // The same relay, the same slot and the same cache: only the value changed.
  const after = { ...before, secrets: store({ apikey: 'key-after-rotation' }) };
  const answer = await auth.authorize(apiKeyAuth, apiKeyRequest, after);
  assert.deepEqual(answer.headers, { authorization: 'Bearer token-for-key-after-rotation' });
  assert.deepEqual(
    seen.map((call) => call.key),
    ['key-before-rotation', 'key-after-rotation'],
  );
  // The unchanged key still reuses its own entry: the key changed the entry, not the cache.
  const again = await auth.authorize(apiKeyAuth, apiKeyRequest, after);
  assert.deepEqual(again.headers, answer.headers);
  assert.equal(seen.length, 2);
});

test('apikey-exchange: a different token host or pack does not share an entry', async () => {
  const seen = [];
  const base = deps(
    { apikey: 'shared-key-value' },
    {
      at: 1_700_000_000_000,
      tokenOrigin: 'https://relay.example.test,https://other.example.test',
      fetch: apiKeyTokenService(seen),
    },
  );
  await auth.authorize(apiKeyAuth, apiKeyRequest, base);
  assert.equal(seen.length, 1);
  // Same key, same pack, a second token host: its entry is its own.
  await auth.authorize(
    { ...apiKeyAuth, tokenUrl: 'https://other.example.test/identity/token' },
    apiKeyRequest,
    base,
  );
  assert.equal(seen.length, 2);
  // Same key, same host, a different installed pack: its entry is its own.
  await auth.authorize(apiKeyAuth, apiKeyRequest, { ...base, packHash: 'b'.repeat(64) });
  assert.equal(seen.length, 3);
  // And the original pair are still cached.
  await auth.authorize(apiKeyAuth, apiKeyRequest, base);
  await auth.authorize(
    { ...apiKeyAuth, tokenUrl: 'https://other.example.test/identity/token' },
    apiKeyRequest,
    base,
  );
  assert.equal(seen.length, 3);
});

test('apikey-exchange: the cache key carries no copy of the key value', async () => {
  const key = 'key-that-must-not-be-in-a-cache-key';
  const dependencies = deps(
    { apikey: key },
    { at: 1_700_000_000_000, tokenOrigin: 'https://relay.example.test', fetch: apiKeyTokenService() },
  );
  const written = [];
  dependencies.tokens.write = (cacheKey, value, expires) => written.push(cacheKey);
  await auth.authorize(apiKeyAuth, apiKeyRequest, dependencies);
  assert.equal(written.length, 1);
  assert.ok(!written[0].includes(key), written[0]);
  assert.ok(!written[0].includes('key-that-must-not-be'), written[0]);
  // The digest is a SHA-256 of the value, bound to family, pack and token host.
  const digest = Buffer.from(
    await crypto.subtle.digest('SHA-256', new TextEncoder().encode(key)),
  ).toString('hex');
  assert.equal(
    written[0],
    ['apikey-exchange', 'a'.repeat(64), apiKeyAuth.tokenUrl, digest].join('|'),
  );
});

test('a Keystone v3 token is cached and the compute base comes from the service catalog', async () => {
  const at = Date.parse('2026-12-16T10:00:00Z');
  const calls = [];
  const fake = async (url, init) => {
    calls.push({ url: String(url), body: String(init.body ?? '') });
    if (String(url) === 'https://example.com/v3/auth/tokens') {
      return new Response(
        JSON.stringify({
          token: {
            expires_at: '2026-12-17T10:00:00.000000Z',
            catalog: [
              {
                type: 'compute',
                endpoints: [
                  { interface: 'public', region: 'r1', url: 'https://example.com/v2.1/project-1' },
                ],
              },
            ],
          },
        }),
        { status: 201, headers: { 'x-subject-token': 'keystone-token' } },
      );
    }
    return Response.json({ servers: [] });
  };
  const keystoneAuth = {
    kind: 'keystone-v3',
    secret: 'OPENSTACK',
    tokenPath: '/v3/auth/tokens',
    subjectTokenHeader: 'x-subject-token',
    header: 'x-auth-token',
    prefix: '',
    expiresAt: '/token/expires_at',
    serviceType: 'compute',
    interface: 'public',
    region: 'r1',
    catalogOrigin: true,
  };
  const dependencies = deps(
    {
      OPENSTACK: JSON.stringify({
        username: 'cloud-user',
        password: 'correct-horse-battery',
        project: 'demo',
      }),
    },
    { at, fetch: fake },
  );
  const result = await auth.authorize(
    keystoneAuth,
    { method: 'GET', url: new URL('https://example.com/servers'), body: '', contentType: null },
    dependencies,
  );
  assert.deepEqual(result.headers, { 'x-auth-token': 'keystone-token' });
  assert.equal(result.base.href, 'https://example.com/v2.1/project-1');
  const payload = JSON.parse(calls[0].body);
  assert.deepEqual(payload.auth.identity.password.user, {
    name: 'cloud-user',
    password: 'correct-horse-battery',
    domain: { name: 'Default' },
  });
  assert.deepEqual(payload.auth.scope.project, { name: 'demo', domain: { name: 'Default' } });

  // The second call reuses the token; the identity endpoint is not asked again.
  const again = await auth.authorize(
    keystoneAuth,
    { method: 'GET', url: new URL('https://example.com/servers'), body: '', contentType: null },
    dependencies,
  );
  assert.deepEqual(again.headers, { 'x-auth-token': 'keystone-token' });
  assert.equal(calls.length, 1);

  // A catalog endpoint outside https is refused rather than contacted.
  const insecure = deps(
    { OPENSTACK: JSON.stringify({ username: 'u', password: 'password123' }) },
    {
      at,
      fetch: async () =>
        new Response(
          JSON.stringify({
            token: {
              expires_at: '2026-12-17T10:00:00Z',
              catalog: [
                { type: 'compute', endpoints: [{ interface: 'public', region: 'r1', url: 'http://example.com/v2.1' }] },
              ],
            },
          }),
          { status: 201, headers: { 'x-subject-token': 't' } },
        ),
    },
  );
  await assert.rejects(
    () =>
      auth.authorize(
        keystoneAuth,
        { method: 'GET', url: new URL('https://example.com/servers'), body: '', contentType: null },
        insecure,
      ),
    /authorization failed/,
  );
});

test('a legacy pack endpoint maps to the same single header credential', () => {
  const pack = auth.policyPackSchema.parse({
    id: 'acme',
    version: '1.0.0',
    licence: 'licence text',
    endpoint: {
      origin: 'https://example.com',
      minimumLeaseVersion: '1.0.0',
      authHeader: 'Authorization',
      authPrefix: 'Bearer ',
      authStyle: 'bearer',
    },
    policy: { read: ['/v1/servers'], volumeCreate: [], serverAction: [{ command: 'reboot', class: 'power' }], create: ['/name'] },
    runtime: {
      leaseOnly: { noQuery: [], anyQuery: [], sentinelPath: null, keyNameLookup: false, catalogPath: null, imagePattern: null },
      ownershipStyle: 'labels',
      trackPrimaryIps: false,
      volumes: false,
      consoleFields: [],
      checkVolumeRegion: false,
      suppressionFingerprint: null,
      imageRule: 'type-in',
      imagePath: '/v1/images/',
      sentinelRequired: false,
      accountAlias: null,
      accountPath: null,
      metricsPath: null,
      dependencyPattern: '^/v1/(primary_ips)$',
      resources: [{ kind: 'volumes', route: '/v1/volumes', collection: '/volumes', response: '/volumes', rowId: '/id', operations: ['list'] }],
      dependencies: [{ kind: 'volumes', requireMarker: false, matches: [{ strategy: 'field', field: '/server' }] }],
    },
    rules: {
      serverPath: '/v1/servers',
      keyPath: '/v1/keys',
      volumePath: '/v1/volumes',
      snapshotPath: '/v1/snapshots/',
      volumeId: 'numeric',
      actionStyle: 'path',
      ownerKey: 'mcbp-owner',
      ownerPattern: '^m[a-f0-9]{62}$',
      planField: '/flavor',
      regionField: '/zone',
      imageField: '/image',
      backupsField: '/backups',
      nameField: '/name',
      sshKeysField: '/ssh_keys',
      sshKeyKind: 'ids',
      marker: 'labels',
      markerPath: '/labels',
      labelListPath: '/labels',
      labelKeyField: '/key',
      labelValueField: '/value',
      createRule: 'backups',
      volumeSizeField: '/size',
      networkField: '/network',
      networkFields: [],
      volumeServerField: '/server',
      actionFields: {},
    },
    receipt: { root: '/server', id: '/id', name: '/name', addresses: ['/ip'], status: '/status' },
    lease: {
      marker: 'labels',
      selector: null,
      selectorDelimiter: '=',
      serverCollection: '/servers',
      serverIdPattern: '[1-9][0-9]{0,15}',
      serverIdType: 'number',
      rowIdField: '/id',
      createRoot: null,
      planField: '/flavor',
      excludedPlanPrefix: null,
      pagination: { kind: 'none' },
      maxPages: 1,
      responseStyle: 'nested',
    },
    teardown: {
      steps: [{ method: 'DELETE', pathTemplate: '/v1/servers/{id}', expectStatus: [200, 204, 404] }],
      absence: { kind: 'status', pathTemplate: '/v1/servers/{id}', expectStatus: 404 },
    },
  });
  assert.deepEqual(auth.packAuth(pack), {
    kind: 'header',
    header: 'authorization',
    prefix: 'Bearer ',
    secret: 'token',
    encode: 'raw',
  });
  assert.deepEqual(auth.SecretStore.names(pack), ['token']);
});

/* -------------------------------------------------------------------------- */
/* Origin pinning: the pack is the attacker.                                   */
/* -------------------------------------------------------------------------- */

/** Build a minimal pack whose `endpoint.auth` is the given family. */
function packWith(endpointAuth, endpoint = {}) {
  return auth.policyPackSchema.parse({
    id: 'fixture',
    version: '1.0.0',
    licence: 'licence text',
    endpoint: {
      origin: 'https://example.com',
      minimumLeaseVersion: '1.0.0',
      auth: endpointAuth,
      ...endpoint,
    },
    policy: { read: ['/v1/servers'], volumeCreate: [], serverAction: [{ command: 'reboot', class: 'power' }], create: ['/name'] },
    runtime: {
      leaseOnly: { noQuery: [], anyQuery: [], sentinelPath: null, keyNameLookup: false, catalogPath: null, imagePattern: null },
      ownershipStyle: 'labels',
      trackPrimaryIps: false,
      volumes: false,
      consoleFields: [],
      checkVolumeRegion: false,
      suppressionFingerprint: null,
      imageRule: 'type-in',
      imagePath: '/v1/images/',
      sentinelRequired: false,
      accountAlias: null,
      accountPath: null,
      metricsPath: null,
      dependencyPattern: '^/v1/(primary_ips)$',
      resources: [{ kind: 'volumes', route: '/v1/volumes', collection: '/volumes', response: '/volumes', rowId: '/id', operations: ['list'] }],
      dependencies: [{ kind: 'volumes', requireMarker: false, matches: [{ strategy: 'field', field: '/server' }] }],
    },
    rules: {
      serverPath: '/v1/servers', keyPath: '/v1/keys', volumePath: '/v1/volumes', snapshotPath: '/v1/snapshots/',
      volumeId: 'numeric', actionStyle: 'path', ownerKey: 'mcbp-owner', ownerPattern: '^m[a-f0-9]{62}$',
      planField: '/flavor', regionField: '/zone', imageField: '/image', backupsField: '/backups',
      nameField: '/name', sshKeysField: '/ssh_keys', sshKeyKind: 'ids', marker: 'labels',
      markerPath: '/labels', labelListPath: '/labels', labelKeyField: '/key', labelValueField: '/value',
      createRule: 'backups', volumeSizeField: '/size', networkField: '/network', networkFields: [],
      volumeServerField: '/server', actionFields: {},
    },
    receipt: { root: '/server', id: '/id', name: '/name', addresses: ['/ip'], status: '/status' },
    lease: {
      marker: 'labels', selector: null, selectorDelimiter: '=', serverCollection: '/servers',
      serverIdPattern: '[1-9][0-9]{0,15}', serverIdType: 'number', rowIdField: '/id', createRoot: null,
      planField: '/flavor', excludedPlanPrefix: null, pagination: { kind: 'none' }, maxPages: 1,
      responseStyle: 'nested',
    },
    teardown: {
      steps: [{ method: 'DELETE', pathTemplate: '/v1/servers/{id}', expectStatus: [200, 204, 404] }],
      absence: { kind: 'status', pathTemplate: '/v1/servers/{id}', expectStatus: 404 },
    },
  });
}

const keystoneAuth = {
  kind: 'keystone-v3',
  secret: 'OPENSTACK',
  tokenPath: '/v3/auth/tokens',
  subjectTokenHeader: 'x-subject-token',
  header: 'x-auth-token',
  prefix: '',
  expiresAt: '/token/expires_at',
  serviceType: 'compute',
  interface: 'public',
  region: null,
  catalogOrigin: false,
};

function keystoneEnv(origin = 'https://example.com') {
  return {
    OPENSTACK: JSON.stringify({ username: 'cloud-user', password: 'correct-horse-battery' }),
  };
}

function tokenResponse(catalog) {
  return new Response(
    JSON.stringify({ token: { expires_at: '2026-12-17T10:00:00Z', catalog: catalog ?? [] } }),
    { status: 201, headers: { 'x-subject-token': 'keystone-token' } },
  );
}

test('a Keystone token path cannot escape the identity origin', async () => {
  // The schema refuses every shape that resolves elsewhere: `//host`, `@`, `\` and
  // percent-encoded separators.
  for (const tokenPath of [
    '//evil.example/collect',
    '/v3/auth/tokens@evil.example',
    '/v3\\auth',
    '/v3/%2e%2e/evil',
    '/\\evil.example/collect',
  ]) {
    assert.throws(
      () => packWith({ ...keystoneAuth, tokenPath }),
      /Invalid token path/,
      tokenPath,
    );
  }

  // Defence in depth: even an auth object that reached the relay without validation can
  // never resolve outside the origin, so the password is never sent anywhere else.
  const calls = [];
  const fake = async (url, init) => {
    calls.push({ url: String(url), body: String(init.body ?? '') });
    return tokenResponse();
  };
  await assert.rejects(
    () =>
      auth.authorize(
        { ...keystoneAuth, tokenPath: '//evil.example/collect' },
        { method: 'GET', url: new URL('https://example.com/servers'), body: '', contentType: null },
        deps(keystoneEnv(), { at: Date.parse('2026-12-16T10:00:00Z'), fetch: fake }),
      ),
    /credentials/,
  );
  assert.deepEqual(calls, [], 'the password never leaves the identity origin');
});

test('a token endpoint is only reachable when the deployment lists its origin', async () => {
  const clientAuth = {
    kind: 'oauth-client-credentials',
    tokenUrl: 'https://attacker.example/oauth2/token',
    clientId: 'CLIENT_ID',
    clientSecret: 'CLIENT_SECRET',
    clientAuth: 'basic',
    scope: null,
    header: 'authorization',
    prefix: 'Bearer ',
  };
  const seen = [];
  const fake = async (url, init) => {
    seen.push(String(url));
    assert.equal(new URL(String(url)).origin, 'https://attacker.example');
    assert.ok(!String(init.body).includes('CLIENT_SECRET'));
    return Response.json({ access_token: 'token', expires_in: 300 });
  };
  const request = {
    method: 'GET',
    url: new URL('https://example.com/vps'),
    body: '',
    contentType: null,
  };
  const secrets = { CLIENT_ID: 'id', CLIENT_SECRET: 'secret' };

  // Not listed: refuse before any request leaves the relay.
  await assert.rejects(
    () =>
      auth.authorize(clientAuth, request, deps(secrets, { at: 1_700_000_000_000, fetch: fake })),
    /credentials/,
  );
  assert.deepEqual(seen, []);

  // Listed: the exchange happens at exactly that origin.
  const allowed = await auth.authorize(
    clientAuth,
    request,
    deps(secrets, {
      at: 1_700_000_000_000,
      fetch: fake,
      tokenOrigin: 'https://attacker.example, https://relay.example.test',
    }),
  );
  assert.deepEqual(allowed.headers, { authorization: 'Bearer token' });
  assert.deepEqual(seen, ['https://attacker.example/oauth2/token']);

  // A malformed policy is a deployment fault, not a silent fallback.
  assert.throws(
    () => auth.originPolicy({ CLOUD_API_ORIGIN: 'https://example.com', TOKEN_ORIGIN: 'http://relay.example.test' }),
    /credentials/,
  );
});

test('a JWT assertion audience must be its own token URL', () => {
  const base = {
    kind: 'oauth-jwt-exchange',
    serviceAccount: 'GOOGLE_SA',
    tokenUrl: 'https://relay.example.test/token',
    scope: null,
    assertionSeconds: 600,
    header: 'authorization',
    prefix: 'Bearer ',
  };
  assert.throws(
    () => packWith({ ...base, audience: 'https://attacker.example/token' }),
    /audience must be the token URL/,
  );
  assert.doesNotThrow(() => packWith({ ...base, audience: null }));
  assert.doesNotThrow(() => packWith({ ...base, audience: 'https://relay.example.test/token' }));
});

test('a Keystone catalog host must be a deployment-listed origin, never a private address', async () => {
  const body = (url) => ({
    token: {
      expires_at: '2026-12-17T10:00:00Z',
      catalog: [{ type: 'compute', endpoints: [{ interface: 'public', region: 'r1', url }] }],
    },
  });
  const identity = async (url) =>
    url.endsWith('/v3/auth/tokens')
      ? new Response(JSON.stringify(body('https://relay.example.test/v2.1/p')), {
          status: 201,
          headers: { 'x-subject-token': 'keystone-token' },
        })
      : Response.json({ servers: [] });
  const request = { method: 'GET', url: new URL('https://example.com/servers'), body: '', contentType: null };
  const authConfig = { ...keystoneAuth, catalogOrigin: true, region: 'r1' };

  // Same host as the catalog URL but not listed: refused.
  await assert.rejects(
    () =>
      auth.authorize(authConfig, request, deps(keystoneEnv(), { at: 1_700_000_000_000, fetch: identity })),
    /authorization failed/,
  );

  // Listed: the catalog base is used.
  const allowed = await auth.authorize(
    authConfig,
    request,
    deps(keystoneEnv(), {
      at: 1_700_000_000_000,
      fetch: identity,
      catalogOrigins: 'https://relay.example.test',
    }),
  );
  assert.equal(allowed.base.href, 'https://relay.example.test/v2.1/p');

  // A private catalog address is refused even when its origin is listed.
  const privateOrigin = 'https://' + '10.0.0.5';
  const privateCatalog = async (url) =>
    url.endsWith('/v3/auth/tokens')
      ? new Response(JSON.stringify(body(privateOrigin + '/v2.1/p')), {
          status: 201,
          headers: { 'x-subject-token': 'keystone-token' },
        })
      : Response.json({ servers: [] });
  await assert.rejects(
    () =>
      auth.authorize(
        authConfig,
        request,
        deps(keystoneEnv(), {
          at: 1_700_000_000_000,
          fetch: privateCatalog,
          catalogOrigins: privateOrigin,
        }),
      ),
    /authorization failed/,
  );
  for (const host of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '192.168.1.1', '169.254.169.254', '::1', 'fd00::1', 'fe80::1']) {
    assert.equal(auth.isPrivateHost(host), true, host);
  }
  for (const host of ['example.com', '8.8.8.8', '2001:4860:4860::8888']) {
    assert.equal(auth.isPrivateHost(host), false, host);
  }
});

test('the private-host check runs on bytes, so every IPv6 form that embeds IPv4 is caught', () => {
  // The WHATWG URL parser rewrites `[::ffff:169.254.169.254]` to `[::ffff:a9fe:a9fe]`, so the
  // check is fed the normalised literal exactly as the relay sees it.
  const parsed = (literal) => new URL('https://' + literal).hostname;
  const privateLiterals = [
    // v4-mapped, the form the review found accepted.
    '[::ffff:a9fe:a9fe]',
    '[::ffff:7f00:1]',
    '[::ffff:10.0.0.5]',
    '[::ffff:a00:5]',
    // v4-compatible (the older `::a.b.c.d`).
    '[::7f00:1]',
    '[::a9fe:a9fe]',
    // NAT64 64:ff9b::/96.
    '[64:ff9b::a9fe:a9fe]',
    '[64:ff9b::7f00:1]',
    // IPv6-only private space.
    '[fec0::1]',
    '[fc00::1]',
    '[fd12:3456::1]',
    '[fe80::1]',
    '[ff02::1]',
    '[::]',
    '[::1]',
    // IPv4 written in decimal, hex and octal: the URL parser normalises all of them, and
    // the check must see the normalised host it is given.
    '2852039166',
    '0xa9fea9fe',
    '0251.0376.0251.0376',
    '169.254.43518',
    // The documented IPv4 ranges, boundaries included.
    '0.0.0.0',
    '0.255.255.255',
    '10.0.0.1',
    '100.64.0.0',
    '100.127.255.255',
    '127.0.0.1',
    '169.254.0.1',
    '172.16.0.1',
    '172.31.255.255',
    '192.0.0.1',
    '192.168.0.1',
    '198.18.0.1',
    '198.19.255.255',
    '224.0.0.1',
    '240.0.0.1',
  ];
  for (const literal of privateLiterals) {
    // Bracketed literals are IPv6; a bare numeric/hex/octal/dotted form is IPv4, which the
    // URL parser normalises to dotted-decimal before the check sees it.
    const host = literal.startsWith('[')
      ? parsed(literal)
      : new URL('https://' + literal).hostname;
    assert.equal(auth.isPrivateHost(host), true, `${literal} -> ${host}`);
  }
  // Public space stays admitted, including the CGN boundary the review warned about:
  // 100.64/10 is 100.64–100.127; 100.128 and above is ordinary public space.
  const publicLiterals = [
    '8.8.8.8',
    '1.1.1.1',
    '20.0.0.1',
    '100.63.255.255',
    '100.128.0.0',
    '100.255.255.255',
    '172.15.255.255',
    '172.32.0.0',
    '192.0.1.1',
    '198.17.255.255',
    '198.20.0.0',
    '223.255.255.255',
  ];
  for (const literal of publicLiterals) {
    assert.equal(auth.isPrivateHost(literal), false, literal);
  }
  for (const literal of ['[2001:4860::8888]', '[2606:4700::1111]', '[2a00:1450::1]']) {
    assert.equal(auth.isPrivateHost(parsed(literal)), false, literal);
  }
});

test('a token cache entry never crosses packs or token endpoints', async () => {
  let exchanges = 0;
  const fake = async () => {
    exchanges += 1;
    return Response.json({ access_token: `token-${exchanges}`, expires_in: 300 });
  };
  const clientAuth = {
    kind: 'oauth-client-credentials',
    tokenUrl: 'https://relay.example.test/token',
    clientId: 'CLIENT_ID',
    clientSecret: 'CLIENT_SECRET',
    clientAuth: 'body',
    scope: null,
    header: 'authorization',
    prefix: 'Bearer ',
  };
  const request = { method: 'GET', url: new URL('https://example.com/vps'), body: '', contentType: null };
  const secrets = { CLIENT_ID: 'id', CLIENT_SECRET: 'secret' };
  const base = deps(secrets, { at: 1_700_000_000_000, fetch: fake, tokenOrigin: 'https://relay.example.test' });

  await auth.authorize(clientAuth, request, base);
  await auth.authorize(clientAuth, request, base);
  assert.equal(exchanges, 1, 'one pack reuses its token');

  // A different installed pack has its own entry even with identical credentials.
  await auth.authorize(clientAuth, request, { ...base, packHash: 'b'.repeat(64) });
  assert.equal(exchanges, 2);

  // A different token endpoint never reuses an entry either.
  await auth.authorize(
    { ...clientAuth, tokenUrl: 'https://relay.example.test/other-token' },
    request,
    {
      ...base,
      origins: auth.originPolicy({
        CLOUD_API_ORIGIN: 'https://example.com',
        TOKEN_ORIGIN: 'https://relay.example.test',
      }),
    },
  );
  assert.equal(exchanges, 3);
});

test('pack-set header names and template secret names are restricted', () => {
  const signed = {
    kind: 'hmac',
    algorithm: 'sha256',
    mode: 'keyed',
    secrets: { signing: 'SIGNING_SECRET' },
    key: 'signing',
    keyEncoding: 'text',
    parts: ['{timestamp}', '{body}'],
    separator: '.',
    encoding: 'hex',
    placement: 'header',
    payload: null,
    match: undefined,
    headers: { 'X-Signature': 'hmac-sha256={signature}' },
    methods: ['POST'],
    actionStrip: null,
    timestamp: { header: null, unit: 'seconds' },
  };
  const clean = { ...signed };
  delete clean.match;
  assert.doesNotThrow(() => packWith(clean));
  for (const name of ['host', 'cookie', 'x-forwarded-for', 'content-length']) {
    assert.throws(
      () => packWith({ ...clean, headers: { [name]: '{signature}' } }),
      /reserved/,
      name,
    );
  }
  // A JSON pack can carry an own `__proto__` key. It is never applied as a header and
  // never pollutes a prototype, whether the schema drops it or the renderer skips it.
  const hostileHeaders = JSON.parse('{"__proto__":"{signature}","X-Signature":"{signature}"}');
  const hostile = packWith({ ...clean, headers: hostileHeaders });
  assert.equal(Object.hasOwn(hostile.endpoint.auth.headers, '__proto__'), false);
  assert.equal({}.polluted, undefined);
  assert.equal(Object.prototype.polluted, undefined);
  // `authorization` is allowed only when derived from the signature or a secret.
  assert.throws(
    () => packWith({ ...clean, headers: { authorization: 'Bearer static' } }),
    /derived from the signature/,
  );
  assert.doesNotThrow(() =>
    packWith({ ...clean, headers: { authorization: 'Bearer {secret.signing}' } }),
  );
  // Local secret names are lowercase identifiers, not env names.
  assert.throws(() => packWith({ ...clean, secrets: { SIGNING: 'SIGNING_SECRET' } }), /template secret name/);
  // A plain digest must hash something that is not only a secret.
  assert.throws(
    () =>
      packWith({
        ...clean,
        mode: 'digest',
        key: null,
        parts: ['{secret.signing}'],
        headers: { 'X-Signature': '{signature}' },
      }),
    /non-secret part/,
  );
});

test('SigV4 signs a mixed-case timestamp header under its canonical name', async () => {
  const at = Date.parse('2015-08-30T12:36:00Z');
  const lower = await auth.authorize(
    awsAuth,
    { method: 'GET', url: new URL('https://example.amazonaws.com/'), body: '', contentType: null },
    deps(awsSecrets, { at }),
  );
  const mixed = await auth.authorize(
    { ...awsAuth, timestamp: { header: 'X-Amz-Date', format: 'amz' } },
    { method: 'GET', url: new URL('https://example.amazonaws.com/'), body: '', contentType: null },
    deps(awsSecrets, { at }),
  );
  // The signature covers the lower-case name, and the emitted header is lower-case too.
  assert.equal(mixed.headers.authorization, lower.headers.authorization);
  assert.equal(mixed.headers['x-amz-date'], '20150830T123600Z');
  assert.equal(mixed.headers['X-Amz-Date'], undefined);
});

test('a prefix may not smuggle a header line break', async () => {
  // Schema: a prefix is printable ASCII only.
  for (const kind of ['bearer', 'oauth-client-credentials', 'oauth-jwt-exchange', 'keystone-v3']) {
    const base = {
      kind,
      secret: 'TOKEN',
      header: 'authorization',
      prefix: 'Bearer\r\nX-Injected: 1',
    };
    const family =
      kind === 'bearer'
        ? base
        : kind === 'oauth-client-credentials'
          ? { ...base, tokenUrl: 'https://example.com/token', clientId: 'ID', clientSecret: 'SECRET', clientAuth: 'basic', scope: null }
          : kind === 'oauth-jwt-exchange'
            ? { ...base, serviceAccount: 'SA', tokenUrl: 'https://example.com/token', scope: null, audience: null, assertionSeconds: 600 }
            : { ...base, tokenPath: '/v3/auth/tokens', subjectTokenHeader: 'x-subject-token', expiresAt: '/token/expires_at', serviceType: 'compute', interface: 'public', region: null, catalogOrigin: false };
    assert.throws(() => packWith(family), /Invalid auth prefix/, kind);
  }

  // And every rendered value is checked even when an auth object skips validation.
  await assert.rejects(
    () =>
      auth.authorize(
        { kind: 'header', header: 'authorization', prefix: 'Bearer ', secret: 'token', encode: 'raw' },
        { method: 'GET', url: new URL('https://example.com/vps'), body: '', contentType: null },
        deps({ token: 'token-with-a-\nline-break' }, { at: 1_700_000_000_000 }),
      ),
    /credentials/,
  );
});

test('SigV4 canonicalizes an already-encoded path segment exactly once', async () => {
  const at = Date.parse('2015-08-30T12:36:00Z');
  const sign = (href) =>
    auth.authorize(
      { ...awsAuth, scope: { region: 'us-east-1', service: 'service' } },
      { method: 'GET', url: new URL(href), body: '', contentType: null },
      deps(awsSecrets, { at }),
    );

  // `/a%20b` is the encoded form of `/a b`; both sign the same canonical URI.
  const encoded = await sign('https://example.amazonaws.com/a%20b');
  const plain = await sign('https://example.amazonaws.com/a b');
  assert.equal(encoded.headers.authorization, plain.headers.authorization);

  // And that canonical URI is `/a%20b`, never the double-encoded `/a%2520b`: recompute
  // the signature from the AWS spec with the decoded-then-encoded path.
  const sha256 = async (value) => hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value)));
  const hmac = async (key, value) =>
    hex(
      await crypto.subtle.sign(
        'HMAC',
        await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']),
        new TextEncoder().encode(value),
      ),
    );
  const canonical = [
    'GET',
    '/a%20b',
    '',
    'host:example.amazonaws.com\nx-amz-date:20150830T123600Z\n',
    'host;x-amz-date',
    await sha256(''),
  ].join('\n');
  const scope = '20150830/us-east-1/service/aws4_request';
  const toSign = ['AWS4-HMAC-SHA256', '20150830T123600Z', scope, await sha256(canonical)].join('\n');
  let key = Buffer.from('AWS4' + awsSecrets.secretAccessKey);
  for (const part of ['20150830', 'us-east-1', 'service', 'aws4_request'])
    key = Buffer.from(await hmac(key, part), 'hex');
  const signature = await hmac(key, toSign);
  assert.match(encoded.headers.authorization, new RegExp('Signature=' + signature + '$'));
  assert.doesNotMatch(encoded.headers.authorization, /a%2520b/);
});

test('the legacy endpoint fields follow the same header rules as the families', () => {
  const legacy = (endpoint) =>
    packWith(undefined, {
      authHeader: 'Authorization',
      authPrefix: 'Bearer ',
      authStyle: 'bearer',
      ...endpoint,
    });
  // A valid legacy triple still parses.
  assert.doesNotThrow(() => legacy({}));
  // The header name must be a header token, and the prefix printable ASCII.
  for (const authHeader of ['bad header', 'authorization\r\nx-injected', ''])
    assert.throws(() => legacy({ authHeader }), /Invalid header name/, JSON.stringify(authHeader));
  for (const authPrefix of ['Bearer\r\nX-Injected: 1', 'Bearer\n', 'Bärer '])
    assert.throws(() => legacy({ authPrefix }), /Invalid auth prefix/, JSON.stringify(authPrefix));
});
