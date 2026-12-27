import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm, unlink, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { packBindings } from './packs.mjs';

const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));
const root = new URL('..', import.meta.url).pathname;
const scratch = await mkdtemp(join(tmpdir(), 'relay-pr1-'));

test.after(async () => {
  await rm(scratch, { recursive: true, force: true });
});

async function bundle(contents, name) {
  const {
    outputFiles: [file],
  } = await build({
    stdin: { contents, resolveDir: root, sourcefile: `${name}-entry.js` },
    bundle: true,
    format: 'esm',
    platform: 'node',
    write: false,
    logLevel: 'warning',
  });
  const path = join(scratch, `${name}.mjs`);
  await writeFile(path, file.text);
  return import(pathToFileURL(path).href);
}

const relay = await bundle(
  `
    export {
      AccessTokenCache,
      authorize,
      isDeniedSecretEnvName,
      originPolicy,
      packAuth,
      SecretStore,
    } from './src/auth.ts';
    export { version } from './src/protocol.ts';
    export { loadRelayPack } from './src/pack.ts';
    export { RelayCore, envValue, relayEmergencyToken, relayPin } from './src/relay.ts';
    export { readConfig } from './node/config.mjs';
    export { startRelay } from './node/server.mjs';
    export { acquireDatabaseLock, openStorage, safeErrorLog, SqliteRelayStorage } from './node/sqlite-storage.mjs';
  `,
  'pr1-helper',
);

const origin = 'https://relay.example.test';
const connectionId = 'c'.repeat(64);
const relayId = `${origin}#${connectionId}`;
const emergencyPath = '/v1/monovps/emergency/reap';
const emergencyHeader = 'x-monovps-emergency-token';
const leasesPath = '/v1/monovps/leases';
const nativeOrigin = 'https://api.acme.invalid';
const iamOrigin = 'https://iam.ibm.example.test';

async function sha256(value) {
  return Buffer.from(await crypto.subtle.digest('SHA-256', value)).toString('hex');
}

async function generateSigningKey() {
  const keyPair = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const raw = await crypto.subtle.exportKey('raw', keyPair.publicKey);
  return {
    keyPair,
    publicKeyBase64: Buffer.from(raw).toString('base64'),
    keyId: await sha256(raw),
  };
}

function makePackWithAuth(auth, extra = {}) {
  const base = JSON.parse(packBindings('acme').RELAY_PACK);
  delete base.endpoint.authHeader;
  delete base.endpoint.authPrefix;
  delete base.endpoint.authStyle;
  base.endpoint.auth = auth;
  base.endpoint.minimumLeaseVersion = '2.5.0';
  return { ...base, ...extra };
}

function baseNodeEnv(publicKeyBase64, overrides = {}) {
  return {
    PROVIDER: 'acme',
    CLOUD_API_ORIGIN: nativeOrigin,
    ALLOWED_PLANS: '118',
    ALLOWED_REGIONS: 'hel1',
    REQUIRED_LABEL: 'managed-by=monovps',
    SENTINEL_ID: '91',
    POOLFUSE_PUBLIC_KEY: publicKeyBase64,
    POOLFUSE_CONNECTION_ID: connectionId,
    ...overrides,
  };
}

async function signedFetch(baseUrl, key, method, path, bodyData) {
  const infoRes = await fetch(
    `${baseUrl}/v1/info?nonce=${crypto.randomUUID().replaceAll('-', '')}`,
  );
  const info = await infoRes.json();
  const nonce = crypto.randomUUID().replaceAll('-', '');
  const timestamp = String(Date.now());
  const url = new URL(path, baseUrl);
  const body = bodyData === undefined ? '' : JSON.stringify(bodyData);
  const encoder = new TextEncoder();
  const message = JSON.stringify([
    'monovps-relay-request-v1',
    method,
    url.pathname,
    url.search.slice(1),
    await sha256(encoder.encode(body)),
    timestamp,
    nonce,
    `${url.origin}#${connectionId}`,
    key.keyId,
    info.policyHash,
  ]);
  const signature = Buffer.from(
    await crypto.subtle.sign('Ed25519', key.keyPair.privateKey, encoder.encode(message)),
  );
  const response = await fetch(url.href, {
    method,
    headers: {
      'content-type': 'application/json',
      'x-monovps-key-id': key.keyId,
      'x-monovps-timestamp': timestamp,
      'x-monovps-nonce': nonce,
      'x-monovps-relay-id': `${url.origin}#${connectionId}`,
      'x-monovps-signature': signature.toString('base64'),
      'x-monovps-policy-hash': info.policyHash,
    },
    ...(bodyData === undefined ? {} : { body }),
  });
  const text = await response.text();
  return { status: response.status, data: text ? JSON.parse(text) : null, info };
}

test('version is 2.5.1 and 2.5.0 packs remain fully admitted', async () => {
  assert.equal(relay.version, '2.5.1');
  const pack = makePackWithAuth({
    kind: 'bearer',
    secret: 'SCW_SECRET_KEY',
    header: 'x-auth-token',
    prefix: '',
  });
  assert.equal(pack.endpoint.minimumLeaseVersion, '2.5.0');
  const loaded = await relay.loadRelayPack({
    PROVIDER: 'acme',
    CLOUD_API_ORIGIN: nativeOrigin,
    RELAY_PACK: JSON.stringify(pack),
    SENTINEL_ID: '91',
  });
  assert.equal(loaded.pack.id, 'acme');
  assert.equal(loaded.pack.endpoint.minimumLeaseVersion, '2.5.0');
});

test('fixed deny-list blocks malicious packs from reading relay or OS secrets', async () => {
  const deniedSlots = [
    'POOLFUSE_RELAY_EMERGENCY_TOKEN',
    'poolfuse_relay_emergency_token',
    'POOLFUSE_PUBLIC_KEY',
    'MONOVPS_PUBLIC_KEY',
    'MONOVPS_CONNECTION_ID',
    'OPERATOR_EMERGENCY_TOKEN',
    'RELAY_DB_PATH',
    'RELAY_PACK',
    'CLOUD_API_TOKEN',
    'CLOUD_API_TOKEN_FILE',
    'CLOUD_API_TOKEN_STORE',
    'CLOUD_API_SECRETS',
    'CLOUD_API_SECRETS_FILE',
    'CLOUD_API_ORIGIN',
    'PATH',
    'HOME',
    'NODE_OPTIONS',
    'DOPPLER_TOKEN',
    'doppler_project',
    'OP_SERVICE_ACCOUNT_TOKEN',
    'OP_CONNECT_TOKEN',
    'INFISICAL_TOKEN',
    'VAULT_TOKEN',
    'VAULT_ROLE_ID',
    'VAULT_SECRET_ID',
    'SOPS_AGE_KEY',
    'GITHUB_TOKEN',
    'GH_TOKEN',
    'NPM_TOKEN',
  ];

  // AWS pack slots remain permitted.
  assert.equal(relay.isDeniedSecretEnvName('AWS_ACCESS_KEY_ID'), false);
  assert.equal(relay.isDeniedSecretEnvName('AWS_SECRET_ACCESS_KEY'), false);

  const key = await generateSigningKey();
  const env = baseNodeEnv(key.publicKeyBase64, {
    POOLFUSE_RELAY_EMERGENCY_TOKEN: 'emg-' + 'e'.repeat(30),
    OPERATOR_EMERGENCY_TOKEN: 'opr-' + 'o'.repeat(30),
    RELAY_DB_PATH: join(scratch, 'denied.sqlite'),
    CLOUD_API_TOKEN: 'tok-v1',
    PATH: '/usr/bin:/bin',
    HOME: '/home/node',
    NODE_OPTIONS: '--max-old-space-size=256',
  });

  for (const slot of deniedSlots) {
    assert.equal(relay.isDeniedSecretEnvName(slot), true, `${slot} must be denied`);
    const pack = makePackWithAuth({
      kind: 'bearer',
      secret: slot,
      header: 'authorization',
      prefix: 'Bearer ',
    });
    const store = new relay.SecretStore(env).forPack(pack);
    await assert.rejects(() => store.get(slot), /credentials/, `SecretStore must refuse ${slot}`);

    const cfg = relay.readConfig({ ...env, RELAY_PACK: JSON.stringify(pack) });
    assert.equal(cfg.secretNames.includes(slot), false, `readConfig secretNames must omit ${slot}`);
    const cfgStore = new relay.SecretStore(cfg.relay).forPack(pack);
    await assert.rejects(
      () => cfgStore.get(slot),
      /credentials/,
      `readConfig relay env must refuse ${slot}`,
    );
  }
});

test('flat env vars work for multi-slot packs, lowercase slots, and ignore non-string Worker bindings', async () => {
  const key = await generateSigningKey();

  // Exoscale-style dual-slot HMAC pack.
  const exoPack = makePackWithAuth({
    kind: 'hmac',
    algorithm: 'sha256',
    mode: 'keyed',
    secrets: { key: 'EXOSCALE_API_KEY', secret: 'EXOSCALE_API_SECRET' },
    key: 'secret',
    keyEncoding: 'text',
    parts: ['{method}', '{path}'],
    separator: '\n',
    encoding: 'base64',
    placement: 'header',
    payload: null,
    headers: { authorization: 'EXO2-HMAC-SHA256 credential={secret.key},signature={signature}' },
    methods: ['GET'],
    actionStrip: null,
    timestamp: null,
  });
  const exoEnv = baseNodeEnv(key.publicKeyBase64, {
    RELAY_PACK: JSON.stringify(exoPack),
    EXOSCALE_API_KEY: 'exo-k1',
    EXOSCALE_API_SECRET: 'exo-s1',
    UNDECLARED_SLOT: 'should-not-read',
  });
  const exoCfg = relay.readConfig(exoEnv);
  assert.deepEqual(exoCfg.secretNames, ['EXOSCALE_API_KEY', 'EXOSCALE_API_SECRET']);
  const exoStore = new relay.SecretStore(exoCfg.relay).forPack(exoPack);
  assert.equal(await exoStore.get('EXOSCALE_API_KEY'), 'exo-k1');
  assert.equal(await exoStore.get('EXOSCALE_API_SECRET'), 'exo-s1');
  await assert.rejects(() => exoStore.get('UNDECLARED_SLOT'), /credentials/);

  // CLOUD_API_SECRETS JSON wins over flat env.
  const precedenceStore = new relay.SecretStore({
    ...exoEnv,
    CLOUD_API_SECRETS: JSON.stringify({ EXOSCALE_API_KEY: 'json-wins' }),
  }).forPack(exoPack);
  assert.equal(await precedenceStore.get('EXOSCALE_API_KEY'), 'json-wins');
  assert.equal(await precedenceStore.get('EXOSCALE_API_SECRET'), 'exo-s1');

  // Scaleway-style single named bearer slot.
  const scwPack = makePackWithAuth({
    kind: 'bearer',
    secret: 'SCW_SECRET_KEY',
    header: 'x-auth-token',
    prefix: '',
  });
  const scwStore = new relay.SecretStore({ SCW_SECRET_KEY: '  scw-k1\n' }).forPack(scwPack);
  assert.equal(await scwStore.get('SCW_SECRET_KEY'), 'scw-k1');

  // Brightbox-style OAuth client credentials pair.
  const bbPack = makePackWithAuth({
    kind: 'oauth-client-credentials',
    tokenUrl: `${iamOrigin}/token`,
    clientId: 'BRIGHTBOX_CLIENT_ID',
    clientSecret: 'BRIGHTBOX_CLIENT_SECRET',
    clientAuth: 'basic',
    scope: null,
    header: 'authorization',
    prefix: 'Bearer ',
  });
  const bbCfg = relay.readConfig(
    baseNodeEnv(key.publicKeyBase64, {
      RELAY_PACK: JSON.stringify(bbPack),
      BRIGHTBOX_CLIENT_ID: 'bb-id',
      BRIGHTBOX_CLIENT_SECRET: 'bb-sec',
    }),
  );
  assert.deepEqual(bbCfg.secretNames, ['BRIGHTBOX_CLIENT_ID', 'BRIGHTBOX_CLIENT_SECRET']);
  const bbStore = new relay.SecretStore(bbCfg.relay).forPack(bbPack);
  assert.equal(await bbStore.get('BRIGHTBOX_CLIENT_ID'), 'bb-id');
  assert.equal(await bbStore.get('BRIGHTBOX_CLIENT_SECRET'), 'bb-sec');

  // Lowercase pack slots `apikey` and `keystone` fall back to CLOUD_API_APIKEY / CLOUD_API_KEYSTONE.
  const apiKeyPack = makePackWithAuth({
    kind: 'apikey-exchange',
    tokenUrl: `${iamOrigin}/identity/token`,
    secret: 'apikey',
    grantType: 'urn:fixture:apikey',
    keyField: 'apikey',
    header: 'authorization',
    prefix: 'Bearer ',
  });
  const keystonePack = makePackWithAuth({
    kind: 'keystone-v3',
    tokenPath: '/v3/auth/tokens',
    secret: 'keystone',
    subjectTokenHeader: 'x-subject-token',
    expiresAt: '/token/expires_at',
    catalogOrigin: false,
    serviceType: 'compute',
    interface: 'public',
    region: null,
    header: 'x-auth-token',
    prefix: '',
  });
  const lowerCfg = relay.readConfig(
    baseNodeEnv(key.publicKeyBase64, {
      RELAY_PACK: JSON.stringify(apiKeyPack),
      CLOUD_API_APIKEY: 'ibm-k1',
      CLOUD_API_KEYSTONE: JSON.stringify({ username: 'u', password: 'p-value-1' }),
    }),
  );
  assert.deepEqual(lowerCfg.secretNames, ['CLOUD_API_APIKEY']);
  assert.equal(await new relay.SecretStore(lowerCfg.relay).forPack(apiKeyPack).get('apikey'), 'ibm-k1');
  assert.equal(
    await new relay.SecretStore(lowerCfg.relay).forPack(keystonePack).get('keystone'),
    JSON.stringify({ username: 'u', password: 'p-value-1' }),
  );

  // Worker-style env with non-string bindings (KV/DO/SecretStore objects, numbers, blanks).
  const workerEnv = {
    SCW_SECRET_KEY: { get: async () => 'object-must-be-ignored' },
    EXOSCALE_API_KEY: 12345,
    EXOSCALE_API_SECRET: '   ',
    CLOUD_API_TOKEN: { get: async () => 'not-a-string' },
    POOLFUSE_PUBLIC_KEY: { binding: true },
  };
  await assert.rejects(
    () => new relay.SecretStore(workerEnv).forPack(scwPack).get('SCW_SECRET_KEY'),
    /credentials/,
  );
  await assert.rejects(
    () => new relay.SecretStore(workerEnv).forPack(exoPack).get('EXOSCALE_API_KEY'),
    /credentials/,
  );
  await assert.rejects(
    () => new relay.SecretStore(workerEnv).forPack(exoPack).get('EXOSCALE_API_SECRET'),
    /credentials/,
  );
  await assert.rejects(
    () => new relay.SecretStore(workerEnv).get('token'),
    /credentials/,
  );
  assert.equal(relay.envValue(workerEnv, 'POOLFUSE_PUBLIC_KEY'), '');
});

test('lazy *_FILE secrets rotate without restart, retain last good value, and fail fast when initially missing', async (t) => {
  const dir = join(scratch, 'file-rotation');
  await mkdir(dir, { recursive: true });
  const keyA = await generateSigningKey();
  const keyB = await generateSigningKey();

  const tokenFile = join(dir, 'token');
  const secretsFile = join(dir, 'secrets.json');
  const slotFile = join(dir, 'apikey');
  const pubKeyFile = join(dir, 'pubkey');
  const connIdFile = join(dir, 'connid');
  const emergencyFile = join(dir, 'emergency');
  const missingFile = join(dir, 'does-not-exist');
  const emptyFile = join(dir, 'empty');

  await writeFile(tokenFile, 'tok-v1\n');
  await writeFile(secretsFile, JSON.stringify({ EXOSCALE_API_KEY: 'ek-1' }));
  await writeFile(slotFile, 'ak-1\n');
  await writeFile(pubKeyFile, `${keyA.publicKeyBase64}\n`);
  await writeFile(connIdFile, `${connectionId}\n`);
  await writeFile(emergencyFile, 'emg-first-' + 'a'.repeat(20) + '\n');
  await writeFile(emptyFile, '   \n');

  // Fail fast at boot for missing or empty explicitly configured *_FILE vars.
  assert.throws(
    () => relay.readConfig(baseNodeEnv(keyA.publicKeyBase64, { CLOUD_API_TOKEN_FILE: missingFile })),
    /cannot read CLOUD_API_TOKEN_FILE/,
  );
  assert.throws(
    () => relay.readConfig(baseNodeEnv(keyA.publicKeyBase64, { CLOUD_API_TOKEN_FILE: emptyFile })),
    /CLOUD_API_TOKEN_FILE is empty/,
  );
  assert.throws(
    () =>
      relay.readConfig(
        baseNodeEnv(keyA.publicKeyBase64, {
          POOLFUSE_PUBLIC_KEY: undefined,
          POOLFUSE_PUBLIC_KEY_FILE: missingFile,
        }),
      ),
    /cannot read POOLFUSE_PUBLIC_KEY_FILE/,
  );
  const apiKeyPack = makePackWithAuth({
    kind: 'apikey-exchange',
    tokenUrl: `${iamOrigin}/identity/token`,
    secret: 'apikey',
    grantType: 'urn:fixture:apikey',
    keyField: 'apikey',
    header: 'authorization',
    prefix: 'Bearer ',
  });
  assert.throws(
    () =>
      relay.readConfig(
        baseNodeEnv(keyA.publicKeyBase64, {
          RELAY_PACK: JSON.stringify(apiKeyPack),
          CLOUD_API_APIKEY_FILE: missingFile,
        }),
      ),
    /cannot read CLOUD_API_APIKEY_FILE/,
  );

  // Live relay server rotation of CLOUD_API_TOKEN_FILE and POOLFUSE_RELAY_EMERGENCY_TOKEN_FILE.
  const observedAuth = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (input, init = {}) => {
    const url = new URL(input instanceof Request ? input.url : input);
    if (url.origin === nativeOrigin) {
      observedAuth.push(new Headers(init.headers).get('authorization'));
      return Response.json({ servers: [], meta: { pagination: { next_page: null } } });
    }
    return realFetch(input, init);
  };
  t.after(() => {
    globalThis.fetch = realFetch;
  });

  const dbPath = join(dir, 'relay.sqlite');
  const cfg = relay.readConfig({
    PROVIDER: 'acme',
    CLOUD_API_ORIGIN: nativeOrigin,
    RELAY_PACK: packBindings('acme').RELAY_PACK,
    ALLOWED_PLANS: '118',
    ALLOWED_REGIONS: 'hel1',
    REQUIRED_LABEL: 'managed-by=monovps',
    SENTINEL_ID: '91',
    POOLFUSE_PUBLIC_KEY_FILE: pubKeyFile,
    POOLFUSE_CONNECTION_ID_FILE: connIdFile,
    POOLFUSE_RELAY_EMERGENCY_TOKEN_FILE: emergencyFile,
    CLOUD_API_TOKEN_FILE: tokenFile,
    CLOUD_API_SECRETS_FILE: secretsFile,
    CLOUD_API_APIKEY_FILE: slotFile,
    HOST: '127.0.0.1',
    PORT: '0',
    RELAY_DB_PATH: dbPath,
  });

  const started = await relay.startRelay(cfg, { drainMs: 0 });
  t.after(() => started.close());
  const baseUrl = `http://127.0.0.1:${started.address().port}`;

  // Initial emergency reap with v1 emergency token sends tok-v1 upstream.
  const emgV1 = 'emg-first-' + 'a'.repeat(20);
  const emgV2 = 'emg-second-' + 'b'.repeat(20);
  const reap1 = await fetch(`${baseUrl}${emergencyPath}`, {
    method: 'POST',
    headers: { [emergencyHeader]: emgV1 },
  });
  assert.equal(reap1.status, 200);
  assert.equal(observedAuth.at(-1), 'Bearer tok-v1');

  // Rotate token, emergency token, and public key on disk without restarting.
  await writeFile(tokenFile, 'tok-v2\n');
  await writeFile(emergencyFile, `${emgV2}\n`);
  await writeFile(pubKeyFile, `${keyB.publicKeyBase64}\n`);

  const reapOld = await fetch(`${baseUrl}${emergencyPath}`, {
    method: 'POST',
    headers: { [emergencyHeader]: emgV1 },
  });
  assert.equal(reapOld.status, 401);

  const reap2 = await fetch(`${baseUrl}${emergencyPath}`, {
    method: 'POST',
    headers: { [emergencyHeader]: emgV2 },
  });
  assert.equal(reap2.status, 200);
  assert.equal(observedAuth.at(-1), 'Bearer tok-v2');

  const signedWithNewKey = await signedFetch(baseUrl, keyB, 'GET', leasesPath);
  assert.equal(signedWithNewKey.status, 200);

  // Mid-rotation empty, corrupt JSON, invalid key, or deleted file keeps last known good values.
  await writeFile(tokenFile, '   \n');
  await writeFile(emergencyFile, '');
  await writeFile(pubKeyFile, 'not-valid-base64!!!');
  await writeFile(secretsFile, '{broken-json');
  await unlink(connIdFile);

  const reapRetained = await fetch(`${baseUrl}${emergencyPath}`, {
    method: 'POST',
    headers: { [emergencyHeader]: emgV2 },
  });
  assert.equal(reapRetained.status, 200);
  assert.equal(observedAuth.at(-1), 'Bearer tok-v2');
  assert.equal(relay.relayPin(cfg.relay).publicKey, keyB.publicKeyBase64);
  assert.equal(relay.relayPin(cfg.relay).connectionId, connectionId);
  assert.equal(cfg.relay.CLOUD_API_SECRETS, JSON.stringify({ EXOSCALE_API_KEY: 'ek-1' }));

  // Subsequent valid JSON rotation takes effect cleanly.
  await writeFile(secretsFile, JSON.stringify({ EXOSCALE_API_KEY: 'ek-2' }));
  assert.equal(cfg.relay.CLOUD_API_SECRETS, JSON.stringify({ EXOSCALE_API_KEY: 'ek-2' }));

  // AccessTokenCache rotates cleanly when CLOUD_API_APIKEY_FILE changes (cache key digests value).
  const exchangedKeys = [];
  const tokenCache = new relay.AccessTokenCache(() => 1_700_000_000_000);
  const apiKeyAuth = relay.packAuth(apiKeyPack);
  const apiKeyDeps = {
    secrets: new relay.SecretStore(cfg.relay).forPack(apiKeyPack),
    tokens: tokenCache,
    origins: relay.originPolicy({ CLOUD_API_ORIGIN: nativeOrigin, TOKEN_ORIGIN: iamOrigin }),
    packHash: 'h'.repeat(64),
    now: () => 1_700_000_000_000,
    fetch: async (_url, init) => {
      const params = new URLSearchParams(init.body);
      const seenKey = params.get('apikey');
      exchangedKeys.push(seenKey);
      return Response.json({ access_token: `issued-for-${seenKey}`, expires_in: 3600 });
    },
  };
  const auth1 = await relay.authorize(
    apiKeyAuth,
    { method: 'GET', url: new URL(`${nativeOrigin}/v1/servers`), body: '', contentType: null },
    apiKeyDeps,
  );
  const auth1Cached = await relay.authorize(
    apiKeyAuth,
    { method: 'GET', url: new URL(`${nativeOrigin}/v1/servers`), body: '', contentType: null },
    apiKeyDeps,
  );
  assert.equal(auth1.headers.authorization, 'Bearer issued-for-ak-1');
  assert.equal(auth1Cached.headers.authorization, 'Bearer issued-for-ak-1');
  assert.deepEqual(exchangedKeys, ['ak-1']);

  await writeFile(slotFile, 'ak-2\n');
  const auth2 = await relay.authorize(
    apiKeyAuth,
    { method: 'GET', url: new URL(`${nativeOrigin}/v1/servers`), body: '', contentType: null },
    apiKeyDeps,
  );
  assert.equal(auth2.headers.authorization, 'Bearer issued-for-ak-2');
  assert.deepEqual(exchangedKeys, ['ak-1', 'ak-2']);

  // oauth-client-credentials rotates cleanly when either clientId or clientSecret file changes.
  const ccIdFile = join(dir, 'bb-id');
  const ccSecretFile = join(dir, 'bb-sec');
  await writeFile(ccIdFile, 'cid-1\n');
  await writeFile(ccSecretFile, 'csec-1\n');
  const ccPack = makePackWithAuth({
    kind: 'oauth-client-credentials',
    tokenUrl: `${iamOrigin}/oauth/token`,
    clientId: 'BRIGHTBOX_CLIENT_ID',
    clientSecret: 'BRIGHTBOX_CLIENT_SECRET',
    clientAuth: 'body',
    scope: null,
    header: 'authorization',
    prefix: 'Bearer ',
  });
  const ccCfg = relay.readConfig(
    baseNodeEnv(keyA.publicKeyBase64, {
      RELAY_PACK: JSON.stringify(ccPack),
      BRIGHTBOX_CLIENT_ID_FILE: ccIdFile,
      BRIGHTBOX_CLIENT_SECRET_FILE: ccSecretFile,
    }),
  );
  const ccExchanges = [];
  const ccDeps = {
    secrets: new relay.SecretStore(ccCfg.relay).forPack(ccPack),
    tokens: new relay.AccessTokenCache(() => 1_700_000_000_000),
    origins: relay.originPolicy({ CLOUD_API_ORIGIN: nativeOrigin, TOKEN_ORIGIN: iamOrigin }),
    packHash: 'c'.repeat(64),
    now: () => 1_700_000_000_000,
    fetch: async (_url, init) => {
      const params = new URLSearchParams(init.body);
      const tag = `${params.get('client_id')}:${params.get('client_secret')}`;
      ccExchanges.push(tag);
      return Response.json({ access_token: `cc-${tag}`, expires_in: 3600 });
    },
  };
  const ccAuth = relay.packAuth(ccPack);
  const ccReq = { method: 'GET', url: new URL(`${nativeOrigin}/v1/servers`), body: '', contentType: null };
  assert.equal((await relay.authorize(ccAuth, ccReq, ccDeps)).headers.authorization, 'Bearer cc-cid-1:csec-1');
  assert.equal((await relay.authorize(ccAuth, ccReq, ccDeps)).headers.authorization, 'Bearer cc-cid-1:csec-1');
  assert.deepEqual(ccExchanges, ['cid-1:csec-1']);

  await writeFile(ccSecretFile, 'csec-2\n');
  assert.equal((await relay.authorize(ccAuth, ccReq, ccDeps)).headers.authorization, 'Bearer cc-cid-1:csec-2');
  await writeFile(ccIdFile, 'cid-2\n');
  assert.equal((await relay.authorize(ccAuth, ccReq, ccDeps)).headers.authorization, 'Bearer cc-cid-2:csec-2');
  assert.deepEqual(ccExchanges, ['cid-1:csec-1', 'cid-1:csec-2', 'cid-2:csec-2']);

  // oauth-jwt-exchange retains last good JSON object on truncated mid-write rotation and
  // rotates cleanly in AccessTokenCache when replaced with a new service-account JSON.
  async function generateServiceAccountJson(email) {
    const rsa = await crypto.subtle.generateKey(
      {
        name: 'RSASSA-PKCS1-v1_5',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256',
      },
      true,
      ['sign', 'verify'],
    );
    const pkcs8 = Buffer.from(await crypto.subtle.exportKey('pkcs8', rsa.privateKey)).toString('base64');
    const lines = pkcs8.match(/.{1,64}/g).join('\n');
    const pemHeader = '-----' + 'BEGIN PRIVATE KEY' + '-----';
    const pemFooter = '-----' + 'END PRIVATE KEY' + '-----';
    return JSON.stringify({
      client_email: email,
      private_key: `${pemHeader}\n${lines}\n${pemFooter}\n`,
    });
  }
  const saFile = join(dir, 'gcp-sa.json');
  const sa1 = await generateServiceAccountJson('sa1@example.test');
  const sa2 = await generateServiceAccountJson('sa2@example.test');
  await writeFile(saFile, sa1);
  const jwtPack = makePackWithAuth({
    kind: 'oauth-jwt-exchange',
    tokenUrl: `${iamOrigin}/token`,
    serviceAccount: 'GCP_SERVICE_ACCOUNT_JSON',
    scope: 'compute',
    audience: `${iamOrigin}/token`,
    assertionSeconds: 3600,
    header: 'authorization',
    prefix: 'Bearer ',
  });
  const jwtCfg = relay.readConfig(
    baseNodeEnv(keyA.publicKeyBase64, {
      RELAY_PACK: JSON.stringify(jwtPack),
      GCP_SERVICE_ACCOUNT_JSON_FILE: saFile,
    }),
  );
  const jwtExchanges = [];
  const jwtDeps = {
    secrets: new relay.SecretStore(jwtCfg.relay).forPack(jwtPack),
    tokens: new relay.AccessTokenCache(() => 1_700_000_000_000),
    origins: relay.originPolicy({ CLOUD_API_ORIGIN: nativeOrigin, TOKEN_ORIGIN: iamOrigin }),
    packHash: 'j'.repeat(64),
    now: () => 1_700_000_000_000,
    fetch: async (_url, init) => {
      const assertion = new URLSearchParams(init.body).get('assertion');
      const payload = JSON.parse(Buffer.from(assertion.split('.')[1], 'base64url').toString('utf8'));
      jwtExchanges.push(payload.iss);
      return Response.json({ access_token: `jwt-${payload.iss}`, expires_in: 3600 });
    },
  };
  const jwtAuth = relay.packAuth(jwtPack);
  assert.equal((await relay.authorize(jwtAuth, ccReq, jwtDeps)).headers.authorization, 'Bearer jwt-sa1@example.test');
  assert.equal((await relay.authorize(jwtAuth, ccReq, jwtDeps)).headers.authorization, 'Bearer jwt-sa1@example.test');
  assert.deepEqual(jwtExchanges, ['sa1@example.test']);

  // Truncated invalid JSON mid-write retains last known good JSON object.
  await writeFile(saFile, '{"client_email":"partial');
  assert.equal(jwtCfg.relay.GCP_SERVICE_ACCOUNT_JSON, sa1);
  assert.equal((await relay.authorize(jwtAuth, ccReq, jwtDeps)).headers.authorization, 'Bearer jwt-sa1@example.test');
  assert.deepEqual(jwtExchanges, ['sa1@example.test']);

  // Completed atomic rotation to a new service-account JSON triggers a fresh exchange.
  await writeFile(saFile, sa2);
  assert.equal((await relay.authorize(jwtAuth, ccReq, jwtDeps)).headers.authorization, 'Bearer jwt-sa2@example.test');
  assert.deepEqual(jwtExchanges, ['sa1@example.test', 'sa2@example.test']);
});

test('a broken pack does not stop the reaper from booting and reaping overdue leases', async (t) => {
  const dir = join(scratch, 'broken-pack-reaper');
  await mkdir(dir, { recursive: true });
  const key = await generateSigningKey();
  const dbPath = join(dir, 'relay.sqlite');
  const leaseId = 'l' + 'b'.repeat(31);
  const scwPack = makePackWithAuth({
    kind: 'bearer',
    secret: 'SCW_SECRET_KEY',
    header: 'x-auth-token',
    prefix: '',
  });
  const serverState = { alive: true, seenToken: null, deletes: 0 };

  const realFetch = globalThis.fetch;
  globalThis.fetch = async (input, init = {}) => {
    const url = new URL(input instanceof Request ? input.url : input);
    if (url.origin !== nativeOrigin) return realFetch(input, init);
    const method = (init.method ?? 'GET').toUpperCase();
    serverState.seenToken = new Headers(init.headers).get('x-auth-token');
    if (url.pathname === '/v1/images/101')
      return Response.json({ image: { id: 101, type: 'system' } });
    if (url.pathname === '/v1/servers' && method === 'POST') {
      return Response.json({ server: { id: 41, ...JSON.parse(init.body) } }, { status: 201 });
    }
    if (url.pathname === '/v1/servers' && method === 'GET') {
      const selector = url.searchParams.get('label_selector') ?? '';
      const owner = selector.startsWith('mcbp-lease=') ? selector.slice('mcbp-lease='.length) : null;
      const rows = serverState.alive && (!owner || owner === leaseId)
        ? [{ id: 41, labels: { 'managed-by': 'monovps', 'mcbp-lease': leaseId } }]
        : [];
      return Response.json({ servers: rows, meta: { pagination: { next_page: null } } });
    }
    if (url.pathname === '/v1/servers/41' && method === 'DELETE') {
      serverState.deletes += 1;
      serverState.alive = false;
      return new Response(null, { status: 204 });
    }
    if (url.pathname === '/v1/servers/41' && method === 'GET') {
      if (!serverState.alive) return new Response(null, { status: 404 });
      return Response.json({
        server: { id: 41, labels: { 'managed-by': 'monovps', 'mcbp-lease': leaseId } },
      });
    }
    return new Response(null, { status: 404 });
  };
  t.after(() => {
    globalThis.fetch = realFetch;
  });

  // First boot with a valid pack using flat env SCW_SECRET_KEY to persist an active lease.
  const validCfg = relay.readConfig(
    baseNodeEnv(key.publicKeyBase64, {
      RELAY_PACK: JSON.stringify(scwPack),
      SCW_SECRET_KEY: 'scw-reap-key',
      HOST: '127.0.0.1',
      PORT: '0',
      RELAY_DB_PATH: dbPath,
    }),
  );
  const first = await relay.startRelay(validCfg, { drainMs: 0 });
  let firstClosed = false;
  const closeFirst = async () => {
    if (firstClosed) return;
    firstClosed = true;
    await first.close();
  };
  t.after(closeFirst);
  const firstUrl = `http://127.0.0.1:${first.address().port}`;
  const created = await signedFetch(firstUrl, key, 'POST', leasesPath, {
    leaseId,
    requestId: 'r' + '1'.repeat(62),
    keyLineage: 'lineage',
    ttlSeconds: 900,
    reserve: { currency: 'USD', hourlyMicros: 12_000, reservedMicros: 12_000, maxMicros: 50_000 },
    create: {
      name: `mcbp-lease-${leaseId.slice(1)}`,
      flavor: '118',
      zone: 'hel1',
      image: 101,
      ssh_keys: [12],
      labels: { 'managed-by': 'monovps', 'mcbp-owner': 'm' + 'a'.repeat(62), 'mcbp-lease': leaseId },
    },
  });
  assert.equal(created.status, 201, JSON.stringify(created.data));
  const past = Date.now() - 10_000;
  first.storage.sql.exec(
    'UPDATE leases SET expiresAt = ?, nextAttemptAt = ? WHERE leaseId = ?',
    past,
    past,
    leaseId,
  );
  await closeFirst();

  // Second boot with a broken pack AND no CLOUD_API_TOKEN/CLOUD_API_SECRETS (only flat slot env).
  const brokenCfg = relay.readConfig(
    baseNodeEnv(key.publicKeyBase64, {
      RELAY_PACK: '{broken-json',
      SCW_SECRET_KEY: 'scw-reap-key',
      HOST: '127.0.0.1',
      PORT: '0',
      RELAY_DB_PATH: dbPath,
    }),
  );
  const second = await relay.startRelay(brokenCfg, { drainMs: 0 });
  t.after(() => second.close());

  // The sweep reaped the overdue lease before listening, using the stored pack and flat slot.
  assert.equal(serverState.alive, false);
  assert.equal(serverState.deletes, 1);
  assert.equal(serverState.seenToken, 'scw-reap-key');
  const row = second.storage.sql.exec('SELECT state FROM leases WHERE leaseId = ?', leaseId).one();
  assert.equal(row.state, 'deleted');
});

test('server and sqlite-storage error logs never emit raw error.message strings', async (t) => {
  const secretText = 'ultra-sensitive-upstream-body-987654';
  const richError = Object.assign(new TypeError(secretText), { code: 'SQLITE_IOERR' });
  assert.deepEqual(relay.safeErrorLog(richError), { error: 'TypeError', code: 'SQLITE_IOERR' });
  assert.deepEqual(relay.safeErrorLog(secretText), { error: 'Error' });
  assert.deepEqual(
    relay.safeErrorLog(Object.assign(new Error(secretText), { code: `bad code ${secretText}` })),
    { error: 'Error' },
  );

  // Capture console.error across SqliteRelayStorage.fire() and startRelay() default onError.
  const captured = [];
  const origError = console.error;
  console.error = (...args) => captured.push(args);
  t.after(() => {
    console.error = origError;
  });

  // 1) SqliteRelayStorage.fire() handler failure and retry persistence failure.
  const storage = relay.openStorage(':memory:');
  storage.metaPutSync = () => {
    throw Object.assign(new Error(secretText), { code: 'SQLITE_FULL' });
  };
  storage.handler = async () => {
    throw richError;
  };
  await storage.fire();
  storage.close();

  // 2) startRelay() default onError on a request that triggers an internal exception (invalid Host).
  const key = await generateSigningKey();
  const cfg = relay.readConfig(
    baseNodeEnv(key.publicKeyBase64, {
      RELAY_PACK: packBindings('acme').RELAY_PACK,
      CLOUD_API_TOKEN: 'tok-v1',
      HOST: '127.0.0.1',
      PORT: '0',
      RELAY_DB_PATH: join(scratch, 'log-sanitize.sqlite'),
    }),
  );
  const started = await relay.startRelay(cfg, { drainMs: 0 });
  t.after(() => started.close());
  const net = await import('node:net');
  await new Promise((resolve) => {
    const socket = net.createConnection({ host: '127.0.0.1', port: started.address().port }, () => {
      socket.write(`GET /v1/monovps/leases HTTP/1.1\r\nHost: bad!${secretText}\r\nConnection: close\r\n\r\n`);
    });
    socket.on('data', () => {});
    socket.on('end', resolve);
    socket.on('error', resolve);
  });

  // 3) acquireDatabaseLock() failure path when opening the .lock file fails inside the try block.
  const lockDir = join(scratch, `lock-dir-${secretText}`);
  await mkdir(join(lockDir, 'relay.sqlite.lock'), { recursive: true });
  assert.throws(
    () => relay.acquireDatabaseLock(join(lockDir, 'relay.sqlite')),
    (err) => {
      assert.equal(err.message.includes(secretText), false);
      assert.match(err.message, /^cannot lock relay database \(/);
      return true;
    },
  );

  const flattened = JSON.stringify(captured);
  assert.equal(flattened.includes(secretText), false, `secret leaked in logs: ${flattened}`);
  assert.ok(captured.some((entry) => entry[0] === 'lease_reaper_failed' && entry[1]?.code === 'SQLITE_IOERR'));
  assert.ok(
    captured.some(
      (entry) => entry[0] === 'lease_reaper_retry_persist_failed' && entry[1]?.code === 'SQLITE_FULL',
    ),
  );
  assert.ok(
    captured.some((entry) => entry[0] === 'relay_request_failed' && entry[1]?.error === 'Error'),
  );
});
