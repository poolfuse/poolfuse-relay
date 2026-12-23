import { readFileSync } from 'node:fs';
import { configurationWarnings, guardrails, sentinelId } from '../src/policy.ts';
import { originPolicy, parseSecrets } from '../src/auth.ts';
import {
  bytes,
  keyIdPattern,
  leaseTtlBounds,
  maxLeaseTtlSeconds,
  providerSlug,
} from '../src/protocol.ts';

const required = ['ALLOWED_PLANS', 'ALLOWED_REGIONS', 'REQUIRED_LABEL', 'CLOUD_API_ORIGIN'];

// POOLFUSE_* names win; the legacy MONOVPS_* and OPERATOR_EMERGENCY_TOKEN names are read
// when the PoolFuse names are unset, so an existing relay deployment keeps working.
const publicKeyNames = ['POOLFUSE_PUBLIC_KEY', 'MONOVPS_PUBLIC_KEY'];
const connectionIdNames = ['POOLFUSE_CONNECTION_ID', 'MONOVPS_CONNECTION_ID'];
const emergencyTokenNames = [
  'POOLFUSE_RELAY_EMERGENCY_TOKEN',
  'OPERATOR_EMERGENCY_TOKEN',
  'MONOVPS_RELAY_EMERGENCY_TOKEN',
];

function firstValue(env, names) {
  for (const name of names) {
    const value = env[name]?.trim();
    if (value) return value;
  }
  return undefined;
}

function origin(value, name) {
  if (value === undefined || value === '') throw new Error(`${name} is required`);
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`${name} must be a URL origin, for example https://example.com`);
  }
  if (
    url.protocol !== 'https:' ||
    url.pathname !== '/' ||
    url.search ||
    url.hash ||
    url.username ||
    url.password
  )
    throw new Error(`${name} must be an https URL origin without a path, query or fragment`);
  return url.origin;
}

function publicOrigin(value) {
  if (value === undefined || value === '') return undefined;
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new Error('RELAY_PUBLIC_ORIGIN must be a URL origin, for example https://relay.example.test');
  }
  if (
    (url.protocol !== 'https:' && url.protocol !== 'http:') ||
    url.pathname !== '/' ||
    url.search ||
    url.hash
  )
    throw new Error('RELAY_PUBLIC_ORIGIN must be a URL origin without a path, query or fragment');
  return url.origin;
}

/**
 * The provider credentials this relay holds. A pack names the slots it needs; the single
 * 1.x token is the `token` slot, and `CLOUD_API_SECRETS` (inline JSON or a mounted file)
 * carries every named secret a multi-credential pack needs. No secret is ever logged.
 */
function providerSecrets(env) {
  const inline = env.CLOUD_API_SECRETS?.trim();
  const file = env.CLOUD_API_SECRETS_FILE?.trim();
  let value = inline;
  if (!value && file) {
    try {
      value = readFileSync(file, 'utf8').trim();
    } catch {
      throw new Error(`cannot read CLOUD_API_SECRETS_FILE: ${file}`);
    }
    if (!value) throw new Error(`CLOUD_API_SECRETS_FILE is empty: ${file}`);
  }
  let secrets;
  try {
    secrets = parseSecrets(value);
  } catch {
    throw new Error('CLOUD_API_SECRETS must be a JSON object of name -> secret strings');
  }
  const token = env.CLOUD_API_TOKEN?.trim() || readTokenFile(env.CLOUD_API_TOKEN_FILE);
  if (token && secrets.token === undefined) secrets = { ...secrets, token };
  if (Object.keys(secrets).length === 0)
    throw new Error('Set CLOUD_API_SECRETS (JSON) or CLOUD_API_TOKEN');
  // Only the names are printed; the values stay in memory and in the operator's own file.
  return { secrets: JSON.stringify(secrets), names: Object.keys(secrets).sort() };
}

function readTokenFile(value) {
  const file = value?.trim();
  if (!file) return undefined;
  let token;
  try {
    token = readFileSync(file, 'utf8').trim();
  } catch {
    throw new Error(`cannot read CLOUD_API_TOKEN_FILE: ${file}`);
  }
  if (!token) throw new Error(`CLOUD_API_TOKEN_FILE is empty: ${file}`);
  return token;
}

/** The pack is inline JSON (`RELAY_PACK`) or a file (`RELAY_PACK_FILE`); Docker uses the file. */
function relayPack(env) {
  const inline = env.RELAY_PACK?.trim();
  if (inline) return inline;
  const file = env.RELAY_PACK_FILE?.trim();
  // A missing or unreadable pack must not stop the reaper. The core reports the fault
  // and answers signed requests with 503 while it converges the leases it already owns.
  if (!file) return undefined;
  try {
    const payload = readFileSync(file, 'utf8').trim();
    return payload || undefined;
  } catch {
    return undefined;
  }
}

/**
 * Validate the environment before the relay opens the database or serves a request.
 * A misconfigured relay must fail at start, not at the first lease deadline. The pack's
 * own contents are checked by the core: a bad pack still boots and reaps.
 */
export function readConfig(env = process.env) {
  const provider = env.PROVIDER;
  if (!provider || !providerSlug.test(provider))
    throw new Error('PROVIDER must be a lowercase provider slug (a-z, 0-9, -)');
  for (const name of required)
    if (!env[name]) throw new Error(`${name} is required`);

  const publicKey = firstValue(env, publicKeyNames);
  if (!publicKey)
    throw new Error(`${publicKeyNames[0]} is required (legacy ${publicKeyNames[1]} is accepted)`);
  const connectionId = firstValue(env, connectionIdNames);
  if (!connectionId)
    throw new Error(
      `${connectionIdNames[0]} is required (legacy ${connectionIdNames[1]} is accepted)`,
    );
  const emergencyToken = firstValue(env, emergencyTokenNames);

  if (!keyIdPattern.test(connectionId))
    throw new Error(`${connectionIdNames[0]} must be 64 lowercase hex characters`);
  for (const encoded of publicKey.split(',').slice(0, 4)) {
    let raw;
    try {
      raw = bytes(encoded.trim());
    } catch {
      throw new Error(`${publicKeyNames[0]} must be base64 Ed25519 public keys, comma separated`);
    }
    if (raw.byteLength !== 32)
      throw new Error(`${publicKeyNames[0]} entries must be 32-byte Ed25519 public keys`);
  }

  let limits;
  try {
    limits = guardrails(env);
  } catch {
    throw new Error(
      'ALLOWED_PLANS, ALLOWED_REGIONS, MAX_PERSISTENT (0-100), MAX_LEASED (0-100), CREATES_PER_HOUR (1-1000), MAX_VOLUMES (0-100), MAX_VOLUME_GB (1-65536), MAX_HOURLY_MICRO_USD (1-100000000) and REQUIRED_LABEL are invalid',
    );
  }
  if (limits.plans.length === 0 || limits.regions.length === 0)
    throw new Error('ALLOWED_PLANS and ALLOWED_REGIONS must list at least one native ID');
  const ttl = leaseTtlBounds(env);
  if (
    !Number.isSafeInteger(ttl.min) ||
    ttl.min < 1 ||
    !Number.isSafeInteger(ttl.configuredMax) ||
    ttl.configuredMax < ttl.min ||
    ttl.configuredMax > maxLeaseTtlSeconds
  )
    throw new Error(
      `LEASE_MIN_TTL_SECONDS and LEASE_MAX_TTL_SECONDS must be integers with 1 <= min <= max <= ${maxLeaseTtlSeconds}`,
    );

  const credentials = providerSecrets(env);
  // Pinned exchange origins: a pack names a token URL, the deployment decides the hosts.
  const cloudApiOrigin = origin(env.CLOUD_API_ORIGIN, 'CLOUD_API_ORIGIN');
  try {
    originPolicy({
      CLOUD_API_ORIGIN: cloudApiOrigin,
      TOKEN_ORIGIN: env.TOKEN_ORIGIN,
      CATALOG_ORIGINS: env.CATALOG_ORIGINS,
    });
  } catch {
    throw new Error('TOKEN_ORIGIN and CATALOG_ORIGINS must be comma-separated https origins');
  }
  const port = Number(env.PORT ?? '8787');
  if (!Number.isSafeInteger(port) || port < 0 || port > 65535)
    throw new Error('PORT must be an integer between 0 and 65535');

  return {
    relay: {
      PROVIDER: provider,
      CLOUD_API_ORIGIN: cloudApiOrigin,
      RELAY_PACK: relayPack(env),
      ALLOWED_PLANS: env.ALLOWED_PLANS,
      ALLOWED_REGIONS: env.ALLOWED_REGIONS,
      MAX_PERSISTENT: String(limits.maxPersistent),
      MAX_LEASED: String(limits.maxLeased),
      CREATES_PER_HOUR: String(limits.createsPerHour),
      MAX_VOLUMES: String(limits.maxVolumes),
      MAX_VOLUME_GB: String(limits.maxVolumeGb),
      // A blank value is unset: `--env MAX_VOLUMES=` must not mean "zero volumes".
      ...(env.MAX_HOURLY_MICRO_USD?.trim()
        ? { MAX_HOURLY_MICRO_USD: env.MAX_HOURLY_MICRO_USD }
        : {}),
      ...(env.ALLOW_CONSOLE?.trim() ? { ALLOW_CONSOLE: env.ALLOW_CONSOLE } : {}),
      // The local emergency token is the operator's secret. It is read here only so the
      // Node runtime can serve the local reap endpoint; it is never persisted or sent.
      ...(emergencyToken ? { POOLFUSE_RELAY_EMERGENCY_TOKEN: emergencyToken } : {}),
      REQUIRED_LABEL: env.REQUIRED_LABEL,
      SENTINEL_ID: sentinelId(env),
      // The operator's own account organization, the only value a pack's `{organization}`
      // is filled from. It is a deployment fact, like `REQUIRED_LABEL`, never a secret.
      ...(env.ACCOUNT_ORGANIZATION?.trim()
        ? { ACCOUNT_ORGANIZATION: env.ACCOUNT_ORGANIZATION }
        : {}),
      POOLFUSE_PUBLIC_KEY: publicKey,
      POOLFUSE_CONNECTION_ID: connectionId,
      LEASE_MIN_TTL_SECONDS: String(ttl.min),
      LEASE_MAX_TTL_SECONDS: String(ttl.configuredMax),
      // Lease-only is the relay default; only an explicit `false` opts out, and a blank
      // value counts as unset.
      LEASE_ONLY: env.LEASE_ONLY?.trim() ? env.LEASE_ONLY : 'true',
      // Signed deadline extensions are on by default; only an explicit `false` opts out,
      // and a blank value counts as unset.
      LEASE_EXTENSIONS: env.LEASE_EXTENSIONS?.trim() ? env.LEASE_EXTENSIONS : 'true',
      // The breaker reads the same name in both runtimes. The local database has no
      // Cloudflare row-write ceiling, so only the Worker accumulates rows against it.
      ...(env.RELAY_DAILY_SQL_WRITE_LIMIT?.trim()
        ? { RELAY_DAILY_SQL_WRITE_LIMIT: env.RELAY_DAILY_SQL_WRITE_LIMIT }
        : {}),
      CLOUD_API_SECRETS: credentials.secrets,
      ...(env.TOKEN_ORIGIN ? { TOKEN_ORIGIN: env.TOKEN_ORIGIN } : {}),
      ...(env.CATALOG_ORIGINS ? { CATALOG_ORIGINS: env.CATALOG_ORIGINS } : {}),
    },
    limits,
    secretNames: credentials.names,
    warnings: configurationWarnings(env),
    host: env.HOST || '0.0.0.0',
    port,
    databasePath: env.RELAY_DB_PATH || 'relay-data/relay.sqlite',
    publicOrigin: publicOrigin(env.RELAY_PUBLIC_ORIGIN),
  };
}
