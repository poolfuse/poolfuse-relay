import { readFileSync } from 'node:fs';
import { configurationWarnings, guardrails, sentinelId } from '../src/policy.ts';
import {
  isDeniedSecretEnvName,
  lowercaseSlotAliases,
  maxSecretLength,
  originPolicy,
  parseSecrets,
  secretNamePattern,
  SecretStore,
} from '../src/auth.ts';
import { parseRelayPack } from '../src/pack.ts';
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
const publicKeySources = [
  { value: 'POOLFUSE_PUBLIC_KEY', file: 'POOLFUSE_PUBLIC_KEY_FILE' },
  { value: 'MONOVPS_PUBLIC_KEY', file: 'MONOVPS_PUBLIC_KEY_FILE' },
];
const connectionIdSources = [
  { value: 'POOLFUSE_CONNECTION_ID', file: 'POOLFUSE_CONNECTION_ID_FILE' },
  { value: 'MONOVPS_CONNECTION_ID', file: 'MONOVPS_CONNECTION_ID_FILE' },
];
const emergencyTokenSources = [
  { value: 'POOLFUSE_RELAY_EMERGENCY_TOKEN', file: 'POOLFUSE_RELAY_EMERGENCY_TOKEN_FILE' },
  { value: 'OPERATOR_EMERGENCY_TOKEN', file: 'OPERATOR_EMERGENCY_TOKEN_FILE' },
  { value: 'MONOVPS_RELAY_EMERGENCY_TOKEN', file: 'MONOVPS_RELAY_EMERGENCY_TOKEN_FILE' },
];

function stringValue(env, name) {
  if (!Object.hasOwn(env, name)) return undefined;
  const raw = env[name];
  if (typeof raw !== 'string') return undefined;
  const value = raw.trim();
  return value || undefined;
}

function isJsonObjectText(value) {
  if (!value.startsWith('{')) return false;
  try {
    const parsed = JSON.parse(value);
    return parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed);
  } catch {
    return false;
  }
}

/**
 * Lazy file-backed secret reader. Keeps the last known good value if a mounted secret
 * file becomes transiently empty, unreadable, or invalid during atomic rotation.
 * Throws on the first read when an explicitly configured file is missing, empty, or invalid.
 */
function createFileSecretReader(filePath, envName, validate, { preserveJsonObject = false } = {}) {
  let lastGood;
  let lastGoodWasJsonObject = false;
  return () => {
    let raw;
    try {
      raw = readFileSync(filePath, 'utf8').trim();
    } catch {
      if (lastGood !== undefined) return lastGood;
      throw new Error(`cannot read ${envName}: ${filePath}`);
    }
    if (!raw) {
      if (lastGood !== undefined) return lastGood;
      throw new Error(`${envName} is empty: ${filePath}`);
    }
    if (validate) {
      try {
        validate(raw);
      } catch (error) {
        if (lastGood !== undefined) return lastGood;
        throw error;
      }
    }
    const nextIsJsonObject = preserveJsonObject && isJsonObjectText(raw);
    if (preserveJsonObject && lastGood !== undefined && lastGoodWasJsonObject && !nextIsJsonObject)
      return lastGood;
    lastGood = raw;
    lastGoodWasJsonObject = nextIsJsonObject;
    return raw;
  };
}

function defineLazyValue(target, key, reader) {
  Object.defineProperty(target, key, {
    enumerable: true,
    configurable: true,
    get: reader,
  });
}

function resolveEnvOrFile(env, sources, validate) {
  for (const source of sources) {
    const inline = stringValue(env, source.value);
    if (inline !== undefined) {
      if (validate) validate(inline, source.value);
      return { initial: inline, read: null };
    }
    const file = stringValue(env, source.file);
    if (file !== undefined) {
      const read = createFileSecretReader(
        file,
        source.file,
        validate ? (value) => validate(value, source.file) : undefined,
      );
      const initial = read();
      return { initial, read };
    }
  }
  return undefined;
}

function validatePublicKey(value) {
  for (const encoded of value.split(',').slice(0, 4)) {
    let raw;
    try {
      raw = bytes(encoded.trim());
    } catch {
      throw new Error('POOLFUSE_PUBLIC_KEY must be base64 Ed25519 public keys, comma separated');
    }
    if (raw.byteLength !== 32)
      throw new Error('POOLFUSE_PUBLIC_KEY entries must be 32-byte Ed25519 public keys');
  }
}

function validateConnectionId(value) {
  if (!keyIdPattern.test(value))
    throw new Error('POOLFUSE_CONNECTION_ID must be 64 lowercase hex characters');
}

function validateSecretValue(value, name) {
  if (value.length === 0 || value.length > maxSecretLength)
    throw new Error(`${name} must be a non-empty secret of at most ${maxSecretLength} characters`);
}

function validateSecretsJson(value) {
  try {
    return parseSecrets(value);
  } catch {
    throw new Error('CLOUD_API_SECRETS must be a JSON object of name -> secret strings');
  }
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
 * The pack is inline JSON (`RELAY_PACK`) or a file (`RELAY_PACK_FILE`); Docker uses the file.
 * A missing or unreadable pack must not stop the reaper. The core reports the fault
 * and answers signed requests with 503 while it converges the leases it already owns.
 */
function relayPack(env) {
  const inline = stringValue(env, 'RELAY_PACK');
  if (inline) return inline;
  const file = stringValue(env, 'RELAY_PACK_FILE');
  if (!file) return undefined;
  try {
    const payload = readFileSync(file, 'utf8').trim();
    return payload || undefined;
  } catch {
    return undefined;
  }
}

function tryParsePlainPack(raw) {
  if (!raw || raw.startsWith('gz1:')) return null;
  try {
    return parseRelayPack(raw);
  } catch {
    return null;
  }
}

/**
 * Attach lazy provider credentials to the relay env object:
 * - `CLOUD_API_SECRETS` / `CLOUD_API_SECRETS_FILE` (validated JSON map)
 * - `CLOUD_API_TOKEN` / `CLOUD_API_TOKEN_FILE` (kept separate so file rotation stays live)
 * - Non-denied flat `<SLOT>` env vars and lazy `<SLOT>_FILE` readers
 *
 * A missing or broken pack never prevents the reaper from starting: declared pack slots
 * are checked eagerly only when a plain-JSON pack parses cleanly, and missing secrets
 * otherwise fail closed inside `SecretStore.get()`. No secret value is ever logged.
 */
function attachProviderCredentials(env, target, rawPack) {
  const secretNames = new Set();
  const warnings = [];
  let initialMap = Object.create(null);

  const secretsSource = resolveEnvOrFile(
    env,
    [{ value: 'CLOUD_API_SECRETS', file: 'CLOUD_API_SECRETS_FILE' }],
    (value) => {
      validateSecretsJson(value);
    },
  );
  if (secretsSource) {
    initialMap = validateSecretsJson(secretsSource.initial);
    for (const name of Object.keys(initialMap)) secretNames.add(name);
    if (secretsSource.read) defineLazyValue(target, 'CLOUD_API_SECRETS', secretsSource.read);
    else target.CLOUD_API_SECRETS = secretsSource.initial;
  }

  const tokenSource = resolveEnvOrFile(
    env,
    [{ value: 'CLOUD_API_TOKEN', file: 'CLOUD_API_TOKEN_FILE' }],
    validateSecretValue,
  );
  if (tokenSource) {
    secretNames.add('token');
    if (tokenSource.read) defineLazyValue(target, 'CLOUD_API_TOKEN', tokenSource.read);
    else target.CLOUD_API_TOKEN = tokenSource.initial;
  }

  const slotFileReaders = new Map();
  for (const key of Object.keys(env)) {
    if (key.endsWith('_FILE')) {
      const slot = key.slice(0, -5);
      if (!secretNamePattern.test(slot) || isDeniedSecretEnvName(slot) || slot === 'token') continue;
      if (stringValue(env, slot) !== undefined) continue;
      const file = stringValue(env, key);
      if (!file) continue;
      const read = createFileSecretReader(file, key, (value) => validateSecretValue(value, key), {
        preserveJsonObject: true,
      });
      slotFileReaders.set(slot, read);
      defineLazyValue(target, slot, read);
      continue;
    }
    if (!secretNamePattern.test(key) || isDeniedSecretEnvName(key) || key === 'token') continue;
    const value = stringValue(env, key);
    if (value !== undefined) target[key] = value;
  }

  const parsedPack = tryParsePlainPack(rawPack);
  if (parsedPack) {
    const missing = [];
    for (const slot of SecretStore.names(parsedPack)) {
      if (isDeniedSecretEnvName(slot)) continue;
      if (initialMap[slot] !== undefined) continue;
      if (slot === 'token') {
        if (!tokenSource) missing.push(slot);
        continue;
      }
      const candidates = Object.hasOwn(lowercaseSlotAliases, slot)
        ? [slot, lowercaseSlotAliases[slot]]
        : [slot];
      let resolved = false;
      for (const candidate of candidates) {
        if (isDeniedSecretEnvName(candidate)) continue;
        if (stringValue(env, candidate) !== undefined) {
          secretNames.add(candidate);
          resolved = true;
          break;
        }
        const reader = slotFileReaders.get(candidate);
        if (reader) {
          // Eagerly read an explicitly configured file for an active pack slot so a
          // missing or empty path fails fast at boot.
          reader();
          secretNames.add(candidate);
          resolved = true;
          break;
        }
      }
      if (!resolved) missing.push(slot);
    }
    if (missing.length > 0 && secretNames.size === 0) {
      warnings.push(
        `No provider credentials found for pack slot(s): ${missing.join(', ')}. Provider requests will fail closed until supplied.`,
      );
    }
  } else if (secretNames.size === 0) {
    warnings.push(
      'No CLOUD_API_TOKEN or CLOUD_API_SECRETS configured at boot; flat pack-declared slot env/file vars will be resolved on demand.',
    );
  }

  return { names: [...secretNames].sort(), warnings };
}

/**
 * Validate the environment before the relay opens the database or serves a request.
 * A misconfigured relay must fail at start, not at the first lease deadline. The pack's
 * own contents are checked by the core: a bad pack still boots and reaps.
 */
export function readConfig(env = process.env) {
  const provider = stringValue(env, 'PROVIDER');
  if (!provider || !providerSlug.test(provider))
    throw new Error('PROVIDER must be a lowercase provider slug (a-z, 0-9, -)');
  for (const name of required)
    if (!stringValue(env, name)) throw new Error(`${name} is required`);

  const publicKey = resolveEnvOrFile(env, publicKeySources, validatePublicKey);
  if (!publicKey)
    throw new Error('POOLFUSE_PUBLIC_KEY is required (legacy MONOVPS_PUBLIC_KEY is accepted)');
  const connectionId = resolveEnvOrFile(env, connectionIdSources, validateConnectionId);
  if (!connectionId)
    throw new Error('POOLFUSE_CONNECTION_ID is required (legacy MONOVPS_CONNECTION_ID is accepted)');
  const emergencyToken = resolveEnvOrFile(env, emergencyTokenSources, validateSecretValue);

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

  // Pinned exchange origins: a pack names a token URL, the deployment decides the hosts.
  const cloudApiOrigin = origin(stringValue(env, 'CLOUD_API_ORIGIN'), 'CLOUD_API_ORIGIN');
  try {
    originPolicy({
      CLOUD_API_ORIGIN: cloudApiOrigin,
      TOKEN_ORIGIN: stringValue(env, 'TOKEN_ORIGIN'),
      CATALOG_ORIGINS: stringValue(env, 'CATALOG_ORIGINS'),
    });
  } catch {
    throw new Error('TOKEN_ORIGIN and CATALOG_ORIGINS must be comma-separated https origins');
  }
  const port = Number(stringValue(env, 'PORT') ?? '8787');
  if (!Number.isSafeInteger(port) || port < 0 || port > 65535)
    throw new Error('PORT must be an integer between 0 and 65535');

  const rawPack = relayPack(env);
  const relay = {
    PROVIDER: provider,
    CLOUD_API_ORIGIN: cloudApiOrigin,
    RELAY_PACK: rawPack,
    ALLOWED_PLANS: env.ALLOWED_PLANS,
    ALLOWED_REGIONS: env.ALLOWED_REGIONS,
    MAX_PERSISTENT: String(limits.maxPersistent),
    MAX_LEASED: String(limits.maxLeased),
    CREATES_PER_HOUR: String(limits.createsPerHour),
    MAX_VOLUMES: String(limits.maxVolumes),
    MAX_VOLUME_GB: String(limits.maxVolumeGb),
    // A blank value is unset: `--env MAX_VOLUMES=` must not mean "zero volumes".
    ...(stringValue(env, 'MAX_HOURLY_MICRO_USD')
      ? { MAX_HOURLY_MICRO_USD: env.MAX_HOURLY_MICRO_USD }
      : {}),
    ...(stringValue(env, 'ALLOW_CONSOLE') ? { ALLOW_CONSOLE: env.ALLOW_CONSOLE } : {}),
    REQUIRED_LABEL: env.REQUIRED_LABEL,
    SENTINEL_ID: sentinelId(env),
    // The operator's own account organization, the only value a pack's `{organization}`
    // is filled from. It is a deployment fact, like `REQUIRED_LABEL`, never a secret.
    ...(stringValue(env, 'ACCOUNT_ORGANIZATION')
      ? { ACCOUNT_ORGANIZATION: env.ACCOUNT_ORGANIZATION }
      : {}),
    LEASE_MIN_TTL_SECONDS: String(ttl.min),
    LEASE_MAX_TTL_SECONDS: String(ttl.configuredMax),
    // Lease-only is the relay default; only an explicit `false` opts out, and a blank
    // value counts as unset.
    LEASE_ONLY: stringValue(env, 'LEASE_ONLY') ? env.LEASE_ONLY : 'true',
    // Signed deadline extensions are on by default; only an explicit `false` opts out,
    // and a blank value counts as unset.
    LEASE_EXTENSIONS: stringValue(env, 'LEASE_EXTENSIONS') ? env.LEASE_EXTENSIONS : 'true',
    // The breaker reads the same name in both runtimes. The local database has no
    // Cloudflare row-write ceiling, so only the Worker accumulates rows against it.
    ...(stringValue(env, 'RELAY_DAILY_SQL_WRITE_LIMIT')
      ? { RELAY_DAILY_SQL_WRITE_LIMIT: env.RELAY_DAILY_SQL_WRITE_LIMIT }
      : {}),
    ...(stringValue(env, 'TOKEN_ORIGIN') ? { TOKEN_ORIGIN: env.TOKEN_ORIGIN } : {}),
    ...(stringValue(env, 'CATALOG_ORIGINS') ? { CATALOG_ORIGINS: env.CATALOG_ORIGINS } : {}),
  };

  if (publicKey.read) defineLazyValue(relay, 'POOLFUSE_PUBLIC_KEY', publicKey.read);
  else relay.POOLFUSE_PUBLIC_KEY = publicKey.initial;
  if (connectionId.read) defineLazyValue(relay, 'POOLFUSE_CONNECTION_ID', connectionId.read);
  else relay.POOLFUSE_CONNECTION_ID = connectionId.initial;
  if (emergencyToken) {
    // The local emergency token is the operator's secret. It is read here only so the
    // Node runtime can serve the local reap endpoint; it is never persisted or sent.
    if (emergencyToken.read)
      defineLazyValue(relay, 'POOLFUSE_RELAY_EMERGENCY_TOKEN', emergencyToken.read);
    else relay.POOLFUSE_RELAY_EMERGENCY_TOKEN = emergencyToken.initial;
  }

  const credentials = attachProviderCredentials(env, relay, rawPack);

  return {
    relay,
    limits,
    secretNames: credentials.names,
    warnings: [...configurationWarnings(env), ...credentials.warnings],
    host: stringValue(env, 'HOST') || '0.0.0.0',
    port,
    databasePath: stringValue(env, 'RELAY_DB_PATH') || 'relay-data/relay.sqlite',
    publicOrigin: publicOrigin(stringValue(env, 'RELAY_PUBLIC_ORIGIN')),
  };
}
