import type { PolicyPack } from './packs/schema';
import { md5Hex } from './md5';
import { base64, encoder, sha256 } from './protocol';

/**
 * Provider request authorization, driven only by pack data.
 *
 * The families are protocols, not providers: a static header credential, a bounded
 * request-signing template (HMAC or digest), AWS SigV4 (and its compatible variants),
 * an OAuth JWT-bearer exchange, an OAuth client-credentials exchange and an OpenStack
 * Keystone v3 token exchange. A provider that uses a shipped family needs a pack and
 * no relay release.
 *
 * Secrets are read lazily from the relay's own configuration. They are never logged,
 * never returned in a response, and never part of `/v1/info` or the config hash.
 */

export class ProviderAuthError extends Error {
  constructor(readonly code: 'provider_credentials' | 'provider_auth_failed') {
    super(code === 'provider_credentials' ? 'Missing provider credentials' : 'Provider authorization failed');
  }
}

export type SecretEnv = {
  /** JSON object of named secrets; the legacy single token is the `token` slot. */
  CLOUD_API_SECRETS?: string;
  CLOUD_API_TOKEN?: string;
  CLOUD_API_TOKEN_STORE?: { get(): Promise<string> };
};

export const secretNamePattern = /^[A-Za-z][A-Za-z0-9_]{0,63}$/;
const maxSecrets = 32;
export const maxSecretLength = 16 * 1024;

/**
 * Lowercase pack slots mapped to uppercase env names for secret managers that only
 * permit uppercase keys (Doppler, 1Password, Kubernetes). Exact keys in
 * `CLOUD_API_SECRETS` always win first.
 */
export const lowercaseSlotAliases: Readonly<Record<string, string>> = Object.freeze({
  apikey: 'CLOUD_API_APIKEY',
  keystone: 'CLOUD_API_KEYSTONE',
});

const deniedSecretPrefixes = [
  'POOLFUSE_',
  'MONOVPS_',
  'OPERATOR_',
  'RELAY_',
  'NODE_',
  'NPM_',
  'PNPM_',
  'LC_',
  'XDG_',
  'SYSTEMD_',
  // Secret-manager bootstrap and CI/registry credentials.
  'DOPPLER_',
  'OP_CONNECT_',
  'INFISICAL_',
  'SOPS_',
] as const;

const deniedSecretNames = new Set([
  // Relay's own CLOUD_API_* config keys (never readable as a named slot).
  'CLOUD_API_TOKEN',
  'CLOUD_API_TOKEN_FILE',
  'CLOUD_API_TOKEN_STORE',
  'CLOUD_API_SECRETS',
  'CLOUD_API_SECRETS_FILE',
  'CLOUD_API_ORIGIN',
  // Secret-manager and platform bootstrap tokens (AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY stay allowed for aws pack).
  'OP_SERVICE_ACCOUNT_TOKEN',
  'VAULT_TOKEN',
  'VAULT_ROLE_ID',
  'VAULT_SECRET_ID',
  'GITHUB_TOKEN',
  'GH_TOKEN',
  'NPM_TOKEN',
  // Other Relay configuration variables.
  'PROVIDER',
  'ALLOWED_PLANS',
  'ALLOWED_REGIONS',
  'REQUIRED_LABEL',
  'ACCOUNT_ORGANIZATION',
  'SENTINEL_ID',
  'HETZNER_SENTINEL_ID',
  'TOKEN_ORIGIN',
  'CATALOG_ORIGINS',
  'LEASE_ONLY',
  'LEASE_EXTENSIONS',
  'LEASE_MIN_TTL_SECONDS',
  'LEASE_MAX_TTL_SECONDS',
  'MAX_PERSISTENT',
  'MAX_LEASED',
  'MAX_SERVERS',
  'CREATES_PER_HOUR',
  'MAX_VOLUMES',
  'MAX_VOLUME_GB',
  'MAX_HOURLY_MICRO_USD',
  'ALLOW_CONSOLE',
  'HOST',
  'PORT',
  // Standard OS and runtime internals.
  'PATH',
  'HOME',
  'USER',
  'LOGNAME',
  'SHELL',
  'PWD',
  'OLDPWD',
  'TMPDIR',
  'TMP',
  'TEMP',
  'LANG',
  'TZ',
  'TERM',
  'HOSTNAME',
  'SHLVL',
  'IFS',
  'ENV',
  'BASH_ENV',
  'LD_PRELOAD',
  'LD_LIBRARY_PATH',
  'DYLD_LIBRARY_PATH',
  'DYLD_INSERT_LIBRARIES',
  'HTTP_PROXY',
  'HTTPS_PROXY',
  'ALL_PROXY',
  'NO_PROXY',
  'SSL_CERT_FILE',
  'SSL_CERT_DIR',
  'UV_THREADPOOL_SIZE',
  'CREDENTIALS_DIRECTORY',
  'INVOCATION_ID',
  'JOURNAL_STREAM',
  'SYSTEMD_EXEC_PID',
]);

/** Fixed deny-list no pack may ever read via flat env, `*_FILE`, or named secret slots. */
export function isDeniedSecretEnvName(name: string): boolean {
  const upper = name.toUpperCase();
  if (deniedSecretNames.has(upper)) return true;
  return deniedSecretPrefixes.some((prefix) => upper.startsWith(prefix));
}

/** Parse and validate the named secret map once per read; a malformed map fails closed. */
export function parseSecrets(value: string | undefined): Record<string, string> {
  if (value === undefined || value.trim() === '') return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(value);
  } catch {
    throw new ProviderAuthError('provider_credentials');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed))
    throw new ProviderAuthError('provider_credentials');
  const entries = Object.entries(parsed as Record<string, unknown>);
  if (entries.length > maxSecrets) throw new ProviderAuthError('provider_credentials');
  const secrets: Record<string, string> = Object.create(null);
  for (const [name, secret] of entries) {
    if (!secretNamePattern.test(name)) throw new ProviderAuthError('provider_credentials');
    if (typeof secret !== 'string' || secret.length === 0 || secret.length > maxSecretLength)
      throw new ProviderAuthError('provider_credentials');
    secrets[name] = secret;
  }
  return secrets;
}

/**
 * The named secrets this relay holds. Precedence per slot:
 * 1. Exact slot in `CLOUD_API_SECRETS` JSON map;
 * 2. For `token`, `CLOUD_API_TOKEN_STORE` or `CLOUD_API_TOKEN` (lazily backed by
 *    `CLOUD_API_TOKEN_FILE` on Node);
 * 3. For any other slot declared by the active pack, a flat string env var with the
 *    slot name (plus `CLOUD_API_APIKEY` / `CLOUD_API_KEYSTONE` for lowercase `apikey`
 *    / `keystone` slots), subject to the fixed deny-list.
 */
export class SecretStore {
  private parsed: Record<string, string> | undefined;
  private parsedRaw: string | undefined;

  constructor(
    private readonly env: SecretEnv,
    private readonly allowedSlots?: () => ReadonlySet<string> | null,
  ) {}

  /** Scope flat-env slot lookup to one pack while sharing the live env wrapper. */
  forPack(pack: PolicyPack): SecretStore {
    const allowed = new Set(SecretStore.names(pack));
    return new SecretStore(this.env, () => allowed);
  }

  private map() {
    let raw: unknown;
    try {
      raw = this.env.CLOUD_API_SECRETS;
    } catch {
      throw new ProviderAuthError('provider_credentials');
    }
    if (raw !== undefined && typeof raw !== 'string')
      throw new ProviderAuthError('provider_credentials');
    if (this.parsed === undefined || this.parsedRaw !== raw) {
      const next = parseSecrets(raw);
      this.parsedRaw = raw;
      this.parsed = next;
    }
    return this.parsed;
  }

  private flatEnv(name: string): string | undefined {
    const allowed = this.allowedSlots?.() ?? null;
    if (!allowed || !allowed.has(name)) return undefined;
    const candidates = Object.hasOwn(lowercaseSlotAliases, name)
      ? [name, lowercaseSlotAliases[name]!]
      : [name];
    const env = this.env as Record<string, unknown>;
    for (const candidate of candidates) {
      if (isDeniedSecretEnvName(candidate)) continue;
      if (!Object.hasOwn(env, candidate)) continue;
      let raw: unknown;
      try {
        raw = env[candidate];
      } catch {
        throw new ProviderAuthError('provider_credentials');
      }
      // On Cloudflare Workers, `env` also holds KV, DO, and SecretStore object bindings.
      if (typeof raw !== 'string') continue;
      const trimmed = raw.trim();
      if (trimmed.length > 0 && trimmed.length <= maxSecretLength) return trimmed;
    }
    return undefined;
  }

  async get(name: string): Promise<string> {
    if (!secretNamePattern.test(name) || isDeniedSecretEnvName(name))
      throw new ProviderAuthError('provider_credentials');
    const value = this.map()[name];
    if (value !== undefined) return value;
    if (name === 'token') {
      if (this.env.CLOUD_API_TOKEN_STORE) {
        const token = await this.env.CLOUD_API_TOKEN_STORE.get();
        if (typeof token === 'string' && token.length > 0 && token.length <= maxSecretLength)
          return token;
        throw new ProviderAuthError('provider_credentials');
      }
      let raw: unknown;
      try {
        raw = this.env.CLOUD_API_TOKEN;
      } catch {
        throw new ProviderAuthError('provider_credentials');
      }
      if (typeof raw === 'string') {
        const trimmed = raw.trim();
        if (trimmed.length > 0 && trimmed.length <= maxSecretLength) return trimmed;
      }
      throw new ProviderAuthError('provider_credentials');
    }
    const flat = this.flatEnv(name);
    if (flat !== undefined) return flat;
    throw new ProviderAuthError('provider_credentials');
  }

  /** Secret slots a pack needs, in declaration order, for the setup screen. */
  static names(pack: PolicyPack): string[] {
    const auth = pack.endpoint.auth;
    if (!auth) return ['token'];
    if (auth.kind === 'bearer' || auth.kind === 'basic') return [auth.secret];
    if (auth.kind === 'hmac') return [...Object.values(auth.secrets)];
    if (auth.kind === 'sigv4')
      return [
        auth.accessKeyId,
        auth.secretAccessKey,
        ...(auth.sessionToken === null ? [] : [auth.sessionToken]),
      ];
    if (auth.kind === 'oauth-jwt-exchange') return [auth.serviceAccount];
    if (auth.kind === 'oauth-client-credentials') return [auth.clientId, auth.clientSecret];
    if (auth.kind === 'apikey-exchange') return [auth.secret];
    return [auth.secret];
  }
}

/** The authorization a pack declares, with legacy endpoint fields mapped to the same shape. */
type PackAuth = NonNullable<PolicyPack['endpoint']['auth']>;
export type AuthConfig =
  | { kind: 'header'; header: string; prefix: string; secret: string; encode: 'raw' | 'base64' }
  | Exclude<PackAuth, { kind: 'bearer' | 'basic' }>;

export function packAuth(pack: PolicyPack): AuthConfig {
  const auth = pack.endpoint.auth;
  if (auth) {
    if (auth.kind === 'bearer')
      return { kind: 'header', header: auth.header, prefix: auth.prefix, secret: auth.secret, encode: 'raw' };
    if (auth.kind === 'basic')
      return { kind: 'header', header: auth.header, prefix: 'Basic ', secret: auth.secret, encode: 'base64' };
    return auth;
  }
  const { authHeader, authPrefix, authStyle } = pack.endpoint;
  if (!authHeader || authPrefix === undefined || !authStyle)
    throw new ProviderAuthError('provider_credentials');
  return {
    kind: 'header',
    header: authHeader.toLowerCase(),
    prefix: authPrefix,
    // The 1.x single credential slot is `token`.
    secret: 'token',
    encode: authStyle === 'basic' ? 'base64' : 'raw',
  };
}

export type SignedRequest = {
  method: string;
  url: URL;
  /** The exact text that will be sent as the request body; empty when there is none. */
  body: string;
  /** The content type the transport will send, when it sends a body. */
  contentType: string | null;
  /** The structured body, for a family that rewrites it into an envelope. */
  json?: unknown;
  /** Additional transport headers that must be included in request signing (e.g. `x-amz-target`). */
  headers?: Record<string, string>;
};

/**
 * The origins a credential exchange may reach. The deployment supplies them, never the
 * pack: a pack that also *chose* its token or catalog host could send a customer's secret
 * anywhere. Unset names only the relay's own provider origin.
 */
export type OriginPolicy = {
  tokenOrigins: ReadonlySet<string>;
  catalogOrigins: ReadonlySet<string>;
};

function csvOrigins(value: string | undefined): string[] {
  if (value === undefined || value.trim() === '') return [];
  return value.split(',').map((item) => {
    const trimmed = item.trim();
    let url: URL;
    try {
      url = new URL(trimmed);
    } catch {
      throw new ProviderAuthError('provider_credentials');
    }
    if (url.protocol !== 'https:' || url.origin !== trimmed || url.username || url.password)
      throw new ProviderAuthError('provider_credentials');
    return url.origin;
  });
}

export function originPolicy(env: {
  CLOUD_API_ORIGIN: string;
  TOKEN_ORIGIN?: string;
  CATALOG_ORIGINS?: string;
}): OriginPolicy {
  const endpoint = csvOrigins(env.CLOUD_API_ORIGIN);
  if (endpoint.length !== 1 || isPrivateHost(new URL(endpoint[0]!).hostname))
    throw new ProviderAuthError('provider_credentials');
  return {
    tokenOrigins: new Set([...endpoint, ...csvOrigins(env.TOKEN_ORIGIN)]),
    catalogOrigins: new Set([...endpoint, ...csvOrigins(env.CATALOG_ORIGINS)]),
  };
}

/**
 * Whether four IPv4 octets name space a provider endpoint may never be.
 *
 * 0/8 (this host), 10/8, 100.64/10 (CGN, **100.64–100.127 only**), 127/8, 169.254/16,
 * 172.16/12, 192.0.0/24, 192.168/16, 198.18/15 and 224/4-or-above.
 */
function privateV4(a: number, b: number, c: number): boolean {
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 0 && c === 0) ||
    (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19)) ||
    a >= 224
  );
}

/** Four octets from dotted-decimal, or null. Rejects a leading zero (`010` is not `10`). */
function parseV4(value: string): number[] | null {
  const parts = value.split('.');
  if (parts.length !== 4) return null;
  const octets: number[] = [];
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return null;
    const octet = Number(part);
    if (octet > 255) return null;
    octets.push(octet);
  }
  return octets;
}

/**
 * The 16 bytes of an IPv6 literal, or null. Handles the `::` expansion, an embedded
 * dotted-quad tail (which the WHATWG URL parser has usually already rewritten to two hex
 * groups) and a bare `::ffff:` style run. A zone id (`%eth0`) is refused outright: a
 * provider endpoint never carries one.
 */
function parseV6(value: string): number[] | null {
  if (value.includes('%')) return null;
  // A trailing dotted quad is two groups, exactly as the URL parser rewrites it.
  let text = value;
  const tail = text.lastIndexOf(':') + 1;
  const last = text.slice(tail);
  if (last.includes('.')) {
    const v4 = parseV4(last);
    if (v4 === null) return null;
    text = text.slice(0, tail) + ((v4[0]! << 8) | v4[1]!).toString(16) + ':' + ((v4[2]! << 8) | v4[3]!).toString(16);
  }
  const halves = text.split('::');
  if (halves.length > 2) return null;
  const split = (part: string): number[] | null => {
    if (part === '') return [];
    const groups: number[] = [];
    for (const group of part.split(':')) {
      if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
      groups.push(parseInt(group, 16));
    }
    return groups;
  };
  const head = split(halves[0] ?? '');
  if (head === null) return null;
  let groups: number[];
  if (halves.length === 2) {
    const rest = split(halves[1] ?? '');
    if (rest === null) return null;
    if (head.length + rest.length > 7) return null;
    groups = [...head, ...new Array(8 - head.length - rest.length).fill(0), ...rest];
  } else {
    groups = head;
  }
  if (groups.length !== 8) return null;
  const bytes: number[] = [];
  for (const group of groups) bytes.push(group >> 8, group & 0xff);
  return bytes;
}

/** The four IPv4 octets an IPv6 address embeds as one, when it embeds them. */
function embeddedV4(bytes: number[]): number[] | null {
  const v4Mapped = bytes.slice(0, 10).every((byte) => byte === 0) &&
    bytes[10] === 0xff && bytes[11] === 0xff;
  // `::ffff:a.b.c.d` and the older `::a.b.c.d` (v4-compatible) both name the last 4 bytes.
  const v4Compatible = bytes.slice(0, 12).every((byte) => byte === 0);
  // `64:ff9b::/96` is the well-known NAT64 prefix; its tail is the IPv4 address.
  const nat64 = bytes.slice(0, 2).join(',') === '0,100' && bytes[2] === 0xff && bytes[3] === 0x9b &&
    bytes.slice(4, 12).every((byte) => byte === 0);
  return v4Mapped || v4Compatible || nat64 ? bytes.slice(12) : null;
}

/** A 16-byte address in the ranges no provider endpoint may occupy. */
function privateV6(bytes: number[]): boolean {
  const embedded = embeddedV4(bytes);
  if (embedded !== null) return privateV4(embedded[0]!, embedded[1]!, embedded[2]!);
  // Unspecified and loopback.
  if (bytes.every((byte) => byte === 0)) return true;
  if (bytes.slice(0, 15).every((byte) => byte === 0) && bytes[15] === 1) return true;
  // fc00::/7 (unique local), fe80::/10 (link-local), fec0::/10 (deprecated site-local).
  if ((bytes[0]! & 0xfe) === 0xfc) return true;
  if (bytes[0] === 0xfe && (bytes[1]! & 0xc0) === 0x80) return true;
  if (bytes[0] === 0xfe && (bytes[1]! & 0xc0) === 0xc0) return true;
  // ff00::/8 (multicast).
  if (bytes[0] === 0xff) return true;
  return false;
}

/**
 * Loopback, private and link-local literals are never a provider endpoint.
 *
 * The check runs on **bytes**, not text: the WHATWG URL parser rewrites
 * `[::ffff:169.254.169.254]` to `[::ffff:a9fe:a9fe]`, so a textual `::ffff:` branch that
 * only understood a dotted tail let a v4-mapped metadata address through. Every IPv6 form
 * that embeds an IPv4 address is unwrapped and tested against the IPv4 ranges.
 */
export function isPrivateHost(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/g, '').toLowerCase();
  const v4 = parseV4(host);
  if (v4 !== null) return privateV4(v4[0]!, v4[1]!, v4[2]!);
  if (host.includes(':')) {
    const v6 = parseV6(host);
    // An IPv6 literal that does not parse is not a host this check can clear.
    return v6 === null ? true : privateV6(v6);
  }
  return false;
}

function pinned(url: URL, allowed: ReadonlySet<string>): URL {
  if (!allowed.has(url.origin) || isPrivateHost(url.hostname))
    throw new ProviderAuthError('provider_credentials');
  return url;
}

export type AuthDependencies = {
  secrets: SecretStore;
  /** Shared access-token cache; one per relay instance. */
  tokens: AccessTokenCache;
  /** Deployment-pinned origins for a credential exchange or a service catalog. */
  origins: OriginPolicy;
  /** The installed pack, so a token cache entry never crosses packs. */
  packHash?: string;
  now?: () => number;
  fetch?: typeof fetch;
};

/** A rendered value must never carry a line break or a NUL into a header. */
function assertSafeValues(values: Record<string, string>) {
  for (const value of Object.values(values))
    if (/[\r\n\x00]/.test(value)) throw new ProviderAuthError('provider_credentials');
  return values;
}

export type AuthResult = {
  /** Header values to set. */
  headers: Record<string, string>;
  /** Extra form fields a `form` placement adds to the request body. */
  fields: Record<string, string>;
  /** When set, the body is this JSON wrapped in this form field. */
  payload: { field: string; value: string } | null;
  /**
   * The base address every API call must use instead of the pack's origin, when the
   * credential carries a service catalog (OpenStack). Null for every other family.
   */
  base: URL | null;
  /**
   * The token body a Keystone exchange answered (`{token: {project, user}}`), when the
   * caller asked for it: it is the principal the credential authenticates, and the one
   * thing an account route is never needed to learn. Absent for every other family.
   */
  body?: unknown;
};

const noAuth = { headers: {}, fields: {}, payload: null, base: null } satisfies AuthResult;

/** Access tokens are reused until shortly before expiry and never persisted. */
export class AccessTokenCache {
  private readonly entries = new Map<string, { value: string; expiresAt: number }>();

  constructor(private readonly now: () => number = Date.now) {}

  read(key: string): string | null {
    const entry = this.entries.get(key);
    if (!entry) return null;
    if (entry.expiresAt <= this.now()) {
      this.entries.delete(key);
      return null;
    }
    return entry.value;
  }

  write(key: string, value: string, expiresInSeconds: number) {
    // Refresh a minute early so a request never races the expiry.
    const lifetime = Math.max(30, Math.min(expiresInSeconds - 60, 3600));
    this.entries.set(key, { value, expiresAt: this.now() + lifetime * 1000 });
    if (this.entries.size > 8) this.entries.delete(this.entries.keys().next().value!);
  }

  clear(key: string) {
    this.entries.delete(key);
  }
}

function hex(value: ArrayBuffer | Uint8Array) {
  return Array.from(
    value instanceof Uint8Array ? value : new Uint8Array(value),
    (byte) => byte.toString(16).padStart(2, '0'),
  ).join('');
}

/**
 * The headers one upstream request must carry, plus an optional catalog base address.
 * The body is serialized once by the caller, so a signature always covers the exact
 * bytes that are sent.
 */
export async function authorize(
  auth: AuthConfig,
  request: SignedRequest,
  deps: AuthDependencies,
): Promise<AuthResult> {
  const now = deps.now ?? Date.now;
  if (auth.kind === 'header') {
    const secret = await deps.secrets.get(auth.secret);
    const credential = auth.encode === 'base64' ? base64(encoder.encode(secret)) : secret;
    return {
      ...noAuth,
      headers: assertSafeValues({ [auth.header]: `${auth.prefix}${credential}` }),
    };
  }
  if (auth.kind === 'hmac') return signedHeaders(auth, request, deps.secrets, now());
  if (auth.kind === 'sigv4')
    return { ...noAuth, headers: assertSafeValues(await sigv4Headers(auth, request, deps.secrets, now())) };
  if (auth.kind === 'oauth-jwt-exchange')
    return { ...noAuth, headers: assertSafeValues(await jwtHeaders(auth, deps, now())) };
  if (auth.kind === 'oauth-client-credentials')
    return { ...noAuth, headers: assertSafeValues(await clientCredentialsHeaders(auth, deps)) };
  if (auth.kind === 'apikey-exchange')
    return { ...noAuth, headers: assertSafeValues(await apiKeyHeaders(auth, deps)) };
  return keystone(auth, request, deps, now());
}

/**
 * The cache key of an API-key exchange. It depends on the key's value, so it is read
 * here rather than in `tokenKey`, and the digest is over `[kind, pack, tokenUrl, sha256]`
 * so no two entries can coincide across families, packs or token hosts. The value never
 * appears in the key.
 */
async function apiKeyTokenKey(
  auth: Extract<AuthConfig, { kind: 'apikey-exchange' }>,
  deps: AuthDependencies,
  pack: string,
): Promise<string> {
  const value = await deps.secrets.get(auth.secret);
  const digest = hex(await crypto.subtle.digest('SHA-256', encoder.encode(value)));
  return [auth.kind, pack, auth.tokenUrl, digest].join('|');
}

/**
 * The token-cache key for one Keystone secret. It is `[kind, pack, tokenPath, digest,
 * serviceType, interface, region, services]` where `digest` is the SHA-256 of the secret
 * **value** (hex). Two grants in the same slot rotate the digest; two packs, token hosts or
 * catalog shapes never share an entry.
 */
async function keystoneTokenKey(
  auth: Extract<AuthConfig, { kind: 'keystone-v3' }>,
  deps: AuthDependencies,
  pack: string,
): Promise<string> {
  const value = await deps.secrets.get(auth.secret);
  const digest = hex(await crypto.subtle.digest('SHA-256', encoder.encode(value)));
  const services = (auth.serviceEndpoints ?? []).map((entry) => `${entry.type}:${entry.prefix}`).join(',');
  return [
    auth.kind,
    pack,
    auth.tokenPath,
    digest,
    auth.serviceType,
    auth.interface,
    auth.region ?? '',
    services,
  ].join('|');
}

/** Drop a cached token so the next attempt exchanges a fresh one. */
export async function invalidateToken(auth: AuthConfig, deps: AuthDependencies): Promise<void> {
  const key = await tokenKey(auth, deps);
  if (key !== null) deps.tokens.clear(key);
}

async function jwtTokenKey(
  auth: Extract<AuthConfig, { kind: 'oauth-jwt-exchange' }>,
  deps: AuthDependencies,
  pack: string,
): Promise<string> {
  const raw = await deps.secrets.get(auth.serviceAccount);
  const digest = hex(await crypto.subtle.digest('SHA-256', encoder.encode(raw)));
  return [auth.kind, pack, auth.tokenUrl, digest, auth.scope ?? '', auth.audience ?? ''].join('|');
}

async function clientCredentialsTokenKey(
  auth: Extract<AuthConfig, { kind: 'oauth-client-credentials' }>,
  deps: AuthDependencies,
  pack: string,
): Promise<string> {
  const id = await deps.secrets.get(auth.clientId);
  const secret = await deps.secrets.get(auth.clientSecret);
  const digest = hex(
    await crypto.subtle.digest('SHA-256', encoder.encode(JSON.stringify([id, secret]))),
  );
  return [auth.kind, pack, auth.tokenUrl, digest, auth.scope ?? ''].join('|');
}

function tokenKey(auth: AuthConfig, deps: AuthDependencies): string | Promise<string> | null {
  const pack = deps.packHash ?? '';
  if (auth.kind === 'oauth-jwt-exchange')
    // Digest the raw service-account JSON so rotating the credential forces a fresh exchange.
    return jwtTokenKey(auth, deps, pack);
  if (auth.kind === 'oauth-client-credentials')
    // Digest the encoded [clientId, clientSecret] pair so rotating either forces a fresh exchange.
    return clientCredentialsTokenKey(auth, deps, pack);
  if (auth.kind === 'apikey-exchange')
    // The slot name is not the credential: a rotated key in the same slot, or a second
    // SecretStore sharing one cache, would be served the previous key's token until it
    // expires. The key is therefore a SHA-256 digest of the secret's value (never the
    // value itself), bound to the family, the pack and the token host.
    return apiKeyTokenKey(auth, deps, pack);
  if (auth.kind === 'keystone-v3')
    // The cache key digests the **secret's value**, never the slot name: a rotated credential
    // in the same slot, or a second SecretStore sharing one cache, must not be served the
    // previous credential's token. The digest is bound to the family, pack, token host and
    // catalog shape, and the value itself never appears in the key.
    return keystoneTokenKey(auth, deps, pack);
  return null;
}

/* -------------------------------------------------------------------------- */
/* Request signing (bounded template)                                          */
/* -------------------------------------------------------------------------- */

async function hmacKey(secret: string, algorithm: 'sha1' | 'sha256' | 'sha512') {
  return crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: `SHA-${algorithm === 'sha1' ? '1' : algorithm === 'sha256' ? '256' : '512'}` },
    false,
    ['sign'],
  );
}

/**
 * The renderable parts one signed request exposes to a pack's canonical string. Exported
 * so the signing fixtures pin each part (the query value/name spellings included) without
 * going through a live exchange.
 */
export async function signingMaterial(
  auth: Extract<AuthConfig, { kind: 'hmac' }>,
  request: SignedRequest,
  secrets: Record<string, string>,
  now: number,
  payload: { value: string } | null = null,
  signature = '',
) {
  const date = new Date(now);
  const values: Record<string, string> = {
    method: request.method,
    path: request.url.pathname,
    // The route as the API names its action: its prefix removed, no leading slash.
    action: (auth.actionStrip !== null && request.url.pathname.startsWith(auth.actionStrip)
      ? request.url.pathname.slice(auth.actionStrip.length)
      : request.url.pathname
    ).replace(/^\/+|\/+$/g, ''),
    req: payload?.value ?? '',
    // A real nonce: one random value per request, stable across parts and values.
    nonce: hex(crypto.getRandomValues(new Uint8Array(16))),
    query: request.url.search.slice(1),
    // Canonical lines that sign the query values without their names (or the names
    // alone) get both spellings of the request's own query in its own order.
    queryValues: [...request.url.searchParams.values()].join(''),
    queryNames: [...request.url.searchParams.keys()].join(';'),
    target: request.url.pathname + request.url.search,
    fullUrl: request.url.href,
    body: request.body,
    bodySha256: await sha256(encoder.encode(request.body)),
    contentMd5: request.body === '' ? '' : md5Hex(encoder.encode(request.body)),
    contentType: request.contentType ?? '',
    date: date.toUTCString(),
    amzDate: date.toISOString().replace(/[:-]|\.\d{3}/g, ''),
    dateStamp: date.toISOString().slice(0, 10).replaceAll('-', ''),
    timestamp: '',
    timestampMs: String(now),
    signature,
  };
  if (auth.timestamp) {
    const seconds = Math.floor(now / 1000) + (auth.timestamp.offsetSeconds ?? 0);
    values.timestamp = String(auth.timestamp.unit === 'milliseconds' ? seconds * 1000 : seconds);
  }

  const render = (template: string) =>
    template.replace(/\{([A-Za-z0-9.]+)\}/g, (_match, name: string) => {
      const secret = /^secret\.(.+)$/.exec(name);
      if (secret) return secrets[secret[1]!] ?? '';
      const value = values[name];
      if (value === undefined) throw new ProviderAuthError('provider_credentials');
      return value;
    });
  return { values, render };
}

async function signedHeaders(
  auth: Extract<AuthConfig, { kind: 'hmac' }>,
  request: SignedRequest,
  store: SecretStore,
  now: number,
): Promise<AuthResult> {
  const secrets: Record<string, string> = {};
  for (const [name, slot] of Object.entries(auth.secrets)) secrets[name] = await store.get(slot);
  // A two-part credential may have to travel inside the body before it is signed.
  let payload: { field: string; value: string } | null = null;
  if (auth.payload) {
    const body = request.json;
    if (!body || typeof body !== 'object' || Array.isArray(body))
      throw new ProviderAuthError('provider_credentials');
    const merged: Record<string, unknown> = { ...(body as Record<string, unknown>) };
    for (const field of auth.payload.fields) {
      const value = secrets[field.secret]!;
      if (field.take !== undefined && value.length < field.take)
        throw new ProviderAuthError('provider_credentials');
      merged[field.field] = field.take === undefined ? value : value.slice(0, field.take);
    }
    payload = { field: auth.payload.field, value: JSON.stringify(merged) };
  }
  if (!auth.methods.includes(request.method as (typeof auth.methods)[number]))
    return { ...noAuth, payload };
  const material = await signingMaterial(auth, request, secrets, now, payload);
  const message = auth.parts.map(material.render).join(auth.separator);
  let signature: ArrayBuffer;
  if (auth.mode === 'keyed') {
    if (auth.key === null) throw new ProviderAuthError('provider_credentials');
    const raw = secrets[auth.key]!;
    const key =
      auth.keyEncoding === 'base64'
        ? Uint8Array.from(atob(raw), (character) => character.charCodeAt(0))
        : Uint8Array.from(encoder.encode(raw));
    const imported = await crypto.subtle
      .importKey('raw', key, { name: 'HMAC', hash: `SHA-${auth.algorithm === 'sha1' ? '1' : auth.algorithm === 'sha256' ? '256' : '512'}` }, false, ['sign'])
      .catch(() => {
        throw new ProviderAuthError('provider_credentials');
      });
    signature = await crypto.subtle.sign('HMAC', imported, encoder.encode(message));
  } else {
    signature = await crypto.subtle.digest(
      `SHA-${auth.algorithm === 'sha1' ? '1' : auth.algorithm === 'sha256' ? '256' : '512'}`,
      encoder.encode(message),
    );
  }
  const encoded = auth.encoding === 'hex' ? hex(signature) : base64(signature);
  const values: Record<string, string> = {};
  if (auth.placement === 'header' && auth.timestamp?.header)
    values[auth.timestamp.header.toLowerCase()] = material.values.timestamp!;
  for (const [name, template] of Object.entries(auth.headers)) {
    const value = material.render(template.replaceAll('{signature}', encoded));
    // A secret with a line break must never become a second header.
    if (/[\r\n]/.test(value)) throw new ProviderAuthError('provider_credentials');
    // An empty rendering omits the header: `Content-MD5` has no value without a body.
    if (value !== '') values[name.toLowerCase()] = value;
  }
  assertSafeValues(values);
  return auth.placement === 'header'
    ? { ...noAuth, headers: values, payload }
    : { ...noAuth, fields: values, payload };
}

/* -------------------------------------------------------------------------- */
/* SigV4 and compatible variants                                               */
/* -------------------------------------------------------------------------- */

/** RFC 3986 encoding, which is what SigV4 canonicalizes with. */
function rfc3986(value: string) {
  return encodeURIComponent(value).replace(
    /[!'()*]/g,
    (character) => '%' + character.charCodeAt(0).toString(16).toUpperCase(),
  );
}

/**
 * SigV4 canonical URI: each segment is decoded, then RFC 3986 encoded once. Encoding the
 * raw pathname would turn an already-encoded `%20` into `%2520`.
 */
function canonicalUri(pathname: string) {
  return pathname
    .split('/')
    .map((segment) => {
      let decoded = segment;
      try {
        decoded = decodeURIComponent(segment);
      } catch {
        // A malformed escape is signed as written rather than guessed at.
      }
      return rfc3986(decoded);
    })
    .join('/');
}

function canonicalQuery(search: string) {
  const pairs = [...new URLSearchParams(search).entries()]
    .map(([name, value]) => [rfc3986(name), rfc3986(value)] as const)
    .sort(([aName, aValue], [bName, bValue]) =>
      aName === bName ? (aValue < bValue ? -1 : aValue > bValue ? 1 : 0) : aName < bName ? -1 : 1,
    );
  return pairs.map(([name, value]) => `${name}=${value}`).join('&');
}

async function hmacBytes(keyBytes: Uint8Array<ArrayBuffer>, value: string): Promise<ArrayBuffer> {
  const key = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  return crypto.subtle.sign('HMAC', key, encoder.encode(value));
}

/** AWS signing key: HMAC(HMAC(HMAC(HMAC("AWS4"+secret, date), region), service), "aws4_request"). */
async function signingKey(secret: string, date: string, region: string, service: string) {
  let key = Uint8Array.from(encoder.encode('AWS4' + secret));
  for (const value of [date, region, service, 'aws4_request'])
    key = new Uint8Array(await hmacBytes(key as Uint8Array<ArrayBuffer>, value));
  return key;
}

/**
 * AWS Signature Version 4 over WebCrypto, parameterized so a compatible service with a
 * different label, timestamp format or signed-header set (ZC2-HMAC-SHA256) uses the same
 * code. Works identically in a Worker, in Node and in the single executable.
 */
export async function sigv4Headers(
  auth: Extract<AuthConfig, { kind: 'sigv4' }>,
  request: SignedRequest,
  store: SecretStore,
  now: number,
): Promise<Record<string, string>> {
  const accessKeyId = await store.get(auth.accessKeyId);
  const secretAccessKey = await store.get(auth.secretAccessKey);
  const sessionToken = auth.sessionToken === null ? null : await store.get(auth.sessionToken);
  const date = new Date(now);
  const amzDate = date.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const timestamp = auth.timestamp.format === 'amz' ? amzDate : String(Math.floor(now / 1000));
  const scope = auth.scope ? [dateStamp, auth.scope.region, auth.scope.service, 'aws4_request'].join('/') : null;
  const payloadHash = await sha256(encoder.encode(request.body));
  const values: Record<string, string> = {
    host: request.url.host,
    // SigV4 signs lower-case header names; the pack may write `X-Amz-Date`.
    [auth.timestamp.header.toLowerCase()]: timestamp,
  };
  if (request.contentType !== null) values['content-type'] = request.contentType;
  if (auth.contentSha256Header) values['x-amz-content-sha256'] = payloadHash;
  if (sessionToken !== null) values['x-amz-security-token'] = sessionToken;
  if (request.headers) {
    for (const [key, value] of Object.entries(request.headers)) {
      const lower = key.toLowerCase();
      if (
        lower === 'host' ||
        lower === 'authorization' ||
        lower === 'content-length' ||
        lower === 'transfer-encoding'
      )
        continue;
      if (values[lower] === undefined) values[lower] = value;
    }
  }
  // A pack may pin the exact signed set; otherwise every header the transport adds is signed.
  const names = (auth.signedHeaders ?? Object.keys(values)).map((name) => name.toLowerCase()).sort();
  const canonicalHeaders = names
    .map((name) => `${name}:${(values[name] ?? '').trim().replace(/\s+/g, ' ')}\n`)
    .join('');
  const signedHeaders = names.join(';');
  const canonicalRequest = [
    request.method,
    canonicalUri(auth.canonicalPath ?? request.url.pathname),
    canonicalQuery(request.url.search),
    canonicalHeaders,
    signedHeaders,
    payloadHash,
  ].join('\n');
  const stringToSign = [
    auth.algorithm,
    timestamp,
    ...(scope === null ? [] : [scope]),
    await sha256(encoder.encode(canonicalRequest)),
  ].join('\n');
  const key = scope
    ? await signingKey(secretAccessKey, dateStamp, auth.scope!.region, auth.scope!.service)
    : await hmacKey(secretAccessKey, 'sha256');
  const signature = hex(
    scope
      ? await hmacBytes(key as Uint8Array<ArrayBuffer>, stringToSign)
      : await crypto.subtle.sign('HMAC', key as CryptoKey, encoder.encode(stringToSign)),
  );
  const headers: Record<string, string> = {
    ...values,
    authorization: `${auth.algorithm} Credential=${accessKeyId}${scope ? '/' + scope : ''}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
  };
  // fetch sets Host from the URL; a duplicate header is rejected by some runtimes.
  delete headers.host;
  return headers;
}

/* -------------------------------------------------------------------------- */
/* Token exchanges                                                             */
/* -------------------------------------------------------------------------- */

function base64url(value: string | Uint8Array) {
  const bytes = typeof value === 'string' ? encoder.encode(value) : value;
  return base64(bytes).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

function pemToDer(pem: string) {
  const body = pem
    .replace(/-----BEGIN [^-]+-----/, '')
    .replace(/-----END [^-]+-----/, '')
    .replace(/\s+/g, '');
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(body)) throw new ProviderAuthError('provider_credentials');
  return Uint8Array.from(atob(body), (character) => character.charCodeAt(0)) as Uint8Array<ArrayBuffer>;
}

type TokenAnswer = { access_token?: unknown; expires_in?: unknown };

async function exchange(
  deps: AuthDependencies,
  tokenUrl: string,
  body: Record<string, string>,
  headers: Record<string, string>,
): Promise<{ token: string; expiresIn: number }> {
  const response = await (deps.fetch ?? fetch)(tokenUrl, {
    method: 'POST',
    redirect: 'manual',
    signal: AbortSignal.timeout(10_000),
    headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json', ...headers },
    body: new URLSearchParams(body).toString(),
  }).catch(() => {
    throw new ProviderAuthError('provider_auth_failed');
  });
  const answer = (await response.json().catch(() => null)) as TokenAnswer | null;
  const expiresIn = Number(answer?.expires_in);
  if (!response.ok || typeof answer?.access_token !== 'string' || !answer.access_token)
    throw new ProviderAuthError('provider_auth_failed');
  return { token: answer.access_token, expiresIn: Number.isFinite(expiresIn) ? expiresIn : 600 };
}

/**
 * A signed JWT assertion exchanged for an access token. The assertion is signed with the
 * customer's service-account key inside the relay; the key never leaves it.
 */
async function jwtHeaders(
  auth: Extract<AuthConfig, { kind: 'oauth-jwt-exchange' }>,
  deps: AuthDependencies,
  now: number,
): Promise<Record<string, string>> {
  const raw = await deps.secrets.get(auth.serviceAccount);
  let account: { client_email?: unknown; private_key?: unknown };
  try {
    account = JSON.parse(raw) as typeof account;
  } catch {
    throw new ProviderAuthError('provider_credentials');
  }
  if (
    typeof account.client_email !== 'string' ||
    !/^[^@\s]{1,128}@[^@\s]{1,128}$/.test(account.client_email) ||
    typeof account.private_key !== 'string' ||
    !account.private_key.includes('BEGIN PRIVATE KEY')
  )
    throw new ProviderAuthError('provider_credentials');
  const keyString = account.private_key;
  const tokenUrl = pinned(new URL(auth.tokenUrl), deps.origins.tokenOrigins);
  const cacheKey = (await tokenKey(auth, deps))!;
  let token = deps.tokens.read(cacheKey);
  if (token === null) {
    const key = await crypto.subtle
      .importKey('pkcs8', pemToDer(keyString), { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign'])
      .catch(() => {
        throw new ProviderAuthError('provider_credentials');
      });
    const issuedAt = Math.floor(now / 1000);
    const claims = {
      iss: account.client_email,
      aud: auth.audience ?? tokenUrl.href,
      ...(auth.scope === null ? {} : { scope: auth.scope }),
      iat: issuedAt,
      exp: issuedAt + auth.assertionSeconds,
    };
    const unsigned =
      base64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' })) +
      '.' +
      base64url(JSON.stringify(claims));
    const signature = await crypto.subtle
      .sign('RSASSA-PKCS1-v1_5', key, encoder.encode(unsigned))
      .catch(() => {
        throw new ProviderAuthError('provider_credentials');
      });
    const answer = await exchange(
      deps,
      tokenUrl.href,
      {
        grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
        assertion: unsigned + '.' + base64url(new Uint8Array(signature)),
      },
      {},
    );
    token = answer.token;
    deps.tokens.write(cacheKey, token, answer.expiresIn);
  }
  return { [auth.header]: auth.prefix + token };
}

async function clientCredentialsHeaders(
  auth: Extract<AuthConfig, { kind: 'oauth-client-credentials' }>,
  deps: AuthDependencies,
): Promise<Record<string, string>> {
  const id = await deps.secrets.get(auth.clientId);
  const secret = await deps.secrets.get(auth.clientSecret);
  const tokenUrl = pinned(new URL(auth.tokenUrl), deps.origins.tokenOrigins);
  const cacheKey = (await tokenKey(auth, deps))!;
  let token = deps.tokens.read(cacheKey);
  if (token === null) {
    const answer = await exchange(
      deps,
      tokenUrl.href,
      {
        grant_type: 'client_credentials',
        ...(auth.scope === null ? {} : { scope: auth.scope }),
        ...(auth.clientAuth === 'body' ? { client_id: id, client_secret: secret } : {}),
      },
      auth.clientAuth === 'basic'
        ? { authorization: 'Basic ' + base64(encoder.encode(`${id}:${secret}`)) }
        : {},
    );
    token = answer.token;
    deps.tokens.write(cacheKey, token, answer.expiresIn);
  }
  return { [auth.header]: auth.prefix + token };
}

/**
 * A static API key exchanged for a bearer token: the key travels once, in the documented
 * form body, and the token is reused until shortly before it expires. The key never leaves
 * this process, and the token never reaches the caller.
 */
async function apiKeyHeaders(
  auth: Extract<AuthConfig, { kind: 'apikey-exchange' }>,
  deps: AuthDependencies,
): Promise<Record<string, string>> {
  const key = await deps.secrets.get(auth.secret);
  const tokenUrl = pinned(new URL(auth.tokenUrl), deps.origins.tokenOrigins);
  const cacheKey = (await tokenKey(auth, deps))!;
  let token = deps.tokens.read(cacheKey);
  if (token === null) {
    const answer = await exchange(
      deps,
      tokenUrl.href,
      { grant_type: auth.grantType, [auth.keyField]: key, ...(auth.fields ?? {}) },
      {},
    );
    token = answer.token;
    deps.tokens.write(cacheKey, token, answer.expiresIn);
  }
  return { [auth.header]: auth.prefix + token };
}

/**
 * The Keystone v3 grant a secret slot carries. OpenStack documents two machine-usable
 * grants, and the relay understands exactly those:
 *
 * - a **password** grant (`methods: ['password']`), scoped to a project by id or name;
 * - an **application credential** (`methods: ['application_credential']`), the grant
 *   OpenStack recommends for automation: an id plus a secret, scoped to the credential's
 *   own project.
 *
 * A secret that names neither fails closed before any request leaves the relay.
 */
type KeystoneGrant =
  | {
      method: 'password';
      user: { name: string; password: string; domain: { name: string } };
      project: Record<string, unknown> | null;
    }
  | { method: 'application_credential'; id: string; secret: string };

function keystoneGrant(credential: {
  username?: unknown;
  password?: unknown;
  project?: unknown;
  projectId?: unknown;
  userDomain?: unknown;
  projectDomain?: unknown;
  applicationCredentialId?: unknown;
  applicationCredentialSecret?: unknown;
}): KeystoneGrant {
  const domain = (value: unknown) =>
    typeof value === 'string' && value !== '' ? value : 'Default';
  const applicationId = credential.applicationCredentialId;
  const applicationSecret = credential.applicationCredentialSecret;
  // The two grants are exclusive: a secret that carries both is ambiguous and refused.
  const carriesPassword = credential.username !== undefined || credential.password !== undefined;
  if (applicationId !== undefined || applicationSecret !== undefined) {
    if (
      carriesPassword ||
      typeof applicationId !== 'string' ||
      !/^[a-zA-Z0-9_-]{16,128}$/.test(applicationId) ||
      typeof applicationSecret !== 'string' ||
      applicationSecret.length < 8 ||
      applicationSecret.length > 1024 ||
      /[\r\n\x00]/.test(applicationSecret)
    )
      throw new ProviderAuthError('provider_credentials');
    return { method: 'application_credential', id: applicationId, secret: applicationSecret };
  }
  const name = credential.username;
  const password = credential.password;
  if (
    typeof name !== 'string' ||
    name === '' ||
    name.length > 256 ||
    /[\r\n\x00]/.test(name) ||
    typeof password !== 'string' ||
    password.length < 8 ||
    password.length > 1024 ||
    /[\r\n\x00]/.test(password)
  )
    throw new ProviderAuthError('provider_credentials');
  const project =
    typeof credential.projectId === 'string' && credential.projectId !== ''
      ? { id: credential.projectId }
      : typeof credential.project === 'string' && credential.project !== ''
        ? { name: credential.project, domain: { name: domain(credential.projectDomain) } }
        : null;
  return {
    method: 'password',
    user: { name, password, domain: { name: domain(credential.userDomain) } },
    project,
  };
}

/** The Keystone `POST /v3/auth/tokens` body for one grant. */
function keystoneBody(grant: KeystoneGrant): Record<string, unknown> {
  if (grant.method === 'application_credential')
    return {
      auth: {
        identity: {
          methods: ['application_credential'],
          application_credential: { id: grant.id, secret: grant.secret },
        },
      },
    };
  return {
    auth: {
      identity: { methods: ['password'], password: { user: grant.user } },
      ...(grant.project ? { scope: { project: grant.project } } : {}),
    },
  };
}

/**
 * A cached Keystone session: the subject token plus, when the pack follows the catalog, the
 * address of every API the token grants. An application credential authenticates no user
 * (Keystone answers `user: null`), so one entry holds only the addresses a **route** can be
 * joined onto (never the token, which the cache value already carries).
 */

type KeystoneSession = {
  subject: string;
  base: string | null;
  /** `prefix -> catalog endpoint`, longest prefix first, when the pack routes per service. */
  services: KeystoneServiceRoutes | null;
};

/**
 * The token body of the Keystone session each cache key last answered. It holds only the
 * principal (project, user, roles, catalog) Keystone returned, never the credential, and a
 * session that expires is simply replaced when the next exchange answers.
 */
const keystoneBodies = new Map<string, unknown>();

function keystoneSession(value: string | null): KeystoneSession | null {
  if (value === null) return null;
  try {
    const parsed = JSON.parse(value) as unknown;
    if (parsed === null || typeof parsed !== 'object') return null;
    const row = parsed as { subject?: unknown; base?: unknown; services?: unknown };
    if (typeof row.subject !== 'string' || row.subject === '') return null;
    const base = typeof row.base === 'string' ? row.base : null;
    const services =
      Array.isArray(row.services) && row.services.every(
        (entry) => Array.isArray(entry) && typeof entry[0] === 'string' && typeof entry[1] === 'string',
      )
        ? (row.services as Array<[string, string]>)
        : null;
    return { subject: row.subject, base, services };
  } catch {
    return null;
  }
}

/**
 * OpenStack Keystone v3: sign in once with the grant the secret carries, keep the token until
 * it expires, and read the service catalog so the API calls address the endpoints the token
 * grants rather than a hard-coded host.
 */
async function keystone(
  auth: Extract<AuthConfig, { kind: 'keystone-v3' }>,
  request: SignedRequest,
  deps: AuthDependencies,
  now: number,
): Promise<AuthResult> {
  const raw = await deps.secrets.get(auth.secret);
  let credential: Parameters<typeof keystoneGrant>[0];
  try {
    credential = JSON.parse(raw) as typeof credential;
    if (credential === null || typeof credential !== 'object')
      throw new ProviderAuthError('provider_credentials');
  } catch {
    throw new ProviderAuthError('provider_credentials');
  }
  const grant = keystoneGrant(credential);
  const cacheKey = (await tokenKey(auth, deps))!;
  let cached: KeystoneSession | null = keystoneSession(deps.tokens.read(cacheKey));
  if (cached === null) {
    // The exchange happens at the pack's own identity host: its declared `tokenOrigin` (a
    // catalog that keeps Keystone on the identity host while the API lives elsewhere), or
    // the pack origin every route is addressed at. The deployment pins that host.
    const identity = auth.tokenOrigin === undefined ? request.url.origin : auth.tokenOrigin;
    // `new URL(path, origin)` follows `//host` and `@`; the resolved origin decides.
    const tokenUrl = new URL(auth.tokenPath, identity);
    // The identity host is pinned like every other exchange: an allowlisted but private
    // address (a deployment pin that names one) must never receive the credential.
    if (tokenUrl.origin !== identity)
      throw new ProviderAuthError('provider_credentials');
    pinned(tokenUrl, deps.origins.tokenOrigins);
    const response = await (deps.fetch ?? fetch)(tokenUrl.href, {
      method: 'POST',
      redirect: 'manual',
      signal: AbortSignal.timeout(10_000),
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify(keystoneBody(grant)),
    }).catch(() => {
      throw new ProviderAuthError('provider_auth_failed');
    });
    const subject = response.headers.get(auth.subjectTokenHeader);
    const body = (await response.json().catch(() => null)) as unknown;
    const expiresAt = body ? pointer(body, auth.expiresAt) : undefined;
    if (
      !response.ok ||
      typeof subject !== 'string' ||
      subject === '' ||
      subject.length > 8192 ||
      typeof expiresAt !== 'string' ||
      !Number.isFinite(Date.parse(expiresAt))
    )
      throw new ProviderAuthError('provider_auth_failed');
    const [base, services] = auth.catalogOrigin
      ? catalogAddresses(body, auth, deps.origins)
      : ([null, null] as const);
    const lifetime = Math.floor((Date.parse(expiresAt) - now) / 1000);
    deps.tokens.write(
      cacheKey,
      JSON.stringify({
        subject,
        base: base?.href ?? null,
        ...(services === null ? {} : { services }),
      }),
      Math.max(lifetime, 60),
    );
    cached = { subject, base: base?.href ?? null, services };
    // The body is the token's principal; a re-used session answers it from the cache.
    keystoneBodies.set(cacheKey, body);
  }
  const session = cached!;
  return {
    ...noAuth,
    body: keystoneBodies.get(cacheKey),
    headers: assertSafeValues({ [auth.header]: auth.prefix + session.subject }),
    // The address a route is joined onto. A per-service pack answers from the route's own
    // prefix; every other shape keeps the one `serviceType` endpoint.
    base: keystoneBase(request.url, session),
  };
}

/**
 * The address this request is joined onto. With `serviceEndpoints`, the longest declared
 * prefix that the resolved route starts with decides; any other route belongs to the
 * `serviceType` endpoint the catalog also names. Without the map, that one endpoint serves
 * every route.
 */
function keystoneBase(
  target: URL,
  cached: KeystoneSession,
): URL | null {
  if (cached.services !== null && cached.services.length > 0) {
    // A route under a declared service prefix goes to that service. Every other route is a
    // core API the `serviceType` endpoint itself carries (Nova's `/servers`, `/flavors`,
    // `/os-keypairs`, ...), so it is joined onto that endpoint.
    const match = cached.services.find(
      ([prefix]) => target.pathname === prefix || target.pathname.startsWith(prefix + '/'),
    );
    return new URL(match === undefined ? cached.base! : match[1]);
  }
  return cached.base === null ? null : new URL(cached.base);
}

function pointer(value: unknown, path: string): unknown {
  let current: unknown = value;
  for (const segment of path.split('/').slice(1)) {
    if (current === null || typeof current !== 'object') return undefined;
    current = (current as Record<string, unknown>)[segment.replaceAll('~1', '/').replaceAll('~0', '~')];
  }
  return current;
}

/**
 * The one public/internal endpoint of one catalog service type in the token's catalog. The
 * endpoint must be https, carry no credentials/query, be a deployment-pinned catalog origin
 * and not be a private address; zero or several matches fail closed.
 */
function catalogEndpoint(
  body: unknown,
  auth: Extract<AuthConfig, { kind: 'keystone-v3' }>,
  origins: OriginPolicy,
  serviceType: string,
): URL {
  const catalog = pointer(body, '/token/catalog');
  if (!Array.isArray(catalog)) throw new ProviderAuthError('provider_auth_failed');
  const matches: URL[] = [];
  for (const service of catalog) {
    if (!service || typeof service !== 'object') continue;
    if ((service as { type?: unknown }).type !== serviceType) continue;
    const endpoints = (service as { endpoints?: unknown }).endpoints;
    if (!Array.isArray(endpoints)) continue;
    for (const endpoint of endpoints) {
      if (!endpoint || typeof endpoint !== 'object') continue;
      const row = endpoint as { interface?: unknown; region?: unknown; region_id?: unknown; url?: unknown };
      if (row.interface !== auth.interface) continue;
      const region = row.region_id ?? row.region;
      if (auth.region !== null && region !== undefined && region !== auth.region) continue;
      if (typeof row.url !== 'string') continue;
      let url: URL;
      try {
        url = new URL(row.url);
      } catch {
        continue;
      }
      if (
        url.protocol !== 'https:' ||
        url.username ||
        url.password ||
        url.search ||
        url.hash ||
        !origins.catalogOrigins.has(url.origin) ||
        isPrivateHost(url.hostname)
      )
        continue;
      matches.push(url);
    }
  }
  if (matches.length !== 1) throw new ProviderAuthError('provider_auth_failed');
  return matches[0]!;
}

/**
 * The catalog addresses a request may be joined onto: the `serviceType` endpoint every
 * route falls back to, and (for a pack that declares `serviceEndpoints`) each declared
 * service's own endpoint, keyed by its route prefixes (longest first).
 */
function catalogAddresses(
  body: unknown,
  auth: Extract<AuthConfig, { kind: 'keystone-v3' }>,
  origins: OriginPolicy,
): readonly [URL, KeystoneServiceRoutes | null] {
  const base = catalogEndpoint(body, auth, origins, auth.serviceType);
  const declared = auth.serviceEndpoints;
  if (declared === undefined) return [base, null];
  const prefixes: Array<[string, string]> = [];
  for (const entry of declared) {
    // Each declared service must name exactly one endpoint, or the pack is refused: a lease
    // whose teardown cannot address its own service must never be accepted.
    const endpoint = catalogEndpoint(body, auth, origins, entry.type);
    prefixes.push([entry.prefix, endpoint.href]);
  }
  prefixes.sort(([a], [b]) => b.length - a.length || (a < b ? -1 : a > b ? 1 : 0));
  return [base, prefixes];
}

type KeystoneServiceRoutes = ReadonlyArray<[string, string]>;

