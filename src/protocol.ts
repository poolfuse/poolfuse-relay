export const version = '2.5.1';
/** The signed-request/`configHash` protocol revision. Independent of the release version. */
export const protocolVersion = '2';
export const windowMs = 60_000;
export const maxBody = 128 * 1024;
/** Thirty days: the maximum lease TTL the API, dashboards and relay accept. */
export const maxLeaseTtlSeconds = 30 * 24 * 60 * 60;
export const defaultLeaseMinTtlSeconds = 300;
/** `PROVIDER` is a validated slug, not a closed enum: a pack names its provider. */
export const providerSlug = /^[a-z0-9-]{1,32}$/;
/** Kept for callers that name the relay's provider field; the value is a slug. */
export type Provider = string;

/**
 * The TTL bounds a relay advertises and enforces. `configuredMax` is the operator's
 * value (used verbatim by the create guard, exactly as before); `max` is what the
 * relay can honestly promise, clamped to the protocol maximum.
 */
export function leaseTtlBounds(env: {
  LEASE_MIN_TTL_SECONDS?: string;
  LEASE_MAX_TTL_SECONDS?: string;
}) {
  const min = Number(env.LEASE_MIN_TTL_SECONDS ?? String(defaultLeaseMinTtlSeconds));
  const configuredMax = Number(env.LEASE_MAX_TTL_SECONDS ?? String(maxLeaseTtlSeconds));
  const max =
    Number.isSafeInteger(configuredMax) && configuredMax > 0
      ? Math.min(configuredMax, maxLeaseTtlSeconds)
      : maxLeaseTtlSeconds;
  return { min, configuredMax, max };
}
/**
 * Whether the relay serves a signed deadline extension. On by default; `LEASE_EXTENSIONS=false`
 * turns it off, which also removes the capability header, so no control plane moves a deadline
 * this relay no longer reaps itself.
 */
export function leaseExtensionsEnabled(env: { LEASE_EXTENSIONS?: string }) {
  return env.LEASE_EXTENSIONS?.trim().toLowerCase() !== 'false';
}
export const header = {
  key: 'x-monovps-key-id',
  timestamp: 'x-monovps-timestamp',
  nonce: 'x-monovps-nonce',
  signature: 'x-monovps-signature',
  relay: 'x-monovps-relay-id',
  /** The configuration hash a signed request was authorized against. */
  policy: 'x-monovps-policy-hash',
  /** Info-response capability: the relay enforces the configuration pin above. */
  policyVersion: 'x-monovps-policy-hash-version',
  /** Info-response capability: the largest lease TTL this relay accepts, in seconds. */
  leaseMaxTtlSeconds: 'x-monovps-lease-max-ttl-seconds',
  /**
   * Info-response capability: the largest lease extension this relay accepts, in seconds.
   * Present only on a relay that accepts a signed extension (its teardown alarm moves);
   * a control plane must never extend a lease on a relay that omits it.
   */
  leaseExtendSeconds: 'x-monovps-lease-extend-seconds',
  /** Request/response negotiation for the signed v2 info envelope. */
  infoV2: 'x-monovps-info-v2',
  /** Info-response capability: the configuration identity (not the release version). */
  configHash: 'x-monovps-config-hash',
  /** Info-response capability: the exact installed pack payload identity. */
  packHash: 'x-monovps-pack-hash',
  /** Info-response capability: the installed pack carries egress firewall routes. */
  firewall: 'x-monovps-firewall',
  /** Info-response capabilities: the split caps, so 1.x parsers keep their body shape. */
  maxPersistent: 'x-monovps-max-persistent',
  maxLeased: 'x-monovps-max-leased',
  createsPerHour: 'x-monovps-creates-per-hour',
  /** The customer-held local secret for the operator emergency reap; never a PoolFuse key. */
  emergencyToken: 'x-monovps-emergency-token',
  error: 'x-monovps-relay-error',
} as const;
/** `/v1/info` advertises this value when signed requests must carry the pinned hash. */
export const policyHashVersion = '2';
export const encoder = new TextEncoder();
export const keyIdPattern = /^[a-f0-9]{64}$/;
export const noncePattern = /^[a-f0-9]{32}$/;
/** The local operator endpoint; it needs no MonoVPS signature and never calls MonoVPS. */
export const emergencyReapPath = '/v1/monovps/emergency/reap';
/**
 * The wire code the 80% daily row-write breaker answers a refused create with. Teardown
 * is never gated, so this is a durable, non-retryable refusal rather than an outage: the
 * control plane must not retry it or open the credential circuit breaker for it.
 */
export const relayWriteBudgetCode = 'relay_daily_write_budget_nearing_limit';

/**
 * Compare two secrets without leaking where they differ, or how long they are, through
 * timing: hash both to a fixed length, then fold every byte into one accumulator.
 */
export async function sameSecret(expected: string, provided: string) {
  const [a, b] = await Promise.all([
    sha256(encoder.encode(expected)),
    sha256(encoder.encode(provided)),
  ]);
  let difference = 0;
  for (let index = 0; index < a.length; index += 1)
    difference |= a.charCodeAt(index) ^ b.charCodeAt(index);
  return difference === 0;
}

export function relayVersionAtLeast(version: string, minimum: string) {
  const parts = version.split('.').map(Number);
  const required = minimum.split('.').map(Number);
  const difference = required.findIndex((part, index) => part !== parts[index]);
  return difference === -1 || parts[difference]! > required[difference]!;
}
/** The caps and placement a pack-aware relay advertises. */
export type Guardrails = {
  plans: string[];
  regions: string[];
  maxPersistent: number;
  maxLeased: number;
  createsPerHour: number;
  /** Volume creates allowed at once, and the largest single volume in GB. */
  maxVolumes: number;
  maxVolumeGb: number;
  /** Operator's hourly price ceiling in micro-USD; absent means no ceiling. */
  maxHourlyMicros?: number;
  requiredLabel: string;
  /** Present only when the operator set `ALLOW_CONSOLE=true`. */
  allowConsole?: true;
  /**
   * The relay's lease-only mode. Present when lease-only is on, which is the default;
   * only `LEASE_ONLY=false` leaves it absent.
   */
  leaseOnly?: boolean;
};

/** The environment a pack is validated against. */
export type RelayPackEnv = {
  PROVIDER: string;
  CLOUD_API_ORIGIN: string;
  RELAY_PACK?: string;
  SENTINEL_ID?: string;
  HETZNER_SENTINEL_ID?: string;
};

export function reject(status: number, code: string) {
  return Response.json(
    { error: code },
    { status, headers: { [header.error]: code, 'cache-control': 'no-store' } },
  );
}

export function base64(bytes: ArrayBuffer | Uint8Array): string {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)));
}

export function bytes(value: string): Uint8Array<ArrayBuffer> {
  if (!/^[a-zA-Z0-9+/]+={0,2}$/.test(value)) throw new Error('Invalid base64');
  return Uint8Array.from(atob(value), (char) => char.charCodeAt(0));
}

export async function sha256(bytes: BufferSource): Promise<string> {
  return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)), (byte) =>
    byte.toString(16).padStart(2, '0'),
  ).join('');
}

/** JSON with object keys recursively sorted; arrays retain their policy-defined order. */
export function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value !== null && typeof value === 'object') {
    const entries = Object.entries(value).filter(([, item]) => item !== undefined).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0);
    return `{${entries.map(([key, item]) => `${JSON.stringify(key)}:${canonicalJson(item)}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

/**
 * The split pin: the configuration identity a signed request was authorized against.
 * A pack change does not alter it, so a pack upgrade never invalidates an in-flight
 * lease request. It covers the provider, origin, guardrails, caps, TTL bounds, the
 * identity sentinel and lease-only mode.
 */
export async function hashConfig(value: unknown): Promise<string> {
  return sha256(encoder.encode(canonicalJson(value)));
}

/**
 * The signed request message. When the caller knows the relay's pinned configuration hash,
 * it is appended to the signed payload so the relay can reject a stale or changed
 * configuration before any provider I/O.
 */
export async function requestMessage(
  method: string,
  url: URL,
  body: BufferSource,
  timestamp: string,
  nonce: string,
  relay: string,
  keyId: string,
  policyHash?: string,
) {
  return encoder.encode(
    JSON.stringify([
      'monovps-relay-request-v1',
      method,
      url.pathname,
      url.search.slice(1),
      await sha256(body),
      timestamp,
      nonce,
      relay,
      keyId,
      ...(policyHash === undefined ? [] : [policyHash]),
    ]),
  );
}

export async function infoMessage(body: BufferSource, nonce: string, relay: string) {
  return encoder.encode(
    JSON.stringify(['monovps-relay-info-v1', await sha256(body), nonce, relay]),
  );
}

/** The capability headers whose values the v2 info signature binds. */
export const infoCapabilityHeaders = [
  header.policyVersion,
  header.leaseMaxTtlSeconds,
  header.configHash,
  header.packHash,
  header.maxPersistent,
  header.maxLeased,
  header.createsPerHour,
] as const;

export async function infoHeaderDigest(
  values: Record<string, string | undefined>,
): Promise<string> {
  return sha256(
    encoder.encode(
      canonicalJson(
        Object.fromEntries(
          infoCapabilityHeaders.map((name) => [name, values[name] ?? '']),
        ),
      ),
    ),
  );
}

/**
 * The v2 info envelope. The v1 body signature is unchanged so a 1.x control plane keeps
 * validating a 2.0 relay. A control plane that sends the v2 negotiation header gets this
 * envelope, which also binds every capability header.
 */
export async function infoV2Message(
  body: BufferSource,
  values: Record<string, string | undefined>,
  nonce: string,
  relay: string,
) {
  return encoder.encode(
    JSON.stringify([
      'monovps-relay-info-v2',
      await sha256(body),
      await infoHeaderDigest(values),
      nonce,
      relay,
    ]),
  );
}

/** The canonical payload a receipt signature covers. Frozen once 2.0.0 ships. */
export function receiptMessage(fields: Record<string, unknown>) {
  return encoder.encode(JSON.stringify(['monovps-relay-receipt-v1', canonicalJson(fields)]));
}

/**
 * The signed statement a relay-side absence probe returns. It is the relay's own
 * `findByMarker` + exact-GET proof bound to the lease and the server id the control
 * plane recorded, so the caller never has to read the required-label inventory.
 */
export function absenceMessage(fields: Record<string, unknown>) {
  return encoder.encode(JSON.stringify(['monovps-relay-absence-v1', canonicalJson(fields)]));
}
