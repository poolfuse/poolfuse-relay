import type { PolicyPack } from './packs/schema';
import {
  LeaseLedger,
  emergencyReapBudgetMs,
  hasLeaseMarker,
  leaseIdPattern,
  leaseMarkerValue,
  leasePath,
  markerCollection,
  regionScoped,
  terminalMarkerStates,
  terminalStatus,
  type EmergencyReapResult,
} from './lease';
import { relayInfoBody } from './info';
import {
  absenceMessage,
  base64,
  emergencyReapPath,
  hashConfig,
  infoV2Message,
  leaseTtlBounds,
  maxLeaseTtlSeconds,
  bytes,
  encoder,
  header,
  infoMessage,
  keyIdPattern,
  maxBody,
  noncePattern,
  policyHashVersion,
  providerSlug,
  receiptMessage,
  reject,
  relayWriteBudgetCode,
  requestMessage,
  sameSecret,
  sha256,
  version,
  windowMs,
  type Guardrails,
} from './protocol';
import { PackStore, RelayPackError, loadRelayPack, type LoadedPack } from './pack';
import {
  acceptAction,
  accountIdentityFrom,
  accountIdentityPath,
  accountIdentityRoute,
  principalAccountIdentity,
  accountIdentitySearch,
  acceptCreate,
  pinnedValuesMatch,
  applyCreateAllocation,
  acceptCreateOptions,
  acceptFirewallAction,
  acceptFirewallCreate,
  acceptFirewallUpdate,
  acceptTagCreate,
  acceptVolumeAction,
  consoleAllowed,
  tagResourceTargets,
  tagResourcesBody,
  firewallAttachments,
  leaseOnlyEgressAllowed,
  managedFirewallName,
  createDevices,
  createName,
  defaultProjectSearch,
  guardedItemId,
  guardPathMatches,
  stripPublicPlan,
  guardrails,
  hasLabel,
  isConsoleAction,
  isRecoveryAction,
  markerState,
  nativeServerId,
  keyPath,
  leaseOnly,
  regionPlaceholder,
  prepareVolumeCreate,
  record,
  pinnedQuery,
  relayMarkerFor,
  relayMarkerValue,
  rule,
  samePath,
  sentinelId,
  serverPath,
  stripConsoleFields,
  validLabelOwner,
  validVolumeId,
  volumePath,
  writePointer,
} from './policy';
import { PageResponseError, PageWalkCapped, PageWalkIncomplete, pageRows, walkPages } from './pagination';
import { envelope, pointer, pointerTail } from './pointer';
import {
  AccessTokenCache,
  ProviderAuthError,
  SecretStore,
  authorize,
  invalidateToken,
  isPrivateHost,
  originPolicy,
  packAuth,
  type AuthDependencies,
  type OriginPolicy,
} from './auth';
import {
  formEntries,
  normalizeQueryAnswer,
  queryErrorCode,
  queryOperation,
  queryRequest,
  resolveQueryPath,
  type QueryOperation,
} from './query';
import { xmlToJson } from './xml';
import { readCappedText } from './http';
import {
  isPasswordSuppressionPublicKey,
  passwordSuppressionKeyName,
  passwordSuppressionPublicKey,
} from './password-suppression-key';
import { createsInWindow, recordCreate, serverSlots } from './caps';
import { systemClock, type Clock, type RelayStorage } from './storage';
import {
  DailyWriteBudget,
  meterSqlWrites,
  type DailyWriteBudgetStatus,
} from './write-budget';

export interface RelayEnv {
  PROVIDER: string;
  CLOUD_API_ORIGIN: string;
  RELAY_PACK?: string;
  ALLOWED_PLANS: string;
  ALLOWED_REGIONS: string;
  MAX_PERSISTENT?: string;
  MAX_LEASED?: string;
  CREATES_PER_HOUR?: string;
  MAX_SERVERS?: string;
  MAX_VOLUMES?: string;
  MAX_VOLUME_GB?: string;
  MAX_HOURLY_MICRO_USD?: string;
  LEASE_MIN_TTL_SECONDS?: string;
  LEASE_MAX_TTL_SECONDS?: string;
  LEASE_ONLY?: string;
  ALLOW_CONSOLE?: string;
  /**
   * The daily Durable Object SQLite row-write ceiling the 80% breaker measures. Unset
   * keeps the Workers Free default (100,000 rows/day). A set value must be an integer of
   * at least 100: `write-budget.ts` refuses `0`, `off`, `unlimited`, a negative or a
   * non-numeric value at startup rather than disabling the breaker, and Workers Paid
   * operators raise it to their plan's ceiling. The last 20% is always reserved for
   * deletion, the alarm reaper and the local reap.
   */
  RELAY_DAILY_SQL_WRITE_LIMIT?: string;
  /** Customer-held local secret for the emergency reap; never a PoolFuse credential. */
  POOLFUSE_RELAY_EMERGENCY_TOKEN?: string;
  /** Legacy name for the same local secret; read when the PoolFuse name is unset. */
  OPERATOR_EMERGENCY_TOKEN?: string;
  /** Pre-rename brand name for the same local secret, read last. */
  MONOVPS_RELAY_EMERGENCY_TOKEN?: string;
  REQUIRED_LABEL: string;
  /**
   * The operator's own account organization, the only value a pack's `{organization}` is
   * filled from (an organization-scoped placement default). One opaque account id; unset or
   * malformed fails that lookup closed and is never sent anywhere. It is never logged.
   */
  ACCOUNT_ORGANIZATION?: string;
  SENTINEL_ID?: string;
  HETZNER_SENTINEL_ID?: string;
  CLOUD_API_TOKEN?: string;
  CLOUD_API_TOKEN_STORE?: { get(): Promise<string> };
  /** Named secrets (JSON object). `token` is the legacy single-provider-token slot. */
  CLOUD_API_SECRETS?: string;
  /** https origins a credential exchange may reach, comma separated. */
  TOKEN_ORIGIN?: string;
  /** https origins a Keystone service catalog may address, comma separated. */
  CATALOG_ORIGINS?: string;
  POOLFUSE_PUBLIC_KEY?: string;
  POOLFUSE_CONNECTION_ID?: string;
  /** Legacy names for the same pin; read when the PoolFuse names are unset. */
  MONOVPS_PUBLIC_KEY?: string;
  MONOVPS_CONNECTION_ID?: string;
}

type EnvVars = object;

/** Read each name in order and return the first non-blank string value. */
export function envValue(env: EnvVars, ...names: string[]) {
  const record = env as Record<string, unknown>;
  for (const name of names) {
    if (!Object.hasOwn(record, name)) continue;
    const raw = record[name];
    if (typeof raw !== 'string') continue;
    const value = raw.trim();
    if (value) return value;
  }
  return '';
}

/** The signing pin. PoolFuse names win; the legacy MONOVPS_* names still work. */
export function relayPin(env: RelayEnv) {
  return {
    publicKey: envValue(env, 'POOLFUSE_PUBLIC_KEY', 'MONOVPS_PUBLIC_KEY'),
    connectionId: envValue(env, 'POOLFUSE_CONNECTION_ID', 'MONOVPS_CONNECTION_ID'),
  };
}

/** The customer-held local emergency secret, under either brand name. */
export function relayEmergencyToken(env: RelayEnv) {
  return envValue(
    env,
    'POOLFUSE_RELAY_EMERGENCY_TOKEN',
    'OPERATOR_EMERGENCY_TOKEN',
    'MONOVPS_RELAY_EMERGENCY_TOKEN',
  );
}

/** The per-object state a Worker reaches over RPC; a relay core implements it in-process. */
export interface RelayDispatcher {
  info(nonce: string, origin: string, v2?: boolean): Promise<Response>;
  /** Whether a valid pack is installed; a signed request cannot proceed without one. */
  packStatus(): Promise<{ ok: true; hash: string } | { ok: false; code: 'relay_pack_invalid' }>;
  /** Local operator emergency teardown; no MonoVPS signature or call is involved. */
  emergencyReap(adopt?: readonly string[]): Promise<Response>;
  forward(
    nonce: string,
    timestamp: number,
    method: string,
    path: string,
    payload: Uint8Array<ArrayBuffer>,
  ): Promise<Response>;
}

async function bodyBytes(request: Request) {
  if (!request.body) return new Uint8Array();
  const reader = request.body.getReader();
  const buffer = new Uint8Array(maxBody);
  let length = 0;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) return buffer.subarray(0, length);
      if (length + value.byteLength > maxBody) throw new Error('Request too large');
      buffer.set(value, length);
      length += value.byteLength;
    }
  } finally {
    await reader.cancel();
  }
}

async function authenticate(request: Request, url: URL, body: Uint8Array<ArrayBuffer>, env: RelayEnv) {
  const keyId = request.headers.get(header.key) ?? '';
  const timestamp = request.headers.get(header.timestamp) ?? '';
  const nonce = request.headers.get(header.nonce) ?? '';
  const signature = request.headers.get(header.signature) ?? '';
  const relay = request.headers.get(header.relay);
  // The pin is signed together with the request; the relay later compares it to its own hash.
  const policy = request.headers.get(header.policy) ?? undefined;
  const pin = relayPin(env);
  if (!keyIdPattern.test(pin.connectionId)) return false;
  if (
    !keyIdPattern.test(keyId) ||
    !noncePattern.test(nonce) ||
    !/^\d{13}$/.test(timestamp) ||
    Math.abs(Date.now() - Number(timestamp)) > windowMs ||
    relay !== `${url.origin}#${pin.connectionId}`
  )
    return false;
  for (const encoded of pin.publicKey.split(',').slice(0, 4)) {
    const raw = bytes(encoded.trim());
    if ((await sha256(raw)) !== keyId) continue;
    const publicKey = await crypto.subtle.importKey('raw', raw, 'Ed25519', false, ['verify']);
    return crypto.subtle.verify(
      'Ed25519',
      publicKey,
      bytes(signature),
      await requestMessage(request.method, url, body, timestamp, nonce, relay, keyId, policy),
    );
  }
  return false;
}

/**
 * The split pin a relay advertises from `/v1/info`. Signed requests must name it so a
 * stale pin fails before the relay reaches any provider endpoint. It deliberately does
 * not cover the pack payload: a pack upgrade never invalidates an in-flight request.
 */
export async function configHashFor(env: RelayEnv) {
  if (!providerSlug.test(env.PROVIDER)) throw new Error('Invalid provider');
  const limits = guardrails(env);
  return hashConfig({
    protocolVersion: '2',
    provider: env.PROVIDER,
    cloudApiOrigin: env.CLOUD_API_ORIGIN,
    guardrails: limits,
    leaseMinTtlSeconds: Number(env.LEASE_MIN_TTL_SECONDS ?? '300'),
    leaseMaxTtlSeconds: Number(env.LEASE_MAX_TTL_SECONDS ?? maxLeaseTtlSeconds),
    sentinelId: sentinelId(env),
    leaseOnly: leaseOnly(env),
  });
}

/**
 * The signed request pipeline shared by the Worker entry (against a Durable Object
 * stub) and the Node runtime (against an in-process core). It authenticates before
 * any state or provider work, and checks the pinned policy hash before a nonce is
 * recorded.
 */
export async function handleRelayRequest(
  state: RelayDispatcher,
  request: Request,
  env: RelayEnv,
): Promise<Response> {
  const url = new URL(request.url);
  if (url.pathname === '/v1/info' && request.method === 'GET') {
    const nonce = url.searchParams.get('nonce') ?? '';
    if (!noncePattern.test(nonce) || [...url.searchParams.keys()].join() !== 'nonce')
      return reject(400, 'invalid_challenge');
    const v2 = request.headers.get(header.infoV2) === '1';
    return state.info(nonce, url.origin, v2).catch(() => reject(503, 'relay_unavailable'));
  }
  // The operator emergency reap is the one local, unsigned endpoint: it is meant to work
  // when PoolFuse is unreachable or dead, so it authenticates with the customer-held
  // POOLFUSE_RELAY_EMERGENCY_TOKEN (legacy: OPERATOR_EMERGENCY_TOKEN) and never consults
  // the control plane. Both failures are closed: an unconfigured relay has no way to
  // authorize the call at all.
  if (url.pathname === emergencyReapPath) {
    if (request.method !== 'POST') return reject(405, 'method_not_allowed');
    const token = relayEmergencyToken(env);
    // A short token is not a usable operator secret; refuse it exactly like an unset one.
    if (token.length < 16) return reject(503, 'emergency_reap_unavailable');
    const provided = request.headers.get(header.emergencyToken) ?? '';
    if (!(await sameSecret(token, provided).catch(() => false)))
      return reject(401, 'invalid_operator_token');
    const adopt = url.searchParams.getAll('adopt');
    if (
      adopt.length > 10 ||
      adopt.some((id) => !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(id))
    )
      return reject(400, 'invalid_body');
    return state.emergencyReap(adopt).catch(() => reject(503, 'relay_unavailable'));
  }
  const body = await bodyBytes(request).catch(() => null);
  if (!body) return reject(413, 'request_too_large');
  if (!(await authenticate(request, url, body, env).catch(() => false)))
    return reject(401, 'invalid_signature');
  // A missing or invalid pack stops provider work but never the reaper, which runs
  // below in its own lanes against the packs stored for existing leases.
  const status = await state.packStatus().catch(() => ({ ok: false as const, code: 'relay_pack_invalid' as const }));
  if (!status.ok) return reject(503, 'relay_pack_invalid');
  let expected: string;
  try {
    expected = await configHashFor(env);
  } catch {
    return reject(503, 'relay_unavailable');
  }
  // Checked before the replay record and any lease or provider operation.
  if (request.headers.get(header.policy) !== expected)
    return reject(409, 'relay_policy_changed');
  const nonce = request.headers.get(header.nonce)!;
  const timestamp = Number(request.headers.get(header.timestamp));
  return state
    .forward(nonce, timestamp, request.method, url.pathname + url.search, body)
    .catch((error: unknown) => {
      // Workers Logs keep this line, so it names the failure's class and its own code and
      // never its message: a message can quote a provider body (Response#json's SyntaxError
      // does) or anything else that held a secret. The wire answer stays generic.
      console.error('relay_forward_failed', forwardFailure(error));
      return reject(503, 'relay_unavailable');
    });
}

/** The loggable shape of a failed forward: a bounded class name and code, no message. */
export function forwardFailure(error: unknown): { error: string; code?: string } {
  const name = error instanceof Error && /^[A-Za-z]{1,40}$/.test(error.name) ? error.name : 'unknown';
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === 'string' && /^[a-z0-9_]{1,64}$/.test(code) ? { error: name, code } : { error: name };
}

/**
 * Address `target` at a catalog base that may include its own path prefix. A catalog
 * endpoint ends in its service's version segment (`/v2.1` for Nova, `/v3/<project>` for
 * Cinder), and a pack's routes are the native paths that usually repeat it; the join must
 * never produce `/v2.1/v2.1/servers`, so a version segment the route already carries is not
 * added again from the base. Any other base prefix (`/identity`, a deployment's own
 * sub-path) is always kept.
 */
export const VERSION_SEGMENT = /^v\d+(?:\.\d+)?(?:[a-z0-9]*)?$/i;
/** True for the project-id segment a Cinder endpoint carries after its version (`/v3/<project>`). */
export const PROJECT_SEGMENT = /^(?:[0-9a-f]{32}|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$/i;
export function withBase(base: URL, target: URL) {
  const segments = base.pathname.replace(/\/$/, '').split('/').filter(Boolean);
  const first = target.pathname.split('/').filter(Boolean)[0] ?? '';
  // The version is the base's last segment, or the one before the project id it carries
  // (`/v3/<project>`). A route that repeats the version is joined at what precedes it, so
  // `/v3/<project>/volumes` on a `/v3/<project>` base stays single-prefixed instead of
  // becoming `/v3/<project>/v3/<project>/volumes`.
  let versionIndex = segments.length - 1;
  if (segments.length > 1 && PROJECT_SEGMENT.test(segments[versionIndex] ?? ''))
    versionIndex -= 1;
  const version = segments[versionIndex] ?? '';
  const repeated =
    VERSION_SEGMENT.test(version) &&
    VERSION_SEGMENT.test(first) &&
    first.toLowerCase() === version.toLowerCase();
  const prefix = (repeated ? segments.slice(0, versionIndex) : segments)
    .map((segment) => '/' + segment)
    .join('');
  return new URL(base.origin + prefix + target.pathname + target.search);
}

function providerResponse(response: Response) {
  if (response.status >= 300 && response.status < 400) return reject(502, 'provider_redirect');
  const headers = new Headers({ 'cache-control': 'no-store' });
  for (const name of [
    'content-type',
    'ratelimit-limit',
    'ratelimit-reset',
    'ratelimit-remaining',
    'retry-after',
  ]) {
    const value = response.headers.get(name);
    if (value) headers.set(name, value);
  }
  return new Response(response.body, { status: response.status, headers });
}

type Json = NonNullable<ReturnType<typeof record>>;

/**
 * The status a query-API answer may carry. A 404 means "the resource is gone" to the
 * teardown recipe and the absence proof, so a query API answers it only when the pack's own
 * not-found code matched; anything else that arrives as 404 (a bare body, an unmapped code,
 * a gateway's HTML page) becomes a 502 so a provider fault is never read as absence.
 */
/**
 * The identity payload a bearer token signs: the middle segment of a compact JWS
 * (`header.payload.signature`). A token that is not one, or whose payload is not an object,
 * has no claims - and a pack that states its account from claims is then refused.
 */
function decodeTokenClaims(token: string): Json | null {
  const parts = token.split('.');
  if (parts.length !== 3 || parts[1] === '') return null;
  try {
    const padded = parts[1]!.replaceAll('-', '+').replaceAll('_', '/');
    const value: unknown = JSON.parse(atob(padded + '='.repeat((4 - (padded.length % 4)) % 4)));
    return record(value);
  } catch {
    return null;
  }
}

function failClosedQueryStatus(status: number, query: PolicyPack['queryApi']) {
  return query !== undefined && status === 404 ? 502 : status;
}
/**
 * The credential families whose token this relay exchanges for itself. Their access token is
 * the principal an account route would otherwise be read for (an IBM IAM bearer signs the
 * account id), so a pack of one may state its account from it. A `bearer` pack is NOT here:
 * its key never leaves the relay, so nothing borrows it to read a second service.
 */
const TOKEN_ORIGINS = ['oauth-jwt-exchange', 'oauth-client-credentials', 'apikey-exchange'] as const;

type InfoKeys = { privateKey: string; publicKey: string };

/**
 * The key a plan record carries one of the row's tokens under. A plan the create states as
 * one record (`plan: {id, family, size}`) names each token by the catalog row's own field
 * name, so the pack declares one pointer per token and the relay reads it back unchanged.
 */
function planToken(path: string): string {
  return pointerTail(path) ?? path;
}

/**
 * The 80% daily row-write breaker refused a new create. The response keeps the reserved
 * 20% of the day's SQLite budget for deletion, the alarm reaper and the local reap, and
 * names the operational numbers an operator needs to wait or raise the ceiling.
 */
function rejectWriteBudget(status: DailyWriteBudgetStatus) {
  const code = relayWriteBudgetCode;
  return Response.json(
    {
      error: code,
      details: {
        dailyWriteLimit: status.dailyWriteLimit,
        dailyWritesUsed: status.dailyWritesUsed,
        resetsAtUtc: status.resetsAtUtc,
      },
    },
    { status: 503, headers: { [header.error]: code, 'cache-control': 'no-store' } },
  );
}
/** A due lease this far past its deadline with no reaper run or timer is a stall. */
const REAPER_STALL_MS = 2 * 60_000;
/**
 * Keep a used nonce for this long after its acceptance window closes. The clock is wall
 * time, and a VM snapshot restore or NTP step can move it backward after the row would
 * otherwise be pruned; the margin keeps that replay rejected. A backward jump larger than
 * the margin is documented residual risk, not a reason to trust a monotonic clock for the
 * acceptance window itself.
 */
const NONCE_RETENTION_MS = 10 * 60_000;
/**
 * Read-only signed requests (`GET`/`HEAD`) never write a `nonces` row: a signed read
 * flood would otherwise spend the row-write budget and drain the reserve teardown needs.
 * Their replay defence is this bounded, per-instance window instead. A nonce blocks a
 * replay for the same retention the SQL row would (`expires + NONCE_RETENTION_MS`), and
 * the oldest entries are evicted once the map is full, so a flood can neither reach
 * SQLite nor grow memory without bound. A replay across a Durable Object eviction is the
 * documented residual risk of not spending a row per read.
 *
 * The window is derived from the signature's own bound: `expires` is the request's
 * timestamp plus the 60-second `windowMs` skew tolerance (plus one millisecond), so the
 * in-memory entry keeps a nonce rejected for 60 seconds of accepted clock skew and then
 * `NONCE_RETENTION_MS` more. Once more than 4096 live nonces have been seen, the oldest
 * is evicted to keep memory bounded, which means only a replay older than the newest 4096
 * reads could be admitted again (the same documented risk class as an eviction).
 */
export class ReadNonceWindow {
  private readonly seen = new Map<string, number>();

  constructor(private readonly limit = 4096) {}

  /** True when this nonce was not seen before (and is now recorded); false on a replay. */
  admit(nonce: string, expires: number, now: number) {
    if ((this.seen.get(nonce) ?? 0) > now) return false;
    this.seen.delete(nonce);
    this.seen.set(nonce, expires + NONCE_RETENTION_MS);
    if (this.seen.size > this.limit) this.prune(now);
    return true;
  }

  /** Drop entries whose window closed, then the oldest live ones if still over the cap. */
  private prune(now: number) {
    for (const [nonce, until] of this.seen) {
      if (until > now && this.seen.size <= this.limit) break;
      this.seen.delete(nonce);
    }
  }
}
/** Relay mode verifies deletion receipts; it has no snapshot, backup or restore mutations. */
const receiptsPath = '/v1/monovps/receipts';

/**
 * The native operations a lease-only relay still permits. Leases own their server lifecycle, so
 * passthrough is limited to what identity verification, the ledger and recovery delivery need:
 * account identity, the fixed catalog, metadata for the exact image a lease creates from, the
 * identity sentinel, and reads of the fixed password-suppression public key. Every other mutation
 * and broad account read stays denied.
 */
/**
 * A placement default a lease must read before it can create anything: the one network a
 * region ships (`rules.defaultNetwork`), or the one project an account requires in every
 * zonal create (`rules.defaultProject`). Both are account-wide lists, so the read is
 * admitted only in the exact form the pack declares, and its answer is narrowed.
 */
type DefaultPlacement = 'defaultNetwork' | 'defaultProject';

/**
 * Which placement default a request is, or null. A default network is read
 * `GET <pathTemplate>?<query with the region interpolated>`; a default project is read
 * `GET <pathTemplate>?<query with {organization} filled from the operator env>`. Nothing
 * else is a placement read.
 */
function defaultPlacementLookup(
  pack: PolicyPack,
  method: string,
  url: URL,
  allowedRegions: ReadonlySet<string>,
  env: { ACCOUNT_ORGANIZATION?: string },
): DefaultPlacement | null {
  if (method !== 'GET') return null;
  const network = pack.rules.defaultNetwork;
  if (network && url.pathname === network.pathTemplate) {
    const declared = network.query ?? {};
    const names = Object.keys(declared);
    const params = new URLSearchParams(url.search);
    const entries = [...params.entries()];
    // A query is a match only when it carries exactly the declared parameters, each once,
    // and every `{region}` value is one of the regions this relay admits.
    if (
      entries.length === names.length &&
      names.every((name) => params.getAll(name).length === 1) &&
      names.every((name) => {
        const template = declared[name]!;
        const value = params.get(name)!;
        const region = template.split('{region}');
        if (region.length === 1) return value === template;
        if (region.length !== 2) return false;
        const [before, after] = region as [string, string];
        if (!value.startsWith(before) || !value.endsWith(after) || value.length <= before.length + after.length)
          return false;
        return allowedRegions.has(value.slice(before.length, value.length - after.length));
      })
    )
      return 'defaultNetwork';
  }
  const project = pack.rules.defaultProject;
  if (project) {
    // The project read is one exact route: the declared pathname plus the declared query,
    // with `{organization}` filled from this relay's own env. A lookup the env cannot
    // answer is not a placement read at all, so it stays denied.
    const search = defaultProjectSearch(project, env);
    if (search !== null && url.pathname === project.pathTemplate && url.search === search)
      return 'defaultProject';
  }
  return null;
}

/**
 * Answer one placement default read: the provider's own list, narrowed to the rows the
 * pack proves are the placement default, and each kept row narrowed again to the fields
 * this relay needs. A lease-only relay therefore never relays the rest of the account.
 */
async function defaultPlacementList(
  upstream: () => Promise<Response>,
  pack: PolicyPack,
  which: DefaultPlacement,
) {
  const answer = await upstream();
  if (!answer.ok) return providerResponse(answer);
  let body: Json;
  try {
    body = await answer.json<Json>();
  } catch {
    return reject(502, 'invalid_provider_response');
  }
  const config = which === 'defaultNetwork' ? pack.rules.defaultNetwork : pack.rules.defaultProject;
  if (!config) return reject(502, 'invalid_provider_response');
  const rows = pointer(body, config.listPointer);
  if (!Array.isArray(rows)) return reject(502, 'invalid_provider_response');
  // The default project is read as an account's own list and only carries a match field
  // when the pack names one; a network always proves itself by its own default flag.
  const matchField = 'matchField' in config ? config.matchField : undefined;
  const matched =
    which === 'defaultProject' && rows.length === 1 && matchField === undefined
      ? rows
      : matchField === undefined
        ? []
        : rows.filter((row) => pointer(row, matchField) === ('matchEquals' in config ? config.matchEquals : undefined));
  // Each row travels with only the id (and the field that proves it), never the rest of
  // the account's objects.
  const narrowed = matched.map((row) => {
    const fields: Record<string, unknown> = {};
    writePointer(fields, config.idField, pointer(row, config.idField));
    if (matchField !== undefined) writePointer(fields, matchField, pointer(row, matchField));
    return fields;
  });
  if (config.listPointer === '') return Response.json(narrowed, { headers: { 'cache-control': 'no-store' } });
  const envelopeKey = config.listPointer.slice(1).split('/')[0]!;
  return Response.json({ [envelopeKey]: narrowed }, { headers: { 'cache-control': 'no-store' } });
}

/**
 * The one query a guarded item's document read may carry, as the pack declares it: each
 * declared name once, with `{region}` rendered from the region this relay serves. Null
 * means the read is not servable here (an unrenderable placeholder), not an empty query.
 */
function guardQuery(pack: PolicyPack, path: string, servedRegions: ReadonlySet<string>): string | null {
  for (const guard of pack.teardown.guards ?? []) {
    if (guard.ownership === undefined || guardedItemId(pack, path) === null) continue;
    const rendered: Array<[string, string]> = [];
    for (const [name, template] of Object.entries(guard.ownership.query ?? {})) {
      const region = template.split('{region}');
      if (region.length === 1) {
        rendered.push([name, template]);
        continue;
      }
      const [before, after, ...rest] = region as [string, string, ...string[]];
      if (after === undefined || rest.length > 0) return null;
      if (servedRegions.size !== 1) return null;
      rendered.push([name, `${before}${[...servedRegions][0]}${after}`]);
    }
    return rendered.length ? `?${new URLSearchParams(rendered).toString()}` : '';
  }
  return null;
}

function leaseOnlyAllowed(
  pack: PolicyPack,
  method: string,
  url: URL,
  sentinel: string,
  ownsLeaseServer: (id: string) => boolean,
  ownsAction: (id: string) => boolean,
  /** The regions this relay serves, for a guarded read whose query names one. */
  regions: ReadonlySet<string>,
): boolean {
  const path = url.pathname;
  // Egress firewalls are lease-essential: the pack policy owns exactly which firewall
  // routes, query shapes and owned-server proofs a lease-only relay still serves.
  if (leaseOnlyEgressAllowed(pack, method, url, ownsLeaseServer, ownsAction)) return true;
  // A key create is lease-essential: the lease needs the password-suppression key on the
  // account. A lease-only relay accepts exactly that body, in the shape the pack declares.
  if (method === 'POST') return path === keyPath(pack) && !url.search;
  if (method !== 'GET') return false;
  // A guarded item's own document read is lease-essential: it is how the teardown proves a
  // volume or address riding a server delete is the lease's own. It is exactly one read of
  // one identifier, and the query is the pack's own declaration (a literal, or
  // `{region}` rendered from the one region this relay serves) and nothing else.
  if (guardedItemId(pack, path) !== null) {
    const query = guardQuery(pack, path, regions);
    if (query === null) return false;
    return url.search === query;
  }
  const allowed = pack.runtime.leaseOnly;
  // A collection that cannot be filtered by name is read whole to find the one key.
  if (pack.rules.suppressionKey?.lookup === 'by-list' && path === keyPath(pack) && url.search === '')
    return true;
  if (allowed.noQuery.includes(path)) return !url.search;
  if (allowed.sentinelPath && /^[1-9][0-9]{0,15}$/.test(sentinel) &&
      path === allowed.sentinelPath + sentinel) return !url.search;
  if (allowed.keyNameLookup && path === keyPath(pack) &&
      url.search === '?name=' + encodeURIComponent(passwordSuppressionKeyName)) return true;
  if (allowed.anyQuery.includes(path)) return true;
  // A pack may pin the exact query one of its lease-essential reads carries (a placement
  // lookup that is a filtered list). Only that literal pair is served; any other query on
  // the route still fails closed.
  if (url.search !== '' && pinnedQuery(pack, path, url.search)) return true;
  if (allowed.catalogPath === path)
    return url.searchParams.get('type') === 'distribution' &&
      url.searchParams.getAll('type').length === 1 && !url.searchParams.has('private');
  return allowed.imagePattern !== null && new RegExp(`^${allowed.imagePattern}$`).test(path);
}

/**
 * The name and material of a key create body. Most APIs take `{ name, public_key }`; a
 * pack may wrap the body in one envelope (a single `createRoot` segment) and name the
 * material differently (`ssh_key`). Anything else is not a key create at all.
 */
function suppressionKeyMaterial(pack: PolicyPack, body: Json) {
  const root = pack.rules.suppressionKey?.createRoot;
  const field = pack.rules.suppressionKey?.createPublicKeyField ?? 'public_key';
  const key = root === undefined || root === '' ? body : record(pointer(body, root));
  if (!key) return null;
  if (!Object.keys(key).every((name) => name === 'name' || name === field)) return null;
  if (root !== undefined && root !== '' && Object.keys(body).length !== 1) return null;
  return {
    name: typeof key.name === 'string' ? key.name : undefined,
    publicKey: key[field],
  };
}

/**
 * The exact suppression-key create a relay accepts: the body the control plane sends,
 * in the pack's declared envelope and field names, and nothing else.
 */
function isSuppressionKeyCreate(pack: PolicyPack, body: Json) {
  const material = suppressionKeyMaterial(pack, body);
  return (
    material !== null &&
    material.name === passwordSuppressionKeyName &&
    material.publicKey === passwordSuppressionPublicKey
  );
}

/**
 * The placement region a create body or a server row names. A region-addressed endpoint
 * carries it in its origin and has no field; an unreadable value yields null, which only
 * a template that needs a region treats as a refusal.
 */
function regionOf(pack: PolicyPack, row: Json | null): string | null {
  const field = pack.rules.regionField;
  if (field === null) return null;
  const value = pointer(row, field);
  return typeof value === 'string' ? value : null;
}

/**
 * Whether an image row carries every declared certifying check. A check names either the
 * exact scalar the field must hold (`status: "READY"`) or the family it must belong to
 * (`distribution` one of the server distributions a catalog also carries K3s images in).
 * A pack that declares no check is a dedicated OS-image endpoint, where membership is the
 * proof; `imageChecks` is `undefined` then, never an empty list.
 */
function imageChecksPass(
  checks: PolicyPack['runtime']['imageChecks'],
  row: Json,
): boolean {
  return (checks ?? []).every((check) => {
    const value = pointer(row, check.pointer);
    if (check.in !== undefined)
      return (check.in as unknown[]).some((allowed) => allowed === value);
    // A capability list certified by membership: the field must be an array that carries
    // the value, so an absent or differently shaped list never reads as "it has it".
    if (check.contains !== undefined)
      return Array.isArray(value) && value.some((entry) => entry === check.contains);
    return value === check.equals;
  });
}

/**
 * The exact fixed suppression-key create, in the envelope and material field the pack
 * declares: a bare `{ name, public_key }`, Vultr's `{ name, ssh_key }`, Nova's
 * `{ keypair: { name, public_key } }`. Anything else is not that key.
 */
function isOnlyPasswordSuppressionKey(pack: PolicyPack, body: Json | null) {
  if (!body) return false;
  const declared = pack.rules.suppressionKey;
  if (!declared) {
    return (
      Object.keys(body).length === 2 &&
      body.name === passwordSuppressionKeyName &&
      body.public_key === passwordSuppressionPublicKey
    );
  }
  return isSuppressionKeyCreate(pack, body);
}

/**
 * Storage-agnostic relay state: the Durable Object and the Node runtime both run this
 * exact class, so lease and teardown code is shared rather than forked.
 */
export class RelayCore implements RelayDispatcher {
  private mutation = Promise.resolve();
  private readonly leases: LeaseLedger;
  private readonly env: RelayEnv;
  private readonly packs: PackStore;
  private readonly secrets: SecretStore;
  private readonly tokens = new AccessTokenCache();
  private readonly origins: OriginPolicy;
  private readonly ready: Promise<LoadedPack | null>;
  /** The daily row-write counter behind the 80% admission breaker. */
  private readonly writes: DailyWriteBudget;
  /** Replay defence for read-only requests, which must never write a nonce row. */
  private readonly readNonces = new ReadNonceWindow();
  /**
   * The wall clock the write breaker's UTC day rolls over on. It is deliberately separate
   * from the lease clock: the platform resets the row ceiling at real UTC midnight, and a
   * verified or test-pinned lease clock must not move that boundary.
   */
  private writeBudgetNow: () => number = () => Date.now();
  private readonly storage: RelayStorage;
  private loaded: LoadedPack | null = null;
  private infoKeyPromise: Promise<InfoKeys> | undefined;
  private sweepSignal: AbortSignal | undefined;
  private get sql() {
    return this.storage.sql;
  }
  /** The pack installed at boot. Throws rather than serving provider I/O without one. */
  private pack(): PolicyPack {
    if (!this.loaded) throw new RelayPackError('missing');
    return this.loaded.pack;
  }

  /** The installed pack, or null when the configured pack was invalid at boot. */
  installedPack(): PolicyPack | null {
    return this.loaded?.pack ?? null;
  }

  constructor(
    env: RelayEnv,
    storage: RelayStorage,
    private clock: Clock = systemClock,
  ) {
    this.env = env;
    // Every SQL statement, in admission and in teardown alike, runs through one metered
    // seam so the breaker sees the same rows the platform bills.
    this.writes = new DailyWriteBudget(storage, env, () => this.writeBudgetNow());
    this.storage = meterSqlWrites(storage, this.writes);
    this.sql.exec(
      'CREATE TABLE IF NOT EXISTS nonces (nonce TEXT PRIMARY KEY, expires INTEGER NOT NULL)',
    );
    this.sql.exec('CREATE INDEX IF NOT EXISTS nonce_expiry ON nonces(expires)');
    this.sql.exec(
      'CREATE TABLE IF NOT EXISTS servers (name TEXT PRIMARY KEY, id TEXT, leased INTEGER NOT NULL DEFAULT 0, createdAt INTEGER NOT NULL DEFAULT 0)',
    );
    try {
      this.sql.exec('ALTER TABLE servers ADD COLUMN leased INTEGER NOT NULL DEFAULT 0');
    } catch {
      // An already-migrated database has the column.
    }
    try {
      this.sql.exec('ALTER TABLE servers ADD COLUMN createdAt INTEGER NOT NULL DEFAULT 0');
    } catch {
      // An already-migrated database has the column.
    }
    this.sql.exec(
      'CREATE TABLE IF NOT EXISTS keys_owned (id TEXT PRIMARY KEY, public_key TEXT NOT NULL)',
    );
    this.sql.exec('CREATE TABLE IF NOT EXISTS actions_owned (id TEXT PRIMARY KEY)');
    this.sql.exec('CREATE TABLE IF NOT EXISTS primary_ips_owned (id TEXT PRIMARY KEY)');
    this.packs = new PackStore(this.storage);
    this.secrets = new SecretStore(env, () =>
      this.loaded ? new Set(SecretStore.names(this.loaded.pack)) : null,
    );
    // A malformed origin policy is a deployment fault: fail closed, never fall back.
    this.origins = originPolicy(env);
    this.ready = this.installPack();
    this.leases = new LeaseLedger(
      this.storage,
      env,
      env.PROVIDER,
      { store: this.packs, current: () => this.loaded },
      // A lease step may carry a raw `text/plain` body (a cloud-config), which travels
      // beside the structured body so the ledger can ask the transport for it.
      (path, method, body, exact, action, rawText) =>
        this.upstream(this.url(path, exact), method, body, exact, action, rawText),
      (fields) => this.signReceipt(fields),
      () => this.relayIdentity(),
      clock,
    );
  }

  /**
   * Parse and install the configured pack. A bad pack is not fatal: the ledger and the
   * reaper keep running on the packs stored for existing leases, while signed requests
   * answer 503 and `/healthz` reports the fault.
   */
  private async installPack(): Promise<LoadedPack | null> {
    let loaded: LoadedPack;
    try {
      loaded = await loadRelayPack(this.env);
    } catch (error) {
      console.error(
        `relay pack: ${error instanceof RelayPackError ? error.reason : 'invalid'}; signed requests will answer 503`,
      );
      return null;
    }
    try {
      this.packs.install(loaded);
      this.loaded = loaded;
      this.bindLegacyLeases(loaded);
    } catch {
      // A storage failure while installing must not turn a valid pack into a crash;
      // signed requests still answer 503 until the next boot can install it.
      return null;
    }
    return loaded;
  }

  /**
   * Leases created on 1.x have no snapshot. The first 2.0 boot binds them to the live
   * pack, unless the lease records a different provider: that is a different recipe,
   * so the lease is surfaced for attention instead of being deleted with it.
   */
  private bindLegacyLeases(loaded: LoadedPack) {
    const rows = this.sql
      .exec<{ leaseId: string; provider: string | null }>(
        `SELECT leaseId, provider FROM leases
         WHERE leaseId NOT IN (SELECT leaseId FROM lease_packs)
           AND state IN ('creating', 'active', 'deleting', 'needs_attention')`,
      )
      .toArray();
    for (const row of rows) {
      if (row.provider !== null && row.provider !== loaded.pack.id) {
        this.sql.exec(
          `UPDATE leases SET state = 'needs_attention', lastError = 'pack_provider_mismatch',
            lastErrorAt = ? WHERE leaseId = ?`,
          this.clock.now(),
          row.leaseId,
        );
        continue;
      }
      this.packs.bind(row.leaseId, loaded.hash);
    }
  }

  /**
   * Boot work shared by both runtimes. Re-arming is forced so a runtime that did
   * not rehydrate the persisted alarm still schedules the overdue work. This runs
   * before the pack is awaited: only ledger storage is needed, and constructor-time
   * streaming (gz1 pack decode) must not sit behind the concurrency gate.
   */
  async start() {
    try {
      await this.exclusive(() => this.leases.reschedule(true));
    } finally {
      // Rescheduling writes lease rows; persist them before the first request answers.
      await this.settleWrites();
    }
  }

  async packStatus() {
    await this.ready;
    return this.loaded
      ? ({ ok: true as const, hash: this.loaded.hash })
      : ({ ok: false as const, code: 'relay_pack_invalid' as const });
  }

  /**
   * The daily row-write counter (`DECISIONS.md §1.8`). Non-sensitive operational
   * telemetry: it names the ceiling, the writes used so far and the reset time, never a
   * credential or a provider detail.
   */
  writeBudgetStatus(): Promise<DailyWriteBudgetStatus> {
    return this.writes.status();
  }

  /** Refuse a new create once the day's row-write budget is 80% spent, or null. */
  private async writeBudgetRefusal(): Promise<Response | null> {
    const status = await this.writes.status();
    return status.tripped ? rejectWriteBudget(status) : null;
  }

  /**
   * True when this non-DELETE mutation is a retry of an already-recorded lease. The
   * ledger answers it from the existing row and writes nothing new, so the breaker must
   * never turn a durable replay into a refusal. Only the exact lease create intent is
   * exempt: the recorded request id must match, so a mismatched id is not treated as a
   * replay here (the ledger's own conflict answer writes nothing either way). Every other
   * non-teardown mutation is gated before its nonce row.
   */
  private admittedLeaseReplay(path: string, method: string, payload: Uint8Array<ArrayBuffer>) {
    if (method !== 'POST' || path !== leasePath || !payload.byteLength) return false;
    try {
      const body = record(JSON.parse(new TextDecoder().decode(payload)));
      const leaseId = body?.leaseId;
      const requestId = body?.requestId;
      return (
        typeof leaseId === 'string' &&
        typeof requestId === 'string' &&
        this.leases.exists(leaseId, requestId)
      );
    } catch {
      return false;
    }
  }

  /**
   * Persist the day's row-write counter at a request boundary. A Durable Object can be
   * evicted between requests, and an idle one that only ever serves a few creates never
   * reaches the periodic flush window: without this, every wake-up would restart the
   * count at zero and a sparse fleet would never trip the breaker. One `storage.put` at
   * most per boundary (and none when nothing was written), so the cost is one row, not
   * one per statement.
   */
  private async settleWrites() {
    await this.writes.settle();
  }

  /** Lease health, plus the write-budget telemetry the operator uses to plan a fleet. */
  private async health() {
    const [response, budget] = await Promise.all([
      this.leases.health(),
      this.writes.status(),
    ]);
    const body = (await response.json()) as Record<string, unknown>;
    return Response.json(
      {
        ...body,
        dailyWriteLimit: budget.dailyWriteLimit,
        dailyWritesUsed: budget.dailyWritesUsed,
        dailyWriteBudgetTripped: budget.tripped,
        dailyWriteResetsAt: budget.resetsAtUtc,
      },
      { headers: { 'cache-control': 'no-store' } },
    );
  }

  /**
   * The local operator emergency teardown. It deletes every resource that carries this
   * relay's lease marker, using only the installed pack and the provider API: no control
   * plane request is made, so it works while the PoolFuse API is unreachable or dead.
   *
   * Both sources are swept: leases the ledger recorded (deleted through the stored recipe,
   * which also removes cascaded disks and proves absence) and servers the provider lists
   * with a lease marker the ledger never recorded (deleted through the installed recipe).
   * A resource the provider has not confirmed absent by the local deadline is reported,
   * not hidden, and one failure never stops the remaining deletions.
   */
  async emergencyReap(adopt: readonly string[] = []) {
    try {
      return await this.reapAll(adopt);
    } finally {
      // The local teardown is the path that must still work with the breaker tripped:
      // persist the rows it wrote before answering, even when the sweep failed.
      await this.settleWrites();
    }
  }

  private async reapAll(adopt: readonly string[]) {
    await this.ready;
    if (!this.loaded) return reject(503, 'relay_pack_invalid');
    const pack = this.loaded.pack;
    const relayId = await this.relayIdentity();
    const results: EmergencyReapResult[] = [];
    return this.exclusive(async () => {
      const deadline = Date.now() + emergencyReapBudgetMs;
      // Operator-named rows are re-read and must prove a lease marker before the ledger
      // records them; the normal ledger pass below then deletes them.
      for (const serverId of adopt) {
        const adopted = await this.leases.adoptMarkedServer(serverId);
        if ('error' in adopted)
          results.push({ leaseId: null, serverId, conclusion: 'failed', error: adopted.error });
      }
      const live = new Set(this.leases.emergencyLeaseIds());
      for (const leaseId of live)
        results.push(await this.leases.emergencyRemove(leaseId, deadline));
      const confirmed = new Set(
        results.filter((result) => result.conclusion === 'deleted').map((r) => r.leaseId),
      );
      let sweepError: string | undefined;
      try {
        const { proven, unproven } = await this.leaseMarkedServers(pack, relayId, deadline);
        for (const marked of proven) {
          // The ledger already proved this lease's server absent.
          if (confirmed.has(marked.leaseId)) continue;
          results.push(
            await this.leases.emergencyRemoveMarked(marked.leaseId, marked.id, deadline),
          );
        }
        for (const marked of unproven) {
          // A live ledger lease is the ledger's job. Anything else is a marked server this
          // relay cannot prove it created (another relay on the same account, or a server
          // from before the relay marker existed): report it, never delete it.
          if (live.has(marked.leaseId) || confirmed.has(marked.leaseId)) continue;
          results.push({
            leaseId: marked.leaseId,
            serverId: marked.id,
            conclusion: 'unproven',
            error: 'relay_identity_unproven',
          });
        }
      } catch {
        // The inventory itself failed. Report it beside the deletions that did happen;
        // an operator re-runs the reap once the provider answers again.
        sweepError = 'inventory_incomplete';
      }
      const remaining = results.filter((result) => result.conclusion !== 'deleted').length;
      return Response.json(
        {
          provider: this.env.PROVIDER,
          packId: pack.id,
          generatedAt: Date.now(),
          reaped: results,
          ...(sweepError ? { sweepError } : {}),
          // `confirmed` is the exit-code contract for `poolfuse relay reap-all --local`.
          confirmed: remaining === 0 && sweepError === undefined,
          remaining,
        },
        { headers: { 'cache-control': 'no-store' } },
      );
    });
  }

  /**
   * Every provider server row that carries a lease marker, split into the rows this relay
   * proves it created (its own `mcbp-relay` identity) and the rows it cannot. Ambiguous or
   * malformed markers are skipped. The deadline aborts the walk so one large account cannot
   * exceed the operator's local reap budget.
   */
  private async leaseMarkedServers(pack: PolicyPack, relayId: string, deadline: number) {
    const resource = this.resource('servers');
    const proven: { leaseId: string; id: string }[] = [];
    const unproven: { leaseId: string; id: string }[] = [];
    const seen = new Set<string>();
    // A region-scoped collection is walked once per allowed region: a server in any
    // region this relay may place into must be found, never missed as absent.
    const regions = regionScoped(pack) ? guardrails(this.env).regions : [null];
    for (const region of regions) {
      const initial = markerCollection(pack, region);
      if (initial === null) throw new PageWalkIncomplete();
      await this.walkMarked(pack, resource, initial, relayId, deadline, seen, proven, unproven);
    }
    return { proven, unproven };
  }

  private async walkMarked(
    pack: PolicyPack,
    resource: ReturnType<RelayCore['resource']>,
    initial: URL,
    relayId: string,
    deadline: number,
    seen: Set<string>,
    proven: { leaseId: string; id: string }[],
    unproven: { leaseId: string; id: string }[],
  ) {
    const terminals = terminalMarkerStates(pack);
    for await (const data of walkPages(pack, initial, resource.collection, async (next) => {
      if (Date.now() > deadline) throw new PageWalkIncomplete();
      const response = await this.upstream(next);
      if (!response.ok) throw new PageResponseError(providerResponse(response));
      return await response.json<Json>();
    })) {
      const rows = pageRows(data, resource.collection);
      if (rows === null) throw new PageWalkIncomplete();
      for (const item of rows) {
        const server = record(item);
        if (!server) continue;
        const id = nativeServerId(pack, server);
        const leaseId = leaseMarkerValue(pack, server);
        if (!id || !leaseId || !leaseIdPattern.test(leaseId) || seen.has(id)) continue;
        seen.add(id);
        // A tombstone row a provider keeps in its list is not a live server.
        if (terminalStatus(server, terminals)) continue;
        if (relayMarkerValue(pack, server) === relayMarkerFor(pack, relayId))
          proven.push({ leaseId, id });
        else unproven.push({ leaseId, id });
      }
    }
  }

  /**
   * The signed absence probe for one exact lease. It runs the two proofs the relay already
   * trusts (the unfiltered marker search and an exact server read) and binds them to the
   * server id the control plane recorded. A relay record is not needed, so it works after
   * the record was pruned; a missing current pack fails closed instead of certifying.
   */
  private async leaseAbsence(leaseId: string, url: URL) {
    const keys = [...url.searchParams.keys()];
    if (keys.some((key) => key !== 'server') || url.searchParams.getAll('server').length > 1)
      return reject(400, 'invalid_body');
    const server = url.searchParams.get('server');
    if (server !== null && !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(server))
      return reject(400, 'invalid_body');
    // A region-scoped pack can only be probed in a region; the operator's single allowed
    // region is the only one a lease this relay served can have used.
    const pack = this.pack();
    const regions = guardrails(this.env).regions;
    const region =
      pack.lease.regionQueryParam !== undefined || serverPath(pack).includes('{region}')
        ? regions.length === 1
          ? regions[0]!
          : null
        : null;
    let evidence: Awaited<ReturnType<LeaseLedger['absenceEvidence']>>;
    try {
      evidence = await this.leases.absenceEvidence(leaseId, server, region);
    } catch {
      // An unreadable provider is not absence; the caller retries or escalates.
      return reject(503, 'provider_unavailable');
    }
    const fields = {
      leaseId,
      absent: evidence.absent,
      serverId: evidence.serverId,
      expectedServerId: server,
      reason: evidence.reason,
      checkedAt: Date.now(),
      packHash: evidence.packHash,
      relayMarker: relayMarkerFor(this.pack(), await this.relayIdentity()),
      relayVersion: version,
    };
    const { publicKey } = await this.infoKeys();
    return Response.json(
      { absence: fields, signature: await this.signAbsence(fields), publicKey },
      { headers: { 'cache-control': 'no-store' } },
    );
  }

  /**
   * Read the lease clock, or install the one the ledger reads through. The Worker uses
   * verified wall time; a test pins a counter so every time the ledger reads is visible,
   * and a create that never stamped its answer leaves the attempt at zero.
   */
  leaseClock(): number;
  leaseClock(clock: Clock): void;
  leaseClock(clock?: Clock) {
    if (clock) {
      this.clock = clock;
      return;
    }
    return this.clock.now();
  }

  /**
   * Install the wall clock the daily write breaker reads. The Worker uses real time; a
   * test pins it to cross a UTC midnight the lease clock knows nothing about.
   */
  writeBudgetClock(now: () => number) {
    this.writeBudgetNow = now;
  }

  async info(nonce: string, origin: string, v2 = false) {
    if (!keyIdPattern.test(relayPin(this.env).connectionId))
      return reject(503, 'connection_id_required');
    await this.ready;
    if (!this.loaded) return reject(503, 'relay_pack_invalid');
    const { privateKey, publicKey } = await this.infoKeys();
    const limits = guardrails(this.env);
    const pack = this.loaded.pack;
    const configHash = await configHashFor(this.env);
    const body = encoder.encode(
      relayInfoBody({
        provider: this.env.PROVIDER,
        packId: pack.id,
        packVersion: pack.version,
        guardrails: limits,
        policyHash: configHash,
        relayId: `${origin}#${relayPin(this.env).connectionId}`,
        publicKey,
        keyId: await sha256(bytes(publicKey)),
        ...(pack.runtime.sentinelRequired ? { sentinelId: sentinelId(this.env) } : {}),
      }),
    );
    const key = await crypto.subtle.importKey('pkcs8', bytes(privateKey), 'Ed25519', false, [
      'sign',
    ]);
    const values: Record<string, string> = {
      // Every new capability is a header so a 1.x control plane keeps parsing the
      // signed body with its exact strict schema. The v2 envelope binds these values.
      [header.policyVersion]: policyHashVersion,
      [header.leaseMaxTtlSeconds]: String(leaseTtlBounds(this.env).max),
      // A signed lease extension moves this relay's own teardown alarm; until it exists
      // the capability is absent, so a control plane never extends what it cannot enforce.
      ...(this.leases.supportsExtend() ? { [header.leaseExtendSeconds]: String(leaseTtlBounds(this.env).max) } : {}),
      [header.configHash]: configHash,
      [header.packHash]: this.loaded.hash,
      [header.maxPersistent]: String(limits.maxPersistent),
      [header.maxLeased]: String(limits.maxLeased),
      [header.createsPerHour]: String(limits.createsPerHour),
      // Egress protection is lease-essential: the installed pack carries the routes.
      ...(pack.policy.firewall ? { [header.firewall]: '1' } : {}),
    };
    const signature = base64(
      await crypto.subtle.sign(
        'Ed25519',
        key,
        v2 ? await infoV2Message(body, values, nonce, origin) : await infoMessage(body, nonce, origin),
      ),
    );
    return new Response(body, {
      headers: {
        'content-type': 'application/json',
        'cache-control': 'no-store',
        [header.signature]: signature,
        ...values,
        ...(v2 ? { [header.infoV2]: '1' } : {}),
      },
    });
  }

  /**
   * The info signing key is created once per relay. Concurrent `/v1/info` calls share
   * the same creation, which is what the Durable Object's input gate used to provide.
   */
  /**
   * This relay's own identity: the info key id it publishes. The same full value feeds
   * the ledger marker stamp and the absence statement; `relayMarkerFor` truncates it to
   * the provider's declared label/tag limit.
   */
  private async relayIdentity() {
    return sha256(bytes((await this.infoKeys()).publicKey));
  }

  private infoKeys(): Promise<InfoKeys> {
    this.infoKeyPromise ??= this.loadOrCreateInfoKeys().catch((error) => {
      this.infoKeyPromise = undefined;
      throw error;
    });
    return this.infoKeyPromise;
  }

  private async loadOrCreateInfoKeys(): Promise<InfoKeys> {
    const saved = await this.storage.get<InfoKeys>('info-key');
    if (saved) return saved;
    const keys = (await crypto.subtle.generateKey('Ed25519', true, [
      'sign',
      'verify',
    ])) as CryptoKeyPair;
    const value = {
      privateKey: base64((await crypto.subtle.exportKey('pkcs8', keys.privateKey)) as ArrayBuffer),
      publicKey: base64((await crypto.subtle.exportKey('raw', keys.publicKey)) as ArrayBuffer),
    };
    await this.storage.put('info-key', value);
    return value;
  }

  /** A deletion receipt is signed by the same key `/v1/info` publishes. */
  private async signReceipt(fields: Record<string, unknown>): Promise<string> {
    const { privateKey } = await this.infoKeys();
    const key = await crypto.subtle.importKey('pkcs8', bytes(privateKey), 'Ed25519', false, [
      'sign',
    ]);
    return base64(await crypto.subtle.sign('Ed25519', key, receiptMessage(fields)));
  }

  /** An absence statement is signed by the same key `/v1/info` publishes. */
  private async signAbsence(fields: Record<string, unknown>) {
    const { privateKey } = await this.infoKeys();
    const key = await crypto.subtle.importKey('pkcs8', bytes(privateKey), 'Ed25519', false, [
      'sign',
    ]);
    return base64(await crypto.subtle.sign('Ed25519', key, absenceMessage(fields)));
  }

  /**
   * One upstream request. The pack decides the body encoding, the auth family and (for a
   * fixed-endpoint query API) which native action this relay-facing route means. The body
   * is serialized once, so a signature covers the exact bytes that are sent.
   */
  private async upstream(
    url: URL,
    method = 'GET',
    body?: Json,
    exact?: PolicyPack,
    action?: string,
    rawText?: string,
  ) {
    const pack = exact ?? this.pack();
    if (url.origin !== pack.endpoint.origin || url.origin !== this.env.CLOUD_API_ORIGIN)
      throw new Error('Invalid upstream');
    const endpoint = pack.endpoint;
    const query = pack.queryApi;
    const rpc = pack.jsonRpc;
    let target = url;
    let nativeMethod = method;
    let text: string | undefined;
    let contentType: string | null = null;
    let operation: QueryOperation | null = null;
    let extraHeaders: Record<string, string> = {};
    // Set once the one permitted token refresh has been spent (see the 401 retry below).
    let renewed = false;
    // A raw text body (a lease step writing a cloud-config as `text/plain`) is the exact
    // bytes the pack supplies, never a JSON document and never a string of one.
    if (rawText !== undefined) {
      text = rawText;
      contentType = 'text/plain';
    } else if (rpc && action !== undefined) {
      const mapped = rpc.operations?.[action]?.action;
      const allowedValues = rpc.operations
        ? new Set(Object.values(rpc.operations).map((entry) => entry.action))
        : null;
      const resolvedAction = mapped ?? (allowedValues === null || allowedValues.has(action) ? action : null);
      if (!resolvedAction || !/^[A-Za-z][A-Za-z0-9_]{0,63}$/.test(resolvedAction))
        throw new Error('Unsupported JSON-RPC operation');
      target = this.pinnedUpstream(resolveQueryPath(pack.endpoint.origin, rpc.path), pack);
      nativeMethod = 'POST';
      text = JSON.stringify(body ?? {});
      contentType = rpc.contentType ?? 'application/x-amz-json-1.1';
      extraHeaders = { [rpc.targetHeader.toLowerCase()]: rpc.targetPrefix + resolvedAction };
    } else if (query) {
      const request = queryRequest(pack, {
        method,
        url,
        body,
        ...(action === undefined ? {} : { explicit: action }),
      });
      // The pack's own path is data, so the resolved origin is checked again here: the
      // URL parser strips tabs, CR and LF, and `//host` is protocol-relative.
      target = this.pinnedUpstream(
        resolveQueryPath(pack.endpoint.origin, request.path),
        pack,
      );
      nativeMethod = 'POST';
      text = request.body;
      contentType = 'application/x-www-form-urlencoded; charset=utf-8';
      operation = action === undefined ? queryOperation(pack, method, url.pathname) : null;
    } else if (body !== undefined) {
      if (endpoint.bodyEncoding === 'form') {
        text = new URLSearchParams(formEntries(body)).toString();
        contentType = 'application/x-www-form-urlencoded; charset=utf-8';
      } else {
        text = JSON.stringify(body);
        contentType = 'application/json';
      }
    }
    // A pack may declare parameters every request carries (an API that versions itself
    // with a required query parameter). The pack's value wins, on every source of the
    // upstream URL: a caller's copy and a provider's own pagination link can only carry
    // the pack's value, exactly once. Only a query-API pack builds its own body.
    if (endpoint.query !== undefined && query === undefined) {
      const declared = Object.entries(endpoint.query);
      if (declared.length > 0) target = withDeclaredQuery(target, declared);
    }
    const auth = packAuth(pack);
    const dependencies: AuthDependencies = {
      secrets: this.secrets.forPack(pack),
      tokens: this.tokens,
      origins: this.origins,
      packHash: this.loaded?.hash ?? '',
    };
    // The exact address this request reaches, decided once and shared by every send: a
    // catalog-following credential signs the joined address (so the signature covers the
    // bytes that are sent) and the transport re-checks that same address. Every relay
    // forward (an authored route, a create follow-up read, a 404 absence check) goes
    // through here, so none of them re-derives an origin of its own.
    let address: URL | null = null;
    const sign = async () => {
      const request = await authorize(
        auth,
        {
          method: nativeMethod,
          url: target,
          body: text ?? '',
          contentType,
          json: body,
          ...(Object.keys(extraHeaders).length === 0 ? {} : { headers: extraHeaders }),
        },
        dependencies,
      );
      // A credential that carries a service catalog (OpenStack) addresses the API at the
      // endpoint it grants, not at the identity origin the pack names.
      address = request.base === null ? target : this.joined(target, request.base, pack);
      return request;
    };
    const send = async (request: Awaited<ReturnType<typeof authorize>>) => {
      // Whatever the credential resolved, the request may only reach a pinned origin.
      if (address === null || !this.origins.catalogOrigins.has(address.origin))
        throw new Error('Invalid upstream');
      // A form-RPC credential may own the whole body: a `req` envelope plus its fields.
      let outgoing = text;
      let outgoingType = contentType;
      if (request.payload !== null) {
        const params = new URLSearchParams({ [request.payload.field]: request.payload.value });
        for (const [name, value] of Object.entries(request.fields)) params.set(name, value);
        outgoing = params.toString();
        outgoingType = 'application/x-www-form-urlencoded; charset=utf-8';
      } else if (Object.keys(request.fields).length > 0) {
        const params = new URLSearchParams(outgoing ?? '');
        for (const [name, value] of Object.entries(request.fields)) params.set(name, value);
        outgoing = params.toString();
        outgoingType = 'application/x-www-form-urlencoded; charset=utf-8';
      }
      return fetch(address.href, {
        method: nativeMethod,
        redirect: 'manual',
        // A startup sweep shares one deadline across every provider call; normal
        // requests keep the provider timeout.
        signal: this.sweepSignal ?? AbortSignal.timeout(12_000),
        headers: {
          accept: endpoint.responseEncoding === 'xml' ? 'application/xml' : 'application/json',
          ...(outgoingType === null ? {} : { 'content-type': outgoingType }),
          ...extraHeaders,
          ...request.headers,
          // A raw text body declares its own `text/plain` type; an auth family that also
          // names a content type must never relabel it as JSON. The type is exactly
          // `text/plain`: a provider that validates the media type refuses a charset
          // parameter (live Scaleway 2026-12-20: `Content-Type must be text/plain and not
          // text/plain; charset=utf-8`).
          ...(rawText === undefined ? {} : { 'content-type': 'text/plain' }),
        },
        ...(outgoing === undefined ? {} : { body: outgoing }),
      });
    };
    let response = await send(await sign());
    // An exchanged token can be revoked before its advertised expiry, so one 401 retries
    // once with a fresh exchange. What bounds this today is the **structure**: it is one
    // `if`, not a loop, so the retry's own answer is never re-examined and a permanent 401
    // costs two calls. `renewed` is belt-and-braces (it can only ever be false here), kept
    // so a future edit that wraps this in a loop still cannot renew without bound.
    if (
      !renewed &&
      response.status === 401 &&
      (auth.kind === 'oauth-jwt-exchange' ||
        auth.kind === 'oauth-client-credentials' ||
        auth.kind === 'apikey-exchange' ||
        auth.kind === 'keystone-v3')
    ) {
      renewed = true;
      await response.body?.cancel();
      await invalidateToken(auth, dependencies);
      response = await send(await sign());
    }
    if (endpoint.responseEncoding !== 'xml') return response;
    return this.decoded(response, pack, operation);
  }

  /**
   * Decode an XML answer into the JSON document the pack's pointers describe. A native
   * error code the pack lists as "absent" answers 404, which is the only absence proof
   * the interpreter trusts.
   */
  private async decoded(response: Response, pack: PolicyPack, operation: QueryOperation | null) {
    const query = pack.queryApi;
    // A provider can stream without bound; refuse instead of buffering it.
    const text = await readCappedText(response);
    // A redirect or an empty fault body is not XML: keep the status so the caller can
    // refuse the redirect instead of failing to decode it.
    // For a query API an empty 404 carries no native code, so it is never absence.
    if (text.trim() === '')
      return new Response(null, {
        status: failClosedQueryStatus(response.status, query),
        headers: { 'cache-control': 'no-store' },
      });
    let decoded: unknown;
    try {
      decoded = xmlToJson(text, query?.lists ?? []);
    } catch {
      // A non-XML body (an HTML gateway page) cannot carry a native code: on a query API a
      // 404 here is the fault path, not a missing resource. A REST pack keeps the throw its
      // callers already handle.
      if (query === undefined) throw new Error('Invalid provider response');
      return Response.json(
        { error: 'provider_response' },
        {
          status: failClosedQueryStatus(response.status, query),
          headers: { 'cache-control': 'no-store' },
        },
      );
    }
    if (!response.ok) {
      const code = query ? queryErrorCode(query, decoded) : null;
      // Only the exact code the pack lists as not-found is absence; an unmapped code or a
      // bare 404 is a provider fault and never proof.
      const mapped = code !== null && (query?.errors.notFound.includes(code) ?? false);
      const status =
        query === undefined
          ? response.status
          : mapped
            ? 404
            : failClosedQueryStatus(response.status, query);
      return Response.json(decoded, { status, headers: { 'cache-control': 'no-store' } });
    }
    if (!query) return Response.json(decoded, { status: response.status });
    return Response.json(normalizeQueryAnswer(query, operation, decoded), {
      status: response.status,
      headers: { 'cache-control': 'no-store' },
    });
  }

  /**
   * A URL the relay re-derives from pack data must resolve to the pinned provider origin.
   * This is the last line of defence behind the schema, which refuses whitespace and
   * protocol-relative paths.
   *
   * "The provider origin" is the origin the request will actually reach: for a
   * catalog-following pack that is the catalog endpoint the credential was granted, which
   * is a different host from the pack's `endpoint` (Nova `:8774`, Glance `:9292`,
   * Neutron `:9696`). The pin therefore admits exactly the deployment-pinned
   * `catalogOrigins`; a pack that does not follow a catalog keeps its single endpoint. A
   * foreign or private host is refused either way, so widening the pin can never become a
   * bypass.
   */
  private pinnedUpstream(target: URL, pack: PolicyPack) {
    const auth = packAuth(pack);
    const follows = auth.kind === 'keystone-v3' && auth.catalogOrigin;
    const allowed = follows
      ? this.origins.catalogOrigins
      : new Set([pack.endpoint.origin, this.env.CLOUD_API_ORIGIN]);
    if (!allowed.has(target.origin) || isPrivateHost(target.hostname))
      throw new Error('Invalid upstream');
    return target;
  }

  /**
   * Join a route onto the catalog endpoint the credential granted. A pack that declares
   * `serviceEndpoints` routes a route under a declared prefix (`/v2.0/ports` → Neutron) to
   * that service; every other route is a core API the `serviceType` endpoint itself
   * carries, and is joined onto it.
   *
   * The one route refused is one the base would *rewrite*: a version segment the base
   * cannot serve (`/v2/images/<id>` on a `/v2.1` compute base would arrive as
   * `/v2.1/v2/images/<id>`). A caller never asked for that route, so it fails closed
   * instead of reaching a path the provider does not serve.
   */
  private joined(target: URL, base: URL, pack: PolicyPack) {
    const auth = packAuth(pack);
    const declared = auth.kind === 'keystone-v3' ? auth.serviceEndpoints : undefined;
    if (declared !== undefined && declared.length > 0) {
      const matched = declared.some(
        (entry: { prefix: string }) =>
          target.pathname === entry.prefix || target.pathname.startsWith(entry.prefix + '/'),
      );
      if (!matched) {
        // An unmatched route is a core API of the `serviceType` endpoint. It may only
        // reach that endpoint under a path the endpoint's own version prefix can serve.
        const versions = base.pathname.split('/').filter((segment) => VERSION_SEGMENT.test(segment));
        const first = target.pathname.split('/').filter(Boolean)[0] ?? '';
        if (versions.length > 0 && VERSION_SEGMENT.test(first) && !versions.includes(first))
          throw new Error('Invalid upstream');
      }
    }
    return this.pinnedUpstream(withBase(base, target), pack);
  }

  private url(path: string, exact?: PolicyPack) {
    return new URL(path, (exact ?? this.pack()).endpoint.origin);
  }

  /**
   * Cancel an answer the relay will not forward. A cancelled or locked stream must never
   * decide an outcome the caller already proved.
   */
  private async discard(response: Response) {
    await response.body?.cancel().catch(() => undefined);
    return response;
  }

  /** The pack's list/read shape for one native resource kind. */
  private resource(kind: string) {
    const resource = this.pack().runtime.resources.find((item) => item.kind === kind);
    if (!resource) throw new Error('Missing pack resource');
    return resource;
  }

  private async managedServer(id: string, limits: Guardrails) {
    const pack = this.pack();
    // A region-scoped pack addresses one exact server only in its region (a region-less
    // read is answered `404` for an instance that exists, live 2026-12-20). The relay
    // serves exactly one allowed region, which is the only one it could have placed in.
    const regions = guardrails(this.env).regions;
    const param = pack.lease.regionQueryParam;
    const region = param !== undefined ? (regions.length === 1 ? regions[0]! : null) : null;
    const target = this.url(`${serverPath(pack)}/${id}`);
    if (param !== undefined) {
      const rendered = regionPlaceholder(region);
      if (rendered === null) return { response: reject(403, 'server_label_required'), server: null };
      target.searchParams.set(param, decodeURIComponent(rendered));
    }
    const response = await this.upstream(target);
    if (!response.ok) return { response: providerResponse(response), server: null };
    const body = await response.clone().json<Json>();
    const receipt = pack.receipt;
    const server = record(pointer(body, receipt.root));
    const name = pointer(server, receipt.name);
    const status = pointer(server, receipt.status);
    if (
      !server ||
      (name !== undefined && typeof name !== 'string') ||
      (status !== undefined && typeof status !== 'string') ||
      nativeServerId(pack, server) !== id ||
      !hasLabel(pack, server, limits)
    )
      return { response: reject(403, 'server_label_required'), server: null };
    if (pack.runtime.trackPrimaryIps) {
      for (const address of receipt.addresses) {
        const ip = pointer(server, address);
        if (typeof ip === 'number' && Number.isSafeInteger(ip) && ip > 0)
          this.sql.exec('INSERT OR IGNORE INTO primary_ips_owned VALUES (?)', String(ip));
      }
    }
    // A name is only needed to update the local slot; reads without one stay authorized.
    const slot =
      typeof name === 'string'
        ? this.sql.exec('SELECT id FROM servers WHERE name = ?', name).toArray()[0]
        : undefined;
    if (typeof name === 'string' && slot?.id === null)
      this.sql.exec('UPDATE servers SET id = ? WHERE name = ? AND id IS NULL', id, name);
    // The exact server read is the widest view of one server, so it is where a provider
    // would leak a console password. `server` stays parsed for the checks above; only the
    // forwarded body can lose the declared fields.
    if (this.stripsConsole(pack)) {
      // Cancelling a body the relay already read must not undo what the read proved: a
      // follow-up read that converged here stays converged.
      await this.discard(response);
      return { response: this.rebuilt(pack, body), server };
    }
    return { response: providerResponse(response), server };
  }

  /** Whether reads must drop the pack's console material from the forwarded body. */
  private stripsConsole(pack: PolicyPack) {
    return !consoleAllowed(this.env) && pack.runtime.consoleFields.length > 0;
  }

  /** A forwarded JSON answer rebuilt from a body with the console fields removed. */
  private rebuilt(pack: PolicyPack, body: Json) {
    return providerResponse(
      new Response(JSON.stringify(stripConsoleFields(pack, body)), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      }),
    );
  }

  /**
   * A mutation response is a provider read of the object it changed, so the same console
   * strip applies. A create or action may echo the server (with a console password); a
   * non-JSON or empty answer is forwarded unchanged.
   */
  private async mutationResponse(pack: PolicyPack, response: Response) {
    if (!this.stripsConsole(pack)) return providerResponse(response);
    const contentType = response.headers.get('content-type') ?? '';
    if (response.status === 204 || !contentType.includes('json'))
      return providerResponse(response);
    const status = response.status;
    // Keep the provider's rate-limit and retry hints: rebuilding the body must not lose
    // what the caller uses to back off.
    const headers = new Headers({ 'content-type': 'application/json' });
    for (const name of [
      'ratelimit-limit',
      'ratelimit-reset',
      'ratelimit-remaining',
      'retry-after',
    ]) {
      const value = response.headers.get(name);
      if (value) headers.set(name, value);
    }
    let body: Json;
    try {
      body = await response.json<Json>();
    } catch {
      return providerResponse(response);
    }
    return providerResponse(
      new Response(JSON.stringify(stripConsoleFields(pack, body)), { status, headers }),
    );
  }

  private async createdAction(response: Response) {
    if (!response.ok || response.status === 204) return;
    const result = await response.clone().json<Json>();
    for (const action of [
      result.action,
      ...(Array.isArray(result.actions) ? result.actions : []),
      ...(Array.isArray(result.links?.actions) ? result.links.actions : []),
      ...(Array.isArray(result.next_actions) ? result.next_actions : []),
    ]) {
      if (Number.isSafeInteger(action?.id) && action.id > 0)
        this.sql.exec('INSERT OR IGNORE INTO actions_owned VALUES (?)', String(action.id));
    }
  }

  /**
   * A create or rebuild may name only a public (or system/app) image. Recovery images
   * are never authorized: relay mode has no snapshot or backup mutations. A `{region}`
   * in the image path is the placement region, validated and encoded before it is used.
   */
  private async allowedImage(value: unknown, region: string | null = null) {
    const pack = this.pack();
    const id = typeof value === 'string' || typeof value === 'number' ? String(value) : '';
    // Bound pack input before any pack pattern runs over it.
    if (id.length > 256) return false;
    const config = pack.runtime;
    // A pack may declare the native image identity shape in `imageIdPattern`; otherwise a
    // template image is identified like a server, a catalog-listed image like itself, and a
    // public-flag image by the same server id shape: a prefixed image id (`img-…`,
    // Brightbox) is admitted here and the fetched row's own `id` plus `public` flag are what
    // certify it below (live 2026-12-20: the numeric-only pattern refused every such id).
    const nativeImage = new RegExp(
      config.imageRule === 'template' ||
        config.imageRule === 'catalog-list' ||
        config.imageRule === 'public-flag'
        ? `^(?:${config.imageIdPattern ?? pack.lease.serverIdPattern})$`
        : `^(?:${config.imageIdPattern ?? '[1-9][0-9]{0,15}'})$`,
    );
    if (!nativeImage.test(id)) return false;
    let path = config.imagePath;
    if (path.includes('{region}')) {
      const rendered = regionPlaceholder(region);
      if (rendered === null) return false;
      path = path.replace('{region}', rendered);
    }
    // The image path may carry its own admission query (`?region=`), which an appended id
    // must never land inside; the id is joined to the PATH and the query survives.
    const target = new URL(path, pack.endpoint.origin);
    // A catalog LIST is the collection itself: the row is found inside it, never appended
    // to the path as an identifier the collection route would not understand.
    if (config.imageRule !== 'catalog-list') target.pathname += id;
    const response = await this.upstream(target);
    if (!response.ok) {
      await response.body?.cancel();
      return false;
    }
    if (config.imageRule === 'template') {
      // The image document may be the answer itself or sit under a pack-declared envelope;
      // `responsePointer` accepts the empty root, so `''` means the whole document.
      const data = await response.json<Json>();
      const row = record(pointer(data, config.imageRoot ?? ''));
      if (!row) return false;
      // The image document names itself in one pack-declared field, which need not be the
      // receipt's server id. A row that reports the id matches it exactly; a row that
      // reports a full resource URL (`.../images/<name>`) names the same image, so its
      // last path segment is compared.
      const observed = pointer(row, config.imageIdField ?? pack.receipt.id);
      const sameImage =
        typeof observed === 'string' || typeof observed === 'number'
          ? String(observed) === id || String(observed).endsWith('/' + id)
          : false;
      return sameImage && imageChecksPass(config.imageChecks, row);
    }
    if (config.imageRule === 'catalog-list') {
      // The catalog may carry many regions and architectures; the row must be this exact
      // id AND carry every declared check (a public/system type, a supported distribution).
      // A dedicated OS-image endpoint (a server catalog that answers only platform images)
      // declares no check at all; then membership in that catalog is the whole proof.
      const payload = await response.json<Json>();
      const rows = pointer(payload, config.imageRoot ?? '');
      if (!Array.isArray(rows)) return false;
      const field = config.imageIdField ?? '/id';
      return rows.some((item) => {
        const row = record(item);
        if (!row || String(pointer(row, field)) !== id) return false;
        return imageChecksPass(config.imageChecks, row);
      });
    }
    // A non-template pack names the native image row under `imageRoot`; absent one, the
    // row is the document's `image` member (the REST `{ image }` and the normalized
    // query-API answer), so `''` (the document itself) stays an explicit choice.
    const payload = await response.json<Json>();
    const image = record(
      config.imageRoot != null ? pointer(payload, config.imageRoot) : (record(payload)?.image as Json),
    );
    if (!image || String(image.id) !== id) return false;
    return config.imageRule === 'type-in'
      ? ['system', 'app'].includes(image.type as string)
      : image.public === true;
  }

  /**
   * The catalog row a pack that resolves its plan through a catalog read names for one
   * create body. The plan is carried in the body at the field the pack declares
   * (`rules.planPublicField`), because the interpreter resolves it before this relay sees the
   * body: ONE scalar (`standard.tiny`) or ONE record whose `id` is that spelling and whose
   * `name`/`size` are the catalog row's own tokens. One query-free read of the declared list,
   * and exactly one row whose two declared fields carry the plan's two tokens; its `idField`
   * must be the id the body carries. Zero or several rows, a short answer or an unreadable
   * one is a refusal: a plan the catalog does not publish is never created.
   */
  private async planCatalogRow(
    pack: PolicyPack,
    body: Json,
  ): Promise<Record<string, unknown> | null | false> {
    const rules = pack.rules;
    const config = rules.planCatalog;
    const publicField = rules.planPublicField;
    if (config === undefined || publicField === undefined) return null;
    const id = pointer(body, rules.planValueIdField!);
    const stated = pointer(body, publicField);
    // The plan's own two tokens. A pack that declares the row's own name/size fields reads
    // them from the record the body carries; every other pack reads the row's two tokens in
    // the record's own names (`name`/`size`), which is the spelling every plan record shares.
    let name: unknown;
    let size: unknown;
    if (rules.planValueNameField !== undefined && rules.planValueSizeField !== undefined) {
      const plan = record(stated);
      name = plan === null ? undefined : plan[planToken(rules.planValueNameField)];
      size = plan === null ? undefined : plan[planToken(rules.planValueSizeField)];
    } else {
      // A pack that names no row fields reads the record's own `name`/`size`, the spelling
      // every plan record shares whatever the catalog calls the row fields.
      const plan = record(stated);
      name = plan === null ? undefined : plan.name;
      size = plan === null ? undefined : plan.size;
    }
    if (typeof id !== 'string' || typeof name !== 'string' || typeof size !== 'string') return false;
    const nameField = rules.planValueNameField ?? config.matchField;
    const sizeField = rules.planValueSizeField ?? config.sizeField;
    if (sizeField === undefined) return false;
    const response = await this.upstream(this.url(config.path)).catch(() => null);
    if (!response || !response.ok) {
      await response?.body?.cancel();
      return false;
    }
    const rows = pointer(await response.json<Json>().catch(() => null), config.listPointer);
    if (!Array.isArray(rows)) return false;
    // One row exactly: the plan's name in the matched field and its size beside it, and that
    // row's id is the value the create sends.
    const matches = rows.filter(
      (row) => pointer(row, nameField) === name && pointer(row, sizeField) === size,
    );
    if (matches.length !== 1) return false;
    const row = record(matches[0]);
    if (!row || pointer(row, config.idField) !== id) return false;
    return row;
  }

  private async reclaimSlots(limits: Guardrails, leased = false) {
    const cap = leased ? limits.maxLeased : limits.maxPersistent;
    if (serverSlots(this.storage, leased) < cap) return;
    const pack = this.pack();
    // A create that failed after reserving the slot leaves id NULL. After a grace
    // window, prove the name is absent before releasing it; adopt an exact match.
    const stale = this.sql
      .exec<{ name: string }>(
        `SELECT name FROM servers
         WHERE leased = ? AND id IS NULL
           AND (createdAt = 0 OR createdAt <= ?) LIMIT 20`,
        leased ? 1 : 0,
        Date.now() - 15 * 60_000,
      )
      .toArray();
    for (const slot of stale) {
      // Ownership decides adoption: a foreign server that happens to share the name
      // must never consume this relay's cap. A name match without the marker is
      // treated as absent, so the slot is released for the next create. A leased slot
      // has no owner at all when the ledger holds no `leases` row for its name (deleted
      // or expired): an unproven slot is never adopted by whichever lease marker the
      // provider happens to carry.
      const leaseId = leased
        ? this.sql
            .exec<{ leaseId: string }>(
              'SELECT leaseId FROM leases WHERE serverName = ? ORDER BY createdAt DESC LIMIT 1',
              slot.name,
            )
            .toArray()[0]?.leaseId
        : undefined;
      let found: string | null = null;
      try {
        found = await this.findServerByName(pack, slot.name, (server) =>
          leased
            ? leaseId !== undefined && hasLeaseMarker(pack, server, leaseId)
            : hasLabel(pack, server, limits),
        );
      } catch {
        continue;
      }
      if (found) this.sql.exec('UPDATE servers SET id = ? WHERE name = ? AND id IS NULL', found, slot.name);
      else this.sql.exec('DELETE FROM servers WHERE name = ? AND id IS NULL', slot.name);
    }
    const slots = this.sql
      .exec<{ name: string; id: string }>(
        `SELECT name, id FROM servers WHERE leased = ? AND id IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM leases WHERE serverName = servers.name AND pruneAt IS NULL
      ) LIMIT 20`,
        leased ? 1 : 0,
      )
      .toArray();
    for (const slot of slots) {
      const check = await this.upstream(this.url(`${serverPath(pack)}/${slot.id}`));
      if (check.status === 404)
        this.sql.exec('DELETE FROM servers WHERE name = ? AND id = ?', slot.name, slot.id);
      await check.body?.cancel();
    }
  }

  /**
   * Exact-name lookup used only to resolve an uncertain create. The server must also
   * satisfy the caller's ownership predicate; a name-only match is not ours.
   */
  private async findServerByName(
    pack: PolicyPack,
    name: string,
    owns: (server: Record<string, any>) => boolean,
  ): Promise<string | null> {
    const resource = this.resource('servers');
    const initial = this.url(serverPath(pack), pack);
    try {
      for await (const data of walkPages(pack, initial, resource.collection, async (url) => {
        const response = await this.upstream(url, 'GET', undefined, pack);
        if (!response.ok) throw new PageResponseError(providerResponse(response));
        return await response.json<Json>();
      })) {
        const rows = pageRows(data, resource.collection);
        if (rows === null) throw new PageWalkIncomplete();
        for (const row of rows) {
          const server = record(row);
          if (server && pointer(server, pack.rules.nameField) === name && owns(server))
            return nativeServerId(pack, server);
        }
      }
    } catch {
      throw new Error('server_lookup_failed');
    }
    return null;
  }

  /**
   * Validate pack-declared create options and every device entry, then apply the local
   * volume caps to the devices. A created device is a new volume: it must state a size
   * within MAX_VOLUME_GB, counts toward MAX_VOLUMES together with the volumes this relay
   * already owns, and spends a create unit. A template clone is the boot disk, so it only
   * has to stay within MAX_VOLUME_GB when the pack lets the body grow it.
   *
   * Returns the number of extra create units the request spends, or a refusal to return
   * as-is, or false when the device list is not acceptable at all.
   */
  private async acceptDevices(
    body: Json,
    leaseId: string | undefined,
    limits: Guardrails,
  ): Promise<{ creates: number } | Response | false> {
    const pack = this.pack();
    if (!acceptCreateOptions(pack, body)) return false;
    const devices = createDevices(pack, body, leaseId, limits);
    if (!devices) return false;
    for (const device of devices) {
      if (!device.certified) continue;
      if (!(await this.allowedImage(device.source))) return false;
    }
    for (const device of devices) {
      if (device.size === undefined) continue;
      if (device.size > limits.maxVolumeGb) return reject(403, 'volume_cap');
    }
    const creates = devices.filter((device) => !device.certified).length;
    if (creates > 0) {
      // MAX_VOLUMES=0 refuses every created device, and the count is only trusted when the
      // labelled volume inventory is complete.
      if (creates > limits.maxVolumes) return reject(403, 'volume_limit');
      const owned = await this.ownedVolumeCount(limits);
      if (owned === null) return reject(502, 'volume_inventory_unavailable');
      if (owned + creates > limits.maxVolumes) return reject(403, 'volume_limit');
    }
    return { creates };
  }

  private async create(url: URL, body: Json, limits: Guardrails) {
    const pack = this.pack();
    if (hasLeaseMarker(pack, body)) return reject(403, 'lease_managed');
    const rules = pack.rules;
    const name = createName(pack, body);
    const image = pointer(body, rules.imageField);
    const attachments = firewallAttachments(pack, body);
    const planRow = await this.planCatalogRow(pack, body);
    if (
      planRow === false ||
      typeof name !== 'string' ||
      !acceptCreate(pack, body, limits, planRow) ||
      // Nothing this create sends may name an object that already exists: only the pack's
      // allocation rule decides which fields are allowed, filled or forbidden.
      !applyCreateAllocation(pack, body) ||
      attachments === null ||
      !(await this.attachManagedFirewalls(attachments)) ||
      !(await this.allowedImage(image, regionOf(pack, body)))
    )
      return reject(403, 'create_guardrails');
    const devices = await this.acceptDevices(body, undefined, limits);
    if (devices === false) return reject(403, 'create_guardrails');
    if (devices instanceof Response) return devices;
    stripPublicPlan(pack, body);
    // The server plus every created device spends one create unit each.
    const creates = 1 + devices.creates;
    await this.reclaimSlots(limits);
    if (createsInWindow(this.storage, Date.now()) + creates > limits.createsPerHour)
      return reject(403, 'creates_per_hour');
    if (this.sql.exec('SELECT name FROM servers WHERE name = ?', name).toArray().length)
      return reject(409, 'create_already_reserved');
    if (serverSlots(this.storage, false) >= limits.maxPersistent)
      return reject(403, 'server_limit');
    this.sql.exec('INSERT INTO servers (name, leased, createdAt) VALUES (?, 0, ?)', name, Date.now());
    for (let unit = 0; unit < creates; unit += 1) recordCreate(this.storage, Date.now());
    let response: Response;
    try {
      response = await this.upstream(url, 'POST', body);
    } catch {
      // A non-lease create has no ledger recovery; a transport failure must not leak
      // the persistent slot forever. The provider outcome is unknown to the caller.
      this.sql.exec('DELETE FROM servers WHERE name = ? AND id IS NULL', name);
      return reject(502, 'create_outcome_unknown');
    }
    if ([400, 401, 403, 404, 422, 429].includes(response.status))
      this.sql.exec('DELETE FROM servers WHERE name = ? AND id IS NULL', name);
    if (response.ok) {
      const value = await response.clone().json<Json>();
      const receipt = pack.receipt;
      const server = record(pointer(value, receipt.root));
      const receiptName = pointer(server, receipt.name);
      const status = pointer(server, receipt.status);
      if (
        !server ||
        !nativeServerId(pack, server) ||
        typeof receiptName !== 'string' ||
        (status !== undefined && typeof status !== 'string') ||
        receiptName !== name ||
        !hasLabel(pack, server, limits)
      )
        return reject(502, 'create_outcome_unknown');
      this.sql.exec('UPDATE servers SET id = ? WHERE name = ?', nativeServerId(pack, server), name);
      await this.createdAction(response);
    }
    return this.mutationResponse(pack, response);
  }

  private async sshKey(url: URL, method: string, body: Json) {
    const pack = this.pack();
    const keys = keyPath(pack);
    if (method === 'POST') {
      const limits = guardrails(this.env);
      if (createsInWindow(this.storage, Date.now()) >= limits.createsPerHour)
        return reject(403, 'creates_per_hour');
      const material = suppressionKeyMaterial(pack, body);
      const suppressionKey = material?.name === passwordSuppressionKeyName;
      if (
        !material ||
        (!suppressionKey && !/^mcbp-[a-z0-9-]{1,58}$/.test(material.name ?? '')) ||
        typeof material.publicKey !== 'string' ||
        material.publicKey.length > 8192 ||
        !/^ssh-(?:ed25519|rsa) [A-Za-z0-9+/=]+(?: [^\r\n]*)?$/.test(material.publicKey)
      )
        return reject(403, 'key_policy');
      recordCreate(this.storage, Date.now());
      const response = await this.upstream(url, method, body);
      // The fixed provider key can be shared with other connections to the account.
      if (response.ok && !suppressionKey) {
        const { ssh_key } = await response.clone().json<Json>();
        if (Number.isSafeInteger(ssh_key?.id) && ssh_key.public_key === material.publicKey)
          this.sql.exec(
            'INSERT OR IGNORE INTO keys_owned VALUES (?, ?)',
            String(ssh_key.id),
            material.publicKey,
          );
      }
      return this.mutationResponse(pack, response);
    }
    const read = await this.upstream(url);
    if (!read.ok) return providerResponse(read);
    const { ssh_key } = await read.json<Json>();
    const owned = this.sql
      .exec('SELECT public_key FROM keys_owned WHERE id = ?', String(ssh_key?.id))
      .toArray()[0];
    if (!owned || owned.public_key !== ssh_key.public_key) return reject(403, 'key_not_managed');
    const response = await this.upstream(this.url(`${keys}/${ssh_key.id}`), 'DELETE');
    if (response.ok || response.status === 404)
      this.sql.exec('DELETE FROM keys_owned WHERE id = ?', String(ssh_key.id));
    return this.mutationResponse(pack, response);
  }

  private async exclusive<T>(run: () => Promise<T>) {
    const prior = this.mutation;
    let release!: () => void;
    this.mutation = new Promise((resolve) => {
      release = resolve;
    });
    await prior;
    try {
      return await run();
    } finally {
      release();
    }
  }

  async alarm() {
    try {
      await this.ready;
      await this.exclusive(() => this.leases.alarm());
    } finally {
      // The reaper must keep working past the breaker: persist the rows it just wrote so
      // an eviction right after an alarm pass cannot lose them.
      await this.settleWrites();
    }
  }

  /**
   * Bounded startup sweep. Every lease whose deadline passed while the relay was down
   * is attempted at most once, within `budgetMs` of wall time. Provider calls still
   * running at the deadline are aborted, so the sweep cannot leave a second reaper run
   * working on the same lease; whatever is left stays due and the normal timer picks it
   * up immediately after the relay starts listening.
   */
  async sweep(budgetMs = 10_000) {
    await this.ready;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), budgetMs);
    this.sweepSignal = controller.signal;
    const attempted = new Set<string>();
    const until = Date.now() + budgetMs;
    try {
      for (;;) {
        const ran = await this.exclusive(() => this.leases.alarm({ attempted, until }));
        if (ran === 0 || Date.now() >= until) break;
      }
    } finally {
      clearTimeout(timer);
      this.sweepSignal = undefined;
      // Re-arm from the ledger for the work the budget did not reach.
      await this.exclusive(() => this.leases.reschedule());
    }
  }

  /**
   * Container liveness. Unreadable storage or a due lease more than two minutes past
   * its deadline with no reaper running and no timer armed is unhealthy. A halted
   * lease and clock drift are deliberately not failures: a restart cannot fix them.
   */
  async healthCheck(): Promise<boolean> {
    try {
      await this.ready;
      // A relay without a valid pack cannot serve signed requests; report it while the
      // reaper keeps converging the leases it already owns.
      if (!this.loaded) return false;
      const now = this.clock.now();
      this.sql.exec('SELECT 1 AS ok FROM leases LIMIT 1').toArray();
      const overdue =
        this.sql
          .exec('SELECT 1 AS due FROM leases WHERE dueAt <= ? LIMIT 1', now - REAPER_STALL_MS)
          .toArray().length > 0;
      if (!overdue) return true;
      const scheduler = this.storage.schedulerStatus?.();
      // The Durable Object platform owns the alarm; /healthz is only served by Node.
      if (!scheduler) return true;
      // A handler that has failed continuously for longer than the stall window is
      // unhealthy even though each failure armed another retry.
      if (
        scheduler.failingSince !== null &&
        now - scheduler.failingSince > REAPER_STALL_MS
      )
        return false;
      if (scheduler.running) return true;
      // A stored alarm alone proves nothing: the original stall had one. The local
      // timer must exist and must fire inside the stall window.
      return (
        scheduler.armed &&
        scheduler.delayMs !== null &&
        scheduler.delayMs <= REAPER_STALL_MS
      );
    } catch {
      return false;
    }
  }

  private async leaseRequest(url: URL, method: string, payload: Uint8Array<ArrayBuffer>) {
    const tail = url.pathname.slice(leasePath.length);
    if (method === 'GET' && !payload.byteLength) {
      if (!tail) return this.leases.list(url.searchParams);
      if (!url.search && tail === '/health') return this.health();
      // The signed absence probe is lease-scoped, so it works in lease-only mode and
      // never reads the required-label inventory.
      if (tail.endsWith('/absence') && leaseIdPattern.test(tail.slice(1, -'/absence'.length)))
        return this.leaseAbsence(tail.slice(1, -'/absence'.length), url);
      if (!url.search && leaseIdPattern.test(tail.slice(1)))
        return this.leases.detail(tail.slice(1));
    }
    if (
      method === 'DELETE' &&
      !payload.byteLength &&
      !url.search &&
      leaseIdPattern.test(tail.slice(1))
    )
      return this.exclusive(() => this.leases.requestDelete(tail.slice(1)));
    // A signed deadline extension: the relay owns the teardown alarm, so only it decides
    // whether a moved deadline is honoured. A relay that does not advertise the capability
    // never reaches this branch (it answers `path_denied`), so a control plane can only move a
    // deadline on a relay that has said it will reap it.
    if (
      method === 'POST' &&
      !url.search &&
      payload.byteLength &&
      tail.endsWith('/extend') &&
      leaseIdPattern.test(tail.slice(1, -'/extend'.length))
    ) {
      if (!this.leases.supportsExtend()) return reject(403, 'path_denied');
      let extension: Json | null;
      try {
        extension = record(JSON.parse(new TextDecoder().decode(payload)));
      } catch {
        return reject(400, 'invalid_body');
      }
      if (!extension) return reject(400, 'invalid_body');
      return this.exclusive(() =>
        this.leases.extend(tail.slice(1, -'/extend'.length), extension),
      );
    }
    if (method !== 'POST' || tail || url.search) return reject(403, 'path_denied');
    let body: Json | null;
    try {
      body = record(JSON.parse(new TextDecoder().decode(payload)));
    } catch {
      return reject(400, 'invalid_body');
    }
    if (!body) return reject(400, 'invalid_body');
    const pack = this.pack();
    return this.exclusive(() =>
      this.leases.create(
        body,
        async (create, leaseId, planRow, pinned) => {
          const limits = guardrails(this.env);
          const attachments = firewallAttachments(pack, create);
          // A plan the create names by a native id is admitted only as the catalog row it
          // resolves to; that row was read once above, and the same row is admitted here.
          // The project and default network are only ever the ones the relay read itself.
          if (
            !pinnedValuesMatch(pack, create, pinned) ||
            !acceptCreate(pack, create, limits, planRow, pinned) ||
            !applyCreateAllocation(pack, create, pinned) ||
            attachments === null ||
            !(await this.attachManagedFirewalls(attachments)) ||
            // The image is certified in the region the placement was accepted for: a
            // region-scoped image path (`?region=`) is the catalog that region serves.
            !(await this.allowedImage(
              pointer(create, pack.rules.imageField),
              regionOf(pack, create),
            ))
          )
            return null;
          // The field that explained the plan never reaches the provider.
          stripPublicPlan(pack, create);
          // Evaluated once: an accepted create with zero created devices answers a truthy
          // object, so it must never be folded into the boolean guard above.
          const devices = await this.acceptDevices(create, leaseId, limits);
          if (devices === false) return null;
          if (devices instanceof Response) return devices;
          // Only the created devices are counted here. The lease records the server's own
          // unit (up front, and again for each placement attempt it sends), so counting
          // the server again would double it and refuse a lease that still fits the window.
          return { limits, creates: devices.creates };
        },
        (plan) => this.planCatalogRow(pack, plan),
        (limits) => this.reclaimSlots(limits, true),
        // A replay of an already-admitted lease never reaches this callback; only a new
        // admission is refused when the day's row-write budget is nearly spent.
        () => this.writeBudgetRefusal(),
      ),
    );
  }

  /**
   * A verified forwarded request. Reads (`GET`/`HEAD`) write no nonce row and are replayed
   * against the in-memory window, so they never settle the counter; every mutation
   * persists it before its answer leaves, so an eviction between two creates can never
   * restart the day's count at zero.
   */
  async forward(
    nonce: string,
    timestamp: number,
    method: string,
    path: string,
    payload: Uint8Array<ArrayBuffer>,
  ) {
    try {
      return await this.dispatchForward(nonce, timestamp, method, path, payload);
    } finally {
      if (method !== 'GET' && method !== 'HEAD') await this.settleWrites();
    }
  }

  private async dispatchForward(
    nonce: string,
    timestamp: number,
    method: string,
    path: string,
    payload: Uint8Array<ArrayBuffer>,
  ) {
    await this.ready;
    const now = Date.now();
    if (timestamp + windowMs + 1 <= now) return reject(401, 'invalid_signature');
    const expires = timestamp + windowMs + 1;
    if (method === 'GET' || method === 'HEAD') {
      // Reads consume no SQLite row writes at all (`P-CRIT-09`): a read flood must never
      // reach the reserved 20% the teardown, the alarm reaper and the local reap need.
      if (!this.readNonces.admit(nonce, expires, now)) return reject(409, 'replay');
    } else {
      // A non-teardown mutation is refused by the 80% breaker BEFORE its nonce row, so a
      // rejected write attempt also costs zero SQLite rows. A retry of an already-admitted
      // lease writes nothing new and is exempt; `DELETE` is teardown and is never gated.
      if (method !== 'DELETE' && !(await this.admittedLeaseReplay(path, method, payload))) {
        const refused = await this.writeBudgetRefusal();
        if (refused) return refused;
      }
      this.sql.exec('DELETE FROM nonces WHERE expires <= ?', now - NONCE_RETENTION_MS);
      if (
        !this.sql
          .exec('INSERT OR IGNORE INTO nonces VALUES (?, ?) RETURNING nonce', nonce, expires)
          .toArray().length
      )
        return reject(409, 'replay');
    }
    // The caller verified the Ed25519 signature for this timestamp before forwarding.
    // It is the only independent evidence that may move the Node lease clock forward.
    this.clock.observe?.(timestamp);
    const pack = this.pack();
    const url = this.url(path);
    if (
      url.origin === pack.endpoint.origin &&
      method === 'GET' &&
      !payload.byteLength &&
      !url.search &&
      url.pathname.startsWith(receiptsPath + '/')
    ) {
      const leaseId = url.pathname.slice(receiptsPath.length + 1);
      if (!leaseIdPattern.test(leaseId)) return reject(404, 'receipt_not_found');
      const found = this.leases.receipt(leaseId);
      if (!found) return reject(404, 'receipt_not_found');
      return Response.json(
        { ...found, publicKey: (await this.infoKeys()).publicKey },
        { headers: { 'cache-control': 'no-store' } },
      );
    }
    if (
      url.origin === pack.endpoint.origin &&
      (url.pathname === leasePath || url.pathname.startsWith(leasePath + '/'))
    )
      return this.leaseRequest(url, method, payload);
    // The account identity a pack declares: one fixed route, answered from the pack's own
    // read with the id alone, in every mode. It widens nothing else.
    if (
      pack.runtime.accountIdentity &&
      url.origin === pack.endpoint.origin &&
      url.pathname === accountIdentityRoute
    ) {
      if (method !== 'GET' || url.search || payload.byteLength) return reject(403, 'path_denied');
      return this.accountIdentity(pack.runtime.accountIdentity);
    }
    // Replaying an uncertain create may need an exact server read to recover its addresses.
    const leaseOnlyMode = leaseOnly(this.env);
    const leaseServerId =
      leaseOnlyMode && method === 'GET' && !url.search
        ? new RegExp(`^${serverPath(pack)}/(${pack.lease.serverIdPattern})$`).exec(url.pathname)?.[1]
        : undefined;
    // A placement default a lease needs before any server exists (the region's default
    // network, live 2026-12-20; the account's default project). It is admitted here and
    // served narrowed by `read()` to the one default row and its id fields.
    const placementList = defaultPlacementLookup(
      pack,
      method,
      url,
      new Set(guardrails(this.env).regions),
      this.env,
    );
    if (
      leaseOnlyMode &&
      !leaseServerId &&
      !leaseOnlyAllowed(
        pack,
        method,
        url,
        sentinelId(this.env),
        (id) => this.leases.activeIdForServer(id) !== undefined,
        (id) => this.sql.exec('SELECT id FROM actions_owned WHERE id = ?', id).toArray().length > 0,
        new Set(guardrails(this.env).regions),
      ) &&
      // Last: a placement default read a lease needs before any server exists. `read()`
      // serves it narrowed to the one default row, only after this decision was made.
      placementList === null
    )
      return reject(403, 'relay_lease_only');
    const allowed = url.origin === pack.endpoint.origin && rule(pack, method, url.pathname);
    if (
      !allowed ||
      (method !== 'GET' && url.search) ||
      ((method === 'GET' || method === 'DELETE') && payload.byteLength > 0)
    )
      return reject(403, 'path_denied');
    const limits = guardrails(this.env);
    // A key create must be the suppression-key create itself. The pack defines the
    // envelope and the material field; a relay typed for another shape accepts none, and
    // the refusal spends no provider read or create credit.
    if (allowed.kind === 'addKey') {
      // The body is decoded lazily, after the route and the method are known good.
      let keyBody: Json | null = null;
      try {
        keyBody = record(JSON.parse(new TextDecoder().decode(payload)));
      } catch {
        return reject(400, 'invalid_body');
      }
      if (!keyBody) return reject(400, 'invalid_body');
      if (!isSuppressionKeyCreate(pack, keyBody)) return reject(403, 'key_policy');
    }
    if (leaseServerId) {
      const leaseId = this.leases.activeIdForServer(leaseServerId);
      if (!leaseId) return reject(403, 'relay_lease_only');
      const current = await this.managedServer(leaseServerId, limits);
      if (current.server && !hasLeaseMarker(pack, current.server, leaseId)) {
        await current.response.body?.cancel();
        return reject(403, 'relay_lease_only');
      }
      return current.response;
    }
    if (allowed.kind === 'read') {
      // A name-marker pack has no native selector, so the relay filters the collection
      // itself: an unmanaged server on the account is never part of the relay's inventory.
      if (pack.lease.marker === 'name' && samePath(url.pathname, serverPath(pack)))
        return this.filteredList(url, new URL(url), this.resource('servers'), (row) =>
          hasLabel(pack, row, limits),
        );
      return this.read(url, limits);
    }
    if (
      allowed.kind === 'firewallList' ||
      allowed.kind === 'firewallRead' ||
      allowed.kind === 'tagRead'
    )
      return this.firewallRead(allowed, url);
    if (allowed.kind === 'guardedItem') {
      // The teardown's proof read: the item's own document, narrowed to the id and the one
      // marker the guard proves. Any other volume, delivery address or image field never
      // leaves the relay on this route.
      const item = guardedItemId(pack, url.pathname);
      const guard = (pack.teardown.guards ?? []).find(
        (entry) => entry.ownership !== undefined && item !== null && guardPathMatches(entry, item, pack),
      );
      const ownership = guard?.ownership;
      if (!ownership) return reject(403, 'path_denied');
      // The proof route is the relay's own; the cloud reads the item's document route.
      const document = new URL(url.href);
      const read = (ownership.readTemplate ?? ownership.pathTemplate).replace('{item}', item!);
      document.pathname = read.split('?')[0]!;
      const response = await this.upstream(document);
      if (!response.ok) return providerResponse(response);
      let body: Json;
      try {
        body = await response.json<Json>();
      } catch {
        return reject(502, 'invalid_provider_response');
      }
      // The reply answers the same document shape the pack declares: a nested field
      // (`/volume/tags`) keeps its wrapper, a root one (`/tags`) is the bare document.
      const keys = ownership.field.slice(1).split('/');
      const target: Json = keys.length === 1 ? {} : { [keys[0]!]: {} };
      const container = keys.length === 1 ? target : (target[keys[0]!] as Json);
      writePointer(container, `/${keys[keys.length - 1]!}`, pointer(body, ownership.field));
      return Response.json(target, { headers: { 'cache-control': 'no-store' } });
    }
    if (allowed.kind === 'volumeList') {
      const root = url.searchParams.get('relay_server_id');
      if (root !== null) return this.dependencies(url, 'volumes', undefined, root, limits);
      const volumes = this.resource('volumes');
      return this.filteredList(url, new URL(url), volumes, (row) =>
        hasLabel(pack, row, limits, volumes.labelPath),
      );
    }
    if (allowed.kind === 'volumeRead')
      return (await this.managedVolume(allowed.id, limits)).response;
    let body: Json | null;
    try {
      body = payload.byteLength ? record(JSON.parse(new TextDecoder().decode(payload))) : {};
    } catch {
      return reject(400, 'invalid_body');
    }
    if (!body) return reject(400, 'invalid_body');
    if (
      allowed.kind === 'firewallCreate' ||
      allowed.kind === 'firewallUpdate' ||
      allowed.kind === 'firewallDelete' ||
      allowed.kind === 'firewallAction' ||
      allowed.kind === 'tagCreate' ||
      allowed.kind === 'tagDelete' ||
      allowed.kind === 'tagResources'
    )
      return this.firewallWrite(allowed, url, body);
    return this.exclusive(async () => {
      // A lease-only relay's only native write registers the exact fixed suppression key.
      if (leaseOnlyMode && (allowed.kind !== 'addKey' || !isOnlyPasswordSuppressionKey(pack, body)))
        return reject(403, 'relay_lease_only');
      if (allowed.kind === 'create' || allowed.kind === 'volumeCreate') {
        // New persistent servers and volumes are admissions like a lease: they stop at the
        // 80% breaker so deletion keeps the rest of the day's row-write budget. Reads,
        // DELETEs, the alarm reaper and the local emergency reap never pass through here.
        const refused = await this.writeBudgetRefusal();
        if (refused) return refused;
      }
      if (allowed.kind === 'create') return this.create(url, body, limits);
      if (allowed.kind === 'volumeCreate') {
        const create = prepareVolumeCreate(pack, body, limits);
        if (!create) return reject(403, 'volume_create_guardrails');
        const size = pointer(create, pack.rules.volumeSizeField);
        if (typeof size !== 'number' || size > limits.maxVolumeGb)
          return reject(403, 'volume_cap');
        // The count is a provider read of labelled volumes, so it costs one bounded walk
        // per create and fails closed if the inventory cannot be proven complete.
        const owned = await this.ownedVolumeCount(limits);
        if (owned === null) return reject(502, 'volume_inventory_unavailable');
        if (owned >= limits.maxVolumes) return reject(403, 'volume_limit');
        const now = Date.now();
        if (createsInWindow(this.storage, now) >= limits.createsPerHour)
          return reject(403, 'creates_per_hour');
        recordCreate(this.storage, now);
        const response = await this.upstream(url, 'POST', create);
        await this.createdAction(response);
        return this.mutationResponse(pack, response);
      }
      if (allowed.kind === 'volumeDelete') {
        const current = await this.managedVolume(allowed.id, limits);
        if (!current.volume) return current.response;
        await current.response.body?.cancel();
        return this.mutationResponse(pack, await this.upstream(url, 'DELETE'));
      }
      if (allowed.kind === 'volumeAction')
        return this.volumeAction(allowed.id, allowed.action, body, limits);
      if (allowed.kind === 'deleteSnapshot' || allowed.kind === 'backupLabels')
        return reject(403, 'recovery_points_unsupported');
      if (allowed.kind === 'addKey' || allowed.kind === 'deleteKey')
        return this.sshKey(url, method, body);
      if (this.leases.holds(allowed.server)) return reject(403, 'lease_managed');
      const command = allowed.kind === 'action' ? (allowed.action ?? body.type) : undefined;
      // The pack classifies every action it declares. A gated class hands out an
      // interactive session or a provider credential, so only the operator's
      // ALLOW_CONSOLE switch can permit it, before any ownership read or provider call.
      if (allowed.kind === 'action' && isConsoleAction(pack, command) && !consoleAllowed(this.env))
        return reject(403, 'console_denied');
      // Relay mode has no snapshot, backup, restore or disk-image mutation.
      if (allowed.kind === 'action' && isRecoveryAction(pack, command))
        return reject(403, 'recovery_points_unsupported');
      if (allowed.kind === 'action' && !acceptAction(pack, allowed.action, body))
        return reject(403, 'action_denied');
      const current = await this.managedServer(allowed.server, limits);
      if (!current.server) return current.response;
      await current.response.body?.cancel();
      if (hasLeaseMarker(pack, current.server)) return reject(403, 'lease_managed');
      // Rebuild stays available, but only from a public/system image. A snapshot or
      // backup image is a recovery point and is not a valid relay-mode rebuild source.
      // The provider image read happens after the ownership proves the server is not a
      // lease's, so an action on a lease server never spends a provider read.
      if (
        allowed.kind === 'action' &&
        (allowed.action ?? body.type) === 'rebuild' &&
        !(await this.allowedImage(body.image, regionOf(pack, current.server)))
      )
        return reject(403, 'recovery_points_unsupported');
      const response = await this.upstream(url, method, method === 'POST' ? body : undefined);
      await this.createdAction(response);
      return this.mutationResponse(pack, response);
    });
  }

  /**
   * Read a firewall (or the tag collection) restricted to MonoVPS names. A list is
   * filtered, so the relay never becomes a window into unrelated account firewalls.
   */
  private async firewallRead(
    allowed:
      | { kind: 'firewallList' }
      | { kind: 'firewallRead'; id: string }
      | { kind: 'tagRead'; name: string },
    url: URL,
  ) {
    const pack = this.pack();
    const firewall = pack.policy.firewall;
    if (!firewall) return reject(403, 'firewall_denied');
    if (allowed.kind === 'tagRead') {
      const response = await this.upstream(url);
      if (!response.ok) return providerResponse(response);
      const value = await response.clone().json<Json>();
      const name = pointer(record(value.tag), '/name');
      if (name !== allowed.name) return reject(403, 'firewall_denied');
      return Response.json(
        { tag: { name } },
        { headers: { 'cache-control': 'no-store' } },
      );
    }
    if (allowed.kind === 'firewallList') {
      const response = await this.upstream(url);
      if (!response.ok) return providerResponse(response);
      const value = await response.clone().json<Json>();
      const firewalls = Array.isArray(value.firewalls) ? value.firewalls : [];
      return Response.json(
        {
          ...value,
          firewalls: firewalls.filter((row) =>
            managedFirewallName(pack, pointer(record(row), '/name')),
          ),
        },
        { headers: { 'cache-control': 'no-store' } },
      );
    }
    const current = await this.managedFirewall(allowed.id);
    return current.response;
  }

  /** Validate and forward one firewall write, pinned to a MonoVPS-named target. */
  private async firewallWrite(
    allowed:
      | { kind: 'firewallCreate' }
      | { kind: 'firewallUpdate'; id: string }
      | { kind: 'firewallDelete'; id: string }
      | { kind: 'firewallAction'; id: string; action: string }
      | { kind: 'tagCreate' }
      | { kind: 'tagDelete' }
      | { kind: 'tagResources'; name: string; method: string },
    url: URL,
    body: Json,
  ): Promise<Response> {
    const pack = this.pack();
    if (allowed.kind === 'tagCreate') {
      if (!acceptTagCreate(pack, body)) return reject(403, 'firewall_denied');
      return providerResponse(await this.upstream(url, 'POST', body));
    }
    if (allowed.kind === 'tagDelete') return providerResponse(await this.upstream(url, 'DELETE'));
    if (allowed.kind === 'tagResources') {
      // A tag write may only move a live lease server, never an arbitrary target.
      if (!tagResourcesBody(pack, body) || !this.leaseTagTargets(pack, body))
        return reject(403, 'firewall_denied');
      return providerResponse(await this.upstream(url, allowed.method, body));
    }
    if (allowed.kind === 'firewallCreate') {
      if (!acceptFirewallCreate(pack, body)) return reject(403, 'firewall_denied');
      const response = await this.upstream(url, 'POST', body);
      await this.createdAction(response);
      return providerResponse(response);
    }
    const current = await this.managedFirewall(allowed.id);
    if (!current.managed) return current.response;
    await current.response.body?.cancel();
    const name = current.name!;
    if (allowed.kind === 'firewallDelete')
      return providerResponse(await this.upstream(url, 'DELETE'));
    if (allowed.kind === 'firewallUpdate') {
      if (!acceptFirewallUpdate(pack, body, name)) return reject(403, 'firewall_denied');
      const response = await this.upstream(url, 'PUT', body);
      return providerResponse(response);
    }
    if (!acceptFirewallAction(pack, allowed.action, body, name))
      return reject(403, 'firewall_denied');
    const response = await this.upstream(url, 'POST', body);
    // Provider actions are polled through this relay; the id must be owned here.
    await this.createdAction(response);
    return providerResponse(response);
  }

  /**
   * Read one firewall and prove its name is a MonoVPS key (policy or shard) before
   * any write. Returns the verified name so target containment can pin it.
   */
  private async managedFirewall(id: string) {
    const pack = this.pack();
    const firewall = pack.policy.firewall;
    if (!firewall) return { response: reject(403, 'firewall_denied'), managed: false, name: null };
    const response = await this.upstream(
      this.url(`${firewall.path}/${encodeURIComponent(id)}`),
    );
    if (!response.ok) return { response, managed: false, name: null };
    const value = await response.clone().json<Json>();
    const name = pointer(record(pointer(value, firewall.root)), '/name');
    if (!managedFirewallName(pack, name)) {
      await response.body?.cancel();
      return { response: reject(403, 'firewall_denied'), managed: false, name: null };
    }
    return { response, managed: true as const, name };
  }

  /** Every firewall a create attaches must already be a MonoVPS shared firewall. */
  private async attachManagedFirewalls(ids: readonly string[]) {
    for (const id of ids) {
      const current = await this.managedFirewall(id);
      await current.response.body?.cancel();
      if (!current.managed) return false;
    }
    return true;
  }

  /** A tag-resources write may only name a target the lease ledger owns. */
  private leaseTagTargets(pack: PolicyPack, body: Json) {
    const ids = tagResourceTargets(pack, body);
    if (!ids) return false;
    return ids.every((id) => this.leases.activeIdForServer(id) !== undefined);
  }

  private async accountIdentity(
    identity: NonNullable<PolicyPack['runtime']['accountIdentity']>,
  ): Promise<Response> {
    // A pack whose account is the principal its credential already authenticates answers
    // from that principal alone: no account route is called, so a cloud that publishes none
    // (IBM VPC, GandiCloud) can still state the account it holds. Fields the read route would
    // have stated are not available here, so such a pack carries none.
    if (identity.pathTemplate === undefined) {
      if (identity.rows !== undefined || identity.matchField !== undefined)
        return reject(502, 'provider_identity_unavailable');
      // Only a family whose credential this relay itself exchanges can state a principal: a
      // Keystone token (a Gandi project and its user) or a token exchange whose access token
      // signs the account id (an IBM IAM bearer). A pack with any other grant states none.
      const auth = this.pack().endpoint.auth;
      if (
        auth === undefined ||
        !(auth.kind === 'keystone-v3' || TOKEN_ORIGINS.includes(auth.kind as never))
      )
        return reject(502, 'provider_identity_unavailable');
      let claims: Json | null;
      try {
        const answer = await authorize(
          packAuth(this.pack()),
          { method: 'GET', url: this.url('/'), body: '', contentType: 'application/json' },
          {
            secrets: this.secrets.forPack(this.pack()),
            tokens: this.tokens,
            origins: this.origins,
            packHash: this.loaded?.hash ?? '',
          },
        );
        // A Keystone exchange answers the token BODY itself (`{token: {project, user}}`),
        // which is the principal; a bearer family answers its token in the auth header, a
        // compact JWS whose payload is.
        if (auth.kind === 'keystone-v3') claims = record(answer.body);
        else {
          const field = 'header' in auth ? auth.header : 'authorization';
          const prefix = 'prefix' in auth ? auth.prefix : 'Bearer ';
          const value = answer.headers[field.toLowerCase()];
          claims =
            typeof value === 'string' && value.startsWith(prefix)
              ? decodeTokenClaims(value.slice(prefix.length))
              : null;
        }
      } catch {
        return reject(502, 'provider_identity_unavailable');
      }
      const fields: Record<string, string | undefined> = Object.create(null);
      for (const [name, at] of Object.entries(identity.id.prefix)) {
        const value = claims === null ? undefined : pointer(claims, at);
        fields[name] = typeof value === 'string' ? value : undefined;
      }
      const account = principalAccountIdentity(identity, { fields });
      if (account === null) return reject(502, 'provider_identity_unavailable');
      return Response.json({ account }, { headers: { 'cache-control': 'no-store' } });
    }
    const search = accountIdentitySearch(identity, this.env, guardrails(this.env).regions[0]);
    // The relay's own configuration is missing a value the read needs.
    if (search === null) return reject(409, 'account_organization_required');
    const path = accountIdentityPath(identity, this.env);
    // The route names the project or the sentinel this relay is bound to; without it no
    // read is made at all, and the missing setting is the operator's to fill in.
    if (path === null) return reject(409, 'account_organization_required');
    // A credential the cloud itself refuses is the cloud's answer about this account, not a
    // relay fault: it is a typed refusal the transport forwards unchanged, whether the cloud
    // said so on the accounted route or on the grant the relay exchanged to reach it.
    const response = await this.upstream(this.url(path + search)).catch((error: unknown) => {
      if (error instanceof ProviderAuthError) return reject(401, 'provider_auth_rejected');
      throw error;
    });
    if (response.status === 401 || response.status === 403)
      return reject(401, 'provider_auth_rejected');
    if (!response.ok) return providerResponse(response);
    const account = accountIdentityFrom(identity, await response.json<Json>().catch(() => null));
    if (!account) return reject(502, 'provider_identity_unavailable');
    return Response.json({ account }, { headers: { 'cache-control': 'no-store' } });
  }

  private async read(url: URL, limits: Guardrails): Promise<Response> {
    const pack = this.pack();
    const path = url.pathname;
    const base = serverPath(pack);
    // A placement default a lease needs before it can create anything (the region's default
    // network, the account's default project): admitted only where `dispatchForward` decided
    // it, and never in place of a dependency, image, key, volume or server read. The answer
    // is narrowed to the one default row and its id fields.
    const placementList = defaultPlacementLookup(
      pack,
      'GET',
      url,
      new Set(limits.regions),
      this.env,
    );
    if (placementList !== null) return defaultPlacementList(() => this.upstream(url), pack, placementList);
    const server = new RegExp(`^${base}/(${pack.lease.serverIdPattern})(/.*)?$`).exec(path);
    if (server) {
      const managed = await this.managedServer(server[1]!, limits);
      if (!server[2] || !managed.server) return managed.response;
      await this.discard(managed.response);
    }
    const action = /^\/v[12]\/actions\/([1-9][0-9]*)$/.exec(path);
    if (
      action &&
      !this.sql.exec('SELECT id FROM actions_owned WHERE id = ?', action[1]!).toArray().length
    )
      return reject(403, 'action_not_managed');
    if (
      pack.runtime.leaseOnly.sentinelPath !== null &&
      path.startsWith(pack.runtime.leaseOnly.sentinelPath!) &&
      path.split('/').at(-1) !== sentinelId(this.env)
    )
      return reject(403, 'identity_sentinel_denied');
    // The identity alias and the raw account endpoint both answer with the trimmed
    // identity: a firewall driver must prove the account before changing rules, and
    // the relay never exposes the rest of the provider account object.
    if (
      (path === pack.runtime.accountAlias || path === pack.runtime.accountPath) &&
      pack.runtime.accountPath
    ) {
      const response = await this.upstream(this.url(pack.runtime.accountPath!));
      if (!response.ok) return providerResponse(response);
      const { account } = await response.json<Json>();
      const uuid = account?.team?.uuid;
      if (typeof uuid !== 'string') return reject(502, 'provider_identity_unavailable');
      return Response.json(
        { account: { uuid, team: { uuid } } },
        { headers: { 'cache-control': 'no-store' } },
      );
    }
    if (path === base) return this.inventory(url, limits);
    if (path === pack.runtime.metricsPath) {
      const id = url.searchParams.get('host_id') ?? '';
      if (!/^[1-9][0-9]{0,15}$/.test(id) || url.searchParams.getAll('host_id').length !== 1)
        return reject(403, 'server_id_required');
      const current = await this.managedServer(id, limits);
      if (!current.server) return current.response;
      await current.response.body?.cancel();
    }
    const root = url.searchParams.get('relay_server_id');
    const config = pack.runtime;
    const imageListPath = config.imagePath.slice(0, -1);
    const snapshotListPath = pack.rules.snapshotPath.slice(0, -1);
    // Only `<collection>/<id>` is an exact point read. Prefix matching would shadow a
    // sibling catalog route with the image point reader.
    const pointId =
      /^(?:[1-9][0-9]{0,15}|[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12})$/;
    const exactPoint =
      path.startsWith(config.imagePath) &&
      pointId.test(path.slice(config.imagePath.length));
    if (exactPoint) {
      const response = await this.upstream(url);
      if (!response.ok) return providerResponse(response);
      const result = await response.clone().json<Json>();
      const row = record(result.image);
      const publicImage =
        row &&
        (config.imageRule === 'type-in'
          ? ['system', 'app'].includes(row.type)
          : row.public === true);
      // Recovery images are not part of relay mode; the deletion manifest uses the
      // scoped dependency list below instead of a point read.
      if (!publicImage) return reject(404, 'recovery_point_not_found');
      return providerResponse(response);
    }
    if (path === snapshotListPath && path !== imageListPath && root === null)
      return reject(403, 'dependency_scope_required');
    if (
      config.imageRule === 'public-flag' && path === imageListPath &&
      url.searchParams.get('private') === 'true'
    )
      return reject(403, 'dependency_scope_required');
    const imageType = url.searchParams.get('type');
    if (
      path === imageListPath && (imageType === 'snapshot' || imageType === 'backup') &&
      url.searchParams.getAll('type').length === 1
    ) {
      const boundTo = url.searchParams.get('bound_to');
      if (boundTo !== null) {
        if (!/^[1-9][0-9]{0,15}$/.test(boundTo) || url.searchParams.getAll('bound_to').length !== 1)
          return reject(403, 'dependency_scope_required');
        const bound = await this.managedServer(boundTo, limits);
        if (!bound.server) return bound.response;
        await bound.response.body?.cancel();
        return this.filteredList(
          url,
          new URL(url),
          this.resource('images'),
          (row) => pointer(row, '/type') === imageType && String(pointer(row, '/bound_to')) === boundTo,
        );
      }
      if (root === null) return reject(403, 'dependency_scope_required');
    }
    // A pack that declares no dependency pattern serves no dependency route at all; the
    // `root !== null` guard below is what a dependency read also requires, so both are
    // needed before `this.dependencies` is ever called.
    const dependency =
      config.dependencyPattern === undefined
        ? null
        : new RegExp(`^${config.dependencyPattern}$`).exec(path);
    if (dependency && (root !== null || !path.includes('/images')))
      return this.dependencies(url, dependency[1]!, dependency[2], root, limits);
    if (path.startsWith(keyPath(pack))) return this.readKeys(url);
    if (
      config.imageRule === 'public-flag' && path === imageListPath &&
      (url.searchParams.get('type') !== 'distribution' ||
        url.searchParams.getAll('type').length !== 1 ||
        url.searchParams.has('private'))
    )
      return reject(403, 'image_catalog_only');
    if (config.imageRule === 'type-in' && path === imageListPath && !url.searchParams.has('type'))
      url.searchParams.set('type', 'system');
    if (
      config.imageRule === 'type-in' && path === imageListPath &&
      (url.searchParams.getAll('type').length !== 1 ||
        !['system', 'app'].includes(url.searchParams.get('type') ?? ''))
    )
      return reject(403, 'image_catalog_only');
    const forwarded = await this.upstream(url);
    if (!this.stripsConsole(pack) || !forwarded.ok) return providerResponse(forwarded);
    // The last passthrough covers every remaining declared read, so the console strip
    // cannot depend on which branch a provider route happens to take.
    let body: Json;
    try {
      body = await forwarded.json<Json>();
    } catch {
      await forwarded.body?.cancel();
      return reject(502, 'invalid_provider_response');
    }
    return providerResponse(
      new Response(JSON.stringify(stripConsoleFields(pack, body)), {
        status: forwarded.status,
        headers: { 'content-type': 'application/json' },
      }),
    );
  }

  private async readKeys(url: URL) {
    const pack = this.pack();
    const declared = pack.rules.suppressionKey;

    const response = await this.upstream(url);
    if (!response.ok) return providerResponse(response);
    const result = await response.json<Json>();
    // The key row is addressed exactly as the pack declares it: Nova wraps each row as
    // `{ keypair: { name, public_key } }` and a pack that declares no envelope still reads
    // its one key as `{ ssh_key: { … } }` (a list answer, or the minted key).
    const rowOf = (value: Json): Json | null =>
      declared?.rootPointer == null || declared.rootPointer === ''
        ? record(pointer(value, '/ssh_key')) ?? record(value)
        : record(pointer(value, declared.rootPointer));
    const publicKeyOf = (row: Json | null) =>
      row === null
        ? undefined
        : pointer(row, declared?.publicKeyField ?? '/public_key');
    const nameOf = (row: Json | null) =>
      row === null ? undefined : pointer(row, declared?.nameField ?? '/name');
    const valid = (row: Json | null) =>
      row !== null &&
      ((nameOf(row) === passwordSuppressionKeyName &&
        typeof publicKeyOf(row) === 'string' &&
        isPasswordSuppressionPublicKey(publicKeyOf(row) as string)) ||
        (typeof nameOf(row) === 'string' && (nameOf(row) as string).startsWith('mcbp-')));
    // A key read addressed by the suppression key's own fingerprint answers that one key:
    // in every provider's shape only its material has to be the suppression key.
    const byFingerprint =
      pack.runtime.suppressionFingerprint !== null &&
      url.pathname === `${keyPath(pack)}/${pack.runtime.suppressionFingerprint}`;
    if (byFingerprint) {
      const row = rowOf(result);
      // A key addressed by fingerprint carries no name; Nova may wrap it in its own
      // envelope, so the row is read the same way a list row is.
      const material = row === null ? publicKeyOf(result) : publicKeyOf(row);
      return typeof material === 'string' && isPasswordSuppressionPublicKey(material)
        ? Response.json(result)
        : reject(404, 'key_not_found');
    }
    // A provider that answers a single minted key at the collection route (Civo's create
    // answers only the new id) still has to prove that key is ours; in a pack that declares
    // no key envelope the document itself is the key.
    const minted = declared === undefined ? record(result) : record(pointer(result, '/ssh_key'));
    if (
      minted !== null &&
      (declared !== undefined ? result.ssh_key !== undefined : true) &&
      publicKeyOf(minted) !== undefined
    )
      return valid(minted) ? Response.json(result) : reject(404, 'key_not_found');
    // A key collection shares one envelope across providers: a bare array, a `{ ssh_keys }`
    // list, or a pack-declared `{ keypairs }` list. Every spelling is narrowed the same way;
    // a document that is none of them still fails closed.
    const declaredList =
      declared?.listPointer === undefined ? undefined : pointer(result, declared.listPointer);
    const legacyList = (result as Json & { ssh_keys?: Json[] }).ssh_keys;
    const list: Json[] | null = Array.isArray(result)
      ? result
      : Array.isArray(declaredList)
        ? (declaredList as Json[])
        : Array.isArray(legacyList)
          ? legacyList
          : null;
    if (list === null) return reject(502, 'invalid_provider_response');
    // A list element is the key row itself: Hetzner and DigitalOcean list flat
    // `{ id, name, public_key }` rows, and Nova's `{ keypairs: [{ keypair }] }` rows are
    // addressed by the absolute pointers a pack declares. `rootPointer` only envelopes
    // the single key a read or create answers, so reading a list row through it dropped
    // every row and made the adapter mint a second account key.
    const filtered = list.filter((row) => valid(record(row)));
    if (Array.isArray(result)) return Response.json(filtered);
    const envelope = declared?.listPointer
      ? (declared.listPointer.slice(1).split('/')[0] as string)
      : 'ssh_keys';
    return Response.json({ ...(result as Record<string, Json>), [envelope]: filtered });
  }

  private async inventory(url: URL, limits: Guardrails) {
    const pack = this.pack();

    // The egress capacity count asks for the servers on one managed firewall, by its
    // own label or tag, so the selector is as narrow as the firewall surface itself.
    const egressSelector = (value: string | undefined) => {
      const label = pack.policy.firewall?.labelKey;
      if (!value || !label || !value.startsWith(`${label}=`)) return false;
      return managedFirewallName(pack, value.slice(label.length + 1));
    };
    if (pack.runtime.ownershipStyle === 'labels') {
      if (pack.lease.selector === null) {
        if (url.searchParams.has('label_selector') || url.searchParams.has('tag_name'))
          return reject(403, 'inventory_selector_denied');
      } else {
        const selectors = url.searchParams.getAll('label_selector');
        if (
          selectors.length > 1 ||
          (selectors[0] &&
            !(selectors[0].startsWith('mcbp-owner=') && validLabelOwner(selectors[0].slice(11))) &&
            !egressSelector(selectors[0]))
        )
          return reject(403, 'inventory_selector_denied');
        url.searchParams.set('label_selector', [...selectors, limits.requiredLabel].join(','));
      }
      return this.filteredList(
        url,
        new URL(url),
        this.resource('servers'),
        (row) => hasLabel(pack, row, limits),
      );
    }
    const selectors = url.searchParams.getAll('tag_name');
    if (
      selectors.length > 1 ||
      (selectors[0] &&
        !/^mcbp:[a-f0-9]{64}$/.test(selectors[0]) &&
        !managedFirewallName(pack, selectors[0]))
    )
      return reject(403, 'inventory_selector_denied');
    const query = new URL(url);
    if (!query.searchParams.has('type') && !selectors.length)
      query.searchParams.set('tag_name', limits.requiredLabel.replace('=', ':'));
    return this.filteredList(url, query, this.resource('servers'), (row) => hasLabel(pack, row, limits));
  }

  /**
   * Count the volumes this relay created, proved by the required marker on each row.
   * A failed or incomplete walk, or a pack whose volume rows do not carry the marker
   * field at all, returns null: the caller refuses the create rather than counting an
   * unevaluable inventory as zero.
   */
  private async ownedVolumeCount(limits: Guardrails): Promise<number | null> {
    const pack = this.pack();
    const resource = this.resource('volumes');
    const seen = new Set<string>();
    let count = 0;
    try {
      for await (const data of walkPages(pack, this.url(volumePath(pack)), resource.collection, async (next) => {
        const response = await this.upstream(next);
        if (!response.ok) throw new PageResponseError(providerResponse(response));
        return await response.json<Json>();
      })) {
        const rows = pageRows(data, resource.collection);
        if (rows === null) return null;
        for (const row of rows) {
          const identity = String(pointer(row, resource.rowId) ?? '');
          if (!identity || seen.has(identity)) return null;
          seen.add(identity);
          const state = markerState(pack, row, limits, resource.labelPath);
          if (state === null) return null;
          if (state) count += 1;
        }
      }
    } catch {
      // Any provider or pagination failure leaves the count unproven.
      return null;
    }
    return count;
  }

  private async managedVolume(id: string, limits: Guardrails) {
    const pack = this.pack();

    const response = await this.upstream(this.url(`${volumePath(pack)}/${id}`));
    if (!response.ok) return { response: providerResponse(response), volume: null };
    const data = await response.clone().json<Json>();
    const volume = record(data.volume);
    if (!volume || String(volume.id) !== id || !hasLabel(pack, volume, limits)) {
      await response.body?.cancel();
      return { response: reject(403, 'volume_label_required'), volume: null };
    }
    return { response: providerResponse(response), volume };
  }

  private async volumeAction(
    volumeId: string | undefined,
    action: string | undefined,
    body: Json,
    limits: Guardrails,
  ) {
    const pack = this.pack();

    if (!acceptVolumeAction(pack, action, body, volumeId === undefined))
      return reject(403, 'volume_action_denied');
    const command = pack.rules.actionStyle === 'path' ? action : body.type;
    // A resize is bounded by the same per-volume ceiling as a create. Sizes are GB in
    // every pack that declares the pointer, so the operator's cap is comparable directly.
    if (command === 'resize') {
      const size = pointer(body, pack.rules.volumeSizeField);
      if (typeof size !== 'number' || size > limits.maxVolumeGb) return reject(403, 'volume_cap');
    }
    const base = volumePath(pack);
    const { volume_name: name, ...fields } = body;
    if (volumeId === undefined) {
      // Resolve a by-name request to an exact ID before authorizing or issuing the mutation.
      const url = this.url(base + '?' + new URLSearchParams({ name, region: body.region }));
      const matches = await this.filteredList(
        url,
        new URL(url),
        this.resource('volumes'),
        (row) =>
          pointer(row, '/name') === name && pointer(row, '/region/slug') === body.region,
      );
      if (!matches.ok) return matches;
      const { volumes, meta } = await matches.json<Json>();
      if (meta.total !== 1 || !validVolumeId(pack, String(volumes[0]?.id)))
        return reject(403, 'volume_identity_unverified');
      volumeId = String(volumes[0].id);
    }
    const current = await this.managedVolume(volumeId, limits);
    if (!current.volume) return current.response;
    await current.response.body?.cancel();
    if (
      pack.runtime.checkVolumeRegion &&
      (current.volume.region?.slug !== body.region ||
        (name !== undefined && current.volume.name !== name))
    )
      return reject(403, 'volume_identity_unverified');

    const serverField = pack.rules.volumeServerField;
    const serverId =
      command === 'detach'
        ? (current.volume.assignee?.id ??
          // Some providers expose the attachment on the volume; others name the target
          // in the request body, so fall back to the pack-declared server pointer.
          current.volume.server ??
          pointer(body, serverField))
        : pointer(body, serverField);
    // An attach must name its target: the exact server read below is the ownership proof.
    if (serverId == null && command === 'attach') return reject(403, 'volume_action_denied');
    if (serverId != null) {
      if (!/^[1-9][0-9]{0,15}$/.test(String(serverId))) return reject(403, 'volume_action_denied');
      const target = await this.managedServer(String(serverId), limits);
      if (!target.server) return target.response;
      await target.response.body?.cancel();
    }
    const suffix = action === undefined ? '/actions' : `/actions/${action}`;
    const response = await this.upstream(this.url(`${base}/${volumeId}${suffix}`), 'POST', fields);
    await this.createdAction(response);
    return this.mutationResponse(pack, response);
  }

  private async dependencies(
    url: URL,
    kind: string,
    id: string | undefined,
    root: string | null,
    limits: Guardrails,
  ) {
    const pack = this.pack();

    if (
      id &&
      kind === 'primary_ips' &&
      this.sql.exec('SELECT id FROM primary_ips_owned WHERE id = ?', id).toArray().length
    )
      return providerResponse(await this.upstream(url));
    if (
      id ||
      !root ||
      !/^[1-9][0-9]{0,15}$/.test(root) ||
      url.searchParams.getAll('relay_server_id').length !== 1
    )
      return reject(403, 'dependency_scope_required');
    const current = await this.managedServer(root, limits);
    if (!current.server) return current.response;
    await current.response.body?.cancel();
    const server = current.server;
    const query = new URL(url);
    query.searchParams.delete('relay_server_id');
    const dependencyRule = pack.runtime.dependencies.find((item) => item.kind === kind);
    if (!dependencyRule) return reject(403, 'dependency_scope_required');
    const dependencyResource = this.resource(dependencyRule.kind);
    const sameServer = (value: unknown) => String(value) === root;
    const selected = (row: unknown) => {
      if (
        dependencyRule.requireMarker &&
        !hasLabel(pack, row, limits, dependencyResource.labelPath)
      )
        return false;
      return dependencyRule.matches.some((match) => {
        if (match.types && (!match.typeField || !match.types.includes(pointer(row, match.typeField) as string))) return false;
        const value = pointer(row, match.field);
        if (match.strategy === 'field') return sameServer(value);
        if (match.strategy === 'array') return Array.isArray(value) && value.some(sameServer);
        if (match.strategy === 'owner') {
          const owner = pointer(server, match.serverField!);
          return typeof owner === 'string' && value === owner;
        }
        if (match.strategy === 'tag') {
          const tags = pointer(server, match.serverField!);
          return typeof value === 'string' && Array.isArray(tags) && tags.includes(value);
        }
        return Array.isArray(value) && value.some((target) =>
          match.targetTypes?.includes(pointer(target, match.typeField!) as string) ||
          sameServer(pointer(target, match.targetServerField!)),
        );
      });
    };
    return this.filteredList(url, query, this.resource(dependencyRule.kind), selected);
  }

  private async filteredList(
    original: URL,
    upstream: URL,
    resource: { collection: string; response: string; rowId: string },
    include: (row: unknown) => boolean,
  ) {
    const pack = this.pack();

    const collection: Json[] = [];
    const size = Number(original.searchParams.get('per_page') ?? 50);
    const page = Number(original.searchParams.get('page') ?? 1);
    if (
      !Number.isSafeInteger(size) ||
      size < 1 ||
      size > 200 ||
      !Number.isSafeInteger(page) ||
      page < 1 ||
      page > 1000
    )
      return reject(400, 'invalid_page');
    const pagination = pack.lease.pagination;
    if (pagination.kind === 'page-number') {
      upstream.searchParams.set(pagination.pageParam, '1');
      if (pagination.perPageParam !== null)
        upstream.searchParams.set(pagination.perPageParam, String(pagination.perPage));
    }
    const seen = new Set<string>();
    try {
      for await (const data of walkPages(pack, upstream, resource.collection, async (url) => {
        const response = await this.upstream(url);
        if (!response.ok) throw new PageResponseError(providerResponse(response));
        return await response.json<Json>();
      })) {
        const rows = pageRows(data, resource.collection);
        if (rows === null) return reject(502, 'inventory_incomplete');
        for (const row of rows) {
          const identity = String(pointer(row, resource.rowId) ?? '');
          if (!identity || seen.has(identity)) return reject(502, 'inventory_incomplete');
          seen.add(identity);
          const item = record(row);
          if (!item) return reject(502, 'inventory_incomplete');
          if (include(item)) collection.push(item);
        }
      }
    } catch (error) {
      if (error instanceof PageResponseError) return error.response;
      if (error instanceof PageWalkCapped || error instanceof PageWalkIncomplete)
        return reject(502, 'inventory_incomplete');
      throw error;
    }
    const length = collection.length;
    const last = Math.max(1, Math.ceil(length / size));
    const next = page < last ? page + 1 : null;
    const rows = collection.slice((page - 1) * size, page * size);
    // A list row is the same provider object at one level less, so the console strip runs
    // on each forwarded row, not only on point reads.
    if (this.stripsConsole(pack)) for (const row of rows) stripConsoleFields(pack, row);
    // A provider whose list body is the row array keeps that shape; there is nowhere to
    // put page metadata in the body, so the page itself travels with headers: a caller
    // can tell a full page that has more rows from a truncated last page.
    if (pack.lease.responseStyle === 'array')
      return Response.json(rows, {
        headers: {
          'cache-control': 'no-store',
          'x-monovps-total-rows': String(length),
          'x-monovps-next-page': next === null ? '' : String(next),
        },
      });
    const result = envelope(resource.response, rows) as Record<string, unknown>;
    if (pack.lease.responseStyle === 'nested')
      return Response.json({
        ...result,
        meta: {
          pagination: {
            page,
            per_page: size,
            total_entries: length,
            last_page: last,
            next_page: next,
            previous_page: page > 1 ? page - 1 : null,
          },
        },
      });
    const pageLink = (n: number) => {
      const url = new URL(original);
      url.searchParams.set('page', String(n));
      return url.href;
    };
    return Response.json({
      ...result,
      meta: { total: length },
      links: {
        pages: next ? { next: pageLink(next), last: pageLink(last) } : {},
      },
    });
  }
}

/**
 * Apply the pack's declared query parameters to one upstream URL. A declared name is
 * present exactly once and carries the pack's value: every caller and provider copy is
 * removed first, so a caller's `?version=` or a pagination link's stale value can never
 * reach the provider. Undeclared parameters are left as they are.
 */
function withDeclaredQuery(url: URL, declared: [string, string][]): URL {
  const applied = new URL(url.href);
  for (const [name, value] of declared) {
    applied.searchParams.delete(name);
    applied.searchParams.set(name, value);
  }
  return applied;
}
