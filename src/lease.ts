import {
  createName,
  guardrails,
  hasLabel,
  leaseMarkerKey,
  extractLeaseIdFromName,
  matchesLeaseName,
  markerLabels,
  nativeServerId,
  priceCeiling,
  record,
  regionPlaceholder,
  planForAllowList,
  publicPlan,
  serverPath,
  stampRelayMarker,
  stripConsoleFields,
  tagList,
  consoleAllowed,
  createPath,
  placementSearch,
} from './policy';
import { PageWalkCapped, PageWalkIncomplete, walkPages } from './pagination';
import { envelope, pointer } from './pointer';
import type { PolicyPack } from './packs/schema';
import { leaseMigrations, leaseSchema } from './schema';
import {
  header,
  leaseExtensionsEnabled,
  leaseTtlBounds,
  maxLeaseTtlSeconds,
  reject,
  version,
  type Guardrails,
} from './protocol';
import type { PackStore } from './pack';
import { packHash } from './pack';
import { classifiedCreateFailure, isClassifiedRefusal, type ClassifiedRefusal } from './refusal';
import { createsInWindow, recordCreate, serverSlots } from './caps';
import { systemClock, type Clock, type RelayStorage } from './storage';
import {
  TeardownError,
  guardKind,
  initialTeardownState,
  matchesTypedCode,
  recipeVersion,
  runTeardown,
  type TeardownState,
} from './teardown';

export const leasePath = '/v1/monovps/leases';
/** The placements one lease may try. The relay enforces this on the request body. */
export const MAX_PLACEMENTS = 3;
export const leaseLabel = leaseMarkerKey;
export const leaseIdPattern = /^l[a-f0-9]{31}$/;
const requestIdPattern = /^r[a-f0-9]{62}$/;
const states = ['creating', 'active', 'deleting', 'deleted', 'failed', 'needs_attention'] as const;
const retryMs = [30_000, 60_000, 120_000, 300_000, 900_000];
const recoveryMs = retryMs[0]!;
const overdueMs = 300_000;
const retentionMs = 30 * 24 * 60 * 60 * 1000;
const definitiveRejections = [400, 401, 403, 404, 422];
/**
 * Refusals of a step that runs after the server exists. A `404` is left out: right after a
 * create it can mean the server is not yet readable.
 */
const postCreateRejections = [400, 401, 403, 422];
/**
 * `createRejected` of a lease whose create the provider refused. Only a refusal the
 * provider explained in a readable body can ever be reported as proven absent. Relay 2.4.0
 * stored every definitive refusal as `1`, whatever its body, so `1` stays the unreadable
 * value and a row from before the upgrade can never be certified.
 */
const refusedUnreadably = 1;
const refusedReadably = 2;

type Json = NonNullable<ReturnType<typeof record>>;
/** One ordered placement the lease may try, recorded as the provider answered it. */
type PlacementAttempt = {
  index: number;
  plan: string | null;
  region: string | null;
  outcome: 'capacity' | 'quota' | 'rejected' | 'created' | null;
  /** When the provider answered, in epoch milliseconds. */
  at: number;
};
type LeaseState = (typeof states)[number];
type Reserve = { currency: 'USD'; hourlyMicros: number; reservedMicros: number; maxMicros: number };
/** One resource the local emergency reap touched, and whether the provider confirmed it gone. */
export type EmergencyReapResult = {
  leaseId: string | null;
  serverId: string | null;
  /**
   * `deleted` means the provider confirmed absence; `pending` ran out of local time;
   * `unproven` is a lease-marked row the relay cannot prove belongs to it, so it is
   * reported and left alone rather than deleted.
   */
  conclusion: 'deleted' | 'pending' | 'failed' | 'unproven';
  error?: string;
  /** Cascade dependencies the reap deliberately left alone (`kind:id`). */
  skipped?: string[];
  /** The server was deleted although no read proved it carries this lease's marker. */
  unprovenServer?: true;
};
/** How long one local emergency reap may wait for provider deletion to settle. */
export const emergencyReapBudgetMs = 20_000;
const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));
/** Outcomes that have simply not settled yet, so the reap may poll again. */
const retryableReapCodes = new Set([
  'provider_delete_pending',
  'teardown_wait_timeout',
  'provider_unavailable',
  'provider_delete_timeout',
  'provider_delete_rate_limited',
  'provider_delete_provider_capacity',
  'rate_limited',
  'timeout',
]);
type LeaseRow = {
  leaseId: string;
  requestId: string;
  keyLineage: string;
  serverName: string;
  serverId: string | null;
  state: LeaseState;
  createdAt: number;
  expiresAt: number;
  deleteRequestedAt: number | null;
  deleteAttempts: number;
  nextAttemptAt: number | null;
  lastError: string | null;
  lastErrorAt: number | null;
  absenceConfirmedAt: number | null;
  reserve: string;
  createRejected: number;
  pruneAt: number | null;
  provider: string | null;
  packRepairedAt: number | null;
  candidateIndex: number;
  attempts: string | null;
  /** The primary public IPv4 the lease was accepted with (`rules.ipv4Field`), if any. */
  publicAddress: string | null;
  /** The request key of the last applied deadline move, for idempotent replay. */
  lastExtendRequestId: string | null;
  /**
   * `1` when the server's create (or an earlier teardown of this lease) proved this lease's
   * server is its own; NULL on a row a relay before 2.5.0 wrote and on a server the marker
   * search adopted, and `0` when a teardown proved the marker is not there.
   */
  serverProven: number | null;
  /** Dependencies a teardown proved are the lease's own (`kind:id`), as a JSON array. */
  teardownOwned: string | null;
  /** Items a teardown deliberately left in place (`kind:id`), as a JSON array. */
  teardownRetained: string | null;
  dueAt: number;
};

/** The live and per-lease packs the ledger can authorize provider work against. */
export type LeasePacks = {
  readonly store: PackStore;
  /** The pack installed at boot, or null while the configured pack is missing/invalid. */
  current(): { pack: PolicyPack; hash: string } | null;
};

type LeaseEnv = {
  /** `LEASE_EXTENSIONS=false` stops advertising and serving a signed deadline move. */
  LEASE_EXTENSIONS?: string;
  LEASE_MIN_TTL_SECONDS?: string;
  LEASE_MAX_TTL_SECONDS?: string;
  MAX_HOURLY_MICRO_USD?: string;
  ALLOW_CONSOLE?: string;
  /** The operator's own approvals: a region-scoped walk reads the allowed regions. */
  ALLOWED_PLANS: string;
  ALLOWED_REGIONS: string;
  MAX_PERSISTENT?: string;
  MAX_LEASED?: string;
  CREATES_PER_HOUR?: string;
  MAX_SERVERS?: string;
  MAX_VOLUMES?: string;
  MAX_VOLUME_GB?: string;
  REQUIRED_LABEL: string;
  LEASE_ONLY?: string;
  /** The operator's own organization: the only value a pack's `{organization}` is filled from. */
  ACCOUNT_ORGANIZATION?: string;
};
/**
 * What the relay's create guard returned: the caps it applied plus the create units this
 * request spends (the lease server and any created devices).
 */
type PreparedLease = { limits: Guardrails; creates: number };
type Upstream = (
  path: string,
  method?: string,
  body?: Json,
  pack?: PolicyPack,
  action?: string,
  /** A raw text body (a step that writes a cloud-config as `text/plain`), sent as is. */
  rawText?: string,
) => Promise<Response>;
type ReaperHealth = { lastReaperRunAt: number; lastReaperError: string | null };
type SignReceipt = (fields: Record<string, unknown>) => Promise<string>;

/**
 * The terminal-state marker a list row may carry. A provider that keeps a tombstone in
 * its collection (`deleted`, `terminated`) is not a live server, so the marker walk
 * ignores it; any other state still counts as present.
 */
export function terminalMarkerStates(
  pack: PolicyPack,
): false | { pointer: string; values: string[] } {
  const absence = pack.teardown.absence;
  if (absence.kind !== 'status' || absence.terminalStates === undefined) return false;
  return { pointer: pack.receipt.status, values: absence.terminalStates.values };
}

/** Whether a list row reports a terminal (deleted) state the pack declares absent. */
export function terminalStatus(
  row: Json,
  terminals: false | { pointer: string; values: string[] },
) {
  if (terminals === false) return false;
  const state = pointer(row, terminals.pointer);
  return typeof state === 'string' && terminals.values.includes(state);
}

/**
 * Whether a marker walk must name the region. A region-scoped collection (a query
 * parameter or a `{region}` path segment) cannot be walked without one.
 */
export function regionScoped(pack: PolicyPack) {
  return pack.lease.regionQueryParam !== undefined || serverPath(pack).includes('{region}');
}

/** The exact server route for one region; a `{region}` segment is rendered once. */
export function markerScopedServerPath(pack: PolicyPack, region: string | null): URL | null {
  const path = serverPath(pack);
  const url = new URL(
    path.includes('{region}')
      ? (regionPlaceholder(region) === null ? path : path.replaceAll('{region}', regionPlaceholder(region)!))
      : path,
    pack.endpoint.origin,
  );
  if (path.includes('{region}') && regionPlaceholder(region) === null) return null;
  // A region-scoped pack reads one exact server only in its region: without the pack's own
  // region query the provider answers `404` for a server that exists, which the ledger
  // would read as absence (live 2026-12-20).
  const param = pack.lease.regionQueryParam;
  if (param !== undefined) {
    const rendered = regionPlaceholder(region);
    if (rendered === null) return null;
    url.searchParams.set(param, decodeURIComponent(rendered));
  }
  return url;
}

/**
 * The marker collection for one region, or null when the region cannot be rendered. The
 * region is validated and encoded exactly once; a query parameter never replaces the
 * pack's own selector.
 */
export function markerCollection(pack: PolicyPack, region: string | null): URL | null {
  const url = markerScopedServerPath(pack, region);
  if (url === null) return null;
  // The region parameter (if the pack declares one) already travelled with the path.
  return url;
}

/** Whether a create receipt already names, marks and labels the lease's own server. */
function completeReceipt(
  pack: PolicyPack,
  server: Json,
  name: string,
  leaseId: string,
  limits: Guardrails,
) {
  return (
    pointer(server, pack.receipt.name) === name &&
    hasLeaseMarker(pack, server, leaseId) &&
    hasLabel(pack, server, limits)
  );
}

/**
 * Replace every string leaf of a step body template with its rendered value, keeping the
 * native type when the whole string is one placeholder (a `{item:number}` id stays a
 * number). Arrays contribute their members in place, like the create composer.
 */
function fillJson(value: unknown, fill: (template: string) => string): unknown {
  if (typeof value === 'string') {
    const typed = /^\{([a-z]+)(?::([a-z]+))?\}$/.exec(value);
    if (typed) {
      const rendered = fill(value);
      // A whole placeholder keeps its native type: a numeric id stays a number, and a
      // typed list (`{tags:json}`, `{tags:pairs}`) stays the array it names instead of
      // being flattened into the string of that array.
      if (typed[2] !== undefined) {
        try {
          const parsed = JSON.parse(rendered);
          if (parsed !== null && typeof parsed === 'object') return parsed;
        } catch {
          return rendered;
        }
      }
      if (rendered !== value && /^-?[1-9][0-9]{0,15}$/.test(rendered)) return Number(rendered);
      return rendered;
    }
    return fill(value);
  }
  if (Array.isArray(value)) return value.map((item) => fillJson(item, fill));
  if (value !== null && typeof value === 'object')
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>).map(([key, item]) => [
        fill(key),
        fillJson(item, fill),
      ]),
    );
  return value;
}

/** A placeholder name: one ASCII word, checked by scanning rather than a regex. */
const keyPattern = {
  test(value: string) {
    if (value.length === 0 || value.length > 32) return false;
    const code = value.charCodeAt(0);
    if (!((code >= 65 && code <= 90) || (code >= 97 && code <= 122))) return false;
    for (const character of value) {
      const at = character.charCodeAt(0);
      const letter = (at >= 65 && at <= 90) || (at >= 97 && at <= 122);
      if (!letter && !(at >= 48 && at <= 57)) return false;
    }
    return true;
  },
};

/** One placeholder part, one character at a time (no view of the template is sliced). */
function decodeToken(raw: string, from: number, to: number): string {
  let text = '';
  for (let at = from; at < to; at += 1) {
    const character = raw.charAt(at);
    // A placeholder part is one ASCII word; a space is ignored, anything else fails.
    if (character === ' ' || character === '\t') continue;
    if (character.charCodeAt(0) > 127) return '';
    text += character;
  }
  return text;
}

/**
 * Fill one raw text step body. A plain placeholder the lease knows is filled once; a
 * placeholder it does not know refuses the step (null) so a literal brace never reaches
 * the provider; any other brace the caller wrote (a JSON document, an opaque typed form
 * like `{userData:base64}`) is carried exactly as written.
 */
export function renderRawBody(
  raw: string,
  item: string,
  values: Record<string, string>,
  regionRendered: string | null,
): string | null {
  // The body IS one document in which a plain token sits inside a string literal (a JSON
  // envelope the step spells itself), so a quote in the value is escaped; nothing else is
  // encoded — a percent-escaped cloud-config would no longer be the document the caller
  // wrote. A whole token on its own is the value as data, exactly as the caller supplied it.
  const escaped = renderToken(raw, item, values, regionRendered, (value) =>
    value.replaceAll('"', '\\"'),
  );
  if (escaped !== null) return escaped;
  const whole = /^\{([a-z]+)\}$/.exec(raw);
  if (!whole) return null;
  const name = whole[1]!;
  return name === 'region' ? regionRendered : name === 'item' ? item : (values[name] ?? null);
}

/**
 * Fill one template for a lease step. A typed whole token (`{tags:json}`) is the lease's
 * own data in a JSON body: it is serialized as the JSON value that field holds, so a tag
 * list stays an array instead of being flattened into its string. Every other token keeps
 * the caller's `encode`; an untyped token no lease value names is refused (null).
 */
function fillToken(
  template: string,
  item: string,
  values: Record<string, string>,
  regionRendered: string | null,
  encode: (value: string) => string,
): string | null {
  const typed = /^\{([a-z]+):(json|pairs|object|base64)\}$/.exec(template);
  if (!typed) return renderToken(template, item, values, regionRendered, encode);
  const name = typed[1]!;
  const value = name === 'region' ? regionRendered : name === 'item' ? item : values[name];
  if (value === undefined || value === null) return null;
  // A tag list keeps the native spelling its owner wrote: `json` copies the caller's own
  // JSON text (`["a:b"]`), while `pairs` is the one space-separated string a create that
  // takes a single tag field sends.
  if (typed[2] === 'pairs') return value.trim().replaceAll(/\s+/g, ' ');
  // A lease value is a string (an id, a marker, a cloud-config); only a declared JSON
  // value can be copied as data, and every other encoding has no lease source.
  if (typed[2] !== 'json') return null;
  try {
    return JSON.stringify(JSON.parse(value));
  } catch {
    return null;
  }
}

/**
 * Fill the placeholders of one template by scanning it. `encode` formats a plain value (a
 * path segment is percent-encoded; a raw text body is written as it is). Returns null when
 * a plain token names something the lease cannot fill, so a caller always fails closed.
 */
function renderToken(
  raw: string,
  item: string,
  values: Record<string, string>,
  regionRendered: string | null,
  encode: (value: string) => string,
): string | null {
  let out = '';
  let index = 0;
  for (;;) {
    const open = raw.indexOf('{', index);
    if (open === -1) return out + raw.slice(index);
    // The closing brace belongs to the brace nearest in front of it, so a `{` the caller
    // wrote literally never swallows the next token.
    const close = raw.indexOf('}', open);
    if (close === -1) return out + raw.slice(index);
    if (raw.lastIndexOf('{', close) !== open) {
      out += raw.slice(index, open + 1);
      index = open + 1;
      continue;
    }
    out += raw.slice(index, open);
    let colon = -1;
    for (let at = open + 1; at < close; at += 1) {
      if (raw[at] === ':') {
        colon = at;
        break;
      }
    }
    const key = decodeToken(raw, open + 1, colon === -1 ? close : colon);
    const type = colon === -1 ? '' : decodeToken(raw, colon + 1, close);
    // A typed form names the caller's own data (its cloud-init), not a lease field.
    if (type !== '' || !keyPattern.test(key)) {
      out += raw.slice(open, close + 1);
      index = close + 1;
      continue;
    }
    if (key === 'region' && regionRendered === null) return null;
    const value: string | undefined =
      key === 'region' ? regionRendered! : key === 'item' ? item : values[key];
    // A plain token the lease cannot fill refuses the whole step.
    if (value === undefined) return null;
    // A value inside a JSON string literal is inserted as that string's escaped fragment.
    out += raw[open - 1] === '"' ? encode(value).replaceAll('"', '\\"') : encode(value);
    index = close + 1;
  }
}

/** The tag list of a created row, as `{tags:json}` copies it into a step body. */
function stepTags(marker: unknown): string[] {
  if (Array.isArray(marker))
    return marker.every((tag) => typeof tag === 'string') ? (marker as string[]) : [];
  if (marker !== null && typeof marker === 'object')
    return Object.entries(marker as Record<string, unknown>)
      .filter(([, value]) => typeof value === 'string' || typeof value === 'number')
      .map(([key, value]) => `${key}:${String(value)}`);
  return [];
}

/**
 * One row of the collection a post-create step loops over, read from the create answer by
 * the step's own `forEachFromCreate` (a bare row for a step that loops over nothing).
 */
function createCollectionRow(
  created: Json,
  config: NonNullable<PolicyPack['lease']['postCreate']>[number],
  item: string,
): Json | null {
  if (!config.forEachFromCreate) return created;
  const { pointer: source, sourceKind, idPointer } = config.forEachFromCreate;
  const found = pointer(created, source);
  if (found === null || typeof found !== 'object') return null;
  const rows: unknown[] = Array.isArray(found)
    ? found
    : sourceKind === 'object-values'
      ? Object.values(found as Record<string, unknown>)
      : [];
  const row = rows.find((candidate) => String(pointer(candidate, idPointer)) === item);
  return record(row);
}

/**
 * A step body that copies a created row back into the provider's own document shape with
 * only its tag list replaced, for an API whose update takes the whole resource. The form is
 * `{ tagCreateVolume: ['tags'] }`: the row the step loops over, plus the members the lease
 * itself owns (`tags` here), and nothing invented. Null when the row is missing.
 */
function isTagCreateVolume(
  template: unknown,
): template is { tagCreateVolume: readonly string[] } {
  if (template === null || typeof template !== 'object' || Array.isArray(template)) return false;
  const keys = Object.keys(template);
  return keys.length === 1 && keys[0] === 'tagCreateVolume';
}

function tagCreateVolumeBody(
  template: { tagCreateVolume: readonly string[] },
  row: Json | null,
  values: Record<string, string>,
): Json | null {
  const owned = template.tagCreateVolume;
  for (const key of owned) {
    if (key !== 'tags') return null;
    const tags = values[key];
    if (tags === undefined) return null;
    try {
      const list = JSON.parse(tags) as unknown;
      if (!Array.isArray(list)) return null;
    } catch {
      return null;
    }
  }
  if (!row) return null;
  // Only the members the step owns travel back: a taken row's read-only members are not an
  // update any provider accepts (live Scaleway 2026-12-20 answers `invalid_arguments` for
  // `boot`, `server`, `creation_date`, …), so the row decides whether the step is possible,
  // never what it sends.
  const body: Json = {};
  for (const key of owned) body[key] = JSON.parse(values[key]!) as unknown;
  return body;
}

/**
 * The ids one post-create step loops over, read from the create answer itself: an array
 * of rows (each naming its id at `idPointer`) or a keyed object whose values are rows.
 * Null when the source is neither.
 */
function createCollectionItems(
  pack: PolicyPack,
  created: Json,
  config: NonNullable<NonNullable<PolicyPack['lease']['postCreate']>[number]['forEachFromCreate']>,
): string[] | null {
  const source = pointer(created, config.pointer);
  const identifiers = new RegExp(`^(?:${pack.lease.serverIdPattern})$`);
  let rows: unknown[];
  if (config.sourceKind === 'object-values') {
    if (source === null || typeof source !== 'object' || Array.isArray(source)) return null;
    const prefix = config.skipKeyPrefix ?? '';
    rows = Object.entries(source as Record<string, unknown>)
      .filter(([key]) => prefix === '' || !key.startsWith(prefix))
      .map(([, row]) => row);
  } else if (Array.isArray(source)) rows = source;
  else return null;
  const items: string[] = [];
  for (const row of rows) {
    const value = pointer(row, config.idPointer);
    const item =
      typeof value === 'string' || typeof value === 'number' ? String(value) : null;
    if (item === null || !identifiers.test(item)) return null;
    items.push(item);
  }
  return items;
}

/** How many steps the pack runs on a created server before the lease is finished. */
function postCreateSteps(pack: PolicyPack) {
  return pack.lease.postCreate?.length ?? 0;
}

function json(body: object, status = 200) {
  return Response.json(body, { status, headers: { 'cache-control': 'no-store' } });
}

/**
 * The stored `kind:id` items of a lease, as a JSON array. A row a relay before 2.5.0 wrote
 * has no value at all, and a torn value reads as nothing: the lease still answers, and a
 * teardown simply has less to go on than the same row written by this version.
 */
function storedItems(value: string | null | undefined) {
  if (typeof value !== 'string' || value === '') return [];
  try {
    const parsed: unknown = JSON.parse(value);
    return Array.isArray(parsed)
      ? parsed.filter((entry): entry is string => typeof entry === 'string' && entry.length > 0)
      : [];
  } catch {
    return [];
  }
}

/** The shape of every placement id this ledger accepts (a project, a network). */
const placementId = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

/**
 * The one row a placement read names as the account's default: exactly one row matching the
 * pack's own field and value, or — for a list the pack names no match field on, an account
 * that holds exactly one such row — that one row. Never a guess between several.
 */
function exactDefault(
  rows: unknown,
  matchField?: string,
  matchEquals?: string | number | boolean,
): unknown {
  if (!Array.isArray(rows)) return undefined;
  const matching =
    matchField === undefined || matchEquals === undefined
      ? rows
      : rows.filter((row) => pointer(row, matchField) === matchEquals);
  return matching.length === 1 ? matching[0] : undefined;
}

function leaseJson(provider: string, row: LeaseRow, now: number) {
  const {
    reserve,
    createRejected,
    pruneAt,
    dueAt,
    lastErrorAt,
    packRepairedAt,
    attempts,
    publicAddress,
    // The replay key is the relay's own bookkeeping: it is never part of the lease's shape.
    lastExtendRequestId: _lastExtendRequestId,
    // The teardown's own bookkeeping: proof and progress, never part of the lease's shape.
    serverProven: _serverProven,
    teardownOwned: _teardownOwned,
    teardownRetained,
    ...lease
  } = row;
  return {
    ...lease,
    // What a finished teardown deliberately left in place, by `kind:id`: the final state
    // names what stayed, so a customer reading a deleted lease knows what is still theirs.
    retained: storedItems(teardownRetained),
    provider: row.provider ?? provider,
    reserve: JSON.parse(reserve) as Reserve,
    // The column is TEXT; the wire shape is the parsed receipt, never the raw string.
    attempts: attempts === null ? [] : (JSON.parse(attempts) as PlacementAttempt[]),
    overdue: pruneAt === null && now > row.expiresAt + overdueMs,
  };
}

function readReserve(input: unknown): Reserve | null {
  const value = record(input);
  if (!value || value.currency !== 'USD') return null;
  const { hourlyMicros, reservedMicros, maxMicros } = value;
  if (![hourlyMicros, reservedMicros, maxMicros].every((n) => Number.isSafeInteger(n) && n >= 0))
    return null;
  return { currency: 'USD', hourlyMicros, reservedMicros, maxMicros };
}

export function hasLeaseMarker(pack: PolicyPack, server: Json, leaseId?: string) {
  if (pack.lease.marker === 'name') {
    // A single string field (the name, or a dedicated label field some providers have)
    // carries the lease identity: a lease owns the one row whose safe name matches it
    // (`mcbp-lease-<id>` or `mcbp-<ownerDigest12>-<leaseId>`).
    const value = pointer(server, pack.rules.markerPath);
    if (typeof value !== 'string') return false;
    return matchesLeaseName(value, leaseId);
  }
  if (pack.lease.marker !== 'tags') {
    const labels = markerLabels(pack, server);
    if (!labels) return leaseId === undefined;
    return leaseId === undefined
      ? Object.hasOwn(labels, leaseLabel)
      : labels[leaseLabel] === leaseId;
  }
  const tags = tagList(pack, server);
  if (tags === null) return false;
  const leaseTags = tags.filter(
    (tag) => typeof tag === 'string' && tag.startsWith(leaseLabel + ':'),
  );
  return leaseId === undefined
    ? leaseTags.length > 0
    : leaseTags.length === 1 && leaseTags[0] === leaseLabel + ':' + leaseId;
}

/**
 * The lease marker value a server row carries, or null when the row is not lease-marked.
 * The local emergency reap uses this to find relay-created servers from the provider list;
 * duplicate markers yield null so an ambiguous row is never deleted.
 */
export function leaseMarkerValue(pack: PolicyPack, server: Json): string | null {
  if (pack.lease.marker === 'name') {
    // The server name carries the lease identity (`mcbp-lease-<id>` or
    // `mcbp-<ownerDigest12>-<leaseId>`), so an unrecorded name-marker server is still
    // discovered and reported by the sweep.
    const value = pointer(server, pack.rules.markerPath);
    if (typeof value !== 'string') return null;
    const id = extractLeaseIdFromName(value);
    return id !== null && leaseIdPattern.test(id) ? id : null;
  }
  if (pack.lease.marker !== 'tags') {
    const labels = markerLabels(pack, server);
    const value = labels?.[leaseLabel];
    return typeof value === 'string' ? value : null;
  }
  const tags = tagList(pack, server);
  if (tags === null) return null;
  const values = tags
    .filter((tag): tag is string => typeof tag === 'string' && tag.startsWith(leaseLabel + ':'))
    .map((tag) => tag.slice(leaseLabel.length + 1));
  return values.length === 1 ? values[0]! : null;
}

/** What following an asynchronous create settled: a server, a refusal, or neither yet. */
type Followed = Awaited<ReturnType<LeaseLedger['followCreate']>>;

/**
 * A settled operation that named no class the pack declares still proves the create did not
 * become a server: it is ready with no row, and the caller keeps the id in the ledger only
 * to prove absence - never a receipt. When no class matched, the refusal is `null` and the
 * caller keeps the lease `creating` (`create_outcome_unknown`) for the reaper.
 */
function refusedFollowUp(id: string | null, refusal: ClassifiedRefusal | null): Followed {
  return { id, server: null, ready: true, pending: false, refusal };
}

function stringOrNull(value: unknown) {
  return typeof value === 'string' ? value : typeof value === 'number' ? String(value) : null;
}

/**
 * The class a SETTLED create operation states, or null when the pack declares none or this
 * answer states none. A provider that answers a create with an operation reports the refusal
 * on the operation, not in the answer's status, so the operation's own machine code meets the
 * pack's `lease.operationErrors` rows. The operation has settled, so the code alone decides;
 * a synchronous answer is a different question (a synchronous `5xx` may still have created
 * something). An error without a declared code keeps the lease `creating` for the reaper.
 */
export function classifyOperationRefusal(
  pack: PolicyPack,
  operation: unknown,
): ClassifiedRefusal | null {
  const config = pack.lease.createFollowUp;
  if (config?.operationErrorPointer === undefined || config.operationErrorCodePointer === undefined)
    return null;
  if (record(pointer(operation, config.operationErrorPointer)) === null) return null;
  const code = pointer(operation, config.operationErrorCodePointer);
  if (typeof code !== 'string') return null;
  return pack.lease.operationErrors?.find((row) => row.values.includes(code))?.as ?? null;
}

class ProviderError extends Error {
  constructor(readonly code: string) {
    super(code);
  }
}

function providerError(status: number) {
  return new ProviderError(
    status === 401 || status === 403 ? 'provider_unauthorized' : 'provider_unavailable',
  );
}

export class LeaseLedger {
  constructor(
    private readonly storage: RelayStorage,
    private readonly env: LeaseEnv,
    private readonly provider: string,
    private readonly packs: LeasePacks,
    private readonly upstream: Upstream,
    private readonly signReceipt: SignReceipt,
    /** This relay's own identity, stamped on every lease create it sends. */
    private readonly relayIdentity: () => Promise<string>,
    private readonly clock: Clock = systemClock,
  ) {
    for (const statement of leaseSchema) this.sql.exec(statement);
    for (const statement of leaseMigrations) {
      try {
        this.sql.exec(statement);
      } catch {
        // The column already exists on a database migrated by an earlier boot.
      }
    }
  }

  private get sql() {
    return this.storage.sql;
  }

  private get(id: string) {
    return this.sql.exec<LeaseRow>('SELECT * FROM leases WHERE leaseId = ?', id).toArray()[0];
  }

  /** Whether the ledger already holds this lease id, and optionally this exact request. */
  exists(id: string, requestId?: string) {
    const row = this.sql
      .exec<{ leaseId: string; requestId: string }>(
        'SELECT leaseId, requestId FROM leases WHERE leaseId = ? LIMIT 1',
        id,
      )
      .toArray()[0];
    return !!row && (requestId === undefined || row.requestId === requestId);
  }

  /**
   * Every lease-path pack read goes through the lease's own snapshot. A hash that no
   * longer resolves fails closed: using the live pack could delete with a different
   * recipe, and the live pack is exactly what may have changed.
   */
  private packFor(row: LeaseRow): PolicyPack {
    const hash = this.packs.store.hashFor(row.leaseId);
    if (hash !== null) {
      const stored = this.packs.store.stored(hash);
      if (stored) return stored;
      throw new ProviderError('relay_pack_missing');
    }
    const current = this.packs.current();
    if (current && (!row.provider || row.provider === current.pack.id)) return current.pack;
    throw new ProviderError('relay_pack_missing');
  }

  private currentPack(): { pack: PolicyPack; hash: string } {
    const current = this.packs.current();
    if (!current) throw new ProviderError('relay_pack_invalid');
    return current;
  }

  holds(id: string) {
    return !!this.sql
      .exec('SELECT 1 FROM leases WHERE pruneAt IS NULL AND serverId = ? LIMIT 1', id)
      .toArray().length;
  }

  activeIdForServer(id: string) {
    return this.sql
      .exec<
        Pick<LeaseRow, 'leaseId'>
      >("SELECT leaseId FROM leases WHERE state = 'active' AND serverId = ? LIMIT 1", id)
      .toArray()[0]?.leaseId;
  }

  detail(id: string) {
    const row = this.get(id);
    return row ? json({ lease: leaseJson(this.provider, row, this.clock.now()) }) : reject(404, 'lease_not_found');
  }

  list(params: URLSearchParams) {
    const state = params.get('state');
    const cursor = params.get('cursor');
    const rawLimit = params.get('limit') ?? '100';
    const limit = Number(rawLimit);
    if (
      [...params.keys()].some(
        (key) => !['state', 'cursor', 'limit'].includes(key) || params.getAll(key).length !== 1,
      ) ||
      (state !== null && !states.some((value) => value === state)) ||
      (cursor !== null && !leaseIdPattern.test(cursor)) ||
      !/^[1-9][0-9]{0,2}$/.test(rawLimit) ||
      limit > 100
    )
      return reject(400, 'invalid_query');

    const rows = state
      ? this.sql
          .exec<LeaseRow>(
            'SELECT * FROM leases WHERE leaseId > ? AND state = ? ORDER BY leaseId LIMIT ?',
            cursor ?? '',
            state,
            limit + 1,
          )
          .toArray()
      : this.sql
          .exec<LeaseRow>(
            'SELECT * FROM leases WHERE leaseId > ? ORDER BY leaseId LIMIT ?',
            cursor ?? '',
            limit + 1,
          )
          .toArray();
    const now = this.clock.now();
    return json({
      leases: rows.slice(0, limit).map((row) => leaseJson(this.provider, row, now)),
      nextCursor: rows.length > limit ? rows[limit - 1]!.leaseId : null,
    });
  }

  async health() {
    const now = this.clock.now();
    const { creating, active, deleting, needsAttention, overdue, oldestOverdueAt } = this.sql
      .exec(
        `SELECT COUNT(CASE WHEN state = 'creating' THEN 1 END) AS creating,
        COUNT(CASE WHEN state = 'active' THEN 1 END) AS active,
        COUNT(CASE WHEN state = 'deleting' THEN 1 END) AS deleting,
        COUNT(CASE WHEN state = 'needs_attention' THEN 1 END) AS needsAttention,
        COUNT(CASE WHEN state IN ('creating', 'active', 'deleting')
          AND expiresAt + ? < ? THEN 1 END) AS overdue,
        MIN(CASE WHEN state IN ('creating', 'active', 'deleting')
          AND expiresAt + ? < ? THEN expiresAt + ? END) AS oldestOverdueAt
        FROM leases WHERE state IN ('creating', 'active', 'deleting', 'needs_attention')`,
        overdueMs,
        now,
        overdueMs,
        now,
        overdueMs,
      )
      .one();
    const [alarmAt, health] = await Promise.all([
      this.storage.getAlarm(),
      this.storage.get<ReaperHealth>('lease-reaper'),
    ]);
    // The Node runtime reports whether its monotonic lease clock is behind the wall
    // clock; the Worker has no guarded clock and omits the field.
    const clock = this.clock.status?.();
    const loaded = this.packs.current();
    return json({
      protocol: version,
      ...(loaded
        ? { packId: loaded.pack.id, packVersion: loaded.pack.version, packHash: loaded.hash }
        : {}),
      leaseMaxTtlSeconds: leaseTtlBounds(this.env).max,
      ...(clock ? { clock } : {}),
      alarmAt,
      creating,
      active,
      deleting,
      needsAttention,
      overdue,
      oldestOverdueAt,
      lastReaperRunAt: health?.lastReaperRunAt ?? null,
      lastReaperError: health?.lastReaperError ?? null,
    });
  }

  async create(
    body: Json,
    prepare: (
      create: Json,
      leaseId: string,
      /** The catalog row `planRowFor` read for this exact placement, or null. */
      planRow: Record<string, unknown> | null,
      /** The relay's own placement values a create may have to pin (see `resolved`). */
      resolved: Record<string, string | null | undefined>,
    ) => Promise<PreparedLease | Response | null>,
    /**
     * The catalog row a placement's native plan id resolves to, for a pack that names the
     * plan by an id its catalog does not publish (`planValueIdField`). Null for every other
     * pack. Failure to read it is a refusal, never a create with an unverified plan.
     */
    planRowFor: (
      placement: Json,
    ) => Promise<Record<string, unknown> | null | false>,
    reclaimSlots: (limits: Guardrails) => Promise<void>,
    /**
     * The relay's admission gate for a brand-new lease (the daily row-write breaker). It
     * runs after the idempotent replay of an already-admitted lease, so a retry of an
     * accepted create is never refused when the day's budget later trips.
     */
    admitNew?: () => Promise<Response | null>,
  ) {
    const { leaseId, requestId, keyLineage, ttlSeconds } = body;
    // The placement the control plane determined from this account before it composed the
    // create: the project a lease is scoped to and the region's default network. A create
    // that pins either field must carry exactly these, so they are read as opaque strings
    // (bounded like every other identifier this ledger accepts) and passed to admission.
    const placementValue = (value: unknown) =>
      typeof value === 'string' && value.length > 0 && value.length <= 128 ? value : undefined;
    const resolved: Record<string, string | null | undefined> = {
      'lease.project': placementValue(body.project),
      'lease.network': placementValue(body.defaultNetworkId),
      // A lease states the placement default it already read; the relay does not repeat
      // that provider read, so a pack that pins it names the lease units.
      'account.project': placementValue(body.project),
      'account.network': placementValue(body.defaultNetworkId),
    };
    if (
      typeof leaseId !== 'string' ||
      !leaseIdPattern.test(leaseId) ||
      typeof requestId !== 'string' ||
      !requestIdPattern.test(requestId)
    )
      return reject(400, 'invalid_body');

    const existing = this.get(leaseId);
    if (existing) {
      if (existing.requestId !== requestId) return reject(409, 'lease_conflict');
      // A refusal is durable: replaying the same create must report the same refusal and
      // the same attempt receipt, not a lease record read as an in-flight create.
      if (existing.createRejected && isClassifiedRefusal(existing.lastError))
        return Response.json(
          {
            error: existing.lastError,
            attempts: existing.attempts === null ? [] : (JSON.parse(existing.attempts) as unknown),
          },
          {
            status: 422,
            headers: { [header.error]: existing.lastError, 'cache-control': 'no-store' },
          },
        );
      return json({ lease: leaseJson(this.provider, existing, this.clock.now()) });
    }

    const blockedByBudget = await admitNew?.();
    if (blockedByBudget) return blockedByBudget;

    const reserve = readReserve(body.reserve);
    if (!reserve || typeof keyLineage !== 'string' || !keyLineage.length || keyLineage.length > 64)
      return reject(400, 'invalid_body');
    // The ceiling is the operator's own local bound, compared against the quote inside
    // the signed lease body. It never trusts an unsigned number and never needs provider
    // pricing: an operator who does not set MAX_HOURLY_MICRO_USD keeps no ceiling.
    const ceiling = priceCeiling(this.env);
    if (ceiling !== undefined && reserve.hourlyMicros > ceiling)
      return reject(403, 'hourly_price_ceiling');
    const min = leaseTtlBounds(this.env).min;
    const max = leaseTtlBounds(this.env).configuredMax;
    if (
      ![min, max, ttlSeconds].every((n) => Number.isSafeInteger(n) && n > 0) ||
      max > maxLeaseTtlSeconds ||
      ttlSeconds < min ||
      ttlSeconds > max
    )
      return reject(403, 'lease_ttl');

    // Overflow v1: one lease may carry up to three ordered placements the customer
    // approved. `create` stays the single-placement form; `candidates` replaces it with
    // the complete ordered list, and every entry is validated before any provider call.
    const rawCandidates = body.candidates === undefined ? null : body.candidates;
    // The relay owns this bound: a request body is caller-controlled, so the list length
    // is enforced here rather than trusted from the control plane.
    if (
      rawCandidates !== null &&
      (!Array.isArray(rawCandidates) ||
        rawCandidates.length === 0 ||
        rawCandidates.length > MAX_PLACEMENTS)
    )
      return reject(400, 'invalid_body');
    const candidates: Json[] =
      rawCandidates === null
        ? []
        : (rawCandidates as unknown[])
            .map((entry) => record(entry))
            .filter((entry): entry is Json => entry !== null);
    if (rawCandidates !== null && (candidates.length !== rawCandidates.length || !candidates.length))
      return reject(400, 'invalid_body');
    const create = candidates[0] ?? record(body.create);
    const name = 'mcbp-lease-' + leaseId.slice(1);
    const { pack, hash: packHash } = this.currentPack();
    const placements = candidates.length ? candidates : create ? [create] : [];
    // Cloud-init is the caller's own text, carried at the native create field the pack
    // declares; a step template can copy it verbatim or encode it.
    const cloudInit = pack.rules.createCloudInit;
    const userData = cloudInit === undefined
      ? ''
      : (placements
          .map((placement) => pointer(placement, cloudInit))
          .find((value): value is string => typeof value === 'string') ?? '');
    // Every placement's catalog row (a pack that resolves its plan through a catalog read)
    // is read once, before any provider work; a placement the catalog cannot resolve
    // refuses the whole request: the plan an operator allowed is the one that is placed.
    // The read happens before a slot, an attempt or a provider create exists, so a refusal
    // leaves nothing behind.
    const planRows = new Map<Json, Record<string, unknown> | null>();
    if (pack.rules.planValueIdField !== undefined) {
      for (const placement of placements) {
        // A read that throws (an unreadable catalog) is a refusal, never an unverified create.
        const read = await planRowFor(placement).catch(() => false as const);
        if (read === false) return reject(403, 'plan_unavailable');
        planRows.set(placement, read);
      }
    }
    // Two placements are the same placement when they name the same plan, as the plan
    // itself: a pack whose wire carries a composed plan path compares the bare plan, and
    // one whose wire carries a native id compares the public plan its catalog row spells.
    const placementPlan = (placement: Json) => {
      const plan = stringOrNull(pointer(placement, pack.lease.planField));
      if (plan === null) return null;
      const resolved =
        pack.rules.planValueIdField === undefined
          ? undefined
          : publicPlan(pack.rules, placement, planRows.get(placement) ?? null);
      return planForAllowList(pack.rules, plan, resolved);
    };
    const placementKey = (placement: Json) =>
      [
        placementPlan(placement) ?? '',
        // A pack with a nullable region field has one fixed region per endpoint.
        (pack.rules.regionField === null
          ? 'fixed'
          : (stringOrNull(pointer(placement, pack.rules.regionField)) ?? '')),
        stringOrNull(pointer(placement, pack.rules.imageField)) ?? '',
      ].join('\u0000');
    if (new Set(placements.map(placementKey)).size !== placements.length)
      return reject(400, 'invalid_body');
    if (
      !create ||
      placements.some(
        (placement) =>
          createName(pack, placement) !== name ||
          !hasLeaseMarker(pack, placement, leaseId) ||
          // Some marker search endpoints cannot discover certain plans.
          (pack.lease.excludedPlanPrefix !== null &&
            String(pointer(placement, pack.lease.planField)).startsWith(
              pack.lease.excludedPlanPrefix!,
            )),
      )
    )
      return reject(403, 'create_guardrails');
    // A placement the pack PINS is never taken from the lease: the relay reads the account's
    // own object with its own credential (the project it is scoped to, the region's default
    // network), before any slot, attempt or provider write exists. A read that fails, names
    // no exact row, or disagrees with the value the lease states refuses the whole request:
    // a lease naming another project or network never reaches the provider.
    const relayPlacement = await this.readPlacement(pack, placements, body);
    if (relayPlacement === false) return reject(403, 'placement_unverified');
    Object.assign(resolved, relayPlacement);
    // Bind the provider row to this exact relay before it exists. Several relays can share
    // one provider account, so the lease marker alone must never authorize the emergency
    // sweep; a customer-supplied identity of another value fails the create closed. Every
    // approved placement is stamped: a fallback candidate that the provider actually
    // created must carry this relay's ownership marker too.
    const relayId = await this.relayIdentity();
    if (placements.some((placement) => !stampRelayMarker(pack, placement, relayId)))
      return reject(403, 'create_guardrails');
    // Every approved placement is prepared before any provider call, so a guardrail
    // failure anywhere in the list refuses the whole lease with nothing created. Each
    // placement carries the same device set, so the device create units are counted once.
    let limits: Guardrails | null = null;
    let creates = 0;
    for (const placement of placements) {
      // The placement's catalog row was read once above (before the slot, the attempt and any
      // provider create); `prepare` admits that same row, never a second read of it.
      // The placement the relay read reaches the create's admission as its own facts, so a
      // project or network is never the caller's body; a pack that pins nothing passes none.
      const prepared = await prepare(placement, leaseId, planRows.get(placement) ?? null, {
        ...resolved,
        ...relayPlacement,
      });
      if (!prepared) return reject(403, 'create_guardrails');
      // A cap on a create device is a refusal of its own; return it unchanged.
      if (prepared instanceof Response) return prepared;
      limits = prepared.limits;
      creates = prepared.creates;
    }
    if (!limits) return reject(403, 'create_guardrails');
    await reclaimSlots(limits);
    const now = this.clock.now();
    // `creates` counts the created devices only, so the up-front check also reserves the
    // first placement attempt's server unit: a window with no room for one more attempt
    // refuses the lease here instead of inserting a row it could never place. An overflow
    // that had room for attempt #1 and ran out before attempt #2 still stops in the loop.
    if (createsInWindow(this.storage, now) + creates + 1 > limits.createsPerHour)
      return reject(403, 'creates_per_hour');
    if (
      this.sql.exec('SELECT 1 FROM servers WHERE name = ?', name).toArray().length ||
      serverSlots(this.storage, true) >= limits.maxLeased
    )
      return reject(403, 'server_limit');

    try {
      await this.storage.transaction(async () => {
        this.sql.exec('INSERT INTO servers (name, leased) VALUES (?, 1)', name);
        this.sql.exec(
          `INSERT INTO leases (leaseId, requestId, keyLineage, serverName, state, createdAt,
            expiresAt, nextAttemptAt, reserve, provider) VALUES (?, ?, ?, ?, 'creating', ?, ?, ?, ?, ?)`,
          leaseId,
          requestId,
          keyLineage,
          name,
          now,
          now + ttlSeconds * 1000,
          now + recoveryMs,
          JSON.stringify(reserve),
          pack.id,
        );
        // The recipe is committed with the lease and its alarm, before the provider POST.
        this.packs.store.bind(leaseId, packHash);
        await this.schedule();
      });
    } catch {
      return reject(503, 'lease_alarm_unavailable');
    }
    // Every created device spends one rolling create unit here, and the server spends one
    // more; each placement attempt records its own server unit when it is sent, so a
    // fallback is never free and the server's first unit is not counted a second time.
    for (let unit = 0; unit < creates; unit += 1) recordCreate(this.storage, now);

    let native: Json | null = null;
    let rejection = 0;
    let classifiedRejection: string | null = null;
    let ambiguous = false;
    let unreadable = false;
    let rateLimited = false;
    let candidateIndex = 0;
    const attempts: PlacementAttempt[] = [];
    // The attempt that decided the last placement, carried to the conclusion below.
    let lastAttempt: PlacementAttempt | null = null;
    const root = pack.lease.createRoot;
    for (const [index, placement] of placements.entries()) {
      const attempt: PlacementAttempt = {
        index,
        // The ledger records the plan the operator knows (the bare plan), never the
        // composed wire value a pack's prefix produces.
        plan: placementPlan(placement),
        region:
          pack.rules.regionField === null
            ? null
            : stringOrNull(pointer(placement, pack.rules.regionField)),
        outcome: null,
        // Stamped when the provider answers (or when the call gives up), never before.
        at: 0,
      };
      // Each attempt spends one create from the operator's hourly budget, whatever it
      // answers: a fallback must never be a way around the rate cap.
      const attemptAt = this.clock.now();
      if (createsInWindow(this.storage, attemptAt) >= limits.createsPerHour) {
        // Nothing is sent for this placement. When every placement so far was a definitive
        // refusal the outcome is still definitive: the provider created nothing, so the
        // caller settles the lease instead of waiting for a reaper that will find nothing.
        attempt.at = attemptAt;
        attempts.push(attempt);
        lastAttempt = attempt;
        rateLimited = true;
        break;
      }
      recordCreate(this.storage, attemptAt);
      let response: Response;
      try {
        response = await this.upstream(
          createPath(pack),
          'POST',
          root === null ? placement : (envelope(root, placement) as Json),
          pack,
        );
      } catch {
        // The provider may have created the server before the response was lost. The
        // attempt owns the outcome and the index: reporting the first placement here
        // would point the reaper and the receipt at a server that cannot exist.
        attempt.outcome = null;
        attempt.at = this.clock.now();
        candidateIndex = index;
        attempts.push(attempt);
        lastAttempt = attempt;
        ambiguous = true;
        break;
      }
      if (response.ok) {
        native = record(await response.json());
        attempt.at = this.clock.now();
        candidateIndex = index;
        // A provider that answers an operation settles the create there, so a refusal it
        // states is this attempt's outcome, exactly as a synchronous `4xx` is: nothing was
        // created, and the next approved placement runs (spending its own create unit)
        // instead of the relay reading back a server the operation proves never existed.
        // A follow-up that throws leaves the id it recorded in the ledger and keeps the
        // lease `creating`, so the reaper owns the server instead of a receipt that never
        // settled; the refusal a settled operation states is read here, not by the receipt.
        // A create that already answered a complete receipt (a pack with no follow-up) is
        // final here; otherwise the provider's acknowledgement is followed to its server.
        const own = native === null ? null : record(pointer(native, pack.receipt.root));
        const follows =
          native !== null &&
          (pack.lease.createFollowUp !== undefined ||
            pack.lease.pollCreateTask !== undefined ||
            own === null ||
            !completeReceipt(pack, own, name, leaseId, limits));
        const followed = follows
          ? await this.followCreate(pack, leaseId, name, native!, attempt.region)
          : null;
        if (followed !== null && followed.refusal !== null) {
          rejection = 1;
          classifiedRejection = followed.refusal;
          // The operation answered, so its body was readable: unlike an unreadable
          // synchronous refusal, this one can still be certified absent.
          unreadable = false;
          native = null;
          // The name was recorded before the operation settled, so the id is given back:
          // a refused create owns no server. The absence proof still reads the zone and
          // the exact name, so a server that does exist is never certified absent.
          this.releaseServer(leaseId, name);
          attempt.outcome =
            followed.refusal === 'provider_capacity'
              ? 'capacity'
              : followed.refusal === 'provider_quota'
                ? 'quota'
                : 'rejected';
          attempts.push(attempt);
          lastAttempt = attempt;
          // The ledger names this attempt: it reached the provider and it decided.
          candidateIndex = index;
          if (index + 1 < placements.length) {
            // Another placement may take the create instead; its index (or the one of a
            // placement that refused it too) replaces this one.
            continue;
          }
          return this.finishCreated(pack, leaseId, name, limits, userData, {
            native,
            attempt,
            followed,
            attempts,
            unsettled: false,
            candidateIndex: index,
          }, { rejection, classifiedRejection, ambiguous, unreadable, rateLimited });
        }
        attempt.outcome = 'created';
        attempts.push(attempt);
        lastAttempt = attempt;
        candidateIndex = index;
        return this.finishCreated(pack, leaseId, name, limits, userData, {
          native,
          attempt,
          followed,
          attempts,
          unsettled: followed !== null && followed.refusal === null && followed.ready,
          candidateIndex: index,
        }, { rejection, classifiedRejection, ambiguous, unreadable, rateLimited });
      }
      // Read the native error before cancelling the body so the pack can classify
      // capacity/quota without a provider literal in this interpreter.
      const definitive = definitiveRejections.includes(response.status);
      const failure = definitive ? await response.clone().json<Json>().catch(() => null) : null;
      await response.body?.cancel();
      if (definitive && record(failure) === null) unreadable = true;
      if (!definitive) {
        // Timeouts, 5xx and anything unanswered may have created a server: stop here and
        // let the reaper prove absence or adopt the object.
        attempt.at = this.clock.now();
        candidateIndex = index;
        attempts.push(attempt);
        lastAttempt = attempt;
        ambiguous = true;
        break;
      }
      const classified = classifiedCreateFailure(pack, response.status, failure);
      rejection = response.status;
      classifiedRejection = classified;
      attempt.outcome =
        classified === 'provider_capacity'
          ? 'capacity'
          : classified === 'provider_quota'
            ? 'quota'
            : 'rejected';
      attempt.at = this.clock.now();
      attempts.push(attempt);
      lastAttempt = attempt;
      // Only a definitive refusal permits the next approved placement: the provider
      // created nothing. Any other answer stops the list.
      if (classified === null) break;
      if (index + 1 < placements.length) continue;
      break;
    }
    // Every placement stopped: a synchronous refusal with no approved placement left, a
    // rate-limited tail, or an unanswered attempt nothing can adopt.
    return this.finishCreated(
      pack,
      leaseId,
      name,
      limits,
      userData,
      { native, attempt: lastAttempt!, followed: null, attempts, unsettled: false, candidateIndex },
      { rejection, classifiedRejection, ambiguous, unreadable, rateLimited },
    );
  }

  /**
   * The part of a create that runs once the provider acknowledged it and its operation, if
   * any, settled without refusing: own the server, run the pack's post-create steps and
   * report the lease. A settled operation refusal never reaches here; it is the attempt's
   * outcome inside the placement loop.
   */
  private async finishCreated(
    pack: PolicyPack,
    leaseId: string,
    name: string,
    limits: Guardrails,
    userData: string,
    // What the loop recorded: the provider's answer, the attempt and every attempt so far.
    created: {
      native: Json | null;
      attempt: PlacementAttempt;
      followed: Followed | null;
      attempts: PlacementAttempt[];
      // A settled operation that named no class keeps its id out of the receipt and the
      // lease `creating`, so the reaper proves the absence.
      unsettled: boolean;
      // The attempt the ledger names: the one a create came from, or the last one sent.
      candidateIndex: number;
    },
    // What the loop recorded before it stopped.
    answered: {
      rejection: number;
      classifiedRejection: string | null;
      ambiguous: boolean;
      unreadable: boolean;
      rateLimited: boolean;
    },
  ): Promise<Response> {
    const { native, attempt, followed, attempts, unsettled } = created;
    const candidateIndex = created.candidateIndex;
    this.sql.exec(
      'UPDATE leases SET candidateIndex = ?, attempts = ? WHERE leaseId = ?',
      candidateIndex,
      JSON.stringify(attempts),
      leaseId,
    );
    let { rejection, classifiedRejection, ambiguous, unreadable, rateLimited } = answered;
    let outcomeUnknown = false;
    // The row the follow-up read back. Without a follow-up, the provider's own answer is the
    // row, read at the pack's receipt root. A follow-up that settled nothing readable names
    // no server, whatever the acknowledgement carried.
    const ownRow = native === null ? null : record(pointer(native, pack.receipt.root));
    const server: Json | null = followed === null ? ownRow : followed.server;
    // So is the id: a settled operation that states no class the pack declares keeps its id
    // only in the ledger, for the reaper's absence proof, never a receipt.
    const id = unsettled ? null : (followed?.id ?? nativeServerId(pack, server));
    if (
      native !== null &&
      id !== null &&
      server !== null &&
      pointer(server, pack.receipt.name) === name &&
      hasLeaseMarker(pack, server, leaseId) &&
      hasLabel(pack, server, limits)
    ) {
      this.retainAddresses(server, pack);
      // `active` is the durable record that the lease is finished. With post-create steps it
      // is written only after the last one, so a crash at any earlier point leaves a
      // `creating` row, which recovery tears down instead of adopting.
      const configures = postCreateSteps(pack) > 0;
      this.setServer(leaseId, name, id, configures ? 'creating' : 'active');
      // The ledger keeps the address this lease was accepted with, so a later detail read
      // reports the same reachable lease even after its server row is pruned.
      const acceptedAt = pointer(server, pack.rules.ipv4Field ?? '');
      if (typeof acceptedAt === 'string' && acceptedAt.length > 0)
        this.sql.exec('UPDATE leases SET publicAddress = ? WHERE leaseId = ?', acceptedAt, leaseId);
      // The server is owned here, so a failed follow-up step leaves it in the ledger for
      // the reaper instead of creating a server nobody can find again.
      const post = await this.postCreate(pack, leaseId, name, id, attempt.region, native, userData);
      if (post === 'unknown') outcomeUnknown = true;
      else if (post === 'done') {
        if (configures) this.setServer(leaseId, name, id, 'active');
      } else {
        // The provider refused to finish a server that exists. The create's own answer named
        // this server (it carries the lease marker and label the create sent), so the lease's
        // receipt proves it ours exactly as a settled create does: the proof stays, and the
        // server is deleted with the lease's own recipe even if it later drops its tag (the
        // lease is `deleted` only once that proves the server gone).
        this.sql.exec(
          'UPDATE leases SET serverProven = 1 WHERE leaseId = ?',
          leaseId,
        );
        this.sql.exec(
          "UPDATE leases SET state = 'deleting', nextAttemptAt = ?, lastError = ?, lastErrorAt = ? WHERE leaseId = ?",
          this.clock.now(),
          post.refused,
          this.clock.now(),
          leaseId,
        );
        await this.schedule().catch(() => undefined);
        return reject(502, 'create_outcome_unknown');
      }
    }
    // The provider acknowledged a create but the server never became readable inside the
    // pack's poll budget. Its id is in the ledger, so the reaper keeps owning it: the next
    // attempt re-reads the exact server, adopts it when it is real, and proves absence when
    // it is not — without one, the lease would sit in `creating` until its TTL.
    if (followed !== null && followed.refusal === null && followed.pending) {
      this.sql.exec(
        "UPDATE leases SET state = 'creating', serverId = ?, nextAttemptAt = ?, lastError = ?, lastErrorAt = ? WHERE leaseId = ?",
        followed.id ?? id,
        this.clock.now() + recoveryMs,
        'create_outcome_unknown',
        this.clock.now(),
        leaseId,
      );
      // The create answer named this server: the lease's own receipt is what proves it,
      // exactly as one that settled did, so a tag it later loses never strands it.
      if (followed.id !== null && followed.id !== undefined)
        this.sql.exec('UPDATE leases SET serverProven = 1 WHERE leaseId = ?', leaseId);
      await this.schedule().catch(() => undefined);
      return reject(502, 'create_outcome_unknown');
    }
    if (outcomeUnknown) {
      this.sql.exec(
        'UPDATE leases SET state = \'creating\', serverId = ?, nextAttemptAt = ?, lastError = ?, lastErrorAt = ? WHERE leaseId = ?',
        id,
        this.clock.now() + recoveryMs,
        'create_outcome_unknown',
        this.clock.now(),
        leaseId,
      );
      // The provider named this server in its own answer (a settled operation or a create
      // row with no follow-up): the lease's receipt is its proof, recorded here with the id.
      if (id !== null) this.sql.exec('UPDATE leases SET serverProven = 1 WHERE leaseId = ?', leaseId);
      await this.schedule().catch(() => undefined);
      return reject(502, 'create_outcome_unknown');
    }
    if (
      native !== null &&
      id !== null &&
      server !== null &&
      pointer(server, pack.receipt.name) === name &&
      hasLeaseMarker(pack, server, leaseId) &&
      hasLabel(pack, server, limits)
    ) {
      // The recovery alarm is already durable if rescheduling it fails.
      await this.schedule().catch(() => undefined);
      // The create receipt is a read of the same provider object, so the console strip
      // applies here too: an enabled console password must not travel to the caller.
      const receipt = consoleAllowed(this.env) ? native : (stripConsoleFields(pack, native) as Json);
      return json(
        { lease: leaseJson(this.provider, this.get(leaseId)!, this.clock.now()), native: receipt },
        201,
      );
    }
    // The provider answered this create and named no server: whatever a refused earlier
    // placement recorded, this answer is not a refusal, and a server may exist.
    if (native !== null) rejection = 0;
    // Every placement the customer approved refused with the same definitive class: the
    // caller learns the reason immediately. Anything else stays `create_outcome_unknown`
    // because a server may exist on an unanswered attempt.
    // A rate-limited tail is definitive: nothing was sent for the untouched placements,
    // and every placement that reached the provider refused, so nothing was created.
    // A placement the provider accepted, even without naming a server, is not a refusal.
    const refused =
      !ambiguous && rejection !== 0 && !attempts.some((attempt) => attempt.outcome === 'created');
    this.sql.exec(
      'UPDATE leases SET createRejected = ?, lastError = ? WHERE leaseId = ?',
      refused ? (unreadable ? refusedUnreadably : refusedReadably) : 0,
      refused
        ? rateLimited
          ? 'provider_rate_limited'
          : (classifiedRejection ?? 'provider_create_rejected')
        : 'create_outcome_unknown',
      leaseId,
    );
    if (refused) await this.concludeRefusal(leaseId);
    if (refused && (classifiedRejection !== null || rateLimited))
      return Response.json(
        { error: rateLimited ? 'provider_rate_limited' : classifiedRejection, attempts },
        {
          status: 422,
          headers: {
            [header.error]: rateLimited ? 'provider_rate_limited' : classifiedRejection!,
            'cache-control': 'no-store',
          },
        },
      );
    return reject(502, 'create_outcome_unknown');
  }

  /**
   * Evidence for a signed absence statement about one exact lease. A recorded server id
   * is checked by an exact read even when the marker search finds nothing, so a server
   * whose marker was removed is never certified absent. A provider error other than a
   * documented 404 is not absence and propagates as `provider_unavailable`.
   */
  async absenceEvidence(
    leaseId: string,
    expectedServerId: string | null,
    region: string | null = null,
  ) {
    // A stored recipe is the one the lease was created with; the live pack may differ.
    const storedHash = this.packs.store.hashFor(leaseId);
    let pack: PolicyPack;
    let hash: string;
    if (storedHash !== null) {
      const stored = this.packs.store.stored(storedHash);
      if (!stored) throw new ProviderError('relay_pack_missing');
      pack = stored;
      hash = storedHash;
    } else {
      const current = this.packs.current();
      if (!current) throw new ProviderError('relay_pack_missing');
      pack = current.pack;
      hash = current.hash;
    }
    // The region is not recorded on a lease that never settled, so a region-scoped
    // marker walk runs once per allowed region before absence is claimed.
    const marked = await this.findByMarker(pack, leaseId, region);
    if (marked)
      return {
        absent: false as const,
        serverId: marked,
        reason: 'lease_marker_present' as const,
        packHash: hash,
      };
    if (expectedServerId) {
      const absence = pack.teardown.absence;
      if (absence.kind === 'absent_from_list') {
        const renderedRegion = regionPlaceholder(region);
        let path = absence.pathTemplate;
        if (path.includes('{region}')) {
          if (renderedRegion === null) throw new ProviderError('provider_unavailable');
          path = path.replaceAll('{region}', renderedRegion);
        }
        const query = absence.query
          ? new URLSearchParams(
              Object.entries(absence.query).map(([k, v]): [string, string] => [
                k,
                renderedRegion !== null ? v.replaceAll('{region}', renderedRegion) : v,
              ]),
            ).toString()
          : '';
        const response = await this.providerRequest(
          query ? `${path}?${query}` : path,
          absence.method ?? 'GET',
          absence.body,
          pack,
          absence.action,
        );
        if (!response.ok) {
          await response.body?.cancel();
          throw new ProviderError('provider_unavailable');
        }
        const body = await response.json().catch(() => null);
        const rows = body && typeof body === 'object' ? pointer(body, absence.collectionPointer) : undefined;
        if (!Array.isArray(rows)) throw new ProviderError('provider_unavailable');
        if (absence.requireNonEmptyList && rows.length === 0)
          throw new ProviderError('provider_unavailable');
        if (rows.some((row) => String(pointer(row, absence.idPointer)) === expectedServerId)) {
          return {
            absent: false as const,
            serverId: expectedServerId,
            reason: 'provider_server_present' as const,
            packHash: hash,
          };
        }
      } else {
        const base = markerScopedServerPath(pack, region);
        if (base === null) throw new ProviderError('provider_unavailable');
        let path = `${base.pathname}/${expectedServerId}${base.search}`;
        let method = 'GET';
        let body: Json | undefined;
        let action: string | undefined;
        if (absence.kind === 'terminated_state' || absence.kind === 'typed_exception') {
          const renderedRegion = regionPlaceholder(region);
          let tpl = absence.pathTemplate.replaceAll('{id}', encodeURIComponent(expectedServerId));
          if (tpl.includes('{region}')) {
            if (renderedRegion === null) throw new ProviderError('provider_unavailable');
            tpl = tpl.replaceAll('{region}', renderedRegion);
          }
          const query = absence.query
            ? new URLSearchParams(
                Object.entries(absence.query).map(([k, v]): [string, string] => [
                  k,
                  (renderedRegion !== null ? v.replaceAll('{region}', renderedRegion) : v).replaceAll(
                    '{id}',
                    encodeURIComponent(expectedServerId),
                  ),
                ]),
              ).toString()
            : '';
          path = query ? `${tpl}?${query}` : tpl;
          method = absence.method ?? 'GET';
          action = absence.action;
          body = absence.body
            ? (JSON.parse(
                JSON.stringify(absence.body)
                  .replaceAll('{id}', expectedServerId)
                  .replaceAll('{region}', renderedRegion ?? ''),
              ) as Json)
            : undefined;
        }
        const response = await this.providerRequest(path, method, body, pack, action);
        const absent = await this.exactAbsence(pack, response);
        if (absent === false) {
          return {
            absent: false as const,
            serverId: expectedServerId,
            reason: 'provider_server_present' as const,
            packHash: hash,
          };
        }
      }
    }
    return { absent: true as const, serverId: null, reason: null, packHash: hash };
  }

  /**
   * Whether one exact server read proves absence. Supports `status` (404 + optional
   * `terminalStates`), `terminated_state` (200 with terminal lifecycle state), and
   * `typed_exception` (4xx JSON-RPC / typed error code). Every other answer throws.
   */
  private async exactAbsence(pack: PolicyPack, response: Response): Promise<boolean> {
    const absence = pack.teardown.absence;
    if (absence.kind === 'typed_exception') {
      if (absence.statuses.includes(response.status)) {
        const body = await response.json().catch(() => null);
        const code =
          body && typeof body === 'object' ? pointer(body, absence.codePointer) : undefined;
        if (matchesTypedCode(code, absence.codes)) return true;
        throw new ProviderError('provider_unavailable');
      }
      if (response.status === 200) {
        await response.body?.cancel();
        return false;
      }
      await response.body?.cancel();
      throw new ProviderError('provider_unavailable');
    }
    if (absence.kind === 'terminated_state') {
      if (response.status === 404 && absence.accept404 !== false) {
        await response.body?.cancel();
        return true;
      }
      if (response.status !== 200) {
        await response.body?.cancel();
        throw new ProviderError('provider_unavailable');
      }
      const body = await response.json().catch(() => null);
      const state =
        body && typeof body === 'object' ? pointer(body, absence.pointer) : undefined;
      return typeof state === 'string' && absence.values.includes(state);
    }
    if (response.status === 404) {
      await response.body?.cancel();
      return true;
    }
    if (response.status !== 200) {
      await response.body?.cancel();
      throw new ProviderError('provider_unavailable');
    }
    const terminals = absence.kind === 'status' ? absence.terminalStates : undefined;
    const body = await response.json().catch(() => null);
    const state = terminals === undefined ? undefined : pointer(body, terminals.pointer);
    return (
      terminals !== undefined &&
      body !== null &&
      typeof body === 'object' &&
      typeof state === 'string' &&
      terminals.values.includes(state)
    );
  }

  /**
   * Adopt one exact provider row the operator names, after re-reading it and proving it
   * carries a valid lease marker. The row is recorded in the ledger so the normal reap
   * deletes it through the pack recipe; the server is never deleted on the command alone.
   */
  async adoptMarkedServer(serverId: string): Promise<{ leaseId: string } | { error: string }> {
    const current = this.packs.current();
    if (!current) return { error: 'relay_pack_invalid' };
    const pack = current.pack;
    const response = await this.providerRequest(
      `${serverPath(pack)}/${serverId}`,
      'GET',
      undefined,
      pack,
    );
    if (response.status === 404) {
      await response.body?.cancel();
      return { error: 'provider_server_absent' };
    }
    if (!response.ok) {
      await response.body?.cancel();
      return { error: 'provider_unavailable' };
    }
    const body = (await response.json().catch(() => null)) as Json | null;
    const server = record(pointer(body, pack.receipt.root));
    if (!server) return { error: 'lease_marker_required' };
    const leaseId = leaseMarkerValue(pack, server);
    if (!leaseId || !leaseIdPattern.test(leaseId)) return { error: 'lease_marker_required' };
    const name = createName(pack, server);
    if (typeof name !== 'string' || !name) return { error: 'lease_marker_required' };
    const now = this.clock.now();
    this.sql.exec(
      `INSERT OR IGNORE INTO leases
        (leaseId, requestId, keyLineage, serverName, serverId, state, createdAt, expiresAt,
         nextAttemptAt, reserve, provider)
        VALUES (?, ?, 'operator-adopt', ?, ?, 'deleting', ?, ?, ?, ?, ?)`,
      leaseId,
      'r' + leaseId.slice(1) + '0'.repeat(31),
      name,
      serverId,
      now,
      now,
      now,
      JSON.stringify({ currency: 'USD', hourlyMicros: 0, reservedMicros: 0, maxMicros: 0 }),
      pack.id,
    );
    return this.get(leaseId)
      ? { leaseId }
      : { error: 'ledger_server_name_conflict' };
  }

  /** The lease ids the local emergency reap should delete now, oldest first. */
  emergencyLeaseIds(): string[] {
    return this.sql
      .exec<{ leaseId: string }>(
        'SELECT leaseId FROM leases WHERE pruneAt IS NULL ORDER BY createdAt',
      )
      .toArray()
      .map((row) => row.leaseId);
  }

  /**
   * Delete one ledger lease immediately with the ledger's own pack-driven recipe. It needs
   * nothing from MonoVPS, ignores the deadline and retry schedule, and treats a delete the
   * provider has not settled as pending until the local budget runs out.
   */
  async emergencyRemove(
    leaseId: string,
    deadline = Date.now() + emergencyReapBudgetMs,
  ): Promise<EmergencyReapResult> {
    const now = this.clock.now();
    this.sql.exec(
      `UPDATE leases SET state = 'deleting', deleteRequestedAt = COALESCE(deleteRequestedAt, ?),
        nextAttemptAt = ? WHERE leaseId = ? AND pruneAt IS NULL`,
      now,
      now,
      leaseId,
    );
    const skipped = new Set<string>();
    const onSkipped = (dependency: string) => skipped.add(dependency);
    let unproven = false;
    const result = (
      conclusion: EmergencyReapResult['conclusion'],
      serverId: string | null,
      error?: string,
    ): EmergencyReapResult => ({
      leaseId,
      serverId,
      conclusion,
      ...(error === undefined ? {} : { error }),
      ...(skipped.size === 0 ? {} : { skipped: [...skipped].sort() }),
      ...(unproven ? { unprovenServer: true as const } : {}),
    });
    for (;;) {
      const row = this.get(leaseId);
      if (!row) return result('deleted', null);
      try {
        const retry = await this.remove(row, {
          onSkipped,
          onUnownedServer: () => {
            unproven = true;
          },
        });
        const after = this.get(leaseId);
        if (retry === null) {
          if (after?.state === 'deleted')
            return result('deleted', after.serverId ?? null);
          return result(
            'failed',
            after?.serverId ?? null,
            after?.lastError ?? 'teardown_unconfirmed',
          );
        }
        if (Date.now() + retry > deadline)
          return result('pending', after?.serverId ?? null);
        await sleep(Math.max(25, Math.min(retry, deadline - Date.now())));
      } catch (error) {
        const code = error instanceof ProviderError ? error.code : 'emergency_reap_failed';
        if (retryableReapCodes.has(code) && Date.now() + 250 <= deadline) {
          await sleep(250);
          continue;
        }
        this.sql.exec(
          'UPDATE leases SET lastError = ?, lastErrorAt = ? WHERE leaseId = ?',
          code,
          Date.now(),
          leaseId,
        );
        return result('failed', row.serverId, code);
      }
    }
  }

  /**
   * Delete one server found by the marker sweep whose lease the ledger never recorded. It
   * runs the installed pack's recipe, so cascaded dependencies are deleted and absence is
   * proven the same way a ledger teardown proves it.
   */
  async emergencyRemoveMarked(
    leaseId: string,
    serverId: string,
    deadline = Date.now() + emergencyReapBudgetMs,
  ): Promise<EmergencyReapResult> {
    const current = this.packs.current();
    if (!current)
      return { leaseId, serverId, conclusion: 'failed', error: 'relay_pack_invalid' };
    const pack = current.pack;
    const key = `emergency-teardown:${leaseId}:${serverId}`;
    const state =
      (await this.storage.get<TeardownState>(key)) ??
      initialTeardownState(serverId, recipeVersion(pack));
    const skipped = new Set<string>();
    const result = (
      conclusion: EmergencyReapResult['conclusion'],
      error?: string,
    ): EmergencyReapResult => ({
      leaseId,
      serverId,
      conclusion,
      ...(error === undefined ? {} : { error }),
      ...(skipped.size === 0 ? {} : { skipped: [...skipped].sort() }),
    });
    for (;;) {
      try {
        const outcome = await runTeardown(
          pack,
          leaseId,
          serverId,
          state,
          (next) => this.storage.put(key, next),
          {
            region: this.emergencyRegion(leaseId),
            // This server was found by the lease's own marker search: it is proven ours.
            serverProven: true,
            request: (method, path, query, body, action) =>
              this.providerRequest(
                query && Object.keys(query).length
                  ? `${path}?${new URLSearchParams(query)}`
                  : path,
                method,
                body,
                pack,
                action,
              ),
            findMarked: () => this.findByMarker(pack, leaseId, this.emergencyRegion(leaseId)),
            noteMarked: () => undefined,
            // The ledger may still know this dependency even when the lease row is gone
            // (a create receipt recorded it), so consult the same table the reaper uses.
            ownsDependency: (kind, value) =>
              kind === 'primary_ips' &&
              !!this.sql.exec('SELECT 1 FROM primary_ips_owned WHERE id = ?', value).toArray().length,
            recordDependency: (kind, value) => {
              if (kind === 'primary_ips')
                this.sql.exec('INSERT OR IGNORE INTO primary_ips_owned VALUES (?)', value);
            },
            // An unprovable dependency is left where it is and reported: it never keeps
            // the lease-marked server alive.
            noteSkippedDependency: (kind: string, value: string) => skipped.add(`${kind}:${value}`),
          },
        );
        if (outcome.halted) {
          await this.storage.delete(key);
          return result('failed', outcome.halted);
        }
        if (outcome.retryAfterMs === null) {
          await this.storage.delete(key);
          return result('deleted');
        }
        if (Date.now() + outcome.retryAfterMs > deadline) return result('pending');
        await sleep(Math.max(25, Math.min(outcome.retryAfterMs, deadline - Date.now())));
      } catch (error) {
        const code = error instanceof TeardownError ? error.code : 'emergency_reap_failed';
        if (retryableReapCodes.has(code) && Date.now() + 250 <= deadline) {
          await sleep(250);
          continue;
        }
        await this.storage.delete(key);
        return result('failed', code);
      }
    }
  }

  /**
   * Whether this ledger accepts a signed lease extension. When it does, `/v1/info`
   * advertises the extension bound so a control plane can price one, and `/extend` moves
   * the teardown alarm this relay owns. The operator can turn it off: a relay whose teardown
   * alarm is driven by something else must not advertise a capability it cannot keep.
   */
  supportsExtend() {
    return leaseExtensionsEnabled(this.env);
  }

  /**
   * A signed deadline move. The relay owns the teardown alarm, so it is the only authority on
   * when a lease dies: the control plane asks for an increment and this ledger moves its alarm
   * by exactly that, never compounding a retry.
   *
   * `extendBySeconds` is added to the lease's CURRENT deadline, as it is now. The move is
   * idempotent on `requestId`: the row records the last applied request key and a retry
   * answers the recorded lease instead of moving the alarm a second time. The key is never
   * exposed on the lease JSON.
   *
   * A NEGATIVE increment is an undo, and it must name the forward move it reverses in
   * `undoes` (the forward's `requestId`). That is what makes it safe for a control plane to
   * send one for an outcome it could not observe: an undo whose move is not the last one this
   * lease applied changes NOTHING and answers the recorded lease. Without the condition, an
   * undo for a forward the relay refused, or never received, would subtract itself from the
   * original deadline and reap the server early — possibly before the control plane is done
   * with it. So an undo can never lower the deadline on its own authority: only the reversal
   * of a move this relay actually applied.
   *
   * Because the undo names its forward, the negative increment is exact in practice: the
   * control plane computes it as the difference the forward move made, so applying it lands
   * back on the deadline from before that move. The relay does not store the pre-move
   * deadline and does not check the arithmetic against one. It checks that `undoes` names the
   * last move this lease applied, and trusts the signed increment for its size.
   *
   * Refused, writing nothing, when the lease is unknown, deleted, tearing down, absent, pruned
   * or already past its deadline; when the body is malformed (a negative increment without
   * `undoes`, a positive one with it); when the undo does not reverse the last applied move;
   * and when a forward move would leave the allowed TTL window.
   */
  async extend(id: string, body: Json) {
    const { requestId, extendBySeconds, undoes } = body;
    if (typeof requestId !== 'string' || !requestIdPattern.test(requestId))
      return reject(400, 'invalid_body');
    if (
      typeof extendBySeconds !== 'number' ||
      !Number.isSafeInteger(extendBySeconds) ||
      extendBySeconds === 0
    )
      return reject(400, 'invalid_body');
    // `undoes` belongs to an undo and to nothing else; a forward move never carries it.
    const undoing = extendBySeconds < 0;
    if (undoing ? typeof undoes !== 'string' || !requestIdPattern.test(undoes) : undoes !== undefined)
      return reject(400, 'invalid_body');
    if (extendBySeconds > leaseTtlBounds(this.env).max) return reject(400, 'invalid_body');
    const row = this.get(id);
    if (!row) return reject(404, 'lease_not_found');
    // An already-applied request answers the recorded lease: a retry is never a second move.
    if (row.lastExtendRequestId === requestId)
      return json({ lease: leaseJson(this.provider, row, this.clock.now()) });
    // An undo only reverses the move it names, and only while that move is still the last one
    // this lease applied. Otherwise it writes nothing at all.
    if (undoing && row.lastExtendRequestId !== undoes)
      return json({ lease: leaseJson(this.provider, row, this.clock.now()) });
    // A deleted, pruned, tearing-down, absent or failed lease owns no server to keep alive.
    if (
      row.pruneAt !== null ||
      row.state !== 'active' ||
      row.deleteRequestedAt !== null ||
      row.absenceConfirmedAt !== null
    )
      return reject(409, 'lease_extend_conflict');
    const now = this.clock.now();
    if (row.expiresAt <= now) return reject(409, 'lease_expired');
    const bounds = leaseTtlBounds(this.env);
    // `undoes` is validated above, so an undo always names one move here.
    const undoRequest = undoing ? undoes : null;
    // An undo brings the deadline back to what it was before its forward move
    // (`current + extendBySeconds`). A forward may only move later, and an undo may only move
    // earlier and only by reversing that exact move.
    const expiresAt = row.expiresAt + extendBySeconds * 1000;
    if (undoing && expiresAt >= row.expiresAt) return reject(400, 'invalid_body');
    // An alarm may move inside the lease's own lifetime but never outside the TTL window this
    // relay advertises, and never to or before now: a deadline already past is a delete. A
    // forward move that would leave the window is refused, because the control plane priced a
    // lease this relay would not reap. An undo is bounded by the same window, and by its own
    // rule that it only ever brings the deadline back to where its forward found it.
    const ceiling = row.createdAt + bounds.max * 1000;
    if (expiresAt > ceiling) return reject(409, 'lease_ttl');
    if (expiresAt <= now) return reject(409, 'lease_expired');
    try {
      await this.storage.transaction(async () => {
        // The applied-check is decided by the UPDATE itself, in the same statement that moves
        // the deadline: an undo applies only when the move it names is still the last one this
        // lease applied. No read, and no await, stands between that decision and the write, so
        // a second move cannot slip in between them. `RETURNING` is what reports whether the
        // statement matched a row: a Durable Object UPDATE cursor reports no rows either way.
        const changed = this.sql
          .exec(
            `UPDATE leases SET expiresAt = ?, lastExtendRequestId = ?
              WHERE leaseId = ? AND (?5 IS NULL OR lastExtendRequestId = ?5)
              RETURNING leaseId`,
            expiresAt,
            requestId,
            id,
            undoRequest,
            undoRequest,
          )
          .toArray().length;
        // Only a move that applied re-arms the alarm; an unchanged lease keeps the one it has,
        // and `schedule` still reads the ledger, so another lease's earlier deadline wins.
        if (changed) await this.schedule();
      });
    } catch {
      return reject(503, 'lease_alarm_unavailable');
    }
    return json({ lease: leaseJson(this.provider, this.get(id)!, this.clock.now()) });
  }

  async requestDelete(id: string) {
    const row = this.get(id);
    if (!row) return reject(404, 'lease_not_found');
    if (row.pruneAt !== null) {
      // A refused lease whose absence is still unproven is looked up again on request.
      if (
        row.state === 'failed' &&
        row.createRejected === refusedReadably &&
        row.serverId === null &&
        row.absenceConfirmedAt === null
      ) {
        try {
          if (!(await this.markedServer(row)))
            this.sql.exec(
              "UPDATE leases SET absenceConfirmedAt = ? WHERE leaseId = ? AND state = 'failed'",
              this.clock.now(),
              id,
            );
        } catch (error) {
          if (!(error instanceof ProviderError)) throw error;
          return reject(503, 'provider_unavailable');
        }
      }
      return json({ lease: leaseJson(this.provider, this.get(id)!, this.clock.now()) });
    }

    try {
      await this.storage.transaction(async () => {
        if (row.deleteRequestedAt === null) {
          const now = this.clock.now();
          this.sql.exec(
            `UPDATE leases SET state = 'deleting', deleteRequestedAt = ?, nextAttemptAt = ?
              WHERE leaseId = ?`,
            now,
            now,
            id,
          );
        }
        await this.schedule();
      });
    } catch {
      return reject(503, 'lease_alarm_unavailable');
    }
    return json({ lease: leaseJson(this.provider, this.get(id)!, this.clock.now()) }, 202);
  }

  private async schedule(floor = 0, force = false) {
    const next = this.sql
      .exec<{ dueAt: number }>(
        `SELECT dueAt FROM leases
         WHERE dueAt IS NOT NULL AND typeof(dueAt) = 'integer'
         ORDER BY dueAt LIMIT 1`,
      )
      .toArray()[0]?.dueAt;
    const current = await this.storage.getAlarm();
    if (next === undefined) {
      if (current !== null) await this.storage.deleteAlarm();
      return;
    }
    const at = Math.max(next, floor);
    // A restart can outlive the stored deadline. Re-setting the same value is not enough:
    // a runtime that rehydrates a persisted future deadline may hold the value without
    // having registered a timer for it (Miniflare demonstrably does), and only a changed
    // value makes it arm one. A one-millisecond nudge cannot make the work late, because
    // the deadline it names has already arrived.
    if (force && current === at) {
      await this.storage.setAlarm(at + 1);
      return;
    }
    if (force || current !== at) await this.storage.setAlarm(at);
  }

  private async providerRequest(
    path: string,
    method?: string,
    body?: Json,
    pack?: PolicyPack,
    action?: string,
    rawText?: string,
  ) {
    try {
      return await this.upstream(path, method, body, pack, action, rawText);
    } catch {
      throw new ProviderError('provider_unavailable');
    }
  }

  private async findByMarker(
    pack: PolicyPack,
    leaseId: string,
    region: string | null = null,
  ): Promise<string | null> {
    const terminals = terminalMarkerStates(pack);
    // A region-scoped walk whose region the lease never recorded is walked once per
    // allowed region, so a server in any approved region is still found.
    const regions = regionScoped(pack) && region === null ? guardrails(this.env).regions : [region];
    for (const candidate of regions) {
      const found = await this.walkMarker(pack, leaseId, candidate, terminals);
      if (found !== null) return found;
    }
    return null;
  }

  private async walkMarker(
    pack: PolicyPack,
    leaseId: string,
    region: string | null,
    terminals: false | { pointer: string; values: string[] },
  ): Promise<string | null> {
    const config = pack.lease;
    const initial = markerCollection(pack, region);
    if (initial === null) throw new ProviderError('provider_unavailable');
    if (config.selector !== null) {
      const selector = new URLSearchParams({
        [config.selector]: leaseLabel + config.selectorDelimiter + leaseId,
      });
      initial.search = selector.toString();
    }
    const fetchPage = async (url: URL) => {
      const response = await this.providerRequest(url.pathname + url.search, undefined, undefined, pack);
      if (!response.ok) {
        await response.body?.cancel();
        throw providerError(response.status);
      }
      // A provider whose list body is the row array has no object envelope to require.
      const data = await response.json().catch(() => null);
      // An empty body (a `204`) or no body at all reads as an empty page.
      if (data === undefined) return {};
      if (data === null || typeof data !== 'object') throw providerError(response.status);
      return data as Json;
    };
    let sawRows = false;
    try {
      for await (const data of walkPages(
        pack,
        initial,
        config.serverCollection,
        fetchPage,
      )) {
        // A zone or account with no resources answers the envelope and OMITS the nested
        // collection; an absent nested array is an empty page, never a broken walk.
        const rows = pointer(data, config.serverCollection);
        const servers = rows === undefined && config.serverCollection !== '' ? [] : rows;
        if (!Array.isArray(servers)) throw providerError(502);
        sawRows ||= servers.length > 0;
        for (const item of servers) {
          const server = record(item);
          const itemId = nativeServerId(pack, server);
          if (
            itemId &&
            server &&
            hasLeaseMarker(pack, server, leaseId) &&
            !terminalStatus(server, terminals)
          )
            return itemId;
        }
      }
    } catch (error) {
      if (error instanceof PageWalkCapped || error instanceof PageWalkIncomplete)
        throw new ProviderError('provider_unavailable');
      throw error;
    }
    // A native selector that returns rows without the marker is not a trustworthy
    // absence proof. When the relay filters pages itself, unrelated rows are expected.
    if (config.selector !== null && sawRows) throw new ProviderError('provider_unavailable');
    return null;
  }

  private setServer(
    leaseId: string,
    name: string,
    id: string,
    state: 'creating' | 'active' | 'deleting',
  ) {
    this.storage.transactionSync(() => {
      this.sql.exec('UPDATE servers SET id = ? WHERE name = ?', id, name);
      this.sql.exec(
        `UPDATE leases SET serverId = ?, state = ?, lastError = NULL,
          nextAttemptAt = CASE WHEN ? = 'active' THEN NULL ELSE nextAttemptAt END,
          -- The lease is finished on THIS exact server: the same write records that its
          -- server is proven the lease's own, so a tag it later loses never strands it.
          serverProven = CASE WHEN ? = 'active' THEN 1 ELSE serverProven END
          WHERE leaseId = ?`,
        id,
        state,
        state,
        state,
        leaseId,
      );
    });
  }

  /**
   * Give back a server id the create recorded before its operation had settled. Called only
   * when the provider's own operation proves the create made nothing: the row stays as the
   * lease's name (so the absence walk and the exact read still run) and owns no id.
   */
  private releaseServer(leaseId: string, name: string) {
    this.storage.transactionSync(() => {
      this.sql.exec('UPDATE servers SET id = NULL WHERE name = ?', name);
      this.sql.exec('UPDATE leases SET serverId = NULL WHERE leaseId = ?', leaseId);
    });
  }

  /**
   * Follow an asynchronous create to the server it made. The id the provider names (or the
   * name this request asked for) is recorded in the ledger as soon as it is known, so a
   * readback that never settles still leaves the reaper owning the server. Then the server
   * is read back once it exists, and that row is the receipt every owner check reads.
   */
  private async followCreate(
    pack: PolicyPack,
    leaseId: string,
    name: string,
    acknowledged: Json,
    region: string | null,
  ): Promise<{
    id: string | null;
    server: Json | null;
    ready: boolean;
    pending: boolean;
    /** The class a settled operation states, when the pack declares how to read it. */
    refusal: ClassifiedRefusal | null;
  }> {
    const taskConfig = pack.lease.pollCreateTask;
    const identifiers = new RegExp(`^(?:${pack.lease.serverIdPattern})$`);
    if (taskConfig !== undefined) {
      const taskPolls = taskConfig.maxPolls ?? 10;
      const taskPollMs = taskConfig.pollIntervalMs ?? 1000;
      const rawTaskId = pointer(acknowledged, taskConfig.taskIdPointer);
      const taskId =
        typeof rawTaskId === 'string' || typeof rawTaskId === 'number' ? String(rawTaskId) : null;
      if (taskId === null || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(taskId))
        return { id: null, server: null, ready: false, pending: false, refusal: null };
      let id: string | null = null;
      for (let poll = 0; poll < taskPolls; poll++) {
        const response = await this.operationRead(
          pack,
          taskConfig.taskPathTemplate,
          taskId,
          region,
          taskConfig.taskQuery,
        );
        if (response === null) break;
        const state = pointer(response, taskConfig.taskStatePointer);
        if (typeof state === 'string' && (taskConfig.failedStates ?? []).includes(state)) {
          const code =
            taskConfig.resultErrorPointer && taskConfig.resultErrorCodePointer &&
            record(pointer(response, taskConfig.resultErrorPointer)) !== null
              ? pointer(response, taskConfig.resultErrorCodePointer)
              : null;
          const refusal =
            typeof code === 'string'
              ? (pack.lease.operationErrors?.find((row) => row.values.includes(code))?.as ?? null)
              : null;
          return refusedFollowUp(id, refusal);
        }
        const completed =
          taskConfig.completedStates !== undefined
            ? typeof state === 'string' && taskConfig.completedStates.includes(state)
            : typeof state === 'string' && !(taskConfig.pendingStates ?? []).includes(state);
        const namedRaw = pointer(response, taskConfig.resultIdPointer);
        const named =
          typeof namedRaw === 'string' || typeof namedRaw === 'number' ? String(namedRaw) : null;
        if (named !== null && identifiers.test(named)) {
          id = named;
          this.setServer(leaseId, name, id, 'creating');
        }
        if (completed) {
          if (taskConfig.resultErrorPointer && taskConfig.resultErrorCodePointer &&
              record(pointer(response, taskConfig.resultErrorPointer)) !== null) {
            const code = pointer(response, taskConfig.resultErrorCodePointer);
            const refusal =
              typeof code === 'string'
                ? (pack.lease.operationErrors?.find((row) => row.values.includes(code))?.as ?? null)
                : null;
            if (refusal !== null) return refusedFollowUp(id, refusal);
          }
          break;
        }
        if (poll + 1 < taskPolls) await sleep(taskPollMs);
      }
      if (id === null) return { id: null, server: null, ready: false, pending: true, refusal: null };
      const exactPath = (() => {
        if (taskConfig.exactPathTemplate) {
          const renderedRegion = regionPlaceholder(region);
          let tpl = taskConfig.exactPathTemplate.replaceAll('{id}', encodeURIComponent(id));
          if (tpl.includes('{region}')) {
            if (renderedRegion === null) return null;
            tpl = tpl.replaceAll('{region}', renderedRegion);
          }
          const qs = taskConfig.exactQuery
            ? new URLSearchParams(
                Object.entries(taskConfig.exactQuery).map(([k, v]): [string, string] => [
                  k,
                  (renderedRegion !== null ? v.replaceAll('{region}', renderedRegion) : v).replaceAll(
                    '{id}',
                    encodeURIComponent(id),
                  ),
                ]),
              ).toString()
            : '';
          return qs ? `${tpl}?${qs}` : tpl;
        }
        const scoped = markerScopedServerPath(pack, region);
        return scoped === null
          ? `${serverPath(pack)}/${encodeURIComponent(id)}`
          : `${scoped.pathname}/${encodeURIComponent(id)}${scoped.search}`;
      })();
      if (exactPath === null || exactPath.includes('{'))
        return { id, server: null, ready: false, pending: true, refusal: null };
      for (let poll = 0; poll < Math.max(taskPolls, 1); poll++) {
        const response = await this.providerRequest(exactPath, 'GET', undefined, pack);
        if (response.status === 200) {
          const body = record(await response.json().catch(() => null));
          const row = record(pointer(body, pack.receipt.root));
          if (row !== null && pointer(row, pack.receipt.name) === undefined && poll + 1 < Math.max(taskPolls, 1)) {
            await sleep(taskPollMs);
            continue;
          }
          return { id, server: row, ready: false, pending: false, refusal: null };
        }
        await response.body?.cancel();
        if (response.status !== 404 && !response.ok) break;
        if (poll + 1 < Math.max(taskPolls, 1)) await sleep(taskPollMs);
      }
      return { id, server: null, ready: false, pending: true, refusal: null };
    }
    const config = pack.lease.createFollowUp;
    const refuses = (answer: unknown) => classifyOperationRefusal(pack, answer);
    const pollMs = config?.pollIntervalMs ?? 1000;
    const polls = config?.maxPolls ?? 10;
    let id: string | null = null;
    if (config?.idFrom === 'request-name') id = identifiers.test(name) ? name : null;
    else if (config?.responseIdPointer !== undefined) {
      const value = pointer(acknowledged, config.responseIdPointer);
      id = typeof value === 'string' || typeof value === 'number' ? String(value) : null;
      if (id !== null && !identifiers.test(id)) id = null;
    } else id = nativeServerId(pack, record(pointer(acknowledged, pack.receipt.root)));
    if (id !== null) this.setServer(leaseId, name, id, 'creating');
    // A provider's operation is polled separately: the server id (or the name) only
    // becomes readable once the operation reached one of the pack's ready states.
    const operation = config?.operationIdPointer === undefined
      ? null
      : pointer(acknowledged, config.operationIdPointer);
    if (
      operation !== null &&
      operation !== undefined &&
      config?.operationPathTemplate !== undefined &&
      config.operationStatePointer !== undefined &&
      config.pendingStates !== undefined
    ) {
      const operationId = String(operation);
      for (let poll = 0; poll < polls; poll++) {
        const response = await this.operationRead(pack, config.operationPathTemplate, operationId, region);
        if (response === null) break;
        const state = config.operationStatePointer === undefined
          ? undefined
          : pointer(response, config.operationStatePointer);
        if (typeof state === 'string' && (config.failedStates ?? []).includes(state))
          return refusedFollowUp(id, refuses(response));
        const ready = typeof state === 'string' && !(config.pendingStates as string[]).includes(state);
        // A provider may settle a create `DONE` carrying its refusal (a GCE insert with no
        // capacity does), so a settled operation that explains its error stops here instead
        // of reading back a server that waiting can never bring into existence.
        const refusal = ready ? refuses(response) : null;
        if (refusal !== null) return refusedFollowUp(id, refusal);
        // An operation answer names the SERVER only through the pack's declared pointer;
        // without one, the value at the receipt's id is the operation's own id, never a server.
        const value = config.responseIdPointer === undefined
          ? undefined
          : pointer(response, config.responseIdPointer);
        const named = typeof value === 'string' || typeof value === 'number' ? String(value) : null;
        if (named !== null && identifiers.test(named)) {
          id = named;
          this.setServer(leaseId, name, id, 'creating');
          if (ready) break;
        }
        if (ready) break;
        await sleep(pollMs);
      }
    }
    if (id === null) return { id: null, server: null, ready: false, pending: false, refusal: null };
    // The server id is owned before the readback, so even a readback that times out
    // leaves the reaper able to delete exactly this server.
    const path = markerScopedServerPath(pack, region);
    const exactPath =
      path === null
        ? `${serverPath(pack)}/${encodeURIComponent(id)}`
        : `${path.pathname}/${encodeURIComponent(id)}${path.search}`;
    if (exactPath.includes('{')) return { id, server: null, ready: false, pending: true, refusal: null };
    for (let poll = 0; poll < Math.max(polls, 1); poll++) {
      const response = await this.providerRequest(
        exactPath,
        'GET',
        undefined,
        pack,
      );
      if (response.status === 200) {
        const body = record(await response.json().catch(() => null));
        const row = record(pointer(body, pack.receipt.root));
        // A read that has not named the server yet is the provider still settling: poll
        // again inside the same budget rather than reporting a half-built receipt.
        if (row !== null && pointer(row, pack.receipt.name) === undefined && poll + 1 < Math.max(polls, 1)) {
          await sleep(pollMs);
          continue;
        }
        return { id, server: row, ready: false, pending: false, refusal: null };
      }
      await response.body?.cancel();
      // A read that has not named the server yet is the provider still settling or a route
      // that does not answer yet: stop rather than poll the whole budget, and let the reaper
      // own the id that is already recorded.
      if (response.status !== 404 && !response.ok) break;
      if (poll + 1 < Math.max(polls, 1)) await sleep(pollMs);
    }
    return { id, server: null, ready: false, pending: true, refusal: null };
  }



  /** One read of a provider operation/task, or null when it cannot be read at all. */
  private async operationRead(
    pack: PolicyPack,
    template: string,
    operation: string,
    region: string | null,
    query?: Record<string, string>,
  ): Promise<Json | null> {
    if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(operation)) return null;
    const renderedRegion = regionPlaceholder(region);
    let path = template.replaceAll('{op}', encodeURIComponent(operation));
    if (path.includes('{region}')) {
      if (renderedRegion === null) return null;
      path = path.replaceAll('{region}', renderedRegion);
    }
    if (query && Object.keys(query).length > 0) {
      const params = new URLSearchParams();
      for (const [k, v] of Object.entries(query)) {
        if (v.includes('{region}') && renderedRegion === null) return null;
        params.set(
          k,
          v
            .replaceAll('{op}', operation)
            .replaceAll('{region}', renderedRegion ?? ''),
        );
      }
      path = `${path}?${params.toString()}`;
    }
    const response = await this.providerRequest(path, 'GET', undefined, pack);
    if (!response.ok) {
      await response.body?.cancel();
      return null;
    }
    return record(await response.json().catch(() => null));
  }

  /**
   * The steps a lease runs once its server is owned and before it reports success: a
   * power-on, a boot-volume tag, a console blob. Every value is the lease's own; the first
   * unexpected answer stops the sequence, so the caller leaves the partly configured
   * server to the reaper instead of reporting a lease that was never configured.
   */
  private async postCreate(
    pack: PolicyPack,
    leaseId: string,
    name: string,
    id: string,
    region: string | null,
    created: Json,
    userData: string,
  ): Promise<'done' | 'unknown' | { refused: string }> {
    const steps = pack.lease.postCreate ?? [];
    if (steps.length === 0) return 'done';
    // The created devices ride beside the server envelope in the create answer, so the
    // collection pointers are read from the whole answer, not from the server row.
    const createdRow = record(pointer(created, pack.receipt.root)) ?? created;
    // Cloud-init may arrive as a JSON object in the create body; a text template gets the
    // caller's own text, which is what that field would have held as a string.
    // The create answer carries the identifier the provider minted for each created device
    // (`volume-<uuid>`, `0`) beside the device's own shape, which is the only place a step
    // learns it: never a pointer into the row, which would be the same value for every item.
    const itemIds = steps.map((step) =>
      step.forEachFromCreate === undefined
        ? new Map<string, Json>()
        : new Map(
            createCollectionItems(pack, created, step.forEachFromCreate)?.map((id) => [
              id,
              createCollectionRow(created, step, id) ?? {},
            ]) ?? [],
          ),
    );
    const values: Record<string, string> = {
      id,
      region: region ?? '',
      name,
      lease: leaseId,
      owner: String(pointer(createdRow, pack.rules.markerPath) ?? ''),
      // The lease's own tag list as the create row carries it: a tag array as is, or a label
      // map flattened into `key:value` tags, which is what a step copying the marker writes.
      tags: JSON.stringify(stepTags(pointer(createdRow, pack.rules.markerPath))),
      userData,
    };
    const regionRendered = regionPlaceholder(region);
    // Every template goes through one scan-based renderer: a regex that walks a JSON
    // document is not authoritative for `{...}` tokens, so the relay never depends on it.
    const fill = (template: string, item: string) =>
      fillToken(template, item, values, regionRendered, (value) => encodeURIComponent(value)) ??
      template;
    // A JSON step's body carries the lease's values as data (a tag such as
    // `mcbp-owner:<digest>`, a cloud-config), never as a URL path, so percent-encoding
    // would corrupt them: a quote is escaped and every other character travels verbatim.
    const fillBody = (template: string, item: string) =>
      fillToken(template, item, values, regionRendered, (value) => value.replaceAll('"', '\\"')) ??
      template;
    for (const [index, step] of steps.entries()) {
      const items = step.forEachFromCreate
        ? createCollectionItems(pack, created, step.forEachFromCreate)
        : [''];
      if (items === null) return 'unknown';
      for (const item of items) {
        const path = fill(step.pathTemplate, item);
        if (!path.startsWith('/') || /[{}]/.test(path)) return 'unknown';
        let body: Json | undefined;
        if (step.bodyTemplate !== undefined) {
          if (step.contentType === 'text/plain') {
            const raw = step.bodyTemplate;
            if (typeof raw !== 'string') return 'unknown';
            const rendered = renderRawBody(raw, item, values, regionRendered);
            // A placeholder this relay cannot fill is a refused step, never a literal brace
            // on the provider's wire.
            if (rendered === null) return 'unknown';
            body = rendered as unknown as Json;
          } else if (isTagCreateVolume(step.bodyTemplate)) {
            // An update that takes the whole resource: the created row goes back with only
            // the lease's own tag list replaced, never a partial document of `tags` alone.
            const tagged = tagCreateVolumeBody(
              step.bodyTemplate,
              itemIds[index]?.get(item) ?? null,
              values,
            );
            if (tagged === null) return 'unknown';
            body = tagged;
          } else {
            body = fillJson(step.bodyTemplate, (value) => fillBody(value, item)) as Json;
          }
        }
        const response = await this.providerRequest(
          path,
          step.method,
          body,
          pack,
          undefined,
          // A `text/plain` body is the caller's own document, never a JSON string of it.
          step.contentType === 'text/plain' ? (body as unknown as string) : undefined,
        );
        const status = response.status;
        if (step.expectStatus.includes(status)) {
          await response.body?.cancel();
          continue;
        }
        const failure = postCreateRejections.includes(status)
          ? record(await response.clone().json<Json>().catch(() => null))
          : null;
        await response.body?.cancel();
        if (failure === null) return 'unknown';
        return {
          refused:
            classifiedCreateFailure(pack, status, failure) ?? 'provider_create_rejected',
        };
      }
    }
    return 'done';
  }

  /**
   * The region a lease was placed in: its chosen attempt, else its last recorded one,
   * else (a lease that never reached the provider) the one region this relay allows.
   */
  private leaseRegion(
    row: Pick<LeaseRow, 'attempts' | 'candidateIndex'>,
    pack: PolicyPack | null = null,
  ): string | null {
    let attempts: PlacementAttempt[] = [];
    try {
      attempts = row.attempts === null ? [] : (JSON.parse(row.attempts) as PlacementAttempt[]);
    } catch {
      attempts = [];
    }
    const chosen = attempts.find((attempt) => attempt.index === row.candidateIndex);
    return chosen?.region ?? attempts.at(-1)?.region ?? this.singleAllowedRegion(pack);
  }

  /**
   * The region of a lease the local emergency reap is deleting. A row the ledger never
   * recorded (a marker-swept server) keeps no attempt, so a single-region relay names
   * its own region; a multi-region relay walks every allowed region instead.
   */
  private emergencyRegion(leaseId: string): string | null {
    const row = this.get(leaseId);
    return row ? this.leaseRegion(row) : this.singleAllowedRegion();
  }

  /**
   * A relay configured for exactly one region cannot be wrong about where a server is.
   * Without a pack (a missing pack still reaps stored leases) only the region-addressed
   * endpoints are excluded, and every allowed region is walked instead.
   */
  private singleAllowedRegion(pack: PolicyPack | null = null): string | null {
    if (pack?.rules.regionField === null) return null;
    const regions = guardrails(this.env).regions;
    return regions.length === 1 ? regions[0]! : null;
  }

  private finish(
    row: LeaseRow,
    state: 'deleted' | 'failed' | 'needs_attention',
    _skipped = 0,
    reason?: string,
    receipt?: {
      serverId: string;
      createdAt: number;
      deleteRequestedAt: number | null;
      absenceConfirmedAt: number | null;
      packHash: string;
      relayVersion: string;
      signature: string;
    },
    /** The `kind:id` items a finished teardown deliberately left in place. */
    retained: string[] = [],
  ) {
    const now = this.clock.now();
    this.storage.transactionSync(() => {
      // A halted teardown may still own a live provider server. Keep its slot so
      // maxServers continues to count it; reclaimSlots only releases it after the
      // provider confirms the exact server is gone.
      if (state !== 'needs_attention')
        this.sql.exec('DELETE FROM servers WHERE name = ?', row.serverName);
      this.sql.exec(
        `UPDATE leases SET state = ?, absenceConfirmedAt = ?, pruneAt = ?, nextAttemptAt = NULL,
          lastError = ?, lastErrorAt = ? WHERE leaseId = ?`,
        state,
        // A `failed` lease is proven absent only when the provider explained its refusal
        // and no create answer ever named a server. Every caller has looked first.
        state === 'deleted' ||
          (state === 'failed' && row.createRejected === refusedReadably && row.serverId === null)
          ? now
          : null,
        now + retentionMs,
        state === 'failed'
          ? (reason ?? row.lastError ?? 'provider_create_rejected')
          : state === 'needs_attention'
            ? (reason ?? 'teardown_needs_attention')
            : (reason ?? null),
        state === 'failed' || state === 'needs_attention' ? now : null,
        row.leaseId,
      );
      if (retained.length)
        this.sql.exec(
          'UPDATE leases SET teardownRetained = ? WHERE leaseId = ?',
          JSON.stringify(retained),
          row.leaseId,
        );
      if (receipt)
        this.sql.exec(
          `INSERT INTO receipts (leaseId, serverId, createdAt, deleteRequestedAt,
            absenceConfirmedAt, packHash, relayVersion, signature)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(leaseId) DO NOTHING`,
          row.leaseId,
          receipt.serverId,
          receipt.createdAt,
          receipt.deleteRequestedAt,
          receipt.absenceConfirmedAt,
          receipt.packHash,
          receipt.relayVersion,
          receipt.signature,
        );
    });
  }

  /** Remember the Primary IPs a native receipt hands to the lease, before any cascade. */
  private retainAddresses(server: Json, pack: PolicyPack) {
    for (const path of pack.receipt.addresses) {
      const value = pointer(server, path);
      if (typeof value === 'number' && Number.isSafeInteger(value) && value > 0)
        this.sql.exec('INSERT OR IGNORE INTO primary_ips_owned VALUES (?)', String(value));
    }
  }

  /** The id of the server carrying this lease's marker, where the lease was placed. */
  private markedServer(row: LeaseRow) {
    const pack = this.packFor(row);
    return this.findByMarker(pack, row.leaseId, this.leaseRegion(row, pack));
  }

  /**
   * Settle a refused create at once, after a marker lookup agrees that nothing exists. A
   * lookup that fails or finds a server leaves the lease to the reaper.
   */
  private async concludeRefusal(leaseId: string) {
    const row = this.get(leaseId);
    if (!row || row.createRejected !== refusedReadably) return;
    try {
      if (await this.markedServer(row)) return;
    } catch (error) {
      if (!(error instanceof ProviderError)) throw error;
      return;
    }
    // A delete may have arrived while the lookup was in flight; it then owns the lease.
    const current = this.get(leaseId);
    if (current && current.state === 'creating' && current.deleteRequestedAt === null)
      this.finish(current, 'failed');
  }

  /**
   * Read the placement value a pack pins with the relay's own credential, and refuse (`false`)
   * when it cannot be proven: no declared read, a malformed organization or region, an
   * unreadable answer, a row that is not the default the pack names, or a value the lease
   * itself states differently. The read is one exact account object, never a list walk.
   */
  private async readPlacement(
    pack: PolicyPack,
    placements: Json[],
    /** The caller's own body: a placement it states proves nothing, and must agree. */
    stated: Json,
  ): Promise<Record<string, string | null> | false> {
    const declaration = pack.rules.placementRead;
    if (!declaration) return {};
    const placement = declaration.placement;
    if (
      !(pack.rules.createAllocation?.pinned ?? []).some(
        (entry) => entry.from === `relay.${placement}`,
      )
    )
      return {};
    // A network read is scoped to the one region this request's placements agree on; a relay
    // serving several regions without one answer refuses instead of guessing.
    const region =
      declaration.read.default === 'network' ? this.requestedRegion(pack, placements) : null;
    if (region === false) return false;
    const declared =
      declaration.read.default === 'network' ? pack.rules.defaultNetwork : pack.rules.defaultProject;
    if (!declared) return false;
    if (declared.pathTemplate.includes('{region}') && region === null) return false;
    const path = declared.pathTemplate.replaceAll('{region}', region ?? '');
    if (/[{}]/.test(path)) return false;
    const query = declaration.read.default === 'network' ? declaration.read.query : declared.query;
    const search = placementSearch(query, this.env, region);
    if (search === null) return false;
    let response: Response;
    try {
      response = await this.providerRequest(path + search, 'GET', undefined, pack);
    } catch {
      return false;
    }
    if (!response.ok) {
      await response.body?.cancel();
      return false;
    }
    const body = await response.json().catch(() => null);
    // The answer is the same collection the pack's own default is read from; only the one
    // row it names as the account's default counts. `defaultNetwork` names the single row
    // with `matchField`/`matchEquals`; `defaultProject` reads an account that holds exactly
    // one project (Scaleway answers `/account/v3/projects` with that one row).
    const rows = pointer(body, declared.listPointer);
    const row = exactDefault(rows, declared.matchField, declared.matchEquals);
    if (row === undefined) return false;
    const value = pointer(row, declared.idField);
    if (typeof value !== 'string' || !placementId.test(value)) return false;
    // Only a placement the CALLER states is compared: a lease that names this project or
    // network must name exactly the one the relay read, and one that names neither is the
    // pack's default. The value itself is always the relay's own read.
    const fromLease = placement === 'project' ? stated.project : stated.defaultNetworkId;
    if (
      fromLease !== undefined &&
      (typeof fromLease !== 'string' || fromLease !== value)
    )
      return false;
    return { [`relay.${placement}`]: value };
  }

  /**
   * The region every placement of this request names, or the relay's one allowed region when
   * the pack carries the region in its endpoint. `false` when the placements disagree.
   */
  private requestedRegion(pack: PolicyPack, placements: Json[]): string | null | false {
    if (pack.rules.regionField === null) return this.singleAllowedRegion(pack);
    const named = new Set(
      placements.map((placement) => stringOrNull(pointer(placement, pack.rules.regionField!))),
    );
    if (named.size !== 1) return false;
    return [...named][0]!;
  }

  private async recover(row: LeaseRow) {
    const pack = this.packFor(row);
    const id = await this.findByMarker(pack, row.leaseId, this.leaseRegion(row, pack));
    // The marker search proves the server this lease's own (only a row carrying its exact
    // marker is returned): a server it finds rides the teardown below.
    if (id !== null && row.serverProven !== 1)
      this.sql.exec('UPDATE leases SET serverProven = 1 WHERE leaseId = ?', row.leaseId);
    const unfinished = id !== null && postCreateSteps(pack) > 0;
    if (unfinished) {
      // The server exists but its steps never finished (on a Relay before 2.5.0, never
      // provably). They are not re-run, because that would mean keeping the caller's user
      // data: the server is deleted with the lease's own recipe.
      this.storage.transactionSync(() => {
        this.sql.exec('UPDATE servers SET id = ? WHERE name = ?', id, row.serverName);
        this.sql.exec(
          `UPDATE leases SET serverId = ?, state = 'deleting', nextAttemptAt = ?,
            lastError = COALESCE(lastError, 'create_outcome_unknown'),
            lastErrorAt = COALESCE(lastErrorAt, ?)
            WHERE leaseId = ?`,
          id,
          this.clock.now(),
          this.clock.now(),
          row.leaseId,
        );
      });
    } else if (id) this.setServer(row.leaseId, row.serverName, id, 'active');
    else if (row.createRejected) this.finish(row, 'failed');
    else
      this.sql.exec(
        'UPDATE leases SET nextAttemptAt = ? WHERE leaseId = ?',
        this.clock.now() + recoveryMs,
        row.leaseId,
      );
  }

  /**
   * A lease that has been in error for over an hour moves once to the currently loaded
   * pack, which lets a customer repair a broken recipe by deploying a new pack. The
   * stored teardown state is keyed by recipe version, so the new recipe starts at step
   * one by construction.
   */
  private repairPack(row: LeaseRow) {
    const current = this.packs.current();
    if (!current || row.packRepairedAt !== null) return;
    const now = this.clock.now();
    if (row.lastError === null || row.lastErrorAt === null) return;
    if (now - row.lastErrorAt < 60 * 60 * 1000) return;
    // A different provider is a different native API and recipe. Moving the lease there
    // could report absence for, or delete, a different resource.
    if (row.provider !== null && row.provider !== current.pack.id) return;
    if (this.packs.store.hashFor(row.leaseId) === current.hash) return;
    this.packs.store.move(row.leaseId, current.hash);
    this.sql.exec(
      'UPDATE leases SET packRepairedAt = ?, lastError = NULL, lastErrorAt = NULL WHERE leaseId = ?',
      now,
      row.leaseId,
    );
  }

  /**
   * Keep what one teardown attempt concluded: the dependencies it proved are the lease's
   * own (so a later attempt or a later delete never re-reads them) and the items it left in
   * place (so the lease's final state names them). Both are unions: an attempt never
   * widens what it may delete, only records what it proved.
   */
  private rememberTeardown(leaseId: string, owned?: string[], retained?: string[]) {
    if (!owned?.length && !retained?.length) return;
    const stored = this.get(leaseId);
    if (!stored) return;
    const merge = (previous: string | null, next?: string[]) =>
      [...new Set([...storedItems(previous), ...(next ?? [])])].sort();
    this.sql.exec(
      'UPDATE leases SET teardownOwned = ?, teardownRetained = ? WHERE leaseId = ?',
      JSON.stringify(merge(stored.teardownOwned, owned)),
      JSON.stringify(merge(stored.teardownRetained, retained)),
      leaseId,
    );
  }

  /**
   * Drop the dependencies this attempt took through their delete. The recipe moves past an
   * item only once its own `404` proved it gone, so every item behind the progress cursor is
   * deleted, whatever an earlier attempt noted while a delete of it was still failing: a
   * volume that is gone is never named as a kept one.
   */
  private forgetDeleted(leaseId: string, progress: TeardownState) {
    const kept = storedItems(this.get(leaseId)?.teardownRetained ?? null);
    if (!kept.length) return;
    const pack =
      (this.packs.store.hashFor(leaseId) === null
        ? undefined
        : this.packs.store.stored(this.packs.store.hashFor(leaseId)!)) ?? this.packs.current()?.pack;
    const steps = pack?.teardown.steps ?? [];
    const deleted = new Set<string>();
    for (let step = 0; step < progress.step; step += 1) {
      const forEach = steps[step]?.forEach;
      if (!forEach) continue;
      const source = progress.responses?.[String(forEach.fromStep)];
      const value = pointer(source, forEach.pointer);
      const rows =
        forEach.sourceKind === 'object-values'
          ? value !== null && typeof value === 'object' && !Array.isArray(value)
            ? Object.entries(value as Record<string, unknown>)
                .filter(([key]) => !forEach.skipKeyPrefix || !key.startsWith(forEach.skipKeyPrefix))
                .map(([, row]) => row)
            : null
          : Array.isArray(value)
            ? value
            : null;
      for (const row of rows ?? []) {
        const id = forEach.idPointer === null ? row : pointer(row, forEach.idPointer);
        if (typeof id === 'string' && id !== '') deleted.add(id);
      }
    }
    const remaining = kept.filter((entry) => !deleted.has(entry.slice(entry.indexOf(':') + 1)));
    if (remaining.length === kept.length) return;
    this.sql.exec(
      'UPDATE leases SET teardownRetained = ? WHERE leaseId = ?',
      JSON.stringify(remaining),
      leaseId,
    );
  }

  private async remove(
    row: LeaseRow,
    emergency: { onSkipped?: (dependency: string) => void; onUnownedServer?: () => void } = {},
  ): Promise<number | null> {
    const refreshed = this.get(row.leaseId) ?? row;
    const pack = this.packFor(refreshed);
    // The snapshot must never authorize provider I/O against another provider's API.
    if (refreshed.provider !== null && pack.id !== refreshed.provider)
      throw new ProviderError('pack_provider_mismatch');
    const region = this.leaseRegion(refreshed, pack);
    const id = refreshed.serverId ?? (await this.findByMarker(pack, refreshed.leaseId, region));
    if (!id) {
      this.finish(refreshed, refreshed.createRejected && refreshed.deleteRequestedAt === null ? 'failed' : 'deleted');
      return null;
    }
    // A server is proven this lease's own by a recorded fact, never by a guess:
    // - `server_proven = 1`, written in the same write that made the lease `active` (its
    //   post-create steps ran on exactly the server the create answer named), or by an
    //   earlier proof the live marker agreed with;
    // - `server_proven = 1` on a `creating` row: the create answer named this server (a
    //   settled operation), so the lease's own receipt proves it even though its steps may
    //   not have run yet.
    // An `active` row of an earlier release is given that fact when the ledger opens
    // (`leaseMigrations`). A `creating` row nothing proves is never covered: it can be live
    // because a marker was already lost.
    const proven = refreshed.serverProven === 1;
    const key = 'teardown:' + refreshed.leaseId;
    // The recipe's stored progress is read once here, the same way the catch below reads it:
    // a dependency captured in it is named by both, whatever the pass goes on to do.
    const progress = await this.storage.get<TeardownState>(key);
    // What every provider-confirmed dependency the lease owns is, for this run too.
    const ledgerOwned = new Set(storedItems(refreshed.teardownOwned));
    const retained: string[] = [];

    // A different target restarts the recipe for that server from step one.
    if (refreshed.serverId !== null && refreshed.serverId !== id)
      this.setServer(refreshed.leaseId, refreshed.serverName, id, 'deleting');
    else if (refreshed.serverId === null) this.setServer(refreshed.leaseId, refreshed.serverName, id, 'deleting');
    const state = progress ??
      initialTeardownState(id, recipeVersion(pack));
    let outcome;
    try {
      outcome = await runTeardown(
        pack,
        refreshed.leaseId,
        id,
        state,
        // The progress and what the attempt proved are one record in the ledger, not only
        // the recipe's own file: an attempt that fails before its end still names the
        // dependency it was taking through the delete.
        async (next) => {
          await this.storage.put(key, next);
          this.rememberTeardown(refreshed.leaseId, next.owned, next.retained);
        },
        {
          request: (method, path, query, body, action) =>
            this.providerRequest(
              query && Object.keys(query).length ? `${path}?${new URLSearchParams(query)}` : path,
              method,
              body,
              pack,
              action,
            ),
          findMarked: () => this.findByMarker(pack, refreshed.leaseId, region),
          noteMarked: (marked) => this.setServer(refreshed.leaseId, refreshed.serverName, marked, 'deleting'),
          ownsDependency: (kind, value) =>
            (kind === 'primary_ips' &&
              !!this.sql.exec('SELECT 1 FROM primary_ips_owned WHERE id = ?', value).toArray().length) ||
            ledgerOwned.has(`${kind}:${value}`),
          recordDependency: (kind, value) => {
            if (kind === 'primary_ips')
              this.sql.exec('INSERT OR IGNORE INTO primary_ips_owned VALUES (?)', value);
            ledgerOwned.add(`${kind}:${value}`);
          },
          region,
          serverProven: proven,
          // A dependency the recipe could not prove is left where it is and named: the
          // local emergency reap reports it to its operator.
          ...(emergency.onSkipped
            ? {
                noteSkippedDependency: (kind: string, value: string) =>
                  emergency.onSkipped?.(`${kind}:${value}`),
              }
            : {}),
          noteUnownedServer: () => emergency.onUnownedServer?.(),
        },
      );
    } catch (error) {
      if (error instanceof TeardownError) throw new ProviderError(error.code);
      throw error;
    }
    // What this attempt proved is the lease's own, and what it left in place, survive the
    // attempt: a retry does not repeat a provider read it already settled, and the final
    // state names every item the teardown deliberately kept. A dependency this attempt
    // deleted is no longer kept, whatever an earlier attempt recorded: a deleted volume is
    // never reported as a kept one.
    this.rememberTeardown(refreshed.leaseId, outcome.owned, outcome.retained);
    this.forgetDeleted(refreshed.leaseId, state);
    retained.push(...(outcome.retained ?? []));
    if (outcome.halted) {
      // The server does not say it is ours, so it is never deleted on a lease id alone.
      // Keep the server ID and halt reason so the control plane can surface the lease for
      // operator attention instead of misreporting the relay as unreachable.
      await this.storage.delete(key);
      this.finish(row, 'needs_attention', 0, outcome.halted);
      return null;
    }
    if (outcome.retryAfterMs !== null) return outcome.retryAfterMs;
    await this.storage.delete(key);
    const receipt = await this.buildReceipt(id, refreshed, pack);
    const finalRetained = [...new Set([...storedItems(this.get(refreshed.leaseId)?.teardownRetained ?? null), ...retained])].sort();
    // A server that went without the marker its create never wrote is named first: it is
    // the proof a person reading the lease needs, not only where its volumes went.

    const note = outcome.unownedServer
      ? 'teardown_server_unproven'
      : finalRetained.length
        ? 'teardown_unowned_items'
        : undefined;
    this.finish(refreshed, 'deleted', state.skipped.length, note, receipt, finalRetained);
    return null;
  }

  /**
   * Sign the deletion receipt with the relay info key. The caller writes it in the
   * same transaction as the deleted lease, so a crash cannot leave a deleted lease
   * without its proof.
   */
  private async buildReceipt(serverId: string, row: LeaseRow, pack: PolicyPack) {
    const now = this.clock.now();
    const fields = {
      leaseId: row.leaseId,
      serverId,
      createdAt: now,
      deleteRequestedAt: row.deleteRequestedAt,
      absenceConfirmedAt: now,
      packHash: this.packs.store.hashFor(row.leaseId) ?? (await packHash(pack)),
      relayVersion: version,
    };
    return { ...fields, signature: await this.signReceipt(fields) };
  }

  /** The signed receipt for a lease, if the relay deleted it. */
  receipt(leaseId: string) {
    const row = this.sql
      .exec<{
        leaseId: string;
        serverId: string;
        createdAt: number;
        deleteRequestedAt: number | null;
        absenceConfirmedAt: number | null;
        packHash: string;
        relayVersion: string;
        signature: string;
      }>(
        `SELECT leaseId, serverId, createdAt, deleteRequestedAt, absenceConfirmedAt,
          packHash, relayVersion, signature FROM receipts WHERE leaseId = ?`,
        leaseId,
      )
      .toArray()[0];
    if (!row) return null;
    const { signature, ...receipt } = row;
    return { receipt, signature };
  }

  /**
   * The `kind:id` items of the stored teardown in flight: the dependency the recipe was
   * taking through a delete when an attempt failed. A recipe's `forEach` delete counts only
   * when its ownership check has settled that item's possession — a recorded own item
   * (`owned`) or a recorded leave (`retained`) — so an item nobody proved yet is never
   * named as the lease's.
   */
  // The stored teardown progress of an attempt is read synchronously from the same ledger the
  // recipe just ran on (the alarm is one invocation), so a lease whose attempt failed still
  // names the item that attempt was working on until the item's own delete settles.
  private async dependencyItems(leaseId: string): Promise<string[]> {
    const hash = this.packs.store.hashFor(leaseId);
    const pack =
      (hash === null ? undefined : this.packs.store.stored(hash)) ?? this.packs.current()?.pack;
    const progress = await this.storage.get<TeardownState>('teardown:' + leaseId);
    const item = progress?.items?.[progress.item];
    if (!pack || !progress || item === undefined) return [];
    const step = pack.teardown.steps[progress.step];
    if (!step?.forEach) return [];
    // The kind the recipe names an item with, by its guard's collection or its own route.
    const guards = pack.teardown.guards ?? [];
    const guard = guards
      .map((candidate, index) => ({ candidate, index }))
      .find(
        ({ candidate }) =>
          candidate.devicePointer !== undefined &&
          candidate.serverIdPointer === step.forEach!.pointer,
      );
    const segment =
      step.pathTemplate
        .split('/')
        .filter((part) => part && !part.startsWith('{'))
        .at(-1) ?? '';
    const kind = guard
      ? guardKind(guard.candidate, guard.index)
      : segment.replace(/[^a-z0-9_]/gi, '_').toLowerCase() || 'items';
    const named = `${kind}:${item}`;
    return (progress.owned ?? []).includes(named) || (progress.retained ?? []).includes(named)
      ? [named]
      : [];
  }

  private async reap(row: LeaseRow, now: number) {
    this.repairPack(row);
    // A `creating` lease whose TTL has passed is torn down like any other: the condition is
    // the deadline read now, never one shared with a slower row of the same pass.
    const recovering = row.state === 'creating' && row.expiresAt > this.clock.now();
    const delay = recovering
      ? recoveryMs
      : retryMs[Math.min(row.deleteAttempts, retryMs.length - 1)]!;
    // A crash during provider I/O must leave this lease scheduled for another attempt.
    if (!recovering)
      this.sql.exec(
        `UPDATE leases SET state = 'deleting', deleteAttempts = deleteAttempts + 1,
          nextAttemptAt = ? WHERE leaseId = ?`,
        now + delay,
        row.leaseId,
      );
    try {
      if (recovering) {
        await this.recover(row);
      } else {
        const pending = await this.remove(row);
        if (pending !== null)
          this.sql.exec(
            'UPDATE leases SET nextAttemptAt = ?, lastError = NULL WHERE leaseId = ?',
            this.clock.now() + pending,
            row.leaseId,
          );
      }
      return null;
    } catch (error) {
      if (!(error instanceof ProviderError)) throw error;
      const code = error.code;
      // The answer that keeps failing never settles the lease: every pass stays `deleting`
      // and is tried again. The step the attempt was working on is named by what it
      // answered (a refused server delete, a refused absence read, a delete inside the
      // recipe when the timing of its reads hid it), and the dependency the recipe was
      // taking through a delete is carried into the row as it stands, so a lease that keeps
      // failing names its item: its state, its next attempt and its prune time are left
      // exactly as the attempt left them.
      const inFlight = await this.dependencyItems(row.leaseId);
      if (inFlight.length) {
        this.sql.exec(
          'UPDATE leases SET teardownRetained = ? WHERE leaseId = ?',
          JSON.stringify([...new Set([...storedItems(row.teardownRetained), ...inFlight])].sort()),
          row.leaseId,
        );
      }
      this.sql.exec(
        'UPDATE leases SET nextAttemptAt = ?, lastError = ?, lastErrorAt = ? WHERE leaseId = ?',
        this.clock.now() + delay,
        code,
        this.clock.now(),
        row.leaseId,
      );
      return code;
    }
  }

  /**
   * Run due leases. A Durable Object invocation processes one small batch; the Node
   * startup sweep passes `attempted` and `until` so every lease is tried at most once
   * inside a bounded wall-time budget. Returns how many leases this call attempted.
   */
  async alarm(
    { attempted, until }: { attempted?: Set<string>; until?: number } = {},
  ): Promise<number> {
    const now = this.clock.now();
    let error: string | null = null;
    let retryFloor = 0;
    let ran = 0;
    try {
      this.sql.exec('DELETE FROM leases WHERE dueAt <= ? AND pruneAt IS NOT NULL', now);
      // Receipts outlive lease rows; the strict `<` keeps a receipt for one more tick
      // than the lease row that shares its deletion timestamp.
      this.sql.exec('DELETE FROM receipts WHERE createdAt < ?', now - retentionMs);
      // Read more than one batch so a sweep can skip leases it already tried.
      const due = this.sql
        .exec<LeaseRow>('SELECT * FROM leases WHERE dueAt <= ? ORDER BY dueAt LIMIT 128', now)
        .toArray();
      for (const row of due) {
        // Never start new provider work after the sweep budget; in-flight calls are
        // aborted by the caller's signal.
        if (until !== undefined && Date.now() >= until) break;
        if (attempted?.has(row.leaseId)) continue;
        if (ran >= 4) break;
        attempted?.add(row.leaseId);
        ran += 1;
        const result = await this.reap(row, this.clock.now());
        error ??= result;
      }
    } catch {
      error = 'reaper_failed';
      retryFloor = this.clock.now() + recoveryMs;
    } finally {
      try {
        await this.schedule(retryFloor);
      } catch (cause) {
        error = 'lease_alarm_unavailable';
        throw cause;
      } finally {
        await this.storage.put('lease-reaper', { lastReaperRunAt: now, lastReaperError: error });
      }
    }
    return ran;
  }

  /** Re-arm from the ledger without doing provider work. */
  async reschedule(force = false) {
    await this.schedule(0, force);
  }
}
