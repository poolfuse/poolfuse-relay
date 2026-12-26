import type { PolicyPack } from './packs/schema';
import { id, uuid } from './packs/patterns';
import { pointer } from './pointer';
import { classifiedCreateFailure } from './refusal';
import { coNamedDiskMatchesLease, matchesLeaseName, regionPlaceholder } from './policy';

type Json = Record<string, unknown>;

/** Progress survives an alarm restart; every field is committed after each provider call. */
export type TeardownState = {
  /** The exact server and recipe this progress belongs to; a mismatch restarts at step one. */
  serverId: string;
  recipeVersion: string;
  step: number;
  items: string[] | null;
  item: number;
  skipped: string[];
  waitingSince: number | null;
  responses: Record<string, unknown>;
  missing: number[];
  /**
   * Dependencies the recipe proved are the lease's own: a marker on the item's own
   * document, or a volume the server itself names as one of its devices. They ride the
   * teardown; anything else the recipe meets is reported and left where it is.
   */
  owned?: string[];
  /**
   * Items the recipe deliberately left in place (`kind:id`), so the final state names what
   * stayed. This is a note, never a stop.
   */
  retained?: string[];
  /** The server was deleted although its own read never showed this lease's marker. */
  unowned?: boolean;
  /** Progress through `teardown.postDeletePurge`, persisted across alarm restarts. */
  purgeStep?: number;
  purgeItems?: string[] | null;
  purgeItem?: number;
};

export type TeardownOutcome = {
  retryAfterMs: number | null;
  halted?: string;
  /** The items this teardown deliberately left in place (`kind:id`), named in the lease. */
  retained?: string[];
  /** The items this teardown proved are the lease's own (`kind:id`), kept for later attempts. */
  owned?: string[];
  /** The server was deleted although no read found this lease's marker on it. */
  unownedServer?: boolean;
};

export type TeardownIO = {
  request(
    method: string,
    path: string,
    query?: Record<string, string>,
    body?: Json,
    /** The native action a query API step declares. */
    action?: string,
  ): Promise<Response>;
  findMarked(): Promise<string | null>;
  noteMarked(id: string): void;
  /** Whether the relay ledger records this dependency as created by the lease. */
  ownsDependency(kind: string, id: string): boolean;
  /** Record a dependency the pack's adoption read proved is bound to this lease. */
  recordDependency(kind: string, id: string): void;
  /**
   * The lease proved this server is its own BEFORE its teardown began: the create receipt
   * named it, a read proved the lease marker on it, or the marker search found it. The recipe
   * still reads the live marker and deletes on the marker when it is there; but a marker the
   * provider will never report again (a create answer that was lost before the boot volume
   * was tagged) is not evidence of another person's server, so the delete proceeds and the
   * absence proof still decides. A server nothing proved is never deleted without a live
   * marker: a lease id alone is not ownership.
   */
  serverProven?: boolean;
  /** Report a dependency the emergency teardown deliberately left untouched. */
  noteSkippedDependency?(kind: string, id: string): void;
  /**
   * Called when the recipe deletes a server the provider does not say carries this lease's
   * marker (the lease proved it before, so the marker a lost create never wrote is no
   * reason to keep it). The lease's final state then says the server went without one.
   */
  noteUnownedServer?(): void;
  /** The region the lease was placed in, rendered into `{region}` templates. */
  region?: string | null;
};

/** A recipe failure that the lease ledger treats like a provider failure. */
export class TeardownError extends Error {
  constructor(readonly code: string) {
    super(code);
  }
}

export function initialTeardownState(serverId = '', recipeVersion = ''): TeardownState {
  return {
    serverId,
    recipeVersion,
    step: 0,
    items: null,
    item: 0,
    skipped: [],
    waitingSince: null,
    responses: {},
    missing: [],
    owned: [],
    retained: [],
    purgeStep: 0,
    purgeItems: null,
    purgeItem: 0,
  };
}

/** Stable identity of the recipe and the pack revision that produced it. */
export function recipeVersion(pack: PolicyPack): string {
  const value = JSON.stringify(pack.teardown);
  let hash = 5381;
  for (let index = 0; index < value.length; index++)
    hash = (((hash << 5) + hash) ^ value.charCodeAt(index)) >>> 0;
  return `${pack.id}@${pack.version}:${hash.toString(16)}`;
}

/** Forget every recipe observation while keeping the bound server and recipe version. */
function resetRecipe(state: TeardownState) {
  Object.assign(state, initialTeardownState(state.serverId, state.recipeVersion));
}

function record(value: unknown): Json | null {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Json) : null;
}

function statusError(status: number) {
  return new TeardownError(
    status === 401 || status === 403 ? 'provider_unauthorized' : 'provider_unavailable',
  );
}

/**
 * The one answer that says a delete can never be completed by this relay for this item:
 * the item is not there any more. Every other answer means the delete may still succeed —
 * a rate limit (`429`), a credential the operator can repair (`401`, `403`), a timeout or
 * `5xx`, or a `4xx` the provider documents for a state that clears (a volume still
 * attached, a server still running) — so it is retried without end on the ledger's
 * backoff, which never puts two attempts more than 15 minutes apart, and never turned into
 * a permanent silence about a resource that keeps billing.
 */
function gone(status: number) {
  return status === 404;
}

/**
 * An answer on a delete step or its proof read that is not a result and not a `404`: read
 * out of the pack's own `createErrors` table like every other native error, so the
 * provider's body decides capacity, quota or a plain refusal, and nothing about an error
 * body is guessed here.
 */
async function refusal(pack: PolicyPack, response: Response) {
  // A body that never finishes must not hold up the attempt: the answer's status is
  // already known, and that is what an unclassified failure is named by.
  const failure = await Promise.race([
    response.clone().json().catch(() => null),
    new Promise((resolve) => setTimeout(() => resolve(null), 5_000)),
  ]);
  return classifiedCreateFailure(pack, response.status, record(failure)) ?? statusReason(response.status);
}

/** A refused item delete, named by the answer the provider kept giving. */
async function failedDelete(pack: PolicyPack, response: Response) {
  return new TeardownError(`provider_delete_${await refusal(pack, response)}`);
}

/**
 * The status class a delete that was never classified by the pack states, so a lease that
 * keeps retrying names what an operator has to look at (`rate_limited`, `credentials`,
 * `answers_<status>`) in its `lastError` instead of only naming the relay.
 */
function statusReason(status: number) {
  return status === 429
    ? 'rate_limited'
    : status === 401 || status === 403
      ? 'credentials'
      : status === 408
        ? 'timeout'
        : status >= 500
          ? 'unavailable'
          : `answers_${status}`;
}

/**
 * Fill only the placeholders the recipe schema permits. Every substituted id must
 * match the pack's native identifier format, so a provider value cannot alter the path.
 */
export function renderTemplate(
  template: string,
  values: { id?: string; item?: string; region?: string | null },
  pattern: RegExp,
) {
  const path = template.replace(/\{([a-z]+)\}/g, (_, name: string) => {
    if (name === 'region') {
      const region = regionPlaceholder(values.region);
      if (region === null) throw new TeardownError('teardown_region');
      return region;
    }
    if (name !== 'id' && name !== 'item') throw new TeardownError('teardown_template');
    const value = values[name];
    if (!value || !pattern.test(value)) throw new TeardownError('teardown_identifier');
    return encodeURIComponent(value);
  });
  if (/[{}]/.test(path) || !path.startsWith('/')) throw new TeardownError('teardown_template');
  return path;
}

/**
 * Render one declared query value. A constant value is used as written; a value with a
 * placeholder is rendered like a path, so `{region}` scopes the query too.
 */
function renderQueryValue(
  value: string,
  values: { id?: string; item?: string; region?: string | null },
  pattern: RegExp,
): string {
  if (value.indexOf('{') === -1) return value;
  let out = '';
  let index = 0;
  for (;;) {
    const open = value.indexOf('{', index);
    if (open === -1) return out + value.slice(index);
    const close = value.indexOf('}', open);
    if (close === -1) throw new TeardownError('teardown_template');
    out += value.slice(index, open);
    const name = value.slice(open + 1, close);
    if (name === 'region') {
      const region = regionPlaceholder(values.region);
      if (region === null) throw new TeardownError('teardown_region');
      out += region;
    } else if (name === 'id' || name === 'item') {
      const identifier = values[name];
      if (!identifier || !pattern.test(identifier)) throw new TeardownError('teardown_identifier');
      out += encodeURIComponent(identifier);
    } else if (name.indexOf(':') !== -1) {
      // A typed form is not a query placeholder: it is the caller's own opaque value.
      out += value.slice(open, close + 1);
    } else throw new TeardownError('teardown_template');
    index = close + 1;
  }
}

/**
 * Render the values of a declared query, so `{region}` scopes it too. A placeholder a
 * query cannot carry is refused, exactly like a path template.
 */
function renderQuery(
  query: Record<string, string> | undefined,
  values: { id?: string; item?: string; region?: string | null },
  pattern: RegExp,
): Record<string, string> | undefined {
  if (!query) return undefined;
  return Object.fromEntries(
    Object.entries(query).map(([key, value]) => [key, renderQueryValue(value, values, pattern)]),
  );
}

/**
 * Whether a `200` absence read is the declared tombstone: its body must parse, the
 * declared pointer must carry a string, and that string must be one terminal value.
 */
async function terminalAbsence(
  absence: PolicyPack['teardown']['absence'],
  response: Response,
): Promise<boolean> {
  if (absence.kind !== 'status' || absence.terminalStates === undefined) return false;
  const body = await response.json().catch(() => null);
  if (body === null || typeof body !== 'object') return false;
  const state = pointer(body, absence.terminalStates.pointer);
  return typeof state === 'string' && absence.terminalStates.values.includes(state);
}

/**
 * The rows one `forEach` step iterates: an array (the default), or the values of a keyed
 * object whose bookkeeping keys (a `skipKeyPrefix`) are not resources. Null otherwise.
 */
function forEachRows(
  source: unknown,
  forEach: NonNullable<PolicyPack['teardown']['steps'][number]['forEach']>,
) {
  const value = pointer(source, forEach.pointer);
  if (forEach.sourceKind === 'object-values') {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) return null;
    const prefix = forEach.skipKeyPrefix ?? '';
    return Object.entries(value as Record<string, unknown>)
      .filter(([key]) => prefix === '' || !key.startsWith(prefix))
      .map(([, row]) => row);
  }
  return Array.isArray(value) ? value : null;
}

/**
 * The dependency kind a guard collection stands for: its route's last literal segment,
 * or its position when the route carries no name. The ledger records ownership by kind.
 */
export function guardKind(
  guard: NonNullable<PolicyPack['teardown']['guards']>[number],
  index: number,
) {
  const segment = guard.pathTemplate.split('/').filter((part) => part && !part.startsWith('{')).at(-1) ?? '';
  const kind = segment.replace(/[^a-z0-9_]/gi, '_').toLowerCase();
  return kind || `guard_${index}`;
}

type OwnershipCheck = PolicyPack['teardown']['steps'][number]['forEach'] extends infer ForEach
  ? ForEach extends { ownership: infer Owner }
    ? Owner
    : never
  : never;

function markerValues(value: unknown, check: OwnershipCheck): string[] | null {
  const raw = pointer(value, check.pointer);
  if (check.kind === 'name') return typeof raw === 'string' ? [raw] : null;
  // The schema requires a key for every collection marker.
  const key = check.key ?? '';
  if (check.kind === 'tags') {
    if (!Array.isArray(raw)) return null;
    return raw
      .filter((tag): tag is string => typeof tag === 'string' && tag.startsWith(key + ':'))
      .map((tag) => tag.slice(key.length + 1));
  }
  if (check.kind === 'labels') {
    const row = record(raw);
    return row && typeof row[key] === 'string' ? [row[key] as string] : null;
  }
  if (!Array.isArray(raw)) return null;
  const values: string[] = [];
  for (const item of raw) {
    const row = record(item);
    if (!row) return null;
    if (row.key === key) {
      if (typeof row.value !== 'string') return null;
      values.push(row.value);
    }
  }
  return values;
}

/** Recursively interpolate `{id}`, `{item}` and `{region}` inside a template JSON value. */
function renderBodyValue(
  value: unknown,
  values: { id?: string; item?: string; region?: string | null },
  pattern: RegExp,
): unknown {
  if (typeof value === 'string') {
    if (!value.includes('{')) return value;
    return value.replace(/\{([a-z]+)\}/g, (_, name: string) => {
      if (name === 'region') {
        const region = regionPlaceholder(values.region);
        if (region === null) throw new TeardownError('teardown_region');
        return region;
      }
      if (name !== 'id' && name !== 'item') throw new TeardownError('teardown_template');
      const identifier = values[name];
      if (!identifier || !pattern.test(identifier)) throw new TeardownError('teardown_identifier');
      return identifier;
    });
  }
  if (Array.isArray(value)) return value.map((entry) => renderBodyValue(entry, values, pattern));
  if (value !== null && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value as Record<string, unknown>).map(([key, entry]) => [
        key,
        renderBodyValue(entry, values, pattern),
      ]),
    );
  }
  return value;
}

function renderBody(
  body: Json | undefined,
  values: { id?: string; item?: string; region?: string | null },
  pattern: RegExp,
): Json | undefined {
  if (!body) return undefined;
  return renderBodyValue(body, values, pattern) as Json;
}

/** Match an error code exactly, or by AWS JSON-RPC `namespace#Code` suffix when expected omits `#`. */
export function matchesTypedCode(observed: unknown, expected: readonly string[]): boolean {
  if (typeof observed !== 'string' || observed === '') return false;
  return expected.some(
    (code) => observed === code || (!code.includes('#') && observed.endsWith(`#${code}`)),
  );
}

/**
 * Duplicate markers fail closed: exactly one value must name this lease. A name marker
 * compares the row's name field against the lease's exact safe name (`mcbp-lease-<id>` or
 * `mcbp-<ownerDigest12>-<leaseId>`), and optionally a co-named boot disk suffix on item checks.
 */
export function ownsMarker(value: unknown, check: OwnershipCheck, leaseId: string) {
  const values = markerValues(value, check);
  if (!values || values.length !== 1) return false;
  if (check.kind !== 'name') return values[0] === leaseId;
  const allowCoNamed = 'coNamedSuffix' in check && check.coNamedSuffix === true;
  return allowCoNamed
    ? coNamedDiskMatchesLease(values[0]!, leaseId)
    : matchesLeaseName(values[0]!, leaseId);
}

function pathOf(path: string, query?: Record<string, string>) {
  return query && Object.keys(query).length ? `${path}?${new URLSearchParams(query)}` : path;
}

async function json(response: Response) {
  try {
    return (await response.json()) as unknown;
  } catch {
    throw new TeardownError('provider_response');
  }
}

/**
 * Run one attempt of the pack's teardown recipe. Returns a poll delay when a wait
 * is still settling; returns `null` only after the absence proof passes.
 */
export async function runTeardown(
  pack: PolicyPack,
  leaseId: string,
  serverId: string,
  state: TeardownState,
  save: (state: TeardownState) => Promise<void>,
  io: TeardownIO,
): Promise<TeardownOutcome> {
  const recipe = pack.teardown;
  // A teardown path carries a server id or a dependency id (a volume, an address, an
  // image). Both are bounded by the patterns the pack itself declares, never by a guess.
  const identifiers = new RegExp(
    `^(?:(?:${pack.lease.serverIdPattern})|(?:${pack.rules.volumeId === 'numeric' ? id : uuid}))$`,
  );

  const steps = recipe.steps;
  const version = recipeVersion(pack);
  const region = io.region ?? null;

  // Progress is meaningless for another server or another recipe: restart at step one.
  if (
    (state.serverId !== '' && state.serverId !== serverId) ||
    (state.recipeVersion !== '' && state.recipeVersion !== version)
  )
    resetRecipe(state);
  if (state.serverId !== serverId || state.recipeVersion !== version) {
    state.serverId = serverId;
    state.recipeVersion = version;
    await save(state);
  }

  /**
   * Adopt a dependency that predates the relay ledger only when the pack's own read
   * proves every expected value, including the exact server assignee.
   */
  const adoptDependency = async (
    dependency: NonNullable<PolicyPack['teardown']['cascade']>[number],
    id: string,
  ) => {
    const rule = dependency.adoptIf;
    if (!rule) return false;
    const checkPath = renderTemplate(rule.pathTemplate, { item: id }, identifiers);
    const response = await io.request('GET', checkPath);
    if (response.status === 404) {
      await response.body?.cancel();
      return false;
    }
    if (!response.ok) {
      await response.body?.cancel();
      throw statusError(response.status);
    }
    const value = await json(response);
    const adopted = rule.checks.every((check) => {
      const observed = pointer(value, check.pointer);
      return check.equalsServer ? String(observed) === serverId : observed === check.equals;
    });
    if (adopted) io.recordDependency(dependency.kind, id);
    return adopted;
  };

  /** Whether the server went without a live marker on it, in this attempt or an earlier one. */
  let unownedServer = state.unowned === true;

  /**
   * Note a dependency the recipe leaves where it is, so the lease's final state names what
   * stayed. A leave is never a stop: nothing this method notes can keep the server alive.
   */
  const leave = async (kind: string, item: string) => {
    const id = kind + ':' + item;
    const retained = (state.retained ??= []);
    if (retained.includes(id)) return;
    retained.push(id);
    io.noteSkippedDependency?.(kind, item);
    await save(state);
  };

  /** Whether the recipe proved this item is the lease's own in an earlier attempt. */
  const proven = (kind: string, item: string) => (state.owned ?? []).includes(kind + ':' + item);
  /**
   * The server's own read found no marker although the lease proved the server is hers: the
   * final state says the delete went without one. Saved at once, so a wait or a later retry
   * never loses it.
   */
  const markUnowned = async () => {
    unownedServer = true;
    if (state.unowned === true) return;
    state.unowned = true;
    await save(state);
  };

  /**
   * Record an item the recipe proved is the lease's own, so a later attempt never refuses a
   * delete over a marker the provider has already stopped reporting. The recorded items are
   * handed back to the ledger with every outcome.
   */
  const markOwned = async (kind: string, item: string) => {
    const id = kind + ':' + item;
    const owned = (state.owned ??= []);
    if (owned.includes(id)) return;
    owned.push(id);
    await save(state);
  };

  /**
   * The item ids a captured server row names in its own device map, when the pack declares
   * that field (`teardown.devices`). Empty when the pack declares none.
   */
  const capturedDevices = (captured: unknown) => {
    const field = recipe.devices;
    if (!field) return [];
    for (const path of field.rows ?? [field.pointer]) {
      const value = pointer(captured, path);
      if (value === null || typeof value !== 'object' || Array.isArray(value)) continue;
      const prefix = field.skipKeyPrefix ?? '';
      return Object.entries(value as Record<string, unknown>)
        .filter(([key]) => prefix === '' || !key.startsWith(prefix))
        .map(([, row]) => String(pointer(row, field.idPointer) ?? ''))
        .filter((id) => id !== '');
    }
    return [];
  };

  /**
   * Re-read the exact server and prove the live marker before a mutation.
   *
   * Nothing that is PROVEN ours may keep the server alive past its TTL or `DELETE`: a
   * dependency the recipe cannot prove is the lease's own is reported and left in place,
   * and the server is still deleted. The only stop is a server that was never proved this
   * lease's own and does not say so now. A server the lease proved before its teardown
   * began is never stopped by that read: its marker is compared when the provider reports
   * one, its delete and its absence proof still decide, and the server row it answered is
   * returned so a later step that captures it need not re-read a vanishing server.
   */
  const verifyOwnership = async (): Promise<{
    halt: string | null;
    observed: unknown;
    /** The server was proven ours although the live marker was not there. */
    unproven?: boolean;
  }> => {
    const ownership = recipe.ownership;
    if (!ownership) return { halt: null, observed: null };
    const checkPath = renderTemplate(ownership.pathTemplate, { id: serverId, region }, identifiers);
    const check = await io.request(
      'GET',
      pathOf(checkPath, renderQuery(ownership.query, { id: serverId, region }, identifiers)),
    );
    // A vanished server cannot lose its marker; the idempotent step and absence proof follow.
    if (check.status === 404) {
      await check.body?.cancel();
      return { halt: null, observed: null };
    }
    if (!check.ok) {
      await check.body?.cancel();
      throw statusError(check.status);
    }
    const value = await json(check);

    // The server was proven the lease's own before this teardown began: the provider has
    // simply stopped reporting a marker it was told to carry. Deleted without one, the
    // lease's final state says so.
    const unproven = !ownsMarker(value, ownership, leaseId);;
    if (unproven) {
      if (!io.serverProven)
        return { halt: 'teardown_ownership_lost', observed: value };
      io.noteUnownedServer?.();
      await markUnowned();
    }
    await ownedDependencies(value);
    // A dependency is never proven by the marker alone: it is the item's OWN document
    // (or the captured server row's own device map) that says so. A dependency someone else
    // attached after the create is left in place and reported, and never stops the delete.
    for (const [index, guard] of (recipe.guards ?? []).entries()) {
      const kind = guardKind(guard, index);
      const path = renderTemplate(guard.pathTemplate, { region }, identifiers);
      const response = await io.request(
        'GET',
        pathOf(path, renderQuery(guard.query, { region }, identifiers)),
      );
      if (!response.ok) {
        await response.body?.cancel();
        throw statusError(response.status);
      }
      const rows = pointer(await json(response), guard.collectionPointer);
      if (!Array.isArray(rows)) throw new TeardownError('provider_response');
      for (const row of rows) {
        const row_ = record(row);
        const id = pointer(row_, guard.serverIdPointer);
        if (id == null || String(id) !== serverId) continue;
        // The item's own id, never the server's: a customer looks for what stayed by this id.
        const item = pointer(row_, guard.idPointer ?? '/id');
        if (item == null || item === '') throw new TeardownError('provider_response');
        const dependency = String(item);
        if (proven(kind, dependency)) continue;
        if (io.ownsDependency(kind, dependency)) continue;
        if (!guard.ownership) {
          // No marker rule: the collection itself is the proof, as before.
          await leave(kind, dependency);
          continue;
        }
        // Read the item's own document: a collection the relay serves may be narrowed to
        // the rows carrying its guardrail label, so only the document can say whether a
        // volume is this lease's own.
        const documentPath = renderTemplate(
          guard.ownership.readTemplate ?? guard.ownership.pathTemplate,
          { item: dependency, region },
          identifiers,
        );
        const document = await io.request(
          'GET',
          pathOf(documentPath, renderQuery(guard.ownership.query, { region }, identifiers)),
        );
        if (document.status === 404) {
          await document.body?.cancel();
          continue;
        }
        if (!document.ok) {
          await document.body?.cancel();
          throw statusError(document.status);
        }
        const document_ = await json(document);
        if (
          ownsMarker(document_, { ...guard.ownership, pointer: guard.ownership.field }, leaseId)
        ) {
          await markOwned(kind, dependency);
          continue;
        }
        await leave(kind, dependency);
      }
    }
    for (const dependency of recipe.cascade ?? []) {
      const id = pointer(value, dependency.pointer);
      if (id == null) continue;
      const dependencyId = String(id);
      if (proven(dependency.kind, dependencyId) || io.ownsDependency(dependency.kind, dependencyId))
        continue;
      if (await adoptDependency(dependency, dependencyId)) continue;
      // A dependency the native delete would cascade into stays with the customer: the
      // lease-marked server is still deleted and the receipt names what stayed.
      await leave(dependency.kind, dependencyId);
    }
    return { halt: null, observed: value, ...(unproven ? { unproven: true } : {}) };
  };

  /**
   * Record the devices the server row names as the lease's own. The provider itself says
   * which volume fills each device of this server, so a volume it put there for the create
   * is ours even when the create answer was lost and its tag was never written.
   */
  const ownedDependencies = async (observed: unknown) => {
    const devices = capturedDevices(observed);
    for (const value of devices) await markOwned('devices', value);
  };

  /**
   * The kind a `forEach` step's captured items belong to: the guard collection that serves
   * its captured server field (the devices a guard's `serverIdPointer` reads), or its own
   * path's last literal segment when the pack declares no guard for it.
   */
  const capturedKind = (step: NonNullable<PolicyPack['teardown']['steps']>[number]) => {
    const source = step.forEach?.pointer;
    const guards = recipe.guards ?? [];
    for (const [index, guard] of guards.entries()) {
      if (guard.devicePointer === undefined || guard.serverIdPointer !== source) continue;
      return guardKind(guard, index);
    }
    const segment = step.pathTemplate.split('/').filter((part) => part && !part.startsWith('{')).at(-1) ?? '';
    return segment.replace(/[^a-z0-9_]/gi, '_').toLowerCase() || 'items';
  };


  /** What the recipe leaves behind, for the lease's own final state. */
  const outcome = (retryAfterMs: number | null, halted?: string): TeardownOutcome => {
    const retained = (state.retained ?? []).slice().sort();
    const owned = (state.owned ?? []).slice().sort();
    return {
      retryAfterMs,
      ...(halted === undefined ? {} : { halted }),
      ...(retained.length ? { retained } : {}),
      ...(owned.length ? { owned } : {}),
      ...(unownedServer ? { unownedServer: true } : {}),
    };
  };

  /**
   * Prove that the item one `forEach` step deletes is the lease's own before the step may
   * run. The proof is, in order: the recipe's own marker on the item's document in this or
   * an earlier attempt (recorded in the recipe state, so a provider that drops a marker
   * after a delete was ordered is never re-refused), a captured server row whose device map
   * names the item, and finally the item's own marker read. An item proven none of these is
   * never deleted: it is left in place and named.
   */
  const proveOwned = async (
    kind: string,
    item: string,
    check: OwnershipCheck,
  ): Promise<'owned' | 'absent' | 'foreign'> => {
    if (proven(kind, item)) return 'owned';
    const checkPath = renderTemplate(check.pathTemplate, { item, region }, identifiers);
    const response = await io.request(
      'GET',
      pathOf(checkPath, renderQuery(check.query, { item, region }, identifiers)),
    );
    if (response.status === 404) {
      await response.body?.cancel();
      return 'absent';
    }
    if (!response.ok) {
      await response.body?.cancel();
      throw statusError(response.status);
    }
    if (ownsMarker(await json(response), check, leaseId)) {
      await markOwned(kind, item);
      return 'owned';
    }
    return 'foreign';
  };


  const stepIsCaptured = (index: number) =>
    steps.some((candidate) => candidate.forEach?.fromStep === index) ||
    (recipe.postDeletePurge ?? []).some(
      (purge) =>
        purge.forEachFrom?.fromStep === index ||
        (purge.params ?? []).some((param) => param.fromStep === index),
    );

  while (state.step < steps.length) {
    const step = steps[state.step]!;

    if (step.forEach) {
      const forEach = step.forEach;
      if (state.items === null) {
        const source = state.responses[String(forEach.fromStep)];
        if (source === undefined) {
          if (!state.missing.includes(forEach.fromStep))
            throw new TeardownError('teardown_capture_missing');
          state.items = [];
        } else {
          const rows = forEachRows(source, forEach);
          if (rows === null) throw new TeardownError('teardown_capture_missing');
          const items = rows.map((row) => {
            const value = forEach.idPointer === null ? row : pointer(row, forEach.idPointer);
            if (typeof value !== 'string' || !identifiers.test(value))
              throw new TeardownError('teardown_capture_invalid');
            return value;
          });
          state.items = [...new Set(items)];
        }
        state.item = 0;
        await save(state);
      }
      while (state.item < state.items.length) {
        const item = state.items[state.item]!;
        const verdict = await proveOwned(capturedKind(step), item, forEach.ownership);
        // The item is already gone (nothing to delete) or it is not proven the lease's own
        // (the customer attached it after the create): either way it is left in place. A
        // captured device already proven by the server's own read is deleted below.
        if (verdict === 'absent') {
          state.item++;
          await save(state);
          continue;
        }
        if (verdict === 'foreign') {
          await leave(capturedKind(step), item);
          if (!state.skipped.includes(item)) state.skipped.push(item);
          state.item++;
          await save(state);
          continue;
        }
        const checkPath = renderTemplate(forEach.ownership.pathTemplate, { item, region }, identifiers);
        const path = renderTemplate(step.pathTemplate, { item, region }, identifiers);
        const response = await io.request(
          step.method,
          pathOf(path, renderQuery(step.query, { item, region }, identifiers)),
          undefined,
          undefined,
          step.action,
        );
        // A state the step does not expect is retried, never turned into a leave: only a
        // `404` says the delete can never be completed by this relay for this item. A
        // state the provider documents for a condition that clears (`400`/`409` while the
        // volume is still attached, a `429`, a `5xx`, a timeout) may succeed on the next
        // alarm, so it raises a provider error and the ledger retries it without end,
        // naming the error class and the item while the lease stays `deleting` — never
        // `deleted` over an item that still costs money.
        if (!gone(response.status) && !step.expectStatus.includes(response.status)) {
          throw await failedDelete(pack, response);
        }
        // The item is gone, and the delete settles with it.
        if (gone(response.status)) {
          await response.body?.cancel();
          state.item++;
          await save(state);
          continue;
        }
        await response.body?.cancel();
        // Each captured item is proven gone individually, mirroring the adapter's
        // exact-absence checks instead of trusting a cascade acknowledgement. The proof
        // read is held to the same rule as the delete: only its own `404` proves the item
        // gone; a rate limit, a credential answer or an outage on the proof is retried.
        const proof = await io.request('GET', checkPath);
        if (!gone(proof.status)) {
          if (!proof.ok) throw await failedDelete(pack, proof);
          await proof.body?.cancel();
          throw new TeardownError('provider_delete_pending');
        }
        await proof.body?.cancel();
        state.item++;
        await save(state);
      }
      state.step++;
      state.items = null;
      state.item = 0;
      await save(state);
      continue;
    }

    const path = renderTemplate(step.pathTemplate, { id: serverId, region }, identifiers);
    if (state.waitingSince !== null) {
      const wait = step.waitFor!;
      const waitPath = renderTemplate(wait.pathTemplate, { id: serverId, region }, identifiers);
      const response = await io.request('GET', waitPath);
      // A vanished resource satisfies a wait: there is nothing left to settle.
      if (response.status === 404) {
        await response.body?.cancel();
        state.waitingSince = null;
        state.step++;
        await save(state);
        continue;
      }
      if (!response.ok) {
        await response.body?.cancel();
        throw statusError(response.status);
      }
      const observed = pointer(await json(response), wait.pointer);
      if (observed === wait.equals) {
        state.waitingSince = null;
        state.step++;
        await save(state);
        continue;
      }
      if (Date.now() - state.waitingSince >= wait.timeoutSeconds * 1000) {
        // Retry the step on the next alarm; the backoff never puts two attempts more
        // than 15 minutes apart.
        state.waitingSince = null;
        await save(state);
        throw new TeardownError('teardown_wait_timeout');
      }
      await save(state);
      return outcome(wait.intervalSeconds * 1000);
    }

    if (step.method !== 'GET') {
      const verified = await verifyOwnership();
      if (verified.halt) return outcome(null, verified.halt);
    }
    // The recipe's first step is often the capture of the server row; the ownership read
    // that just ran is that same read, so a vanishing server never makes the delete
    // impossible (`teardown_capture_missing`) once the server is proven the lease's own.
    if (step.method === 'GET') {
      const verified = await verifyOwnership();
      if (verified.halt) return outcome(null, verified.halt);
      if (verified.observed !== null) {
        const captured = stepIsCaptured(state.step);
        if (captured) {
          state.responses[state.step] = verified.observed;
          state.missing = state.missing.filter((index) => index !== state.step);
        } else {
          state.missing.push(state.step);
          state.responses = Object.fromEntries(
            Object.entries(state.responses).filter(([index]) => Number(index) !== state.step),
          );
        }
        if (step.waitFor) {
          state.waitingSince = Date.now();
          await save(state);
          continue;
        }
        state.step++;
        await save(state);
        continue;
      }
    }

    const response = await io.request(
      step.method,
      pathOf(path, renderQuery(step.query, { id: serverId, region }, identifiers)),
      undefined,
      step.body,
      step.action,
    );
    if (!step.expectStatus.includes(response.status)) {
      const conflict = step.stateConflict;
      const status = response.status;
      if (!conflict || !conflict.statuses.includes(status)) {
        // A refused mutation (the power-off, the server delete) is named by its answer,
        // exactly like a refused item delete; a refused read never reaches this branch.
        if (step.method !== 'GET') throw await failedDelete(pack, response);
        await response.body?.cancel();
        throw statusError(status);
      }
      // Accept a state-conflict status only when the exact server already settled.
      await response.body?.cancel();
      const statePath = renderTemplate(conflict.pathTemplate, { id: serverId, region }, identifiers);
      const observed = await io.request('GET', statePath);
      if (observed.status === 404) {
        await observed.body?.cancel();
      } else if (!observed.ok) {
        await observed.body?.cancel();
        throw statusError(observed.status);
      } else if (pointer(await json(observed), conflict.pointer) !== conflict.equals) {
        throw statusError(status);
      }
    }
    const captured = stepIsCaptured(state.step);
    if (captured) {
      if (response.status === 404) {
        state.missing.push(state.step);
        await response.body?.cancel();
      } else {
        state.responses[state.step] = await json(response);
      }
    } else await response.body?.cancel();
    if (step.waitFor) {
      state.waitingSince = Date.now();
      await save(state);
      continue;
    }
    state.step++;
    await save(state);
  }

  // Parameterized post-delete cleanup steps (timed trash bins, detached boot/data disks).
  const purgeSteps = recipe.postDeletePurge ?? [];
  let purgeStep = state.purgeStep ?? 0;
  while (purgeStep < purgeSteps.length) {
    const purge = purgeSteps[purgeStep]!;
    const buildPurgeBody = (item?: string): Json | undefined => {
      const base = renderBody(purge.body, { id: serverId, ...(item === undefined ? {} : { item }), region }, identifiers) ?? {};
      let hasFields = purge.body !== undefined;
      for (const param of purge.params ?? []) {
        hasFields = true;
        if (param.value !== undefined) {
          base[param.name] = param.value;
          continue;
        }
        const source = state.responses[String(param.fromStep!)];
        if (source === undefined) continue;
        const extracted = pointer(source, param.pointer!);
        if (extracted === undefined || extracted === null) continue;
        base[param.name] = param.asArray && !Array.isArray(extracted) ? [extracted] : extracted;
      }
      return hasFields ? base : undefined;
    };

    const runOnePurge = async (item?: string) => {
      const renderedPath = renderTemplate(
        purge.pathTemplate,
        { id: serverId, ...(item === undefined ? {} : { item }), region },
        identifiers,
      );
      const renderedQuery = renderQuery(purge.query, { id: serverId, ...(item === undefined ? {} : { item }), region }, identifiers);
      const response = await io.request(
        purge.method,
        pathOf(renderedPath, renderedQuery),
        undefined,
        buildPurgeBody(item),
        purge.action,
      );
      if (!gone(response.status) && !purge.expectStatus.includes(response.status)) {
        throw await failedDelete(pack, response);
      }
      await response.body?.cancel().catch(() => undefined);
      if (purge.verifyAbsence && !gone(response.status)) {
        const verifyPath = renderTemplate(
          purge.verifyAbsence.pathTemplate,
          { id: serverId, ...(item === undefined ? {} : { item }), region },
          identifiers,
        );
        const verifyQuery = renderQuery(
          purge.verifyAbsence.query,
          { id: serverId, ...(item === undefined ? {} : { item }), region },
          identifiers,
        );
        const proof = await io.request('GET', pathOf(verifyPath, verifyQuery));
        if (proof.status !== purge.verifyAbsence.expectStatus) {
          if (!proof.ok) throw await failedDelete(pack, proof);
          await proof.body?.cancel().catch(() => undefined);
          throw new TeardownError('provider_delete_pending');
        }
        await proof.body?.cancel().catch(() => undefined);
      }
      if (item !== undefined) await markOwned(purge.kind, item);
    };

    if (purge.forEachFrom) {
      const each = purge.forEachFrom;
      if (state.purgeItems == null) {
        let source: unknown;
        if (each.fromStep !== undefined) {
          source = state.responses[String(each.fromStep)];
          if (source === undefined) {
            if (!state.missing.includes(each.fromStep))
              throw new TeardownError('teardown_capture_missing');
            state.purgeItems = [];
          }
        } else {
          const listPath = renderTemplate(
            each.listPathTemplate!,
            { id: serverId, region },
            identifiers,
          );
          const listQuery = renderQuery(each.listQuery, { id: serverId, region }, identifiers);
          const listResponse = await io.request('GET', pathOf(listPath, listQuery));
          if (!listResponse.ok) {
            await listResponse.body?.cancel().catch(() => undefined);
            throw statusError(listResponse.status);
          }
          source = await json(listResponse);
        }
        if (state.purgeItems == null) {
          const rows = pointer(source, each.collectionPointer);
          if (rows === undefined && each.fromStep !== undefined) {
            state.purgeItems = [];
          } else {
            if (!Array.isArray(rows)) throw new TeardownError('provider_response');
            const expected = each.matchEquals === 'leaseId' ? leaseId : serverId;
            const filtered =
              each.matchField !== undefined && each.matchEquals !== undefined
                ? rows.filter((row) => String(pointer(row, each.matchField!)) === expected)
                : rows;
            const items = filtered.map((row) => {
              const rawId = each.idPointer === null ? row : pointer(row, each.idPointer);
              if (typeof rawId !== 'string' && typeof rawId !== 'number')
                throw new TeardownError('teardown_capture_invalid');
              const strId = String(rawId);
              if (!identifiers.test(strId)) throw new TeardownError('teardown_capture_invalid');
              return strId;
            });
            state.purgeItems = [...new Set(items)];
          }
        }
        state.purgeItem = 0;
        await save(state);
      }
      let itemIndex = state.purgeItem ?? 0;
      while (itemIndex < state.purgeItems.length) {
        await runOnePurge(state.purgeItems[itemIndex]!);
        itemIndex++;
        state.purgeItem = itemIndex;
        await save(state);
      }
      state.purgeItems = null;
      state.purgeItem = 0;
    } else {
      await runOnePurge();
    }
    purgeStep++;
    state.purgeStep = purgeStep;
    await save(state);
  }

  const absence = recipe.absence;
  if (absence.kind === 'terminated_state') {
    const absencePath = renderTemplate(absence.pathTemplate, { id: serverId, region }, identifiers);
    const response = await io.request(
      absence.method ?? 'GET',
      pathOf(absencePath, renderQuery(absence.query, { id: serverId, region }, identifiers)),
      undefined,
      renderBody(absence.body, { id: serverId, region }, identifiers),
      absence.action,
    );
    if (response.status === 404 && absence.accept404 !== false) {
      await response.body?.cancel().catch(() => undefined);
      return outcome(null);
    }
    if (!response.ok) {
      await response.body?.cancel().catch(() => undefined);
      resetRecipe(state);
      await save(state);
      throw statusError(response.status);
    }
    const body = await response.json().catch(() => null);
    const observed = body && typeof body === 'object' ? pointer(body, absence.pointer) : undefined;
    if (typeof observed === 'string' && absence.values.includes(observed)) return outcome(null);
    resetRecipe(state);
    await save(state);
    throw new TeardownError('provider_delete_pending');
  }
  if (absence.kind === 'absent_from_list') {
    const absencePath = renderTemplate(absence.pathTemplate, { region }, identifiers);
    const response = await io.request(
      absence.method ?? 'GET',
      pathOf(absencePath, renderQuery(absence.query, { region }, identifiers)),
      undefined,
      renderBody(absence.body, { id: serverId, region }, identifiers),
      absence.action,
    );
    if (!response.ok) {
      await response.body?.cancel().catch(() => undefined);
      resetRecipe(state);
      await save(state);
      throw statusError(response.status);
    }
    const body = await response.json().catch(() => null);
    const rows = body && typeof body === 'object' ? pointer(body, absence.collectionPointer) : undefined;
    if (!Array.isArray(rows)) {
      resetRecipe(state);
      await save(state);
      throw new TeardownError('provider_response');
    }
    if (absence.requireNonEmptyList && rows.length === 0) {
      resetRecipe(state);
      await save(state);
      throw new TeardownError('provider_delete_pending');
    }
    const stillPresent = rows.some((row) => String(pointer(row, absence.idPointer)) === serverId);
    if (stillPresent) {
      resetRecipe(state);
      await save(state);
      throw new TeardownError('provider_delete_pending');
    }
    return outcome(null);
  }
  if (absence.kind === 'typed_exception') {
    const absencePath = renderTemplate(absence.pathTemplate, { id: serverId, region }, identifiers);
    const response = await io.request(
      absence.method ?? 'GET',
      pathOf(absencePath, renderQuery(absence.query, { id: serverId, region }, identifiers)),
      undefined,
      renderBody(absence.body, { id: serverId, region }, identifiers),
      absence.action,
    );
    if (absence.statuses.includes(response.status)) {
      const body = await response.json().catch(() => null);
      const code = body && typeof body === 'object' ? pointer(body, absence.codePointer) : undefined;
      if (matchesTypedCode(code, absence.codes)) return outcome(null);
      resetRecipe(state);
      await save(state);
      throw statusError(response.status);
    }
    await response.body?.cancel().catch(() => undefined);
    resetRecipe(state);
    await save(state);
    throw response.ok ? new TeardownError('provider_delete_pending') : statusError(response.status);
  }
  const absencePath = renderTemplate(absence.pathTemplate, { id: serverId, region }, identifiers);
  const response = await io.request(
    'GET',
    pathOf(
      absencePath,
      renderQuery(
        absence.kind === 'status' ? absence.query : undefined,
        { id: serverId, region },
        identifiers,
      ),
    ),
  );
  if (response.status !== absence.expectStatus) {
    // A `200` that reports one of the pack's terminal states is the tombstone a provider
    // keeps instead of a `404`. Anything else (a live state, another status) fails closed.
    if (!(response.ok && (await terminalAbsence(absence, response)))) {
      await response.body?.cancel().catch(() => undefined);
      // Retry from the first step so the next alarm re-issues the delete after a fresh
      // ownership read, the way the previous executor converged on a live server.
      resetRecipe(state);
      await save(state);
      throw response.ok ? new TeardownError('provider_delete_pending') : statusError(response.status);
    }
  }
  // The body may already have been read for a terminal-state proof; cancelling a consumed
  // stream is a no-op that a runtime can report as a locked stream.
  await response.body?.cancel().catch(() => undefined);
  if (absence.kind === 'marker-list-empty') {
    const marked = await io.findMarked();
    if (marked !== null) {
      io.noteMarked(marked);
      resetRecipe(state);
      await save(state);
      throw new TeardownError('provider_delete_pending');
    }
  }
  return outcome(null);
}
