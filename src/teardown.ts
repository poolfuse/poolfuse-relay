import type { PolicyPack } from './packs/schema';
import { pointer } from './pointer';
import { leaseServerName, regionPlaceholder } from './policy';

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
};

export type TeardownOutcome = { retryAfterMs: number | null; halted?: string };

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
   * Local emergency teardown only: when a cascade dependency cannot be proven owned or
   * adoptable, delete the marked server anyway and leave that dependency alone. The normal
   * reaper keeps halting instead, because it can afford to wait for an operator.
   */
  skipUnownedDependencies?: boolean;
  /** Report a dependency the emergency teardown deliberately left untouched. */
  noteSkippedDependency?(kind: string, id: string): void;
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
function guardKind(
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

/**
 * Duplicate markers fail closed: exactly one value must name this lease. A name marker
 * compares the row's name field against the one name the lease gives its server.
 */
export function ownsMarker(value: unknown, check: OwnershipCheck, leaseId: string) {
  const values = markerValues(value, check);
  const expected = check.kind === 'name' ? leaseServerName(leaseId) : leaseId;
  return !!values && values.length === 1 && values[0] === expected;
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
  const identifiers = new RegExp(`^(?:${pack.lease.serverIdPattern})$`);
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

  /** Re-read the exact server and prove the live marker before a mutation; null means safe. */
  const verifyOwnership = async (): Promise<string | null> => {
    const ownership = recipe.ownership;
    if (!ownership) return null;
    const checkPath = renderTemplate(ownership.pathTemplate, { id: serverId, region }, identifiers);
    const check = await io.request(
      'GET',
      pathOf(checkPath, renderQuery(ownership.query, { id: serverId, region }, identifiers)),
    );
    // A vanished server cannot lose its marker; the idempotent step and absence proof follow.
    if (check.status === 404) {
      await check.body?.cancel();
      return null;
    }
    if (!check.ok) {
      await check.body?.cancel();
      throw statusError(check.status);
    }
    const value = await json(check);
    if (!ownsMarker(value, ownership, leaseId)) return 'teardown_ownership_lost';
    // A guard collection names the server's own dependencies: an item the ledger cannot
    // prove it created is never deleted by riding a server delete the relay orders.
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
        const id = pointer(row, guard.serverIdPointer);
        if (id == null || String(id) !== serverId) continue;
        if (io.ownsDependency(kind, serverId)) continue;
        if (!io.skipUnownedDependencies) return 'teardown_dependency_unowned';
        io.noteSkippedDependency?.(kind, serverId);
      }
    }
    for (const dependency of recipe.cascade ?? []) {
      const id = pointer(value, dependency.pointer);
      if (id == null) continue;
      const dependencyId = String(id);
      if (
        !io.ownsDependency(dependency.kind, dependencyId) &&
        !(await adoptDependency(dependency, dependencyId))
      ) {
        // The lease-marked server must still be deleted: an unproven dependency is left
        // alone, never deleted by the relay, and reported so the receipt names it.
        if (!io.skipUnownedDependencies) return 'teardown_dependency_unowned';
        io.noteSkippedDependency?.(dependency.kind, dependencyId);
      }
    }
    return null;
  };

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
        const checkPath = renderTemplate(forEach.ownership.pathTemplate, { item, region }, identifiers);
        const check = await io.request(
          'GET',
          pathOf(checkPath, renderQuery(forEach.ownership.query, { item, region }, identifiers)),
        );
        // The item is already gone: deletion is idempotent and no ownership is needed.
        if (check.status === 404) {
          await check.body?.cancel();
          state.item++;
          await save(state);
          continue;
        }
        if (!check.ok) {
          await check.body?.cancel();
          throw statusError(check.status);
        }
        const owned = ownsMarker(await json(check), forEach.ownership, leaseId);
        if (!owned) {
          state.skipped.push(item);
          state.item++;
          await save(state);
          continue;
        }
        const path = renderTemplate(step.pathTemplate, { item, region }, identifiers);
        const response = await io.request(
          step.method,
          pathOf(path, renderQuery(step.query, { item, region }, identifiers)),
          undefined,
          undefined,
          step.action,
        );
        if (!step.expectStatus.includes(response.status)) {
          await response.body?.cancel();
          throw statusError(response.status);
        }
        await response.body?.cancel();
        // Each captured item is proven gone individually, mirroring the adapter's
        // exact-absence checks instead of trusting a cascade acknowledgement.
        const proof = await io.request('GET', checkPath);
        if (proof.status !== 404) {
          await proof.body?.cancel();
          throw proof.ok
            ? new TeardownError('provider_delete_pending')
            : statusError(proof.status);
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
        // Retry the step on the next alarm with the ledger's bounded backoff.
        state.waitingSince = null;
        await save(state);
        throw new TeardownError('teardown_wait_timeout');
      }
      await save(state);
      return { retryAfterMs: wait.intervalSeconds * 1000 };
    }

    if (step.method !== 'GET') {
      const halt = await verifyOwnership();
      if (halt) return { retryAfterMs: null, halted: halt };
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
    const captured = steps.some(
      (candidate) => candidate.forEach?.fromStep === state.step,
    );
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

  const absence = recipe.absence;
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
  return { retryAfterMs: null };
}
