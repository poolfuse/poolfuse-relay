import { canonicalJson, type Guardrails } from './protocol';
import type { PolicyPack } from './packs/schema';
import { pointer, pointerKey } from './pointer';

/**
 * Write `value` at an RFC 6901 pointer, creating the plain objects the path needs. Only
 * the final segment is assigned: an intermediate object that already holds something
 * other than an object is refused, and a prototype-poisoning key never creates or
 * rewrites a property, so a pack can never reach `Object.prototype`.
 */
export function writePointer(body: Record<string, unknown>, path: string, value: unknown): boolean {
  if (path === '' || pointerKey(path) === null) return false;
  const keys = path
    .slice(1)
    .split('/')
    .map((token) => token.replace(/~1/g, '/').replace(/~0/g, '~'));
  let node: Record<string, unknown> = body;
  for (const key of keys.slice(0, -1)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') return false;
    const child = node[key];
    if (child === undefined) {
      const created: Record<string, unknown> = {};
      node[key] = created;
      node = created;
      continue;
    }
    if (child === null || typeof child !== 'object' || Array.isArray(child)) return false;
    node = child as Record<string, unknown>;
  }
  const last = keys.at(-1)!;
  if (last === '__proto__' || last === 'constructor' || last === 'prototype') return false;
  node[last] = value;
  return true;
}
/**
 * A region a template may interpolate. It is bounded to one URL-safe token, so a region
 * can never add a path segment, a query or a traversal, and it is encoded exactly once.
 */
export const regionValue = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

import { fingerprint, id, snapshotId, uuid } from './packs/patterns';

// One allow-list item: a plan or region id. Native ids may carry a slash (a composed
// plan path) but stay a single bounded token with no traversal segment.
const slug = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,99}$/;
/** The marker key every lease resource carries; teardown only deletes resources that prove it. */
export const leaseMarkerKey = 'mcbp-lease';
/**
 * The marker that binds a server to the relay that created it. Several relays may share
 * one provider account, so the lease marker alone cannot prove ownership: the emergency
 * sweep deletes a row only when this marker names this relay's own info key.
 */
export const relayMarkerKey = 'mcbp-relay';
/** Hetzner caps a label value at 63 characters; every provider accepts at most this. */
export const relayMarkerMaxLength = 63;

/**
 * This relay's identity as it is spelled on a provider row. The 64-hex info key id is
 * truncated to the provider's declared maximum and to 63 characters, so a Hetzner lease
 * never sends a label value the provider rejects. Both stamping and comparison use this
 * one helper, so a row can only ever match the value the same relay wrote.
 */
export function relayMarkerFor(pack: PolicyPack, identity: string) {
  const declared = pack.rules.relayMarkerValueMax ?? relayMarkerMaxLength;
  if (!Number.isSafeInteger(declared) || declared < 1) throw new Error('Invalid relay marker max');
  // A pack declares a SMALLER ceiling than 63 when its provider caps a tag or label there
  // (Linode caps a tag at 50 characters, and the generic 63 makes `mcbp-relay:` + 63 hex a
  // 74-character tag: a live create was refused with HTTP 400 `Tag N (mcbp-relay…)
  // length must be 1-50 characters`, 2026-12-20). A declared value therefore wins over the
  // generic ceiling when it is smaller, and is clamped at 63 when it is larger, so the
  // marker is never longer than either.
  return identity.slice(0, Math.min(declared, relayMarkerMaxLength));
}
const keys = (paths: readonly string[]) =>
  new Set(paths.map(pointerKey).filter((key): key is string => key !== null));
/** Every key of the object (or of each array element) at `base` must be declared. */
const onlyNested = (value: unknown, base: string, paths: readonly string[]): boolean => {
  if (Array.isArray(value)) return value.every((item) => onlyNested(item, base, paths));
  if (value === null || typeof value !== 'object') return true;
  const row = value as Record<string, unknown>;
  const prefix = base.endsWith('/') ? base : `${base}/`;
  // One level of nesting: a declared pointer may be deeper, so its first segment is the
  // child allowed here and the recursion closes the levels beneath it.
  const allowed = new Set(
    paths
      .filter((path) => path.startsWith(prefix))
      .map((path) => path.slice(prefix.length).split('/')[0])
      .filter((key): key is string => key !== undefined && key !== ''),
  );
  // An object the pack declares nothing about (a free-form value inside a declared
  // block) is not closed; only declared levels are.
  if (allowed.size === 0) return true;
  return Object.keys(row).every((key) => {
    if (!allowed.has(key)) return false;
    // A declared nested pointer closes every level beneath it too.
    const deeper = paths.some((path) => path.startsWith(`${prefix}${key}/`));
    return !deeper || onlyNested(row[key], `${prefix}${key}`, paths);
  });
};
/**
 * The `{region}` placeholder of a path or query. It is filled only with one bounded
 * URL-safe token and encoded exactly once, so a region can never add a segment or a query.
 */
export function regionPlaceholder(region: string | null | undefined) {
  if (typeof region !== 'string' || !regionValue.test(region)) return null;
  return encodeURIComponent(region);
}

/**
 * A create body may carry only declared pointers, and a declared nested pointer closes
 * the object beneath it: an undeclared child of `public_net` or `metadata` is refused
 * just like an undeclared top-level field.
 */
const only = (
  body: Record<string, unknown>,
  paths: readonly string[],
  nestedPaths: readonly string[] = paths,
) => {
  const allowed = keys(paths);
  if (!Object.keys(body).every((key) => allowed.has(key))) return false;
  return Object.entries(body).every(
    ([key, value]) =>
      !nestedPaths.some((path) => path.startsWith(`/${key}/`)) ||
      onlyNested(value, `/${key}`, nestedPaths),
  );
};

/**
 * Every nested pointer the pack declares, so a create body's nested objects are closed
 * even when the pointer is a rule field (the SSH key block, the network block, a device)
 * rather than an entry of `policy.create`.
 */
function nestedPointers(pack: PolicyPack): string[] {
  const rules = pack.rules;
  const devices = rules.createDevices;
  // The create allow-list closes every top-level key. The field pointers below close the
  // objects a create nests, so `public_net`, a device or a metadata block accepts exactly
  // its declared children even when the policy lists no entry of its own for them.
  const declared = pack.policy.create;
  const topLevel = devices ? [...declared, devices.pointer] : declared;
  return [
    ...topLevel,
    rules.nameField,
    rules.planField,
    // A region-addressed endpoint carries the region in its origin, so there is no field.
    ...(rules.regionField === null ? [] : [rules.regionField]),
    rules.imageField,
    rules.backupsField,
    rules.sshKeysField,
    ...rules.networkFields,
    ...(devices
      ? [devices.pointer, ...devices.fields.map((field) => devices.pointer + field)]
      : []),
  ];
}
const list = (value: string) => {
  const values = value.split(',').map((item) => item.trim());
  if (values.length > 100 || values.some((item) => !slug.test(item) || item.includes('..')))
    throw new Error('Invalid list');
  return [...new Set(values)].sort();
};

/**
 * Lease-only is the relay default. Only the exact string `false` turns it off, so a
 * typo, an empty value or a missing variable keeps the stricter policy.
 */
export const leaseOnly = (env: { LEASE_ONLY?: string }) => env.LEASE_ONLY !== 'false';

/** The classes a pack may assign to a native action. */
export const actionClasses = [
  'power',
  'rebuild',
  'console',
  'rescue',
  'password',
  'iso',
  'disk',
] as const;
export type ActionClass = (typeof actionClasses)[number];

/**
 * Classes that hand the caller an interactive session or a provider credential. They are
 * refused with `console_denied` unless the operator sets `ALLOW_CONSOLE=true`.
 */
export const consoleClasses: ReadonlySet<ActionClass> = new Set([
  'console',
  'rescue',
  'password',
  'iso',
]);

/** Relay mode has no snapshot, backup, restore or disk-image mutation. */
export const recoveryClasses: ReadonlySet<ActionClass> = new Set(['disk']);

/** Strict opt-in switch: anything but the exact string `true` denies console access. */
export const consoleAllowed = (env: { ALLOW_CONSOLE?: string }) => env.ALLOW_CONSOLE === 'true';

/**
 * The class a pack assigns to a native action, or null when the pack does not declare it.
 * The decision is data in the pinned pack payload, never an action-name guess in the relay:
 * a name the relay has never seen is decided by the pack that declares it.
 */
export function actionClass(pack: PolicyPack, command: unknown): ActionClass | null {
  if (typeof command !== 'string') return null;
  return pack.policy.serverAction.find((action) => action.command === command)?.class ?? null;
}

/** The actions in the classes the console opt-in gates. */
export function isConsoleAction(pack: PolicyPack, command: unknown) {
  const found = actionClass(pack, command);
  return found !== null && consoleClasses.has(found);
}

/** Whether an action is a recovery/disk mutation relay mode never permits. */
export function isRecoveryAction(pack: PolicyPack, command: unknown) {
  const found = actionClass(pack, command);
  return found !== null && recoveryClasses.has(found);
}

/**
 * The split caps replace `MAX_SERVERS`. `MAX_SERVERS` is accepted for one release as an
 * alias for both persistent and leased caps when the new names are absent.
 */
export function guardrails(env: {
  ALLOWED_PLANS: string;
  ALLOWED_REGIONS: string;
  MAX_PERSISTENT?: string;
  MAX_LEASED?: string;
  CREATES_PER_HOUR?: string;
  MAX_SERVERS?: string;
  MAX_VOLUMES?: string;
  MAX_VOLUME_GB?: string;
  MAX_HOURLY_MICRO_USD?: string;
  REQUIRED_LABEL: string;
  LEASE_ONLY?: string;
  ALLOW_CONSOLE?: string;
}): Guardrails {
  // The old name is an alias only when neither new cap is set, as the warning says.
  const blank = (value: string | undefined) => value === undefined || value.trim() === '';
  const legacy =
    !blank(env.MAX_SERVERS) &&
    blank(env.MAX_PERSISTENT) &&
    blank(env.MAX_LEASED)
      ? Number(env.MAX_SERVERS)
      : undefined;
  // A blank value is unset: `MAX_VOLUMES=` must not mean "zero volumes".
  const integer = (value: string | undefined, fallback: number, min: number, max: number) =>
    blank(value) ? fallback : Number(value) >= min && Number(value) <= max
      ? Number(value)
      : Number.NaN;
  // A lease-only relay creates no native servers, so its persistent cap is 0 unless the
  // operator names one. Turning lease-only off restores the historical default of 3.
  const maxPersistent = integer(env.MAX_PERSISTENT, legacy ?? (leaseOnly(env) ? 0 : 3), 0, 100);
  const maxLeased = integer(env.MAX_LEASED, legacy ?? 10, 0, 100);
  const createsPerHour = integer(env.CREATES_PER_HOUR, 30, 1, 1000);
  const maxVolumes = integer(env.MAX_VOLUMES, 5, 0, 100);
  const maxVolumeGb = integer(env.MAX_VOLUME_GB, 500, 1, 65_536);
  // Optional price ceiling in micro-USD per hour; unset or blank leaves the check off.
  const hourly = blank(env.MAX_HOURLY_MICRO_USD) ? undefined : Number(env.MAX_HOURLY_MICRO_USD);
  if (
    ![maxPersistent, maxLeased, createsPerHour, maxVolumes, maxVolumeGb].every(Number.isSafeInteger) ||
    (hourly !== undefined && (!Number.isSafeInteger(hourly) || hourly < 1 || hourly > 100_000_000)) ||
    maxPersistent < 0 ||
    maxPersistent > 100 ||
    maxLeased < 0 ||
    maxLeased > 100 ||
    createsPerHour < 1 ||
    createsPerHour > 1000 ||
    maxVolumes < 0 ||
    maxVolumes > 100 ||
    maxVolumeGb < 1 ||
    maxVolumeGb > 65_536 ||
    !/^[a-z0-9-]{1,25}=[a-z0-9-]{1,25}$/.test(env.REQUIRED_LABEL) ||
    /^(?:mcbp-owner|mcbp-lease|mcbp-relay)=/.test(env.REQUIRED_LABEL)
  )
    throw new Error('Invalid guardrails');
  return {
    plans: list(env.ALLOWED_PLANS),
    regions: list(env.ALLOWED_REGIONS),
    maxPersistent,
    maxLeased,
    createsPerHour,
    maxVolumes,
    maxVolumeGb,
    requiredLabel: env.REQUIRED_LABEL,
    ...(hourly === undefined ? {} : { maxHourlyMicros: hourly }),
    ...(consoleAllowed(env) ? { allowConsole: true } : {}),
    ...(leaseOnly(env) ? { leaseOnly: true } : {}),
  };
}

/** Startup warnings the relay prints once, without changing enforcement. */
export function configurationWarnings(env: {
  MAX_SERVERS?: string;
  MAX_PERSISTENT?: string;
  MAX_LEASED?: string;
  HETZNER_SENTINEL_ID?: string;
  SENTINEL_ID?: string;
  LEASE_ONLY?: string;
  MAX_VOLUMES?: string;
  MAX_VOLUME_GB?: string;
}) {
  const unset = (value: string | undefined) => value === undefined || value.trim() === '';
  const warnings: string[] = [];
  if (!unset(env.MAX_SERVERS) && unset(env.MAX_PERSISTENT) && unset(env.MAX_LEASED))
    warnings.push(
      'MAX_SERVERS is deprecated; set MAX_PERSISTENT and MAX_LEASED. Using MAX_SERVERS for both for one release.',
    );
  if (!unset(env.HETZNER_SENTINEL_ID) && unset(env.SENTINEL_ID))
    warnings.push('HETZNER_SENTINEL_ID is deprecated; rename it to SENTINEL_ID.');
  // Lease-only became the default after 2.0.0. An operator who manages persistent
  // servers must say so, and an upgrade from an unset variable must not be silent.
  if (unset(env.LEASE_ONLY))
    warnings.push(
      'LEASE_ONLY is not set, so this relay is lease-only. Set LEASE_ONLY=false to manage persistent servers or hosting panels.',
    );
  // Management does not change enforcement: a lease-only relay creates no volumes, so the
  // volume caps only deserve a warning on a relay that can actually create one.
  if (!leaseOnly(env) && (unset(env.MAX_VOLUMES) || unset(env.MAX_VOLUME_GB)))
    warnings.push(
      'MAX_VOLUMES and MAX_VOLUME_GB are not set. Volume creates and resizes are capped at 5 volumes and 500 GB each; set both to your own limits.',
    );
  return warnings;
}

/** The env name the pack's sentinel is read from, accepting the old name for one release. */
export function sentinelId(env: { SENTINEL_ID?: string; HETZNER_SENTINEL_ID?: string }) {
  return env.SENTINEL_ID ?? env.HETZNER_SENTINEL_ID ?? '';
}

/**
 * The operator's account organization, the only value a pack's `{organization}` is ever
 * filled from. It is one opaque account identifier (a UUID or a bounded, URL-safe token),
 * read from the relay's own env and never from the pack or the request, so a pack stays
 * org-agnostic. Unset, blank, or malformed returns `null`: the caller then fails closed on
 * any project lookup that needs it rather than reading the wrong organization's list.
 */
export function accountOrganization(env: { ACCOUNT_ORGANIZATION?: string }): string | null {
  const value = env.ACCOUNT_ORGANIZATION?.trim();
  if (value === undefined || value === '') return null;
  if (value.length > 64) return null;
  if (
    !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value) &&
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(value)
  )
    return null;
  return value;
}

/**
 * The exact query a pack's default-project route declares, with `{organization}` filled
 * from the operator env. A declared value carries no other placeholder, so a pack cannot
 * address anything but the operator's own organization. `null` when the organization is
 * absent or malformed, which makes the lookup fail closed.
 */
export function defaultProjectSearch(
  project: NonNullable<PolicyPack['rules']['defaultProject']>,
  env: { ACCOUNT_ORGANIZATION?: string },
): string | null {
  const rendered: Array<[string, string]> = [];
  for (const [key, template] of Object.entries(project.query ?? {})) {
    const organization = template.split('{organization}');
    if (organization.length === 1) {
      rendered.push([key, template]);
      continue;
    }
    if (organization.length !== 2) return null;
    const value = accountOrganization(env);
    if (value === null) return null;
    rendered.push([key, `${organization[0]}${value}${organization[1]}`]);
  }
  return rendered.length ? `?${new URLSearchParams(rendered).toString()}` : '';
}

/**
 * The optional hourly price ceiling in micro-USD. `guardrails()` validates the value at
 * boot for both runtimes; a value that reaches this function unvalidated is refused
 * rather than silently ignored, because a ceiling that stops working is a money bug.
 */
export function priceCeiling(env: { MAX_HOURLY_MICRO_USD?: string }) {
  if (env.MAX_HOURLY_MICRO_USD === undefined || env.MAX_HOURLY_MICRO_USD.trim() === '')
    return undefined;
  const value = Number(env.MAX_HOURLY_MICRO_USD);
  if (!Number.isSafeInteger(value) || value < 1) throw new Error('Invalid MAX_HOURLY_MICRO_USD');
  return value;
}

/**
 * Remove every occurrence of each pack-declared console field from a provider answer.
 * The paths are matched as suffixes at any depth, because the same field arrives at a
 * different depth in a point read, a list row and a create receipt; a provider that wraps
 * the object differently must not be able to hide a console password behind the shape.
 */
export function stripConsoleFields(pack: PolicyPack, value: unknown): unknown {
  const fields = pack.runtime.consoleFields.map((field) => field.split('/').filter(Boolean));
  if (fields.length === 0) return value;
  const deleteAt = (node: unknown, segments: string[]): void => {
    const items = Array.isArray(node) ? node : [node];
    for (const item of items) {
      const row = record(item);
      if (!row) continue;
      const key = segments[0]!;
      if (segments.length === 1) {
        if (Object.hasOwn(row, key)) delete row[key];
        continue;
      }
      if (row[key] !== undefined) deleteAt(row[key], segments.slice(1));
    }
  };
  const scrub = (node: unknown): void => {
    for (const field of fields) deleteAt(node, field);
    if (Array.isArray(node)) {
      for (const item of node) scrub(item);
      return;
    }
    const row = record(node);
    if (row) for (const key of Object.keys(row)) scrub(row[key]);
  };
  scrub(value);
  return value;
}

export const serverPath = (pack: PolicyPack) => pack.rules.serverPath;

/** Where a create is ordered; some providers order on a route that is not the collection. */
export const createPath = (pack: PolicyPack) => pack.rules.createPath ?? pack.rules.serverPath;

/** Two routes are the same when they differ only by a trailing slash. */
export const samePath = (left: string, right: string) =>
  left.replace(/\/+$/, '') === right.replace(/\/+$/, '');

/** The one name a lease gives its server; a name marker compares against exactly this. */
export const leaseServerName = (leaseId: string) => 'mcbp-lease-' + leaseId.slice(1);
export const keyPath = (pack: PolicyPack) => pack.rules.keyPath;
export const volumePath = (pack: PolicyPack) => pack.rules.volumePath;

export function validVolumeId(pack: PolicyPack, value: string) {
  return new RegExp(`^${pack.rules.volumeId === 'numeric' ? id : uuid}$`).test(value);
}

/** The native server ID is accepted only in the pack-declared type and syntax. */
export function nativeServerId(pack: PolicyPack, value: Record<string, unknown> | null): string | null {
  if (!value) return null;
  const config = pack.lease;
  const raw = pointer(value, pack.receipt.id);
  if (config.serverIdType === 'number' && (typeof raw !== 'number' || !Number.isSafeInteger(raw) || raw <= 0)) return null;
  if (config.serverIdType === 'string' && typeof raw !== 'string') return null;
  const id = String(raw);
  return new RegExp(`^(?:${config.serverIdPattern})$`).test(id) ? id : null;
}

/**
 * Native firewall routes. A firewall is shared per egress policy (sharded when a
 * provider caps attached resources), so the relay never creates one per lease. It
 * only lets the control plane read the collection and change firewalls whose name
 * is a MonoVPS key. Reads are restricted to those names too.
 */
function firewallRule(pack: PolicyPack, method: string, path: string) {
  const firewall = pack.policy.firewall;
  if (!firewall) return null;
  if (path === firewall.path) {
    if (method === 'GET') return { kind: 'firewallList' } as const;
    if (method === 'POST') return { kind: 'firewallCreate' } as const;
    return null;
  }
  const one = new RegExp(`^${firewall.path}/(${firewall.idPattern})$`).exec(path);
  if (one) {
    if (method === 'GET') return { kind: 'firewallRead', id: one[1]! } as const;
    if (method === 'PUT') return { kind: 'firewallUpdate', id: one[1]! } as const;
    if (method === 'DELETE') return { kind: 'firewallDelete', id: one[1]! } as const;
    return null;
  }
  const action = new RegExp(
    `^${firewall.path}/(${firewall.idPattern})/(?:actions/)?([a-z_]+)$`,
  ).exec(path);
  if (action && method === 'POST')
    return { kind: 'firewallAction', id: action[1]!, action: action[2]! } as const;
  return tagRule(pack, method, path);
}

/**
 * Tag routes are how a DigitalOcean firewall attaches: the tag is created first and
 * is named exactly like the firewall. Only MonoVPS names are reachable.
 */
function tagRule(pack: PolicyPack, method: string, path: string) {
  const tag = pack.policy.firewall?.tag;
  if (!tag) return null;
  if (method === 'POST' && path === tag.path) return { kind: 'tagCreate' } as const;
  const one = new RegExp(`^${tag.path}/([^/]+)$`).exec(path);
  const managed = !!one && new RegExp(`^(?:${tag.namePattern})$`).test(one[1]!);
  if (managed && method === 'GET') return { kind: 'tagRead', name: one![1]! } as const;
  const resourcesPath = pack.policy.firewall?.resourcesPath;
  const resources =
    resourcesPath === null || resourcesPath === undefined
      ? null
      : new RegExp(`^${tag.path}/([^/]+)${resourcesPath}$`).exec(path);
  if (
    resources &&
    new RegExp(`^(?:${tag.namePattern})$`).test(resources[1]!) &&
    (method === 'POST' || method === 'DELETE')
  )
    return { kind: 'tagResources', name: resources[1]!, method } as const;
  if (managed && method === 'DELETE') return { kind: 'tagDelete' } as const;
  return null;
}

/** A firewall name that is a MonoVPS shared per-policy key (optionally sharded). */
export function managedFirewallName(pack: PolicyPack, value: unknown): value is string {
  const firewall = pack.policy.firewall;
  return (
    !!firewall &&
    typeof value === 'string' &&
    new RegExp(`^(?:${firewall.namePattern})$`).test(value)
  );
}

/**
 * The one native membership form a MonoVPS firewall may carry. The form itself is
 * pack data (a template); the relay only fills `{selector}` with the label value.
 */
function pinnedMembership(pack: PolicyPack, name: string) {
  const firewall = pack.policy.firewall;
  const template = firewall?.membershipTemplate;
  if (!firewall?.labelKey || !template) return null;
  const selector = `${firewall.labelKey}=${name}`;
  return JSON.parse(JSON.stringify(template).replaceAll('{selector}', selector)) as unknown;
}

function pinnedMembers(pack: PolicyPack, value: unknown, name: string) {
  const expected = pinnedMembership(pack, name);
  if (!expected || !Array.isArray(value) || value.length === 0) return false;
  // A compact `gz1:` pack is materialized from canonical JSON, so its template's keys
  // are alphabetical. The driver writes the same membership with its own key order, so
  // compare canonical forms rather than insertion order.
  return value.every((item) => canonicalJson(item) === canonicalJson(expected));
}

/** Tag-based attach: the tag list must be exactly this firewall's own name. */
function pinnedTags(pack: PolicyPack, value: unknown, name: string) {
  const field = pack.policy.firewall?.tagField;
  if (!field) return true;
  return Array.isArray(value) && value.length === 1 && value[0] === name;
}

/** A direct target-id list is never allowed: membership is tag or label only. */
function pinnedTargets(pack: PolicyPack, value: unknown) {
  const field = pack.policy.firewall?.targetIdField;
  if (!field) return true;
  return Array.isArray(value) && value.length === 0;
}

/**
 * A firewall create may only carry the fields the adapter writes, under a MonoVPS
 * name, and (Hetzner) may only select members by this firewall's own label.
 */
export function acceptFirewallCreate(pack: PolicyPack, body: Row) {
  const firewall = pack.policy.firewall;
  if (!firewall || !only(body, [...firewall.create])) return false;
  const name = pointer(body, '/name');
  if (!managedFirewallName(pack, name)) return false;
  const applyField = pack.policy.firewall?.applyField;
  const applyTo = applyField ? pointer(body, applyField) : undefined;
  if (applyTo !== undefined && !pinnedMembers(pack, applyTo, name)) return false;
  const tagField = pack.policy.firewall?.tagField;
  const tags = tagField ? pointer(body, tagField) : undefined;
  if (tags !== undefined && !pinnedTags(pack, tags, name)) return false;
  const targetField = pack.policy.firewall?.targetIdField;
  const targets = targetField ? pointer(body, targetField) : undefined;
  if (targets !== undefined && !pinnedTargets(pack, targets)) return false;
  return true;
}

/** A full update keeps the field set; renames stay inside the namespace, targets stay pinned. */
export function acceptFirewallUpdate(pack: PolicyPack, body: Row, name: string) {
  const firewall = pack.policy.firewall;
  if (!firewall || !only(body, [...firewall.update])) return false;
  const renamed = pointer(body, '/name');
  if (renamed !== undefined && renamed !== name) return false;
  const tagField = pack.policy.firewall?.tagField;
  const tags = tagField ? pointer(body, tagField) : undefined;
  if (tags !== undefined && !pinnedTags(pack, tags, name)) return false;
  const targetField = pack.policy.firewall?.targetIdField;
  const targets = targetField ? pointer(body, targetField) : undefined;
  if (targets !== undefined && !pinnedTargets(pack, targets)) return false;
  return true;
}

/** A native action may only carry its declared fields, pinned to this firewall's members. */
export function acceptFirewallAction(pack: PolicyPack, action: string, body: Row, name: string) {
  const paths = pack.policy.firewall?.actions[action];
  if (!paths || !only(body, [...paths])) return false;
  for (const field of [pack.policy.firewall?.applyField, pack.policy.firewall?.removeField]) {
    if (!field) continue;
    const value = pointer(body, field);
    if (value !== undefined && !pinnedMembers(pack, value, name)) return false;
  }
  return true;
}

/** Only a MonoVPS firewall tag may be created. */
export function acceptTagCreate(pack: PolicyPack, body: Row) {
  const tag = pack.policy.firewall?.tag;
  return (
    !!tag &&
    only(body, ['/name']) &&
    typeof body.name === 'string' &&
    new RegExp(`^(?:${tag.namePattern})$`).test(body.name)
  );
}

/** A tag-resources body may only carry the pack-declared resources field. */
export function tagResourcesBody(pack: PolicyPack, body: Row) {
  const field = pack.policy.firewall?.resourcesField;
  return !!field && only(body, [field]);
}

/** Validate every tag-resources row against the pack's declared resource shape. */
export function tagResourceTargets(pack: PolicyPack, body: Row): string[] | null {
  const firewall = pack.policy.firewall;
  if (!firewall?.resourcesField || !firewall.resourceIdField || !firewall.resourceTypeField)
    return null;
  const rows = pointer(body, firewall.resourcesField);
  if (!Array.isArray(rows) || rows.length === 0 || rows.length > 10) return null;
  const ids: string[] = [];
  for (const item of rows) {
    const row = record(item);
    if (!row) return null;
    if (pointer(row, firewall.resourceTypeField) !== firewall.resourceType) return null;
    const id = pointer(row, firewall.resourceIdField);
    if (typeof id !== 'string' || !/^[1-9][0-9]{0,15}$/.test(id)) return null;
    ids.push(id);
  }
  return ids;
}

/**
 * Validate the server create field that attaches an existing firewall. Each entry
 * must be exactly `{firewall:{id}}`; ownership is proven by the relay separately.
 */
export function firewallAttachments(pack: PolicyPack, body: Row) {
  const firewall = pack.policy.firewall;
  if (!firewall || !firewall.attach.length) return [];
  const attachments: string[] = [];
  for (const field of firewall.attach) {
    const value = pointer(body, field);
    if (value === undefined) continue;
    if (!Array.isArray(value) || value.length === 0 || value.length > 10) return null;
    for (const item of value) {
      const row = record(item);
      // The native request shape is `{firewall: <int64>}`: the `{id,status}` object is
      // the *response* shape a server read returns, never an accepted create body.
      if (!row || !only(row, ['/firewall'])) return null;
      const id = pointer(row, '/firewall');
      if (typeof id !== 'number' || !Number.isSafeInteger(id) || id <= 0) return null;
      attachments.push(String(id));
    }
  }
  return attachments;
}

/**
 * The only query shapes an egress driver sends while converging firewalls. A
 * lease-only relay must still serve them, but nothing broader: a name or tag is a
 * MonoVPS firewall key, a label selector is the egress label on such a key, and
 * paging stays inside the pack's own page size.
 */
export function firewallQueryAllowed(pack: PolicyPack, url: URL) {
  const firewall = pack.policy.firewall;
  if (!firewall) return false;
  const pagination = pack.lease.pagination;
  const perPage =
    pagination.kind === 'page-number'
      ? pagination.perPage
      : pagination.kind === 'offset-limit'
        ? pagination.limit
        : 100;
  let seen = 0;
  for (const [key, value] of url.searchParams) {
    seen += 1;
    if (key === 'name' || key === 'tag_name') {
      if (!managedFirewallName(pack, value)) return false;
      continue;
    }
    if (key === 'per_page') {
      if (!/^[1-9][0-9]{0,3}$/.test(value) || Number(value) > perPage) return false;
      continue;
    }
    if (key === 'page' || key === 'page_number') {
      if (!/^[1-9][0-9]{0,3}$/.test(value)) return false;
      continue;
    }
    if (key === 'label_selector') {
      const parts = value.split('=');
      if (parts.length !== 2 || parts[0] !== firewall.labelKey) return false;
      if (!managedFirewallName(pack, parts[1]!)) return false;
      continue;
    }
    return false;
  }
  // An empty query is the plain route, which callers already allow.
  return seen > 0;
}

/**
 * Lease-only admission for the egress firewall surface (§A.5). Leases own their
 * server lifecycle, so a lease-only relay still serves exactly the firewall work a
 * lease needs: the MonoVPS-named firewall and tag routes, the bounded query shapes the
 * drivers send, the attachment proof of a server the ledger owns, and the target count
 * through the firewall's own label or tag. Everything broader stays denied.
 */
export function leaseOnlyEgressAllowed(
  pack: PolicyPack,
  method: string,
  url: URL,
  ownsLeaseServer: (id: string) => boolean,
  ownsAction?: (id: string) => boolean,
): boolean {
  const firewall = pack.policy.firewall;
  if (!firewall) return false;
  const route = rule(pack, method, url.pathname);
  if (route && (route.kind.startsWith('firewall') || route.kind.startsWith('tag'))) {
    if (!url.search) return true;
    return method === 'GET' && firewallQueryAllowed(pack, url);
  }
  // A firewall write is polled through the provider's action route. Only an action this
  // relay itself recorded from a write may be read; an arbitrary action id stays denied
  // before any provider call, exactly like the rest of lease-only.
  if (method === 'GET' && !url.search && route?.kind === 'read') {
    const action = /^\/v[12]\/actions\/([1-9][0-9]*)$/.exec(url.pathname);
    if (action && ownsAction?.(action[1]!) === true) return true;
  }
  // The attachment proof reads the firewall of one server the ledger already owns.
  const owned = new RegExp(`^${serverPath(pack)}/(${pack.lease.serverIdPattern})/firewalls$`).exec(
    url.pathname,
  );
  if (owned) {
    if (method !== 'GET' || url.search) return false;
    return ownsLeaseServer(owned[1]!);
  }
  // Capacity is counted through the firewall's own label or tag, never a broad list.
  if (method === 'GET' && url.pathname === serverPath(pack)) {
    const tag = url.searchParams.get('tag_name');
    if (tag && managedFirewallName(pack, tag) && firewallQueryAllowed(pack, url)) return true;
    const selector = url.searchParams.get('label_selector');
    if (selector?.startsWith(`${firewall.labelKey}=`) && firewallQueryAllowed(pack, url))
      return true;
  }
  return false;
}

/**
 * Whether a GET's query is exactly one the pack pins for this route. A pinned query is
 * compared literally, once per name: the route, every declared name and no other name.
 */
export function pinnedQuery(pack: PolicyPack, path: string, search: string): boolean {
  const pinned = pack.policy.pinnedQueries;
  if (pinned === undefined || pinned.length === 0) return false;
  const params = new URLSearchParams(search);
  const entries = [...params.entries()];
  return pinned.some((entry) => {
    if (!new RegExp(`^(?:${entry.path})$`).test(path)) return false;
    const declared = Object.entries(entry.query);
    return (
      entries.length === declared.length &&
      declared.every(([name, value]) => params.getAll(name).length === 1 && params.get(name) === value)
    );
  });
}

export function rule(pack: PolicyPack, method: string, path: string) {
  const firewall = firewallRule(pack, method, path);
  if (firewall) return firewall;
  const base = serverPath(pack);
  const keys = keyPath(pack);
  const volumes = volumePath(pack);
  if (pack.runtime.volumes) {
    const volume = new RegExp(
      pack.rules.actionStyle === 'path'
        ? `^${volumes}/(${id})(?:/actions/(attach|detach|resize))?$`
        : `^${volumes}/(${uuid})(/actions)?$`,
    ).exec(path);
    if (path === volumes) {
      if (method === 'GET') return { kind: 'volumeList' } as const;
      if (method === 'POST') return { kind: 'volumeCreate' } as const;
    }
    if (volume && !volume[2]) {
      if (method === 'GET') return { kind: 'volumeRead', id: volume[1]! } as const;
      if (method === 'DELETE') return { kind: 'volumeDelete', id: volume[1]! } as const;
    }
    if (method === 'POST' && volume?.[2])
      return {
        kind: 'volumeAction',
        id: volume[1]!,
        action: pack.rules.actionStyle === 'path' ? volume[2] : undefined,
      } as const;
    if (
      method === 'POST' &&
      pack.rules.actionStyle === 'body' &&
      path === volumes + '/actions'
    )
      return { kind: 'volumeAction', id: undefined, action: undefined } as const;
  }
  const server = new RegExp(`^${base}/(${pack.lease.serverIdPattern})(?:/actions(?:/([a-z_]+))?)?$`).exec(path);
  if (method === 'GET' && pack.policy.read.some((item) => new RegExp(`^${item}$`).test(path)))
    return { kind: 'read' } as const;
  if (method === 'POST' && samePath(path, createPath(pack))) return { kind: 'create' } as const;
  if (method === 'POST' && path === keys) return { kind: 'addKey' } as const;
  if (method === 'PUT' && pack.rules.actionStyle === 'path' && server && path === `${base}/${server[1]}`)
    return { kind: 'backupLabels', server: server[1]! } as const;
  if (
    method === 'DELETE' &&
    new RegExp(
      pack.rules.actionStyle === 'path' ? `^${pack.rules.snapshotPath}${id}$` : `^${pack.rules.snapshotPath}${snapshotId}$`,
    ).test(path)
  )
    return { kind: 'deleteSnapshot' } as const;
  if (method === 'DELETE' && new RegExp(`^${keys}/(?:${id}|${fingerprint})$`).test(path))
    return { kind: 'deleteKey' } as const;
  if (method === 'DELETE' && server && path === `${base}/${server[1]}`)
    return { kind: 'delete', server: server[1]! } as const;
  if (method === 'POST' && server && path.includes('/actions/'))
    return pack.rules.actionStyle === 'path'
      ? ({ kind: 'action', server: server[1]!, action: server[2] } as const)
      : null;
  if (method === 'POST' && pack.rules.actionStyle === 'body' && server && path.endsWith('/actions'))
    return { kind: 'action', server: server[1]!, action: undefined } as const;
  return directActionRule(pack, method, path);
}

/**
 * A pack may declare a custom native verb for one action: a method other than `POST` and
 * a route suffix after the server id (`/reboots`, `/start`), always as one path segment.
 * The declared subpath is bounded, so it can never name another server or a query.
 */
function directActionRule(pack: PolicyPack, method: string, path: string) {
  const base = serverPath(pack);
  const identifiers = new RegExp(`^(?:${pack.lease.serverIdPattern})$`);
  for (const action of pack.policy.serverAction) {
    const suffix = action.subpath ?? `/actions/${action.command}`;
    if (!path.startsWith(`${base}/`) || !path.endsWith(suffix)) continue;
    const id = path.slice(base.length + 1, path.length - suffix.length);
    if (!identifiers.test(id)) continue;
    if ((action.method ?? 'POST') !== method) continue;
    return { kind: 'action', server: id, action: action.command } as const;
  }
  if (pack.rules.actionStyle !== 'direct-path' || method !== 'POST') return null;
  // `POST ${serverPath}/${id}/${command}`: the verb itself follows the id.
  const match = new RegExp(`^${base}/(${pack.lease.serverIdPattern})/([a-z_]+)$`).exec(path);
  return match ? ({ kind: 'action', server: match[1]!, action: match[2]! } as const) : null;
}

type Row = Record<string, any>;
export function record(value: unknown): Row | null {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Row) : null;
}

/** Duplicate label-list keys fail closed for ownership and lease matching. */
export function markerLabels(
  pack: PolicyPack,
  body: unknown,
  labelPath?: string,
): Record<string, unknown> | null {
  const rules = pack.rules;
  if (rules.marker === 'labels') return record(pointer(body, rules.markerPath));
  if (rules.marker !== 'label-list') return null;
  // `name` and `tags` markers carry no label list; `name` is handled by `hasLabel` via the
  // ownership name prefix. A create body may carry the same label list at a different native
  // path, and with different field names, than a read row (a tag specification request versus
  // a tag set in the answer). Both shapes are pack-declared; the marker itself is identical,
  // and a document that matches neither fails closed.
  const shapes = labelPath === undefined
    ? [
        ...(rules.createLabelListPath === undefined
          ? []
          : [{
              list: rules.createLabelListPath,
              keyField: rules.createLabelKeyField ?? rules.labelKeyField,
              valueField: rules.createLabelValueField ?? rules.labelValueField,
            }]),
        { list: rules.labelListPath, keyField: rules.labelKeyField, valueField: rules.labelValueField },
      ]
    : [{ list: labelPath, keyField: rules.labelKeyField, valueField: rules.labelValueField }];
  for (const shape of shapes) {
    const list = pointer(body, shape.list);
    if (!Array.isArray(list)) continue;
    const result: Record<string, unknown> = Object.create(null);
    for (const item of list) {
      const label = record(item);
      const key = pointer(label, shape.keyField);
      const value = pointer(label, shape.valueField);
      if (typeof key !== 'string' || typeof value !== 'string' || Object.hasOwn(result, key)) return null;
      result[key] = value;
    }
    return result;
  }
  return null;
}

/**
 * A name-marker account is fenced by one fixed name prefix: the relay only ever creates
 * or touches a server whose name carries it. Without this read, every server on the
 * customer's account would look like the relay's own.
 */
export function ownedByPrefix(pack: PolicyPack, body: unknown): string | null {
  const prefix = pack.rules.ownershipNamePrefix;
  if (prefix === undefined) return null;
  const value = pointer(body, pack.rules.markerPath);
  return typeof value === 'string' && new RegExp(`^(?:${prefix})`).test(value) ? value : null;
}

/**
 * The tag list of a row. A create body may carry its tags as one space-separated string
 * (`createTagsFormat: 'space-delimited'`), while a read answer keeps the native array;
 * both spellings are read as the same list. Null when the field is neither.
 */
export function tagList(pack: PolicyPack, body: unknown): unknown[] | null {
  const value = pointer(body, pack.rules.markerPath);
  if (Array.isArray(value)) return value;
  if (pack.rules.createTagsFormat === 'space-delimited' && typeof value === 'string')
    return value.trim().split(/\s+/).filter(Boolean);
  return null;
}

export function hasLabel(
  pack: PolicyPack,
  body: unknown,
  limits: Guardrails,
  labelPath?: string,
) {
  return markerState(pack, body, limits, labelPath) === true;
}

/**
 * The tri-state ownership marker. `null` means the row does not carry the marker field at
 * all, which is not the same as carrying a different value: a volume inventory that cannot
 * be evaluated fails closed instead of being counted as "not ours".
 */
export function markerState(
  pack: PolicyPack,
  body: unknown,
  limits: Guardrails,
  labelPath?: string,
): boolean | null {
  // A name marker has no label field. Its fence is the fixed ownership name prefix, which
  // every create, read, action, delete and inventory listing checks.
  if (pack.rules.marker === 'name') return ownedByPrefix(pack, body) !== null;
  const [key, value] = limits.requiredLabel.split('=') as [string, string];
  if (pack.rules.marker === 'tags') {
    const tags = tagList(pack, body);
    if (tags === null) return null;
    return tags.includes(`${key}:${value}`);
  }
  const labels = markerLabels(pack, body, labelPath);
  if (labels === null) return null;
  return labels[key] === value;
}

export function validLabelOwner(value: unknown): value is string {
  return typeof value === 'string' && /^m[a-f0-9]{62}$/.test(value);
}

/**
 * The relay identity a provider row carries, or null when the row carries none or an
 * ambiguous value. A name-marker account has no label to carry it, so unrecorded
 * name-marker rows are always unproven and never swept.
 */
export function relayMarkerValue(pack: PolicyPack, body: Row): string | null {
  if (pack.lease.marker === 'name') return null;
  if (pack.lease.marker !== 'tags') {
    const labels = markerLabels(pack, body);
    const value = labels?.[relayMarkerKey];
    return typeof value === 'string' ? value : null;
  }
  const tags = tagList(pack, body);
  if (tags === null) return null;
  const values = tags
    .filter((tag): tag is string => typeof tag === 'string' && tag.startsWith(relayMarkerKey + ':'))
    .map((tag) => tag.slice(relayMarkerKey.length + 1));
  return values.length === 1 ? values[0]! : null;
}

/**
 * Stamp this relay's identity onto a lease create body before it reaches the provider.
 * A customer-supplied marker of another value fails the create closed: the relay never
 * creates a row that another relay could later claim, or that this relay could later
 * mistake for its own. A name-marker pack cannot carry it; the ledger row stays the proof.
 */
export function stampRelayMarker(pack: PolicyPack, body: Row, relayId: string): boolean {
  const rules = pack.rules;
  const marker = relayMarkerFor(pack, relayId);
  if (rules.marker === 'name') return true;
  if (rules.marker === 'tags') {
    const current = pointer(body, rules.markerPath);
    const tags = current === undefined ? [] : current;
    const prefix = relayMarkerKey + ':';
    const tag = prefix + marker;
    // A create body may spell its tags as one space-separated string; it is stamped as
    // the same string so the provider receives the shape its API documents.
    if (rules.createTagsFormat === 'space-delimited') {
      if (typeof tags !== 'string') return false;
      const parts = tags.trim().split(/\s+/).filter(Boolean);
      if (parts.some((item) => item.startsWith(prefix) && item !== tag)) return false;
      if (!parts.includes(tag)) parts.push(tag);
      return writePointer(body, rules.markerPath, parts.join(' '));
    }
    if (!Array.isArray(tags)) return false;
    if (tags.some((item) => typeof item !== 'string' || (item.startsWith(prefix) && item !== tag)))
      return false;
    if (!tags.includes(tag)) tags.push(tag);
    return writePointer(body, rules.markerPath, tags);
  }
  if (rules.marker === 'labels') {
    const current = pointer(body, rules.markerPath);
    const existing = current === undefined ? {} : record(current);
    if (!existing) return false;
    if (Object.hasOwn(existing, relayMarkerKey) && existing[relayMarkerKey] !== marker) return false;
    return writePointer(body, rules.markerPath, { ...existing, [relayMarkerKey]: marker });
  }
  // A label-list create body may carry the same list at a different native path than a read.
  const listPath = rules.createLabelListPath ?? rules.labelListPath;
  const keyField = rules.createLabelKeyField ?? rules.labelKeyField;
  const valueField = rules.createLabelValueField ?? rules.labelValueField;
  const list = pointer(body, listPath);
  if (!Array.isArray(list)) return false;
  let found: unknown;
  for (const item of list) {
    const label = record(item);
    if (!label) return false;
    if (pointer(label, keyField) === relayMarkerKey) found = pointer(label, valueField);
  }
  if (found !== undefined && found !== marker) return false;
  if (found === undefined) {
    const key = pointerKey(keyField);
    const value = pointerKey(valueField);
    if (key === null || value === null) return false;
    list.push({ [key]: relayMarkerKey, [value]: marker });
  }
  return true;
}

/**
 * The name a create reserves. Most packs carry it in one body field. An API that stores
 * the name as a tag declares where; a duplicate tag fails closed, exactly like a
 * duplicate marker, so two different names can never be reserved at once.
 */
export function createName(pack: PolicyPack, body: Row): unknown {
  const tag = pack.queryApi?.nameTag;
  if (!tag) return pointer(body, pack.rules.nameField);
  const list = pointer(body, tag.pointer);
  if (!Array.isArray(list)) return undefined;
  const values: unknown[] = [];
  for (const item of list) {
    const row = record(item);
    if (row && pointer(row, tag.keyField) === tag.key) values.push(pointer(row, tag.valueField));
  }
  return values.length === 1 ? values[0] : undefined;
}

/** Whether one SSH key value matches the key kind the pack declares. */
function acceptSshKey(rules: PolicyPack['rules'], key: unknown) {
  const idPattern = new RegExp(
    `^(?:${rules.sshKeyIdPattern ?? '[A-Za-z0-9][A-Za-z0-9_-]{0,63}'})$`,
  );
  const opaque = (value: unknown) =>
    typeof value === 'string' && value.length <= 256 && idPattern.test(value);
  const publicKey = (value: unknown) =>
    typeof value === 'string' &&
    value.length <= 8192 &&
    /^ssh-(?:ed25519|rsa) [A-Za-z0-9+/=]+(?: [^\r\n]*)?$/.test(value);
  // A native key id is an integer; an opaque kind also takes the provider's own string.
  if (rules.sshKeyKind === 'ids') return Number.isSafeInteger(key) && (key as number) > 0;
  if (rules.sshKeyKind === 'opaque' || rules.sshKeyKind === 'objects')
    return (Number.isSafeInteger(key) && (key as number) > 0) || opaque(key);
  return publicKey(key);
}

/**
 * The create body's SSH key field. Every kind is a closed shape: a provider that takes one
 * scalar id, one name, a public-key list, a bare key or nothing at all never accepts a
 * list of another kind.
 */
function acceptSshKeys(rules: PolicyPack['rules'], sshKeys: unknown): boolean {
  // A `none` pack names no key member at all. Its create declaration owns every field the
  // body may carry, so a key member is refused there (an undeclared field) rather than by
  // this check, and a pointer that names a field the create legitimately carries is never
  // misread as a key.
  if (rules.sshKeyKind === 'none') return true;
  const idPattern = new RegExp(
    `^(?:${rules.sshKeyIdPattern ?? '[A-Za-z0-9][A-Za-z0-9_-]{0,63}'})$`,
  );
  // A provider may take an existing key by name; that is one string, not a list.
  if (rules.sshKeyKind === 'name')
    return typeof sshKeys === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:@+-]{0,254}$/.test(sshKeys);
  if (rules.sshKeyKind === 'single-opaque')
    return typeof sshKeys === 'string' && sshKeys.length <= 256 && idPattern.test(sshKeys);
  if (!Array.isArray(sshKeys) || sshKeys.length === 0) return false;
  if (rules.sshKeyKind !== 'objects') return sshKeys.every((key) => acceptSshKey(rules, key));
  // One entry is one object with exactly one field; that field may name the key by its
  // native id or by its name, and nothing else may ride along.
  const fields = new Set(
    [rules.sshKeyObjectField ?? '/id', rules.sshKeyObjectNameField ?? '/id']
      .filter((field) => /^\/[^/~]+$/.test(field))
      .map((field) => field.slice(1)),
  );
  void fields;
  return sshKeys.every((entry) => {
    const row = record(entry);
    if (!row) return false;
    const names = Object.keys(row);
    if (names.length === 0) return false;
    for (const name of names)
      if (name !== (rules.sshKeyObjectField ?? '/id').slice(1) && name !== (rules.sshKeyObjectNameField ?? '/id').slice(1))
        return false;
    const name = names[0]!;
    if (!fields.has(name)) return false;
    const value = row[name];
    if (typeof value === 'number') return Number.isSafeInteger(value) && value > 0;
    return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:@+-]{0,254}$/.test(value);
  });
}

/**
 * The plan an operator's allow-list names, read from the value a create sends. A provider
 * that addresses a plan by a composed path (`zones/<zone>/machineTypes/<type>`) is declared
 * with `rules.planValuePrefix`, which is stripped here so the bare plan remains the one
 * spelling the allow-list carries.
 */
export function planForAllowList(
  rules: Pick<PolicyPack['rules'], 'planValuePrefix'>,
  plan: string,
): string {
  const prefix = rules.planValuePrefix;
  if (prefix !== undefined && prefix.length > 0 && plan.startsWith(prefix))
    return plan.slice(prefix.length);
  return plan;
}

/**
 * Whether a plan the create sends is the plan `allowed` names, as the bare plan or with the
 * pack's own prefix in front of it.
 */
export function planAllowed(
  rules: Pick<PolicyPack['rules'], 'planValuePrefix'>,
  allowed: readonly string[],
  plan: string,
): boolean {
  if (allowed.includes(planForAllowList(rules, plan))) return true;
  const prefix = rules.planValuePrefix;
  return prefix !== undefined && prefix.length > 0 && allowed.some((name) => prefix + name === plan);
}

export function acceptCreate(
  pack: PolicyPack,
  body: Record<string, unknown>,
  limits: Guardrails,
) {
  const rules = pack.rules;
  const plan = pointer(body, rules.planField);
  const region = rules.regionField === null ? 'fixed' : pointer(body, rules.regionField);
  const image = pointer(body, rules.imageField);
  const name = createName(pack, body);
  const sshKeys = pointer(body, rules.sshKeysField);
  const sshKeyFields = acceptSshKeys(rules, sshKeys);
  const marker = markerLabels(pack, body);
  const tags = tagList(pack, body);
  const owner = marker?.[rules.ownerKey ?? ''];
  return (
    only(
      body,
      pack.rules.createDevices
        ? [...pack.policy.create, pack.rules.createDevices.pointer]
        : [...pack.policy.create],
      nestedPointers(pack),
    ) &&
    typeof name === 'string' &&
    /^[a-z0-9][a-z0-9-]{1,62}$/.test(name) &&
    typeof plan === 'string' &&
    planAllowed(rules, limits.plans, plan) &&
    // A region-addressed endpoint carries the region in its origin, not in the request.
    (rules.regionField === null || (typeof region === 'string' && limits.regions.includes(region))) &&
    (typeof image === 'string' ||
      (Number.isSafeInteger(image) && Number(image) > 0)) &&
    sshKeyFields &&
    hasLabel(pack, body, limits) &&
    (rules.marker === 'name'
      ? ownedByPrefix(pack, body) !== null
      : rules.marker === 'tags'
        ? tags !== null && tags.some((tag) =>
            typeof tag === 'string' && new RegExp(`^${rules.ownerPattern}$`).test(tag))
        : typeof owner === 'string' &&
          new RegExp(`^${rules.ownerPattern}$`).test(owner)) &&
    (rules.createRule === 'none'
      ? true
      : rules.createRule === 'network'
        ? pointer(body, rules.networkField) === undefined ||
          onlyNested(pointer(body, rules.networkField), rules.networkField, rules.networkFields) &&
            Object.values(record(pointer(body, rules.networkField))!).every((value) => typeof value === 'boolean')
        : pointer(body, rules.backupsField) === undefined || pointer(body, rules.backupsField) === false)
  );
}

/**
 * Whether an action body is closed. A body that carries `type` names its command there and
 * must declare that field; every other body carries only the fields the pack lists for the
 * command, so a route-declared verb sends no body at all unless the pack says otherwise.
 */
export function actionBodyAllowed(rules: PolicyPack['rules'], body: Record<string, unknown>, command: string) {
  const declared: readonly string[] = rules.actionFields[command] ?? [];
  // A body carrying `type` is the native form of a body-addressable API alone.
  if (Object.hasOwn(body, 'type')) return rules.actionStyle === 'body' && typeof body.type === 'string';
  const allowed = new Set([...declared, ...(rules.actionStyle === 'body' ? ['/type'] : [])]
    .map(pointerKey)
    .filter((key) => key !== null));
  return Object.keys(body).every((key) => allowed.has(key));
}

export function acceptAction(
  pack: PolicyPack,
  action: string | undefined,
  body: Record<string, unknown>,
) {
  const rules = pack.rules;
  // The action name is the route's when it declares one; only a body-addressed API names
  // its command in the body, and then only with a string.
  const command = action !== undefined || rules.actionStyle !== 'body' ? action : body.type;
  return (
    typeof command === 'string' &&
    actionClass(pack, command) !== null &&
    actionBodyAllowed(rules, body, command)
  );
}

function positiveInteger(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

/** Stamp the customer fence onto native creates, including requests from existing adapters. */
export function prepareVolumeCreate(pack: PolicyPack, body: Row, limits: Guardrails) {
  const rules = pack.rules;
  const marker = pointerKey(rules.markerPath);
  const labelsStyle = rules.marker === 'labels';
  const region = rules.regionField === null ? undefined : pointer(body, rules.regionField);
  const size = pointer(body, rules.volumeSizeField);
  const [key, value] = limits.requiredLabel.split('=') as [string, string];
  if (
    marker === null ||
    !only(body, [...pack.policy.volumeCreate]) ||
    typeof body.name !== 'string' ||
    !/^[a-z0-9][a-z0-9-]{0,63}$/.test(body.name) ||
    typeof region !== 'string' ||
    !limits.regions.includes(region) ||
    !positiveInteger(size)
  )
    return null;
  if (labelsStyle) {
    const current = pointer(body, rules.markerPath);
    const labels = current === undefined ? {} : record(current);
    if (
      !labels ||
      Object.values(labels).some((item) => typeof item !== 'string') ||
      (Object.hasOwn(labels, key) && labels[key] !== value) ||
      (body.automount !== undefined && typeof body.automount !== 'boolean')
    )
      return null;
    return { ...body, [marker]: { ...labels, [key]: value } };
  }
  const current = pointer(body, rules.markerPath);
  const tags = current === undefined ? [] : current;
  const tag = `${key}:${value}`;
  if (
    !Array.isArray(tags) ||
    tags.some((item) => typeof item !== 'string' || (item.startsWith(key + ':') && item !== tag))
  )
    return null;
  return { ...body, [marker]: [...new Set([...tags, tag])] };
}

/** Pack-declared create fields that must carry an exact value (for example backups off). */
export function acceptCreateOptions(pack: PolicyPack, body: Row) {
  return (pack.rules.createRequired ?? []).every(
    (rule) => pointer(body, rule.field) === rule.equals,
  );
}

/**
 * Validate every entry of a pack-declared device array. Certified actions must name a
 * source the caller certifies through `allowedImage`; all other actions must not name an
 * existing device. Every device reports its declared size in GB, so the caller can apply
 * MAX_VOLUME_GB and count created devices as volume creates. When a lease id is given,
 * every device is stamped with the lease marker so a later teardown can prove that the
 * relay created it.
 */
export function createDevices(
  pack: PolicyPack,
  body: Row,
  leaseId?: string,
  limits?: Guardrails,
) {
  const config = pack.rules.createDevices;
  if (!config) return [];
  const rows = pointer(body, config.pointer);
  if (!Array.isArray(rows) || rows.length === 0) return null;
  const devices: { source: unknown; certified: boolean; size: number | undefined }[] = [];
  for (const item of rows) {
    const row = record(item);
    if (!row || !onlyNested(row, '', config.fields)) return null;
    const action = pointer(row, config.actionField);
    if (typeof action !== 'string' || !config.actions.includes(action)) return null;
    const source = pointer(row, config.sourceField);
    const certified = config.certified.includes(action);
    // Cloning a certified template keeps the source; creating a blank device must not attach one.
    if (certified ? source === undefined : source !== undefined) return null;
    const size = pointer(row, config.sizeField);
    // A created device is a new volume, so it must state its size. A clone may omit it to
    // inherit the template's size, or state it to grow the boot disk.
    if (size !== undefined && !positiveInteger(size)) return null;
    if (!certified && size === undefined) return null;
    if (!stampDeviceMarker(row, config.labelField, leaseId, limits)) return null;
    devices.push({ source, certified, size: positiveInteger(size) ? size : undefined });
  }
  return devices;
}

function stampDeviceMarker(
  row: Row,
  field: string,
  leaseId: string | undefined,
  limits?: Guardrails,
) {
  const key = pointerKey(field);
  if (key === null || field.slice(1).includes('/')) return false;
  const current = row[key] === undefined ? [] : row[key];
  if (!Array.isArray(current)) return false;
  const required = limits?.requiredLabel.split('=') as [string, string] | undefined;
  const kept: unknown[] = [];
  let requiredSeen = false;
  for (const item of current) {
    const label = record(item);
    if (!label || typeof label.key !== 'string' || typeof label.value !== 'string') return false;
    if (leaseId !== undefined && label.key === leaseMarkerKey) {
      // A device already claimed by another lease is never reused.
      if (label.value !== leaseId) return false;
      continue;
    }
    if (required && label.key === required[0]) {
      // The customer fence is stamped on every created device so the cumulative
      // MAX_VOLUMES inventory counts it exactly like a standalone volume.
      if (label.value !== required[1]) return false;
      requiredSeen = true;
    }
    kept.push(item);
  }
  if (required && !requiredSeen) kept.push({ key: required[0], value: required[1] });
  if (leaseId !== undefined) kept.push({ key: leaseMarkerKey, value: leaseId });
  row[key] = kept;
  return true;
}

export function acceptVolumeAction(
  pack: PolicyPack,
  action: string | undefined,
  body: Row,
  byName: boolean,
) {
  const rules = pack.rules;
  const pathStyle = rules.actionStyle === 'path';
  const command = pathStyle ? action : body.type;
  const regionField = rules.regionField;
  const region = regionField === null ? undefined : pointer(body, regionField);
  if (
    !['attach', 'detach', 'resize'].includes(command) ||
    (!pathStyle && (regionField === null || typeof region !== 'string' || !slug.test(region))) ||
    (byName &&
      (typeof body.volume_name !== 'string' || !/^[a-z0-9][a-z0-9-]{0,63}$/.test(body.volume_name)))
  )
    return false;
  const fields = pathStyle
    ? []
    : ['/type', ...(regionField === null ? [] : [regionField]), ...(byName ? ['/volume_name'] : [])];
  if (command === 'resize') {
    const size = rules.volumeSizeField;
    return only(body, [...fields, size]) && positiveInteger(pointer(body, size));
  }
  if (!pathStyle) {
    const serverField = rules.volumeServerField;
    return only(body, [...fields, serverField]) && positiveInteger(pointer(body, serverField));
  }
  if (command === 'detach') return only(body, fields);
  return (
    only(body, ['/server', '/automount']) &&
    positiveInteger(pointer(body, '/server')) &&
    (body.automount === undefined || typeof body.automount === 'boolean')
  );
}
