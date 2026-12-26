import { canonicalJson, type Guardrails } from './protocol';
import type { PolicyPack } from './packs/schema';
import { pointer, pointerKey, pointerTail } from './pointer';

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
    // The network block itself and every field the pack names there, all absolute pointers:
    // a pack whose `networkFields` names the block (`/security-groups`) closes each entry to
    // the fields it declares beside it (`/security-groups/id`), and one whose block is a
    // rule field closes that field. A block that is itself declared among `networkFields`
    // carries its members as they are; every member the pack declares is closed beneath it.
    ...(rules.networkFields.some((field) => field === rules.networkField)
      ? [rules.networkField]
      : rules.networkFields),
    ...rules.networkFields.flatMap((field) =>
      field === rules.networkField ? [] : [`${rules.networkField}${field}`],
    ),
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
 * The exact query a pack's account read declares, with `{organization}` filled from the
 * operator env and `{region}` (when the caller passes one) from the lease's own placement.
 * A declared value carries no other placeholder, so a pack cannot address anything but the
 * operator's own organization. `null` when the organization is absent or malformed, or a
 * region is named and none is allowed, which makes the lookup fail closed.
 */
export function placementSearch(
  query: Record<string, string> | undefined,
  env: { ACCOUNT_ORGANIZATION?: string },
  region?: string | null,
): string | null {
  const rendered: Array<[string, string]> = [];
  for (const [key, template] of Object.entries(query ?? {})) {
    let value = template;
    const organization = value.split('{organization}');
    if (organization.length > 1) {
      if (organization.length !== 2) return null;
      const account = accountOrganization(env);
      if (account === null) return null;
      value = `${organization[0]}${account}${organization[1]}`;
    }
    if (value.includes('{region}')) {
      if (typeof region !== 'string' || !regionValue.test(region)) return null;
      value = value.split('{region}').join(region);
    }
    if (/[{}]/.test(value)) return null;
    rendered.push([key, value]);
  }
  return rendered.length ? `?${new URLSearchParams(rendered).toString()}` : '';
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
  return placementSearch(project.query, env);
}

/** The one route a pack-declared account identity is answered on. */
export const accountIdentityRoute = '/v1/relay/account';

/**
 * The query of a pack's identity read, with its placeholders filled from this relay's own
 * configuration, or null when the relay cannot fill one (then no read happens at all).
 */
export function accountIdentitySearch(
  identity: NonNullable<PolicyPack['runtime']['accountIdentity']>,
  env: { ACCOUNT_ORGANIZATION?: string },
  region: string | undefined,
): string | null {
  const query = new URLSearchParams();
  for (const [name, template] of Object.entries(identity.query)) {
    let value = template;
    if (value === '{region}') {
      if (region === undefined) return null;
      value = region;
    } else if (value === '{organization}') {
      const organization = accountOrganization(env);
      if (organization === null) return null;
      value = organization;
    } else if (/[{}]/.test(value)) return null;
    query.set(name, value);
  }
  const search = query.toString();
  return search ? `?${search}` : '';
}

/** What a pack's account read states: the account id, and the principal a lease pins. */
export type AccountStatement = {
  id: string;
  organization_id?: string;
  projectId?: string;
  projectDomainId?: string;
};

/**
 * The rows a pack's identity read states, in the shape the pack declares. A pack that names
 * `rows: 'document'` declares ONE account document, and that document is the one row; one
 * that names `rows: 'single'` declares one document that WRAPS the account row at
 * `listPointer` (`{account: {…}}`); every other pack names a row array. A list answered
 * where a document is declared is refused, and so is a document where a list is declared:
 * the pack's declaration decides the shape, never the answer, so a wrapped list
 * (`{data: {euuid}}`) is not a document either.
 */
function identityRows(
  identity: NonNullable<PolicyPack['runtime']['accountIdentity']>,
  body: unknown,
): unknown[] | null {
  if (identity.rows === 'document') {
    const document = pointer(body, identity.listPointer);
    return record(document) ? [document] : null;
  }
  const rows = pointer(body, identity.listPointer);
  if (identity.rows === 'single') {
    const account = record(rows);
    return account === null ? null : [account];
  }
  return Array.isArray(rows) ? rows : null;
}

/** A value an account statement may carry: the identity grammar every account ref shares. */
const statementValue = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

/**
 * The field name under which an organisation read from `organizationPointer` is stated, for
 * the (older) pack declaration that names the row address and no template of its own.
 */
const organizationRowField = 'organizationRowId';

/**
 * A pack's fields, each read from the one selected row (every row must agree): the value,
 * or `undefined` when any row omits it or the rows disagree.
 */
function identityFields(
  identity: NonNullable<PolicyPack['runtime']['accountIdentity']>,
  rows: unknown[],
): Record<string, string | undefined> {
  // A null prototype keeps a pack's own field name (`__proto__` included) an ordinary key
  // of the record the templates are filled from.
  const fields: Record<string, string | undefined> = Object.create(null);
  // An organisation declared by row address alone (`organizationPointer`, no template) is
  // read from the same one row, so both declarations state one account.
  const addresses = {
    ...identity.id.prefix,
    ...(identity.organizationPointer === undefined || identity.id.organizationId !== undefined
      ? {}
      : { [organizationRowField]: identity.organizationPointer }),
  };
  for (const [name, at] of Object.entries(addresses)) {
    const values = rows.map((row) => pointer(row, at));
    const [first] = values;
    fields[name] =
      typeof first === 'string' && values.every((value) => value === first) ? first : undefined;
  }
  return fields;
}

/**
 * A template the pack states the account with: literal text and one field per `{name}`
 * (`civo:{accountId}` is `civo:` and the row's `accountId`). Literal text is the pack's own
 * account namespace and never a value read from the cloud.
 */
function statementTemplate(
  template: string,
  fields: Record<string, string | undefined>,
): string | null {
  let out = '';
  let at = 0;
  for (const match of template.matchAll(/\{([A-Za-z][A-Za-z0-9]*)\}/g)) {
    out += template.slice(at, match.index);
    const value = fields[match[1]!];
    if (value === undefined || !statementValue.test(value)) return null;
    out += value;
    at = match.index + match[0].length;
  }
  out += template.slice(at);
  return statementValue.test(out) ? out : null;
}

/**
 * The account a pack's `id` statement composes from the one selected row, or null when a
 * field it names is missing or malformed. Two templates may be declared: the account id,
 * and the project the lease pins (`/projectId`, `/projectDomainId`), which the vault path
 * stores beside its own account ref and the lease submission forwards to the create.
 */
function identityStatement(
  identity: NonNullable<PolicyPack['runtime']['accountIdentity']>,
  rows: unknown[],
): AccountStatement | null {
  return identityStatementFrom(identity, identityFields(identity, rows));
}

/** One statement from the named fields (`{projectId: '…'}`) a pack's templates spell. */
function identityStatementFrom(
  identity: NonNullable<PolicyPack['runtime']['accountIdentity']>,
  fields: Record<string, string | undefined>,
): AccountStatement | null {
  const id = statementTemplate(identity.id.id, fields);
  if (id === null) return null;
  const statement: AccountStatement = { id };
  // The organisation is the pack's own template (`id.organizationId`). A pack that names
  // only `organizationPointer` (its row address) states that row's value as the identity,
  // and `identityFields` reads it under the name this template spells.
  const organizationTemplate =
    identity.id.organizationId ??
    (identity.organizationPointer === undefined ? undefined : `{${organizationRowField}}`);
  // A pack that declares the row the organisation sits on states one: a statement without
  // it does not name the account that pack describes, so it is refused rather than trusted.
  if (organizationTemplate === undefined && identity.organizationPointer !== undefined)
    return null;
  // The two facts a lease pins beside the account ref (Keystone's project and its domain)
  // and the organisation Scaleway records beside its project are stated by the same answer,
  // or the account is refused.
  for (const [key, template] of Object.entries({
    organization_id: organizationTemplate,
    projectId: identity.id.projectId,
    projectDomainId: identity.id.projectDomainId,
  })) {
    if (template === undefined) continue;
    const value = statementTemplate(template, fields);
    if (value === null) return null;
    Object.assign(statement, { [key]: value });
  }
  // Two spellings of one fact state one account: the row the pack points at and the
  // template that states it must agree, or the answer is ambiguous.
  const organization = fields[organizationRowField];
  if (
    organization !== undefined &&
    statement.organization_id !== undefined &&
    organization !== statement.organization_id
  )
    return null;
  return statement;
}

/**
 * The account the pack states from the answer, or null when the answer does not state
 * exactly one: a missing, empty, malformed or disagreeing answer is never an identity.
 * Nothing else of any row leaves this function.
 */
export function accountIdentityFrom(
  identity: NonNullable<PolicyPack['runtime']['accountIdentity']>,
  body: unknown,
): AccountStatement | null {
  const rows = identityRows(identity, body);
  if (rows === null) return null;
  const selected =
    identity.matchField === undefined
      ? rows
      : rows.filter((row) => pointer(row, identity.matchField!) === identity.matchEquals);
  if (!selected.length || (identity.matchField !== undefined && selected.length !== 1))
    return null;
  return identityStatement(identity, selected);
}

/**
 * The route a pack's account read names, with its `{projectId}` and `{sentinelId}`
 * placeholders filled from the relay's own configuration (the project the pack is bound to,
 * the operator's sentinel object). Null when the pack names one this relay cannot fill, so
 * no read is made with a half-addressed route.
 */
export function accountIdentityPath(
  identity: NonNullable<PolicyPack['runtime']['accountIdentity']>,
  env: { ACCOUNT_ORGANIZATION?: string; SENTINEL_ID?: string },
): string | null {
  const path = identity.pathTemplate;
  if (path === undefined) return null;
  const project = identity.id.prefix.projectId ?? null;
  const sentinel = identity.id.prefix.sentinelId ?? null;
  const filled = accountIdentityTemplate(path, {
    ...(project === null ? {} : { projectId: env.ACCOUNT_ORGANIZATION }),
    ...(sentinel === null ? {} : { sentinelId: env.SENTINEL_ID }),
  });
  return filled !== null && !filled.includes('{') ? filled : null;
}

/**
 * One account template (`civo:{accountId}`) filled from named values; null when one it
 * names is missing or malformed.
 */
function accountIdentityTemplate(
  template: string,
  values: Record<string, string | undefined>,
): string | null {
  let out = '';
  let at = 0;
  for (const match of template.matchAll(/\{([A-Za-z][A-Za-z0-9]*)\}/g)) {
    out += template.slice(at, match.index);
    const value = values[match[1]!];
    if (value === undefined) return null;
    out += value;
    at = match.index + match[0].length;
  }
  out += template.slice(at);
  return out;
}

/**
 * The account a pack states from the principal its credential already authenticates, with no
 * cloud request. `token` is the access token the pack's own exchange just produced (an IBM
 * IAM bearer, a Keystone subject token); `claims` is that token's own identity payload. Every
 * field the pack's `id` templates name must be present, so a token that does not state the
 * account is a refusal, never a default.
 */
export function principalAccountIdentity(
  identity: NonNullable<PolicyPack['runtime']['accountIdentity']>,
  principal: { fields: Record<string, string | undefined> },
): AccountStatement | null {
  // Every pointer the pack names must state a value on the principal; one that does not is
  // a refusal, never a default. The statement is then composed from the principal exactly
  // as from a row (`prefix` points into the principal's own records).
  const fields = principal.fields;
  if (Object.values(fields).some((value) => value === undefined)) return null;
  return identityStatementFrom(identity, fields);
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
/** Safe owner-digest name formats: `mcbp-<ownerDigest12>-<leaseId>` (with or without leading `l`). */
export const ownerLeaseNamePattern = /^mcbp-([a-f0-9]{12})-l([a-f0-9]{31})$/;
export const ownerLeaseNameNoLPattern = /^mcbp-([a-f0-9]{12})-([a-f0-9]{31})$/;
const legacyLeaseNamePattern = /^mcbp-lease-([a-f0-9]{31})$/;
const coNamedDiskSuffixPattern = /^(?:boot|disk|os|vol-[0-9]{1,4}|[0-9]{1,4})$/;

/**
 * Extract the canonical 32-char `l<31 hex>` lease ID from a safe lease server name
 * (`mcbp-lease-<31 hex>` or `mcbp-<ownerDigest12>-<leaseId>`), or null if unmatched.
 */
export function extractLeaseIdFromName(value: string): string | null {
  const legacy = legacyLeaseNamePattern.exec(value);
  if (legacy) return 'l' + legacy[1]!;
  const owned = ownerLeaseNamePattern.exec(value);
  if (owned) return 'l' + owned[2]!;
  const ownedNoL = ownerLeaseNameNoLPattern.exec(value);
  if (ownedNoL) return 'l' + ownedNoL[2]!;
  return null;
}

/**
 * Whether `value` is a safe lease server name. When `leaseId` is given, compares the
 * extracted lease ID strictly (never a prefix match) so a longer name cannot impersonate
 * another server. When `leaseId` is omitted, checks for a relay-shaped prefix.
 */
export function matchesLeaseName(value: string, leaseId?: string): boolean {
  if (leaseId === undefined)
    return value.startsWith('mcbp-lease-') || /^mcbp-[a-f0-9]{12}-l?[a-f0-9]{31}$/.test(value);
  return extractLeaseIdFromName(value) === leaseId;
}

/**
 * Whether a non-server dependency (e.g. a co-named boot disk) matches the owning lease:
 * exact lease name OR `<leaseName>-<boot|disk|os|vol-<n>|<n>>`.
 */
export function coNamedDiskMatchesLease(value: string, leaseId: string): boolean {
  if (matchesLeaseName(value, leaseId)) return true;
  const legacyBase = leaseServerName(leaseId);
  if (value.startsWith(legacyBase + '-')) {
    return coNamedDiskSuffixPattern.test(value.slice(legacyBase.length + 1));
  }
  const ownedMatch = /^mcbp-[a-f0-9]{12}-l?([a-f0-9]{31})-(.+)$/.exec(value);
  if (ownedMatch && 'l' + ownedMatch[1]! === leaseId) {
    return coNamedDiskSuffixPattern.test(ownedMatch[2]!);
  }
  return false;
}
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

/**
 * The item id of a path that is one guarded item's own document read, or null. Each guard
 * names its read with `{item}`; every other character is literal.
 */
export function guardedItemId(pack: PolicyPack, path: string): string | null {
  for (const guard of pack.teardown.guards ?? []) {
    const item = guardItemId(guard, path, pack);
    if (item !== null) return item;
  }
  return null;
}

/** Whether one guard's own read path addresses this exact item. */
export function guardPathMatches(
  guard: NonNullable<PolicyPack['teardown']['guards']>[number],
  item: string,
  pack: PolicyPack,
): boolean {
  return guardItemId(guard, (guard.ownership?.pathTemplate ?? '').replace('{item}', item), pack) === item;
}

function guardItemId(
  guard: NonNullable<PolicyPack['teardown']['guards']>[number],
  path: string,
  pack: PolicyPack,
): string | null {
  const pattern = guard.ownership?.pathTemplate;
  if (pattern === undefined) return null;
  const [before, after, ...rest] = pattern.split('{item}');
  if (after === undefined || rest.length > 0) return null;
  const escape = (value: string) => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  // `volumeId` names the identifier SHAPE ('numeric' or 'uuid'), not a regular expression.
  const identifier = pack.rules.volumeId === 'numeric' ? id : uuid;
  const match = new RegExp(`^${escape(before ?? '')}(${identifier})${escape(after)}$`).exec(path);
  return match ? match[1]! : null;
}

export function rule(pack: PolicyPack, method: string, path: string) {
  const firewall = firewallRule(pack, method, path);
  if (firewall) return firewall;
  // A guarded item's own document read, in the exact form the pack declares it. The pack
  // names the path with `{item}`, never the relay, and this read is how the teardown
  // proves a volume or address riding a server delete is the lease's own.
  if (method === 'GET') {
    const guarded = guardedItemId(pack, path);
    if (guarded !== null) return { kind: 'guardedItem', id: guarded } as const;
  }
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
  if (pack.rules.actionStyle === 'path' && method === 'POST' && server && path.includes('/actions/'))
    return { kind: 'action', server: server[1]!, action: server[2] } as const;
  if (method === 'POST' && pack.rules.actionStyle === 'body' && server && path.endsWith('/actions'))
    return { kind: 'action', server: server[1]!, action: undefined } as const;
  // A verb a pack declares itself (`policy.serverAction[].method`/`.subpath`) is every
  // style's route for that verb, `path` and `body` included, so this runs for all four:
  // a `body` pack may answer `PUT …/{id}/start`. Only `direct-path` also gets the default
  // (`POST …/{id}/{command}`).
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
    // The generic `/actions/{command}` suffix belongs to the `path`/`body` styles, which
    // serve it above; `direct-path` and `none` name every verb the provider documents in
    // this list itself, so a generic path is never theirs.
    if (action.subpath === undefined && pack.rules.actionStyle !== 'path') continue;
    if (!path.startsWith(`${base}/`) || !path.endsWith(suffix)) continue;
    const id = path.slice(base.length + 1, path.length - suffix.length);
    if (!identifiers.test(id)) continue;
    if ((action.method ?? 'POST') !== method) continue;
    return { kind: 'action', server: id, action: action.command } as const;
  }
  // `POST ${serverPath}/${id}/${command}`: the verb itself follows the id. This default
  // belongs to `direct-path` and nothing else (a `path`/`body`/`none` pack names every
  // verb itself); a generic `/actions/...` path matches no segment and stays unserved.
  if (pack.rules.actionStyle !== 'direct-path' || method !== 'POST') return null;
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

/** The catalog row a native plan id resolved to (only the members the pack declares). */
export type PlanValue = Record<string, unknown>;
/**
 * The pack's own declaration of where a plan's public spelling sits and how its catalog row
 * spells it. Every pointer is absolute; nothing here is a provider name or a field the relay
 * guesses, so a pack that names them decides the wire entirely.
 *
 * A body names the plan either as ONE scalar at `planPublicField` (`standard.tiny`) or as one
 * record whose `id` is that spelling and whose `name`/`size` are the row's own tokens; the
 * row's tokens are read from the fields the pack declares, either the catalog's own two
 * fields (`sizeField`/`matchField`) or its `separator` over them.
 */
export type PlanValueFields = {
  planValueIdField?: string | undefined;
  planPublicField?: string | undefined;
  planRowIdField?: string | undefined;
  planValueNameField?: string | undefined;
  planValueSizeField?: string | undefined;
  planCatalog?: {
    idField: string;
    matchField: string;
    sizeField?: string | undefined;
    separator?: string | undefined;
  } | undefined;
};

/** The leaf field name a pointer names (`/family` → `family`); a top-level one is the key. */
function planLeaf(path: string): string {
  return pointerTail(path) ?? path;
}

/**
 * The catalog row fields that spell a plan's two tokens. A pack that declares
 * `planValueNameField`/`planValueSizeField` names the row's own `family`/`size`; one that
 * declares a `separator` names `matchField` and the catalog's `sizeField` beside it. Null
 * for a pack that declares neither, which then has no second token to compare.
 */
function planTokens(
  rules: PlanValueFields,
): { name: string; size: string; separator: string } | null {
  const catalog = rules.planCatalog;
  const nameField = rules.planValueNameField;
  const sizeField = rules.planValueSizeField;
  if (catalog === undefined) return null;
  if (nameField !== undefined && sizeField !== undefined)
    return { name: nameField, size: sizeField, separator: '.' };
  if (catalog.sizeField !== undefined && catalog.separator !== undefined)
    return { name: catalog.matchField, size: catalog.sizeField, separator: catalog.separator };
  return null;
}

/**
 * The public plan a create body names, or null when it cannot be proven. A body that carries
 * a native id the catalog does not publish (`instance-type.id`, a UUID) is resolved through
 * the catalog row the caller read, whose two declared fields spell the public plan
 * (`standard` + `tiny` = `standard.tiny`). The native id is never itself read as a public
 * plan: without a row that states this exact id, the comparison fails closed.
 *
 * The plan the caller named is carried in the body in one of two documented spellings: one
 * scalar at `planPublicField` (`standard.tiny`), or one record there whose `id` is that
 * spelling and whose `name`/`size` are the row's own tokens. Either spelling must agree with
 * the row, and the row decides which one the relay reads back.
 */
export function publicPlan(
  rules: PlanValueFields,
  body: Record<string, unknown>,
  row: PlanValue | null | undefined,
): string | null {
  const idField = rules.planValueIdField;
  const publicField = rules.planPublicField;
  const rowIdField = rules.planRowIdField;
  const tokens = planTokens(rules);
  if (idField === undefined || publicField === undefined || rowIdField === undefined || tokens === null)
    return null;
  const id = pointer(body, idField);
  if (row === null || row === undefined || typeof id !== 'string' || pointer(row, rowIdField) !== id)
    return null;
  const name = pointer(row, tokens.name);
  const size = pointer(row, tokens.size);
  if (typeof name !== 'string' || name.length === 0 || typeof size !== 'string' || size.length === 0)
    return null;
  const spelled = `${name}${tokens.separator}${size}`;
  const raw = pointer(body, publicField);
  if (typeof raw === 'string') return raw === spelled ? spelled : null;
  const stated = record(raw);
  if (stated === null) return null;
  // A record spells its own `id` (the plan the caller named) and the row's two tokens under
  // the row's own names (`family`, `size`), so the two spellings can never disagree.
  if (stated.id !== spelled) return null;
  return stated[planLeaf(tokens.name)] === name && stated[planLeaf(tokens.size)] === size
    ? spelled
    : null;
}

/**
 * Remove the field that only explains the plan (`rules.planPublicField`) from an admitted
 * create body, so the provider receives exactly the members it documents. A no-op for every
 * pack that declares no such field.
 */
export function stripPublicPlan(pack: PolicyPack, body: Record<string, unknown>) {
  const key = pack.rules.planPublicField;
  if (key === undefined) return;
  const name = pointerKey(key);
  if (name !== null) delete body[name];
}

/**
 * Enforce the pack's `createAllocation` rule on a lease create and fill the one value the
 * relay itself supplies. A create must allocate the objects it is priced for and never
 * name one that already exists: a volume id, a snapshot to restore, an address, a network
 * or an image that a later teardown could delete (or that someone else already owns) is
 * exactly the adoption this refuses, before any provider call. `absent` fields must not be
 * sent; `fixed` fields must carry the pack's value; `fill` fields may be omitted or state
 * only an allowed placeholder, and the `{name}`-based default is written when missing.
 *
 * The function mutates `body` only by filling a `fill` field. It returns false when the
 * body cannot obey the rule, so the caller refuses it as `create_guardrails`.
 */
export function applyCreateAllocation(
  pack: PolicyPack,
  body: Record<string, unknown>,
  resolved: Record<string, string | null | undefined> = {},
) {
  const rule = pack.rules.createAllocation;
  if (!rule) return true;
  // ALLOW-LIST. Every nested group a create can allocate into (a volume map, a device list,
  // an address object) holds exactly the fields the pack template spells for it: a group
  // field a template names is admitted, every other field of a group the body sends is
  // refused. That closes a create that carries an allocation field under a spelling no
  // `absent` rule names, while a create the pack itself composes is always admitted.
  const { groups, groupKeys } = templateGroups(pack.rules.createTemplate);
  for (const [key, value] of Object.entries(body)) {
    const allowed = groups.get(key);
    if (allowed === undefined) continue;
    if (!groupAllowed(value, allowed)) return false;
    // The group's own shape is the template's: as many entries as it spells (a boot volume
    // map spells `0` and only `0`), so a second device key is a second device.
    const limit = groupKeys.get(key);
    if (limit !== undefined && Object.keys(value as Record<string, unknown>).length > limit)
      return false;
  }
  for (const field of rule.absent ?? []) {
    if (allocationMatches(body, field).length > 0) return false;
  }
  for (const entry of rule.fixed ?? []) {
    // A fixed field is what the create may state, not what it must send: every value it
    // holds must be the one the pack states, and a field the pack can default stays absent.
    // A create that adds a second device with another type still carries a wrong value.
    if (allocationMatches(body, entry.field).some((value) => !sameScalar(value, entry.equals)))
      return false;
  }
  for (const entry of rule.fill ?? []) {
    const key = allocationKey(body, entry.field);
    if (key === null) return false;
    const placeholder = entry.placeholder ?? '{name}';
    const derived = allocationValue(pack, body, placeholder);
    const value = key.object[key.leaf];
    if (value === undefined) {
      key.object[key.leaf] = derived;
      continue;
    }
    // A stated value must be the one the placeholder derives from THIS body — the value
    // the pack's own template writes — or the placeholder itself when a control-plane
    // build predates the fill. Anything else is an id the caller chose.
    if (typeof value !== 'string' || (value !== placeholder && value !== derived)) return false;
    key.object[key.leaf] = derived;
  }
  for (const entry of rule.pinned ?? []) {
    const expected = resolved[entry.from];
    // A value the relay cannot prove is a refusal: a create never names an object the
    // relay did not resolve itself.
    if (typeof expected !== 'string' || expected.length === 0) return false;
    const values = allocationMatches(body, entry.field);
    if (values.some((value) => value !== expected)) return false;
    if (values.length === 0) {
      const key = allocationKey(body, entry.field);
      if (key === null) return false;
      key.object[key.leaf] = expected;
    }
  }
  return true;
}

/**
 * The fields a create template spells inside each nested group: one entry per top-level
 * key whose template value is an object (a volume map, a device list). A group's own
 * template is walked one level deep, so the members it spells are the ones admitted.
 */
function templateGroups(template: Record<string, unknown> | undefined): {
  groups: Map<string, Set<string>>;
  /** How many entries the template spells for each group. */
  groupKeys: Map<string, number>;
} {
  const groups = new Map<string, Set<string>>();
  const groupKeys = new Map<string, number>();
  if (!template) return { groups, groupKeys };
  for (const [key, value] of Object.entries(template)) {
    if (value === null || typeof value !== 'object' || Array.isArray(value)) continue;
    const fields = new Set<string>();
    for (const member of Object.values(value as Record<string, unknown>)) {
      if (member === null || typeof member !== 'object' || Array.isArray(member)) continue;
      for (const field of Object.keys(member as Record<string, unknown>)) fields.add(field);
    }
    // A group whose template spells no member (a device list the composer builds item by
    // item) is not closed here: there is no template member to compare against, and the
    // pack's own `createAllocation` rules are what bound it.
    if (fields.size > 0) {
      groups.set(key, fields);
      groupKeys.set(key, Object.keys(value as Record<string, unknown>).length);
    }
  }
  return { groups, groupKeys };
}

/**
 * Whether a create's nested group carries only the fields the template spells for it, in
 * each of its entries. A group that is not the shape the template spells (not an object, or
 * holding a member that is not an object) is refused, never read as an empty group.
 */
function groupAllowed(value: unknown, allowed: ReadonlySet<string>) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
  return Object.values(value as Record<string, unknown>).every(
    (entry) =>
      entry !== null &&
      typeof entry === 'object' &&
      !Array.isArray(entry) &&
      Object.keys(entry as Record<string, unknown>).every((field) => allowed.has(field)),
  );
}

/** Whether a create value is the scalar the rule states (numbers compared by value). */
function sameScalar(value: unknown, expected: unknown) {
  if (typeof expected === 'number' && typeof value === 'number') return value === expected;
  return value === expected;
}

/**
 * Every value an allocation pointer reads from the body. A `*` segment matches each
 * device key, so a rule states what the create carries without naming one device.
 */
function allocationMatches(body: Record<string, unknown>, field: string): unknown[] {
  const keys = field.slice(1).split('/');
  let current: unknown[] = [body];
  for (const key of keys) {
    const next: unknown[] = [];
    for (const item of current) {
      const row = record(item);
      if (!row) continue;
      if (key === '*') next.push(...Object.values(row));
      else if (Object.hasOwn(row, key)) next.push(row[key]);
    }
    current = next;
  }
  return current;
}

/** The direct object child a fill field addresses, and its last key. */
function allocationKey(
  body: Record<string, unknown>,
  field: string,
): { object: Record<string, unknown>; leaf: string } | null {
  if (!field.startsWith('/')) return null;
  const keys = field.slice(1).split('/');
  // A fill field addresses one object, so a wildcard there would be ambiguous.
  if (keys.some((key) => key === '' || key === '*' || key.includes('~'))) return null;
  let object = body;
  for (const key of keys.slice(0, -1)) {
    const next = record(object[key]);
    if (!next) return null;
    object = next;
  }
  return { object, leaf: keys[keys.length - 1]! };
}

/** Resolve one allowed placeholder from the lease's own values, never from the caller. */
function allocationValue(
  pack: PolicyPack,
  body: Record<string, unknown>,
  template: string,
): string {
  if (template === '{name}') {
    const name = createName(pack, body);
    if (typeof name !== 'string') throw new Error('allocation_name');
    return name;
  }
  const suffix = /^\{name\}(-[a-z0-9]{1,32})$/.exec(template);
  if (suffix) {
    const name = createName(pack, body);
    if (typeof name !== 'string') throw new Error('allocation_name');
    return name + suffix[1]!;
  }
  const lease = leaseIdOf(pack, body);
  const owner = markerLabels(pack, body)?.[pack.rules.ownerKey ?? ''];
  switch (template) {
    case '{leaseName}':
      return 'mcbp-lease-' + (lease ?? '');
    case '{lease}':
      if (lease === null) throw new Error('allocation_lease');
      return lease;
    case '{owner}':
      if (typeof owner !== 'string') throw new Error('allocation_owner');
      return owner;
    default:
      throw new Error('allocation_placeholder');
  }
}

/** The lease id a create carries in its own marker, or null when it names none. */
function leaseIdOf(pack: PolicyPack, body: Record<string, unknown>): string | null {
  if (pack.lease.marker === 'name') {
    const name = createName(pack, body);
    if (typeof name !== 'string') return null;
    const extracted = extractLeaseIdFromName(name);
    if (extracted !== null) return extracted;
    const prefix = pack.rules.ownershipNamePrefix;
    if (typeof prefix !== 'string' || !name.startsWith(prefix)) return null;
    return name.slice(prefix.length);
  }
  if (pack.lease.marker !== 'tags') return null;
  const tags = tagList(pack, body);
  if (tags === null) return null;
  const values = tags
    .filter((tag): tag is string => typeof tag === 'string' && tag.startsWith(leaseMarkerKey + ':'))
    .map((tag) => tag.slice(leaseMarkerKey.length + 1));
  return values.length === 1 ? values[0]! : null;
}

/**
 * The plan an operator's allow-list names, read from the value a create sends. A provider * that addresses a plan by a composed path (`zones/<zone>/machineTypes/<type>`) is declared
 * with `rules.planValuePrefix`, which is stripped here so the bare plan remains the one
 * spelling the allow-list carries.
 */
export function planForAllowList(
  rules: {
    planValuePrefix?: string | undefined;
    planValueIdField?: string | undefined;
  },
  plan: string,
  planValue?: string | null,
): string {
  // A pack that reads the plan back from a catalog row compares that public spelling.
  if (rules.planValueIdField !== undefined) return planValue ?? '';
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
  rules: {
    planValuePrefix?: string | undefined;
    planValueIdField?: string | undefined;
  },
  allowed: readonly string[],
  plan: string,
  planValue?: string | null,
): boolean {
  if (allowed.includes(planForAllowList(rules, plan, planValue))) return true;
  if (rules.planValueIdField !== undefined) return false;
  const prefix = rules.planValuePrefix;
  return prefix !== undefined && prefix.length > 0 && allowed.some((name) => prefix + name === plan);
}

/**
 * `planRow` is the catalog row a pack that names a plan by a native id (`planValueIdField`)
 * read for this body: without it such a create is refused, never read as free of a plan.
 */
export function acceptCreate(
  pack: PolicyPack,
  body: Record<string, unknown>,
  limits: Guardrails,
  planRow?: PlanValue | null,
  /**
   * The placement the relay itself read with its own credential, for the fields a create
   * may only carry as that value (`rules.createAllocation.pinned`: the Scaleway project it
   * is scoped to, the Civo network the region names): the caller's own body proves nothing.
   */
  resolved: Record<string, string | null | undefined> = {},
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
    // A pack that sends a native plan id compares the public plan its catalog row spells;
    // every other pack compares the plan field exactly as the create sends it.
    (rules.planValueIdField === undefined
      ? planAllowed(rules, limits.plans, plan)
      : planAllowed(
          rules,
          limits.plans,
          publicPlan(rules, body, planRow) ?? '',
          publicPlan(rules, body, planRow),
        )) &&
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
        ? networkBlockAllowed(body, rules.networkField, rules.networkFields)
        : pointer(body, rules.backupsField) === undefined || pointer(body, rules.backupsField) === false) &&
    pinnedValuesMatch(pack, body, resolved)
  );
}

/**
 * Every pinned field an ADMITTED create carries is the value the relay read from the cloud,
 * on the body and on each object a nested template keyed by device names. An absent field is
 * refused too: a create that omits a placement the pack pins would be sent without it.
 */
export function pinnedValuesMatch(
  pack: PolicyPack,
  body: Record<string, unknown>,
  resolved: Record<string, string | null | undefined>,
) {
  return (pack.rules.createAllocation?.pinned ?? []).every((entry) => {
    const expected = resolved[entry.from];
    if (typeof expected !== 'string' || expected.length === 0) return false;
    return allocationMatches(body, entry.field).every((value) => value === expected);
  });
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

/**
 * The network block a create may carry. Absent, it is the pack's own default. Present, it is
 * an object whose every member is a boolean the pack declares (`public_net: {ipv4: true,
 * ipv6: false}`); a block that is not an object (a string, a number, a list) is REFUSED,
 * never read into a crash.
 */
function networkBlockAllowed(
  body: Record<string, unknown>,
  field: string,
  fields: readonly string[],
) {
  const value = pointer(body, field);
  if (value === undefined) return true;
  const row = record(value);
  return (
    row !== null &&
    Object.keys(row).length > 0 &&
    onlyNested(row, field, fields) &&
    Object.values(row).every((member) => typeof member === 'boolean')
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
