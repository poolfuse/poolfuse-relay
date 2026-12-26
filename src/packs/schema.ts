import { z } from 'zod';
import { isPointer } from '../pointer';

/**
 * A pack pattern must compile, and must not nest a quantifier inside a quantified group
 * (the `(a+)+b` shape): a hostile or careless pack would otherwise turn one provider
 * response into an unbounded backtracking search inside the relay.
 */
function redosProne(source: string) {
  // A group that contains an UNBOUNDED quantifier and is itself repeated unbounded, e.g.
  // (a+)+, (a*)* or (?:ab+){2,}. Bounded repetitions such as (?:/[0-9]{0,15})? are fine.
  return /\((?:[^()\\]|\\.)*(?:[+*]|\{\d+,\})(?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d+,\})/.test(
    source,
  );
}
const pattern = z.string().min(1).max(512).refine((value) => !redosProne(value), 'Pattern can backtrack exponentially').refine((value) => {
  try { new RegExp(`^(?:${value})$`); return true; } catch { return false; }
}, 'Invalid regular expression');
/** A location inside JSON data must be an RFC 6901 pointer, never a flat key. */
const pointer = z.string().refine((value) => value !== '' && isPointer(value), 'Invalid JSON pointer');
/**
 * A location inside a provider *response*. Several providers answer with the resource or
 * the row array itself, so the empty pointer (the whole document) is valid here.
 */
const responsePointer = z.string().refine((value) => isPointer(value), 'Invalid JSON pointer');
const pointers = z.array(pointer);
const statusList = z.array(z.number().int().min(100).max(599)).min(1);
const scalar = z.union([z.string(), z.number(), z.boolean()]);
/**
 * The placeholders one `createAllocation.fill` value may state. They are exactly the
 * values the relay reads from the body it is about to send: the lease's own name (also
 * with a short suffix, as a boot volume is named), its lease id and its owner marker.
 */
const allocationPlaceholders = ['{name}', '{lease}', '{leaseName}', '{owner}'] as const;
/**
 * A create-allocation field. It is a JSON pointer where one segment may be `*`, which
 * matches any device key: a rule about `/volumes/0/id` must hold for `/volumes/1/id` too,
 * since a second device is exactly what a create must not add.
 */
const allocationPointer = z
  .string()
  .refine(
    (value) => value !== '' && isPointer(value) && value
      .slice(1)
      .split('/')
      .every((key) => key !== '' && (key === '*' || !key.includes('/'))),
    'Invalid allocation pointer',
  );
/**
 * Where a pinned create field takes its value. `lease` units read the lease body the relay
 * already holds; `account` units read the placement the lease states from the connection's
 * own account; `relay` units are what the relay read itself with its own credential before
 * any create (`rules.placementRead`), so no value the caller states is ever trusted. A
 * value the relay cannot prove is a refusal, never a pass-through.
 */
const allocationSource = z.enum([
  'lease.project',
  'lease.network',
  'account.project',
  'account.network',
  // What the RELAY read with its own credential (`rules.placementRead`). A value the lease
  // states proves nothing about the account the create lands in; the relay's own read does.
  'relay.project',
  'relay.network',
]);
/** `{name}` with a suffix: `{name}-0` is the lease's own boot volume, not a constant. */
const allocationSuffix = '^\\{name\\}(?:-[a-z0-9]{1,32})?$';
/** Whether a string is exactly one allowed placeholder (or `{name}` with a short suffix). */
export function isAllocationPlaceholder(value: string): boolean {
  return (allocationPlaceholders as readonly string[]).includes(value) || new RegExp(allocationSuffix).test(value);
}
/**
 * What a create may carry for the fields that could otherwise name an existing object:
 * `absent` pointers that must not be sent, `fixed` pointers that must carry one stated
 * value, and `fill` pointers that may omit or state only an allowed placeholder, which the
 * relay fills. A `fill` field that states anything else is refused.
 */
const createAllocation = z.object({
  absent: z.array(allocationPointer).optional(),
  fixed: z.array(z.object({ field: allocationPointer, equals: scalar }).strict()).optional(),
  fill: z.array(z.object({
    field: allocationPointer,
    /** The placeholder a missing value is filled from; the default `{name}`. */
    placeholder: z.string().min(1).refine(isAllocationPlaceholder, 'Unknown allocation placeholder').optional(),
  }).strict()).optional(),
  /** Fields whose value the relay itself resolves from its own account, never the caller. */
  pinned: z.array(z.object({ field: allocationPointer, from: allocationSource }).strict()).optional(),
}).strict()
  .refine(
    (value) =>
      (value.absent?.length ?? 0) + (value.fixed?.length ?? 0) + (value.fill?.length ?? 0) +
      (value.pinned?.length ?? 0) > 0,
    'A create allocation rule names at least one field',
  )
  .refine(
    (value) => {
      // One field cannot be both forbidden and required. A field named twice is a rule the
      // relay cannot obey, so the pack is refused instead of one branch winning by accident.
      const seen = new Set<string>();
      for (const field of [
        ...(value.absent ?? []),
        ...(value.fixed ?? []).map((entry) => entry.field),
        ...(value.fill ?? []).map((entry) => entry.field),
        ...(value.pinned ?? []).map((entry) => entry.field),
      ]) {
        if (seen.has(field)) return false;
        seen.add(field);
      }
      return true;
    },
    'A create allocation rule names each field once',
  );
/**
 * A path may contain only the placeholders the executor can fill in, and must be a
 * canonical pathname: no traversal, dot segments, query, fragment, backslash or
 * percent-encoded separators. Query parameters belong in the structured `query` field.
 */
const pathTemplate = z.string().min(1).refine((value) => {
  if (!value.startsWith('/') || value.startsWith('//') || value.includes('//')) return false;
  if (/[\\?#]/.test(value) || value.includes('..')) return false;
  // Reject percent-encoded '.', '/', '?' and '#' in either case.
  if (/%(?:2e|2f|3f|23)/i.test(value)) return false;
  if (/[\s\x00-\x1f\x7f]/.test(value)) return false;
  // `{region}` is filled with one bounded, URL-safe token, exactly like an identifier,
  // and `{op}` is one bounded opaque operation id.
  return !/[{}]/.test(
    value
      .replaceAll('{id}', '')
      .replaceAll('{item}', '')
      .replaceAll('{region}', '')
      .replaceAll('{op}', ''),
  );
}, 'Invalid path template');
const uses = (value: string, name: 'id' | 'item') => value.includes(`{${name}}`);

const pagination = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('none') }).strict(),
  z.object({
    kind: z.literal('page-number'),
    pageParam: z.string().min(1),
    perPageParam: z.string().min(1).nullable(),
    perPage: z.number().int().positive().max(200),
    totalPagesPointer: pointer.nullable().optional(),
    totalRowsPointer: pointer.nullable().optional(),
    nextPointer: pointer.nullable().optional(),
  }).strict(),
  z.object({
    kind: z.literal('offset-limit'),
    offsetParam: z.string().min(1),
    limitParam: z.string().min(1),
    limit: z.number().int().positive().max(200),
  }).strict(),
  z.object({
    kind: z.literal('cursor-link'),
    nextLinkPointer: pointer,
    /** Query parameters a continuation may change; every other parameter must match. */
    cursorParams: z.array(z.string().min(1)).min(1),
  }).strict(),
  /**
   * A cursor the caller passes back as a query parameter: page one is the initial
   * collection, and each continuation carries the token read from `nextTokenPointer`
   * (a null, missing or empty token is the end of the walk).
   */
  z.object({
    kind: z.literal('cursor-token'),
    tokenParam: z.string().min(1).max(64),
    nextTokenPointer: pointer,
    limitParam: z.string().min(1).max(64).nullable().optional(),
    limit: z.number().int().positive().max(200).nullable().optional(),
  }).strict(),
]);

const markerKind = z.enum(['labels', 'label-list', 'tags', 'name']);

/**
 * How a teardown step proves an item belongs to the lease before deleting it. A `name`
 * marker carries the lease identity in the row's name field, so it names no key.
 * `coNamedSuffix` allows a non-server dependency (e.g. a boot disk) named
 * `<serverName>-boot|disk|os|<n>` to match the owning lease.
 */
const ownership = z.object({
  pathTemplate,
  pointer,
  kind: markerKind,
  key: z.string().min(1).optional(),
  /** Allow a co-named boot disk suffix (`-boot`, `-disk`, `-os`, `-<n>`) on item checks only. */
  coNamedSuffix: z.boolean().optional(),
  /** Query parameters for the ownership read; a value may carry `{region}`. */
  query: z.record(z.string().max(256)).optional(),
}).strict()
  .refine((value) => uses(value.pathTemplate, 'item') && !uses(value.pathTemplate, 'id'), 'Ownership checks address one item')
  .refine((value) => value.kind === 'name' || value.key !== undefined, 'Marker checks name their key');

const waitFor = z.object({
  pathTemplate,
  pointer,
  equals: scalar,
  timeoutSeconds: z.number().int().positive().max(3600),
  intervalSeconds: z.number().int().positive().max(300),
}).strict()
  .refine((value) => value.intervalSeconds <= value.timeoutSeconds, 'Interval exceeds timeout')
  .refine((value) => uses(value.pathTemplate, 'id') && !uses(value.pathTemplate, 'item'), 'Wait paths address the server');

const serverOwnership = z.object({
  pathTemplate,
  pointer,
  kind: markerKind,
  key: z.string().min(1).optional(),
  /** Query parameters for the ownership read; a value may carry `{region}`. */
  query: z.record(z.string().max(256)).optional(),
}).strict()
  .refine((value) => uses(value.pathTemplate, 'id') && !uses(value.pathTemplate, 'item'), 'Ownership checks address the server')
  .refine((value) => value.kind === 'name' || value.key !== undefined, 'Marker checks name their key');

/** A step may accept a provider state-conflict status only while the server is already settled. */
const stateConflict = z.object({
  statuses: statusList,
  pathTemplate,
  pointer,
  equals: scalar,
}).strict().refine((value) => uses(value.pathTemplate, 'id') && !uses(value.pathTemplate, 'item'), 'State checks address the server');

const forEach = z.object({
  fromStep: z.number().int().nonnegative(),
  pointer,
  /** `array` (default) iterates the rows; `object-values` iterates a keyed object's values. */
  sourceKind: z.enum(['array', 'object-values']).optional(),
  /** Object-map sources skip their bookkeeping keys (for example `slice_0`). */
  skipKeyPrefix: z.string().min(1).max(64).optional(),
  idPointer: pointer.nullable(),
  ownership,
}).strict();

const teardownStep = z.object({
  method: z.enum(['GET', 'POST', 'PUT', 'DELETE']),
  pathTemplate,
  query: z.record(z.string().max(256)).optional(),
  body: z.record(z.unknown()).optional(),
  /** The native action for a query API pack; inferred from the path when absent. */
  action: z.string().min(1).optional(),
  expectStatus: statusList,
  waitFor: waitFor.optional(),
  stateConflict: stateConflict.optional(),
  forEach: forEach.optional(),
}).strict().superRefine((step, ctx) => {
  const fail = (message: string) => ctx.addIssue({ code: z.ZodIssueCode.custom, message });
  if (step.waitFor && step.forEach) fail('Conflicting step directives');
  if (step.forEach) {
    if (!uses(step.pathTemplate, 'item') || uses(step.pathTemplate, 'id')) fail('forEach paths address one item');
    if (step.body) fail('forEach steps use the stored recipe body only');
  } else if (!uses(step.pathTemplate, 'id') || uses(step.pathTemplate, 'item')) {
    fail('Step paths address the server');
  }
});

const absence = z.discriminatedUnion('kind', [
  z.object({
    kind: z.literal('status'),
    pathTemplate,
    query: z.record(z.string().max(256)).optional(),
    expectStatus: z.literal(404),
    /**
     * A read that answers `200` with a terminal state (a tombstone row) is absence too;
     * any other live state keeps failing closed as `provider_delete_pending`.
     */
    terminalStates: z.object({ pointer, values: z.array(z.string().min(1).max(64)).min(1) }).strict().optional(),
  }).strict(),
  z.object({ kind: z.literal('marker-list-empty'), pathTemplate, expectStatus: z.literal(404) }).strict(),
  /**
   * Proof for clouds that return HTTP 200 with a terminal lifecycle state (e.g. EC2 `terminated`)
   * instead of 404. `accept404` defaults to true because tombstones eventually expire to 404.
   */
  z.object({
    kind: z.literal('terminated_state'),
    pathTemplate,
    query: z.record(z.string().max(256)).optional(),
    method: z.enum(['GET', 'POST']).optional(),
    action: z.string().min(1).optional(),
    body: z.record(z.unknown()).optional(),
    pointer,
    values: z.array(z.string().min(1).max(64)).min(1),
    accept404: z.boolean().optional(),
  }).strict(),
  /**
   * Proof for clouds without a reliable per-resource 404: fetch the collection list and confirm
   * the server ID is absent. Fails closed on non-array responses or when `requireNonEmptyList`
   * is true and the returned list is empty.
   */
  z.object({
    kind: z.literal('absent_from_list'),
    pathTemplate,
    query: z.record(z.string().max(256)).optional(),
    method: z.enum(['GET', 'POST']).optional(),
    action: z.string().min(1).optional(),
    body: z.record(z.unknown()).optional(),
    collectionPointer: responsePointer,
    idPointer: pointer,
    requireNonEmptyList: z.boolean().optional(),
  }).strict(),
  /**
   * Proof for JSON-RPC / APIs that signal absence via a typed error code in a 4xx body
   * (e.g. Lightsail `400 { "__type": "NotFoundException" }`). Any other status, code, or
   * malformed body fails closed.
   */
  z.object({
    kind: z.literal('typed_exception'),
    pathTemplate,
    query: z.record(z.string().max(256)).optional(),
    method: z.enum(['GET', 'POST']).optional(),
    action: z.string().min(1).optional(),
    body: z.record(z.unknown()).optional(),
    statuses: z.array(z.number().int().min(400).max(499)).min(1),
    codePointer: pointer,
    codes: z.array(z.string().min(1).max(128)).min(1),
  }).strict(),
]);

/**
 * A single parameter injected into a `postDeletePurge` request body: either a constant
 * scalar/array (e.g. `delete_permanently: true`) or extracted at runtime from a prior step's
 * saved JSON response (e.g. `volume_ids`, `trash_id`).
 */
const postDeletePurgeParam = z.object({
  name: z.string().regex(/^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/),
  value: z.union([scalar, z.array(scalar)]).optional(),
  fromStep: z.number().int().nonnegative().optional(),
  pointer: responsePointer.optional(),
  asArray: z.boolean().optional(),
}).strict().refine(
  (param) =>
    (param.value !== undefined) !== (param.fromStep !== undefined && param.pointer !== undefined),
  'A purge parameter specifies either a constant value or a runtime source (fromStep + pointer)',
);

/**
 * Parameterized post-delete cleanup step for timed trash bins and detached boot/data disks.
 * Runs after `teardown.steps` and before `teardown.absence`, persisted in teardown state.
 */
const postDeletePurgeStep = z.object({
  kind: z.string().min(1).max(64),
  method: z.enum(['POST', 'PUT', 'DELETE']),
  pathTemplate,
  query: z.record(z.string().max(256)).optional(),
  body: z.record(z.unknown()).optional(),
  action: z.string().min(1).optional(),
  params: z.array(postDeletePurgeParam).optional(),
  forEachFrom: z.object({
    fromStep: z.number().int().nonnegative().optional(),
    listPathTemplate: pathTemplate.optional(),
    listQuery: z.record(z.string().max(256)).optional(),
    collectionPointer: responsePointer,
    matchField: pointer.optional(),
    matchEquals: z.enum(['serverId', 'leaseId']).optional(),
    idPointer: pointer.nullable(),
  }).strict().optional(),
  expectStatus: statusList,
  verifyAbsence: z.object({
    pathTemplate,
    query: z.record(z.string().max(256)).optional(),
    expectStatus: z.literal(404),
  }).strict().optional(),
}).strict();

/**
 * A collection that names the server id it references. When the ownership read finds the
 * server in one of them and the ledger cannot prove it created that item, the teardown
 * halts instead of deleting a server that rides a dependency it does not own.
 */
const teardownGuard = z.object({
  pathTemplate,
  query: z.record(z.string().max(256)).optional(),
  collectionPointer: responsePointer,
  serverIdPointer: pointer,
  /** The field that carries the item's own id (a volume id); the server id by default. */
  idPointer: pointer.optional(),
  /**
   * The field that maps a device key to the item filling it on the guarded row (Scaleway's
   * volume map, `0` → the boot volume). A row whose value is a key, and not the server id,
   * is that server's own device — the provider's own statement of what the create
   * allocated — so it is never the customer's.
   */
  devicePointer: pointer.optional(),
  /**
   * The lease marker a guarded item carries when the lease itself created it (an owned
   * boot volume tagged `mcbp-lease:<id>`). With `ownership` declared, an item that names
   * the server and carries this exact marker is the lease's own and may ride the server
   * delete; an item the provider does not say carries it cannot, and its id is reported.
   */
  ownership: z.object({
    /** The relay's own proof route for one item: one exact path of its own, no aliases. */
    pathTemplate,
    /**
     * The item's own exact read at the provider, when it differs from the proof route (a
     * route the relay already serves for another purpose cannot be that route). Defaults to
     * `pathTemplate`; it is the document (not the list row) that states the marker.
     */
    readTemplate: pathTemplate.optional(),
    query: z.record(z.string().max(256)).optional(),
    field: pointer,
    kind: markerKind,
    key: z.string().min(1).max(64),
  }).strict().optional(),
}).strict();

/** An optional read that can adopt an unledgered dependency when the provider proves the binding. */
const adoptIf = z.object({
  pathTemplate,
  checks: z
    .array(
      z
        .object({
          pointer,
          equals: scalar.optional(),
          equalsServer: z.literal(true).optional(),
        })
        .strict()
        .refine(
          (check) => (check.equals === undefined) !== (check.equalsServer === undefined),
          'Missing or conflicting expected value',
        ),
    )
    .min(1),
})
  .strict()
  .refine(
    (value) => uses(value.pathTemplate, 'item') && !uses(value.pathTemplate, 'id'),
    'Adoption checks address one item',
  );

const teardown = z.object({
  /** Re-read the exact server before every mutating step and require the live lease marker. */
  ownership: serverOwnership.optional(),
  /** Pack-declared dependencies a native delete would cascade into; each must be owned. */
  cascade: z
    .array(
      z.object({
        pointer,
        kind: z.string().min(1),
        adoptIf: adoptIf.optional(),
        /**
         * A dependency someone else attached to the server after its create (a customer's
         * data volume) is left in place and reported, never a stop: nothing keeps the
         * server that is proven ours alive past its TTL or `DELETE`.
         */
        foreign: z.literal('retain').optional(),
      }).strict(),
    )
    .min(1)
    .optional(),
  /**
   * A billable dependency the pack leaves in place on purpose, with the reason. Today this
   * is a declaration only: the teardown interpreter and the receipt do not read it, and the
   * relay still does not delete the kind. Its job is to make the intent reviewable and to
   * satisfy `billableClosureGaps` (checked by `scripts/check-relay-pack-closure.mjs`) so an
   * uncovered billable kind cannot pass as covered. A pack that sets it is rejected by a
   * relay older than this field (`teardown` is `.strict()`), so publish the pack and the
   * relay upgrade together.
   */
  retained: z
    .array(z.object({ kind: z.string().min(1), reason: z.string().min(20) }).strict())
    .min(1)
    .optional(),
  steps: z.array(teardownStep).min(1),
  /**
   * The server field that maps a device key to the volume filling it (Scaleway's
   * `volumes` object, `0` → the boot volume). A captured device is the provider saying
   * which volume its own create put on the server, so it is the lease's own even when the
   * create answer was lost and its tag was never written.
   */
  devices: z
    .object({
      pointer,
      idPointer: pointer,
      /** A keyed device map's bookkeeping keys, which are not devices. */
      skipKeyPrefix: z.string().min(1).max(64).optional(),
      /**
       * Every place the map may be read: a captured step answers the row as the provider
       * sends it (Scaleway's delete step reads `{ server }`), while the ownership read the
       * delete is ordered after also answers it. `pointer` is always tried first.
       */
      rows: z.array(pointer).min(1).optional(),
    })
    .strict()
    .optional(),
  /**
   * Collections whose members name the server. A member the pack can prove is the lease's
   * own rides the delete; one it cannot is reported and left in place, never a stop: a
   * server proven ours is deleted whatever another person attached to it.
   */
  guards: z.array(teardownGuard).min(1).optional(),
  /**
   * Parameterized post-delete cleanup steps for timed trash bins and detached disks,
   * injecting runtime-extracted IDs (`volume_ids`, `delete_permanently`, `trash_id`).
   */
  postDeletePurge: z.array(postDeletePurgeStep).min(1).max(16).optional(),
  absence,
}).strict().superRefine((value, ctx) => {
  if (value.absence.kind === 'absent_from_list') {
    if (uses(value.absence.pathTemplate, 'id') || uses(value.absence.pathTemplate, 'item'))
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'List absence paths address the collection' });
  } else if (value.absence.kind === 'typed_exception') {
    if (uses(value.absence.pathTemplate, 'item'))
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'Absence paths cannot address an item' });
  } else if (!uses(value.absence.pathTemplate, 'id') || uses(value.absence.pathTemplate, 'item')) {
    ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'Absence paths address the server' });
  }
  for (const [index, purge] of (value.postDeletePurge ?? []).entries()) {
    for (const [pIndex, param] of (purge.params ?? []).entries()) {
      if (param.fromStep !== undefined && param.fromStep >= value.steps.length)
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: 'Purge parameter sources a teardown step',
          path: ['postDeletePurge', index, 'params', pIndex, 'fromStep'],
        });
    }
    const each = purge.forEachFrom;
    if (each) {
      const fromCaptured = each.fromStep !== undefined;
      const fromScopedList =
        each.listPathTemplate !== undefined &&
        each.matchField !== undefined &&
        each.matchEquals !== undefined;
      if (!fromCaptured && !fromScopedList)
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: 'forEachFrom requires fromStep or a lease-scoped listPathTemplate (matchField + matchEquals)',
          path: ['postDeletePurge', index, 'forEachFrom'],
        });
      if (each.fromStep !== undefined && each.fromStep >= value.steps.length)
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: 'forEachFrom sources a teardown step',
          path: ['postDeletePurge', index, 'forEachFrom', 'fromStep'],
        });
      if (!uses(purge.pathTemplate, 'item'))
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: 'forEachFrom purge paths address one item',
          path: ['postDeletePurge', index, 'pathTemplate'],
        });
    }
  }
  for (const [index, guard] of (value.guards ?? []).entries())
    if (uses(guard.pathTemplate, 'id') && !uses(guard.pathTemplate, 'item'))
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: 'Guard collections are not per-server reads',
        path: ['guards', index],
      });
  value.steps.forEach((step, index) => {
    if (step.forEach && step.forEach.fromStep >= index)
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: 'forEach sources an earlier step',
        path: ['steps', index, 'forEach', 'fromStep'],
      });
  });
});

/* ==========================================================================
 * Auth families (relay-auth-families section).
 *
 * `endpoint.auth` describes how one request is authorized. The variants are
 * protocol families, never providers: every provider whose API uses the family is
 * then pack-only. Every secret is a *name* resolved from the relay's own secret
 * configuration; a pack never carries a credential value.
 *
 * Legacy packs keep `authHeader`/`authPrefix`/`authStyle`; the schema accepts
 * exactly one of the two forms so an existing pack hash is unchanged.
 * ========================================================================== */

/** A named secret slot, resolved by the relay from `CLOUD_API_SECRETS`. */
const secretName = z.string().regex(/^[A-Za-z][A-Za-z0-9_]{0,63}$/, 'Invalid secret name');
const authHeaderName = z.string().regex(/^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$/, 'Invalid header name');
const authMethods = z.enum(['GET', 'POST', 'PUT', 'PATCH', 'DELETE']);
/**
 * The named parts a signing template may interpolate. Every other `{...}` token is
 * refused, so a pack cannot smuggle code or a provider-specific rule into the signer.
 */
const templateParts = new Set([
  'method', 'path', 'action', 'query', 'queryValues', 'queryNames', 'target', 'fullUrl',
  'body', 'bodySha256', 'contentMd5', 'contentType', 'date', 'amzDate', 'dateStamp',
  'timestamp', 'timestampMs', 'nonce', 'req', 'signature', 'credential',
]);
/** A local name a pack uses inside `{secret.<name>}`; never a value, never a header. */
const localName = z.string().regex(/^[a-z][a-z0-9_]{0,31}$/, 'Invalid template secret name');
/**
 * Headers a pack may never set. `authorization` is the family's own credential header and
 * is allowed only when the template derives it from a signature or a secret; `host`,
 * cookies and forwarding headers would let a pack redirect or impersonate the transport.
 */
const forbiddenHeader = /^(?:host|cookie|set-cookie|content-length|transfer-encoding|connection|__proto__|x-forwarded-|forwarded$)/i;
const headerNameValue = z.string().min(1).max(512);
/** A prefix is concatenated into a header value, so it may only carry printable ASCII. */
const authPrefix = z.string().max(64).regex(/^[\x20-\x7e]*$/, 'Invalid auth prefix');
const templateToken = /\{([A-Za-z0-9.]+)\}/g;
/** A secret slot reference inside a template: `{secret.<name>}`. */
const secretReference = /^secret\.([A-Za-z][A-Za-z0-9_]{0,63})$/;

function invalidTemplate(
  value: string,
  secrets: readonly string[],
  allowSignature = false,
): string | null {
  for (const match of value.matchAll(templateToken)) {
    const name = match[1]!;
    const secret = secretReference.exec(name);
    if (secret) {
      if (!secrets.includes(secret[1]!)) return `Unknown secret ${name}`;
      continue;
    }
    if (name === 'signature') {
      if (!allowSignature) return 'The signature is not available in this part';
      continue;
    }
    if (!templateParts.has(name)) return `Unknown template part ${name}`;
  }
  return null;
}

/**
 * Request signing with a bounded template: the material is the declared parts joined by
 * the declared separator, hashed with HMAC-SHA1/256/512 or as a plain digest, and the
 * encoded value is interpolated into the declared headers. Covers signed-timestamp
 * schemes, TKAuth-style canonical lines, OVH-style digests and HMAC query signers.
 */
const signedAuth = z.object({
  kind: z.literal('hmac'),
  algorithm: z.enum(['sha1', 'sha256', 'sha512']),
  /** `keyed` is HMAC with a secret key; `digest` is a plain hash of the material. */
  mode: z.enum(['keyed', 'digest']),
  /** Named slots this scheme uses, referenced as `{secret.<name>}`. */
  secrets: z.record(localName, secretName).refine((value) => Object.keys(value).length > 0, 'At least one secret'),
  /** The slot used as the HMAC key; null for a plain digest. */
  key: z.string().nullable(),
  /** Some schemes base64-decode the key before use (TKAuth). */
  keyEncoding: z.enum(['text', 'base64']),
  /** The signed material, in order. `''` is an empty line in a canonical string. */
  parts: z.array(z.string().max(256)).min(1),
  separator: z.string().max(16),
  encoding: z.enum(['hex', 'base64']),
  /**
   * Where the rendered values travel: headers (the common case) or extra form fields,
   * which is how a form-RPC API carries `req`, `nonce` and `signature`.
   */
  placement: z.enum(['header', 'form']),
  /**
   * Wrap the caller's JSON body into one form field, after merging credential parts into
   * it. The field is available to the template as `{req}`, so a two-part credential whose
   * second part must be rewritten into the body is expressible as data.
   */
  payload: z.object({
    field: z.string().min(1).max(64),
    /** Credential values merged into the payload before it is serialized and signed. */
    fields: z.array(z.object({
      field: z.string().min(1).max(64),
      /** A slot from `secrets`. */
      secret: z.string().min(1).max(64),
      /** Use only this many leading characters of the secret (LunaNode's partial key). */
      take: z.number().int().min(1).max(1024).optional(),
    }).strict()).min(1),
  }).strict().nullable(),
  /** Values to set; an empty rendering omits the header or field entirely. */
  headers: z.record(authHeaderName, headerNameValue)
    .refine((value) => Object.keys(value).length > 0, 'At least one value'),
  methods: z.array(authMethods).min(1),
  /**
   * A literal route prefix removed before `{action}` is computed, for an API whose
   * signature covers a path suffix rather than the request path.
   */
  actionStrip: z.string().max(64).nullable(),
  /** The value `{timestamp}` renders and the header that carries it, when any. */
  timestamp: z.object({
    header: authHeaderName.nullable(),
    unit: z.enum(['seconds', 'milliseconds']),
    offsetSeconds: z.number().int().min(-86_400).max(86_400).optional(),
  }).strict().nullable(),
}).strict();

const sigv4Auth = z.object({
  kind: z.literal('sigv4'),
  /** The algorithm label written into the Authorization header and the string to sign. */
  algorithm: z.enum(['AWS4-HMAC-SHA256', 'ZC2-HMAC-SHA256']),
  /** Region and service of the credential scope; null for a scope-less variant. */
  scope: z.object({
    region: z.string().regex(/^[a-z0-9-]{1,32}$/),
    service: z.string().regex(/^[a-z0-9-]{1,32}$/),
  }).strict().nullable(),
  /** The timestamp header and its format; `amz` is `YYYYMMDDTHHMMSSZ`, `unix` is seconds. */
  timestamp: z.object({
    header: authHeaderName,
    format: z.enum(['amz', 'unix']),
  }).strict(),
  accessKeyId: secretName,
  secretAccessKey: secretName,
  /** Secret slot for an optional session token; null when the credential never expires. */
  sessionToken: secretName.nullable(),
  /** Send and sign `x-amz-content-sha256` (required by some services, harmless for others). */
  contentSha256Header: z.boolean(),
  /** The exact headers to sign; null signs every header the transport sets. */
  signedHeaders: z.array(authHeaderName).min(1).nullable(),
  /** The path the canonical request signs, when the API signs a fixed one; null uses the URL. */
  canonicalPath: z.string().min(1).max(256).nullable(),
}).strict();

const jwtExchangeAuth = z.object({
  kind: z.literal('oauth-jwt-exchange'),
  /** Secret slot holding the service-account JSON (client_email + private_key). */
  serviceAccount: secretName,
  tokenUrl: z.string().url().refine((value) => {
    const url = new URL(value);
    return url.protocol === 'https:' && !url.username && !url.password && !url.hash;
  }, 'Token URL must be https'),
  /** `scope` claim value; null sends only the audience (some token services). */
  scope: z.string().min(1).max(1024).nullable(),
  /** `aud` claim value; null defaults to the token URL. */
  audience: z.string().min(1).max(1024).nullable(),
  assertionSeconds: z.number().int().min(60).max(3600),
  header: authHeaderName,
  prefix: authPrefix,
}).strict();

const clientCredentialsAuth = z.object({
  kind: z.literal('oauth-client-credentials'),
  tokenUrl: z.string().url().refine((value) => {
    const url = new URL(value);
    return url.protocol === 'https:' && !url.username && !url.password && !url.hash;
  }, 'Token URL must be https'),
  clientId: secretName,
  clientSecret: secretName,
  /** Where the client pair travels: HTTP Basic or the form body. */
  clientAuth: z.enum(['basic', 'body']),
  scope: z.string().min(1).max(1024).nullable(),
  header: authHeaderName,
  prefix: authPrefix,
}).strict();

/**
 * A static API key exchanged for a short-lived bearer token: the key travels once, in a
 * documented form body, and the API is then called with the issued token. The token URL,
 * the grant type, the field that carries the key and any fixed extra fields are pack data,
 * so a provider whose token service follows this shape needs no relay release.
 *
 * Nothing here names a provider: the pack supplies every value, and the deployment pins
 * the token host as `TOKEN_ORIGIN`.
 */
const apiKeyExchangeAuth = z.object({
  kind: z.literal('apikey-exchange'),
  tokenUrl: z.string().url().refine((value) => {
    const url = new URL(value);
    return url.protocol === 'https:' && !url.username && !url.password && !url.hash;
  }, 'Token URL must be https'),
  /** Secret slot holding the long-lived API key. */
  secret: secretName,
  /** The documented grant type sent as `grant_type`. */
  grantType: z.string().min(1).max(256),
  /** The form field that carries the key. */
  keyField: z.string().regex(/^[a-zA-Z][a-zA-Z0-9_]{0,63}$/, 'Invalid form field'),
  /** Fixed extra form fields the token service requires (for example `response_type`). */
  fields: z
    .record(z.string().regex(/^[a-zA-Z][a-zA-Z0-9_]{0,63}$/), z.string().max(256))
    .optional(),
  header: authHeaderName,
  prefix: authPrefix,
}).strict();


/**
 * An OpenStack Keystone v3 token exchange. The relay signs in once, keeps the token in
 * memory until it expires, and (when the pack says so) addresses the API at the service
 * catalog's endpoint instead of the identity origin.
 *
 * Two grants are understood, and a secret carries exactly one:
 * - `{username, password, project?, projectId?, userDomain?, projectDomain?}` (the RC flow);
 * - `{applicationCredentialId, applicationCredentialSecret, projectId?}` (Keystone v3
 *   application credentials, which OpenStack documents as the recommended machine grant).
 */
const keystoneAuth = z.object({
  kind: z.literal('keystone-v3'),
  /**
   * Secret slot holding one grant:
   * `{username, password, project, userDomain?, projectDomain?}` or
   * `{applicationCredentialId, applicationCredentialSecret, projectId?}`.
   */
  secret: secretName,
  tokenPath: z.string().min(1).refine((value) =>
    value.startsWith('/') &&
    !value.startsWith('//') &&
    !/[\\@?#\s]/.test(value) &&
    !value.split('/').includes('..') &&
    !/%(?:2e|2f|5c|40|3f|23)/i.test(value),
  'Invalid token path'),
  /**
   * The identity host the token is exchanged at, when it is not the pack origin (an
   * OpenStack catalog puts Nova, Neutron and Glance on their own hosts while Keystone stays
   * on the identity one). A deployment pins it through `TOKEN_ORIGIN`; the control plane
   * derives that pin from this value. Omitted means the pack origin.
   */
  tokenOrigin: z.string().url().refine((value) => {
    const url = new URL(value);
    return url.protocol === 'https:' && url.origin === value && !url.username && !url.password;
  }, 'Invalid token origin').optional(),
  /** Where the issued token is read: the response header or a JSON pointer. */
  subjectTokenHeader: authHeaderName,
  /** The header every service request sends the token in. */
  header: authHeaderName,
  prefix: authPrefix,
  /** JSON pointer to the token expiry inside the token response body. */
  expiresAt: pointer,
  /** Which catalog service addresses the API after sign-in. */
  serviceType: z.string().min(1),
  interface: z.enum(['public', 'internal']),
  region: z.string().min(1).nullable(),
  /** Address API calls at the catalog endpoint instead of the pack origin. */
  catalogOrigin: z.boolean(),
  /**
   * The catalog origins this pack expects. The control plane emits them as the relay's
   * deployment pin (`CATALOG_ORIGINS`); they are part of the pack digest the customer
   * reviews, never a runtime choice.
   */
  catalogOrigins: z.array(z.string().url().refine((value) => {
    const url = new URL(value);
    return url.protocol === 'https:' && url.origin === value && !url.username && !url.password;
  })).max(8).optional(),
  /**
   * A catalog that names a DIFFERENT endpoint per service (Nova on `:8774`, Neutron on
   * `:9696`, ...). `serviceType` then names the API a **create** addresses and each map
   * entry names the catalog service type whose endpoint a route under `prefix` addresses.
   * The relay picks the entry by the resolved route and joins the route onto that
   * endpoint, so a teardown step that reads another service reaches that service's own
   * host. Omitted (the default) keeps the single-endpoint behaviour: every route is joined
   * onto the `serviceType` endpoint.
   */
  serviceEndpoints: z.array(z.object({
    /** The catalog service type (`network`, `image`, `volumev3`, ...). */
    type: z.string().min(1).max(64).regex(/^[a-z][a-z0-9_-]{0,63}$/),
    /** Native route prefixes that address this service, longest match first. */
    prefix: z.string().min(1).max(64).refine(
      (value) => value.startsWith('/') && !value.startsWith('//') && !/[\\@?#\s]/.test(value) &&
        !value.split('/').includes('..'),
      'Invalid service prefix',
    ),
  })).min(2).max(8).optional(),
}).strict();

const endpointAuth = z.discriminatedUnion('kind', [
  z.object({
    kind: z.literal('bearer'),
    secret: secretName,
    header: authHeaderName,
    prefix: authPrefix,
  }).strict(),
  /** `Basic base64(user:password)` from one secret slot. */
  z.object({ kind: z.literal('basic'), secret: secretName, header: authHeaderName }).strict(),
  signedAuth,
  sigv4Auth,
  jwtExchangeAuth,
  clientCredentialsAuth,
  apiKeyExchangeAuth,
  keystoneAuth,
]);

/** The authorization a pack declares; the relay maps the legacy endpoint fields onto it. */
export type AuthConfig = z.infer<typeof endpointAuth>;

/* ========================================================================== */

/**
 * A fixed-endpoint query API: every call is one request whose native action is a
 * parameter of the body (EC2 Query and other form APIs). The relay keeps addressing
 * its own REST-shaped routes; this block maps each interpreter operation onto one
 * native action and normalizes the answer back into the pack's row shape. All of it
 * is data, so a provider of the family needs no relay change.
 */
const queryTag = z.object({
  pointer,
  key: z.string().min(1),
  keyField: pointer,
  valueField: pointer,
}).strict();

const queryApi = z.object({
  /** The one request path the native API accepts. */
  path: z.string().min(1).refine((value) =>
    value.startsWith('/') &&
    !/[?#\\]/.test(value) &&
    !value.includes('..') &&
    !value.includes('//') &&
    // The URL parser strips whitespace and control characters, so `"/\t//host"` would
    // resolve off-origin. Same rule as `pathTemplate`.
    !/[\s\x00-\x1f\x7f]/.test(value),
  'Invalid query path'),
  /** Parameters sent on every request, for example `{ "Version": "2016-11-15" }`. */
  common: z.record(
    z.string().regex(/^[A-Za-z][A-Za-z0-9_.-]{0,63}$/, 'Invalid parameter name'),
    z.string().max(256),
  ).optional(),
  /** The parameter that carries the native action name. */
  actionParam: z.string().min(1),
  /** Interpreter operation to native action name. */
  actions: z.object({
    create: z.string().min(1),
    read: z.string().min(1),
    list: z.string().min(1),
    delete: z.string().min(1),
    imageRead: z.string().min(1),
  }).strict(),
  /** The parameter that carries the addressed native identifier, per operation. */
  ids: z.object({
    read: z.string().min(1),
    delete: z.string().min(1),
    imageRead: z.string().min(1),
  }).strict(),
  /** Where a create body carries the server name, when it is a tag rather than a field. */
  nameTag: queryTag.nullable(),
  /** Where the native answer carries its rows and how one row is normalized. */
  rows: z.object({
    single: z.object({ create: pointer, read: pointer }).strict(),
    /** List elements, and per element the inner row array (null when the element is the row). */
    list: z.array(z.object({ pointer, rows: pointer.nullable() }).strict()).min(1),
    /** Copy one tag value into `name` so the reservation name matches the native row. */
    nameTag: queryTag.nullable(),
    /** One image answer, for the public-image check. */
    image: z.object({ pointer, id: pointer, public: pointer }).strict(),
  }).strict(),
  /** Where a failed call names its native error code, and the codes that mean absence. */
  errors: z.object({ code: pointer, notFound: z.array(z.string().min(1)).min(1) }).strict(),
  /** Element names the XML decoder always treats as arrays, even with a single entry. */
  lists: z.array(z.string().min(1)).min(1),
}).strict();

/**
 * Declarative JSON-RPC 1.1 target header routing (e.g. AWS `X-Amz-Target`). Every call
 * routes as `POST <path>` with `Content-Type` and `<targetHeader>: <targetPrefix><action>`.
 * When `operations` is present, only declared operation names are permitted.
 */
const jsonRpc = z.object({
  path: pathTemplate,
  targetHeader: authHeaderName,
  targetPrefix: z.string().regex(/^[A-Za-z0-9_.-]{1,128}$/),
  contentType: z.string().min(1).max(128).optional(),
  operations: z.record(
    z.string().regex(/^[A-Za-z][A-Za-z0-9_]{0,63}$/),
    z.object({
      action: z.string().regex(/^[A-Za-z][A-Za-z0-9_]{0,63}$/),
      idField: z.string().regex(/^[A-Za-z][A-Za-z0-9_]{0,63}$/).optional(),
    }).strict(),
  ).optional(),
  errors: z.object({
    codePointer: pointer,
    notFound: z.array(z.string().min(1).max(128)).min(1),
  }).strict().optional(),
}).strict();

/**
 * The closed set of action classes a pack must assign to every native action. The tuple is
 * duplicated in `actionClasses` (src/policy.ts) so the relay can type a class without a
 * runtime import cycle; both lists are exercised by the pack-validation tests.
 */
const actionClass = z.enum(['power', 'rebuild', 'console', 'rescue', 'password', 'iso', 'disk']);

/**
 * A pack action and the class that decides how the relay may treat it. The class is part
 * of the pinned pack payload, so reclassifying an action changes the pack hash the
 * customer compared and applied.
 */
const serverAction = z
  .object({
    command: z.string().min(1),
    class: actionClass,
    /** The native verb's method; default `POST`. */
    method: z.enum(['POST', 'PUT']).optional(),
    /**
     * A route suffix after the server id for APIs that do not use `/actions/<verb>`,
     * for example `/reboots`, or a native verb attached by a colon (`:stop`, as Exoscale
     * documents `PUT /v2/instance/{id}:stop`); it replaces the command segment.
     */
    subpath: z.string().regex(/^(?:\/[a-z0-9][a-z0-9_-]{0,63}|:[a-z][a-z0-9-]{0,63})$/, 'Invalid action subpath').optional(),
  })
  .strict();

/** Data validated at module load before it can authorize any request. */
const placementReadRule = z
      .object({
        placement: z.enum(['project', 'network']),
        /** One of the pack's own `defaultNetwork` / `defaultProject` list declarations. */
        read: z.discriminatedUnion('default', [
          z.object({ default: z.literal('project') }).strict(),
          z
            .object({
              default: z.literal('network'),
              /** `{region}` is the one region this request's placements name. */
              query: z.record(z.string().max(256)).optional(),
            })
            .strict(),
        ]),
      })
      .strict();

export const policyPackSchema = z.object({
  id: z.string().min(1), version: z.string().regex(/^\d+\.\d+\.\d+$/),
  licence: z.string().min(1),
  policy: z.object({
    read: z.array(pattern).min(1),
    /**
     * Query parameters a `read` route may carry. A GET with a query is otherwise refused
     * (`path_denied`), so a route whose read is a **filtered** list (a placement lookup
     * like `GET /networks?router:external=true`) declares the exact pairs it admits here:
     * the name and value are compared literally, and any other query — an extra name, a
     * second value, a different value — is refused.
     */
    pinnedQueries: z.array(z.object({
      /** The exact route the query belongs to (one of `read`). */
      path: pattern,
      query: z.record(z.string().max(256)).refine((value) => Object.keys(value).length > 0, 'A pinned query names at least one parameter'),
    }).strict()).max(8).optional(),
    /** Empty when the pack does not advertise native volume management. */
    volumeCreate: pointers,
    serverAction: z.array(serverAction).min(1),
    create: pointers.min(1),
    /**
     * Native firewall routes. Writes are restricted to firewalls whose name is a
     * MonoVPS key (`mcbp-egress-<32 hex>` for a shared egress firewall, `mcbp-fw-<32 hex>` for a native one), so a shared per-policy firewall survives a
     * lease and a customer can never rewrite an unrelated account firewall.
     */
    firewall: z.object({
      path: z.string().min(1),
      idPattern: pattern,
      namePattern: pattern,
      /** Envelope of one firewall in a native read response. */
      root: pointer,
      /** Native label key a firewall uses to select members (Hetzner); null when tag-based. */
      labelKey: z.string().min(1).nullable(),
      /**
       * The one native membership form a firewall may carry. `{selector}` is replaced
       * with `<labelKey>=<firewall name>`; null for providers that attach by tag.
       */
      membershipTemplate: z.record(z.unknown()).nullable(),
      /** Body fields that carry membership on create/actions and on removals. */
      applyField: pointer.nullable(),
      removeField: pointer.nullable(),
      /** Tag-based attach: the tag list field and the direct-target id field to forbid. */
      tagField: pointer.nullable(),
      targetIdField: pointer.nullable(),
      /** Tag-resources sub-route and its body/row pointers. */
      resourcesPath: z.string().min(1).nullable(),
      resourcesField: pointer.nullable(),
      resourceIdField: pointer.nullable(),
      resourceTypeField: pointer.nullable(),
      resourceType: z.string().min(1).nullable(),
      /** Fields a firewall create or full-update body may carry. */
      create: pointers.min(1),
      update: pointers.min(1),
      /** Per native action name, the body fields it may carry. */
      actions: z.record(pointers),
      /** Server create fields that attach an existing firewall. */
      attach: pointers,
      /** Tag collection the provider needs before a tag-based firewall attaches. */
      tag: z.object({ path: z.string().min(1), namePattern: pattern }).strict().optional(),
    }).strict().optional(),
  }).strict().superRefine((policy, ctx) => {
    const seen = new Set<string>();
    for (const action of policy.serverAction) {
      if (seen.has(action.command))
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: `Duplicate action ${action.command}`,
        });
      seen.add(action.command);
    }
  }),
  endpoint: z.object({
    origin: z.string().url().refine((value) => {
      const url = new URL(value);
      return url.protocol === 'https:' && url.origin === value && !url.username && !url.password;
    }),
    /**
     * The released relays this pack is proven on. A pack that uses a later capability
     * names it here; the control plane compares it with the docs' release floors.
     */
    minimumLeaseVersion: z.enum(['1.0.0', '1.1.0', '1.2.0', '1.3.0', '1.4.0', '1.5.0', '1.6.0', '2.0.0', '2.1.0', '2.2.0', '2.3.0', '2.4.0', '2.5.0']),
    /** Legacy single-credential form; accepted so an installed pack hash is unchanged. */
    authHeader: authHeaderName.optional(), authPrefix: authPrefix.optional(),
    authStyle: z.enum(['bearer', 'basic']).optional(),
    /** The auth family; exactly one of this and the legacy triple is present. */
    auth: endpointAuth.optional(),
    /**
     * Parameters every upstream request carries, in the pack's own spelling (an API that
     * versions itself with a required query parameter). The pack's value wins: each is
     * present exactly once on every upstream URL, replacing any caller copy and any copy
     * a provider's pagination link carries, and no parameter is ever sent twice.
     *
     * Precedence, pinned by `oss/byok-relay/test/ibm-pack.test.mjs`: the pack wins. A
     * declared parameter is written once with the pack's value, after any caller copy
     * and any copy in a provider pagination link is removed, so a caller who names it
     * (`…?version=`) never reaches the provider with another value and no parameter is
     * ever sent twice. The body is never inspected, and a query-API pack builds its own
     * body, so a declared name is present on every request of a REST pack — the property
     * an API with a mandatory version parameter needs.
     */
    query: z
      .record(z.string().regex(/^[A-Za-z][A-Za-z0-9_.-]{0,63}$/, 'Invalid parameter name'), z.string().max(256))
      .optional(),
    /** How the interpreter's JSON body is sent upstream. */
    bodyEncoding: z.enum(['json', 'form']).optional(),
    /** How an upstream body is decoded before the interpreter reads it. */
    responseEncoding: z.enum(['json', 'xml']).optional(),
  }).strict().superRefine((value, ctx) => {
    const legacy = [value.authHeader, value.authPrefix, value.authStyle].filter(
      (item) => item !== undefined,
    );
    if (value.auth !== undefined) {
      if (legacy.length !== 0)
        ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'Declare auth or the legacy fields, not both' });
    } else if (legacy.length !== 3) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'Endpoint auth is incomplete' });
    }
    if (value.responseEncoding === 'xml' && value.bodyEncoding !== 'form')
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'XML answers belong to a form API' });
    if (
      value.auth?.kind === 'oauth-jwt-exchange' &&
      value.auth.audience !== null &&
      value.auth.audience !== value.auth.tokenUrl
    )
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        message: 'The assertion audience must be the token URL',
      });
    if (value.auth?.kind === 'hmac') {
      const auth = value.auth;
      const names = Object.keys(auth.secrets);
      const problems = [
        ...auth.parts.map((part) => invalidTemplate(part, names)),
        ...Object.values(auth.headers).map((header) => invalidTemplate(header, names, true)),
      ].filter((problem): problem is string => problem !== null);
      if (auth.mode === 'keyed' && (auth.key === null || !names.includes(auth.key)))
        ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'Keyed signing needs a declared key slot' });
      if (auth.key !== null && !names.includes(auth.key))
        ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'Unknown key slot' });
      if (auth.placement === 'form' && auth.payload === null && value.bodyEncoding !== 'form')
        ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'Form-placed signing needs form bodies' });
      // A plain digest must hash something that is not only the secret material.
      if (auth.mode === 'digest' && auth.parts.every((part) => part.includes('{secret.')))
        ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'A digest needs a non-secret part' });
      for (const [name, template] of Object.entries(auth.headers)) {
          if (forbiddenHeader.test(name))
            ctx.addIssue({ code: z.ZodIssueCode.custom, message: `Header ${name} is reserved` });
          if (
            name.toLowerCase() === 'authorization' &&
            !template.includes('{signature}') &&
            !template.includes('{secret.')
          )
            ctx.addIssue({
              code: z.ZodIssueCode.custom,
              message: 'Authorization must be derived from the signature or a secret',
            });
      }
      if (auth.payload !== null) {
        if (auth.placement !== 'form')
          ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'A payload envelope needs form placement' });
        if (!auth.parts.includes('{req}'))
          ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'A payload envelope must be signed as {req}' });
        for (const field of auth.payload.fields)
          if (!names.includes(field.secret))
            ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'Unknown payload secret slot' });
      }
      if (problems.length > 0)
        ctx.addIssue({ code: z.ZodIssueCode.custom, message: problems[0]! });
    }
  }),
  runtime: z.object({
    leaseOnly: z.object({
      noQuery: z.array(z.string().startsWith('/')), anyQuery: z.array(z.string().startsWith('/')),
      sentinelPath: z.string().startsWith('/').nullable(), keyNameLookup: z.boolean(),
      catalogPath: z.string().startsWith('/').nullable(), imagePattern: pattern.nullable(),
    }).strict(),
    ownershipStyle: markerKind, trackPrimaryIps: z.boolean(),
    /** Whether this pack exposes native volume management routes. */
    volumes: z.boolean(),
    /**
     * Field paths that carry console or root-password material in provider reads. The
     * relay removes every match at any depth unless `ALLOW_CONSOLE=true`, so the answer
     * shape cannot hide one. Empty means the provider reads carry none.
     */
    consoleFields: pointers,
    checkVolumeRegion: z.boolean(), suppressionFingerprint: z.string().min(1).nullable(),
    imageRule: z.enum(['type-in', 'public-flag', 'template', 'catalog-list']), imagePath: z.string().startsWith('/'),
    /**
     * The native image identifier shape (a namespaced slug when images are not numeric).
     * Null or absent keeps the numeric default. `responsePointer` also accepts a bare
     * body root, so a pack that answers with the resource itself declares `''`.
     */
    imageIdPattern: pattern.nullable().optional(),
    imageRoot: responsePointer.nullable().optional(), imageChecks: z.array(z.object({
      pointer,
      /**
       * The row's value must be exactly this scalar, or one of these scalars. A live
       * catalog often has no boolean `public` flag, so the one field a pack can certify a
       * server image on is a named family (`distribution: "debian"`), and a list is how it
       * excludes another family in the same catalog (`"civo-k3s-alpine"`).
       */
      equals: scalar.optional(),
      in: z.array(scalar).min(1).max(64).optional(),
      /**
       * The row's value is an ARRAY and must carry this scalar (the region's capability
       * list carries `Metadata`). A create that needs one capability the answer lists —
       * cloud-init support — is refused before it buys anything when the list omits it.
       */
      contains: scalar.optional(),
    }).strict()
      .refine(
        (check) =>
          [check.equals, check.in, check.contains].filter((value) => value !== undefined)
            .length === 1,
        'An image check carries exactly one of equals, in or contains',
      )).min(1).optional(),
    /**
     * The row's own id inside a `catalog-list` answer; `imageIdField` defaults to `/id`.
     * A `template` image document names itself in the same field, and the relay also
     * accepts a resource URL whose last path segment is that id (an API's self-link).
     */
    imageIdField: pointer.optional(),
    sentinelRequired: z.boolean(),
    accountAlias: z.string().startsWith('/').nullable(), accountPath: z.string().startsWith('/').nullable(),
    metricsPath: z.string().startsWith('/').nullable(),
    /**
     * How the relay learns which cloud account holds its credential, for the signed
     * `GET /v1/relay/account`. It names one native list read and where the id sits in it; the
     * relay answers only that id (and the organization id when declared), never a row. With
     * `matchField` exactly one row must match; without it the list must be non-empty and every
     * row must state the same id. Query values may carry `{region}` (the relay's first allowed
     * region) or `{organization}` (the relay's `ACCOUNT_ORGANIZATION`). Absent keeps the
     * pre-2.5.0 behaviour, and a relay older than 2.5.0 refuses a pack that declares it.
     *
     * `rows` names the shape of the answer, and the shape never depends on what the cloud
     * sent:
     * - absent: a row ARRAY, and `matchField`/`matchEquals` select the one row (the Civo
     *   firewall list, the Vultr floating IPs);
     * - `'document'`: ONE document that is itself the account row (`GET /v4/account`,
     *   `GET /v2/organization`), and a list answered there is refused;
     * - `'single'`: ONE document that WRAPS the account row (`{account: {…}}`, the Vultr
     *   account answer), which a row array is not.
     *
     * `id.id` states the account ref as a template over the pack's own fields: literal text
     * around `{name}` placeholders (`civo:{accountId}`, `{euuid}`). The literals are the
     * pack's account namespace, never a value read from the cloud, and `id.prefix` says where
     * each `{name}` is read. A cloud whose API has no account read states its answer from the
     * principal the credential already authenticates (the IBM IAM account in the bearer
     * token, the OpenStack Keystone project and user in the token): that pack omits
     * `pathTemplate` and the relay makes no cloud request at all.
     */
    accountIdentity: z
      .object({
        pathTemplate: z.string().regex(/^\/[A-Za-z0-9._-]+(?:\/(?:[A-Za-z0-9._-]+|\{\{?[A-Za-z][A-Za-z0-9]*\}?\}))*$/)
          .refine((value) => !value.includes('..'), 'Invalid identity path')
          .optional(),
        query: z.record(z.string().min(1), z.string().min(1)),
        /** `'document'` or `'single'` for one account document; absent, a row array. */
        rows: z.enum(['document', 'single']).optional(),
        /** The row array, the account document, or the envelope that carries it. */
        listPointer: responsePointer,
        idPointer: pointer,
        matchField: pointer.optional(),
        matchEquals: z.union([z.string(), z.boolean(), z.number()]).optional(),
        organizationPointer: pointer.optional(),
        /** The project a lease pins (`{projectId}`) and its domain (`{projectDomainId}`). */
        projectId: z.string().min(1).max(192).optional(),
        projectDomainId: z.string().min(1).max(192).optional(),
        /**
         * How the relay states the account: `id` is the account ref template, and its fields
         * are where the relay reads each `{name}` the templates spell from the one row.
         * `projectId`/`projectDomainId` are the principal a lease pins beside the ref.
         */
        id: z
          .object({
            /** The account ref (`civo:{accountId}`, `{euuid}`), literals + `{field}` names. */
            id: z.string().min(1).max(192),
            /** Where each named field is read (`{euuid: '/euuid'}`). */
            prefix: z.record(z.string().regex(/^[A-Za-z][A-Za-z0-9]{0,31}$/), pointer).refine(
              (value) => Object.keys(value).length > 0,
              'An account ref names the fields it is composed of',
            ),
            /** The organisation the account belongs to, beside the account ref (Scaleway). */
            organizationId: z.string().min(1).max(192).optional(),
            /** The project a lease pins (`{projectId}`), for a principal-scoped cloud. */
            projectId: z.string().min(1).max(192).optional(),
            /** The project's domain, for the same cloud (`{projectDomainId}`). */
            projectDomainId: z.string().min(1).max(192).optional(),
          })
          .strict(),
      })
      .strict()
      // The account ref names exactly the fields the pack points at, and nothing unnamed.
      .refine((value) => {
        const named = new Set(
          [value.id.id, value.id.organizationId, value.id.projectId, value.id.projectDomainId]
            .filter((template): template is string => template !== undefined)
            .flatMap((template) => [...template.matchAll(/\{([A-Za-z][A-Za-z0-9]*)\}/g)].map((m) => m[1]!)),
        );
        const pointed = new Set(Object.keys(value.id.prefix));
        return [...named].every((name) => pointed.has(name)) &&
          [...pointed].every((name) => named.has(name));
      }, 'An account ref names exactly the fields it points at')
      // A cloud read names its route and its shape; a principal read names neither.
      .refine((value) => value.pathTemplate !== undefined || value.listPointer === '',
        'A principal identity reads no route, so it carries no list pointer')
      .refine((value) => (value.matchField === undefined) === (value.matchEquals === undefined),
        'matchField and matchEquals are declared together')
      // A single row, read or proved, is never selected from a list.
      .refine((value) => value.rows !== 'document' || value.listPointer === '',
        'A document identity reads the answer itself, so listPointer is empty')
      .refine((value) => value.rows !== 'document' || value.matchField === undefined,
        'A document identity is the one row, so it selects none')
      .optional(),
    /**
     * The native routes of the dependency kinds a lease's teardown reads on `servers`
     * (ports, snapshots, …). Optional: a pack that owns no dependency (`dependencies: []`)
     * declares none, and the relay then serves no dependency route at all. Declaring a
     * pattern with no dependency kind would only describe routes the relay cannot dispatch.
     */
    dependencyPattern: pattern.optional(),
    /** Native list/read shape of each resource kind the relay exposes. */
    resources: z.array(z.object({
      kind: z.string().min(1),
      /** Relative native collection route, without query or fragment. */
      route: z.string().min(1).refine((value) =>
        value.startsWith('/') && !/[?#\\]/.test(value) && !value.includes('..') && !value.includes('//'),
      'Invalid resource route'),
      /** Pointer to the row array inside a provider list response. */
      collection: responsePointer,
      /** Pointer to the row array the relay returns to the caller. */
      response: responsePointer,
      /** Pointer to the native identity of one row. */
      rowId: pointer,
      /** Marker list pointer when this kind's labels differ from the server shape. */
      labelPath: pointer.optional(),
      operations: z.array(z.enum(['list', 'read'])).min(1),
    }).strict()).min(1),
    dependencies: z.array(z.object({
      kind: z.string().min(1), requireMarker: z.boolean(),
      matches: z.array(z.object({
        strategy: z.enum(['field', 'array', 'owner', 'tag', 'targets']),
        field: pointer, serverField: pointer.optional(),
        typeField: pointer.optional(), types: z.array(z.string()).optional(),
        targetTypes: z.array(z.string()).optional(), targetServerField: pointer.optional(),
      }).strict().refine((match) => (match.strategy !== 'owner' && match.strategy !== 'tag' || !!match.serverField) && (match.strategy !== 'targets' || !!match.typeField && !!match.targetTypes && !!match.targetServerField) && (!match.types || !!match.typeField), 'Incomplete dependency matcher')).min(1),
    }).strict()),
    // A provider with no separate dependent resources (IPs, volumes, snapshots) declares none.
  }).strict().superRefine((runtime, ctx) => {
    if (runtime.imageRule === 'template' && (runtime.imageRoot == null || !runtime.imageChecks))
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'Template images need a root and checks' });
    if (runtime.imageRule === 'catalog-list' && runtime.imageRoot == null)
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'A catalog list names where its rows live' });
    const kinds = new Set(runtime.resources.map((resource) => resource.kind));
    if (kinds.size !== runtime.resources.length)
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'Duplicate resource kind' });
    // Volume actions and by-name resolution need one declared volume collection. A pack
    // that does not advertise volumes (many providers have no volume API) needs none.
    if (runtime.volumes && !kinds.has('volumes'))
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'Volumes need a collection' });
    for (const dependency of runtime.dependencies)
      if (!kinds.has(dependency.kind))
        ctx.addIssue({ code: z.ZodIssueCode.custom, message: `Missing resource for ${dependency.kind}` });
  }),
  rules: z.object({
    serverPath: z.string().startsWith('/'), keyPath: z.string().startsWith('/'),
    volumePath: z.string().startsWith('/'), snapshotPath: z.string().startsWith('/'),
    volumeId: z.enum(['numeric', 'uuid']), actionStyle: z.enum(['path', 'body', 'direct-path', 'none']),
    ownerKey: z.string().min(1).nullable(), ownerPattern: pattern,
    planField: pointer, /** Null when the region is carried by the endpoint origin itself. */
    regionField: pointer.nullable(), imageField: pointer, backupsField: pointer,
    nameField: pointer,
    /**
     * What the provider's plan field carries in front of the plan itself. A live wire may
     * address a plan by a composed path (`zones/<zone>/machineTypes/<type>`) while the
     * operator's allow-list names the bare plan (`<type>`) the catalog sells, so every
     * comparison strips this exact prefix from the sent value before matching. A pack with
     * no such prefix omits it and compares the field as it is.
     */
    planValuePrefix: z.string().max(128).optional(),
    /**
     * A provider whose create names a plan by a native id it does not publish (`instance-type.id`
     * is a UUID while the catalog and `ALLOWED_PLANS` use `family.size`): the body carries that
     * native id, and the public plan is read from the same catalog row. Declared together:
     * `idField` is where the create body holds the native id (and the row its own id), and
     * `publicField` is the one create-body field that carries the public plan the caller
     * named (`standard.tiny`), which the relay strips before the provider sees the body.
     *
     * A wire may also name the plan as ONE record beside the native id (`plan: {id, name,
     * size}`): `nameField`+`sizeField` are then the catalog row fields whose tokens the plan
     * spells, so the row is matched without the relay guessing which field the API calls
     * `family` or `size`. A pack declares either the two tokens or the one `separator`.
     */
    planValueIdField: pointer.optional(),
    /** Where the catalog row carries its own id (the native id the create sends). */
    planRowIdField: pointer.optional(),
    /** The create-body field that carries the public plan (`standard.tiny`), one scalar. */
    planPublicField: pointer.optional(),
    /**
     * Where the catalog row carries the plan's name token (`/family`) for a wire that names
     * the plan as one record beside the native id (`plan: {id, name, size}`). Declared with
     * `planValueSizeField`; absent, the catalog's `matchField`/`sizeField` are the two.
     */
    planValueNameField: pointer.optional(),
    /** Where the catalog row carries the plan's size token (`/size`). */
    planValueSizeField: pointer.optional(),
    /**
     * The catalog row a native plan id resolves to: one query-free read of `listPointer`'s
     * array, exactly one row whose `matchField` carries the plan's name token and whose
     * `sizeField` carries its size token (the two joined by `separator`, or the row's own
     * `planValueNameField`/`planValueSizeField`), and whose `idField` is the id the create
     * sends.
     */
    planCatalog: z.object({
      path: z.string().regex(/^\/[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*$/)
        .refine((value) => !value.includes('..'), 'Invalid plan catalog path'),
      listPointer: responsePointer,
      idField: pointer,
      matchField: pointer,
      /** Where the row carries the size token of the public plan it spells. */
      sizeField: pointer.optional(),
      /** What separates the row's name token from its size token in the public plan. */
      separator: z.string().min(1).max(1).optional(),
    }).strict().optional(),
    /**
     * Where a row carries its primary public IPv4. A create may send an address *hint*
     * there (`public_ip: "create"`), while every answer carries the assigned address, so a
     * receipt reads this one field and a create needs no second spelling of it.
     */
    ipv4Field: pointer.optional(),
    /**
     * Where the create body carries the SSH key. The field may be absent (guest access
     * arrives through cloud-init), which is what `sshKeyKind: 'none'` declares.
     */
    sshKeysField: pointer,
    /**
     * `ids` are numeric provider ids; `public-keys` are OpenSSH public keys; `opaque` are
     * native string ids (UUIDs) validated by `sshKeyIdPattern`; `name` is one existing key
     * taken by name; `single-opaque` is exactly one scalar opaque key; `objects` is an
     * array of objects carrying the key under `sshKeyObjectField`; `none` sends no key.
     */
    sshKeyKind: z.enum(['ids', 'public-keys', 'opaque', 'name', 'single-opaque', 'objects', 'none']),
    sshKeyIdPattern: pattern.optional(),
    /** The field inside an `objects` SSH key entry that carries the key (default `/id`). */
    sshKeyObjectField: pointer.optional(),
    /** The field inside an `objects` SSH key entry that carries the key name. */
    sshKeyObjectNameField: pointer.optional(),
    /** A create route that is not the collection route (e.g. an order endpoint). */
    createPath: pathTemplate.optional(),
    /**
     * The fixed name prefix a name-marker pack gives every server it owns. Required for a
     * `name` marker: without it the name proves nothing, and every unlabelled server on
     * the account would look like the relay's own.
     */
    ownershipNamePrefix: pattern.optional(),
    /**
     * Explicitly marks name-prefix ownership in a single string field (`name` or single-string
     * label field) and optionally permits co-named boot disks on the same lease.
     */
    markerIn: z.enum(['name', 'label']).optional(),
    coNamedVolumes: z.boolean().optional(),
    /**
     * The native create body for a lease. Strings may carry the placeholders the control
     * plane fills from the lease (`{name}`, `{plan}`, `{region}`, `{image}`, `{sshKey}`,
     * `{userData}`, `{owner}`, `{lease}`, `{labelKey}`, `{labelValue}`) with an optional
     * `:number` / `:json` type, `{labels:object}` / `{labels:pairs}` for the request's own
     * labels, an array element that resolves to an array is flattened, and an object of
     * the form `{"$merge": [...]}` merges its members in order. No provider name and no
     * provider field name lives in the control plane.
     */
    createTemplate: z.record(z.unknown()).optional(),
    /** How the control plane formats its ownership marker over the SHA-256 digest. */
    ownerMarkerFormat: z.string().min(1).optional(),
    /**
     * The SSH key the control plane keeps on the account to suppress a password email.
     * `by-name` lists the pack's key collection filtered by the fixed key name;
     * `by-fingerprint` reads the key directly at `keyPath/<fingerprint>`; `by-list` lists
     * the whole collection (no query) and scans `listPointer`.
     */
    suppressionKey: z.object({
      lookup: z.enum(['by-name', 'by-fingerprint', 'by-list']),
      fingerprint: z.string().min(1).optional(),
      /** Where the key rows are in a list answer (`by-name`, `by-list`; `''` is a bare list). */
      listPointer: responsePointer.optional(),
      /** The key row inside a read or create answer (`''` is a bare row). */
      rootPointer: responsePointer,
      /** Pointers inside one key row. */
      idField: pointer, publicKeyField: pointer, nameField: pointer.optional(),
      /** Envelope a key create body is wrapped in (e.g. `/keypair`), null for the bare body. */
      createRoot: pointer.optional(),
      /** The create body field that carries the public key; default `public_key`. */
      createPublicKeyField: z.string().regex(/^[a-z_]{1,32}$/).optional(),
      /**
       * When an accepted create answers only the new key's id, read the collection once
       * more and adopt the exact key that now carries this material.
       */
      reReadOnCreate: z.boolean().optional(),
      /**
       * Statuses the account answers when a concurrent create already registered this
       * exact key. The control plane re-reads and adopts the matching key; a re-read that
       * finds nothing fails closed. DigitalOcean reports a duplicate fingerprint as 422.
       */
      conflictStatuses: statusList.optional(),
    }).strict().optional(),
    marker: markerKind, markerPath: pointer,
    /**
     * Longest value the provider accepts in a label/tag. The relay's own identity is
     * truncated to this and to 63 characters (Hetzner's label-value ceiling), so a pack
     * with a smaller limit never produces a body the provider rejects.
     */
    relayMarkerValueMax: z.number().int().min(1).max(1024).optional(),
    labelListPath: pointer,
    /** Where a label list lives inside a create body, when it differs from a read row. */
    createLabelListPath: pointer.optional(),
    /** The create body's own key/value field pointers, when they differ from a read row's. */
    createLabelKeyField: pointer.optional(),
    createLabelValueField: pointer.optional(),
    /** The create body's tag list spelling, when it is one space-separated string. */
    createTagsFormat: z.enum(['array', 'space-delimited']).optional(),
    /**
     * The create body field that carries the caller's cloud-init. A post-create step may
     * copy it verbatim (`{userData}`) or as opaque data (`{userData:base64}`).
     */
    createCloudInit: pointer.optional(),
    labelKeyField: pointer, labelValueField: pointer, createRule: z.enum(['network', 'backups', 'none']),
    volumeSizeField: pointer,
    networkField: pointer, networkFields: pointers, volumeServerField: pointer,
    actionFields: z.record(z.string().regex(/^[a-z0-9][a-z0-9_-]{0,31}$/), pointers),
    /** Fields a create must carry exactly, e.g. billable options that must stay off for leases. */
    createRequired: z.array(z.object({ field: pointer, equals: scalar }).strict()).min(1).optional(),
    /**
     * The fields by which a create could name something that ALREADY EXISTS (a volume, a
     * snapshot or backup to restore, an address, a network, an image), rather than
     * allocate a new one. Every provider has such a field; a create that reads it is how a
     * lease can adopt, and later delete, an object the customer owns. `absent` fields must
     * not be sent at all; `fixed` fields must carry exactly the stated value; `fill`
     * fields may omit or state only the allowed placeholder, and the relay fills whichever
     * is missing before the provider sees the body. The relay applies this generically, so
     * the rule is pack data, never provider code.
     */
    createAllocation: createAllocation.optional(),
    /**
     * Typed provider create refusals. A definitive 4xx whose native error code at
     * `codePath` is one of `values` is recorded as `as` instead of the generic
     * `provider_create_rejected`. No provider literal is needed in relay code.
     */
    createErrors: z.array(z.object({
      status: z.number().int().min(400).max(499),
      codePath: pointer,
      values: z.array(z.string().min(1)).min(1),
      // Only the two classes that permit the next approved placement. Every other refusal
      // is already the generic `provider_create_rejected`, which stops the list.
      as: z.enum(['provider_capacity', 'provider_quota']),
    }).strict()).min(1).optional(),
    /** A create body may carry a device array; every device is validated and marked individually. */
    createDevices: z.object({
      pointer,
      /** Direct child fields a device may carry; anything else is rejected. */
      fields: pointers.min(1),
      actionField: pointer,
      sourceField: pointer,
      /** Direct child pointer to the device's size in GB, bounded by MAX_VOLUME_GB. */
      sizeField: pointer,
      /** Direct child pointer to the device's own label list. */
      labelField: pointer,
      actions: z.array(z.string().min(1)).min(1),
      /** Actions whose source must be a certified image; all others must be blank. */
      certified: z.array(z.string().min(1)).min(1),
    }).strict()
      .refine((value) => value.certified.every((action) => value.actions.includes(action)), 'Certified actions must be allowed')
      .refine((value) => value.labelField !== '' && !value.labelField.slice(1).includes('/'), 'Device labels are a direct field')
      .refine((value) => !value.sizeField.slice(1).includes('/'), 'Device size is a direct field')
      .optional(),
    /**
     * A region that already ships a default network: the control plane looks up the one
     * network the placement region offers and puts its id in the create body.
     */
    defaultNetwork: z.object({
      pathTemplate: z.string().min(1).refine((value) => {
        if (!value.startsWith('/') || value.startsWith('//') || value.includes('//')) return false;
        if (/[\\?#]/.test(value) || value.includes('..')) return false;
        if (/%(?:2e|2f|3f|23)/i.test(value)) return false;
        if (/[\s\x00-\x1f\x7f]/.test(value)) return false;
        return !/[{}]/.test(value.replaceAll('{region}', ''));
      }, 'Invalid network path'),
      listPointer: responsePointer,
      idField: pointer,
      matchField: pointer,
      matchEquals: z.union([z.string(), z.boolean(), z.number()]),
      /** Query parameters for the network list; a value may carry `{region}`. */
      query: z.record(z.string().max(256)).optional(),
    }).strict().optional(),
    /**
     * An account that requires one project id in every zonal create: the control plane
     * reads the account's own project list and puts the one project's id in the create
     * body, exactly as `defaultNetwork` does for a network. An organization-scoped list
     * declares its query in `query`; `{organization}` is filled from the relay's own
     * `ACCOUNT_ORGANIZATION`, never from a pack value, so the pack stays org-agnostic.
     */
    defaultProject: z.object({
      pathTemplate: z.string().min(1).refine((value) => {
        if (!value.startsWith('/') || value.startsWith('//') || value.includes('//')) return false;
        if (/[\\?#]/.test(value) || value.includes('..')) return false;
        if (/%(?:2e|2f|3f|23)/i.test(value)) return false;
        if (/[\s\x00-\x1f\x7f]/.test(value)) return false;
        return !/[{}]/.test(value);
      }, 'Invalid project path'),
      listPointer: responsePointer,
      idField: pointer,
      matchField: pointer.optional(),
      matchEquals: z.union([z.string(), z.boolean(), z.number()]).optional(),
      /**
       * Query parameters for the project list. `{organization}` is filled from the relay's
       * own `ACCOUNT_ORGANIZATION` (an organization-scoped list), never from a pack value.
       */
      query: z.record(z.string().max(256)).optional(),
    }).strict().optional(),
    placementRead: placementReadRule.optional(),

  }).strict(),
  /** Envelope and fields of a provider server receipt (create answer or exact read). */
  receipt: z.object({
    root: responsePointer, id: pointer, name: pointer, addresses: pointers, status: pointer,
    /**
     * Where the receipt carries each address string. The control plane projects these onto
     * a lease, so a pack without them cannot report the server's addresses; `require`
     * selects the entry that proves the address is the public one.
     */
    ips: z.array(z.object({
      pointer,
      version: z.enum(['v4', 'v6']),
      require: z.object({ pointer, equals: scalar }).strict().optional(),
    }).strict()).min(1).optional(),
  }).strict(),
  lease: z.object({
    marker: markerKind,
    /** Native marker query parameter. Null means the relay filters the full list itself. */
    selector: z.string().min(1).nullable(),
    selectorDelimiter: z.enum(['=', ':']),
    serverCollection: responsePointer,
    serverIdPattern: pattern, serverIdType: z.enum(['number', 'string']),
    /** JSON pointer to the native row identifier used to deduplicate list pages. */
    rowIdField: pointer,
    /** Envelope a create body is wrapped in (e.g. `/server`), null for the bare body. */
    createRoot: pointer.nullable(),
    // Some marker search endpoints cannot discover certain plans.
    planField: pointer,
    excludedPlanPrefix: z.string().min(1).nullable(),
    pagination,
    /** Pack page budget; the walker clamps it to the global hard cap. */
    maxPages: z.number().int().positive(),
    /** Shape of the provider list envelope the relay returns to callers. */
    responseStyle: z.enum(['nested', 'links', 'array']),
    /** A list query parameter that scopes a marker walk to one region (e.g. `region`). */
    regionQueryParam: z.string().min(1).max(64).optional(),
    /**
     * An asynchronous create: the POST acknowledges with an id (or an operation) and the
     * server must be read back once it exists. Without it, a receipt that carries the id
     * but not the name or markers is followed up all the same.
     */
    createFollowUp: z.object({
      idFrom: z.enum(['response', 'request-name']).optional(),
      responseIdPointer: pointer.optional(),
      operationIdPointer: pointer.optional(),
      operationPathTemplate: pathTemplate.optional(),
      operationStatePointer: pointer.optional(),
      pendingStates: z.array(z.string().min(1).max(64)).optional(),
      /**
       * Where the created server is read back when the collection route cannot address it
       * (`{id}`, `{region}`, rendered once and encoded). Absent, the server collection is
       * used.
       */
      exactPathTemplate: pathTemplate.optional(),
      failedStates: z.array(z.string().min(1).max(64)).optional(),
      /**
       * A provider that settles a create as an operation may report its refusal there, while
       * the create itself answered `200`/`202`: the machine code at `operationErrorCodePointer`
       * meets the pack's `lease.operationErrors` rows. A code no row names classifies nothing.
       */
      operationErrorPointer: pointer.optional(),
      operationErrorCodePointer: pointer.optional(),
      maxPolls: z.number().int().min(1).max(60).optional(),
      pollIntervalMs: z.number().int().min(0).max(60_000).optional(),
    }).strict().optional(),
    /**
     * Declarative async create task polling for clouds whose POST returns a task/operation ID
     * and where the created server ID appears only after polling `GET /tasks/{taskId}`.
     */
    pollCreateTask: z.object({
      taskIdPointer: pointer,
      taskPathTemplate: pathTemplate,
      taskQuery: z.record(z.string().max(256)).optional(),
      taskStatePointer: pointer,
      pendingStates: z.array(z.string().min(1).max(64)).min(1).optional(),
      completedStates: z.array(z.string().min(1).max(64)).min(1).optional(),
      failedStates: z.array(z.string().min(1).max(64)).min(1).optional(),
      resultIdPointer: pointer,
      resultErrorPointer: pointer.optional(),
      resultErrorCodePointer: pointer.optional(),
      exactPathTemplate: pathTemplate.optional(),
      exactQuery: z.record(z.string().max(256)).optional(),
      maxPolls: z.number().int().min(1).max(60).optional(),
      pollIntervalMs: z.number().int().min(0).max(60_000).optional(),
    }).strict().refine(
      (task) => task.pendingStates !== undefined || task.completedStates !== undefined,
      'pollCreateTask declares pendingStates or completedStates',
    ).optional(),
    /**
     * Typed refusals a SETTLED create operation states. A settled operation is definitive, so
     * its machine code alone decides: the HTTP status a provider copies beside it varies for
     * one code and proves nothing more. A synchronous answer still goes through
     * `rules.createErrors`, and a synchronous `5xx` stays ambiguous because it may have
     * created something.
     */
    operationErrors: z.array(z.object({
      values: z.array(z.string().min(1)).min(1),
      as: z.enum(['provider_capacity', 'provider_quota']),
    }).strict()).min(1).optional(),
    /**
     * Steps run right after the created server is owned and before the lease reports
     * success: a power-on, a boot-volume tag, a console metadata blob.
     */
    postCreate: z.array(z.object({
      method: z.enum(['POST', 'PUT', 'PATCH']),
      pathTemplate,
      contentType: z.enum(['json', 'text/plain']).optional(),
      /**
       * The step body: a JSON template whose placeholders the lease fills, a raw string for
       * a `text/plain` step, or `{ tagCreateVolume: ['tags'] }` for an update that takes the
       * whole resource — the row the step loops over, sent back with only its tag list
       * replaced by the lease's own marker list.
       */
      bodyTemplate: z.unknown().optional(),
      forEachFromCreate: z.object({
        pointer: responsePointer,
        sourceKind: z.enum(['array', 'object-values']).optional(),
        idPointer: pointer,
        /**
         * A key prefix whose entries in an `object-values` map are bookkeeping, not
         * devices (a provider's read-only `slice_` segments); they are skipped exactly as
         * the teardown capture skips them.
         */
        skipKeyPrefix: z.string().min(1).max(32).optional(),
      }).strict().optional(),
      expectStatus: statusList,
    }).strict()
      .refine((step) => uses(step.pathTemplate, 'id') || uses(step.pathTemplate, 'item'), 'Post-create paths address the server or one item')
      .refine((step) => !uses(step.pathTemplate, 'item') || step.forEachFromCreate !== undefined, 'An item path needs a create collection'))
      .max(20).optional(),
  }).strict(),
  /** Ordered, resumable deletion recipe proven by its absence check. */
  teardown,
  /** Present when the provider API is a fixed-endpoint form API, not REST/JSON. */
  queryApi: queryApi.optional(),
  /** Present when the provider API routes actions via a JSON-RPC target header (e.g. `X-Amz-Target`). */
  jsonRpc: jsonRpc.optional(),
}).strict().superRefine((value, ctx) => {
  const fail = (message: string, path?: (string | number)[]) =>
    ctx.addIssue({ code: z.ZodIssueCode.custom, message, ...(path ? { path } : {}) });
  // One pack declares one ownership marker style; the create body and every read use it.
  if (value.rules.marker !== value.lease.marker)
    fail('Create and lease markers must agree', ['lease', 'marker']);
  // A bare response body is the row array itself, so the pack must return it as one.
  const bareCollection = value.runtime.resources.some(
    (resource) => resource.collection === '' || resource.response === '',
  );
  if (bareCollection && value.lease.responseStyle !== 'array')
    fail('A bare collection needs the array response style', ['lease', 'responseStyle']);
  if (value.lease.responseStyle === 'array' && value.runtime.resources.every(
    (resource) => resource.collection !== '' && resource.response !== '',
  ))
    fail('The array response style needs a bare collection', ['runtime', 'resources']);
  // A name marker carries the lease identity in one string field, so there is no native
  // marker field to search by, and no label to stamp on separately created resources.
  if (value.lease.marker === 'name') {
    if (value.lease.selector !== null) fail('A name marker has no native selector', ['lease', 'selector']);
    if (value.runtime.volumes && !value.rules.coNamedVolumes)
      fail('Name markers do not order volumes', ['runtime', 'volumes']);
    if (value.teardown.ownership === undefined)
      fail('A name marker needs a teardown ownership read', ['teardown', 'ownership']);
    else if (value.teardown.ownership.kind !== 'name')
      fail('Teardown ownership must use the name marker', ['teardown', 'ownership']);
    // The relay names a lease server `mcbp-lease-<id>` or `mcbp-<ownerDigest12>-<leaseId>`;
    // a prefix that would not match at least one safe lease name cannot fence the account.
    const prefix = value.rules.ownershipNamePrefix;
    const sampleLegacy = 'mcbp-lease-' + 'a'.repeat(31);
    const sampleOwnerLease = 'mcbp-' + '0'.repeat(12) + '-l' + 'a'.repeat(31);
    if (prefix === undefined)
      fail('A name marker needs an ownership name prefix', ['rules', 'ownershipNamePrefix']);
    else {
      const re = new RegExp(`^(?:${prefix})`);
      if (!re.test(sampleLegacy) && !re.test(sampleOwnerLease))
        fail('The ownership name prefix must match a lease server name', ['rules', 'ownershipNamePrefix']);
    }
  }
  // A plan the create names by a native id the catalog does not publish (a UUID) must be
  // resolvable from the catalog row, or no comparison could ever read the public plan back.
  const planId = value.rules.planValueIdField;
  const planPublic = value.rules.planPublicField;
  const planRowId = value.rules.planRowIdField;
  const planCatalog = value.rules.planCatalog;
  const planName = value.rules.planValueNameField;
  const planSize = value.rules.planValueSizeField;
  const record = planName !== undefined || planSize !== undefined;
  if ([planId, planPublic, planRowId, planCatalog].every((field) => field === undefined) && !record) {
    // No native plan value: the plan is compared as the create sends it.
  } else if (
    [planId, planPublic, planRowId, planCatalog].some((field) => field === undefined) ||
    (record && (planName === undefined || planSize === undefined))
  ) {
    fail('A native plan value is declared with its id, public, row id and catalog fields', [
      'rules',
      'planValueIdField',
    ]);
  } else if (planPublic === planId || planPublic === planRowId) {
    fail('The public plan is its own create-body field, never the native id', [
      'rules',
      'planPublicField',
    ]);
  } else if (planCatalog!.sizeField === undefined && planCatalog!.separator === undefined) {
    fail('A plan catalog names the row field its size token is read from', [
      'rules',
      'planCatalog',
    ]);
  } else if (record && planCatalog!.sizeField !== undefined && planCatalog!.matchField !== planName) {
    // A plan record reads the row fields it names: its name token is the catalog's own
    // matched field, or the separator splits the plan against the field declared beside it.
    if (planCatalog!.separator === undefined)
      fail('A plan record reads the row fields it names', ['rules', 'planCatalog']);
  }
  // A whole-resource update sends back the row a `forEachFromCreate` collection answered,
  // so the step must loop over that collection.
  for (const step of value.lease.postCreate ?? []) {
    const body = step.bodyTemplate;
    if (body === null || typeof body !== 'object' || Array.isArray(body)) continue;
    const keys = Object.keys(body);
    if (keys.length !== 1 || keys[0] !== 'tagCreateVolume') continue;
    if (step.forEachFromCreate === undefined)
      fail('A whole-resource step needs a create collection', ['lease', 'postCreate']);
    const owned = (body as { tagCreateVolume: unknown }).tagCreateVolume;
    if (!Array.isArray(owned) || owned.length === 0 || owned.some((key) => key !== 'tags'))
      fail('A whole-resource step owns only its tag list', ['lease', 'postCreate']);
  }
  if (!value.queryApi) return;  if (value.endpoint.bodyEncoding !== 'form')
    fail('A query API needs form bodies', ['queryApi']);
  // The action parameter, every common parameter and every addressed id travel in the same
  // form, so one native parameter may not carry two meanings. `actionParam` and the `common`
  // keys must be distinct, and no id may collide with either (case-insensitively: a pack must
  // not smuggle `common: { ImageId }` beside `ids.imageRead: 'imageid'`). Distinct ids may
  // repeat each other, because a read and a delete legitimately address the same parameter.
  const control = [
    value.queryApi.actionParam,
    ...Object.keys(value.queryApi.common ?? {}),
  ].map((name) => name.toLowerCase());
  const controlDuplicate = control.find((name, index) => control.indexOf(name) !== index);
  if (controlDuplicate !== undefined)
    fail(`Query API action and common parameters collide on ${controlDuplicate}`, ['queryApi']);
  const idNames = [...new Set(Object.values(value.queryApi.ids))]
    .filter((id): id is string => Boolean(id))
    .map((name) => name.toLowerCase());
  const idCollision = idNames.find((name) => control.includes(name));
  if (idCollision !== undefined)
    fail(`Query API id collides with an action or common parameter on ${idCollision}`, ['queryApi']);
  // Every recipe step names its native action explicitly: the interpreter must never
  // guess which action a deletion step sends.
  value.teardown.steps.forEach((step, index) => {
    if (step.action === undefined)
      fail('Query API steps declare their action', ['teardown', 'steps', index, 'action']);
  });
});

/* ==========================================================================
 * Billable-dependency closure.
 *
 * A lease can only report a server "absent" honestly when every billable object the
 * provider created alongside it is gone too. The teardown recipe is the only place the
 * relay deletes or proves ownership, so a dependency kind that is billable must be
 * reached there: by a native `cascade` entry, by a delete step whose path addresses that
 * kind's collection, or by an explicit `retained` disposition with a reason.
 *
 * This is an analysis, not a parse-time rejection: `hetzner` and `digitalocean` are live
 * packs that predate the rule (audit E10 C4), and throwing in the schema would take them
 * offline for every customer relay. `scripts/check-relay-pack-closure.mjs` runs this over
 * every checked-in pack and fails CI for a gap that is not listed, with an owner and an
 * expiry, in testing/ci/relay-pack-closure.json.
 * ========================================================================== */

/** Kinds that cost money while they exist. Normalised: lower case, no separators, singular. */
export const BILLABLE_DEPENDENCY_KINDS = new Set([
  'volume',
  'snapshot',
  'image',
  'backup',
  'loadbalancer',
  'floatingip',
  'reservedip',
  'reservedipv6',
  'primaryip',
  'trash',
  'trashobject',
]);

export function normaliseDependencyKind(kind: string): string {
  const compact = kind.toLowerCase().replace(/[^a-z0-9]/g, '');
  return compact.endsWith('s') ? compact.slice(0, -1) : compact;
}

type ClosureRuntime = Pick<PolicyPack['runtime'], 'dependencies' | 'resources'>;
type ClosureTeardown = Pick<PolicyPack['teardown'], 'cascade' | 'retained' | 'steps' | 'postDeletePurge'>;

/**
 * Billable dependency kinds the teardown does not reach. `path` and `reason` say why, so a
 * caller can report the gap instead of guessing.
 */
export function billableClosureGaps(
  runtime: ClosureRuntime,
  teardown: ClosureTeardown,
): Array<{ kind: string; path: string; reason: string }> {
  const routesByKind = new Map(
    runtime.resources.map((resource) => [normaliseDependencyKind(resource.kind), resource.route]),
  );
  const cascadeKinds = new Set(
    (teardown.cascade ?? []).map((entry) => normaliseDependencyKind(entry.kind)),
  );
  const retainedKinds = new Set(
    (teardown.retained ?? []).map((entry) => normaliseDependencyKind(entry.kind)),
  );
  const purgeKinds = new Set(
    (teardown.postDeletePurge ?? []).map((entry) => normaliseDependencyKind(entry.kind)),
  );
  const stepPaths = teardown.steps.map((step) => step.pathTemplate);
  const purgePaths = (teardown.postDeletePurge ?? []).map((step) => step.pathTemplate);
  const allPaths = [...stepPaths, ...purgePaths];
  const gaps: Array<{ kind: string; path: string; reason: string }> = [];
  const seen = new Set<string>();
  for (const dependency of runtime.dependencies) {
    const kind = normaliseDependencyKind(dependency.kind);
    if (!BILLABLE_DEPENDENCY_KINDS.has(kind) || seen.has(kind)) continue;
    seen.add(kind);
    if (cascadeKinds.has(kind) || retainedKinds.has(kind) || purgeKinds.has(kind)) continue;
    const route = routesByKind.get(kind);
    if (route && allPaths.some((path) => path === route || path.startsWith(`${route}/`))) continue;
    gaps.push({
      kind,
      path: `runtime.dependencies[${dependency.kind}]`,
      reason: route
        ? `no cascade entry and no teardown step under ${route}`
        : 'no cascade entry, no teardown step and no runtime resource route',
    });
  }
  return gaps;
}
export type PolicyPack = z.infer<typeof policyPackSchema>;
