import type { PolicyPack } from './packs/schema';
import { pointer } from './pointer';

/**
 * Translation for a fixed-endpoint query API (an API whose native action is a request
 * parameter). Every piece of provider meaning is pack data: the operation-to-action map,
 * the identifier parameter, the list element names and the pointers that shape one row.
 *
 * The relay keeps its REST-shaped routes (`serverPath`, `imagePath`, recipe steps) and
 * this module turns each one into exactly one native action.
 */

export type QueryApi = NonNullable<PolicyPack['queryApi']>;
export type QueryOperation = 'create' | 'read' | 'list' | 'delete' | 'imageRead';

function record(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

/** The image identity a pack's image route addresses: an opaque native id. */
const nativeId = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

/**
 * Which native action a relay-facing route means. A recipe step may name its action
 * explicitly; nothing else is inferred at request time.
 */
export function queryOperation(
  pack: PolicyPack,
  method: string,
  pathname: string,
): QueryOperation | null {
  const query = pack.queryApi;
  if (!query) return null;
  const server = pack.rules.serverPath;
  const one = new RegExp(`^${server}/(${pack.lease.serverIdPattern})$`).exec(pathname);
  if (method === 'POST' && pathname === server) return 'create';
  if (method === 'GET' && pathname === server) return 'list';
  if (method === 'GET' && one) return 'read';
  if (method === 'DELETE' && one) return 'delete';
  const image = new RegExp(`^${pack.runtime.imagePath}(${pack.lease.serverIdPattern})$`).test(
    pathname,
  ) || (pathname.startsWith(pack.runtime.imagePath) &&
    nativeId.test(pathname.slice(pack.runtime.imagePath.length)));
  if (method === 'GET' && image) return 'imageRead';
  return null;
}

/** The native identifier a point route addresses, for the pack's id parameter. */
export function queryIdentifier(pack: PolicyPack, pathname: string) {
  for (const base of [pack.rules.serverPath, pack.runtime.imagePath]) {
    const prefix = base.replace(/\/$/, '') + '/';
    if (!pathname.startsWith(prefix)) continue;
    const value = pathname.slice(prefix.length);
    if (nativeId.test(value) || new RegExp(`^(?:${pack.lease.serverIdPattern})$`).test(value))
      return value;
  }
  return null;
}

/**
 * Flatten a JSON body into form parameters: objects nest with `.`, and arrays are
 * numbered from one, which is the convention of the query APIs in this family.
 */
export function formEntries(value: unknown, prefix = ''): [string, string][] {
  if (value === null || value === undefined) return [];
  if (Array.isArray(value))
    return value.flatMap((item, index) =>
      formEntries(item, prefix === '' ? String(index + 1) : `${prefix}.${index + 1}`),
    );
  if (typeof value === 'object')
    return Object.entries(value as Record<string, unknown>).flatMap(([name, item]) =>
      formEntries(item, prefix === '' ? name : `${prefix}.${name}`),
    );
  return [[prefix, String(value)]];
}

/**
 * Resolve the pack's request path against the endpoint origin and prove the result stayed
 * there. The URL parser strips tabs, CR and LF and accepts `//host`, so this resolves
 * first and compares after; the schema refuses those shapes as well.
 */
export function resolveQueryPath(origin: string, path: string): URL {
  const url = new URL(path, origin);
  if (url.origin !== origin) throw new Error('Query path escapes the endpoint origin');
  return url;
}

export type QueryRequest = {
  /** The native action, or undefined when the route does not map to one. */
  action: string | undefined;
  /** The exact form body to send. */
  body: string;
  /** The native request path (query APIs accept one). */
  path: string;
};

/**
 * Build the one native request for a relay-facing call. `explicit` is a recipe step's
 * declared action; otherwise the route decides. An unmapped route is an error rather
 * than a guessed request.
 */
export function queryRequest(
  pack: PolicyPack,
  input: {
    method: string;
    url: URL;
    body: unknown;
    explicit?: string;
  },
): QueryRequest {
  const query = pack.queryApi;
  if (!query) throw new Error('Not a query API pack');
  // A caller's query string is never forwarded: the form body is the whole request and
  // the pack decides every parameter in it. A relay-level parameter (`page`, `per_page`)
  // or a smuggled `Action` would otherwise reach the provider, and a duplicate `Action`
  // is first-wins for the provider.
  if (input.url.search !== '') throw new Error('Unexpected query parameters');
  const operation = input.explicit === undefined
    ? queryOperation(pack, input.method, input.url.pathname)
    : null;
  const action = input.explicit ?? (operation === null ? undefined : query.actions[operation]);
  if (!action) throw new Error('Unsupported query operation');
  // Names the pack owns are reserved: the action parameter and every `common` key, in
  // any case, because a provider may fold case.
  const reserved = new Set(
    [query.actionParam, ...Object.keys(query.common ?? {})].map((name) => name.toLowerCase()),
  );
  const form = new Map<string, string>();
  const put = (name: string, value: string) => {
    if (reserved.has(name.toLowerCase())) throw new Error('Reserved query parameter');
    form.set(name, value);
  };
  const identifier = queryIdentifier(pack, input.url.pathname);
  // Which parameter carries the id follows the *route*, not the operation alone: an
  // image route takes the image parameter even when a recipe step names its action.
  const imageRoute = input.url.pathname.startsWith(
    pack.runtime.imagePath.replace(/\/$/, '') + '/',
  );
  if (identifier !== null && operation !== 'create') {
    const parameter =
      operation === 'imageRead' || (operation === null && imageRoute)
        ? query.ids.imageRead
        : operation === 'read' || operation === 'delete'
          ? query.ids[operation]
          : query.ids[input.method === 'DELETE' ? 'delete' : 'read'];
    form.set(parameter, identifier);
  } else if (operation === 'read' || operation === 'delete' || operation === 'imageRead') {
    throw new Error('Missing query identifier');
  }
  if (input.body !== undefined && input.body !== null)
    for (const [name, value] of formEntries(input.body)) put(name, value);
  // The pack's own values are written last and replace anything of the same name.
  form.set(query.actionParam, action);
  for (const [name, value] of Object.entries(query.common ?? {})) form.set(name, value);
  return {
    action,
    body: new URLSearchParams([...form]).toString(),
    path: query.path,
  };
}

function withName(query: QueryApi, row: unknown): unknown {
  const tag = query.rows.nameTag;
  const base = record(row);
  if (!tag || !base) return row;
  const list = pointer(base, tag.pointer);
  if (!Array.isArray(list)) return row;
  const matches = list
    .map((item) => record(item))
    .filter((item) => item !== null && pointer(item, tag.keyField) === tag.key);
  // A duplicate name fails closed: no name is injected, so the reservation check fails.
  if (matches.length !== 1) return row;
  const value = pointer(matches[0]!, tag.valueField);
  return typeof value === 'string' ? { ...base, name: value } : row;
}

/**
 * Normalize a native answer into the document the pack's pointers describe: one
 * `server` row for a create or point read, a `servers` array for a list, and `image` for
 * an image read.
 */
export function normalizeQueryAnswer(
  query: QueryApi,
  operation: QueryOperation | null,
  decoded: unknown,
): unknown {
  if (operation === 'create' || operation === 'read') {
    const row = pointer(decoded, query.rows.single[operation]);
    return { server: withName(query, row) };
  }
  if (operation === 'list') {
    const rows: unknown[] = [];
    for (const source of query.rows.list) {
      const elements = pointer(decoded, source.pointer);
      if (!Array.isArray(elements)) continue;
      for (const element of elements) {
        const inner = source.rows === null ? [element] : pointer(element, source.rows);
        if (!Array.isArray(inner)) continue;
        rows.push(...inner.map((row) => withName(query, row)));
      }
    }
    return { servers: rows };
  }
  if (operation === 'imageRead') {
    const row = record(pointer(decoded, query.rows.image.pointer));
    const id = row ? pointer(row, query.rows.image.id) : undefined;
    const visible = row ? pointer(row, query.rows.image.public) : undefined;
    return {
      image:
        row && id !== undefined
          ? { id: String(id), public: visible === true || visible === 'true' }
          : null,
    };
  }
  return decoded;
}

/** The native error code of a failed call, when the pack declares where it lives. */
export function queryErrorCode(query: QueryApi, decoded: unknown): string | null {
  const code = pointer(decoded, query.errors.code);
  return typeof code === 'string' && code !== '' ? code : null;
}
