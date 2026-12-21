import type { PolicyPack } from './packs/schema';
import { pointer } from './pointer';

type Json = Record<string, unknown>;

/** Absolute ceiling for every provider page walk, regardless of the pack's own budget. */
export const pageWalkCap = 50;

/** The walk hit its page budget while the provider still advertised another page. */
export class PageWalkCapped extends Error {}

/** The provider contradicted its own pagination metadata. */
export class PageWalkIncomplete extends Error {}

/**
 * Resolve a provider-supplied continuation and refuse anything that leaves the walk's
 * own origin. The URL parser strips tabs, CR and LF and accepts `//host`, so the origin
 * is compared after resolution, never before.
 */
function resolveContinuation(next: string, initial: URL): URL {
  let following: URL;
  try {
    following = new URL(next, initial);
  } catch {
    throw new PageWalkIncomplete();
  }
  if (following.origin !== initial.origin) throw new PageWalkIncomplete();
  return following;
}

/** A continuation must stay on the same collection and origin the walk started from. */
function assertSameCollection(following: URL, initial: URL, allowed?: ReadonlySet<string>) {
  if (following.origin !== initial.origin || following.pathname !== initial.pathname)
    throw new PageWalkIncomplete();
  if (!allowed) return;
  if (following.hash) throw new PageWalkIncomplete();
  // Only pack-declared pagination parameters may differ from the initial collection.
  const keys = new Set([...initial.searchParams.keys(), ...following.searchParams.keys()]);
  for (const key of keys) {
    if (allowed.has(key)) continue;
    const before = initial.searchParams.getAll(key);
    const after = following.searchParams.getAll(key);
    if (before.length !== after.length || before.some((value, index) => value !== after[index]))
      throw new PageWalkIncomplete();
  }
}

function assertContinuation(next: unknown, initial: URL, allowed?: ReadonlySet<string>) {
  if (typeof next === 'number') {
    if (!Number.isSafeInteger(next) || next <= 0) throw new PageWalkIncomplete();
    return;
  }
  if (typeof next !== 'string') throw new PageWalkIncomplete();
  assertSameCollection(resolveContinuation(next, initial), initial, allowed);
}

/**
 * A count a pack reads from the page (`totalPagesPointer`, `totalRowsPointer`). A number is
 * read as itself; a string is only a count when it is decimal digits, so `'2abc'`, `'1e3'`,
 * `' 2'` and the empty string are contradictions, never coerced totals.
 */
function pageCount(value: unknown): number | null {
  const count = typeof value === 'string' && /^[0-9]{1,15}$/.test(value) ? Number(value) : value;
  return typeof count === 'number' && Number.isSafeInteger(count) && count >= 0 ? count : null;
}

/** A page fetch failed; the caller decides how to surface the provider response. */
export class PageResponseError extends Error {
  constructor(readonly response: Response) {
    super('page_response_failed');
  }
}

export type PageFetcher = (url: URL) => Promise<Json>;

/**
 * One page's rows of a declared collection. A collection nested inside a page envelope is
 * OMITTED by several APIs when it has no rows (a zone or account with no resources answers
 * the envelope alone), so an absent nested array is an empty page, never a broken walk. A
 * bare collection (the whole body is the row array) must still be an array.
 */
export function pageRows(value: unknown, collection: string): unknown[] | null {
  const rows = pointer(value, collection);
  if (rows === undefined && collection !== '') return [];
  return Array.isArray(rows) ? rows : null;
}

/**
 * Walk every page of a provider list with the pack's pagination strategy. Yields one
 * receipt per page and throws `PageWalkCapped` when the budget ends with more pages
 * still advertised, so callers can fail closed instead of treating a partial scan as
 * an absence or a complete list.
 */
export async function* walkPages(
  pack: PolicyPack,
  initial: URL,
  rowsPointer: string,
  fetchPage: PageFetcher,
): AsyncGenerator<Json, void, void> {
  const { pagination, maxPages } = pack.lease;
  const cap = Math.min(maxPages, pageWalkCap);

  if (pagination.kind === 'none') {
    yield await fetchPage(new URL(initial));
    return;
  }

  if (pagination.kind === 'page-number') {
    let seen = 0;
    for (let index = 0; index < cap; index++) {
      const url = new URL(initial);
      // Every page, including the first, asks for the pack's page size. Mixing the
      // provider default with the declared size skips rows and fakes an absence.
      url.searchParams.set(pagination.pageParam, String(index + 1));
      if (pagination.perPageParam !== null)
        url.searchParams.set(pagination.perPageParam, String(pagination.perPage));
      const data = await fetchPage(url);
      yield data;
      const rows = pointer(data, rowsPointer);
      const rowCount = Array.isArray(rows) ? rows.length : 0;
      seen += rowCount;
      const next = pagination.nextPointer == null ? undefined : pointer(data, pagination.nextPointer);
      const lastValue =
        pagination.totalPagesPointer == null ? undefined : pointer(data, pagination.totalPagesPointer);
      const totalValue =
        pagination.totalRowsPointer == null ? undefined : pointer(data, pagination.totalRowsPointer);
      let last: number | null = null;
      if (lastValue != null) {
        last = pageCount(lastValue);
        // A page total that is not a safe non-negative count contradicts the pagination.
        if (last === null) throw new PageWalkIncomplete();
      }
      let total: number | null = null;
      if (totalValue != null) {
        total = pageCount(totalValue);
        if (total === null) throw new PageWalkIncomplete();
      }
      if (next != null) {
        assertContinuation(next, initial);
        if (index + 1 === cap) throw new PageWalkCapped();
        continue;
      }
      // The provider handed back no continuation. Native page and row totals are the only
      // remaining evidence that a page exists, and a provider that promised a
      // continuation pointer and omitted it still answers with one: that marker is the
      // strict form, so a total beyond the pages or rows read is a contradiction.
      const moreByPages = last !== null && last > index + 1;
      const moreByTotal = total !== null && total > seen;
      // A pack that declares neither a page total nor a row total (nor a continuation
      // pointer) has only the page size to go on: a full page may be followed by another.
      const moreByPageSize =
        pagination.totalPagesPointer == null &&
        pagination.totalRowsPointer == null &&
        Array.isArray(rows) &&
        rowCount >= pagination.perPage;
      const more = moreByPages || moreByTotal || moreByPageSize;
      /* eslint-disable-next-line no-unnecessary-boolean-literal-compare -- a literal guard keeps the branch unprintable and un-foldable. */
      if (more === false) return;
      // Another page is owed. An absent or empty collection would advance the walk over
      // nothing, so a page that cannot produce rows is incomplete, never the end.
      if (!Array.isArray(rows) || rowCount === 0) throw new PageWalkIncomplete();
      // Closing on a page budget that still owes a page is a capped walk, not a full list.
      if (index + 1 === cap) throw new PageWalkCapped();
    }
    throw new PageWalkCapped();
  }

  if (pagination.kind === 'offset-limit') {
    for (let index = 0; index < cap; index++) {
      const url = new URL(initial);
      url.searchParams.set(pagination.offsetParam, String(index * pagination.limit));
      url.searchParams.set(pagination.limitParam, String(pagination.limit));
      const data = await fetchPage(url);
      yield data;
      const rows = pointer(data, rowsPointer);
      if (!Array.isArray(rows) || rows.length < pagination.limit) return;
      if (index + 1 === cap) throw new PageWalkCapped();
    }
    throw new PageWalkCapped();
  }

  if (pagination.kind === 'cursor-token') {
    // Page one is the collection itself (sized when the pack declares a page size); every
    // continuation is the same collection with the token the provider handed back.
    const page = (token: string | null) => {
      const url = new URL(initial);
      if (pagination.limitParam != null && pagination.limit != null)
        url.searchParams.set(pagination.limitParam, String(pagination.limit));
      // A caller may only replace the token parameter; any other difference is refused by
      // construction, because every page starts from the same initial collection.
      if (token !== null) url.searchParams.set(pagination.tokenParam, token);
      return url;
    };
    let token: string | null = null;
    for (let index = 0; index < cap; index++) {
      const data = await fetchPage(page(token));
      yield data;
      const next = pointer(data, pagination.nextTokenPointer);
      // A null, missing or empty token ends the walk: the provider has nothing more.
      if (next == null || next === '') return;
      if (typeof next !== 'string' || next.length > 4096 || next === token)
        throw new PageWalkIncomplete();
      token = next;
      if (index + 1 === cap) throw new PageWalkCapped();
    }
    throw new PageWalkCapped();
  }

  let url = new URL(initial);
  const cursorParams = new Set(pagination.cursorParams);
  for (let index = 0; index < cap; index++) {
    const data = await fetchPage(url);
    yield data;
    const next = pointer(data, pagination.nextLinkPointer);
    if (next == null || next === '') return;
    if (typeof next !== 'string') throw new PageWalkIncomplete();
    const following = resolveContinuation(next, url);
    assertSameCollection(following, initial, cursorParams);
    url = following;
    if (index + 1 === cap) throw new PageWalkCapped();
  }
  throw new PageWalkCapped();
}
