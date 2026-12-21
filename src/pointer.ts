/** True when `path` is an RFC 6901 JSON pointer. */
export function isPointer(path: string): boolean {
  return path === '' || /^(?:\/(?:[^~/]|~[01])*)+$/.test(path);
}

/** Resolve an RFC 6901 JSON pointer against untrusted provider data. */
export function pointer(value: unknown, path: string): unknown {
  if (path === '') return value;
  if (!isPointer(path)) return undefined;
  for (const token of path.slice(1).split('/')) {
    const key = token.replace(/~1/g, '/').replace(/~0/g, '~');
    if (Array.isArray(value)) {
      if (!/^(?:0|[1-9][0-9]*)$/.test(key)) return undefined;
      value = value[Number(key)];
    } else if (value !== null && typeof value === 'object' && Object.hasOwn(value, key)) {
      value = (value as Record<string, unknown>)[key];
    } else return undefined;
  }
  return value;
}

/** First reference token of a pointer, decoded. Null when the pointer is invalid. */
export function pointerKey(path: string): string | null {
  if (path === '' || !isPointer(path)) return null;
  return path.slice(1).split('/')[0]!.replace(/~1/g, '/').replace(/~0/g, '~');
}

/** Last reference token of a pointer, decoded. Null when the pointer is invalid. */
export function pointerTail(path: string): string | null {
  if (path === '' || !isPointer(path)) return null;
  return path
    .slice(1)
    .split('/')
    .at(-1)!
    .replace(/~1/g, '/')
    .replace(/~0/g, '~');
}

/** Wrap a value in the object envelope named by a pointer, e.g. `/server`. */
export function envelope(path: string, value: unknown): unknown {
  if (path === '') return value;
  if (!isPointer(path)) throw new Error('Invalid pointer');
  return path
    .slice(1)
    .split('/')
    .map((token) => token.replace(/~1/g, '/').replace(/~0/g, '~'))
    .reduceRight<unknown>((inner, key) => ({ [key]: inner }), value);
}
