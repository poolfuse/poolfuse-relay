import { cp, mkdir, realpath, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { pathToFileURL } from 'node:url';

/**
 * Bundle one published relay release's own `src/relay.ts` into a Node module. The release's
 * `src` is copied beside the dependencies this repository's lockfile pins (esbuild and zod,
 * the same versions a published tree declares), so every import resolves inside one tree and
 * none reaches the repository it belongs to.
 *
 * Arguments: the release's `src/relay.ts`, the output module, and a checked-in file of this
 * relay, whose tools (esbuild, zod, beside `wrangler`) resolve exactly as its own tests use
 * them.
 */
const [entry, out, resolver, rule] = process.argv.slice(2);
const folder = dirname(out);
// `createRequire` takes a FILE: the relay file names the tree whose tools are used.
const require = createRequire(resolver);
const tools = dirname(require.resolve('wrangler', { paths: [dirname(resolver)] }));
const esbuild = await import(
  pathToFileURL(require.resolve('esbuild', { paths: [tools] })).href
);
// A pnpm workspace links packages: the folder behind the link is the one to copy.
const zod = await realpath(dirname(require.resolve('zod/package.json', { paths: [tools] })));
await mkdir(join(folder, 'node_modules'), { recursive: true });
await cp(zod, join(folder, 'node_modules', 'zod'), { recursive: true });
await writeFile(join(folder, 'package.json'), '{"type":"module"}\n');
const { outputFiles } = await esbuild.build({
  entryPoints: [entry],
  // A release's source is TypeScript: it is read as such, whatever its path.
  loader: rule === undefined ? undefined : { '.ts': 'ts' },
  bundle: true,
  format: 'esm',
  platform: 'node',
  write: false,
  external: ['cloudflare:workers', 'node:*'],
  logLevel: 'warning',
});
await writeFile(out, outputFiles[0].text);
process.stdout.write('built ' + out + '\n');
