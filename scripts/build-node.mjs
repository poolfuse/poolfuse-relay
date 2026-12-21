import { mkdir } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const esbuild = require(require.resolve('esbuild', { paths: [wrangler] }));

/**
 * Bundle the Node runtime into one file. The Docker image runs the ES module entry;
 * the single executable embeds the CommonJS entry as a Node SEA blob. esbuild comes
 * from the pinned Wrangler devDependency, so the relay adds no runtime dependency.
 */
export async function buildNodeBundle(
  outfile,
  { entry = 'node/main.mjs', format = 'esm' } = {},
) {
  await mkdir(dirname(outfile), { recursive: true });
  await esbuild.build({
    entryPoints: [resolve(root, entry)],
    bundle: true,
    platform: 'node',
    format,
    target: 'node24',
    outfile,
    logLevel: 'warning',
    banner: { js: '/* PoolFuse BYOC relay. MIT licensed. */' },
  });
  return outfile;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const outfile = resolve(root, process.argv[2] ?? 'dist/relay.mjs');
  await buildNodeBundle(outfile);
  console.log(`Built ${outfile}`);
}
