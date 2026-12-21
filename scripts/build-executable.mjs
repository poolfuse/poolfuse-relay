import { execFileSync } from 'node:child_process';
import { chmod, copyFile, mkdir, rm, writeFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildNodeBundle } from './build-node.mjs';

const root = fileURLToPath(new URL('..', import.meta.url));
const fuse = 'NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2';
const postject = process.env.POSTJECT ?? 'postject@1.0.0-alpha.6';

if (process.platform !== 'linux')
  throw new Error('The single executable is built for Linux; run this script on the target OS');
if (!['x64', 'arm64'].includes(process.arch))
  throw new Error(`Unsupported architecture ${process.arch}; build for x64 or arm64`);

const dist = resolve(root, 'dist');
const bundle = resolve(dist, 'relay.mjs');
const blob = resolve(dist, 'relay.blob');
const config = resolve(dist, 'sea-config.json');
const binary = resolve(dist, `poolfuse-relay-linux-${process.arch}`);

await rm(dist, { recursive: true, force: true });
await mkdir(dist, { recursive: true });
await buildNodeBundle(bundle, { entry: 'node/sea-entry.mjs', format: 'cjs' });
await writeFile(
  config,
  JSON.stringify(
    {
      main: bundle,
      output: blob,
      disableExperimentalSEAWarning: true,
      useSnapshot: false,
      useCodeCache: true,
    },
    null,
    2,
  ),
);

execFileSync(process.execPath, ['--experimental-sea-config', config], {
  cwd: root,
  stdio: 'inherit',
});
await copyFile(process.execPath, binary);
execFileSync(
  'npx',
  [
    '--yes',
    postject,
    binary,
    'NODE_SEA_BLOB',
    blob,
    '--sentinel-fuse',
    fuse,
  ],
  { cwd: root, stdio: 'inherit' },
);
await chmod(binary, 0o755);
const reported = execFileSync(binary, ['--version'], { encoding: 'utf8' }).trim();
console.log(`Built ${binary} (${reported})`);
