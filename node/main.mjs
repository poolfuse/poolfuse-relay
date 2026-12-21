import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { fail, run } from './cli.mjs';

/**
 * ES module entry for the Docker image and the Node bundle. The single executable
 * uses `node/sea-entry.mjs` instead, because a Node SEA main must be CommonJS.
 */
const invoked =
  process.argv[1] &&
  resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
if (invoked) run().catch(fail);
