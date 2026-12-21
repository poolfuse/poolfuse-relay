import { version } from '../src/protocol.ts';
import { readConfig } from './config.mjs';
import { startRelay } from './server.mjs';

/**
 * CLI behaviour for the single executable and the Docker image. All relay work lives
 * in `startRelay`; this module only parses process arguments and wires signals.
 */
export async function run(argv = process.argv.slice(2), env = process.env) {
  if (argv.length === 1 && (argv[0] === '--version' || argv[0] === '-v')) {
    console.log(`poolfuse relay ${version}`);
    return null;
  }
  if (argv.length) throw new Error(`Unknown arguments: ${argv.join(' ')}`);

  const config = readConfig(env);
  for (const warning of config.warnings ?? []) console.warn(`poolfuse relay: ${warning}`);
  const relay = await startRelay(config);
  const address = relay.address();
  const port = typeof address === 'object' && address ? address.port : config.port;
  console.log(
    `poolfuse relay ${version} listening on http://${config.host}:${port} (${config.relay.PROVIDER})`,
  );

  let closing = false;
  const shutdown = async () => {
    if (closing) return;
    closing = true;
    try {
      await relay.close();
    } finally {
      process.exit(0);
    }
  };
  process.on('SIGTERM', shutdown);
  process.on('SIGINT', shutdown);
  return relay;
}

export function fail(error) {
  console.error(`poolfuse relay: ${error instanceof Error ? error.message : error}`);
  process.exit(1);
}
