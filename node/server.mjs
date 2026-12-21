import { RelayCore } from '../src/relay.ts';
import { createClock } from './clock.mjs';
import { createRelayServer } from './http.mjs';
import { acquireDatabaseLock, openStorage } from './sqlite-storage.mjs';

/**
 * Start the self-hosted relay: take the single-writer lock, open durable storage,
 * sweep every deadline that passed while the relay was down, and only then listen.
 */
export async function startRelay(config, { drainMs = 5000, onError } = {}) {
  const lock = acquireDatabaseLock(config.databasePath);
  let storage;
  let server;
  let core;
  try {
    storage = openStorage(config.databasePath);
    const clock = createClock({
      read: () => storage.metaGetSync('clock-anchor'),
      write: (anchor) => storage.metaPutSync('clock-anchor', anchor),
    });
    core = new RelayCore(config.relay, storage, clock);
    // Before serving: an expired lease is torn down through the normal reaper path.
    await core.sweep();
    // Surface a clock that is behind the wall clock once, without changing how leases
    // are timed; it stays visible in the lease health body.
    clock.status();
    // Only now start the in-process timer, from the alarm the sweep left in storage.
    storage.start(
      async () => {
        await core.alarm();
        clock.status();
      },
      { now: () => clock.now() },
    );
    server = createRelayServer({
      core,
      env: config.relay,
      publicOrigin: config.publicOrigin,
      onError:
        onError ??
        ((error) =>
          console.error(
            `relay request failed: ${error instanceof Error ? error.message : error}`,
          )),
    });
    await new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(config.port, config.host, () => {
        server.off('error', reject);
        resolve();
      });
    });
  } catch (error) {
    server?.close();
    storage?.close();
    lock.release();
    throw error;
  }

  let closed = false;
  return {
    core,
    storage,
    server,
    address: () => server.address(),
    async close() {
      if (closed) return;
      closed = true;
      const stopped = new Promise((resolve) => server.close(resolve));
      server.closeIdleConnections?.();
      if (drainMs <= 0) server.closeAllConnections?.();
      else {
        const force = setTimeout(() => server.closeAllConnections?.(), drainMs);
        force.unref?.();
      }
      await stopped;
      storage.close();
      lock.release();
    },
  };
}
