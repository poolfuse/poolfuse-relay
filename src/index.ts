import { DurableObject } from 'cloudflare:workers';
import { handleRelayRequest, RelayCore, type RelayEnv } from './relay';
import { durableObjectStorage } from './worker-storage';

interface Env extends RelayEnv {
  RELAY_STATE: DurableObjectNamespace<RelayState>;
}

/**
 * The Worker packaging of the relay. The request pipeline and all lease, teardown and
 * recovery work live in `RelayCore`, which the Node runtime runs against `node:sqlite`.
 */
export class RelayState extends DurableObject<Env> {
  private readonly core: RelayCore;
  private arming: Promise<void> | null = null;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.core = new RelayCore(env, durableObjectStorage(ctx.storage));
  }

  /**
   * Re-arm the ledger's alarm once per instance, outside `blockConcurrencyWhile`. Arming
   * while the object is still being constructed does not register a timer for a persisted
   * future deadline: Miniflare 4.20260603.0 rehydrates a disposed object's alarm value and
   * never delivers it, whether the constructor re-sets the same value or clears and sets
   * it, while a changed value is delivered. The Workers platform re-delivers a persisted
   * alarm after eviction, so this is a runtime difference, not a relay bug; re-arming on
   * the first request (and nudging the deadline by one millisecond in `schedule`) makes
   * both runtimes behave the same. The ledger keeps the deadline in storage either way.
   */
  private arm() {
    // A rejected start must not be cached: a transient storage fault would otherwise turn
    // every later signed request into a 503 for the lifetime of this object instance.
    this.arming ??= this.core.start().catch((error: unknown) => {
      this.arming = null;
      throw error;
    });
    return this.arming;
  }

  info(nonce: string, origin: string, v2?: boolean) {
    return this.core.info(nonce, origin, v2);
  }

  packStatus() {
    return this.core.packStatus();
  }

  emergencyReap(adopt?: readonly string[]) {
    return this.core.emergencyReap(adopt);
  }

  async forward(
    nonce: string,
    timestamp: number,
    method: string,
    path: string,
    payload: Uint8Array<ArrayBuffer>,
  ) {
    await this.arm();
    return this.core.forward(nonce, timestamp, method, path, payload);
  }

  override async alarm() {
    // The ledger reschedules itself from inside the handler. Re-arming in a finally covers
    // a hard eviction between alarm consumption and `schedule()`: `start()` re-reads the
    // persisted deadlines and forces a fresh alarm, so a due lease is never left unarmed.
    try {
      await this.core.alarm();
    } finally {
      // Only a missing alarm needs the fallback: when the handler reached its own
      // `schedule()` the deadline is already stored, and re-arming would nudge it.
      if ((await this.ctx.storage.getAlarm()) === null) await this.core.start();
    }
  }
}

export default {
  fetch(request: Request, env: Env) {
    return handleRelayRequest(env.RELAY_STATE.getByName('relay'), request, env);
  },
} satisfies ExportedHandler<Env>;
