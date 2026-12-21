/**
 * The storage and scheduler seam shared by the Cloudflare Worker (Durable Object
 * SQLite + alarms) and the Node runtime (`node:sqlite` + an in-process timer).
 * It is deliberately the smallest surface the relay uses, so both runtimes execute
 * the same lease, teardown and recovery code against the same SQL layout.
 */

export type SqlValue = string | number | bigint | boolean | null | ArrayBuffer | Uint8Array;

export interface SqlCursor<T> {
  toArray(): T[];
  /** The single row; throws when the query returned none, like Durable Object SQL. */
  one(): T;
  /**
   * Rows this statement wrote, as the Durable Object SQL cursor reports them. The daily
   * row-write circuit breaker reads it. The Node runtime reports the same quantity from
   * SQLite's `total_changes()` delta, so both runtimes enforce one breaker; a runtime
   * that genuinely cannot report it may omit the field.
   */
  readonly rowsWritten?: number;
}

export interface RelaySql {
  exec<T = Record<string, unknown>>(
    query: string,
    ...bindings: SqlValue[]
  ): SqlCursor<T>;
}

export interface RelayStorage {
  readonly sql: RelaySql;
  /** Durable key/value state: the info signing key, reaper health, teardown progress. */
  get<T>(key: string): Promise<T | undefined>;
  put<T>(key: string, value: T): Promise<void>;
  delete(key: string): Promise<boolean>;
  transaction<T>(callback: () => Promise<T>): Promise<T>;
  transactionSync<T>(callback: () => T): T;
  /** The persisted next wake-up; the only scheduler state either runtime stores. */
  getAlarm(): Promise<number | null>;
  setAlarm(at: number): Promise<void>;
  deleteAlarm(): Promise<void>;
  /**
   * Local scheduler state, where the runtime owns the timer. A Durable Object alarm
   * is owned by the platform, so the Worker adapter omits this.
   */
  schedulerStatus?(): {
    running: boolean;
    armed: boolean;
    delayMs: number | null;
    /** Relay-clock time of the first handler failure in the current run of failures. */
    failingSince: number | null;
  };
}

/** Monotonic drift diagnostics the Node runtime reports in the lease health body. */
export type ClockStatus = {
  /** Milliseconds the wall clock is ahead of the monotonic projection. */
  driftMs: number;
  /** Source of monotonic time: boot time on Linux, hrtime where /proc is unavailable. */
  source: 'boottime' | 'hrtime';
  /** When a verified control-plane timestamp last re-anchored the clock. */
  correctedAt: number | null;
};

/**
 * Lease time comes from this clock. The Worker uses the wall clock. The Node runtime
 * uses a monotonic projection and only accepts a forward correction once a
 * signature-verified control-plane request proves that real time has advanced.
 */
export type Clock = {
  now(): number;
  observe?(verifiedTimestamp: number): boolean;
  status?(): ClockStatus;
};

export const systemClock: Clock = { now: () => Date.now() };
