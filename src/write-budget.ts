import type { RelayStorage, SqlCursor, SqlValue } from './storage';

/**
 * The 80% daily SQLite row-write circuit breaker (`DECISIONS.md §1.8`).
 *
 * Cloudflare caps Durable Object SQLite at 100,000 row writes per day on Workers Free
 * (and a much larger, plan-specific ceiling on Workers Paid). A lease fleet that spent
 * the whole ceiling on admission would leave the TTL reaper and the local emergency reap
 * without a single write, so deletion would stall exactly when it matters most.
 *
 * The relay therefore tracks the `rowsWritten` the platform reports on every SQL cursor
 * against a per-UTC-day counter. At 80% of the configured budget it refuses new creates
 * with `503 relay_daily_write_budget_nearing_limit` and keeps the remaining 20% strictly
 * for `DELETE`, the Durable Object alarm reaper and the local `reap-all` teardown.
 * Read-only requests never write a nonce row at all (`P-CRIT-09`), so a signed read flood
 * cannot spend the reserve either.
 *
 * The breaker cannot be switched off: `§1.8` requires it, and the reserve it protects is
 * the only thing standing between a busy fleet and a database no teardown can write.
 *
 * Accounting stays off the row-write path, but the counter has to survive the platform
 * evicting an idle Durable Object. It is persisted every 16 rows *and* at every mutation,
 * alarm and reap boundary (see `RelayCore.settleWrites`), so an eviction loses at most
 * the rows counted since the last flush, never the admission writes that trip the breaker.
 * Each persist is one `storage.put` — itself a stored row, counted as one — so a burst
 * pays at most one extra row per request, not one per statement.
 */

/** Workers Free allows 100,000 SQLite row writes per UTC day. */
export const defaultDailySqlWriteLimit = 100_000;
/** The breaker trips at this share of the day's row-write budget. */
export const dailyWriteBreakerPercent = 80;
/**
 * The smallest ceiling an operator may set. Below it the reserved 20% cannot pay for one
 * teardown, so a lower number would refuse creates without protecting any deletion.
 */
export const minimumDailySqlWriteLimit = 100;
/** Persist the counter at most this far apart; request boundaries flush it as well. */
const flushEveryWrites = 16;
/** The Durable Object key/value record holding the counter for the current UTC day. */
const budgetKey = 'relay-daily-writes';

type StoredBudget = { day?: unknown; rows?: unknown };

/**
 * A `RELAY_DAILY_SQL_WRITE_LIMIT` value that would weaken or disable the breaker. The
 * relay refuses to start rather than silently serve admission traffic with no reserve.
 */
export class WriteBudgetConfigError extends Error {
  constructor(value: string) {
    super(
      `RELAY_DAILY_SQL_WRITE_LIMIT must be an integer of at least ${minimumDailySqlWriteLimit}, not "${value}": the 80% breaker and the 20% teardown reserve it protects cannot be disabled`,
    );
    this.name = 'WriteBudgetConfigError';
  }
}

/**
 * The configured daily row-write ceiling. A blank value keeps the Workers Free default;
 * a set value must be an integer of at least {@link minimumDailySqlWriteLimit} (Workers
 * Paid users raise it to their plan's ceiling). Anything else — `0`, `off`, `unlimited`,
 * a negative or a non-numeric value — is refused at startup instead of disabling the
 * breaker `DECISIONS.md §1.8` requires.
 */
export function dailyWriteLimit(env: { RELAY_DAILY_SQL_WRITE_LIMIT?: string }): number {
  const raw = (env.RELAY_DAILY_SQL_WRITE_LIMIT ?? '').trim();
  if (raw === '') return defaultDailySqlWriteLimit;
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < minimumDailySqlWriteLimit)
    throw new WriteBudgetConfigError(raw);
  return value;
}

/** The UTC calendar day (`YYYY-MM-DD`) a timestamp belongs to. */
export function utcDay(now: number) {
  return new Date(now).toISOString().slice(0, 10);
}

/** When the current UTC day's counter resets. */
export function nextUtcMidnight(now: number) {
  const date = new Date(now);
  return Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate() + 1);
}

export type DailyWriteBudgetStatus = {
  /** The ceiling used for the current UTC day. */
  dailyWriteLimit: number;
  /** Rows written through the relay's SQL seam since UTC midnight. */
  dailyWritesUsed: number;
  /** The exact write count at which new creates are refused. */
  breakerWrites: number;
  /** True when new creates must be refused and the reserved budget is teardown-only. */
  tripped: boolean;
  /** When the counter and the breaker reset (UTC midnight, ISO 8601). */
  resetsAtUtc: string;
};

/**
 * The in-memory daily row-write counter with a persisted floor. Both runtimes use it: the
 * Durable Object SQL cursor reports `rowsWritten` directly, and the Node/Docker runtime
 * derives the same quantity from SQLite's `total_changes()` delta, so one breaker governs
 * admission on every runtime (see `node/sqlite-storage.mjs`).
 */
export class DailyWriteBudget {
  private readonly limit: number;
  private day: string;
  private rows = 0;
  /** What the last successful persist stored, so an unchanged counter skips the write. */
  private persistedRows = 0;
  private persistedDay: string | null = null;
  private flushing: Promise<void> | null = null;
  private readonly restore: Promise<void>;

  constructor(
    private readonly storage: RelayStorage,
    env: { RELAY_DAILY_SQL_WRITE_LIMIT?: string },
    private readonly clock: () => number = Date.now,
  ) {
    this.limit = dailyWriteLimit(env);
    this.day = utcDay(this.clock());
    this.restore = this.load();
  }

  /** Read the persisted counter once, before the first status or refusal is answered. */
  private async load() {
    try {
      const stored = await this.storage.get<StoredBudget>(budgetKey);
      if (!stored || typeof stored.day !== 'string') return;
      if (!Number.isSafeInteger(stored.rows) || Number(stored.rows) < 0) return;
      // A record from an earlier day is already reset; today's survives a restart.
      if (stored.day !== utcDay(this.clock())) return;
      const restored = Number(stored.rows);
      // The record holds the rows written before this instance booted; the rows counted
      // while the read was in flight (the boot's own DDL) are not in it yet, so they add.
      // Nothing is written over the record before this lands, so this cannot double count.
      this.rows += restored;
      this.persistedRows = restored;
      this.persistedDay = stored.day;
    } catch {
      // A failed read only costs accuracy; the counter starts at zero and keeps counting.
    }
  }

  /**
   * Count the rows a cursor wrote. Called on every statement that runs through this
   * storage, so admission, reaping and teardown all share one counter.
   */
  record(rowsWritten: number): void {
    if (!Number.isSafeInteger(rowsWritten) || rowsWritten <= 0) return;
    this.rollIfNewDay();
    this.rows += rowsWritten;
    if (this.rows - this.persistedRows >= flushEveryWrites) void this.flush();
  }

  /** Reset the counter when the UTC day changes, without waiting for a create. */
  private rollIfNewDay() {
    const today = utcDay(this.clock());
    if (today === this.day) return;
    this.day = today;
    this.rows = 0;
    this.persistedRows = 0;
  }

  /**
   * Persist the counter. Overlapping flushes chain, so a burst of writes cannot race two
   * records, and a failed flush only costs the next restart the writes it did not record.
   */
  private flush(): Promise<void> {
    this.flushing = (this.flushing ?? Promise.resolve())
      .then(async () => {
        // The boot read must land first: persisting before it completes would write the
        // pre-restore zero over the count this Durable Object already spent today.
        await this.restore;
        await this.persist();
      })
      .catch(() => {
        // Storage faults are tolerated: the in-memory counter stays authoritative.
      });
    return this.flushing;
  }

  /**
   * Store the counter for today. The record itself is one stored row, so it is counted
   * (never undercounting the budget) and written as part of the value, which lets a new
   * instance restore exactly the count this one reported. Rows written while the put was
   * in flight stay dirty and ride the next flush.
   */
  private async persist() {
    const day = this.day;
    if (this.persistedDay === day && this.persistedRows === this.rows) return;
    const rows = this.rows;
    await this.storage.put(budgetKey, { day, rows: rows + 1 });
    // The day rolled while the put was in flight: that record is yesterday's, and the
    // new day's counter must keep counting from zero.
    if (this.day !== day) return;
    this.rows += 1;
    // Record what storage actually holds, not what memory reached meanwhile: concurrent
    // writes stay dirty and the next flush persists them.
    this.persistedRows = Math.max(this.persistedRows, rows + 1);
    this.persistedDay = day;
  }

  /** The current counter, after the persisted value is recovered on boot. */
  async status(): Promise<DailyWriteBudgetStatus> {
    await this.restore;
    this.rollIfNewDay();
    const breakerWrites = Math.ceil((this.limit * dailyWriteBreakerPercent) / 100);
    return {
      dailyWriteLimit: this.limit,
      dailyWritesUsed: this.rows,
      breakerWrites,
      tripped: this.rows >= breakerWrites,
      resetsAtUtc: new Date(nextUtcMidnight(this.clock())).toISOString(),
    };
  }

  /**
   * Persist the counter before a request boundary answers: one `storage.put` at most (and
   * none when nothing was written since the last persist), so an eviction can never reset
   * a sparse fleet's count to zero.
   */
  async settle(): Promise<void> {
    await this.restore;
    await this.flush();
    await this.flushing;
  }
}

/**
 * Wrap a storage in the write counter. Only `sql.exec` is intercepted: key/value reads
 * and writes (the counter flush itself) are background bookkeeping, not query rows.
 * Every method is bound explicitly because a runtime adapter may implement them on its
 * prototype rather than as own properties.
 */
export function meterSqlWrites(storage: RelayStorage, budget: DailyWriteBudget): RelayStorage {
  return {
    sql: {
      exec<T = Record<string, unknown>>(query: string, ...bindings: SqlValue[]): SqlCursor<T> {
        const cursor = storage.sql.exec<T>(query, ...bindings);
        budget.record(cursor.rowsWritten ?? 0);
        return cursor;
      },
    },
    get: <T>(key: string) => storage.get<T>(key),
    put: <T>(key: string, value: T) => storage.put<T>(key, value),
    delete: (key: string) => storage.delete(key),
    transaction: <T>(callback: () => Promise<T>) => storage.transaction(callback),
    transactionSync: <T>(callback: () => T) => storage.transactionSync(callback),
    getAlarm: () => storage.getAlarm(),
    setAlarm: (at: number) => storage.setAlarm(at),
    deleteAlarm: () => storage.deleteAlarm(),
    ...(storage.schedulerStatus
      ? { schedulerStatus: () => storage.schedulerStatus!() }
      : {}),
  };
}
