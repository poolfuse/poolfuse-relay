import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

/**
 * `node:sqlite` storage for the relay. It implements exactly the seam in
 * `../src/storage.ts`: the same SQL as the Durable Object, the same key/value
 * records, and the same single persisted alarm timestamp.
 *
 * Durability: WAL plus `synchronous=FULL` means a committed lease is on disk before
 * the relay sends a provider create, so a crash cannot lose the deadline.
 */

const MAX_TIMER_MS = 2 ** 31 - 1;
/** A handler failure (for example a transient storage error) retries with backoff. */
const HANDLER_RETRY_MS = 1_000;
const MAX_HANDLER_RETRY_MS = 60_000;

/**
 * One writer per database, held by the kernel for the whole process lifetime.
 *
 * A dedicated SQLite database (`.lock`) is opened and kept in `BEGIN EXCLUSIVE` until
 * the relay exits. POSIX advisory locks are per process and released by the kernel
 * when that process dies, including SIGKILL, so two containers that share a volume
 * cannot both get the lock even though each has its own PID namespace. There is no
 * PID heuristic: a live holder is never displaced, and a dead one is released
 * automatically.
 *
 * The lock relies on POSIX file locking. Network filesystems that do not implement
 * it correctly are not supported for relay state.
 */
/**
 * The loggable shape of an error: bounded class name and code, never its raw message.
 * Matches `forwardFailure()` in `src/relay.ts` while allowing uppercase Node/SQLite codes.
 */
export function safeErrorLog(error) {
  const name =
    error instanceof Error && /^[A-Za-z]{1,40}$/.test(error.name) ? error.name : 'Error';
  const code = error && typeof error === 'object' ? error.code : undefined;
  return typeof code === 'string' && /^[A-Za-z0-9_]{1,64}$/.test(code)
    ? { error: name, code }
    : { error: name };
}

export function acquireDatabaseLock(databasePath) {
  if (databasePath === ':memory:') return { path: null, release() {} };
  const path = `${databasePath}.lock`;
  mkdirSync(dirname(databasePath), { recursive: true });
  let lock;
  try {
    lock = new DatabaseSync(path);
    lock.exec('PRAGMA busy_timeout = 0');
    lock.exec('BEGIN EXCLUSIVE');
  } catch (error) {
    try {
      lock?.close();
    } catch {
      // Nothing usable to close.
    }
    const isBusy =
      error?.code === 'SQLITE_BUSY' ||
      error?.errcode === 5 ||
      /database is locked|SQLITE_BUSY/i.test(String(error?.message ?? ''));
    if (isBusy)
      throw new Error(`relay database is already in use: ${databasePath}`);
    const info = safeErrorLog(error);
    throw new Error(
      info.code
        ? `cannot lock relay database (${info.error}: ${info.code})`
        : `cannot lock relay database (${info.error})`,
    );
  }
  let released = false;
  return {
    path,
    release() {
      if (released) return;
      released = true;
      try {
        lock.exec('ROLLBACK');
      } catch {
        // The lock transaction may already be gone.
      }
      try {
        lock.close();
      } catch {
        // Already closed.
      }
    },
  };
}

export class SqliteRelayStorage {
  constructor(database, databasePath) {
    this.database = database;
    this.databasePath = databasePath;
    this.timer = null;
    this.handler = null;
    this.closed = false;
    this.runs = 0;
    this.firing = false;
    this.fireAgain = false;
    this.retryMs = HANDLER_RETRY_MS;
    this.failingSince = null;
    this.armedDelay = null;
    this.now = () => Date.now();
    this.database.exec(`CREATE TABLE IF NOT EXISTS relay_kv (
      key TEXT PRIMARY KEY, value TEXT NOT NULL
    )`);
  }

  get sql() {
    const database = this.database;
    // `total_changes()` is the connection-wide DML row counter. Its delta across one
    // statement is exactly what the Durable Object SQL cursor reports as `rowsWritten`
    // (DDL changes no rows and counts zero), so the daily write breaker enforces the same
    // numbers on the Node/Docker runtime as it does on Cloudflare.
    const totalChanges = database.prepare('SELECT total_changes() AS changes');
    return {
      exec(query, ...bindings) {
        const statement = database.prepare(query);
        // Execute eagerly, exactly like the Durable Object cursor: DDL and writes must
        // take effect even when the caller only wanted to run the statement.
        const before = Number(totalChanges.get().changes);
        const rows = statement.all(...bindings);
        const rowsWritten = Number(totalChanges.get().changes) - before;
        return {
          toArray: () => rows,
          one: () => {
            if (rows.length === 0) throw new Error('SQL query returned no rows');
            return rows[0];
          },
          rowsWritten,
        };
      },
    };
  }

  metaGetSync(key) {
    const row = this.database
      .prepare('SELECT value FROM relay_kv WHERE key = ?')
      .get(key);
    return row === undefined ? undefined : JSON.parse(row.value);
  }

  metaPutSync(key, value) {
    this.database
      .prepare(
        `INSERT INTO relay_kv (key, value) VALUES (?, ?)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
      )
      .run(key, JSON.stringify(value));
  }

  metaDeleteSync(key) {
    this.database.prepare('DELETE FROM relay_kv WHERE key = ?').run(key);
  }

  async get(key) {
    return this.metaGetSync(key);
  }

  async put(key, value) {
    this.metaPutSync(key, value);
  }

  async delete(key) {
    const result = this.database.prepare('DELETE FROM relay_kv WHERE key = ?').run(key);
    return Number(result.changes) > 0;
  }

  async transaction(callback) {
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const result = await callback();
      this.database.exec('COMMIT');
      return result;
    } catch (error) {
      try {
        this.database.exec('ROLLBACK');
      } catch {
        // The transaction may already have been rolled back by SQLite.
      }
      throw error;
    }
  }

  transactionSync(callback) {
    this.database.exec('BEGIN IMMEDIATE');
    try {
      const result = callback();
      this.database.exec('COMMIT');
      return result;
    } catch (error) {
      try {
        this.database.exec('ROLLBACK');
      } catch {
        // The transaction may already have been rolled back by SQLite.
      }
      throw error;
    }
  }

  async getAlarm() {
    const stored = this.metaGetSync('alarm');
    return Number.isSafeInteger(stored) ? stored : null;
  }

  async setAlarm(at) {
    if (!Number.isSafeInteger(at) || at <= 0) throw new Error('Invalid alarm timestamp');
    this.metaPutSync('alarm', at);
    this.arm(at);
  }

  async deleteAlarm() {
    this.clearAlarmSync();
  }

  /** The earliest persisted deadline, recomputed from the ledger after a crash. */
  nextDueAt() {
    try {
      const row = this.database
        .prepare(
          `SELECT dueAt FROM leases
           WHERE dueAt IS NOT NULL AND typeof(dueAt) = 'integer'
           ORDER BY dueAt LIMIT 1`,
        )
        .get();
      return row && Number.isSafeInteger(row.dueAt) ? row.dueAt : null;
    } catch {
      // The lease table does not exist yet; a stored alarm is all we have.
      return this.metaGetSync('alarm') ?? null;
    }
  }

  /**
   * Start the in-process scheduler. The ledger is authoritative: an alarm cleared by a
   * crashed run is recomputed here instead of trusting only the stored timestamp.
   */
  start(handler, { now } = {}) {
    if (typeof now !== 'function')
      throw new Error('start() requires the relay clock used for dueAt');
    this.disarm();
    this.handler = handler;
    this.now = now;
    const due = this.nextDueAt();
    if (due === null) this.clearAlarmSync();
    else this.setAlarmSync(due);
  }

  stop() {
    this.handler = null;
    this.disarm();
  }

  close() {
    this.stop();
    if (this.closed) return;
    this.closed = true;
    this.database.close();
  }

  schedulerStatus() {
    return {
      running: this.runs > 0,
      armed: this.timer !== null,
      delayMs: this.armedDelay,
      failingSince: this.failingSince,
    };
  }

  clearAlarmSync() {
    this.metaDeleteSync('alarm');
    this.disarm();
  }

  setAlarmSync(at) {
    if (!Number.isSafeInteger(at) || at <= 0) throw new Error('Invalid alarm timestamp');
    this.metaPutSync('alarm', at);
    this.arm(at);
  }

  disarm() {
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    this.armedDelay = null;
  }

  arm(at) {
    if (!this.handler || this.closed) return;
    this.disarm();
    // `at` is in the relay clock's domain; the delay must be measured with the same
    // clock, not Date.now(), or the timer fires at the wrong time or never re-arms.
    this.armDelay(Math.max(0, Math.min(at - this.now(), MAX_TIMER_MS)));
  }

  /** Arm the in-memory timer without any database write. */
  armDelay(delayMs) {
    if (this.closed) return;
    this.disarm();
    this.armedDelay = delayMs;
    this.timer = setTimeout(() => {
      this.timer = null;
      this.armedDelay = null;
      this.fire();
    }, delayMs);
    // A pending alarm must not keep a one-shot process (or a test) alive.
    this.timer.unref?.();
  }

  /**
   * The Durable Object alarm contract: consume the persisted alarm before the handler
   * runs, so `getAlarm()` is null and the handler always re-arms. A crash between the
   * two is recovered by `start()` recomputing from the ledger.
   *
   * Every failure path must leave a live in-memory retry. A storage fault may stop the
   * persisted alarm from being written, but it must not stop the reaper until a restart.
   */
  async fire() {
    // A timer can fire while the previous handler is still unwinding (a request may
    // have armed a second alarm). Do not overlap handlers: run once more afterwards.
    if (this.firing) {
      this.fireAgain = true;
      return;
    }
    this.firing = true;
    this.runs += 1;
    try {
      const handler = this.handler;
      if (!handler) return;
      // Inside the try: a storage error while consuming the alarm must retry too.
      this.clearAlarmSync();
      await handler();
      this.retryMs = HANDLER_RETRY_MS;
      this.failingSince = null;
    } catch (error) {
      console.error('lease_reaper_failed', safeErrorLog(error));
      if (this.failingSince === null) this.failingSince = this.now();
      this.retryMs = Math.min(this.retryMs * 2, MAX_HANDLER_RETRY_MS);
      // Arm the retry first, with no database dependency; persistence is best effort.
      this.armDelay(this.retryMs);
      try {
        this.metaPutSync('alarm', this.now() + this.retryMs);
      } catch (persistError) {
        console.error('lease_reaper_retry_persist_failed', safeErrorLog(persistError));
      }
    } finally {
      this.runs -= 1;
      this.firing = false;
      if (this.fireAgain) {
        this.fireAgain = false;
        void this.fire();
      }
    }
  }
}

export function openStorage(databasePath) {
  mkdirSync(dirname(databasePath), { recursive: true });
  let database;
  try {
    database = new DatabaseSync(databasePath);
    database.exec('PRAGMA journal_mode = WAL');
    database.exec('PRAGMA synchronous = FULL');
    database.exec('PRAGMA busy_timeout = 5000');
    const check = database.prepare('PRAGMA quick_check').get();
    const result = check ? Object.values(check)[0] : null;
    if (result !== 'ok')
      throw new Error(`relay database failed its integrity check: ${String(result)}`);
  } catch (error) {
    database?.close();
    throw error;
  }
  return new SqliteRelayStorage(database, databasePath);
}
