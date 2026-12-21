import type { RelayStorage, SqlCursor, SqlValue } from './storage';

type DurableObjectKv = {
  get<T>(key: string): Promise<T | undefined>;
  put(key: string, value: unknown): Promise<void>;
  delete(key: string): Promise<boolean>;
  transaction<T>(callback: () => Promise<T>): Promise<T>;
  transactionSync<T>(callback: () => T): T;
  getAlarm(): Promise<number | null>;
  setAlarm(at: number): Promise<void>;
  deleteAlarm(): Promise<void>;
  sql: { exec<T>(query: string, ...bindings: unknown[]): SqlCursor<T> };
};

/**
 * Durable Object storage, unchanged. The Worker keeps its existing SQLite tables,
 * alarm timestamps and key/value records, so an upgrade reuses the same state.
 */
export function durableObjectStorage(storage: DurableObjectStorage): RelayStorage {
  const kv = storage as unknown as DurableObjectKv;
  return {
    sql: {
      exec<T>(query: string, ...bindings: SqlValue[]): SqlCursor<T> {
        return kv.sql.exec<T>(query, ...bindings);
      },
    },
    get: <T>(key: string) => kv.get<T>(key),
    put: (key, value) => kv.put(key, value),
    delete: (key) => kv.delete(key),
    transaction: (callback) => kv.transaction(callback),
    transactionSync: (callback) => kv.transactionSync(callback),
    getAlarm: () => kv.getAlarm(),
    setAlarm: (at) => kv.setAlarm(at),
    deleteAlarm: () => kv.deleteAlarm(),
  };
}
