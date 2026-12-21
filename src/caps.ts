import type { RelayStorage } from './storage';

export const createsWindowMs = 60 * 60 * 1000;

/**
 * The rolling create rate is shared by server, lease and key creates. Only an accepted
 * create (one that passed the guardrails and is about to reach the provider) is
 * recorded, so a rejected request can never exhaust the operator's budget.
 */
export function createsInWindow(storage: RelayStorage, now: number): number {
  storage.sql.exec('DELETE FROM create_window WHERE at <= ?', now - createsWindowMs);
  return Number(
    storage.sql.exec('SELECT COUNT(*) AS count FROM create_window').one().count,
  );
}

export function recordCreate(storage: RelayStorage, now: number) {
  storage.sql.exec('INSERT INTO create_window (at) VALUES (?)', now);
}

/** Slots are counted by kind: persistent servers and lease servers have separate caps. */
export function serverSlots(storage: RelayStorage, leased: boolean): number {
  return Number(
    storage.sql
      .exec('SELECT COUNT(*) AS count FROM servers WHERE leased = ?', leased ? 1 : 0)
      .one().count,
  );
}
