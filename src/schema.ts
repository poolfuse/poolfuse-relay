/**
 * The lease tables. Both the Durable Object and `node:sqlite` run exactly this SQL,
 * and tests apply it directly, so the layout cannot fork between runtimes. It lives
 * apart from `lease.ts` so a Node test can load it without the relay runtime.
 */
export const leaseSchema: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS leases (
      leaseId TEXT PRIMARY KEY,
      requestId TEXT NOT NULL,
      keyLineage TEXT NOT NULL,
      serverName TEXT NOT NULL UNIQUE,
      serverId TEXT,
      state TEXT NOT NULL,
      createdAt INTEGER NOT NULL,
      expiresAt INTEGER NOT NULL,
      deleteRequestedAt INTEGER,
      deleteAttempts INTEGER NOT NULL DEFAULT 0,
      nextAttemptAt INTEGER,
      lastError TEXT,
      lastErrorAt INTEGER,
      absenceConfirmedAt INTEGER,
      reserve TEXT NOT NULL,
      createRejected INTEGER NOT NULL DEFAULT 0,
      pruneAt INTEGER,
      provider TEXT,
      packRepairedAt INTEGER,
      -- The request key of the last applied deadline move: a retry answers its receipt instead
      -- of moving the alarm a second time.
      lastExtendRequestId TEXT,
      dueAt INTEGER GENERATED ALWAYS AS (
        CASE state
          WHEN 'creating' THEN min(expiresAt, nextAttemptAt)
          WHEN 'active' THEN expiresAt
          WHEN 'deleting' THEN nextAttemptAt
          ELSE pruneAt
        END
      ) VIRTUAL
    )`,
  'CREATE INDEX IF NOT EXISTS leases_due ON leases (dueAt)',
  'CREATE INDEX IF NOT EXISTS leases_server ON leases (serverId)',
  'CREATE INDEX IF NOT EXISTS leases_state_id ON leases (state, leaseId)',
  /** Signed deletion receipts outlive the lease row they describe. */
  `CREATE TABLE IF NOT EXISTS receipts (
      leaseId TEXT PRIMARY KEY,
      serverId TEXT NOT NULL,
      createdAt INTEGER NOT NULL,
      deleteRequestedAt INTEGER,
      absenceConfirmedAt INTEGER,
      packHash TEXT NOT NULL,
      relayVersion TEXT NOT NULL,
      signature TEXT NOT NULL
    )`,
  'CREATE INDEX IF NOT EXISTS receipts_created ON receipts (createdAt)',
  /** Rolling 60-minute create budget shared by server, lease and key creates. */
  'CREATE TABLE IF NOT EXISTS create_window (at INTEGER NOT NULL)',
  'CREATE INDEX IF NOT EXISTS create_window_at ON create_window (at)',
];

/**
 * Columns added after the first relay release. `ALTER TABLE ... ADD COLUMN` has no
 * `IF NOT EXISTS`, so the ledger applies each one and ignores the duplicate-column
 * error that an already-migrated database raises.
 */
export const leaseMigrations: readonly string[] = [
  'ALTER TABLE leases ADD COLUMN lastErrorAt INTEGER',
  'ALTER TABLE leases ADD COLUMN provider TEXT',
  'ALTER TABLE leases ADD COLUMN packRepairedAt INTEGER',
  'ALTER TABLE leases ADD COLUMN lastExtendRequestId TEXT',
  'ALTER TABLE leases ADD COLUMN candidateIndex INTEGER NOT NULL DEFAULT 0',
  'ALTER TABLE leases ADD COLUMN attempts TEXT',
  'ALTER TABLE leases ADD COLUMN publicAddress TEXT',
  // The server's create (or a lease's own lifetime) proved it is this lease's server. A
  // lease row written before this column existed reads NULL, which means 'not stated'.
  'ALTER TABLE leases ADD COLUMN serverProven INTEGER',
  // An earlier release's `active` means the same fact (created, then every step finished on the
  // server its create named). It is recorded here because TTL and DELETE write `deleting`
  // before a teardown reads the row. Every boot runs it; a row that is recorded stays as it is.
  "UPDATE leases SET serverProven = 1 WHERE state = 'active' AND serverId IS NOT NULL AND serverProven IS NULL",
  // Dependencies a teardown proved are the lease's own: they may ride a later delete.
  'ALTER TABLE leases ADD COLUMN teardownOwned TEXT',
  // Items a teardown deliberately left in place (`kind:id`), named in the final state.
  'ALTER TABLE leases ADD COLUMN teardownRetained TEXT',
  'ALTER TABLE servers ADD COLUMN leased INTEGER NOT NULL DEFAULT 0',
];
