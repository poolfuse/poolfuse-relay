import assert from 'node:assert/strict';

/**
 * The storage seam conformance suite. It runs unchanged against the Durable Object
 * adapter (real `ctx.storage` in Miniflare) and the `node:sqlite` adapter, so both
 * runtimes are proven to agree on the SQL layout, key/value records and alarms the
 * lease, teardown and recovery code depends on.
 *
 * Each adapter factory creates the runtime's tables first: the lease schema, the two
 * bookkeeping tables below, and the key/value store.
 */

const rows = [
  {
    leaseId: 'l' + 'a'.repeat(31),
    state: 'active',
    expiresAt: 1000,
    nextAttemptAt: null,
    pruneAt: null,
  },
  {
    leaseId: 'l' + 'b'.repeat(31),
    state: 'creating',
    expiresAt: 5000,
    nextAttemptAt: 700,
    pruneAt: null,
  },
  {
    leaseId: 'l' + 'c'.repeat(31),
    state: 'deleting',
    expiresAt: 20,
    nextAttemptAt: 900,
    pruneAt: null,
  },
  {
    leaseId: 'l' + 'd'.repeat(31),
    state: 'deleted',
    expiresAt: 10,
    nextAttemptAt: null,
    pruneAt: 8000,
  },
];

function reserve() {
  return JSON.stringify({
    currency: 'USD',
    hourlyMicros: 1,
    reservedMicros: 1,
    maxMicros: 1,
  });
}

async function insert(client, row) {
  await client.exec(
    `INSERT INTO leases (leaseId, requestId, keyLineage, serverName, state, createdAt,
      expiresAt, nextAttemptAt, reserve, pruneAt) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    row.leaseId,
    'r' + 'f'.repeat(62),
    'lineage',
    'mcbp-lease-' + row.leaseId.slice(1),
    row.state,
    1,
    row.expiresAt,
    row.nextAttemptAt,
    reserve(),
    row.pruneAt,
  );
}

async function rejects(run) {
  try {
    await run();
  } catch (error) {
    return error;
  }
  assert.fail('expected the storage call to fail');
}

export const storageCases = [
  {
    name: 'computes the SQL dueAt column exactly like the Worker',
    async run(client) {
      for (const row of rows) await insert(client, row);
      const due = await client.exec(
        'SELECT leaseId FROM leases WHERE dueAt <= ? ORDER BY dueAt',
        950,
      );
      assert.deepEqual(
        due.map((row) => row.leaseId),
        [rows[1].leaseId, rows[2].leaseId],
      );
      assert.deepEqual(
        (await client.exec('SELECT dueAt FROM leases ORDER BY dueAt')).map((row) => row.dueAt),
        [700, 900, 1000, 8000],
      );
      // The virtual column follows state changes without a rewrite.
      await client.exec(
        "UPDATE leases SET state = 'deleted', pruneAt = 42 WHERE leaseId = ?",
        rows[1].leaseId,
      );
      assert.equal(
        (await client.exec('SELECT dueAt FROM leases WHERE leaseId = ?', rows[1].leaseId))[0].dueAt,
        42,
      );
      // Retention pruning only removes rows that are past their prune deadline.
      await client.exec('DELETE FROM leases WHERE dueAt <= ? AND pruneAt IS NOT NULL', 50);
      assert.equal((await client.exec('SELECT COUNT(*) AS count FROM leases'))[0].count, 3);
      await rejects(() =>
        client.exec(
            `INSERT INTO leases (leaseId, requestId, keyLineage, serverName, state,
              createdAt, expiresAt, reserve) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
            'l' + 'e'.repeat(31),
            'r' + 'e'.repeat(62),
            'lineage',
            'mcbp-lease-' + rows[0].leaseId.slice(1),
            'active',
            1,
            1,
            reserve(),
          ),
      );
    },
  },
  {
    name: 'reads one row and throws when there is none',
    async run(client) {
      await insert(client, rows[0]);
      assert.equal(
        (await client.one('SELECT leaseId FROM leases WHERE leaseId = ?', rows[0].leaseId)).leaseId,
        rows[0].leaseId,
      );
      await rejects(() =>
        client.one('SELECT leaseId FROM leases WHERE leaseId = ?', 'l' + '0'.repeat(31)),
      );
    },
  },
  {
    name: 'round-trips key/value records and deletes them',
    async run(client) {
      const value = { privateKey: 'a', nested: [1, 2, { ok: true }] };
      await client.put('conformance/kv', value);
      assert.deepEqual(await client.get('conformance/kv'), value);
      assert.deepEqual(await client.get('conformance/missing'), undefined);
      await client.put('conformance/number', 7);
      assert.equal(await client.get('conformance/number'), 7);
      assert.equal(await client.delete('conformance/kv'), true);
      assert.equal(await client.delete('conformance/kv'), false);
      assert.equal(await client.get('conformance/kv'), undefined);
    },
  },
  {
    name: 'commits and rolls back asynchronous transactions',
    async run(client) {
      const committed = await client.transaction([
        ['exec', 'INSERT INTO conformance_tx VALUES (?)', 'one'],
        ['put', 'conformance/tx', { committed: true }],
      ]);
      assert.equal(committed, true);
      assert.equal((await client.exec('SELECT COUNT(*) AS count FROM conformance_tx'))[0].count, 1);
      assert.deepEqual(await client.get('conformance/tx'), { committed: true });

      const rolledBack = await client.transaction(
        [
          ['exec', 'INSERT INTO conformance_tx VALUES (?)', 'two'],
          ['put', 'conformance/tx', { committed: false }],
        ],
        true,
      );
      assert.equal(rolledBack, false);
      assert.equal((await client.exec('SELECT COUNT(*) AS count FROM conformance_tx'))[0].count, 1);
      assert.deepEqual(await client.get('conformance/tx'), { committed: true });
    },
  },
  {
    name: 'commits and rolls back synchronous transactions',
    async run(client) {
      assert.equal(
        await client.transactionSync([['exec', 'INSERT INTO conformance_sync VALUES (?)', 'one']]),
        true,
      );
      assert.equal((await client.exec('SELECT COUNT(*) AS count FROM conformance_sync'))[0].count, 1);
      assert.equal(
        await client.transactionSync(
          [['exec', 'INSERT INTO conformance_sync VALUES (?)', 'two']],
          true,
        ),
        false,
      );
      assert.equal((await client.exec('SELECT COUNT(*) AS count FROM conformance_sync'))[0].count, 1);
    },
  },
  {
    name: 'stores exactly one alarm timestamp',
    async run(client) {
      const first = Math.ceil((Date.now() + 3_600_000) / 1_000) * 1_000;
      const second = Math.ceil((Date.now() + 7_200_000) / 1_000) * 1_000;
      assert.equal(await client.alarmGet(), null);
      await client.alarmSet(first);
      assert.equal(await client.alarmGet(), first);
      await client.alarmSet(second);
      assert.equal(await client.alarmGet(), second);
      await client.alarmDelete();
      assert.equal(await client.alarmGet(), null);
    },
  },
  {
    name: 'consumes a fired alarm before the handler runs and can re-arm',
    async run(client) {
      await client.alarmDelete();
      await client.alarmContractStart();
      await client.alarmSet(Date.now() + 200);
      const seen = await client.alarmContractSeen(5_000);
      assert.equal(seen, null);
      const next = await client.alarmGet();
      assert.ok(next !== null && next > Date.now() + 30_000);
      await client.alarmDelete();
      await client.alarmContractStop();
    },
  },
  {
    name: 'keeps committed state after the store is reopened',
    async run(client) {
      assert.equal(typeof client.reopen, 'function');
      await client.put('conformance/persist', { durable: true });
      await client.exec('INSERT INTO conformance_reopen VALUES (?)', 'kept');
      client = await client.reopen();
      assert.deepEqual(await client.get('conformance/persist'), { durable: true });
      assert.deepEqual(
        (await client.exec('SELECT id FROM conformance_reopen')).map((row) => row.id),
        ['kept'],
      );
      assert.deepEqual(await client.get('conformance/persist'), { durable: true });
    },
  },
];
