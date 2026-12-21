import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { storageCases } from './storage-conformance.mjs';

const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { Miniflare } = require(require.resolve('miniflare', { paths: [wrangler] }));
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));
const scratch = await mkdtemp(join(tmpdir(), 'relay-conformance-'));

const {
  outputFiles: [bundle],
} = await build({
  stdin: {
    contents: `
      import { DurableObject } from 'cloudflare:workers';
      import { leaseSchema } from './src/schema.ts';
      export class Store extends DurableObject {
        constructor(ctx, env) {
          super(ctx, env);
          for (const statement of leaseSchema) ctx.storage.sql.exec(statement);
          ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS conformance_tx (id TEXT PRIMARY KEY)');
          ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS conformance_sync (id TEXT PRIMARY KEY)');
          ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS conformance_reopen (id TEXT PRIMARY KEY)');
        }
        async alarm() {
          const seen = await this.ctx.storage.getAlarm();
          await this.ctx.storage.put('conformance/alarm-seen', { seen });
          await this.ctx.storage.setAlarm(Date.now() + 60_000);
        }
        async fetch(request) {
          const message = await request.json();
          const storage = this.ctx.storage;
          const bindings = message.bindings ?? [];
          const applyAsync = async (command) => {
            if (command[0] === 'exec') {
              storage.sql.exec(command[1], ...command.slice(2)).toArray();
              return;
            }
            if (command[0] === 'put') {
              await storage.put(command[1], command[2]);
              return;
            }
            throw new Error('Unsupported transaction command');
          };
          const applySync = (command) => {
            if (command[0] !== 'exec') throw new Error('Unsupported sync command');
            storage.sql.exec(command[1], ...command.slice(2)).toArray();
          };
          try {
            switch (message.op) {
              case 'exec':
                return Response.json({ rows: storage.sql.exec(message.sql, ...bindings).toArray() });
              case 'one':
                return Response.json({ row: storage.sql.exec(message.sql, ...bindings).one() });
              case 'get':
                return Response.json({ value: await storage.get(message.key) });
              case 'put':
                await storage.put(message.key, message.value);
                return Response.json({});
              case 'delete':
                return Response.json({ deleted: await storage.delete(message.key) });
              case 'transaction':
                try {
                  await storage.transaction(async () => {
                    for (const command of message.commands) await applyAsync(command);
                    if (message.fail) throw new Error('rollback fixture');
                  });
                  return Response.json({ committed: true });
                } catch {
                  return Response.json({ committed: false });
                }
              case 'transactionSync':
                try {
                  storage.transactionSync(() => {
                    for (const command of message.commands) applySync(command);
                    if (message.fail) throw new Error('rollback fixture');
                  });
                  return Response.json({ committed: true });
                } catch {
                  return Response.json({ committed: false });
                }
              case 'alarmGet':
                return Response.json({ at: await storage.getAlarm() });
              case 'alarmSet':
                await storage.setAlarm(message.at);
                return Response.json({});
              case 'alarmDelete':
                await storage.deleteAlarm();
                return Response.json({});
              default:
                return Response.json({ error: 'unknown op' }, { status: 400 });
            }
          } catch (error) {
            return Response.json({ error: String(error?.message ?? error) }, { status: 400 });
          }
        }
      }
    `,
    resolveDir: new URL('..', import.meta.url).pathname,
  },
  bundle: true,
  format: 'esm',
  write: false,
  external: ['cloudflare:workers'],
});

const worker = new Miniflare({
  modules: true,
  script: bundle.text,
  compatibilityDate: '2026-03-13',
  durableObjects: { STORE: { className: 'Store', useSQLite: true } },
});
const namespace = await worker.getDurableObjectNamespace('STORE');

function durableObjectClient(name) {
  const stub = namespace.getByName(name);
  const call = async (message) => {
    const response = await stub.fetch('https://relay.example.test/', {
      method: 'POST',
      body: JSON.stringify(message),
    });
    const body = await response.json();
    if (!response.ok) throw new Error(body.error);
    return body;
  };
  return {
    exec: (sql, ...bindings) => call({ op: 'exec', sql, bindings }).then((body) =>
      body.rows.map((row) => ({ ...row })),
    ),
    one: async (sql, ...bindings) => ({ ...(await call({ op: 'one', sql, bindings })).row }),
    get: (key) => call({ op: 'get', key }).then((body) => body.value),
    put: (key, value) => call({ op: 'put', key, value }).then(() => undefined),
    delete: (key) => call({ op: 'delete', key }).then((body) => body.deleted),
    transaction: (commands, fail = false) =>
      call({ op: 'transaction', commands, fail }).then((body) => body.committed),
    transactionSync: (commands, fail = false) =>
      call({ op: 'transactionSync', commands, fail }).then((body) => body.committed),
    alarmGet: () => call({ op: 'alarmGet' }).then((body) => body.at),
    alarmSet: (at) => call({ op: 'alarmSet', at }).then(() => undefined),
    alarmDelete: () => call({ op: 'alarmDelete' }).then(() => undefined),
    async alarmContractStart() {
      await call({ op: 'delete', key: 'conformance/alarm-seen' });
    },
    async alarmContractSeen(timeoutMs = 5_000) {
      const end = Date.now() + timeoutMs;
      while (Date.now() < end) {
        const value = await call({ op: 'get', key: 'conformance/alarm-seen' });
        if (value.value !== undefined) return value.value.seen;
        await new Promise((resolve) => setTimeout(resolve, 10));
      }
      throw new Error('alarm handler did not run');
    },
    async alarmContractStop() {},
    reopen: async () => durableObjectClient(name),
  };
}

const { openStorage } = await import('../node/sqlite-storage.mjs');

function sqliteClient(storage, path) {
  let seen;
  const exec = (sql, ...bindings) =>
    storage.sql.exec(sql, ...bindings).toArray().map((row) => ({ ...row }));
  const apply = async (command) => {
    if (command[0] === 'exec') storage.sql.exec(command[1], ...command.slice(2)).toArray();
    else if (command[0] === 'put') await storage.put(command[1], command[2]);
    else throw new Error('Unsupported transaction command');
  };
  return {
    exec,
    one: (sql, ...bindings) => ({ ...storage.sql.exec(sql, ...bindings).one() }),
    get: (key) => storage.get(key),
    put: (key, value) => storage.put(key, value),
    delete: (key) => storage.delete(key),
    async transaction(commands, fail = false) {
      try {
        await storage.transaction(async () => {
          for (const command of commands) await apply(command);
          if (fail) throw new Error('rollback fixture');
        });
        return true;
      } catch {
        return false;
      }
    },
    transactionSync(commands, fail = false) {
      try {
        storage.transactionSync(() => {
          for (const command of commands) {
            if (command[0] !== 'exec') throw new Error('Unsupported sync command');
            storage.sql.exec(command[1], ...command.slice(2)).toArray();
          }
          if (fail) throw new Error('rollback fixture');
        });
        return true;
      } catch {
        return false;
      }
    },
    alarmGet: () => storage.getAlarm(),
    alarmSet: (at) => storage.setAlarm(at),
    alarmDelete: () => storage.deleteAlarm(),
    async alarmContractStart() {
      seen = undefined;
      storage.start(
        async () => {
          seen = await storage.getAlarm();
          await storage.setAlarm(Date.now() + 60_000);
        },
        { now: () => Date.now() },
      );
    },
    async alarmContractSeen(timeoutMs = 5_000) {
      const end = Date.now() + timeoutMs;
      while (Date.now() < end) {
        if (seen !== undefined) return seen;
        await new Promise((resolve) => setTimeout(resolve, 10));
      }
      throw new Error('alarm handler did not run');
    },
    async alarmContractStop() {
      storage.stop();
    },
    async reopen() {
      storage.close();
      return sqliteClient(openStorage(path), path);
    },
    close: () => storage.close(),
  };
}

async function sqliteClientFor(name) {
  const path = join(scratch, `${name.replaceAll(/[^a-z0-9]+/gi, '-')}.sqlite`);
  const client = sqliteClient(openStorage(path), path);
  // Same runtime bootstrap the Node server performs before serving.
  for (const statement of [
    ...(await import('../src/schema.ts')).leaseSchema,
    'CREATE TABLE IF NOT EXISTS conformance_tx (id TEXT PRIMARY KEY)',
    'CREATE TABLE IF NOT EXISTS conformance_sync (id TEXT PRIMARY KEY)',
    'CREATE TABLE IF NOT EXISTS conformance_reopen (id TEXT PRIMARY KEY)',
  ])
    client.exec(statement);
  return client;
}

test.after(async () => {
  await worker.dispose();
  await rm(scratch, { recursive: true, force: true });
});

for (const adapter of [
  { name: 'durable object', open: (name) => durableObjectClient(name) },
  { name: 'node:sqlite', open: (name) => sqliteClientFor(name) },
]) {
  for (const item of storageCases) {
    test(`${adapter.name}: ${item.name}`, async () => {
      const client = await adapter.open(item.name);
      try {
        await item.run(client);
      } finally {
        await client.close?.();
      }
    });
  }
}

test('node:sqlite refuses a database another process holds', async () => {
  const path = join(scratch, 'single-writer.sqlite');
  const { acquireDatabaseLock } = await import('../node/sqlite-storage.mjs');
  const lock = acquireDatabaseLock(path);
  try {
    assert.throws(() => acquireDatabaseLock(path), /already in use/);
  } finally {
    lock.release();
  }
  const reacquired = acquireDatabaseLock(path);
  reacquired.release();
});
