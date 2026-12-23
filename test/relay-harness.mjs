import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

/**
 * A real Worker relay under Miniflare, driven through its signed `/v1` surface. Every
 * forward the relay makes leaves through `outboundService`, so a test asserts on the exact
 * origins and routes the relay reached — including the ones it re-derives itself (a create
 * follow-up read, an absence check) rather than forwards from a caller's path.
 *
 * The bundle is built once per process and shared by every test file that imports this.
 */
const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { Miniflare } = require(require.resolve('miniflare', { paths: [wrangler] }));
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));

const {
  outputFiles: [bundle],
} = await build({
  stdin: {
    contents: `
      import worker, { RelayState as State } from './src/index.ts';
      export default worker;
      export class RelayState extends State {
        async runDue(sql, ...bindings) {
          if (sql) this.ctx.storage.sql.exec(sql, ...bindings);
          await this.alarm();
        }
        async exec(sql, ...bindings) {
          return this.ctx.storage.sql.exec(sql, ...bindings).toArray();
        }
        async leaseRow(leaseId) {
          return this.ctx.storage.sql
            .exec('SELECT * FROM leases WHERE leaseId = ?', leaseId)
            .toArray()[0];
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

const sha256 = async (value) =>
  Buffer.from(await crypto.subtle.digest('SHA-256', value)).toString('hex');

/**
 * Start a Worker relay on one pack JSON. `bindings` are the pack delivery's own env plus
 * the test's; `provider(request, url)` answers every provider call. The relay reaches the
 * provider only through `outboundService`, so no test ever opens a real socket, and a
 * request to an origin the test did not expect fails loudly instead of leaking.
 */
export async function startRelay(
  t,
  { pack, origin, connectionId, bindings = {}, provider, expectOrigins },
) {
  const key = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify']);
  const raw = await crypto.subtle.exportKey('raw', key.publicKey);
  const keyId = await sha256(raw);
  const relayId = origin + '#' + connectionId;
  const allowed = expectOrigins === undefined ? null : new Set(expectOrigins);
  // Every origin the relay actually addressed, in order, for the assertions that the
  // relay joined a re-derived route onto the catalog host and nowhere else.
  const origins = [];
  const calls = [];
  const worker = new Miniflare({
    modules: true,
    script: bundle.text,
    compatibilityDate: '2026-03-13',
    durableObjects: { RELAY_STATE: { className: 'RelayState', useSQLite: true } },
    bindings: {
      RELAY_PACK: pack,
      MONOVPS_PUBLIC_KEY: Buffer.from(raw).toString('base64'),
      MONOVPS_CONNECTION_ID: connectionId,
      LEASE_ONLY: 'true',
      MAX_SERVERS: '1',
      MAX_LEASED: '10',
      REQUIRED_LABEL: 'managed-by=monovps',
      ...bindings,
    },
    outboundService: async (request) => {
      const url = new URL(request.url);
      if (allowed !== null && !allowed.has(url.origin))
        throw new assert.AssertionError({
          message: `the relay reached an origin the test did not expect: ${url.origin}${url.pathname}`,
        });
      origins.push(url.origin);
      calls.push(`${url.origin} ${request.method} ${url.pathname}${url.search}`);
      return provider(request, url);
    },
  });
  const control = (await worker.getDurableObjectNamespace('RELAY_STATE')).getByName('relay');
  t.after(async () => {
    await worker.dispose();
  });
  return {
    calls,
    origins,
    get control() {
      return control;
    },
    async send(method, path, data) {
      const body = data === undefined ? undefined : JSON.stringify(data);
      const info = await (
        await worker.dispatchFetch(
          new URL('/v1/info?nonce=' + crypto.randomUUID().replaceAll('-', ''), origin).href,
        )
      ).json();
      const nonce = crypto.randomUUID().replaceAll('-', '');
      const timestamp = String(Date.now());
      const url = new URL(path, origin);
      const encoder = new TextEncoder();
      const message = JSON.stringify([
        'monovps-relay-request-v1',
        method,
        url.pathname,
        url.search.slice(1),
        await sha256(encoder.encode(body ?? '')),
        timestamp,
        nonce,
        relayId,
        keyId,
        info.policyHash,
      ]);
      const signature = Buffer.from(
        await crypto.subtle.sign('Ed25519', key.privateKey, encoder.encode(message)),
      );
      const response = await worker.dispatchFetch(url.href, {
        method,
        ...(body === undefined ? {} : { body }),
        headers: {
          'x-monovps-key-id': keyId,
          'x-monovps-timestamp': timestamp,
          'x-monovps-nonce': nonce,
          'x-monovps-relay-id': relayId,
          'x-monovps-signature': signature.toString('base64'),
          'x-monovps-policy-hash': info.policyHash,
        },
      });
      const text = await response.text();
      return { status: response.status, data: text ? JSON.parse(text) : null };
    },
  };
}

export const sha256Hex = sha256;
