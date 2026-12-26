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

/** The relay source this harness boots, unless a suite hands it a published release. */
const sourceRoots = new Map();

/**
 * Build one relay Worker from a source tree. The default is this repository's own
 * `oss/byok-relay`. A monorepo-only suite may pass another tree (a published release's),
 * so the bytes under test are that release's and not a re-rendering of today's source; a
 * tree without its own dependencies must be given them by the caller (a published relay
 * repository's own `pnpm install`), because this file never reaches out of the relay.
 */
async function buildRelay(resolveDir) {
  const cached = sourceRoots.get(resolveDir);
  if (cached) return cached;
  const built = await build({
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
          // The harness names ONE instant for the relay's own due sweep, without waiting for
          // a real alarm: a lease whose deadline is behind that instant is cleaned up here.
          async runDueAt(atMs) {
            const real = Date.now;
            Date.now = () => atMs;
            try {
              await this.alarm();
            } finally {
              Date.now = real;
            }
          }
          async fetch(request) {
            const url = new URL(request.url);
            if (url.pathname.endsWith('/leaseRow'))
              return Response.json(
                this.ctx.storage.sql
                  .exec('SELECT * FROM leases WHERE leaseId = ?', url.searchParams.get('leaseRow') ?? '')
                  .toArray()[0] ?? null,
              );
            if (url.pathname.endsWith('/runDue')) {
              await this.runDueAt(Number(request.headers.get('x-harness-at')));
              return Response.json({ ran: true });
            }
            if (url.pathname.endsWith('/exec')) {
              return Response.json(
                this.ctx.storage.sql
                  .exec(url.searchParams.get('sql') ?? '', ...JSON.parse(url.searchParams.get('bind') ?? '[]'))
                  .toArray(),
              );
            }
            return new Response(null, { status: 404 });
          }
        }
      `,
      resolveDir,
    },
    bundle: true,
    format: 'esm',
    write: false,
    external: ['cloudflare:workers'],
  });
  sourceRoots.set(resolveDir, built);
  return built;
}

const {
  outputFiles: [bundle],
} = await buildRelay(new URL('..', import.meta.url).pathname);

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
  { pack, origin, connectionId, bindings = {}, provider, expectOrigins, source },
) {
  // `source` boots a published relay release instead of this repository's source.
  const script = source === undefined ? bundle.text : (await buildRelay(source)).outputFiles[0].text;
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
    script,
    compatibilityDate: '2026-03-13',
    durableObjects: { RELAY_STATE: { className: 'RelayState', useSQLite: true } },
    // The harness's own read of one lease row, for reconciliation feeds, and the forwarded
    // calls, both served by the SAME object instance (`getByName('relay')`) the relay and the
    // harness address: the harness wraps the Worker so every release answers them, including
    // the ones whose tree predates the helper.
    serviceBindings: {
      RELAY_STATE_CONTROL: (request) =>
        worker
          .getDurableObjectNamespace('RELAY_STATE')
          .getByName('relay')
          .fetch(request),
    },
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
    /** The Worker itself, for a caller that signs its own requests (the control-plane transport). */
    fetch: (url, init) => worker.dispatchFetch(url, init),
    get control() {
      return control;
    },
    /**
     * One lease row of the relay's own ledger, read on this object instance. The harness
     * supplies the read, so it answers on every release it boots, including the published
     * ones whose source predates the helper.
     */
    async leaseRow(leaseId) {
      const response = await control.fetch(
        `https://relay-state/?leaseRow=${encodeURIComponent(leaseId)}`,
      );
      return response.json();
    },
    /**
     * The relay's own due sweep at ONE instant, as its alarm would run it when a deadline
     * passes: no control-plane call, no route of the relay's `/v1` surface.
     */
    async runDue(atMs) {
      await control.fetch('https://relay-state/?runDue', {
        headers: { 'x-harness-at': String(atMs) },
      });
    },
    /**
     * One statement on the relay's ledger: the caps and budgets a customer's relay holds
     * for itself, changed on the instance the relay reads.
     */
    async controlExec(sql, ...bindings) {
      const query = new URLSearchParams({ sql, bind: JSON.stringify(bindings) });
      return (await control.fetch(`https://relay-state/?exec&${query}`)).json();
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
