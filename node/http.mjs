import { createServer } from 'node:http';
import { Readable } from 'node:stream';
import { handleRelayRequest } from '../src/relay.ts';

const forwardedHeaders = new Set([
  'accept',
  'content-type',
]);

function relayHeaders(raw) {
  const headers = new Headers();
  for (const [name, value] of Object.entries(raw)) {
    if (value === undefined) continue;
    if (!name.startsWith('x-monovps-') && !forwardedHeaders.has(name)) continue;
    headers.set(name, Array.isArray(value) ? value.join(', ') : value);
  }
  return headers;
}

/**
 * The public origin a request was addressed to. `RELAY_PUBLIC_ORIGIN` is authoritative
 * (the relay must match the URL registered in Monovps); otherwise the direct Host and
 * the TLS terminator's `x-forwarded-proto` are used.
 */
export function requestOrigin(request, publicOrigin) {
  if (publicOrigin) return publicOrigin;
  const forwarded = String(request.headers['x-forwarded-proto'] ?? '')
    .split(',')[0]
    .trim()
    .toLowerCase();
  const protocol =
    forwarded === 'https' || forwarded === 'http'
      ? forwarded
      : request.socket.encrypted
        ? 'https'
        : 'http';
  const host = String(request.headers.host ?? '');
  if (!/^[A-Za-z0-9.\-:[\]]+$/.test(host)) throw new Error('Invalid Host header');
  return `${protocol}://${host}`;
}

function webRequest(request, origin) {
  const target = new URL(request.url ?? '/', 'http://relay.example.test');
  const url = new URL(origin);
  url.pathname = target.pathname;
  url.search = target.search;
  const init = { method: request.method, headers: relayHeaders(request.headers) };
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    init.body = Readable.toWeb(request);
    init.duplex = 'half';
  }
  return new Request(url, init);
}

async function send(res, response) {
  if (res.destroyed) {
    await response.body?.cancel();
    return;
  }
  res.writeHead(response.status, Object.fromEntries(response.headers));
  if (!response.body) {
    res.end();
    return;
  }
  Readable.fromWeb(response.body).on('error', () => res.destroy()).pipe(res);
}

/**
 * The longest a single signed request may take. A lease create is a synced mutation: the
 * relay answers it only after the provider has settled disk, cloud-config and boot, so the
 * request window has to cover the pack's own create budget rather than a fixed socket
 * deadline. A 60 s request timeout destroyed the connection mid-create (live 2026-12-20:
 * the server existed, but the caller saw only an aborted request), which is exactly the
 * uncertain outcome the lease ledger exists to avoid. The bound is read from the pack the
 * relay serves (`createFollowUp`, `lease.postCreate` waits) and never exceeds this ceiling;
 * a WebSocket upgrade and a reaped alarm are separate, bounded paths.
 */
export function relayRequestTimeoutMs(pack) {
  const ceiling = 3_600_000;
  const floor = 60_000;
  const followUp = pack?.lease?.createFollowUp;
  const steps = Array.isArray(pack?.lease?.postCreate) ? pack.lease.postCreate : [];
  const waits = steps.map((step) => Number(step?.waitFor?.timeoutSeconds ?? 0) * 1_000);
  // Each poll is one provider round trip; a 15 s allowance per poll covers a slow answer.
  const budget =
    Number(followUp?.maxPolls ?? 0) * (Number(followUp?.pollIntervalMs ?? 0) + 15_000) +
    waits.reduce((total, wait) => total + (Number.isFinite(wait) ? wait : 0), 0) +
    floor;
  return Math.max(floor, Math.min(ceiling, Math.ceil(budget)));
}

/**
 * The Node HTTP surface of the relay. Every request goes through the same signed
 * pipeline the Worker uses; `/healthz` is an unauthenticated liveness probe for the
 * container healthcheck and returns no relay state.
 */
export function createRelayServer({ core, env, publicOrigin, onError, requestTimeoutMs }) {
  const server = createServer(async (request, res) => {
    try {
      if (request.method === 'GET' && request.url === '/healthz') {
        let ok = false;
        try {
          ok = await core.healthCheck();
        } catch {
          ok = false;
        }
        res.writeHead(ok ? 200 : 503, {
          'content-type': 'application/json',
          'cache-control': 'no-store',
        });
        res.end(ok ? '{"status":"ok"}' : '{"status":"unavailable"}');
        return;
      }
      const origin = requestOrigin(request, publicOrigin);
      const response = await handleRelayRequest(core, webRequest(request, origin), env);
      await send(res, response);
    } catch (error) {
      onError?.(error);
      if (!res.headersSent)
        res.writeHead(500, {
          'content-type': 'application/json',
          'cache-control': 'no-store',
        });
      if (!res.writableEnded) res.end('{"error":"relay_internal"}');
    }
  });
  // A lease create is a synced mutation: the relay answers it only after the provider has
  // settled disk, cloud-config and boot, so the request window is the pack's own create
  // budget (`relayRequestTimeoutMs`), never a fixed socket deadline. The headers timer is
  // left at its original 15 s: it is measured across the request body and response start,
  // and a slow handler has never tripped it in tests (a slow request's abort came from the
  // client, 2026-12-20).
  const requestWindow = requestTimeoutMs ?? Math.min(relayRequestTimeoutMs(core?.installedPack?.() ?? null), 3_600_000);
  server.requestTimeout = requestWindow;
  server.headersTimeout = 15_000;
  server.keepAliveTimeout = 5_000;
  return server;
}
