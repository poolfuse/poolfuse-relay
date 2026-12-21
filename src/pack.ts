import { policyPackSchema, type PolicyPack } from './packs/schema';
import {
  bytes,
  canonicalJson,
  encoder,
  providerSlug,
  sha256,
  type RelayPackEnv,
} from './protocol';
import { sentinelId } from './policy';
import type { RelayStorage } from './storage';

/** A pack that parsed and passed the provider, origin and sentinel checks. */
export type LoadedPack = { pack: PolicyPack; hash: string };

/**
 * A missing or invalid pack is not fatal: the reaper keeps running on the packs it
 * stored for existing leases, while signed requests and `/v1/info` answer
 * `503 relay_pack_invalid` until the customer deploys a valid one.
 */
export class RelayPackError extends Error {
  readonly code = 'relay_pack_invalid';
  constructor(
    readonly reason:
      | 'missing'
      | 'parse'
      | 'provider'
      | 'origin'
      | 'sentinel'
      | 'origin_required',
  ) {
    super('The relay pack is missing or invalid');
  }
}

export function parseRelayPack(raw: unknown): PolicyPack {
  if (typeof raw === 'string') {
    let decoded: unknown;
    try {
      decoded = JSON.parse(raw);
    } catch {
      throw new RelayPackError('parse');
    }
    raw = decoded;
  }
  try {
    return policyPackSchema.parse(raw);
  } catch {
    throw new RelayPackError('parse');
  }
}

/**
 * The boot contract from the spec: the pack names this relay's provider, targets the
 * exact `CLOUD_API_ORIGIN`, and carries the sentinel when it declares one. Only a pack
 * that passes all three can authorize provider I/O.
 */
export async function loadRelayPack(env: RelayPackEnv): Promise<LoadedPack> {
  if (!providerSlug.test(env.PROVIDER)) throw new RelayPackError('provider');
  if (!env.CLOUD_API_ORIGIN) throw new RelayPackError('origin_required');
  if (!env.RELAY_PACK) throw new RelayPackError('missing');
  const pack = parseRelayPack(await decodeRelayPack(env.RELAY_PACK));
  if (pack.id !== env.PROVIDER) throw new RelayPackError('provider');
  if (pack.endpoint.origin !== env.CLOUD_API_ORIGIN) throw new RelayPackError('origin');
  if (pack.runtime.sentinelRequired && !/^[1-9][0-9]{0,15}$/.test(sentinelId(env)))
    throw new RelayPackError('sentinel');
  return {
    pack,
    hash: await sha256(encoder.encode(canonicalJson(pack))),
  };
}

/**
 * Worker variables are limited to 5 KB. `gz1:` is base64 of gzip(canonical JSON);
 * plain JSON stays valid for Docker, the executable and RELAY_PACK_FILE.
 */
const MAX_DECODED_PACK_BYTES = 256 * 1024;

export async function decodeRelayPack(value: string): Promise<unknown> {
  if (!value.startsWith('gz1:')) return value;
  try {
    const compressed = bytes(value.slice(4));
    const stream = new Blob([compressed]).stream().pipeThrough(new DecompressionStream('gzip'));
    const reader = stream.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const { done, value: chunk } = await reader.read();
      if (done) break;
      total += chunk.byteLength;
      // A 5 KB variable can expand without bound; refuse before buffering it.
      if (total > MAX_DECODED_PACK_BYTES) {
        await reader.cancel();
        throw new RelayPackError('parse');
      }
      chunks.push(chunk);
    }
    const decoded = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      decoded.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return JSON.parse(new TextDecoder().decode(decoded));
  } catch (error) {
    if (error instanceof RelayPackError) throw error;
    throw new RelayPackError('parse');
  }
}

export async function packHash(pack: PolicyPack): Promise<string> {
  return sha256(encoder.encode(canonicalJson(pack)));
}

/**
 * Durable pack storage. A pack is content-addressed, so installing the same payload at
 * every boot is idempotent. Nothing here deletes a pack a lease or receipt references.
 */
export class PackStore {
  constructor(private readonly storage: RelayStorage) {
    this.sql.exec(
      `CREATE TABLE IF NOT EXISTS relay_packs (
        hash TEXT PRIMARY KEY, payload TEXT NOT NULL, installedAt INTEGER NOT NULL
      )`,
    );
    this.sql.exec(
      `CREATE TABLE IF NOT EXISTS lease_packs (
        leaseId TEXT PRIMARY KEY, packHash TEXT NOT NULL
      )`,
    );
  }

  private get sql() {
    return this.storage.sql;
  }

  install(loaded: LoadedPack, now = Date.now()) {
    this.sql.exec(
      'INSERT OR IGNORE INTO relay_packs (hash, payload, installedAt) VALUES (?, ?, ?)',
      loaded.hash,
      JSON.stringify(loaded.pack),
      now,
    );
  }

  stored(hash: string): PolicyPack | null {
    const row = this.sql
      .exec<{ payload: string }>('SELECT payload FROM relay_packs WHERE hash = ?', hash)
      .toArray()[0];
    if (!row) return null;
    try {
      return policyPackSchema.parse(JSON.parse(row.payload));
    } catch {
      return null;
    }
  }

  bind(leaseId: string, hash: string) {
    this.sql.exec(
      'INSERT OR IGNORE INTO lease_packs (leaseId, packHash) VALUES (?, ?)',
      leaseId,
      hash,
    );
  }

  move(leaseId: string, hash: string) {
    this.sql.exec(
      `INSERT INTO lease_packs (leaseId, packHash) VALUES (?, ?)
       ON CONFLICT(leaseId) DO UPDATE SET packHash = excluded.packHash`,
      leaseId,
      hash,
    );
  }

  hashFor(leaseId: string): string | null {
    return (
      this.sql
        .exec<{ packHash: string }>('SELECT packHash FROM lease_packs WHERE leaseId = ?', leaseId)
        .toArray()[0]?.packHash ?? null
    );
  }
}
