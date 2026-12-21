import { createRequire } from 'node:module';
import { source } from './synthetic-packs.mjs';

/**
 * Self-contained, fictional interpreter fixtures (`acme`, `globex`, `initech`). The
 * published relay repository ships no provider packs, and these data exercise the
 * pack-driven interpreter without naming a real provider, host or licence. The
 * control-plane test independently validates the real packs with the relay validator.
 */
const require = createRequire(import.meta.url);
const wrangler = require.resolve('wrangler');
const { build } = require(require.resolve('esbuild', { paths: [wrangler] }));
const {
  outputFiles: [bundle],
} = await build({
  stdin: {
    contents: `
      export { policyPackSchema, billableClosureGaps, normaliseDependencyKind } from '../src/packs/schema.ts';
      export { canonicalJson, encoder, sha256 } from '../src/protocol.ts';
      export { leaseMarkerValue } from '../src/lease.ts';
    `,
    resolveDir: new URL('.', import.meta.url).pathname,
  },
  bundle: true,
  format: 'esm',
  platform: 'node',
  write: false,
  logLevel: 'warning',
});
const {
  policyPackSchema,
  billableClosureGaps,
  normaliseDependencyKind,
  canonicalJson,
  encoder,
  sha256,
  leaseMarkerValue,
} = await import(
  `data:text/javascript;base64,${Buffer.from(bundle.contents).toString('base64')}`
);
export { billableClosureGaps, normaliseDependencyKind, canonicalJson };
export const relayPacks = Object.fromEntries(
  Object.entries(source).map(([provider, pack]) => [provider, policyPackSchema.parse(pack)]),
);
export { leaseMarkerValue };
export const relayPackHash = async (pack) =>
  sha256(encoder.encode(canonicalJson(pack)));
export function relayPackEnv(pack) {
  return {
    PROVIDER: pack.id,
    CLOUD_API_ORIGIN: pack.endpoint.origin,
    ...(pack.runtime.sentinelRequired ? { SENTINEL_ID: '' } : {}),
    RELAY_PACK: JSON.stringify(pack),
  };
}

export const packJson = (provider, mutate) => {
  const pack = structuredClone(relayPacks[provider]);
  mutate?.(pack);
  return JSON.stringify(pack);
};

/** The two env values the pack delivery route gives every customer. */
export function packBindings(provider) {
  const pack = relayPacks[provider];
  return {
    PROVIDER: provider,
    CLOUD_API_ORIGIN: pack.endpoint.origin,
    RELAY_PACK: JSON.stringify(pack),
  };
}
