import type { PolicyPack } from './packs/schema';
import { pointer } from './pointer';

/**
 * The refusal classes the ledger keeps and the teardown names, read out of the pack's own
 * declarative error table. They live here, apart from the create path and the teardown
 * interpreter, so both import one definition and neither has to import the other.
 */

/**
 * The definitive create refusals a pack may classify. Each one proves the provider
 * created nothing, so the control plane may try its next approved placement.
 */
const classifiedRefusals = ['provider_capacity', 'provider_quota'] as const;
export type ClassifiedRefusal = (typeof classifiedRefusals)[number];

export function isClassifiedRefusal(value: string | null): value is ClassifiedRefusal {
  return value !== null && (classifiedRefusals as readonly string[]).includes(value);
}

/**
 * Match a definitive synchronous create refusal against the pack's declarative mapping: the
 * answer's own status and the machine code its rows read from the provider's documented
 * error body.
 */
export function classifiedCreateFailure(
  pack: PolicyPack,
  status: number,
  body: unknown,
): ClassifiedRefusal | null {
  for (const row of pack.rules.createErrors ?? []) {
    if (row.status !== status) continue;
    const code = pointer(body, row.codePath);
    if (typeof code !== 'string') continue;
    if (row.values.includes(code)) return row.as;
  }
  return null;
}
