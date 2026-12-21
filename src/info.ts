import { version } from './protocol';
import type { Guardrails } from './protocol';

/**
 * The signed `/v1/info` body. New capabilities travel in response headers
 * (`config-hash`, `pack-hash`, `policy-hash-version`, `lease-max-ttl-seconds` and the
 * split caps) so a control plane that predates them keeps parsing this body with its
 * strict schema. The `guardrails` shape stays the 1.x shape on the wire; the relay's
 * richer caps are advertised in headers and folded back into the control plane's model.
 */
export type RelayInfoBody = {
  provider: string;
  packId: string;
  packVersion: string;
  guardrails: Guardrails;
  policyHash: string;
  relayId: string;
  publicKey: string;
  keyId: string;
  sentinelId?: string;
};

/**
 * The 1.x wire shape of `guardrails`. `maxServers` is the persistent cap, and the split
 * caps ride in headers; `recoveryPoints` is never advertised by 2.0.
 */
export function wireGuardrails(guardrails: Guardrails) {
  return {
    plans: guardrails.plans,
    regions: guardrails.regions,
    // The 1.x body has a 1-100 schema; the true cap (which may be 0) is in the signed header.
    maxServers: Math.max(1, guardrails.maxPersistent),
    requiredLabel: guardrails.requiredLabel,
    ...(guardrails.leaseOnly ? { leaseOnly: true } : {}),
  };
}

export function relayInfoBody(fields: Omit<RelayInfoBody, 'guardrails'> & { guardrails: Guardrails }): string {
  const { guardrails, ...rest } = fields;
  return JSON.stringify({ version, ...rest, guardrails: wireGuardrails(guardrails) });
}
