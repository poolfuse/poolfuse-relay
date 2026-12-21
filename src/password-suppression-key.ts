export const passwordSuppressionKeyName = 'monovps-no-password';

// Generated once with a non-extractable Ed25519 private key. Only the public half was exported.
export const passwordSuppressionPublicKey =
  'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMchWh5gw5sp4BiWyTlPql8o2tHf1o7A0uOCJL0d6gGL';

export function isPasswordSuppressionPublicKey(
  value: string,
  expected = passwordSuppressionPublicKey,
): boolean {
  return value.trim().split(/\s+/, 2).join(' ') === expected;
}
