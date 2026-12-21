/**
 * Reading a provider answer into memory. A provider (or a pack pointing at one) can
 * stream without bound, so every text read is capped and refused instead of buffered.
 */
export const maxProviderBody = 8 * 1024 * 1024;

export class ProviderBodyTooLarge extends Error {
  constructor() {
    super('provider_body_too_large');
  }
}

export async function readCappedText(
  response: Response,
  limit: number = maxProviderBody,
): Promise<string> {
  if (!response.body) return '';
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > limit) throw new ProviderBodyTooLarge();
      chunks.push(value);
    }
  } finally {
    await reader.cancel().catch(() => undefined);
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(merged);
}
