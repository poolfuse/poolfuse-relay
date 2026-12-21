/**
 * MD5 (RFC 1321) in plain JavaScript.
 *
 * WebCrypto has no MD5, and one signing scheme in this family (TKAuth) puts
 * `Content-MD5` inside its canonical string. This is used only to compute that header,
 * never as a security primitive: the signature itself is an HMAC. Tested against the
 * RFC 1321 vectors in `test/auth.test.mjs`.
 */

const shifts = [
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14,
  20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6,
  10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];
const table = Array.from({ length: 64 }, (_unused, index) =>
  Math.floor(Math.abs(Math.sin(index + 1)) * 0x100000000) >>> 0,
);

function word(bytes: Uint8Array, offset: number) {
  return (
    bytes[offset]! |
    (bytes[offset + 1]! << 8) |
    (bytes[offset + 2]! << 16) |
    (bytes[offset + 3]! << 24)
  ) >>> 0;
}

export function md5Hex(input: Uint8Array): string {
  const length = input.length;
  const padded = new Uint8Array((((length + 8) >> 6) + 1) * 64);
  padded.set(input);
  padded[length] = 0x80;
  const view = new DataView(padded.buffer);
  view.setUint32(padded.length - 8, (length * 8) >>> 0, true);
  view.setUint32(padded.length - 4, Math.floor(length / 0x20000000), true);
  let a0 = 0x67452301;
  let b0 = 0xefcdab89;
  let c0 = 0x98badcfe;
  let d0 = 0x10325476;
  for (let block = 0; block < padded.length; block += 64) {
    let a = a0;
    let b = b0;
    let c = c0;
    let d = d0;
    for (let index = 0; index < 64; index += 1) {
      let f: number;
      let slot: number;
      if (index < 16) {
        f = (b & c) | (~b & d);
        slot = index;
      } else if (index < 32) {
        f = (d & b) | (~d & c);
        slot = (5 * index + 1) % 16;
      } else if (index < 48) {
        f = b ^ c ^ d;
        slot = (3 * index + 5) % 16;
      } else {
        f = c ^ (b | ~d);
        slot = (7 * index) % 16;
      }
      const sum = (a + f + table[index]! + word(padded, block + slot * 4)) >>> 0;
      const rotated = ((sum << shifts[index]!) | (sum >>> (32 - shifts[index]!))) >>> 0;
      a = d;
      d = c;
      c = b;
      b = (b + rotated) >>> 0;
    }
    a0 = (a0 + a) >>> 0;
    b0 = (b0 + b) >>> 0;
    c0 = (c0 + c) >>> 0;
    d0 = (d0 + d) >>> 0;
  }
  const digest = new Uint8Array(16);
  const output = new DataView(digest.buffer);
  output.setUint32(0, a0, true);
  output.setUint32(4, b0, true);
  output.setUint32(8, c0, true);
  output.setUint32(12, d0, true);
  return Array.from(digest, (byte) => byte.toString(16).padStart(2, '0')).join('');
}
