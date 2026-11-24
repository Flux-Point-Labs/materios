// BLAKE2b (RFC 7693), unkeyed, with a caller-chosen digest length.
// node:crypto exposes only the 64-byte variant. The digest length is part of
// the parameter block mixed into the initial state, so a shorter BLAKE2b
// digest cannot be obtained by truncating a longer one.

// Each 64-bit word is held as its low and high 32-bit halves.
const IV = new Uint32Array([
  0xf3bcc908, 0x6a09e667, 0x84caa73b, 0xbb67ae85, 0xfe94f82b, 0x3c6ef372, 0x5f1d36f1, 0xa54ff53a,
  0xade682d1, 0x510e527f, 0x2b3e6c1f, 0x9b05688c, 0xfb41bd6b, 0x1f83d9ab, 0x137e2179, 0x5be0cd19,
]);

const SIGMA = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
  [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
  [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
  [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
  [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
  [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
  [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
  [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
  [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
  [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

const v = new Uint32Array(32);
const m = new Uint32Array(32);

// v[a] += v[b] + m[i], on word indices of halves (2 × word).
function addInto(a: number, b: number, i: number) {
  const low = v[a] + v[b] + m[i];
  v[a + 1] = v[a + 1] + v[b + 1] + m[i + 1] + Math.floor(low / 0x100000000);
  v[a] = low;
}

function addPlain(a: number, b: number) {
  const low = v[a] + v[b];
  v[a + 1] = v[a + 1] + v[b + 1] + (low > 0xffffffff ? 1 : 0);
  v[a] = low;
}

// The mixing function G with the rotations 32, 24, 16 and 63.
function mix(a: number, b: number, c: number, d: number, x: number, y: number) {
  addInto(a, b, x);
  let lo = v[d] ^ v[a];
  let hi = v[d + 1] ^ v[a + 1];
  v[d] = hi;
  v[d + 1] = lo;
  addPlain(c, d);
  lo = v[b] ^ v[c];
  hi = v[b + 1] ^ v[c + 1];
  v[b] = (lo >>> 24) | (hi << 8);
  v[b + 1] = (hi >>> 24) | (lo << 8);
  addInto(a, b, y);
  lo = v[d] ^ v[a];
  hi = v[d + 1] ^ v[a + 1];
  v[d] = (lo >>> 16) | (hi << 16);
  v[d + 1] = (hi >>> 16) | (lo << 16);
  addPlain(c, d);
  lo = v[b] ^ v[c];
  hi = v[b + 1] ^ v[c + 1];
  v[b] = (hi >>> 31) | (lo << 1);
  v[b + 1] = (lo >>> 31) | (hi << 1);
}

function compress(h: Uint32Array, block: Buffer, counter: number, last: boolean): void {
  for (let i = 0; i < 32; i++) m[i] = block.readUInt32LE(4 * i);
  v.set(h, 0);
  v.set(IV, 16);
  v[24] ^= counter >>> 0;
  v[25] ^= Math.floor(counter / 0x100000000);
  if (last) {
    v[28] = ~v[28];
    v[29] = ~v[29];
  }
  for (let round = 0; round < 12; round++) {
    const s = SIGMA[round % 10];
    mix(0, 8, 16, 24, 2 * s[0], 2 * s[1]);
    mix(2, 10, 18, 26, 2 * s[2], 2 * s[3]);
    mix(4, 12, 20, 28, 2 * s[4], 2 * s[5]);
    mix(6, 14, 22, 30, 2 * s[6], 2 * s[7]);
    mix(0, 10, 20, 30, 2 * s[8], 2 * s[9]);
    mix(2, 12, 22, 24, 2 * s[10], 2 * s[11]);
    mix(4, 14, 16, 26, 2 * s[12], 2 * s[13]);
    mix(6, 8, 18, 28, 2 * s[14], 2 * s[15]);
  }
  for (let i = 0; i < 16; i++) h[i] ^= v[i] ^ v[i + 16];
}

export function blake2b(data: Uint8Array, outLen: number): Buffer {
  if (!Number.isInteger(outLen) || outLen < 1 || outLen > 64) {
    throw new RangeError(`BLAKE2b digest length ${outLen} is outside 1..64`);
  }
  const input = Buffer.from(data);
  const h = Uint32Array.from(IV);
  h[0] ^= 0x01010000 ^ outLen;

  // Every block but the last is compressed as it is passed; the last block is
  // zero-padded and is the only one flagged final, even when the input is
  // empty or an exact multiple of the block size.
  const lastStart = input.length === 0 ? 0 : Math.floor((input.length - 1) / 128) * 128;
  for (let offset = 0; offset < lastStart; offset += 128) {
    compress(h, input.subarray(offset, offset + 128), offset + 128, false);
  }
  const last = Buffer.alloc(128);
  input.copy(last, 0, lastStart);
  compress(h, last, input.length, true);

  const out = Buffer.alloc(64);
  h.forEach((word, i) => out.writeUInt32LE(word, i * 4));
  return out.subarray(0, outLen);
}
