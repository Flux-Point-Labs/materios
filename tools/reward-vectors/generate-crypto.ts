// The generator's curve arithmetic and signature schemes: Edwards25519 for
// Ed25519 and Ristretto255, sr25519 (Schnorrkel signatures over a Merlin
// transcript on Keccak-f[1600]), and secp256k1 ECDSA with public-key
// recovery. Everything is bigint arithmetic, so the generator can sign with
// chosen scalars and decide validity itself. The checker does not import it.

import { createHash } from "node:crypto";

export const FP = (1n << 255n) - 19n;
export const ORDER = (1n << 252n) + 27742317777372353535851937790883648493n;
export type Point = { x: bigint; y: bigint; z: bigint; t: bigint };

// Reduction modulo m; modulo the field prime it folds 2^255 into 19.
const LOW_255 = (1n << 255n) - 1n;
export function mod(value: bigint, m = FP): bigint {
  if (m !== FP) return ((value % m) + m) % m;
  let v = value < 0n ? (value % FP) + FP : value;
  while (v > LOW_255) v = (v & LOW_255) + 19n * (v >> 255n);
  return v >= FP ? v - FP : v;
}
export function power(base: bigint, exponent: bigint, m = FP): bigint {
  let [result, square] = [1n, mod(base, m)];
  for (let e = exponent; e > 0n; e >>= 1n) {
    if (e & 1n) result = mod(result * square, m);
    square = mod(square * square, m);
  }
  return result;
}
export const inverse = (value: bigint, m = FP) => power(value, m - 2n, m);
export const CURVE_D = mod(-121665n * inverse(121666n));
export const SQRT_MINUS_ONE = power(2n, (FP - 1n) / 4n);
export const affine = (x: bigint, y: bigint): Point => ({ x, y, z: 1n, t: mod(x * y) });
export const IDENTITY = affine(0n, 1n);

// The unified addition for a = -1, which is complete on this curve.
export function addPoints(p: Point, q: Point): Point {
  const a = mod((p.y - p.x) * (q.y - q.x));
  const b = mod((p.y + p.x) * (q.y + q.x));
  const c = mod(2n * CURVE_D * p.t * q.t);
  const d = mod(2n * p.z * q.z);
  const [e, f, g, h] = [b - a, d - c, d + c, b + a];
  return { x: mod(e * f), y: mod(g * h), z: mod(f * g), t: mod(e * h) };
}
export const negate = (p: Point): Point => ({ x: mod(-p.x), y: p.y, z: p.z, t: mod(-p.t) });
export function multiply(scalar: bigint, point: Point): Point {
  let [result, doubling] = [IDENTITY, point];
  for (let k = scalar; k > 0n; k >>= 1n) {
    if (k & 1n) result = addPoints(result, doubling);
    doubling = addPoints(doubling, doubling);
  }
  return result;
}
export const samePoint = (p: Point, q: Point) => mod(p.x * q.z - q.x * p.z) === 0n && mod(p.y * q.z - q.y * p.z) === 0n;

export function xOf(y: bigint, odd: boolean): bigint | null {
  const square = mod((y * y - 1n) * inverse(CURVE_D * y * y + 1n));
  let x = power(square, (FP + 3n) / 8n);
  if (mod(x * x) !== square) x = mod(x * SQRT_MINUS_ONE);
  if (mod(x * x) !== square) return null;
  return (x & 1n) === (odd ? 1n : 0n) ? x : mod(-x);
}

export const littleEndian = (bytes: Uint8Array) => BigInt(`0x${Buffer.from(bytes).reverse().toString("hex") || "0"}`);
export const scalarBytes = (value: bigint) => Buffer.from(value.toString(16).padStart(64, "0"), "hex").reverse();
export function encodePoint(p: Point): Buffer {
  const scale = inverse(p.z);
  return scalarBytes(mod(p.y * scale) | ((mod(p.x * scale) & 1n) << 255n));
}

// The point an encoding names when every encoding is taken (ZIP-215), and
// whether RFC 8032 takes it: y below the field prime, and no sign on x = 0.
export function decodePoint(bytes: Buffer): { point: Point; canonical: boolean } | null {
  const value = littleEndian(bytes);
  const odd = value >> 255n === 1n;
  const y = value & ((1n << 255n) - 1n);
  const x = xOf(mod(y), odd);
  if (x === null) return null;
  return { point: affine(x, mod(y)), canonical: y < FP && !(x === 0n && odd) };
}

export const BASE = affine(xOf(mod(4n * inverse(5n)), false)!, mod(4n * inverse(5n)));

// [k]B from a table of [d·16^w]B, for the many signatures of the period fixture.
const BASE_TABLE: Point[][] = (() => {
  const table: Point[][] = [];
  let unit = BASE;
  for (let window = 0; window < 64; window += 1) {
    const row = [IDENTITY];
    for (let digit = 1; digit < 16; digit += 1) row.push(addPoints(row[digit - 1], unit));
    table.push(row);
    unit = addPoints(row[15], unit);
  }
  return table;
})();
export function multiplyBase(scalar: bigint): Point {
  let result = IDENTITY;
  for (let window = 0; window < 64; window += 1) {
    const digit = Number((scalar >> BigInt(4 * window)) & 15n);
    if (digit !== 0) result = addPoints(result, BASE_TABLE[window][digit]);
  }
  return result;
}

// Ristretto255 as RFC 9496 section 4 defines it.
const isNegative = (value: bigint) => (mod(value) & 1n) === 1n;
const absolute = (value: bigint) => (isNegative(value) ? mod(-value) : mod(value));
function sqrtRatioM1(u: bigint, v: bigint): { square: boolean; root: bigint } {
  const v3 = mod(v * v * v);
  const v7 = mod(v3 * v3 * v);
  let root = mod(mod(u * v3) * power(mod(u * v7), (FP - 5n) / 8n));
  const check = mod(v * root * root);
  const correct = check === mod(u);
  const flipped = check === mod(-u);
  const flippedTimesI = check === mod(-u * SQRT_MINUS_ONE);
  if (flipped || flippedTimesI) root = mod(root * SQRT_MINUS_ONE);
  return { square: correct || flipped, root: absolute(root) };
}
const INVSQRT_A_MINUS_D = sqrtRatioM1(1n, mod(-1n - CURVE_D)).root;

export function ristrettoDecode(bytes: Buffer): Point | null {
  if (bytes.length !== 32) return null;
  const s = littleEndian(bytes);
  if (s >= FP || (s & 1n) === 1n) return null;
  const ss = mod(s * s);
  const u1 = mod(1n - ss);
  const u2 = mod(1n + ss);
  const u2Squared = mod(u2 * u2);
  const v = mod(-(CURVE_D * mod(u1 * u1)) - u2Squared);
  const { square, root } = sqrtRatioM1(1n, mod(v * u2Squared));
  const denX = mod(root * u2);
  const denY = mod(root * denX * v);
  const x = absolute(2n * s * denX);
  const y = mod(u1 * denY);
  const t = mod(x * y);
  if (!square || isNegative(t) || y === 0n) return null;
  return { x, y, z: 1n, t };
}

export function ristrettoEncode(p: Point): Buffer {
  const u1 = mod((p.z + p.y) * (p.z - p.y));
  const u2 = mod(p.x * p.y);
  const { root } = sqrtRatioM1(1n, mod(u1 * u2 * u2));
  const den1 = mod(root * u1);
  const den2 = mod(root * u2);
  const zInverse = mod(den1 * den2 * p.t);
  const rotate = isNegative(mod(p.t * zInverse));
  const x = rotate ? mod(p.y * SQRT_MINUS_ONE) : p.x;
  let y = rotate ? mod(p.x * SQRT_MINUS_ONE) : p.y;
  const denInverse = rotate ? mod(den1 * INVSQRT_A_MINUS_D) : den2;
  if (isNegative(mod(x * zInverse))) y = mod(-y);
  return scalarBytes(absolute(denInverse * (p.z - y)));
}

// Keccak-f[1600] on 25 lanes held as low and high 32-bit halves.
const ROTATIONS = [0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14];
const ROUND_CONSTANTS: [number, number][] = (() => {
  let lfsr = 1;
  const nextBit = () => {
    const bit = lfsr & 1;
    lfsr = lfsr & 0x80 ? ((lfsr << 1) ^ 0x71) & 0xff : (lfsr << 1) & 0xff;
    return bit;
  };
  return Array.from({ length: 24 }, () => {
    let constant = 0n;
    for (let j = 0; j < 7; j += 1) if (nextBit()) constant |= 1n << BigInt(2 ** j - 1);
    return [Number(constant & 0xffffffffn), Number(constant >> 32n)];
  });
})();

function rotate64(lo: number, hi: number, n: number): [number, number] {
  if (n === 0) return [lo, hi];
  if (n >= 32) [lo, hi, n] = [hi, lo, n - 32];
  if (n === 0) return [lo >>> 0, hi >>> 0];
  return [((lo << n) | (hi >>> (32 - n))) >>> 0, ((hi << n) | (lo >>> (32 - n))) >>> 0];
}

export function keccakF1600(state: Uint8Array): void {
  const view = new DataView(state.buffer, state.byteOffset, 200);
  const lo = new Uint32Array(25);
  const hi = new Uint32Array(25);
  for (let i = 0; i < 25; i += 1) {
    lo[i] = view.getUint32(8 * i, true);
    hi[i] = view.getUint32(8 * i + 4, true);
  }
  const bLo = new Uint32Array(25);
  const bHi = new Uint32Array(25);
  for (const [rcLo, rcHi] of ROUND_CONSTANTS) {
    const cLo = [0, 1, 2, 3, 4].map((x) => lo[x] ^ lo[x + 5] ^ lo[x + 10] ^ lo[x + 15] ^ lo[x + 20]);
    const cHi = [0, 1, 2, 3, 4].map((x) => hi[x] ^ hi[x + 5] ^ hi[x + 10] ^ hi[x + 15] ^ hi[x + 20]);
    for (let x = 0; x < 5; x += 1) {
      const [rLo, rHi] = rotate64(cLo[(x + 1) % 5], cHi[(x + 1) % 5], 1);
      const dLo = cLo[(x + 4) % 5] ^ rLo;
      const dHi = cHi[(x + 4) % 5] ^ rHi;
      for (let y = 0; y < 25; y += 5) {
        lo[x + y] ^= dLo;
        hi[x + y] ^= dHi;
      }
    }
    for (let x = 0; x < 5; x += 1) {
      for (let y = 0; y < 5; y += 1) {
        const [rLo, rHi] = rotate64(lo[x + 5 * y], hi[x + 5 * y], ROTATIONS[x + 5 * y]);
        const target = y + 5 * ((2 * x + 3 * y) % 5);
        bLo[target] = rLo;
        bHi[target] = rHi;
      }
    }
    for (let y = 0; y < 25; y += 5) {
      for (let x = 0; x < 5; x += 1) {
        lo[x + y] = bLo[x + y] ^ (~bLo[((x + 1) % 5) + y] & bLo[((x + 2) % 5) + y]);
        hi[x + y] = bHi[x + y] ^ (~bHi[((x + 1) % 5) + y] & bHi[((x + 2) % 5) + y]);
      }
    }
    lo[0] ^= rcLo;
    hi[0] ^= rcHi;
  }
  for (let i = 0; i < 25; i += 1) {
    view.setUint32(8 * i, lo[i], true);
    view.setUint32(8 * i + 4, hi[i], true);
  }
}

// STROBE-128 as Merlin 3.0 uses it: meta-AD, AD and PRF only.
const STROBE_R = 166;
const [FLAG_I, FLAG_A, FLAG_C, FLAG_M] = [1, 2, 4, 16];

class Strobe {
  state = new Uint8Array(200);
  position = 0;
  begin = 0;

  constructor(label: Buffer) {
    this.state.set([1, STROBE_R + 2, 1, 0, 1, 96]);
    this.state.set(Buffer.from("STROBEv1.0.2"), 6);
    keccakF1600(this.state);
    this.metaAd(label, false);
  }

  copy(): Strobe {
    const twin = Object.create(Strobe.prototype) as Strobe;
    twin.state = Uint8Array.from(this.state);
    twin.position = this.position;
    twin.begin = this.begin;
    return twin;
  }

  private permute() {
    this.state[this.position] ^= this.begin;
    this.state[this.position + 1] ^= 0x04;
    this.state[STROBE_R + 1] ^= 0x80;
    keccakF1600(this.state);
    this.position = 0;
    this.begin = 0;
  }

  private absorb(data: Uint8Array) {
    for (const byte of data) {
      this.state[this.position] ^= byte;
      this.position += 1;
      if (this.position === STROBE_R) this.permute();
    }
  }

  private operation(flags: number, more: boolean) {
    if (more) return;
    const previous = this.begin;
    this.begin = this.position + 1;
    this.absorb(Uint8Array.from([previous, flags]));
    if (flags & FLAG_C && this.position !== 0) this.permute();
  }

  metaAd(data: Uint8Array, more: boolean) {
    this.operation(FLAG_M | FLAG_A, more);
    this.absorb(data);
  }

  ad(data: Uint8Array, more: boolean) {
    this.operation(FLAG_A, more);
    this.absorb(data);
  }

  prf(length: number): Buffer {
    this.operation(FLAG_I | FLAG_A | FLAG_C, false);
    const out = Buffer.alloc(length);
    for (let i = 0; i < length; i += 1) {
      out[i] = this.state[this.position];
      this.state[this.position] = 0;
      this.position += 1;
      if (this.position === STROBE_R) this.permute();
    }
    return out;
  }
}

const u32le = (value: number) => {
  const out = Buffer.alloc(4);
  out.writeUInt32LE(value);
  return out;
};

class Transcript {
  strobe: Strobe;

  constructor(label: string, from?: Strobe) {
    this.strobe = from ?? new Strobe(Buffer.from("Merlin v1.0"));
    if (from === undefined) this.append("dom-sep", Buffer.from(label));
  }

  append(label: string, message: Uint8Array) {
    this.strobe.metaAd(Buffer.from(label), false);
    this.strobe.metaAd(u32le(message.length), true);
    this.strobe.ad(message, false);
  }

  challenge(label: string, length: number): Buffer {
    this.strobe.metaAd(Buffer.from(label), false);
    this.strobe.metaAd(u32le(length), true);
    return this.strobe.prf(length);
  }
}

// schnorrkel's `signing_context(b"substrate").bytes(message)`, which sp_core's
// sr25519 verification uses (SIGNING_CTX).
const SUBSTRATE_CONTEXT = (() => {
  const t = new Transcript("SigningContext");
  t.append("", Buffer.from("substrate"));
  return t.strobe;
})();

function challengeScalar(message: Uint8Array, publicKey: Buffer, r: Buffer): bigint {
  const t = new Transcript("", SUBSTRATE_CONTEXT.copy());
  t.append("sign-bytes", message);
  t.append("proto-name", Buffer.from("Schnorr-sig"));
  t.append("sign:pk", publicKey);
  t.append("sign:R", r);
  return littleEndian(t.challenge("sign:c", 64)) % ORDER;
}

export const sr25519Public = (secret: bigint) => ristrettoEncode(multiplyBase(secret));

export function sr25519Sign(secret: bigint, publicKey: Buffer, message: Uint8Array, nonce: bigint): Buffer {
  const r = ristrettoEncode(multiplyBase(nonce));
  const s = mod(challengeScalar(message, publicKey, r) * secret + nonce, ORDER);
  const signature = Buffer.concat([r, scalarBytes(s)]);
  signature[63] |= 0x80;
  return signature;
}

export type Verdict = { valid: true } | { valid: false; refused_by: string };

// sp_core::sr25519::Pair::verify: Signature::from_bytes (the marker bit of
// byte 63, then a canonical s), PublicKey::from_bytes (a canonical Ristretto
// encoding), then [s]B - [k]A compressed equals R as bytes.
export function sr25519Verdict(publicKey: Buffer, message: Uint8Array, signature: Buffer): Verdict {
  const refused = (step: string): Verdict => ({ valid: false, refused_by: step });
  if (signature.length !== 64) return refused("signature-length");
  if ((signature[63] & 0x80) === 0) return refused("not-marked");
  const upper = Buffer.from(signature.subarray(32));
  upper[31] &= 0x7f;
  const s = littleEndian(upper);
  if (s >= ORDER) return refused("s-range");
  const key = ristrettoDecode(publicKey);
  if (key === null) return refused("key-encoding");
  const r = signature.subarray(0, 32);
  const k = challengeScalar(message, publicKey, Buffer.from(r));
  const point = addPoints(multiplyBase(s), negate(multiply(k, key)));
  return ristrettoEncode(point).equals(r) ? { valid: true } : refused("equation");
}

// secp256k1 in affine coordinates; null is the point at infinity.
export const sha512 = (...parts: Buffer[]) => createHash("sha512").update(Buffer.concat(parts)).digest();
export const challenge = (r: Buffer, vkey: Buffer, message: Buffer) => littleEndian(sha512(r, vkey, message)) % ORDER;

export type Signed = { vkey: string; message: string; signature: string };

// HSH-4: strict Ed25519, the first failing step; and whether ZIP-215's cofactored equation accepts.
export function ed25519Verdicts(s: Signed) {
  const [vkey, message, signature] = [s.vkey, s.message, s.signature].map((h) => Buffer.from(h, "hex"));
  const scalar = littleEndian(signature.subarray(32));
  const key = decodePoint(vkey);
  const r = decodePoint(signature.subarray(0, 32));
  const smallOrder = (p: Point) => samePoint(multiply(8n, p), IDENTITY);
  const difference = key === null || r === null ? null : addPoints(
    multiply(scalar, BASE),
    negate(addPoints(r.point, multiply(challenge(signature.subarray(0, 32), vkey, message), key.point))),
  );
  const refusedBy =
    scalar >= ORDER ? "s-range"
    : key !== null && !key.canonical ? "key-encoding"
    : key !== null && smallOrder(key.point) ? "key-order"
    : r !== null && !r.canonical ? "r-encoding"
    : r !== null && smallOrder(r.point) ? "r-order"
    : difference === null || !samePoint(difference, IDENTITY) ? "equation"
    : null;
  return {
    strict: refusedBy === null ? { valid: true } : { valid: false, refused_by: refusedBy },
    zip215: scalar < ORDER && difference !== null && smallOrder(difference),
  };
}

export const SECP_P = (1n << 256n) - (1n << 32n) - 977n;
export const SECP_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
type Affine = { x: bigint; y: bigint } | null;
const SECP_G: Affine = {
  x: 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
  y: 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n,
};

// The inverse modulo m by the extended Euclidean algorithm.
function invert(value: bigint, m: bigint): bigint {
  let [a, b, x, y] = [mod(value, m), m, 1n, 0n];
  while (b !== 0n) {
    const q = a / b;
    [a, b, x, y] = [b, a - q * b, y, x - q * y];
  }
  return mod(x, m);
}

function secpAdd(p: Affine, q: Affine): Affine {
  if (p === null) return q;
  if (q === null) return p;
  let slope: bigint;
  if (p.x === q.x) {
    if (mod(p.y + q.y, SECP_P) === 0n) return null;
    slope = mod(3n * p.x * p.x * invert(2n * p.y, SECP_P), SECP_P);
  } else {
    slope = mod((q.y - p.y) * invert(mod(q.x - p.x, SECP_P), SECP_P), SECP_P);
  }
  const x = mod(slope * slope - p.x - q.x, SECP_P);
  return { x, y: mod(slope * (p.x - x) - p.y, SECP_P) };
}

function secpMultiply(scalar: bigint, point: Affine): Affine {
  let [result, doubling]: [Affine, Affine] = [null, point];
  for (let k = scalar; k > 0n; k >>= 1n) {
    if (k & 1n) result = secpAdd(result, doubling);
    doubling = secpAdd(doubling, doubling);
  }
  return result;
}

export function secpLift(x: bigint, odd: boolean): Affine {
  if (x >= SECP_P) return null;
  const square = mod(x * x * x + 7n, SECP_P);
  const y = power(square, (SECP_P + 1n) / 4n, SECP_P);
  if (mod(y * y, SECP_P) !== square) return null;
  return { x, y: (y & 1n) === (odd ? 1n : 0n) ? y : SECP_P - y };
}

export const secpCompress = (p: Affine): Buffer =>
  p === null ? Buffer.alloc(33) : Buffer.from(((p.y & 1n) === 1n ? "03" : "02") + p.x.toString(16).padStart(64, "0"), "hex");

export const secpPublic = (secret: bigint) => secpCompress(secpMultiply(secret, SECP_G));
const bigEndian = (bytes: Uint8Array) => BigInt(`0x${Buffer.from(bytes).toString("hex") || "0"}`);
const be32 = (value: bigint) => Buffer.from(value.toString(16).padStart(64, "0"), "hex");

// An ECDSA signature r ‖ s over a 32-byte prehash, made with nonce k.
export function secpSign(secret: bigint, prehash: Buffer, nonce: bigint): Buffer {
  const r = mod(secpMultiply(nonce, SECP_G)!.x, SECP_N);
  const s = mod(invert(nonce, SECP_N) * (bigEndian(prehash) + r * secret), SECP_N);
  return Buffer.concat([be32(r), be32(s)]);
}

// The recovery id (0 or 1) that recovers `publicKey`, or null.
export function secpRecoveryId(publicKey: Buffer, prehash: Buffer, signature: Buffer): 0 | 1 | null {
  const r = bigEndian(signature.subarray(0, 32));
  const s = bigEndian(signature.subarray(32));
  const e = mod(bigEndian(prehash), SECP_N);
  for (const id of [0, 1] as const) {
    const point = secpLift(r, id === 1);
    if (point === null) continue;
    const recovered = secpMultiply(invert(r, SECP_N), secpAdd(secpMultiply(s, point), secpMultiply(mod(-e, SECP_N), SECP_G)));
    if (recovered !== null && secpCompress(recovered).equals(publicKey)) return id;
  }
  return null;
}

// What the runtime decides (sp_runtime's Verify for ecdsa::Signature through
// sp_io secp256k1_ecdsa_recover_compressed): the signature with v = 27 and
// v = 28, that is recovery ids 0 and 1, and valid if either recovers the key.
export function secpVerdict(publicKey: Buffer, prehash: Buffer, signature: Buffer): Verdict {
  const refused = (step: string): Verdict => ({ valid: false, refused_by: step });
  if (publicKey.length !== 33) return refused("key-length");
  if (signature.length !== 64) return refused("signature-length");
  const r = bigEndian(signature.subarray(0, 32));
  const s = bigEndian(signature.subarray(32));
  if (r === 0n || r >= SECP_N) return refused("r-range");
  if (s === 0n || s >= SECP_N) return refused("s-range");
  if (secpLift(r, false) === null) return refused("no-point");
  return secpRecoveryId(publicKey, prehash, signature) === null ? refused("other-key") : { valid: true };
}
