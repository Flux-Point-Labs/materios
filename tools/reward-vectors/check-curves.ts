// The checker's own secp256k1 and sr25519. It shares nothing with the
// generator: secp256k1 is checked by the verification equation in Jacobian
// coordinates where the generator recovers keys in affine ones, and sr25519
// runs on projective Edwards coordinates, a Keccak on 64-bit lanes and
// windowed tables, where the generator uses extended coordinates.

import { createPublicKey, verify } from "node:crypto";
import { blake2b } from "./blake2b.ts";
import { bytes } from "./check-encoding.ts";

export type Verdict = { valid: true } | { valid: false; refused_by: string };
const refused = (step: string): Verdict => ({ valid: false, refused_by: step });
const fromHex = (hex: string) => (hex.length === 0 ? 0n : BigInt(`0x${hex}`));
const fromLeHex = (hex: string) => fromHex((hex.match(/../g) ?? []).reverse().join(""));
const toLeHex = (value: bigint) => (value.toString(16).padStart(64, "0").match(/../g) ?? []).reverse().join("");

function powMod(base: bigint, exponent: bigint, m: bigint): bigint {
  let result = 1n;
  let b = ((base % m) + m) % m;
  for (let e = exponent; e > 0n; e >>= 1n) {
    if (e & 1n) result = (result * b) % m;
    b = (b * b) % m;
  }
  return result;
}

// secp256k1 (HSH-5).
const K_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const K_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const K_G: [bigint, bigint, bigint] = [
  0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n,
  0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n,
  1n,
];
type Jacobian = [bigint, bigint, bigint];
const kp = (value: bigint) => ((value % K_P) + K_P) % K_P;

function jacobianDouble([x, y, z]: Jacobian): Jacobian {
  if (z === 0n || y === 0n) return [0n, 1n, 0n];
  const ysq = kp(y * y);
  const s = kp(4n * x * ysq);
  const m = kp(3n * x * x);
  const nx = kp(m * m - 2n * s);
  return [nx, kp(m * (s - nx) - 8n * ysq * ysq), kp(2n * y * z)];
}

function jacobianAdd(p: Jacobian, q: Jacobian): Jacobian {
  if (p[2] === 0n) return q;
  if (q[2] === 0n) return p;
  const z1z1 = kp(p[2] * p[2]);
  const z2z2 = kp(q[2] * q[2]);
  const u1 = kp(p[0] * z2z2);
  const u2 = kp(q[0] * z1z1);
  const s1 = kp(p[1] * q[2] * z2z2);
  const s2 = kp(q[1] * p[2] * z1z1);
  if (u1 === u2) return s1 === s2 ? jacobianDouble(p) : [0n, 1n, 0n];
  const h = kp(u2 - u1);
  const r = kp(s2 - s1);
  const hh = kp(h * h);
  const hhh = kp(h * hh);
  const v = kp(u1 * hh);
  const x = kp(r * r - hhh - 2n * v);
  return [x, kp(r * (v - x) - s1 * hhh), kp(h * p[2] * q[2])];
}

function jacobianMultiply(scalar: bigint, point: Jacobian): Jacobian {
  let result: Jacobian = [0n, 1n, 0n];
  for (let bit = 255n; bit >= 0n; bit -= 1n) {
    result = jacobianDouble(result);
    if ((scalar >> bit) & 1n) result = jacobianAdd(result, point);
  }
  return result;
}

const curveY = (x: bigint): bigint | null => {
  const rhs = kp(x * x * x + 7n);
  const y = powMod(rhs, (K_P + 1n) / 4n, K_P);
  return kp(y * y) === rhs ? y : null;
};

// The runtime recovers a key from r ‖ s with recovery ids 0 and 1, that is
// from the two points whose x is r, and compares it with the signer's
// compressed key. That is the case exactly when [e/s]G + [r/s]Q has x = r,
// with r < n so that x is r itself and not r + n.
export function secp256k1Verdict(input: { public_key: string; message: string; signature: string }): Verdict {
  if (input.public_key.length !== 66) return refused("key-length");
  if (input.signature.length !== 128) return refused("signature-length");
  const r = fromHex(input.signature.slice(0, 64));
  const s = fromHex(input.signature.slice(64));
  if (r === 0n || r >= K_N) return refused("r-range");
  if (s === 0n || s >= K_N) return refused("s-range");
  if (curveY(r) === null) return refused("no-point");
  const prefix = input.public_key.slice(0, 2);
  const x = fromHex(input.public_key.slice(2));
  const y = x < K_P ? curveY(x) : null;
  if ((prefix !== "02" && prefix !== "03") || y === null) return refused("other-key");
  const q: Jacobian = [x, (y & 1n) === (prefix === "03" ? 1n : 0n) ? y : K_P - y, 1n];
  const e = fromHex(blake2b(Buffer.from(input.message, "hex"), 32).toString("hex")) % K_N;
  const w = powMod(s, K_N - 2n, K_N);
  const [jx, , jz] = jacobianAdd(jacobianMultiply((e * w) % K_N, K_G), jacobianMultiply((r * w) % K_N, q));
  if (jz === 0n) return refused("other-key");
  return kp(jx * powMod(kp(jz * jz), K_P - 2n, K_P)) === r ? { valid: true } : refused("other-key");
}

// Edwards25519 field with the reduction 2^255 = 19.
const E_P = (1n << 255n) - 19n;
const E_L = (1n << 252n) + 27742317777372353535851937790883648493n;
const LOW = (1n << 255n) - 1n;
function fe(value: bigint): bigint {
  let v = value < 0n ? (value % E_P) + E_P : value;
  while (v > LOW) v = (v & LOW) + 19n * (v >> 255n);
  return v >= E_P ? v - E_P : v;
}
const feMul = (a: bigint, b: bigint) => fe(a * b);
const feSquare = (a: bigint) => fe(a * a);
function fePow(base: bigint, exponent: bigint): bigint {
  let result = 1n;
  let b = base;
  for (let e = exponent; e > 0n; e >>= 1n) {
    if (e & 1n) result = feMul(result, b);
    b = feSquare(b);
  }
  return result;
}
const feInvert = (a: bigint) => fePow(a, E_P - 2n);
const E_D = fe(-121665n * feInvert(121666n));
const E_I = fePow(2n, (E_P - 1n) / 4n);
const negative = (a: bigint) => (fe(a) & 1n) === 1n;
const abs = (a: bigint) => (negative(a) ? fe(-a) : fe(a));

// RFC 9496 SQRT_RATIO_M1.
function sqrtRatio(u: bigint, v: bigint): [boolean, bigint] {
  const v3 = feMul(feSquare(v), v);
  const v7 = feMul(feSquare(v3), v);
  let r = feMul(feMul(u, v3), fePow(feMul(u, v7), (E_P - 5n) / 8n));
  const check = feMul(v, feSquare(r));
  const correct = check === fe(u);
  const flipped = check === fe(-u);
  if (flipped || check === fe(-feMul(u, E_I))) r = feMul(r, E_I);
  return [correct || flipped, abs(r)];
}
const INVSQRT_A_MINUS_D = sqrtRatio(1n, fe(-1n - E_D))[1];

// Projective (X : Y : Z) on -x^2 + y^2 = 1 + d x^2 y^2.
type Projective = [bigint, bigint, bigint];
const E_ZERO: Projective = [0n, 1n, 1n];

function edAdd([x1, y1, z1]: Projective, [x2, y2, z2]: Projective): Projective {
  const a = feMul(z1, z2);
  const b = feSquare(a);
  const c = feMul(x1, x2);
  const d = feMul(y1, y2);
  const e = feMul(E_D, feMul(c, d));
  const f = fe(b - e);
  const g = fe(b + e);
  const cross = fe(feMul(x1 + y1, x2 + y2) - c - d);
  return [feMul(a, feMul(f, cross)), feMul(a, feMul(g, d + c)), feMul(f, g)];
}

// Tables of [d·256^w]P, so that a multiplication is 32 additions.
function windows(point: Projective): Projective[][] {
  const table: Projective[][] = [];
  let unit = point;
  for (let w = 0; w < 32; w += 1) {
    const row: Projective[] = [E_ZERO, unit];
    for (let d = 2; d < 256; d += 1) row.push(edAdd(row[d - 1], unit));
    table.push(row);
    unit = edAdd(row[255], unit);
  }
  return table;
}
function tableMultiply(table: Projective[][], scalar: bigint): Projective {
  let result = E_ZERO;
  for (let w = 0; w < 32; w += 1) {
    const digit = Number((scalar >> BigInt(8 * w)) & 255n);
    if (digit) result = edAdd(result, table[w][digit]);
  }
  return result;
}

function ristrettoFromHex(hex: string): Projective | null {
  const s = fromLeHex(hex);
  if (hex.length !== 64 || s >= E_P || (s & 1n) === 1n) return null;
  const ss = feSquare(s);
  const u1 = fe(1n - ss);
  const u2 = fe(1n + ss);
  const u2sq = feSquare(u2);
  const v = fe(-feMul(E_D, feSquare(u1)) - u2sq);
  const [square, invsqrt] = sqrtRatio(1n, feMul(v, u2sq));
  const denX = feMul(invsqrt, u2);
  const denY = feMul(feMul(invsqrt, denX), v);
  const x = abs(feMul(2n * s, denX));
  const y = feMul(u1, denY);
  if (!square || negative(feMul(x, y)) || y === 0n) return null;
  return [x, y, 1n];
}

// RFC 9496 ENCODE on the extended coordinates (XZ : YZ : Z^2 : XY) of (X : Y : Z).
function ristrettoToHex([px, py, pz]: Projective): string {
  const x0 = feMul(px, pz);
  const y0 = feMul(py, pz);
  const z0 = feSquare(pz);
  const t0 = feMul(px, py);
  const u1 = feMul(z0 + y0, fe(z0 - y0));
  const u2 = feMul(x0, y0);
  const [, invsqrt] = sqrtRatio(1n, feMul(u1, feSquare(u2)));
  const den1 = feMul(invsqrt, u1);
  const den2 = feMul(invsqrt, u2);
  const zInv = feMul(feMul(den1, den2), t0);
  const rotate = negative(feMul(t0, zInv));
  const x = rotate ? feMul(y0, E_I) : x0;
  let y = rotate ? feMul(x0, E_I) : y0;
  const denInv = rotate ? feMul(den1, INVSQRT_A_MINUS_D) : den2;
  if (negative(feMul(x, zInv))) y = fe(-y);
  return toLeHex(abs(feMul(denInv, fe(z0 - y))));
}

const E_BASE: Projective = (() => {
  const y = fe(4n * feInvert(5n));
  const xx = feMul(fe(y * y - 1n), feInvert(fe(E_D * y * y + 1n)));
  let x = fePow(xx, (E_P + 3n) / 8n);
  if (feSquare(x) !== xx) x = feMul(x, E_I);
  return [negative(x) ? fe(-x) : x, y, 1n];
})();
const BASE_TABLE = windows(E_BASE);
const KEY_TABLES = new Map<string, Projective[][] | null>();

// Keccak-f[1600] on 64-bit lanes.
const MASK64 = (1n << 64n) - 1n;
const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n, 0x000000000000808bn,
  0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n, 0x000000000000008an, 0x0000000000000088n,
  0x0000000080008009n, 0x000000008000000an, 0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n,
  0x8000000000008003n, 0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
// Lane order of the combined rho and pi steps, and each lane's rotation.
const PI_LANES = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1];
const RHO = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44];
const rotl = (lane: bigint, n: number) => ((lane << BigInt(n)) | (lane >> BigInt(64 - n))) & MASK64;

function keccak(bytes: Uint8Array): void {
  const view = new DataView(bytes.buffer, bytes.byteOffset, 200);
  const a = Array.from({ length: 25 }, (_, i) => view.getBigUint64(8 * i, true));
  for (const rc of KECCAK_RC) {
    const c = [0, 1, 2, 3, 4].map((x) => a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20]);
    for (let x = 0; x < 5; x += 1) {
      const d = c[(x + 4) % 5] ^ rotl(c[(x + 1) % 5], 1);
      for (let y = 0; y < 25; y += 5) a[y + x] ^= d;
    }
    let carried = a[1];
    for (let i = 0; i < 24; i += 1) {
      const lane = PI_LANES[i];
      const held = a[lane];
      a[lane] = rotl(carried, RHO[i]);
      carried = held;
    }
    for (let y = 0; y < 25; y += 5) {
      const row = a.slice(y, y + 5);
      for (let x = 0; x < 5; x += 1) a[y + x] = row[x] ^ (~row[(x + 1) % 5] & MASK64 & row[(x + 2) % 5]);
    }
    a[0] ^= rc;
  }
  a.forEach((lane, i) => view.setBigUint64(8 * i, lane, true));
}

// Merlin 3.0 on STROBE-128.
type Duplex = { state: Uint8Array; pos: number; posBegin: number };
const RATE = 166;
function runF(d: Duplex) {
  d.state[d.pos] ^= d.posBegin;
  d.state[d.pos + 1] ^= 4;
  d.state[RATE + 1] ^= 128;
  keccak(d.state);
  d.pos = 0;
  d.posBegin = 0;
}
function absorbInto(d: Duplex, data: Uint8Array) {
  for (let i = 0; i < data.length; i += 1) {
    d.state[d.pos] ^= data[i];
    d.pos += 1;
    if (d.pos === RATE) runF(d);
  }
}
function beginOp(d: Duplex, flags: number) {
  const old = d.posBegin;
  d.posBegin = d.pos + 1;
  absorbInto(d, new Uint8Array([old, flags]));
  if ((flags & 4) !== 0 && d.pos !== 0) runF(d);
}
const lengthBytes = (n: number) => new Uint8Array([n & 255, (n >> 8) & 255, (n >> 16) & 255, n >>> 24]);
const textBytes = (text: string) => new TextEncoder().encode(text);
function appendMessage(d: Duplex, label: string, message: Uint8Array) {
  beginOp(d, 0x12);
  absorbInto(d, textBytes(label));
  absorbInto(d, lengthBytes(message.length));
  beginOp(d, 0x02);
  absorbInto(d, message);
}
function challenge(d: Duplex, label: string, length: number): Uint8Array {
  beginOp(d, 0x12);
  absorbInto(d, textBytes(label));
  absorbInto(d, lengthBytes(length));
  beginOp(d, 0x07);
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i += 1) {
    out[i] = d.state[d.pos];
    d.state[d.pos] = 0;
    d.pos += 1;
    if (d.pos === RATE) runF(d);
  }
  return out;
}
const CONTEXT: Duplex = (() => {
  const d: Duplex = { state: new Uint8Array(200), pos: 0, posBegin: 0 };
  d.state.set([1, RATE + 2, 1, 0, 1, 96]);
  d.state.set(textBytes("STROBEv1.0.2"), 6);
  keccak(d.state);
  beginOp(d, 0x12);
  absorbInto(d, textBytes("Merlin v1.0"));
  appendMessage(d, "dom-sep", textBytes("SigningContext"));
  appendMessage(d, "", textBytes("substrate"));
  return d;
})();

// HSH-6: sp_core's sr25519 verification under the signing context
// "substrate": the marker bit, a canonical s, a canonical Ristretto key,
// and [s]B - [k]A compressing to R.
export function sr25519Verdict(input: { public_key: string; message: string; signature: string }): Verdict {
  const { public_key: key, message, signature } = input;
  if (signature.length !== 128) return refused("signature-length");
  const last = parseInt(signature.slice(126), 16);
  if ((last & 0x80) === 0) return refused("not-marked");
  const s = fromLeHex(signature.slice(64, 126) + (last & 0x7f).toString(16).padStart(2, "0"));
  if (s >= E_L) return refused("s-range");
  if (!KEY_TABLES.has(key)) {
    const point = ristrettoFromHex(key);
    KEY_TABLES.set(key, point === null ? null : windows([fe(-point[0]), point[1], point[2]]));
  }
  const negatedKey = KEY_TABLES.get(key);
  if (negatedKey === null || negatedKey === undefined) return refused("key-encoding");
  const d: Duplex = { state: Uint8Array.from(CONTEXT.state), pos: CONTEXT.pos, posBegin: CONTEXT.posBegin };
  appendMessage(d, "sign-bytes", Buffer.from(message, "hex"));
  appendMessage(d, "proto-name", textBytes("Schnorr-sig"));
  appendMessage(d, "sign:pk", Buffer.from(key, "hex"));
  appendMessage(d, "sign:R", Buffer.from(signature.slice(0, 64), "hex"));
  const k = fromLeHex(Buffer.from(challenge(d, "sign:c", 64)).toString("hex")) % E_L;
  const r = edAdd(tableMultiply(BASE_TABLE, s), tableMultiply(negatedKey, k));
  return ristrettoToHex(r) === signature.slice(0, 64) ? { valid: true } : refused("equation");
}

// HSH-4. The field prime, the group order, and the eight encodings of the
// points whose order divides 8.
const FIELD_PRIME = (1n << 255n) - 19n;
const GROUP_ORDER = (1n << 252n) + 27742317777372353535851937790883648493n;
const SMALL_ORDER_POINTS = [
  "0100000000000000000000000000000000000000000000000000000000000000",
  `ec${"ff".repeat(30)}7f`,
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0000000000000000000000000000000000000000000000000000000000000080",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
];

function pointDefect(point: string): "encoding" | "order" | null {
  const value = fromLeHex(point);
  const y = value & ((1n << 255n) - 1n);
  if (y >= FIELD_PRIME) return "encoding";
  if (value >> 255n === 1n && (y === 1n || y === FIELD_PRIME - 1n)) return "encoding";
  return SMALL_ORDER_POINTS.includes(point) ? "order" : null;
}

// node:crypto throws on a key it cannot import; such a key verifies nothing.
function opensslVerifies(vkey: string, message: string, signature: string): boolean {
  try {
    const key = createPublicKey({ key: Buffer.from("302a300506032b6570032100" + vkey, "hex"), format: "der", type: "spki" });
    return verify(null, Buffer.from(message, "hex"), key, Buffer.from(signature, "hex"));
  } catch (error) {
    if (error instanceof Error) return false;
    throw error;
  }
}

export function strictEd25519(input: { vkey: string; message: string; signature: string }) {
  const vkey = bytes(input.vkey, 32);
  const signature = bytes(input.signature, 64);
  const refusedBy = (step: string) => ({ valid: false, refused_by: step });
  if (fromLeHex(signature.slice(64)) >= GROUP_ORDER) return refusedBy("s-range");
  const key = pointDefect(vkey);
  if (key !== null) return refusedBy(`key-${key}`);
  const r = pointDefect(signature.slice(0, 64));
  if (r !== null) return refusedBy(`r-${r}`);
  if (!opensslVerifies(vkey, bytes(input.message, input.message.length / 2), signature)) return refusedBy("equation");
  return { valid: true };
}
