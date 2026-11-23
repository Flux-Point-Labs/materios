// Writes the reward-claim vectors. Every key here is derived from a public
// label and exists only to make the vectors reproducible.

import { createHash, createPrivateKey, createPublicKey, sign, type KeyObject } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { blake2b } from "./blake2b.ts";

type Leaf = { kind: number; index: number; pool_id: string; blocks: number; amount: string };
type Vector = { name: string; input: unknown; expected: unknown };

const label = (text: string, length: number) => blake2b(Buffer.from(`materios reward vectors: ${text}`), length);
const labelHex = (text: string, length: number) => label(text, length).toString("hex");

function testKey(name: string): { key: KeyObject; vkey: string; seed: Buffer } {
  const seed = label(name, 32);
  const key = createPrivateKey({
    key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]),
    format: "der",
    type: "pkcs8",
  });
  const vkey = createPublicKey(key).export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
  return { key, vkey, seed };
}

const be32 = (value: number) => {
  const out = Buffer.alloc(4);
  out.writeUInt32BE(value);
  return out;
};
const be64 = (value: bigint) => {
  const out = Buffer.alloc(8);
  out.writeBigUInt64BE(value);
  return out;
};
const hex = (text: string) => Buffer.from(text, "hex");

const ERA_LENGTH = 14400;
const MAX_BLOCK = 2 ** 32 - 1;

const leafBytes = (leaf: Leaf) =>
  Buffer.concat([Buffer.from([leaf.kind]), be32(leaf.index), hex(leaf.pool_id), be32(leaf.blocks), be64(BigInt(leaf.amount))]);
const hashLeaf = (leaf: Leaf) => blake2b(Buffer.concat([Buffer.from([0x00]), leafBytes(leaf)]), 32);
const hashNode = (left: Buffer, right: Buffer) => blake2b(Buffer.concat([Buffer.from([0x01]), left, right]), 32);
const EMPTY = blake2b(Buffer.from([0x02]), 32);

function levelsOf(leaves: Buffer[]): Buffer[][] {
  let width = 1;
  while (width < leaves.length) width *= 2;
  const levels = [Array.from({ length: width }, (_, i) => leaves[i] ?? EMPTY)];
  while (levels.at(-1)!.length > 1) {
    const below = levels.at(-1)!;
    levels.push(Array.from({ length: below.length / 2 }, (_, i) => hashNode(below[2 * i], below[2 * i + 1])));
  }
  return levels;
}

function merkle(leaves: Leaf[]) {
  const levels = levelsOf(leaves.map(hashLeaf));
  return {
    depth: levels.length - 1,
    leaf_hashes: leaves.map((leaf) => hashLeaf(leaf).toString("hex")),
    root: levels.at(-1)![0].toString("hex"),
    proofs: leaves.map((_, index) =>
      levels.slice(0, -1).map((level, height) => level[(index >> height) ^ 1].toString("hex")),
    ),
  };
}

function bitmap(leafCount: number, claimed: number[]): string {
  const bits = Array.from({ length: Math.ceil(leafCount / 8) * 8 }, (_, bit) => (claimed.includes(bit) ? "1" : "0"));
  const bytes = [];
  for (let start = 0; start < bits.length; start += 8) {
    bytes.unshift(parseInt(bits.slice(start, start + 8).reverse().join(""), 2));
  }
  return Buffer.from(bytes).toString("hex");
}

type Nft = { genesis_hash: string; registry_policy: string; registry_name: string };
type Deployment = Nft & { period_eras: number; hold_blocks: number };

const nftBytes = (d: Nft) =>
  Buffer.concat([hex(d.genesis_hash), hex(d.registry_policy), Buffer.from([d.registry_name.length / 2]), hex(d.registry_name)]);

type RootFields = Deployment & { period: number; prev_digest: string; root: string; total: string; leaf_count: number };

const rootPreimage = (s: RootFields) =>
  Buffer.concat([
    Buffer.from("MATERIOS-REWARD-ROOT-v2"),
    nftBytes(s),
    be32(s.period_eras),
    be32(s.hold_blocks),
    be32(s.period),
    hex(s.prev_digest),
    hex(s.root),
    be64(BigInt(s.total)),
    be32(s.leaf_count),
  ]);

type Rotation = Nft & { rotation_nonce: number; threshold: number; signers: string[] };

const rotationPreimage = (r: Rotation) =>
  Buffer.concat([
    Buffer.from("MATERIOS-REWARD-ROTATE-v1"),
    nftBytes(r),
    be32(r.rotation_nonce),
    Buffer.from([r.threshold, r.signers.length]),
    ...r.signers.map(hex),
  ]);

type Beneficiary = { payment_key_hash: string; stake: null | { kind: "key" | "script"; hash: string } };

const beneficiaryBytes = (b: Beneficiary) =>
  Buffer.concat([
    Buffer.from([0x00]),
    hex(b.payment_key_hash),
    Buffer.from([b.stake === null ? 0 : b.stake.kind === "key" ? 1 : 2]),
    b.stake === null ? Buffer.alloc(28) : hex(b.stake.hash),
  ]);

type ClaimAuthorization = {
  pot_script_hash: string;
  registry_policy: string;
  registry_name: string;
  period: number;
  index: number;
  beneficiary: Beneficiary;
};

const claimMessageBytes = (c: ClaimAuthorization) =>
  Buffer.concat([
    Buffer.from("MATERIOS-REWARD-CLAIM-v1"),
    hex(c.pot_script_hash),
    hex(c.registry_policy),
    Buffer.from([c.registry_name.length / 2]),
    hex(c.registry_name),
    be32(c.period),
    be32(c.index),
    beneficiaryBytes(c.beneficiary),
  ]);

function leavesFor(pools: { pool_id: string; blocks: number }[], rate: bigint, cap: bigint) {
  const earning = pools.filter((pool) => pool.blocks > 0).sort((a, b) => Buffer.compare(hex(a.pool_id), hex(b.pool_id)));
  const raw = earning.map((pool) => BigInt(pool.blocks) * rate);
  const rawTotal = raw.reduce((a, b) => a + b, 0n);
  const paid = rawTotal > cap ? raw.map((amount) => (amount * cap) / rawTotal) : raw;
  const total = paid.reduce((a, b) => a + b, 0n);
  return {
    leaves: earning.map((pool, index): Leaf => ({ kind: 1, index, pool_id: pool.pool_id, blocks: pool.blocks, amount: paid[index].toString() })),
    raw_total: rawTotal.toString(),
    total: total.toString(),
    residue: ((rawTotal > cap ? cap : rawTotal) - total).toString(),
    posts: total > 0n ? "pot" : "empty",
  };
}

// Ed25519 in extended coordinates. It signs with scalars the vectors need
// (a key of mixed order, a chosen R) and decides strict and ZIP-215
// acceptance by arithmetic, with no list of special encodings.
const FP = (1n << 255n) - 19n;
const ORDER = (1n << 252n) + 27742317777372353535851937790883648493n;
type Point = { x: bigint; y: bigint; z: bigint; t: bigint };

const mod = (value: bigint, m = FP) => ((value % m) + m) % m;
function power(base: bigint, exponent: bigint): bigint {
  let [result, square] = [1n, mod(base)];
  for (let e = exponent; e > 0n; e >>= 1n) {
    if (e & 1n) result = mod(result * square);
    square = mod(square * square);
  }
  return result;
}
const inverse = (value: bigint) => power(value, FP - 2n);
const CURVE_D = mod(-121665n * inverse(121666n));
const SQRT_MINUS_ONE = power(2n, (FP - 1n) / 4n);
const affine = (x: bigint, y: bigint): Point => ({ x, y, z: 1n, t: mod(x * y) });
const IDENTITY = affine(0n, 1n);

// The unified addition for a = -1, which is complete on this curve.
function addPoints(p: Point, q: Point): Point {
  const a = mod((p.y - p.x) * (q.y - q.x));
  const b = mod((p.y + p.x) * (q.y + q.x));
  const c = mod(2n * CURVE_D * p.t * q.t);
  const d = mod(2n * p.z * q.z);
  const [e, f, g, h] = [b - a, d - c, d + c, b + a];
  return { x: mod(e * f), y: mod(g * h), z: mod(f * g), t: mod(e * h) };
}
const negate = (p: Point): Point => ({ x: mod(-p.x), y: p.y, z: p.z, t: mod(-p.t) });
function multiply(scalar: bigint, point: Point): Point {
  let [result, doubling] = [IDENTITY, point];
  for (let k = scalar; k > 0n; k >>= 1n) {
    if (k & 1n) result = addPoints(result, doubling);
    doubling = addPoints(doubling, doubling);
  }
  return result;
}
const samePoint = (p: Point, q: Point) => mod(p.x * q.z - q.x * p.z) === 0n && mod(p.y * q.z - q.y * p.z) === 0n;

function xOf(y: bigint, odd: boolean): bigint | null {
  const square = mod((y * y - 1n) * inverse(CURVE_D * y * y + 1n));
  let x = power(square, (FP + 3n) / 8n);
  if (mod(x * x) !== square) x = mod(x * SQRT_MINUS_ONE);
  if (mod(x * x) !== square) return null;
  return (x & 1n) === (odd ? 1n : 0n) ? x : mod(-x);
}

const littleEndian = (bytes: Buffer) => BigInt(`0x${Buffer.from(bytes).reverse().toString("hex")}`);
const scalarBytes = (value: bigint) => Buffer.from(value.toString(16).padStart(64, "0"), "hex").reverse();
function encodePoint(p: Point): Buffer {
  const scale = inverse(p.z);
  return scalarBytes(mod(p.y * scale) | ((mod(p.x * scale) & 1n) << 255n));
}

// The point an encoding names when every encoding is taken (ZIP-215), and
// whether RFC 8032 takes it: y below the field prime, and no sign on x = 0.
function decodePoint(bytes: Buffer): { point: Point; canonical: boolean } | null {
  const value = littleEndian(bytes);
  const odd = value >> 255n === 1n;
  const y = value & ((1n << 255n) - 1n);
  const x = xOf(mod(y), odd);
  if (x === null) return null;
  return { point: affine(x, mod(y)), canonical: y < FP && !(x === 0n && odd) };
}

const BASE = affine(xOf(mod(4n * inverse(5n)), false)!, mod(4n * inverse(5n)));
const sha512 = (...parts: Buffer[]) => createHash("sha512").update(Buffer.concat(parts)).digest();
const challenge = (r: Buffer, vkey: Buffer, message: Buffer) => littleEndian(sha512(r, vkey, message)) % ORDER;

function secretScalar(seed: Buffer): bigint {
  const digest = sha512(seed).subarray(0, 32);
  digest[0] &= 248;
  digest[31] = (digest[31] & 127) | 64;
  return littleEndian(digest);
}

type Signed = { vkey: string; message: string; signature: string };

function verdicts(s: Signed) {
  const [vkey, message, signature] = [hex(s.vkey), hex(s.message), hex(s.signature)];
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

function ed25519Vectors(): Vector[] {
  const scalar = secretScalar(label("strict ed25519 key", 32));
  const honestKey = encodePoint(multiply(scalar, BASE));
  const nonce = littleEndian(label("strict ed25519 nonce", 32)) % ORDER;
  const nonceR = encodePoint(multiply(nonce, BASE));
  const message = Buffer.from("materios reward vectors: a registration message");
  const signatureOf = (r: Buffer, s: bigint) => Buffer.concat([r, scalarBytes(mod(s, ORDER))]).toString("hex");
  const respond = (r: Buffer, vkey: Buffer, text: Buffer, rScalar: bigint) =>
    signatureOf(r, rScalar + challenge(r, vkey, text) * scalar);

  const torsion: Point[] = [];
  for (let y = 2n; torsion.length === 0; y += 1n) {
    const x = xOf(y, false);
    if (x === null) continue;
    const candidate = multiply(ORDER, affine(x, y));
    if (!samePoint(multiply(4n, candidate), IDENTITY)) torsion.push(candidate);
  }
  const eightTorsion = Array.from({ length: 8 }, (_, i) => multiply(BigInt(i), torsion[0]));
  const orderOf = (p: Point) => [1n, 2n, 4n, 8n].find((n) => samePoint(multiply(n, p), IDENTITY))!;
  let offCurve = 2n;
  while (xOf(offCurve, false) !== null) offCurve += 1n;

  const mixedKey = encodePoint(addPoints(multiply(scalar, BASE), torsion[0]));
  const mixedMessage = (wanted: (k: bigint) => boolean) => {
    for (let counter = 0; ; counter += 1) {
      const text = Buffer.from(`materios reward vectors: a registration message ${counter}`);
      if (wanted(challenge(nonceR, mixedKey, text) % 8n)) return text;
    }
  };
  const [clearing, shifting] = [mixedMessage((k) => k === 0n), mixedMessage((k) => k !== 0n)];
  const nonCanonicalIdentity = scalarBytes(FP + 1n);
  const signedZero = Buffer.concat([Buffer.from([1]), Buffer.alloc(30), Buffer.from([0x80])]);
  const identity = encodePoint(IDENTITY);

  const cases: [string, Buffer, Buffer, string][] = [
    ["a signature made as RFC 8032 describes", honestKey, message, respond(nonceR, honestKey, message, nonce)],
    ["the same signature over another message", honestKey, Buffer.from("another message"), respond(nonceR, honestKey, message, nonce)],
    [
      "S increased by the group order",
      honestKey,
      message,
      Buffer.concat([nonceR, scalarBytes(mod(nonce + challenge(nonceR, honestKey, message) * scalar, ORDER) + ORDER)]).toString("hex"),
    ],
    ...eightTorsion.map((point, i): [string, Buffer, Buffer, string] => [
      `a public key of order ${orderOf(point)} (${i} of 8)`, encodePoint(point), message, signatureOf(nonceR, nonce),
    ]),
    ["the identity as key and as R with S = 0", identity, message, signatureOf(identity, 0n)],
    ["R is the identity and the plain equation holds", honestKey, message, respond(identity, honestKey, message, 0n)],
    ["R of order 8 that only the cofactored equation absorbs", honestKey, message, respond(encodePoint(torsion[0]), honestKey, message, 0n)],
    ["a key with a component of order 8, challenge not a multiple of 8", mixedKey, shifting, respond(nonceR, mixedKey, shifting, nonce)],
    ["a key with a component of order 8, challenge a multiple of 8", mixedKey, clearing, respond(nonceR, mixedKey, clearing, nonce)],
    ["a key whose y is not reduced below the field prime", nonCanonicalIdentity, message, signatureOf(nonceR, nonce)],
    ["a key with x = 0 and the sign bit set", signedZero, message, signatureOf(nonceR, nonce)],
    ["R whose y is not reduced below the field prime", honestKey, message, respond(nonCanonicalIdentity, honestKey, message, 0n)],
    ["a key that is not a point of the curve", scalarBytes(offCurve), message, signatureOf(nonceR, nonce)],
  ];
  return cases.map(([name, vkey, text, signature]) => {
    const signed = { vkey: vkey.toString("hex"), message: text.toString("hex"), signature };
    const { strict, zip215 } = verdicts(signed);
    return { name, input: { ...signed, zip215_accepts: zip215 }, expected: strict };
  });
}

// Plutus Data: a bigint is an integer, a Buffer a byte string, an array a
// list, and `{ constr, fields }` a constructor.
type PlutusData = bigint | Buffer | PlutusData[] | { constr: number; fields: PlutusData[] };
type Detailed = { int: string } | { bytes: string } | { list: Detailed[] } | { constructor: number; fields: Detailed[] };

const con = (constr: number, ...fields: PlutusData[]): PlutusData => ({ constr, fields });

function detailed(data: PlutusData): Detailed {
  if (typeof data === "bigint") return { int: data.toString() };
  if (Buffer.isBuffer(data)) return { bytes: data.toString("hex") };
  if (Array.isArray(data)) return { list: data.map(detailed) };
  return { constructor: data.constr, fields: data.fields.map(detailed) };
}

function cborHeader(major: number, argument: number | bigint): Buffer {
  const value = BigInt(argument);
  if (value < 24n) return Buffer.from([(major << 5) | Number(value)]);
  const width = value < 0x100n ? 1 : value < 0x10000n ? 2 : value < 0x100000000n ? 4 : 8;
  const out = Buffer.alloc(9);
  out[0] = (major << 5) | (23 + [1, 2, 4, 8].indexOf(width) + 1);
  out.writeBigUInt64BE(value, 1);
  return Buffer.concat([out.subarray(0, 1), out.subarray(9 - width)]);
}

const BREAK = Buffer.from([0xff]);
const cborSequence = (items: PlutusData[]) =>
  items.length === 0 ? Buffer.from([0x80]) : Buffer.concat([Buffer.from([0x9f]), ...items.map(cborData), BREAK]);

function cborData(data: PlutusData): Buffer {
  if (typeof data === "bigint") return cborHeader(0, data);
  if (Buffer.isBuffer(data)) {
    if (data.length <= 64) return Buffer.concat([cborHeader(2, data.length), data]);
    const chunks: Buffer[] = [];
    for (let at = 0; at < data.length; at += 64) {
      const chunk = data.subarray(at, at + 64);
      chunks.push(cborHeader(2, chunk.length), chunk);
    }
    return Buffer.concat([Buffer.from([0x5f]), ...chunks, BREAK]);
  }
  if (Array.isArray(data)) return cborSequence(data);
  return Buffer.concat([cborHeader(6, data.constr < 7 ? 121 + data.constr : 1280 + data.constr - 7), cborSequence(data.fields)]);
}

type Credential = { kind: "key" | "script"; hash: string };
type Address = { payment: Credential; stake: null | Credential };
type Pair = { vkey: string; signature: string };

const credential = (c: Credential) => con(c.kind === "key" ? 0 : 1, hex(c.hash));
const address = (a: Address) =>
  con(0, credential(a.payment), a.stake === null ? con(1) : con(0, con(0, credential(a.stake))));
const byteList = (items: string[]) => items.map(hex);
const pairs = (signatures: Pair[]) => signatures.map(({ vkey, signature }) => [hex(vkey), hex(signature)]);
const whole = (value: number | string) => BigInt(value);

type RegistryDatum = {
  version: number;
  genesis_hash: string;
  cmatra_policy: string;
  cmatra_name: string;
  treasury: Address;
  pot: Address;
  rate: string;
  period_cap: string;
  claim_delay_ms: string;
  claim_window_ms: string;
  rotation_delay_ms: string;
  guardians: string[];
  guardian_threshold: number;
  signers: string[];
  threshold: number;
  next_period: number;
  last_digest: string;
  rotation_nonce: number;
  pending: null | { signers: string[]; threshold: number; effective_time: string };
  period_eras: number;
  hold_blocks: number;
};

const registryDatum = (d: RegistryDatum) =>
  con(
    0,
    whole(d.version), hex(d.genesis_hash), hex(d.cmatra_policy), hex(d.cmatra_name), address(d.treasury), address(d.pot),
    whole(d.rate), whole(d.period_cap), whole(d.claim_delay_ms), whole(d.claim_window_ms), whole(d.rotation_delay_ms),
    byteList(d.guardians), whole(d.guardian_threshold), byteList(d.signers), whole(d.threshold),
    whole(d.next_period), hex(d.last_digest), whole(d.rotation_nonce),
    d.pending === null ? con(0) : con(1, byteList(d.pending.signers), whole(d.pending.threshold), whole(d.pending.effective_time)),
    whole(d.period_eras), whole(d.hold_blocks),
  );

type PotDatum = {
  registry_policy: string;
  registry_name: string;
  period: number;
  root: string;
  leaf_count: number;
  remaining: string;
  claimed: string;
  open_time: string;
  expiry: string;
  cmatra_policy: string;
  cmatra_name: string;
  treasury: Address;
  guardians: string[];
  guardian_threshold: number;
};

const potDatum = (d: PotDatum) =>
  con(
    0,
    hex(d.registry_policy), hex(d.registry_name), whole(d.period), hex(d.root), whole(d.leaf_count), whole(d.remaining),
    hex(d.claimed), whole(d.open_time), whole(d.expiry), hex(d.cmatra_policy), hex(d.cmatra_name), address(d.treasury),
    byteList(d.guardians), whole(d.guardian_threshold),
  );

type Seat = { cross_chain: string; aura: string; grandpa: string };
type AuthoritySet = { authorities: string[]; committee: Seat[] };
type MainChain = {
  genesis_utxo: { tx_hash: string; index: number };
  committee_candidate_address: string;
  permissioned_candidates_policy_id: string;
};
type Header = { number: number; parent_hash: string; state_root: string; extrinsics_root: string; digest_logs: string[] };

function compact(value: number): Buffer {
  const out = Buffer.alloc(5);
  if (value < 64) return Buffer.from([value << 2]);
  if (value < 16384) {
    out.writeUInt16LE((value << 2) | 1);
    return out.subarray(0, 2);
  }
  if (value < 2 ** 30) {
    out.writeUInt32LE(value * 4 + 2);
    return out.subarray(0, 4);
  }
  out[0] = 3;
  out.writeUInt32LE(value, 1);
  return out;
}

const hashHeader = (h: Header) =>
  blake2b(
    Buffer.concat([hex(h.parent_hash), compact(h.number), hex(h.state_root), hex(h.extrinsics_root), compact(h.digest_logs.length), ...h.digest_logs.map(hex)]),
    32,
  ).toString("hex");

const slotLog = (slot: bigint) => {
  const out = Buffer.alloc(8);
  out.writeBigUInt64LE(slot);
  return `06${Buffer.from("aura").toString("hex")}20${out.toString("hex")}`;
};
const slotOf = (h: Header) => hex(h.digest_logs.find((log) => log.startsWith("0661757261"))!).readBigUInt64LE(6);

const digestSet = (set: AuthoritySet) =>
  blake2b(
    Buffer.concat([
      Buffer.from("MATERIOS-REWARD-SET-v1"),
      be32(set.authorities.length),
      ...set.authorities.map(hex),
      be32(set.committee.length),
      ...set.committee.flatMap((seat) => [hex(seat.cross_chain), hex(seat.aura), hex(seat.grandpa)]),
    ]),
    32,
  ).toString("hex");

const digestMainChain = (config: MainChain) =>
  blake2b(
    Buffer.concat([
      Buffer.from("MATERIOS-REWARD-MAINCHAIN-v1"),
      hex(config.genesis_utxo.tx_hash),
      be32(config.genesis_utxo.index),
      be32(config.committee_candidate_address.length),
      Buffer.from(config.committee_candidate_address, "ascii"),
      hex(config.permissioned_candidates_policy_id),
    ]),
    32,
  ).toString("hex");

type RecordInput = { prev: string; header: Header; set: AuthoritySet; carries_set: boolean; main_chain: MainChain; carries_main_chain: boolean };

function recordOf(r: RecordInput) {
  const { header } = r;
  const slot = slotOf(header);
  const fields = {
    v: 1,
    number: header.number,
    hash: hashHeader(header),
    parent_hash: header.parent_hash,
    state_root: header.state_root,
    extrinsics_root: header.extrinsics_root,
    digest_logs: header.digest_logs,
    slot: slot.toString(),
    author: r.set.authorities[Number(slot % BigInt(r.set.authorities.length))],
    set_digest: digestSet(r.set),
    set: r.carries_set ? { authorities: r.set.authorities, committee: r.set.committee.map(({ cross_chain, aura, grandpa }) => ({ cross_chain, aura, grandpa })) } : null,
    main_chain_digest: digestMainChain(r.main_chain),
    main_chain: r.carries_main_chain
      ? {
          genesis_utxo: { tx_hash: r.main_chain.genesis_utxo.tx_hash, index: r.main_chain.genesis_utxo.index },
          committee_candidate_address: r.main_chain.committee_candidate_address,
          permissioned_candidates_policy_id: r.main_chain.permissioned_candidates_policy_id,
        }
      : null,
    authorship_root: null,
    prev: r.prev,
  };
  const record = blake2b(
    Buffer.concat([
      Buffer.from("MATERIOS-REWARD-RECORD-v1"),
      hex(fields.prev),
      be32(fields.number),
      hex(fields.hash),
      hex(fields.parent_hash),
      hex(fields.state_root),
      hex(fields.extrinsics_root),
      be32(fields.digest_logs.length),
      ...fields.digest_logs.flatMap((log) => [be32(log.length / 2), hex(log)]),
      be64(slot),
      hex(fields.author),
      hex(fields.set_digest),
      hex(fields.main_chain_digest),
      Buffer.from([0]),
    ]),
    32,
  ).toString("hex");
  return { fields: { ...fields, record }, record, line: JSON.stringify({ ...fields, record }) };
}

type Evidence = {
  first_block: number;
  last_block: number;
  last_block_hash: string;
  finalized_head: { number: number; hash: string };
  snapshot_time_ms: string;
  cardano_snapshot: { slot: number; block_hash: string };
  blocks_paid: number;
  blocks_unpaid: number;
};

type StatementFile = Deployment & {
  version: number;
  period: number;
  prev_digest: string;
  rate: string;
  period_cap: string;
  leaves: Leaf[];
  leaf_count: number;
  root: string;
  total: string;
  digest: string;
  evidence: Evidence;
  signatures: Pair[];
};

function statementText(s: StatementFile): string {
  const { evidence: e } = s;
  const ordered = {
    version: s.version,
    genesis_hash: s.genesis_hash,
    registry_policy: s.registry_policy,
    registry_name: s.registry_name,
    period_eras: s.period_eras,
    hold_blocks: s.hold_blocks,
    period: s.period,
    prev_digest: s.prev_digest,
    rate: s.rate,
    period_cap: s.period_cap,
    leaves: s.leaves.map((l) => ({ kind: l.kind, index: l.index, pool_id: l.pool_id, blocks: l.blocks, amount: l.amount })),
    leaf_count: s.leaf_count,
    root: s.root,
    total: s.total,
    digest: s.digest,
    evidence: {
      first_block: e.first_block,
      last_block: e.last_block,
      last_block_hash: e.last_block_hash,
      finalized_head: { number: e.finalized_head.number, hash: e.finalized_head.hash },
      snapshot_time_ms: e.snapshot_time_ms,
      cardano_snapshot: { slot: e.cardano_snapshot.slot, block_hash: e.cardano_snapshot.block_hash },
      blocks_paid: e.blocks_paid,
      blocks_unpaid: e.blocks_unpaid,
    },
    signatures: s.signatures.map(({ vkey, signature }) => ({ vkey, signature })),
  };
  return `${JSON.stringify(ordered, null, 2)}\n`;
}

export function buildVectors(): Record<string, Vector[]> {
  const cold = Array.from({ length: 8 }, (_, i) => testKey(`cold key ${i}`))
    .map((entry) => ({ ...entry, pool_id: blake2b(hex(entry.vkey), 28).toString("hex") }))
    .sort((a, b) => Buffer.compare(hex(a.pool_id), hex(b.pool_id)));
  const signers = Array.from({ length: 5 }, (_, i) => testKey(`root signer ${i}`)).sort((a, b) =>
    Buffer.compare(hex(a.vkey), hex(b.vkey)),
  );

  const RATE = 2_500_000n;
  const CAP = 1_000_000_000_000n;
  const nft: Nft = {
    genesis_hash: labelHex("genesis", 32),
    registry_policy: labelHex("registry policy", 28),
    registry_name: Buffer.from("reward-registry").toString("hex"),
  };
  const base: Deployment = { ...nft, period_eras: 5, hold_blocks: 14400 };
  const context = {
    ...base,
    next_period: 7,
    last_digest: labelHex("digest of period 6", 32),
    signers: signers.map((signer) => signer.vkey),
    threshold: 3,
    rate: RATE.toString(),
    period_cap: CAP.toString(),
  };
  type Context = typeof context;

  const blocksOf = (i: number) => 1200 * (i + 1) + 37 * i;
  const poolsOf = (count: number) => cold.slice(0, count).map((pool, i) => ({ pool_id: pool.pool_id, blocks: blocksOf(i) }));
  const honest = (count: number) => leavesFor(poolsOf(count), RATE, CAP).leaves;

  const body = (period: number, leaves: Leaf[], under: { period_eras: number; hold_blocks: number } = base) => ({
    period_eras: under.period_eras,
    hold_blocks: under.hold_blocks,
    period,
    leaves,
    leaf_count: leaves.length,
    root: merkle(leaves).root,
    total: leaves.reduce((sum, leaf) => sum + BigInt(leaf.amount), 0n).toString(),
  });
  type Body = ReturnType<typeof body>;

  const digestOf = (signedUnder: Context, b: Body) =>
    blake2b(
      rootPreimage({ ...signedUnder, period: b.period, prev_digest: signedUnder.last_digest, root: b.root, total: b.total, leaf_count: b.leaf_count }),
      32,
    );
  const signaturesOver = (message: Buffer, by: number[]): Pair[] =>
    by.map((i) => ({ vkey: signers[i].vkey, signature: sign(null, message, signers[i].key).toString("hex") }));
  const seal = (signedUnder: Context, b: Body, by: number[] = [0, 1, 2]) => ({
    ...b,
    signatures: signaturesOver(digestOf(signedUnder, b), by),
  });
  const outcomeOf = (ctx: Context, b: Body) => {
    const digest = digestOf(ctx, b).toString("hex");
    return {
      digest,
      anchor: {
        p: "materios-reward", v: 2, chain: ctx.genesis_hash, eras: ctx.period_eras, hold: ctx.hold_blocks,
        period: b.period, prev: ctx.last_digest, root: b.root, total: b.total, leaves: b.leaf_count, digest,
      },
      posts: b.total === "0" ? "empty" : "pot",
    };
  };

  const five = honest(5);
  const fiveTree = merkle(five);
  const fiveBody = body(7, five);

  const leaf: Vector[] = [
    { name: "an SPO leaf", input: five[2], expected: { encoding: leafBytes(five[2]).toString("hex"), hash: fiveTree.leaf_hashes[2] } },
    ...[
      { name: "smallest values", leaf: { kind: 1, index: 0, pool_id: cold[0].pool_id, blocks: 1, amount: "1" } },
      { name: "largest values", leaf: { kind: 1, index: 1023, pool_id: "ff".repeat(28), blocks: 72000, amount: ((1n << 63n) - 1n).toString() } },
    ].map(({ name, leaf: l }) => ({ name, input: l, expected: { encoding: leafBytes(l).toString("hex"), hash: hashLeaf(l).toString("hex") } })),
    { name: "the reserved attestor kind has no encoding", input: { ...five[2], kind: 2 }, expected: { refused: "reserved-kind" } },
    { name: "kind 0 is not a kind", input: { ...five[2], kind: 0 }, expected: { refused: "unknown-kind" } },
    { name: "an amount above MAX_AMOUNT has no encoding", input: { ...five[2], amount: (1n << 63n).toString() }, expected: { refused: "no-encoding" } },
    { name: "an index above u32 has no encoding", input: { ...five[2], index: 2 ** 32 }, expected: { refused: "no-encoding" } },
    { name: "a 27-byte pool id has no encoding", input: { ...five[2], pool_id: five[2].pool_id.slice(2) }, expected: { refused: "no-encoding" } },
  ];

  const [h0, h1] = fiveTree.leaf_hashes;
  const node: Vector[] = [
    { name: "two leaf hashes", input: { left: h0, right: h1 }, expected: { hash: hashNode(hex(h0), hex(h1)).toString("hex") } },
    { name: "the same two, swapped", input: { left: h1, right: h0 }, expected: { hash: hashNode(hex(h1), hex(h0)).toString("hex") } },
    { name: "a leaf beside the empty hash", input: { left: h0, right: EMPTY.toString("hex") }, expected: { hash: hashNode(hex(h0), EMPTY).toString("hex") } },
    { name: "the empty hash", input: {}, expected: { hash: EMPTY.toString("hex") } },
  ];

  const tree: Vector[] = [0, 1, 2, 3, 5, 8].map((count) => ({
    name: `${count} leaves`,
    input: { leaves: honest(count) },
    expected: merkle(honest(count)),
  }));

  const bitmaps: Vector[] = (
    [
      [0, []], [1, []], [1, [0]], [5, [0, 4]], [8, [7]], [9, [8]], [9, [0, 8]], [16, [1, 9]], [1024, [0, 1023]],
    ] as [number, number[]][]
  ).map(([leaf_count, claimed]) => ({
    name: `${leaf_count} leaves, claimed ${claimed.join(" and ") || "none"}`,
    input: { leaf_count, claimed },
    expected: { bitmap: bitmap(leaf_count, claimed) },
  }));

  const sevenFields: RootFields = { ...base, period: 7, prev_digest: context.last_digest, root: fiveBody.root, total: fiveBody.total, leaf_count: 5 };
  const rootCases: [string, RootFields][] = [
    ["period 7 with five leaves", sevenFields],
    ["the same statement under period_eras 1", { ...sevenFields, period_eras: 1 }],
    ["the same statement under another holding delay", { ...sevenFields, hold_blocks: 600 }],
    ["the first period has an all-zero previous digest", { ...base, period: 0, prev_digest: "00".repeat(32), root: merkle(honest(1)).root, total: body(0, honest(1)).total, leaf_count: 1 }],
    ["an empty period", { ...base, period: 8, prev_digest: digestOf(context, fiveBody).toString("hex"), root: EMPTY.toString("hex"), total: "0", leaf_count: 0 }],
    ["before a registry exists: a zero policy id and an empty asset name", { ...sevenFields, registry_policy: "00".repeat(28), registry_name: "" }],
    ["a 32-byte asset name, which no registry has, still has an encoding", { ...sevenFields, registry_name: labelHex("long name", 32) }],
    ["the largest period and total", { ...sevenFields, period: 59651, total: ((1n << 63n) - 1n).toString(), leaf_count: 1024 }],
    ["period_eras 1 with no holding delay", { ...sevenFields, period_eras: 1, hold_blocks: 0 }],
  ];
  const digest: Vector[] = [
    ...rootCases.map(([name, input]) => ({
      name,
      input,
      expected: { preimage: rootPreimage(input).toString("hex"), digest: blake2b(rootPreimage(input), 32).toString("hex") },
    })),
    { name: "period_eras 0 has no digest", input: { ...sevenFields, period_eras: 0 }, expected: { refused: "bad-parameters" } },
  ];

  const rotate = (threshold: number, keys: string[], rotation_nonce = 0): Rotation => ({ ...nft, rotation_nonce, threshold, signers: keys });
  const allSigners = context.signers;
  const rotation: Vector[] = [
    ...(
      [
        ["three of five", rotate(3, allSigners)],
        ["one of one", rotate(1, allSigners.slice(0, 1))],
        ["the same set under the next nonce", rotate(3, allSigners, 1)],
      ] as [string, Rotation][]
    ).map(([name, input]) => ({
      name,
      input,
      expected: { preimage: rotationPreimage(input).toString("hex"), digest: blake2b(rotationPreimage(input), 32).toString("hex") },
    })),
    { name: "threshold 0", input: rotate(0, allSigners), expected: { refused: "bad-threshold" } },
    { name: "threshold above the number of signers", input: rotate(6, allSigners), expected: { refused: "bad-threshold" } },
    { name: "a signer listed twice", input: rotate(2, [allSigners[0], allSigners[0], allSigners[1]]), expected: { refused: "duplicate-signer" } },
    { name: "signers out of order", input: rotate(2, [allSigners[1], allSigners[0]]), expected: { refused: "unsorted-signers" } },
  ];

  type Pools = { pool_id: string; blocks: number }[];
  const amountInput = (rate: bigint, cap: bigint, pools: Pools, period_eras: number) => ({ period_eras, rate: rate.toString(), period_cap: cap.toString(), pools });
  const amountCase = (name: string, rate: bigint, cap: bigint, pools: Pools, period_eras = 5): Vector => ({
    name,
    input: amountInput(rate, cap, pools, period_eras),
    expected: leavesFor(pools, rate, cap),
  });
  const three = poolsOf(3);
  const rawThree = three.reduce((sum, pool) => sum + BigInt(pool.blocks) * RATE, 0n);
  const dust: Pools = [{ pool_id: cold[0].pool_id, blocks: 1 }, { pool_id: cold[1].pool_id, blocks: 71999 }];
  const SIX_DECIMALS = 1_000_000n;
  const amounts: Vector[] = [
    amountCase("rate times blocks, under the cap", RATE, CAP, three),
    amountCase("pools given out of order are sorted by pool id", RATE, CAP, [three[2], three[0], three[1]]),
    amountCase("a total equal to the cap is not scaled", RATE, rawThree, three),
    amountCase("one unit over the cap scales every leaf down, rounding down", RATE, rawThree - 1n, three),
    amountCase("cap reached: the residue stays in the treasury", RATE, 10_000_000_007n, poolsOf(5)),
    amountCase("a pool with zero blocks is omitted", RATE, CAP, [three[0], { pool_id: three[1].pool_id, blocks: 0 }, three[2]]),
    amountCase("no pool authored a block", RATE, CAP, [{ pool_id: three[0].pool_id, blocks: 0 }]),
    amountCase("a leaf scaled down to zero is kept beside one that is paid", 1n, 2n, dust),
    amountCase("every amount rounds to zero: the leaves are kept and nothing is paid", 1n, 1n, dust),
    amountCase("one pool authors a whole period", RATE, CAP, [{ pool_id: cold[0].pool_id, blocks: 72000 }]),
    amountCase("5 cMATRA per block with six decimals: a whole period is exactly the cap", 5n * SIX_DECIMALS, 360_000n * SIX_DECIMALS, [
      { pool_id: cold[0].pool_id, blocks: 48000 }, { pool_id: cold[1].pool_id, blocks: 24000 },
    ]),
    amountCase("period_eras 1: one pool authors the whole era", RATE, CAP, [{ pool_id: cold[0].pool_id, blocks: 14400 }], 1),
    { name: "a pool listed twice", input: amountInput(RATE, CAP, [three[0], three[0]], 5), expected: { refused: "duplicate-pool" } },
    { name: "more blocks than a period holds", input: amountInput(RATE, CAP, [{ pool_id: cold[0].pool_id, blocks: 72001 }], 5), expected: { refused: "blocks-range" } },
    { name: "period_eras 1: more blocks than one era", input: amountInput(RATE, CAP, [{ pool_id: cold[0].pool_id, blocks: 14401 }], 1), expected: { refused: "blocks-range" } },
  ];

  type Parameters = { period_eras: number; hold_blocks: number };
  const MAINNET: Parameters = { period_eras: 5, hold_blocks: 14400 };
  const ONE_ERA: Parameters = { period_eras: 1, hold_blocks: 14400 };
  const NO_HOLD: Parameters = { period_eras: 1, hold_blocks: 0 };
  const prefix = (p: Parameters) =>
    p === MAINNET ? "" : p === ONE_ERA ? "period_eras 1: " : "period_eras 1 and no holding delay: ";
  const bounds = (p: Parameters, index: number) => {
    const blocks = ERA_LENGTH * p.period_eras;
    return {
      first_block: blocks * index + 1,
      last_block: blocks * (index + 1),
      first_era: p.period_eras * index,
      last_era: p.period_eras * (index + 1) - 1,
      hold_block: blocks * (index + 1) + p.hold_blocks,
    };
  };
  const lastPeriod = (p: Parameters) => Math.floor((MAX_BLOCK - p.hold_blocks) / (ERA_LENGTH * p.period_eras)) - 1;
  const boundsCase = (p: Parameters, index: number): Vector => ({
    name: `${prefix(p)}bounds of period ${index}`,
    input: { op: "bounds", ...p, period: index },
    expected: bounds(p, index),
  });
  const pastCase = (p: Parameters): Vector => ({
    name: `${prefix(p)}period ${lastPeriod(p) + 1} has no hold block within u32`,
    input: { op: "bounds", ...p, period: lastPeriod(p) + 1 },
    expected: { refused: "period-range" },
  });
  const locateCase = (p: Parameters, block: number): Vector => ({
    name: `${prefix(p)}block ${block}`,
    input: { op: "locate", ...p, block },
    expected: { era: Math.floor((block - 1) / ERA_LENGTH), period: Math.floor((block - 1) / (ERA_LENGTH * p.period_eras)) },
  });
  const buildableCase = (p: Parameters, index: number, finalized_head: number): Vector => ({
    name: `${prefix(p)}period ${index} with finalized head ${finalized_head}`,
    input: { op: "buildable", ...p, period: index, finalized_head },
    expected: { buildable: finalized_head >= bounds(p, index).hold_block },
  });
  const badParameters = (name: string, p: Parameters): Vector => ({
    name,
    input: { op: "bounds", ...p, period: 0 },
    expected: { refused: "bad-parameters" },
  });
  const period: Vector[] = [
    ...[0, 1, 7, lastPeriod(MAINNET)].map((index) => boundsCase(MAINNET, index)),
    pastCase(MAINNET),
    { name: "the genesis block is in no period", input: { op: "locate", ...MAINNET, block: 0 }, expected: { refused: "no-period" } },
    ...[1, 14400, 14401, 72000, 72001, 576000, 576001, MAX_BLOCK].map((block) => locateCase(MAINNET, block)),
    ...([[0, 86399], [0, 86400], [7, 590399], [7, 590400], [7, 576000]] as [number, number][]).map(([index, head]) => buildableCase(MAINNET, index, head)),
    ...[0, 38, lastPeriod(ONE_ERA)].map((index) => boundsCase(ONE_ERA, index)),
    pastCase(ONE_ERA),
    ...[1, 14400, 14401, 72001, MAX_BLOCK].map((block) => locateCase(ONE_ERA, block)),
    ...([[38, 575999], [38, 576000], [38, 561600]] as [number, number][]).map(([index, head]) => buildableCase(ONE_ERA, index, head)),
    ...[0, lastPeriod(NO_HOLD)].map((index) => boundsCase(NO_HOLD, index)),
    pastCase(NO_HOLD),
    ...([[0, 14399], [0, 14400]] as [number, number][]).map(([index, head]) => buildableCase(NO_HOLD, index, head)),
    badParameters("period_eras 0", { period_eras: 0, hold_blocks: 14400 }),
    badParameters("a period longer than the u32 block range", { period_eras: 298262, hold_blocks: 0 }),
    badParameters("a holding delay that does not fit u32", { period_eras: 5, hold_blocks: 2 ** 32 }),
  ];

  const potScript = labelHex("pot script hash", 28);
  const paymentKey = labelHex("beneficiary payment key", 28);
  const stakeHash = labelHex("beneficiary stake credential", 28);
  const authorization = (beneficiary: Beneficiary, index = 2, claimPeriod = 7): ClaimAuthorization => ({
    pot_script_hash: potScript,
    registry_policy: nft.registry_policy,
    registry_name: nft.registry_name,
    period: claimPeriod,
    index,
    beneficiary,
  });
  const claimMessageCase = (name: string, presented: ClaimAuthorization, signed: ClaimAuthorization = presented): Vector => {
    const holder = cold[presented.index];
    return {
      name,
      input: { ...presented, cold_vkey: holder.vkey, signature: sign(null, claimMessageBytes(signed), holder.key).toString("hex") },
      expected: {
        beneficiary_encoding: beneficiaryBytes(presented.beneficiary).toString("hex"),
        message: claimMessageBytes(presented).toString("hex"),
        pool_id: holder.pool_id,
        signature_valid: presented === signed,
      },
    };
  };
  const enterprise: Beneficiary = { payment_key_hash: paymentKey, stake: null };
  const withStakeKey: Beneficiary = { payment_key_hash: paymentKey, stake: { kind: "key", hash: stakeHash } };
  const claimMessage: Vector[] = [
    claimMessageCase("a beneficiary with no stake credential", authorization(enterprise)),
    claimMessageCase("a beneficiary with a stake key", authorization(withStakeKey)),
    claimMessageCase("a beneficiary with a stake script", authorization({ payment_key_hash: paymentKey, stake: { kind: "script", hash: stakeHash } })),
    claimMessageCase("a signature for another beneficiary does not verify", authorization(enterprise), authorization(withStakeKey)),
    claimMessageCase("a signature for another period does not verify", authorization(enterprise, 2, 8), authorization(enterprise, 2, 7)),
    claimMessageCase("a signature for another leaf index does not verify", authorization(enterprise, 3), authorization(enterprise, 2)),
  ];

  const firstContext: Context = { ...context, next_period: 0, last_digest: "00".repeat(32) };
  const afterFive: Context = { ...context, next_period: 8, last_digest: digestOf(context, fiveBody).toString("hex") };
  const tightContext: Context = { ...context, period_cap: "10000000007" };
  const tightBody = body(7, leavesFor(poolsOf(5), RATE, 10_000_000_007n).leaves);
  const dustContext: Context = { ...context, rate: "1", period_cap: "1" };
  const dustBody = body(7, leavesFor(dust, 1n, 1n).leaves);
  const mixedContext: Context = { ...context, rate: "1", period_cap: "2" };
  const mixedLeaves = leavesFor(dust, 1n, 2n).leaves;
  const eraContext: Context = { ...context, ...ONE_ERA, next_period: 38 };
  const eraBody = body(38, leavesFor([{ pool_id: cold[0].pool_id, blocks: 9000 }, { pool_id: cold[1].pool_id, blocks: 5400 }], RATE, CAP).leaves, ONE_ERA);
  const { signers: _signers, threshold: _threshold, ...unsignedContext } = context;
  const statementCase = (name: string, ctx: Context, b: Body, by?: number[]): Vector => ({
    name,
    input: { context: ctx, statement: seal(ctx, b, by) },
    expected: outcomeOf(ctx, b),
  });
  const statement: Vector[] = [
    statementCase("period 7, five pools, three of five signers", context, fiveBody),
    statementCase("the same statement signed by all five", context, fiveBody, [0, 1, 2, 3, 4]),
    statementCase("the first period, one pool", firstContext, body(0, honest(1))),
    statementCase("an empty period", afterFive, body(8, [])),
    statementCase("a period scaled down to the cap", tightContext, tightBody),
    statementCase("every amount rounds to zero", dustContext, dustBody),
    statementCase("one leaf rounds to zero beside one that is paid", mixedContext, body(7, mixedLeaves)),
    statementCase("period_eras 1: period 38, two pools", eraContext, eraBody),
    {
      name: "no signer set is known: every check but the signatures",
      input: { context: unsignedContext, statement: { ...fiveBody, signatures: [] } },
      expected: outcomeOf(context, fiveBody),
    },
  ];

  const pot = (leaves: Leaf[], claimed: number[]) => ({
    root: merkle(leaves).root,
    leaf_count: leaves.length,
    remaining: leaves.filter((l) => !claimed.includes(l.index)).reduce((sum, l) => sum + BigInt(l.amount), 0n).toString(),
    claimed: bitmap(leaves.length, claimed),
  });
  const claimOf = (leaves: Leaf[], index: number) => ({ ...leaves[index], proof: merkle(leaves).proofs[index] });
  const claimCase = (name: string, leaves: Leaf[], claimed: number[], index: number): Vector => ({
    name,
    input: { pot: pot(leaves, claimed), claim: claimOf(leaves, index) },
    expected: { remaining_after: pot(leaves, [...claimed, index]).remaining, claimed_after: bitmap(leaves.length, [...claimed, index]) },
  });
  const claim: Vector[] = [
    claimCase("the first claim of five", five, [], 0),
    claimCase("the padded right edge of five", five, [0, 1], 4),
    claimCase("the last claim empties the pot", five, [0, 1, 2, 4], 3),
    claimCase("a single leaf needs no proof", honest(1), [], 0),
    claimCase("a full tree of eight", honest(8), [3], 7),
    claimCase("three leaves, the middle one", honest(3), [], 1),
    claimCase("the paid leaf beside one that rounds to zero", mixedLeaves, [], 1),
  ];

  const redeemerOf = (signedUnder: Context, b: Body, by?: number[]) => {
    const { root, total, leaf_count, signatures } = seal(signedUnder, b, by);
    return { root, total, leaf_count, signatures };
  };
  const postCase = (name: string, registry: Context, b: Body): Vector => ({
    name,
    input: { registry, redeemer: redeemerOf(registry, b) },
    expected: {
      next_period: registry.next_period + 1,
      last_digest: digestOf(registry, b).toString("hex"),
      pot: b.total === "0" ? null : { period: registry.next_period, root: b.root, leaf_count: b.leaf_count, remaining: b.total, claimed: bitmap(b.leaf_count, []) },
    },
  });
  const refusedPost = (name: string, refused: string, registry: Context, redeemer: unknown): Vector => ({
    name,
    input: { registry, redeemer },
    expected: { refused },
  });
  const emptyBody = body(8, []);
  const capBody = body(7, leavesFor(three, RATE, rawThree).leaves);
  const post: Vector[] = [
    postCase("five leaves: a pot of the total, the period advances", context, fiveBody),
    postCase("an empty period: no pot, the period advances", afterFive, emptyBody),
    postCase("every amount rounds to zero: no pot, the period advances", dustContext, dustBody),
    postCase("one leaf rounds to zero: a pot for the rest", mixedContext, body(7, mixedLeaves)),
    postCase("a total equal to the cap", { ...context, period_cap: rawThree.toString() }, capBody),
    postCase("period_eras 1: period 38", eraContext, eraBody),
    refusedPost("more leaves than MAX_LEAVES", "leaf-count", context, { ...redeemerOf(context, fiveBody), leaf_count: 1025 }),
    refusedPost("a total above the cap", "total-over-cap", { ...context, period_cap: (BigInt(fiveBody.total) - 1n).toString() }, redeemerOf(context, fiveBody)),
    refusedPost("no leaves but a total", "empty-period-total", afterFive, { ...redeemerOf(afterFive, emptyBody), total: "1" }),
    refusedPost("no leaves but a root that is not the empty hash", "empty-period-root", afterFive, { ...redeemerOf(afterFive, emptyBody), root: fiveBody.root }),
    refusedPost("two signatures where three are needed", "insufficient-signatures", context, redeemerOf(context, fiveBody, [0, 1])),
    refusedPost("signatures made for the period after", "bad-signature", context, redeemerOf(context, body(8, five))),
    refusedPost("signatures made under period_eras 1", "bad-signature", context, redeemerOf({ ...context, period_eras: 1 }, fiveBody)),
    refusedPost("signatures made under another holding delay", "bad-signature", context, redeemerOf({ ...context, hold_blocks: 600 }, fiveBody)),
    refusedPost("a registry whose threshold is 0", "bad-threshold", { ...context, threshold: 0 }, { ...redeemerOf(context, fiveBody), signatures: [] }),
  ];

  const CMATRA = `${labelHex("cmatra policy", 28)}.${Buffer.from("cMATRA").toString("hex")}`;
  const OTHER = `${labelHex("another policy", 28)}.${Buffer.from("other").toString("hex")}`;
  const NFT_UNIT = `${nft.registry_policy}.${nft.registry_name}`;
  const registryHeld = { lovelace: "50000000", assets: { [NFT_UNIT]: "1" } };
  const potHeld = { lovelace: "5000000", assets: { [CMATRA]: "1000" } };
  const valueCase = (name: string, input: object, refused?: string): Vector => ({
    name,
    input,
    expected: refused === undefined ? { accepted: true } : { refused },
  });
  const registryValue = (after: object) => ({ rule: "registry", before: registryHeld, after });
  const potValue = (amount: string, after: object, before: object = potHeld) => ({ rule: "pot", cmatra: CMATRA, amount, before, after });
  const treasuryValue = (pot_lovelace: string, given: string) => ({
    rule: "treasury",
    pot_lovelace,
    before: { lovelace: "900000000", assets: {} },
    after: { lovelace: (900_000_000n - BigInt(given)).toString(), assets: {} },
  });
  const value: Vector[] = [
    valueCase("registry: the same value", registryValue(registryHeld)),
    valueCase("registry: lovelace added", registryValue({ ...registryHeld, lovelace: "60000000" })),
    valueCase("registry: one lovelace removed", registryValue({ ...registryHeld, lovelace: "49999999" }), "lovelace-removed"),
    valueCase("registry: the NFT left out", registryValue({ lovelace: "50000000", assets: {} }), "asset-changed"),
    valueCase("registry: another asset added", registryValue({ lovelace: "50000000", assets: { [NFT_UNIT]: "1", [OTHER]: "1" } }), "asset-changed"),
    valueCase("registry: a second NFT unit", registryValue({ lovelace: "50000000", assets: { [NFT_UNIT]: "2" } }), "asset-changed"),
    valueCase("pot: cMATRA less the amount, the same lovelace", potValue("400", { lovelace: "5000000", assets: { [CMATRA]: "600" } })),
    valueCase("pot: lovelace added in a claim", potValue("400", { lovelace: "7000000", assets: { [CMATRA]: "600" } })),
    valueCase("pot: the last claim leaves lovelace only", potValue("1000", { lovelace: "5000000", assets: {} })),
    valueCase("pot: one lovelace removed", potValue("400", { lovelace: "4999999", assets: { [CMATRA]: "600" } }), "lovelace-removed"),
    valueCase("pot: one cMATRA unit too few kept", potValue("400", { lovelace: "5000000", assets: { [CMATRA]: "599" } }), "cmatra-mismatch"),
    valueCase("pot: one cMATRA unit too many kept", potValue("400", { lovelace: "5000000", assets: { [CMATRA]: "601" } }), "cmatra-mismatch"),
    valueCase("pot: another asset in the continuing output", potValue("400", { lovelace: "5000000", assets: { [CMATRA]: "600", [OTHER]: "1" } }), "other-asset"),
    valueCase(
      "pot: another asset carried over from the input",
      potValue("400", { lovelace: "5000000", assets: { [CMATRA]: "600", [OTHER]: "7" } }, { lovelace: "5000000", assets: { [CMATRA]: "1000", [OTHER]: "7" } }),
      "other-asset",
    ),
    valueCase("treasury: a pot at the ledger minimum takes its lovelace from the treasury", treasuryValue("3000000", "3000000")),
    valueCase("treasury: the poster pays for the pot", treasuryValue("3000000", "0")),
    valueCase("treasury: a pot above MAX_POT_LOVELACE takes MAX_POT_LOVELACE and no more", treasuryValue("9000000", "5000000")),
    valueCase("treasury: one lovelace more than MAX_POT_LOVELACE leaves", treasuryValue("9000000", "5000001"), "treasury-lovelace"),
    valueCase("treasury: one lovelace more than the pot holds leaves", treasuryValue("3000000", "3000001"), "treasury-lovelace"),
    valueCase("treasury: an empty period takes nothing", treasuryValue("0", "0")),
    valueCase("treasury: an empty period takes one lovelace", treasuryValue("0", "1"), "treasury-lovelace"),
  ];

  const T0 = 1_795_000_000_000n;
  const [CLAIM_DELAY, CLAIM_WINDOW, ROTATION_DELAY, HOUR] = [172_800_000n, 15_552_000_000n, 604_800_000n, 3_600_000n];
  const OPEN = T0 + HOUR + CLAIM_DELAY;
  const EXPIRY = OPEN + CLAIM_WINDOW;
  const EFFECTIVE = T0 + HOUR + ROTATION_DELAY;
  const text = (at: bigint | null) => (at === null ? null : at.toString());
  const timeCase = (name: string, input: Record<string, string | null>, expected: object): Vector => ({ name, input, expected });
  const accepted = { accepted: true };
  const posting = (lo: bigint | null, hi: bigint | null) => ({ op: "post", lo: text(lo), hi: text(hi), claim_delay_ms: text(CLAIM_DELAY), claim_window_ms: text(CLAIM_WINDOW) });
  const proposing = (lo: bigint | null, hi: bigint | null) => ({ op: "propose", lo: text(lo), hi: text(hi), rotation_delay_ms: text(ROTATION_DELAY) });
  const claiming = (lo: bigint | null, hi: bigint | null) => ({ op: "claim", lo: text(lo), hi: text(hi), open_time: text(OPEN), expiry: text(EXPIRY) });
  const time: Vector[] = [
    timeCase("post: the pot opens claim_delay_ms after the upper bound", posting(T0, T0 + HOUR), { open_time: text(OPEN), expiry: text(EXPIRY) }),
    timeCase("post: a validity interval one millisecond too long", posting(T0, T0 + HOUR + 1n), { refused: "validity-too-long" }),
    timeCase("post: no lower bound", posting(null, T0 + HOUR), { refused: "unbounded" }),
    timeCase("post: no upper bound", posting(T0, null), { refused: "unbounded" }),
    timeCase("propose: the rotation takes effect rotation_delay_ms after the upper bound", proposing(T0, T0 + HOUR), { effective_time: text(EFFECTIVE) }),
    timeCase("propose: a validity interval one millisecond too long", proposing(T0, T0 + HOUR + 1n), { refused: "validity-too-long" }),
    timeCase("propose: no upper bound", proposing(T0, null), { refused: "unbounded" }),
    timeCase("claim: lower bound at the open time, upper bound one millisecond before expiry", claiming(OPEN, EXPIRY - 1n), accepted),
    timeCase("claim: lower bound one millisecond before the open time", claiming(OPEN - 1n, EXPIRY - 1n), { refused: "not-open" }),
    timeCase("claim: upper bound at expiry", claiming(OPEN, EXPIRY), { refused: "window-closed" }),
    timeCase("claim: no upper bound", claiming(OPEN, null), { refused: "unbounded" }),
    timeCase("claim: no lower bound", claiming(null, EXPIRY - 1n), { refused: "unbounded" }),
    timeCase("cancel: upper bound one millisecond before the open time", { op: "cancel", hi: text(OPEN - 1n), open_time: text(OPEN) }, accepted),
    timeCase("cancel: upper bound at the open time", { op: "cancel", hi: text(OPEN), open_time: text(OPEN) }, { refused: "already-open" }),
    timeCase("cancel: no upper bound", { op: "cancel", hi: null, open_time: text(OPEN) }, { refused: "unbounded" }),
    timeCase("expire: lower bound at expiry", { op: "expire", lo: text(EXPIRY), expiry: text(EXPIRY) }, accepted),
    timeCase("expire: lower bound one millisecond before expiry", { op: "expire", lo: text(EXPIRY - 1n), expiry: text(EXPIRY) }, { refused: "not-expired" }),
    timeCase("expire: no lower bound", { op: "expire", lo: null, expiry: text(EXPIRY) }, { refused: "unbounded" }),
    timeCase("activate: lower bound at the effective time", { op: "activate", lo: text(EFFECTIVE), effective_time: text(EFFECTIVE) }, accepted),
    timeCase("activate: lower bound one millisecond early", { op: "activate", lo: text(EFFECTIVE - 1n), effective_time: text(EFFECTIVE) }, { refused: "not-effective" }),
    timeCase("activate: no lower bound", { op: "activate", lo: null, effective_time: text(EFFECTIVE) }, { refused: "unbounded" }),
    timeCase("veto: upper bound one millisecond before the effective time", { op: "veto", hi: text(EFFECTIVE - 1n), effective_time: text(EFFECTIVE) }, accepted),
    timeCase("veto: upper bound at the effective time", { op: "veto", hi: text(EFFECTIVE), effective_time: text(EFFECTIVE) }, { refused: "already-effective" }),
    timeCase("veto: no upper bound", { op: "veto", hi: null, effective_time: text(EFFECTIVE) }, { refused: "unbounded" }),
  ];

  const script = (name: string): Address => ({ payment: { kind: "script", hash: labelHex(name, 28) }, stake: null });
  const treasuryAddress = script("treasury script hash");
  const potAddress: Address = { payment: { kind: "script", hash: potScript }, stake: null };
  const guardians = Array.from({ length: 3 }, (_, i) => labelHex(`guardian key hash ${i}`, 28)).sort();
  const mintDatum: RegistryDatum = {
    version: 2,
    genesis_hash: nft.genesis_hash,
    cmatra_policy: labelHex("cmatra policy", 28),
    cmatra_name: Buffer.from("cMATRA").toString("hex"),
    treasury: treasuryAddress,
    pot: potAddress,
    rate: RATE.toString(),
    period_cap: CAP.toString(),
    claim_delay_ms: CLAIM_DELAY.toString(),
    claim_window_ms: CLAIM_WINDOW.toString(),
    rotation_delay_ms: ROTATION_DELAY.toString(),
    guardians,
    guardian_threshold: 2,
    signers: allSigners,
    threshold: 3,
    next_period: 0,
    last_digest: "00".repeat(32),
    rotation_nonce: 0,
    pending: null,
    period_eras: 5,
    hold_blocks: 14400,
  };
  const freshPot: PotDatum = {
    registry_policy: nft.registry_policy,
    registry_name: nft.registry_name,
    period: 7,
    root: fiveBody.root,
    leaf_count: 5,
    remaining: fiveBody.total,
    claimed: bitmap(5, []),
    open_time: OPEN.toString(),
    expiry: EXPIRY.toString(),
    cmatra_policy: mintDatum.cmatra_policy,
    cmatra_name: mintDatum.cmatra_name,
    treasury: treasuryAddress,
    guardians,
    guardian_threshold: 2,
  };
  const keyAddress = (stake: Address["stake"]): Address => ({ payment: { kind: "key", hash: paymentKey }, stake });
  const postRedeemer = { name: "PostRoot", ...redeemerOf(context, fiveBody) };
  const nextSet = allSigners.slice(1);
  const proposeRedeemer = {
    name: "ProposeRotation",
    signers: nextSet,
    threshold: 2,
    signatures: signaturesOver(blake2b(rotationPreimage(rotate(2, nextSet)), 32), [0, 1, 2]),
  };
  const claimRedeemer = (leaves: Leaf[], index: number, beneficiary: Address, signed: boolean) => {
    const { kind: _kind, ...fields } = claimOf(leaves, index);
    const stake = beneficiary.stake === null ? null : { kind: beneficiary.stake.kind, hash: beneficiary.stake.hash };
    const message = claimMessageBytes(authorization({ payment_key_hash: beneficiary.payment.hash, stake }, index));
    return {
      name: "Claim",
      ...fields,
      beneficiary,
      authorization: signed ? { cold_vkey: cold[index].vkey, signature: sign(null, message, cold[index].key).toString("hex") } : null,
    };
  };
  type Claim = ReturnType<typeof claimRedeemer>;
  const typed = (name: string, type: string, shown: unknown, data: PlutusData): Vector => ({
    name,
    input: { type, value: shown },
    expected: { data: detailed(data), cbor: cborData(data).toString("hex") },
  });
  const addressCase = (name: string, a: Address) => typed(name, "address", a, address(a));
  const datumCase = (name: string, d: RegistryDatum) => typed(name, "registry-datum", d, registryDatum(d));
  const potCase = (name: string, d: PotDatum) => typed(name, "pot-datum", d, potDatum(d));
  const claimData = (c: Claim) =>
    con(
      0,
      whole(c.index), hex(c.pool_id), whole(c.blocks), whole(c.amount), byteList(c.proof), address(c.beneficiary),
      c.authorization === null ? con(0) : con(1, hex(c.authorization.cold_vkey), hex(c.authorization.signature)),
    );
  const claimDataCase = (name: string, c: Claim) => typed(name, "pot-redeemer", c, claimData(c));
  const seed = { transaction_id: labelHex("seed transaction", 32), output_index: 1 };
  const plutusData: Vector[] = [
    addressCase("a key address with no stake credential", keyAddress(null)),
    addressCase("a key address with a stake key", keyAddress({ kind: "key", hash: stakeHash })),
    addressCase("a key address with a stake script", keyAddress({ kind: "script", hash: stakeHash })),
    addressCase("a script address with no stake credential", potAddress),
    addressCase("a script address with a stake script", { ...treasuryAddress, stake: { kind: "script", hash: stakeHash } }),
    typed("the seed output reference the registry is parameterized by", "output-reference", seed, con(0, hex(seed.transaction_id), whole(seed.output_index))),
    datumCase("the registry datum at mint", mintDatum),
    datumCase("the registry datum after seven posts", { ...mintDatum, next_period: 7, last_digest: context.last_digest }),
    datumCase("the registry datum with a rotation pending", {
      ...mintDatum,
      next_period: 7,
      last_digest: context.last_digest,
      pending: { signers: nextSet, threshold: 2, effective_time: EFFECTIVE.toString() },
    }),
    datumCase("the registry datum of a deployment with period_eras 1", { ...mintDatum, period_eras: 1, hold_blocks: 600 }),
    typed("PostRoot with three signatures", "registry-redeemer", postRedeemer, con(0, hex(postRedeemer.root), whole(postRedeemer.total), whole(postRedeemer.leaf_count), pairs(postRedeemer.signatures))),
    typed("ProposeRotation", "registry-redeemer", proposeRedeemer, con(1, byteList(proposeRedeemer.signers), whole(proposeRedeemer.threshold), pairs(proposeRedeemer.signatures))),
    typed("ActivateRotation", "registry-redeemer", { name: "ActivateRotation" }, con(2)),
    typed("VetoRotation", "registry-redeemer", { name: "VetoRotation" }, con(3)),
    potCase("the pot datum a post creates", freshPot),
    potCase("the pot datum after leaves 0 and 4 are claimed", { ...freshPot, ...pot(five, [0, 4]) }),
    potCase("a pot datum of 1024 leaves, whose bitmap is longer than one chunk", { ...freshPot, leaf_count: 1024, claimed: bitmap(1024, [0, 1023]) }),
    claimDataCase("Claim authorized by a required signer", claimRedeemer(five, 2, keyAddress(null), false)),
    claimDataCase("Claim authorized by a signed message, to an address with a stake key", claimRedeemer(five, 2, keyAddress({ kind: "key", hash: stakeHash }), true)),
    claimDataCase("Claim of a single leaf, whose proof is empty", claimRedeemer(honest(1), 0, keyAddress(null), false)),
    typed("Expire", "pot-redeemer", { name: "Expire" }, con(1)),
    typed("Cancel", "pot-redeemer", { name: "Cancel" }, con(2)),
  ];

  const home = { payment: { kind: "script", hash: nft.registry_policy }, other_assets: 0, reference_script: false };
  const mintInput = (change: object = {}, datum: object = {}) => ({
    policy: nft.registry_policy,
    seed_spent: true,
    minted: { [nft.registry_name]: "1" },
    home,
    ...change,
    datum: { ...mintDatum, ...datum },
  });
  const mintCase = (name: string, input: object, refused?: string): Vector => ({
    name,
    input,
    expected: refused === undefined ? { accepted: true } : { refused },
  });
  const manyGuardians = Array.from({ length: 17 }, (_, i) => labelHex(`guardian key hash ${i}`, 28)).sort();
  const registryMint: Vector[] = [
    mintCase("a well-formed mint", mintInput()),
    mintCase("a deployment with period_eras 1 and no holding delay", mintInput({}, { period_eras: 1, hold_blocks: 0 })),
    mintCase("a registry that starts at a later period", mintInput({}, { next_period: 38 })),
    mintCase("the seed output is not spent", mintInput({ seed_spent: false }), "seed-not-spent"),
    mintCase("two units minted", mintInput({ minted: { [nft.registry_name]: "2" } }), "bad-mint"),
    mintCase("another asset name", mintInput({ minted: { [Buffer.from("registry").toString("hex")]: "1" } }), "bad-mint"),
    mintCase("a second token under the policy", mintInput({ minted: { [nft.registry_name]: "1", "00": "1" } }), "bad-mint"),
    mintCase("the NFT is sent to a key address", mintInput({ home: { ...home, payment: { kind: "key", hash: paymentKey } } }), "not-at-registry"),
    mintCase("the NFT is sent to another script", mintInput({ home: { ...home, payment: { kind: "script", hash: potScript } } }), "not-at-registry"),
    mintCase("the registry output holds another asset", mintInput({ home: { ...home, other_assets: 1 } }), "extra-asset"),
    mintCase("the registry output carries a reference script", mintInput({ home: { ...home, reference_script: true } }), "reference-script"),
    mintCase("the revision 1 datum version", mintInput({}, { version: 1 }), "bad-version"),
    mintCase("a 31-byte genesis hash", mintInput({}, { genesis_hash: nft.genesis_hash.slice(2) }), "bad-datum-bytes"),
    mintCase("a 33-byte cMATRA asset name", mintInput({}, { cmatra_name: "aa".repeat(33) }), "bad-datum-bytes"),
    mintCase("a rate above MAX_AMOUNT", mintInput({}, { rate: (1n << 63n).toString() }), "bad-rate"),
    mintCase("a cap above MAX_AMOUNT", mintInput({}, { period_cap: (1n << 63n).toString() }), "bad-period-cap"),
    mintCase("a negative claim delay", mintInput({}, { claim_delay_ms: "-1" }), "bad-delay"),
    mintCase("guardians out of order", mintInput({}, { guardians: [guardians[1], guardians[0], guardians[2]] }), "bad-guardians"),
    mintCase("a guardian listed twice", mintInput({}, { guardians: [guardians[0], guardians[0]] }), "bad-guardians"),
    mintCase("sixteen guardians", mintInput({}, { guardians: manyGuardians.slice(0, 16) })),
    mintCase("more guardians than MAX_GUARDIANS", mintInput({}, { guardians: manyGuardians }), "bad-guardians"),
    mintCase("guardian threshold 0", mintInput({}, { guardian_threshold: 0 }), "bad-guardian-threshold"),
    mintCase("guardian threshold above the number of guardians", mintInput({}, { guardian_threshold: 4 }), "bad-guardian-threshold"),
    mintCase("signer threshold 0", mintInput({}, { threshold: 0 }), "bad-threshold"),
    mintCase("signers out of order", mintInput({}, { signers: [allSigners[1], allSigners[0]], threshold: 1 }), "unsorted-signers"),
    mintCase("a first period that does not fit u32", mintInput({}, { next_period: 2 ** 32 }), "bad-next-period"),
    mintCase("a last digest that is not zero", mintInput({}, { last_digest: context.last_digest }), "nonzero-digest"),
    mintCase("a rotation nonce that is not zero", mintInput({}, { rotation_nonce: 1 }), "nonzero-nonce"),
    mintCase("a rotation already pending", mintInput({}, { pending: { signers: nextSet, threshold: 2, effective_time: EFFECTIVE.toString() } }), "pending-rotation"),
    mintCase("period_eras 0", mintInput({}, { period_eras: 0 }), "bad-parameters"),
    mintCase("a holding delay that does not fit u32", mintInput({}, { hold_blocks: 2 ** 32 }), "bad-parameters"),
  ];

  const evidenceFor = (b: Body): Evidence => {
    const within = bounds(b, b.period);
    const paid = b.leaves.reduce((sum, l) => sum + l.blocks, 0);
    const slot = 299_000_000 + within.last_block;
    return {
      first_block: within.first_block,
      last_block: within.last_block,
      last_block_hash: labelHex(`block ${within.last_block}`, 32),
      finalized_head: { number: within.hold_block, hash: labelHex(`block ${within.hold_block}`, 32) },
      snapshot_time_ms: (BigInt(slot) * 6000n).toString(),
      cardano_snapshot: { slot: 128_000_000 + b.period, block_hash: labelHex(`cardano block for period ${b.period}`, 32) },
      blocks_paid: paid,
      blocks_unpaid: within.last_block - within.first_block + 1 - paid,
    };
  };
  const fileOf = (ctx: Context, b: Body, by: number[] = []): StatementFile => ({
    version: 2,
    genesis_hash: ctx.genesis_hash,
    registry_policy: ctx.registry_policy,
    registry_name: ctx.registry_name,
    period_eras: ctx.period_eras,
    hold_blocks: ctx.hold_blocks,
    period: b.period,
    prev_digest: ctx.last_digest,
    rate: ctx.rate,
    period_cap: ctx.period_cap,
    leaves: b.leaves,
    leaf_count: b.leaf_count,
    root: b.root,
    total: b.total,
    digest: digestOf(ctx, b).toString("hex"),
    evidence: evidenceFor(b),
    signatures: seal(ctx, b, by).signatures,
  });
  const fileCase = (name: string, file: StatementFile): Vector => ({ name, input: { statement: file }, expected: { text: statementText(file) } });
  const interim: Context = { ...context, registry_policy: "00".repeat(28), registry_name: "" };
  const fiveFile = fileOf(context, fiveBody);
  const statementFile: Vector[] = [
    fileCase("period 7 as the builder writes it, unsigned", fiveFile),
    fileCase("the same statement with three signatures", fileOf(context, fiveBody, [0, 1, 2])),
    fileCase("an empty period", fileOf(afterFive, emptyBody)),
    fileCase("every amount rounds to zero", fileOf(dustContext, dustBody)),
    fileCase("period_eras 1: period 38", fileOf(eraContext, eraBody)),
    fileCase("before a registry exists", fileOf(interim, fiveBody)),
    { name: "a statement with a key this version does not define has no file", input: { statement: { ...fiveFile, note: "" } }, expected: { refused: "not-canonical" } },
  ];

  const interimFields = (ctx: Context, b: Body) => {
    const fields: RootFields = {
      genesis_hash: ctx.genesis_hash, registry_policy: ctx.registry_policy, registry_name: ctx.registry_name,
      period_eras: ctx.period_eras, hold_blocks: ctx.hold_blocks,
      period: b.period, prev_digest: ctx.last_digest, root: b.root, total: b.total, leaf_count: b.leaf_count,
    };
    return { ...fields, digest: blake2b(rootPreimage(fields), 32).toString("hex") };
  };
  const deploymentOnly: Deployment = { ...nft, registry_policy: "00".repeat(28), registry_name: "", period_eras: 5, hold_blocks: 14400 };
  const previous38 = interimFields({ ...interim, last_digest: "00".repeat(32) }, body(38, honest(2)));
  const sequenceCase = (name: string, input: object, expected: object): Vector => ({
    name,
    input: { deployment: deploymentOnly, first_period: 38, previous: null, registry: null, ...input },
    expected,
  });
  const zero = { prev_digest: "00".repeat(32) };
  const chained = { prev_digest: previous38.digest };
  const sequence: Vector[] = [
    sequenceCase("the first period chains from zero bytes", { period: 38 }, zero),
    sequenceCase("the next period chains from the previous statement file", { period: 39, previous: previous38 }, chained),
    sequenceCase("a registry that agrees with the files", { period: 39, previous: previous38, registry: { next_period: 39, last_digest: previous38.digest } }, chained),
    sequenceCase("a registry at its first period", { period: 38, registry: { next_period: 38, last_digest: "00".repeat(32) } }, zero),
    sequenceCase("a period before the first", { period: 37 }, { refused: "wrong-period" }),
    sequenceCase("the previous period has not been built", { period: 39 }, { refused: "wrong-period" }),
    sequenceCase("the file for the previous period holds an older period", { period: 40, previous: previous38 }, { refused: "wrong-prev-digest" }),
    sequenceCase("the previous file was built under period_eras 1", { period: 39, previous: interimFields({ ...interim, period_eras: 1, last_digest: "00".repeat(32) }, body(38, honest(2))) }, { refused: "wrong-prev-digest" }),
    sequenceCase("the previous file belongs to a registry", { period: 39, previous: interimFields({ ...context, last_digest: "00".repeat(32) }, body(38, honest(2))) }, { refused: "wrong-prev-digest" }),
    sequenceCase("the previous file does not hash to its digest", { period: 39, previous: { ...previous38, total: "1" } }, { refused: "wrong-prev-digest" }),
    sequenceCase("the registry expects another period", { period: 39, previous: previous38, registry: { next_period: 40, last_digest: previous38.digest } }, { refused: "wrong-period" }),
    sequenceCase("the registry holds another digest", { period: 39, previous: previous38, registry: { next_period: 39, last_digest: context.last_digest } }, { refused: "wrong-prev-digest" }),
  ];

  const seats = Array.from({ length: 4 }, (_, i): Seat => ({
    cross_chain: `02${labelHex(`cross-chain key ${i}`, 32)}`,
    aura: labelHex(`aura key ${i}`, 32),
    grandpa: labelHex(`grandpa key ${i}`, 32),
  }));
  const setOf = (members: Seat[]): AuthoritySet => ({ authorities: members.map((seat) => seat.aura), committee: members });
  const [firstSet, secondSet] = [setOf(seats.slice(0, 3)), setOf(seats.slice(1))];
  const mainChain: MainChain = {
    genesis_utxo: { tx_hash: labelHex("genesis utxo", 32), index: 1 },
    committee_candidate_address: "addr_test1wz5qc7fk2pat0058w4zwvkw35ytptej3nuc3je2kgtan5dq3rt4sc",
    permissioned_candidates_policy_id: labelHex("permissioned candidates policy", 28),
  };
  const seal64 = (number: number) => `05${Buffer.from("aura").toString("hex")}0101${labelHex(`seal of block ${number}`, 64)}`;
  const FIRST_RECORDED = 100;
  const SET_CHANGE = 105;
  const records: ReturnType<typeof recordOf>[] = [];
  const recordInputs: RecordInput[] = [];
  let parent = labelHex("block 99", 32);
  for (let number = FIRST_RECORDED; number <= 110; number += 1) {
    const header: Header = {
      number,
      parent_hash: parent,
      state_root: labelHex(`state root ${number}`, 32),
      extrinsics_root: labelHex(`extrinsics root ${number}`, 32),
      digest_logs: [slotLog(299_000_000n + BigInt(number) + (number > 103 ? 1n : 0n)), seal64(number)],
    };
    const input: RecordInput = {
      prev: records.at(-1)?.record ?? "00".repeat(32),
      header,
      set: number >= SET_CHANGE ? secondSet : firstSet,
      carries_set: number === FIRST_RECORDED || number === SET_CHANGE,
      main_chain: mainChain,
      carries_main_chain: number === FIRST_RECORDED,
    };
    recordInputs.push(input);
    records.push(recordOf(input));
    parent = records.at(-1)!.fields.hash;
  }
  const at = (number: number) => records[number - FIRST_RECORDED];
  const lines = records.map((entry) => entry.line);
  const tally = (first: number, last: number) => {
    const counts = new Map<string, number>();
    for (let number = first; number <= last; number += 1) counts.set(at(number).fields.author, (counts.get(at(number).fields.author) ?? 0) + 1);
    return [...counts].sort(([a], [b]) => Buffer.compare(hex(a), hex(b))).map(([author, blocks]) => ({ author, blocks }));
  };
  const range = (first: number, last: number, from = lines) => ({
    first_block: first,
    last_block: last,
    parent_of_first: at(first)?.fields.parent_hash ?? labelHex("block 98", 32),
    last_block_hash: at(last)?.fields.hash ?? labelHex("block past the file", 32),
    lines: from,
  });
  const covered = (first: number, last: number) => ({ records: last - first + 1, last_record: at(last).record, authored: tally(first, last) });
  const recordCase = (name: string, number: number): Vector => ({
    name,
    input: { op: "record", ...recordInputs[number - FIRST_RECORDED] },
    expected: { record: at(number).record, line: at(number).line },
  });
  const preprodHeader: Header = {
    number: 2860018,
    parent_hash: "48288870e43b76facd53f9eca403dd3a6992828f0294f8670d9989f5f0107373",
    state_root: "cb589f7ec0ee2a9124bcf42ddeef6a71e563ec0dc43e6eaec8360d3c6db3c57b",
    extrinsics_root: "842be2b69233419055fd7088e096d7c4f94e15468e9d98d1bc3436f382b94dd9",
    digest_logs: [
      "066175726120a918d61100000000",
      "066d63736880cc6855becdb651acaae7d423c9c58b7365ea775b04a5e94cd28628554c31dff5",
      "05617572610101781150a3051997333aa70377f6a3991bb0301f31d5f73377fa38b27d5e7e1e5b061c8e4333ab5698acbee43d09fb21e0c239518e9af5eedd16c4233f7adf3b8f",
    ],
  };
  const record: Vector[] = [
    { name: "the header of Materios preprod block 2860018", input: { op: "header", header: preprodHeader }, expected: { hash: hashHeader(preprodHeader), slot: slotOf(preprodHeader).toString() } },
    { name: "a header of the recorded chain", input: { op: "header", header: recordInputs[1].header }, expected: { hash: at(101).fields.hash, slot: at(101).fields.slot } },
    { name: "the digest of a set of three", input: { op: "set", set: firstSet }, expected: { digest: digestSet(firstSet) } },
    { name: "the digest of the set after one seat changed", input: { op: "set", set: secondSet }, expected: { digest: digestSet(secondSet) } },
    { name: "the digest of an empty set", input: { op: "set", set: setOf([]) }, expected: { digest: digestSet(setOf([])) } },
    { name: "the digest of the main chain configuration", input: { op: "main-chain", main_chain: mainChain }, expected: { digest: digestMainChain(mainChain) } },
    recordCase("the first record of a file carries the set and the configuration", FIRST_RECORDED),
    recordCase("a record whose set did not change carries neither", 101),
    recordCase("a record whose set changed carries the new set", SET_CHANGE),
    { name: "a period inside the file", input: { op: "chain", ...range(101, 108) }, expected: covered(101, 108) },
    { name: "a period that starts at the file's first record", input: { op: "chain", ...range(100, 104) }, expected: covered(100, 104) },
    { name: "a period that ends at the file's last record", input: { op: "chain", ...range(106, 110) }, expected: covered(106, 110) },
  ];

  const refusedStatement = (name: string, refused: string, input: unknown): Vector => ({
    name,
    input: { type: "statement", ...(input as object) },
    expected: { refused },
  });
  const refusedClaim = (name: string, refused: string, potState: unknown, c: unknown): Vector => ({
    name,
    input: { type: "claim", pot: potState, claim: c },
    expected: { refused },
  });
  const refusedFile = (name: string, refused: string, fileText: string): Vector => ({
    name,
    input: { type: "statement-file", text: fileText },
    expected: { refused },
  });
  const refusedRecords = (name: string, refused: string, input: object): Vector => ({
    name,
    input: { type: "records", ...input },
    expected: { refused },
  });
  const reindexed = (leaves: Leaf[]) => leaves.map((l, index) => ({ ...l, index }));
  const swapped = reindexed([five[1], five[0], ...five.slice(2)]);
  const duplicated = reindexed([five[0], five[0], ...five.slice(1)]);
  const reserved = five.map((l) => (l.index === 2 ? { ...l, kind: 2 } : l));
  const zeroBlocks = five.map((l) => (l.index === 1 ? { ...l, blocks: 0, amount: "0" } : l));
  const overpaid = five.map((l) => (l.index === 0 ? { ...l, amount: (BigInt(l.amount) + 1n).toString() } : l));
  const otherGenesis: Context = { ...context, genesis_hash: labelHex("another genesis", 32) };
  const otherRegistry: Context = { ...context, registry_policy: labelHex("another registry policy", 28) };
  const sealedFive = seal(context, fiveBody);
  const fivePot = pot(five, []);
  const longEra = body(38, [{ kind: 1, index: 0, pool_id: cold[0].pool_id, blocks: 14401, amount: (14401n * RATE).toString() }], ONE_ERA);

  const fiveText = statementText(fiveFile);
  const reshaped = (change: (file: any) => void, indent = 2) => {
    const file = JSON.parse(fiveText);
    change(file);
    return `${JSON.stringify(file, null, indent)}\n`;
  };
  const { version, genesis_hash: fileGenesis, ...restOfFile } = fiveFile;
  const withoutRecord = (number: number) => lines.filter((_, i) => i !== number - FIRST_RECORDED);
  const replaced = (number: number, line: string) => lines.map((existing, i) => (i === number - FIRST_RECORDED ? line : existing));
  const edited = (number: number, change: (fields: any) => void) => {
    const fields = JSON.parse(at(number).line);
    change(fields);
    return replaced(number, JSON.stringify(fields));
  };
  const withoutSetAtChange = replaced(SET_CHANGE, recordOf({ ...recordInputs[SET_CHANGE - FIRST_RECORDED], carries_set: false }).line);

  const negative: Vector[] = [
    refusedStatement("wrong period: a statement for period 8 when period 7 is due", "wrong-period", { context, statement: seal(context, body(8, five)) }),
    refusedStatement("wrong period: period 7 replayed after it was posted", "wrong-period", { context: afterFive, statement: sealedFive }),
    refusedStatement("wrong genesis: signatures made for another chain", "bad-signature", { context, statement: seal(otherGenesis, fiveBody) }),
    refusedStatement("signatures made for another registry", "bad-signature", { context, statement: seal(otherRegistry, fiveBody) }),
    refusedStatement("signatures made over another previous digest", "bad-signature", { context, statement: seal({ ...context, last_digest: "00".repeat(32) }, fiveBody) }),
    refusedStatement("signatures made under period_eras 1", "bad-signature", { context, statement: seal({ ...context, period_eras: 1 }, fiveBody) }),
    refusedStatement("signatures made under another holding delay", "bad-signature", { context, statement: seal({ ...context, hold_blocks: 600 }, fiveBody) }),
    refusedStatement("a statement that names period_eras 1 under a deployment of 5", "parameter-mismatch", { context, statement: seal(context, body(7, five, ONE_ERA)) }),
    refusedStatement("a statement that names another holding delay", "parameter-mismatch", { context, statement: seal(context, body(7, five, { period_eras: 5, hold_blocks: 600 })) }),
    refusedStatement("period_eras 1: a leaf with more blocks than one era", "blocks-range", { context: eraContext, statement: seal(eraContext, longEra) }),
    refusedStatement("period_eras 1: a leaf over one era's blocks ahead of two leaves out of order", "blocks-range", { context: eraContext, statement: seal(eraContext, body(38, reindexed([{ ...five[0], blocks: 14401 }, five[2], five[1]]), ONE_ERA)) }),
    refusedStatement("swapped leaves", "unsorted-leaves", { context, statement: seal(context, body(7, swapped)) }),
    refusedStatement("duplicate leaf", "duplicate-pool", { context, statement: seal(context, body(7, duplicated)) }),
    refusedStatement("a leaf of the reserved kind", "reserved-kind", { context, statement: seal(context, body(7, reserved)) }),
    refusedStatement("a leaf whose index is not its position", "bad-index", { context, statement: seal(context, body(7, five.map((l) => ({ ...l, index: l.index + 1 })))) }),
    refusedStatement("a leaf with zero blocks", "zero-blocks", { context, statement: seal(context, body(7, zeroBlocks)) }),
    refusedStatement("a leaf paid one unit too much", "amount-mismatch", { context, statement: seal(context, body(7, overpaid)) }),
    refusedStatement("amounts not scaled to the cap", "amount-mismatch", { context: tightContext, statement: seal(tightContext, fiveBody) }),
    refusedStatement("a total above the sum of the leaves", "total-mismatch", { context, statement: seal(context, { ...fiveBody, total: (BigInt(fiveBody.total) + 1n).toString() }) }),
    refusedStatement("a root that is not the root of the leaves", "root-mismatch", { context, statement: seal(context, { ...fiveBody, root: merkle(honest(3)).root }) }),
    refusedStatement("a leaf count that is not the number of leaves", "leaf-count", { context, statement: seal(context, { ...fiveBody, leaf_count: 6 }) }),
    refusedStatement("threshold 0", "bad-threshold", { context: { ...context, threshold: 0 }, statement: { ...fiveBody, signatures: [] } }),
    refusedStatement("a signer set that lists one key twice", "duplicate-signer", { context: { ...context, signers: [allSigners[0], allSigners[0], allSigners[1]], threshold: 2 }, statement: seal(context, fiveBody, [0, 0]) }),
    refusedStatement("one signer counted twice", "duplicate-signature", { context, statement: seal(context, fiveBody, [0, 0, 1]) }),
    refusedStatement("two signatures where three are needed", "insufficient-signatures", { context, statement: seal(context, fiveBody, [0, 1]) }),
    refusedStatement("a signature from a key outside the set", "unknown-signer", { context: { ...context, signers: allSigners.slice(0, 4) }, statement: seal(context, fiveBody, [0, 1, 4]) }),
    refusedClaim("truncated proof", "proof-length", fivePot, { ...five[0], proof: fiveTree.proofs[0].slice(0, -1) }),
    refusedClaim("a proof with one sibling too many", "proof-length", fivePot, { ...five[0], proof: [...fiveTree.proofs[0], EMPTY.toString("hex")] }),
    refusedClaim("swapped leaves: leaf 1 claimed at index 0", "proof-mismatch", fivePot, { ...five[1], index: 0, proof: fiveTree.proofs[0] }),
    refusedClaim("a leaf claimed with a larger amount", "proof-mismatch", fivePot, { ...claimOf(five, 0), amount: (BigInt(five[0].amount) + 1n).toString() }),
    refusedClaim("a leaf claimed for another pool", "proof-mismatch", fivePot, { ...claimOf(five, 0), pool_id: cold[7].pool_id }),
    refusedClaim("a proof from another period's tree", "proof-mismatch", fivePot, claimOf(honest(8), 0)),
    refusedClaim("a claim of a reserved-kind leaf", "reserved-kind", fivePot, { ...claimOf(five, 2), kind: 2 }),
    refusedClaim("a padding position past the last leaf", "index-range", fivePot, { ...claimOf(five, 4), index: 5 }),
    refusedClaim("a second claim of the same leaf", "already-claimed", pot(five, [2]), claimOf(five, 2)),
    refusedClaim("a pot that holds less than the leaf", "over-remaining", { ...fivePot, remaining: (BigInt(five[0].amount) - 1n).toString() }, claimOf(five, 0)),
    refusedClaim("a leaf worth nothing in a pot that pays another", "zero-amount", pot(mixedLeaves, []), claimOf(mixedLeaves, 0)),
    refusedFile("a statement file with CRLF line endings", "not-canonical", fiveText.replaceAll("\n", "\r\n")),
    refusedFile("a statement file with no trailing newline", "not-canonical", fiveText.slice(0, -1)),
    refusedFile("a statement file with two trailing newlines", "not-canonical", `${fiveText}\n`),
    refusedFile("a statement file indented by four spaces", "not-canonical", reshaped(() => undefined, 4)),
    refusedFile("a statement file on one line", "not-canonical", `${JSON.stringify(JSON.parse(fiveText))}\n`),
    refusedFile("a statement file whose keys are in another order", "not-canonical", `${JSON.stringify({ genesis_hash: fileGenesis, version, ...restOfFile }, null, 2)}\n`),
    refusedFile("a statement file with an uppercase hash", "not-canonical", reshaped((file) => { file.root = file.root.toUpperCase(); })),
    refusedFile("a statement file with a 0x prefix", "not-canonical", reshaped((file) => { file.genesis_hash = `0x${file.genesis_hash}`; })),
    refusedFile("a statement file whose total is a JSON number", "not-canonical", reshaped((file) => { file.total = Number(file.total); })),
    refusedFile("a statement file whose period is text", "not-canonical", reshaped((file) => { file.period = String(file.period); })),
    refusedFile("a statement file whose amount has a leading zero", "not-canonical", reshaped((file) => { file.leaves[0].amount = `0${file.leaves[0].amount}`; })),
    refusedFile("a statement file with a key this version does not define", "not-canonical", reshaped((file) => { file.note = ""; })),
    refusedFile("a statement file with a key missing", "not-canonical", reshaped((file) => { delete file.evidence.blocks_unpaid; })),
    refusedFile("a revision 1 statement file", "not-canonical", reshaped((file) => { file.version = 1; })),
    refusedFile("a statement file that is not JSON", "not-canonical", fiveText.slice(0, -3)),
    refusedFile("evidence that names the head at the time of the run", "evidence-mismatch", reshaped((file) => { file.evidence.finalized_head.number += 1; })),
    refusedFile("evidence whose blocks do not add up to the period", "evidence-mismatch", reshaped((file) => { file.evidence.blocks_unpaid -= 1; })),
    refusedFile("evidence for another period's blocks", "evidence-mismatch", reshaped((file) => { file.evidence.first_block += 72000; file.evidence.last_block += 72000; })),
    refusedRecords("a record left out of the file", "record-chain-broken", range(101, 108, withoutRecord(104))),
    refusedRecords("a record whose prev was changed", "record-hash-mismatch", range(101, 108, edited(104, (fields) => { fields.prev = "11".repeat(32); }))),
    refusedRecords("a record whose state root was changed", "header-hash-mismatch", range(101, 108, edited(104, (fields) => { fields.state_root = "22".repeat(32); }))),
    refusedRecords("a record that names another author", "bad-record", range(101, 108, edited(104, (fields) => { fields.author = seats[3].aura; }))),
    refusedRecords("a record whose slot is not the header's", "bad-record", range(101, 108, edited(104, (fields) => { fields.slot = "1"; }))),
    refusedRecords("a file that starts with a record that carries no set", "bad-record", range(102, 108, lines.slice(1))),
    refusedRecords("a set that changed without being carried", "bad-record", range(101, 108, withoutSetAtChange)),
    refusedRecords("a carried set that does not hash to its digest", "bad-record", range(101, 108, edited(SET_CHANGE, (fields) => { fields.set.authorities.reverse(); }))),
    refusedRecords("a carried set whose committee does not hash to its digest", "bad-record", range(101, 108, edited(SET_CHANGE, (fields) => { fields.set.committee.reverse(); }))),
    refusedRecords("a file whose first record carries the configuration but no set", "bad-record", range(102, 108, [recordOf({ ...recordInputs[1], carries_main_chain: true }).line, ...lines.slice(2)])),
    refusedRecords("a set with no authorities", "author-not-in-authority-set", range(101, 108, edited(SET_CHANGE, (fields) => { fields.set = setOf([]); fields.set_digest = digestSet(setOf([])); }))),
    refusedRecords("a record line with whitespace", "not-canonical", range(101, 108, replaced(104, JSON.stringify(JSON.parse(at(104).line), null, 1)))),
    refusedRecords("a record line with a key this version does not define", "not-canonical", range(101, 108, edited(104, (fields) => { fields.note = ""; }))),
    refusedRecords("a record that carries an authorship root", "not-canonical", range(101, 108, edited(104, (fields) => { fields.authorship_root = "33".repeat(32); }))),
    refusedRecords("a period that ends past the file", "block-gap", range(106, 112)),
    refusedRecords("a period that starts before the file", "block-gap", range(99, 104)),
    refusedRecords("a first record whose parent is not the previous period's last block", "broken-chain", { ...range(101, 108), parent_of_first: labelHex("another block 100", 32) }),
    refusedRecords("a last block the node did not finalize", "not-finalized", { ...range(101, 108), last_block_hash: labelHex("another block 108", 32) }),
  ];

  return {
    "leaf.json": leaf,
    "node.json": node,
    "tree.json": tree,
    "bitmap.json": bitmaps,
    "digest.json": digest,
    "rotation.json": rotation,
    "amounts.json": amounts,
    "period.json": period,
    "claim-message.json": claimMessage,
    "statement.json": statement,
    "statement-file.json": statementFile,
    "sequence.json": sequence,
    "claim.json": claim,
    "post.json": post,
    "value.json": value,
    "time.json": time,
    "plutus-data.json": plutusData,
    "registry-mint.json": registryMint,
    "ed25519.json": ed25519Vectors(),
    "record.json": record,
    "negative.json": negative,
  };
}

export const serialize = (vectors: Vector[]) => `${JSON.stringify(vectors, null, 2)}\n`;

if (import.meta.main) {
  const dir = process.argv[2] ?? join(import.meta.dirname, "vectors");
  mkdirSync(dir, { recursive: true });
  for (const [name, vectors] of Object.entries(buildVectors())) {
    writeFileSync(join(dir, name), serialize(vectors));
    console.log(`${name}: ${vectors.length} vectors`);
  }
}
