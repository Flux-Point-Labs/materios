// Writes the reward-claim vectors. Every key here is derived from a public
// label and exists only to make the vectors reproducible.

import { createHash, createPrivateKey, createPublicKey, sign, type KeyObject } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { blake2b } from "./blake2b.ts";
import {
  type DatumOption,
  type OutputRef,
  type PlutusData,
  type Registration,
  type TxOutput,
  Malformed,
  bech32,
  buildTransaction,
  cborTx,
  cborData,
  con,
  datumOf,
  decodeCbor,
  decodePermissioned,
  decodeRegistration,
  permissionedDatum,
  plutusFrom,
  readTransaction,
  registrationDatum,
  registrationMessage,
} from "./generate-cardano.ts";
import {
  BASE,
  FP,
  challenge,
  ed25519Verdicts,
  sha512,
  IDENTITY,
  ORDER,
  type Point,
  addPoints,
  affine,
  encodePoint,
  littleEndian,
  mod,
  multiply,
  samePoint,
  SECP_N,
  scalarBytes,
  secpLift,
  secpPublic,
  secpRecoveryId,
  secpSign,
  secpVerdict,
  sr25519Public,
  sr25519Sign,
  sr25519Verdict,
  xOf,
} from "./generate-crypto.ts";
import {
  type Declaration,
  type Declared,
  type EpochStake,
  type Landed,
  type EpochConfig,
  type Head,
  type PayoutPosted,
  type Registered,
  type Selection,
  type Terms,
  DEFAULT_TERMS,
  MAX_AMOUNT,
  carryDigest,
  declarationVerdict,
  declarationWindow,
  epochOf,
  feeOf,
  nextPayoutSequence,
  payoutDatum,
  payoutDeclarationAddress,
  payoutInForce,
  payoutMessage,
  payoutVerdict,
  select,
  signedStructure,
  split,
  termsAddress,
  termsDatum,
  termsInForce,
  termsMessage,
  termsRefusal,
} from "./generate-delegators.ts";

type PoolLeaf = { kind: number; index: number; pool_id: string; blocks: number; amount: string };
type DelegatorLeaf = { kind: 2; index: number; credential: string; amount: string };
type Leaf = PoolLeaf | DelegatorLeaf;
const isPool = (leaf: Leaf): leaf is PoolLeaf => leaf.kind !== 2;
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

// INT-2: a payout declaration signed the way CIP-30 signData signs with a stake key's reward address, and its output.
type PayoutVariant = { credential?: string; signedFor?: Buffer; signature?: Buffer; data?: PlutusData; byHash?: boolean; protectedHeader?: Buffer };
function payoutPosted(
  genesisHash: Buffer,
  networkId: number,
  holder: { key: KeyObject; vkey: string },
  address: Buffer,
  sequence: number,
  at: { position: number[]; time_ms: bigint },
  o: PayoutVariant = {},
) {
  const vkey = hex(holder.vkey);
  const declared = { credential: o.credential ?? `01${blake2b(vkey, 28).toString("hex")}`, address, sequence };
  const protectedHeader = o.protectedHeader ?? Buffer.concat([Buffer.from("a2012767", "hex"), Buffer.from("address"), Buffer.from([0x58, 29, 0xe0 | networkId]), blake2b(vkey, 28)]);
  const signature = o.signature ?? sign(null, signedStructure(protectedHeader, payoutMessage(o.signedFor ?? genesisHash, declared)), holder.key);
  const kind = o.byHash ? "hash" : "inline";
  const posted: PayoutPosted = {
    datum: { kind, declared, public_key: holder.vkey, protected: protectedHeader.toString("hex"), signature: signature.toString("hex"), data_ok: o.data === undefined },
    position: at.position,
    time_ms: at.time_ms,
  };
  const data = o.data ?? payoutDatum(declared, vkey, protectedHeader, signature);
  return { posted, shown: { datum: kind === "inline" ? { kind, cbor: cborData(data).toString("hex") } : { kind }, position: at.position, time_ms: at.time_ms.toString() } };
}
// ENC-19 and ENC-22, as the vectors show an address.
const shownAddress = (a: ReturnType<typeof termsAddress>) =>
  ({ tag: a.tag.toString("hex"), script: a.script.toString("hex"), script_hash: a.script_hash.toString("hex"), address: a.address.toString("hex") });
const keyHolder = (holder: { vkey: string }) => `01${blake2b(hex(holder.vkey), 28).toString("hex")}`;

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
  isPool(leaf)
    ? Buffer.concat([Buffer.from([leaf.kind]), be32(leaf.index), hex(leaf.pool_id), be32(leaf.blocks), be64(BigInt(leaf.amount))])
    : Buffer.concat([Buffer.from([2]), be32(leaf.index), hex(leaf.credential), be64(BigInt(leaf.amount))]);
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

type Split = { pools: PoolSplit[]; stake: StakeEvidence[]; carry: Carried[]; carry_in: string };
type Staked = { terms: Terms; epochs: { epoch: number; blocks: number; stake: [string, bigint][] }[] };
type Division = { cap: bigint; min_share: bigint; carry_in: [string, bigint][]; addressed: Set<string> | null; max_leaves?: number };
const sumAmounts = (amounts: bigint[]) => amounts.reduce((a, b) => a + b, 0n);

// AMT-7 and DLG-5 to DLG-10: the pool leaves of AMT-2 divided under each pool's terms and stake.
function divided(poolLeaves: PoolLeaf[], stakes: Staked[], o: Division) {
  const epochsOf = (s: Staked): EpochStake[] =>
    s.epochs.map((e) => ({ epoch: e.epoch, blocks: e.blocks, stake: e.stake.map(([credential, amount]) => ({ credential, amount })) }));
  const splits = poolLeaves.map((leaf, i) => split(BigInt(leaf.amount), stakes[i].terms, epochsOf(stakes[i])));
  const fresh = new Map<string, bigint>();
  for (const s of splits) for (const [c, amount] of s.shares) fresh.set(c, (fresh.get(c) ?? 0n) + amount);
  const chosen = select({
    max_leaves: o.max_leaves ?? 1024,
    pool_leaves: poolLeaves.length,
    period_cap: o.cap,
    pools_total: sumAmounts(poolLeaves.map((leaf) => BigInt(leaf.amount))),
    min_share: o.min_share,
    fresh,
    carry_in: new Map(o.carry_in),
    addressed: o.addressed,
  });
  const leaves: Leaf[] = [
    ...poolLeaves.map((leaf, i) => ({ ...leaf, amount: splits[i].pool_leaf.toString() })),
    ...chosen.leaves.map(([credential, amount], j): DelegatorLeaf => ({ kind: 2, index: poolLeaves.length + j, credential, amount: amount.toString() })),
  ];
  const division: Split = {
    pools: poolLeaves.map((leaf, i) => ({
      pool_id: leaf.pool_id, amount: leaf.amount, mode: stakes[i].terms.mode, value: stakes[i].terms.value.toString(),
      fee: splits[i].fee.toString(), delegated: splits[i].delegated.toString(),
    })),
    stake: poolLeaves.flatMap((leaf, i) =>
      stakes[i].epochs.map((e) => ({ pool_id: leaf.pool_id, epoch: e.epoch, blocks: e.blocks, active_stake: sumAmounts(e.stake.map(([, amount]) => amount)).toString() }))),
    carry: chosen.carry.map(([credential, amount]) => ({ credential, amount: amount.toString() })),
    carry_in: sumAmounts(o.carry_in.map(([, amount]) => amount)).toString(),
  };
  return { leaves, division, splits, fresh };
}

// The division of pool leaves that no stake backs: each pool keeps its whole amount.
const undivided = (leaves: Leaf[]): Split => ({
  pools: leaves.filter(isPool).map((leaf) => ({
    pool_id: leaf.pool_id, amount: leaf.amount, mode: DEFAULT_TERMS.mode, value: DEFAULT_TERMS.value.toString(),
    fee: feeOf(DEFAULT_TERMS, BigInt(leaf.amount)).toString(), delegated: "0",
  })),
  stake: leaves.filter(isPool).map((leaf) => ({ pool_id: leaf.pool_id, epoch: 700, blocks: leaf.blocks, active_stake: "0" })),
  carry: [],
  carry_in: "0",
});

const carryDigestOf = (carry: Carried[]) => carryDigest(carry.map(({ credential, amount }) => [credential, BigInt(amount)])).toString("hex");

function leavesFor(pools: { pool_id: string; blocks: number }[], rate: bigint, cap: bigint) {
  const earning = pools.filter((pool) => pool.blocks > 0).sort((a, b) => Buffer.compare(hex(a.pool_id), hex(b.pool_id)));
  const raw = earning.map((pool) => BigInt(pool.blocks) * rate);
  const rawTotal = raw.reduce((a, b) => a + b, 0n);
  const paid = rawTotal > cap ? raw.map((amount) => (amount * cap) / rawTotal) : raw;
  const total = paid.reduce((a, b) => a + b, 0n);
  return {
    leaves: earning.map((pool, index): PoolLeaf => ({ kind: 1, index, pool_id: pool.pool_id, blocks: pool.blocks, amount: paid[index].toString() })),
    raw_total: rawTotal.toString(),
    total: total.toString(),
    residue: ((rawTotal > cap ? cap : rawTotal) - total).toString(),
    posts: total > 0n ? "pot" : "empty",
  };
}

// Ed25519 signing with scalars the vectors need (a key of mixed order, a
// chosen R), and strict and ZIP-215 acceptance decided by arithmetic, with
// no list of special encodings.
function secretScalar(seed: Buffer): bigint {
  const digest = sha512(seed).subarray(0, 32);
  digest[0] &= 248;
  digest[31] = (digest[31] & 127) | 64;
  return littleEndian(digest);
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
    const { strict, zip215 } = ed25519Verdicts(signed);
    return { name, input: { ...signed, zip215_accepts: zip215 }, expected: strict };
  });
}

type Detailed = { int: string } | { bytes: string } | { list: Detailed[] } | { constructor: number; fields: Detailed[] };


function detailed(data: PlutusData): Detailed {
  if (typeof data === "bigint") return { int: data.toString() };
  if (Buffer.isBuffer(data)) return { bytes: data.toString("hex") };
  if (Array.isArray(data)) return { list: data.map(detailed) };
  return { constructor: data.constr, fields: data.fields.map(detailed) };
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
  chain_start_ms: string;
  slot_ms: string;
};

const registryDatum = (d: RegistryDatum) =>
  con(
    0,
    whole(d.version), hex(d.genesis_hash), hex(d.cmatra_policy), hex(d.cmatra_name), address(d.treasury), address(d.pot),
    whole(d.rate), whole(d.period_cap), whole(d.claim_delay_ms), whole(d.claim_window_ms), whole(d.rotation_delay_ms),
    byteList(d.guardians), whole(d.guardian_threshold), byteList(d.signers), whole(d.threshold),
    whole(d.next_period), hex(d.last_digest), whole(d.rotation_nonce),
    d.pending === null ? con(0) : con(1, byteList(d.pending.signers), whole(d.pending.threshold), whole(d.pending.effective_time)),
    whole(d.period_eras), whole(d.hold_blocks), whole(d.chain_start_ms), whole(d.slot_ms),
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

type PoolSplit = { pool_id: string; amount: string; mode: number; value: string; fee: string; delegated: string };
type StakeEvidence = { pool_id: string; epoch: number; blocks: number; active_stake: string };
type Carried = { credential: string; amount: string };
type Evidence = {
  first_block: number;
  last_block: number;
  last_block_hash: string;
  finalized_head: { number: number; hash: string };
  snapshot_time_ms: string;
  cardano_snapshot: { slot: number; block_hash: string };
  blocks_paid: number;
  blocks_unpaid: number;
  pools: PoolSplit[];
  stake: StakeEvidence[];
  carry_in: string;
  payouts: { index: number; address: string }[];
};

type StatementFile = Deployment & {
  version: number;
  period: number;
  prev_digest: string;
  rate: string;
  period_cap: string;
  min_share: string;
  leaves: Leaf[];
  leaf_count: number;
  root: string;
  total: string;
  digest: string;
  carry: Carried[];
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
    min_share: s.min_share,
    leaves: s.leaves.map((l) =>
      isPool(l)
        ? { kind: l.kind, index: l.index, pool_id: l.pool_id, blocks: l.blocks, amount: l.amount }
        : { kind: l.kind, index: l.index, credential: l.credential, amount: l.amount }),
    leaf_count: s.leaf_count,
    root: s.root,
    total: s.total,
    digest: s.digest,
    carry: s.carry.map(({ credential, amount }) => ({ credential, amount })),
    evidence: {
      first_block: e.first_block,
      last_block: e.last_block,
      last_block_hash: e.last_block_hash,
      finalized_head: { number: e.finalized_head.number, hash: e.finalized_head.hash },
      snapshot_time_ms: e.snapshot_time_ms,
      cardano_snapshot: { slot: e.cardano_snapshot.slot, block_hash: e.cardano_snapshot.block_hash },
      blocks_paid: e.blocks_paid,
      blocks_unpaid: e.blocks_unpaid,
      pools: e.pools.map((p) => ({ pool_id: p.pool_id, amount: p.amount, mode: p.mode, value: p.value, fee: p.fee, delegated: p.delegated })),
      stake: e.stake.map((x) => ({ pool_id: x.pool_id, epoch: x.epoch, blocks: x.blocks, active_stake: x.active_stake })),
      carry_in: e.carry_in,
      payouts: e.payouts.map(({ index, address }) => ({ index, address })),
    },
    signatures: s.signatures.map(({ vkey, signature }) => ({ vkey, signature })),
  };
  return `${JSON.stringify(ordered, null, 2)}\n`;
}

type Preprod = {
  seal_headers: (Header & { author: string; hash: string })[];
  genesis_utxo: OutputRef;
  committee_candidate_address: string;
  permissioned_candidates_policy_id: string;
  registration_tx: { tx_hash: string; tx_cbor: string };
  permissioned_tx: { tx_hash: string; tx_cbor: string };
};
const PREPROD: Preprod = JSON.parse(readFileSync(join(import.meta.dirname, "preprod-inputs.json"), "utf8"));

const bigEndianOf = (bytes: Buffer) => BigInt(`0x${bytes.toString("hex")}`);
const secpSecret = (name: string) => (bigEndianOf(label(`secp256k1 key: ${name}`, 32)) % (SECP_N - 1n)) + 1n;
const secpNonce = (name: string) => (bigEndianOf(label(`secp256k1 nonce: ${name}`, 32)) % (SECP_N - 1n)) + 1n;
const lowS = (signature: Buffer) => {
  const s = bigEndianOf(signature.subarray(32));
  return s > SECP_N / 2n ? withS(signature, SECP_N - s) : signature;
};
const withS = (signature: Buffer, s: bigint) =>
  Buffer.concat([signature.subarray(0, 32), Buffer.from(s.toString(16).padStart(64, "0"), "hex")]);

// HSH-5: the sidechain signature, decided as the runtime decides it.
function secp256k1Vectors(): Vector[] {
  const secret = secpSecret("a cross-chain key");
  const key = secpPublic(secret);
  const message = Buffer.from("materios reward vectors: a registration message");
  const prehash = blake2b(message, 32);
  const signedWith = (id: 0 | 1) => {
    for (let i = 0; ; i += 1) {
      const signature = lowS(secpSign(secret, prehash, secpNonce(`recovery id ${id}, attempt ${i}`)));
      if (secpRecoveryId(key, prehash, signature) === id) return signature;
    }
  };
  const [first, second] = [signedWith(0), signedWith(1)];
  const r = (value: bigint) => Buffer.concat([Buffer.from(value.toString(16).padStart(64, "0"), "hex"), first.subarray(32)]);
  let noPoint = 1n;
  while (secpLift(noPoint, false) !== null) noPoint += 1n;
  const tx = readTransaction(hex(PREPROD.registration_tx.tx_cbor));
  const registered = decodeRegistration(plutusFrom(decodeCbor((tx.outputs[0].datum as { bytes: Buffer }).bytes)))!;
  const registrationText = registrationMessage(PREPROD.genesis_utxo, registered.sidechain_key, registered.registration_utxo);
  const otherKey = secpPublic(secpSecret("another cross-chain key"));
  const flipped = Buffer.from(key);
  flipped[0] ^= 1;
  const cases: [string, Buffer, Buffer, Buffer][] = [
    ["the sidechain signature of a Materios preprod registration", registered.sidechain_key, registrationText, registered.sidechain_signature],
    ["a low-s signature that recovers with id 0", key, message, first],
    ["a low-s signature that recovers with id 1", key, message, second],
    ["the same signature with s replaced by n - s", key, message, withS(first, SECP_N - bigEndianOf(first.subarray(32)))],
    ["a signature over another message", key, Buffer.from("another message"), first],
    ["a signature checked against another key", otherKey, message, first],
    ["a key with the other parity prefix", flipped, message, first],
    ["a key whose prefix is 04", Buffer.concat([Buffer.from([4]), key.subarray(1)]), message, first],
    ["a signature over the SHA-256 of the message", key, message, lowS(secpSign(secret, createHash("sha256").update(message).digest(), secpNonce("sha-256")))],
    ["r = 0", key, message, r(0n)],
    ["r = n", key, message, r(SECP_N)],
    ["s = 0", key, message, withS(first, 0n)],
    ["s = n", key, message, withS(first, SECP_N)],
    ["r that is the x of no curve point", key, message, r(noPoint)],
    ["a 65-byte signature that carries v", key, message, Buffer.concat([first, Buffer.from([27])])],
    ["an uncompressed 65-byte key", Buffer.concat([Buffer.from([4]), key.subarray(1), Buffer.alloc(32)]), message, first],
  ];
  return cases.map(([name, publicKey, signed, signature]) => ({
    name,
    input: { public_key: publicKey.toString("hex"), message: signed.toString("hex"), signature: signature.toString("hex") },
    expected: secpVerdict(publicKey, blake2b(signed, 32), signature),
  }));
}

const SEAL_PREFIX = `05${Buffer.from("aura").toString("hex")}0101`;
const sealLog = (signature: Buffer) => SEAL_PREFIX + signature.toString("hex");

// MAP-9 and HSH-6 as the generator decides them.
function sealOutcome(header: Header, author: string) {
  const last = header.digest_logs.at(-1);
  if (last === undefined || !last.startsWith(SEAL_PREFIX) || last.length !== SEAL_PREFIX.length + 128) return { refused: "bad-seal" };
  const preHash = hashHeader({ ...header, digest_logs: header.digest_logs.slice(0, -1) });
  return { pre_hash: preHash, ...sr25519Verdict(hex(author), hex(preHash), hex(last.slice(SEAL_PREFIX.length))) };
}

const sr25519Secret = (name: string) => bigEndianOf(label(`sr25519 key: ${name}`, 64)) % ORDER;
function sealed(header: Header, secret: bigint, publicKey: Buffer): Header {
  const preHash = hex(hashHeader(header));
  const nonce = bigEndianOf(blake2b(Buffer.concat([scalarBytes(secret), preHash, Buffer.from("seal nonce")]), 64)) % ORDER;
  return { ...header, digest_logs: [...header.digest_logs, sealLog(sr25519Sign(secret, publicKey, preHash, nonce))] };
}

function sealVectors(): Vector[] {
  const real = PREPROD.seal_headers.map(({ author, hash: _hash, ...header }) => ({ header, author }));
  const [one, two] = real;
  const sealOf = (header: Header) => header.digest_logs.at(-1)!.slice(SEAL_PREFIX.length);
  const withSeal = (header: Header, signature: string) => ({ ...header, digest_logs: [...header.digest_logs.slice(0, -1), SEAL_PREFIX + signature] });
  const signature = hex(sealOf(one.header));
  const unmarked = Buffer.from(signature);
  unmarked[63] &= 0x7f;
  const sPlusL = Buffer.concat([signature.subarray(0, 32), scalarBytes(littleEndian(unmarked.subarray(32)) + ORDER)]);
  sPlusL[63] |= 0x80;
  const notRistretto = hex(one.author);
  notRistretto[0] |= 1;
  const secret = sr25519Secret("an aura key");
  const synthetic = sealed({ number: 7, parent_hash: labelHex("block 6", 32), state_root: labelHex("state root 7", 32), extrinsics_root: labelHex("extrinsics root 7", 32), digest_logs: [slotLog(299_000_007n)] }, secret, sr25519Public(secret));
  const cases: [string, Header, string][] = [
    ...real.map(({ header, author }): [string, Header, string] => [`Materios preprod block ${header.number}`, header, author]),
    ["a seal the generator made", synthetic, sr25519Public(secret).toString("hex")],
    ["a preprod header whose state root was changed", { ...one.header, state_root: labelHex("another state root", 32) }, one.author],
    ["a preprod seal checked against another authority's key", one.header, two.author],
    ["a preprod seal whose marker bit is cleared", withSeal(one.header, unmarked.toString("hex")), one.author],
    ["a preprod seal whose s is increased by the group order", withSeal(one.header, sPlusL.toString("hex")), one.author],
    ["an author key that is not a Ristretto encoding", one.header, notRistretto.toString("hex")],
    ["a header whose last log is not the seal", { ...one.header, digest_logs: [one.header.digest_logs.at(-1)!, ...one.header.digest_logs.slice(0, -1)] }, one.author],
    ["a seal whose payload is 65 bytes", { ...one.header, digest_logs: [...one.header.digest_logs.slice(0, -1), `05${Buffer.from("aura").toString("hex")}0501${sealOf(one.header)}00`] }, one.author],
    ["a seal under another engine id", { ...one.header, digest_logs: [...one.header.digest_logs.slice(0, -1), `05${Buffer.from("BABE").toString("hex")}0101${sealOf(one.header)}`] }, one.author],
    ["a header with no logs", { ...one.header, digest_logs: [] }, one.author],
  ];
  return cases.map(([name, header, author]) => ({ name, input: { header, author }, expected: sealOutcome(header, author) }));
}

// MAP-12: the transaction the input names, or null when its bytes are missing,
// are not a transaction, or are another transaction.
function transactionNamed(input: { tx_hash: string; tx_cbor: string | null }) {
  if (input.tx_cbor === null) return null;
  let tx: ReturnType<typeof readTransaction>;
  try {
    tx = readTransaction(hex(input.tx_cbor));
  } catch (error) {
    if (error instanceof Malformed) return null;
    throw error;
  }
  return tx.tx_hash === input.tx_hash ? tx : null;
}

function decodedRegistration(bytes: Buffer): Registration | null {
  try {
    return decodeRegistration(plutusFrom(decodeCbor(bytes)));
  } catch (error) {
    if (error instanceof Malformed) return null;
    throw error;
  }
}

// MAP-3, MAP-10 and MAP-12 as the generator decides them.
function registrationOutcome(input: { genesis_utxo: OutputRef; committee_candidate_address: string; tx_hash: string; tx_cbor: string | null; output_index: number }) {
  const tx = transactionNamed(input);
  if (tx === null) return { refused: "datum-unavailable" };
  const output = tx.outputs[input.output_index];
  if (bech32("addr_test", output.address) !== input.committee_candidate_address) return { candidate: false };
  const datum = datumOf(output, tx.witnessDatums);
  if (!("bytes" in datum)) return { datum: datum.kind };
  const invalid = (step: string) => ({ datum: datum.kind, valid: false, refused_by: step });
  const r = decodedRegistration(datum.bytes);
  if (r === null) return invalid("datum");
  if (r.aura.length !== 32) return invalid("aura-key");
  if (r.grandpa.length !== 32) return invalid("grandpa-key");
  if (r.sidechain_key.length !== 33) return invalid("sidechain-key");
  const message = registrationMessage(input.genesis_utxo, r.sidechain_key, r.registration_utxo);
  const cold = r.cold_signature.length === 64
    ? ed25519Verdicts({ vkey: r.cold_vkey.toString("hex"), message: message.toString("hex"), signature: r.cold_signature.toString("hex") }).strict.valid
    : false;
  if (!cold) return invalid("cold-signature");
  if (!secpVerdict(r.sidechain_key, blake2b(message, 32), r.sidechain_signature).valid) return invalid("sidechain-signature");
  if (!tx.inputs.some((i) => i.tx_hash === r.registration_utxo.tx_hash && i.index === r.registration_utxo.index)) return invalid("registration-utxo");
  return {
    datum: datum.kind,
    valid: true,
    pool_id: blake2b(r.cold_vkey, 28).toString("hex"),
    cross_chain: r.sidechain_key.toString("hex"),
    aura: r.aura.toString("hex"),
    grandpa: r.grandpa.toString("hex"),
  };
}

function permissionedOutcome(input: { permissioned_candidates_policy_id: string; tx_hash: string; tx_cbor: string | null; output_index: number }) {
  const tx = transactionNamed(input);
  if (tx === null) return { refused: "datum-unavailable" };
  const output = tx.outputs[input.output_index];
  if (!output.assets.some((a) => a.policy.toString("hex") === input.permissioned_candidates_policy_id)) return { holds_token: false };
  const datum = datumOf(output, tx.witnessDatums);
  if (!("bytes" in datum)) return { datum: datum.kind };
  return { datum: datum.kind, keys: (decodePermissioned(plutusFrom(decodeCbor(datum.bytes))) ?? []).map((k) => k.toString("hex")) };
}

const scriptAddress = (name: string) => Buffer.concat([Buffer.from([0x70]), label(name, 28)]);
const inline = (data: PlutusData): DatumOption => ({ kind: "inline", bytes: cborData(data) });
const byHash = (data: PlutusData): DatumOption => ({ kind: "hash", hash: blake2b(cborData(data), 32) });

// A registration datum signed as partner-chains' registration tooling signs it.
function signedRegistration(
  pool: { key: KeyObject; vkey: string },
  sidechainSecret: bigint,
  seat: { aura: Buffer; grandpa: Buffer },
  genesis: OutputRef,
  utxo: OutputRef,
  change: { coldMessage?: Buffer; sidechainPrehash?: Buffer; sidechainKey?: Buffer } = {},
): Registration {
  const sidechainKey = change.sidechainKey ?? secpPublic(sidechainSecret);
  const message = registrationMessage(genesis, sidechainKey, utxo);
  return {
    own_pkh: blake2b(hex(pool.vkey), 28),
    cold_vkey: hex(pool.vkey),
    cold_signature: sign(null, change.coldMessage ?? message, pool.key),
    sidechain_key: sidechainKey,
    sidechain_signature: lowS(secpSign(sidechainSecret, change.sidechainPrehash ?? blake2b(message, 32), secpNonce(`registration ${pool.vkey} ${utxo.tx_hash}`))),
    registration_utxo: utxo,
    aura: seat.aura,
    grandpa: seat.grandpa,
  };
}

const lovelaceOutput = (address: Buffer, datum: DatumOption): TxOutput => ({ address, lovelace: 2_000_000n, assets: [], datum });

function registrationVectors(): Vector[] {
  const genesis: OutputRef = { tx_hash: labelHex("registration vectors: genesis utxo", 32), index: 1 };
  const candidate = scriptAddress("registration vectors: candidate address");
  const candidateText = bech32("addr_test", candidate);
  const pool = testKey("registration vectors: a pool's cold key");
  const sidechain = secpSecret("registration vectors: a cross-chain key");
  const seat = { aura: label("registration vectors: an aura key", 32), grandpa: label("registration vectors: a grandpa key", 32) };
  const utxo: OutputRef = { tx_hash: labelHex("registration vectors: the registration utxo", 32), index: 0 };
  const fee: OutputRef = { tx_hash: labelHex("registration vectors: a fee input", 32), index: 3 };
  const good = signedRegistration(pool, sidechain, seat, genesis, utxo);
  const datum = registrationDatum(good);
  const tx = (outputs: TxOutput[], witnesses: Buffer[] = [], inputs: OutputRef[] = [utxo, fee]) => buildTransaction(inputs, outputs, witnesses);
  const at = (d: DatumOption, address = candidate) => tx([lovelaceOutput(address, d)]);
  const registrationCase = (name: string, built: { tx_hash: string; cbor: Buffer | null }, chain: { genesis?: OutputRef; address?: string } = {}): Vector => {
    const input = {
      op: "registration",
      genesis_utxo: chain.genesis ?? genesis,
      committee_candidate_address: chain.address ?? candidateText,
      tx_hash: built.tx_hash,
      tx_cbor: built.cbor === null ? null : built.cbor.toString("hex"),
      output_index: 0,
    };
    return { name, input, expected: registrationOutcome(input) };
  };
  const variant = (change: Parameters<typeof signedRegistration>[5], seatChange: Partial<typeof seat> = {}) =>
    at(inline(registrationDatum(signedRegistration(pool, sidechain, { ...seat, ...seatChange }, genesis, utxo, change))));
  const hashed = tx([lovelaceOutput(candidate, byHash(datum))], [cborData(datum)]);
  const highS = { ...good, sidechain_signature: withS(good.sidechain_signature, SECP_N - bigEndianOf(good.sidechain_signature.subarray(32))) };
  const sPlusL = Buffer.concat([good.cold_signature.subarray(0, 32), scalarBytes(littleEndian(good.cold_signature.subarray(32)) + ORDER)]);
  const legacy = con(0, con(0, good.cold_vkey, good.cold_signature), good.sidechain_key, good.sidechain_signature,
    con(0, con(0, hex(utxo.tx_hash)), BigInt(utxo.index)), good.own_pkh, good.aura, good.grandpa);
  const versionOne = [good.own_pkh, (datum as PlutusData[])[1], 1n];
  const preprod = { genesis: PREPROD.genesis_utxo, address: PREPROD.committee_candidate_address };
  const malformedBody = cborTx({
    map: [
      [0n, { tag: 258, value: [[hex(utxo.tx_hash), BigInt(utxo.index)]] }],
      [1n, [{ map: [[0n, candidate], [1n, 2_000_000n], [2n, [2n, { tag: 24, value: cborData(datum) }]]] }]],
      [2n, 180_000n],
    ],
  });
  const malformedOption = { tx_hash: blake2b(malformedBody, 32).toString("hex"), cbor: Buffer.concat([Buffer.from([0x84]), malformedBody, cborTx({ map: [] }), cborTx(true), cborTx(null)]) };

  const policy = labelHex("registration vectors: permissioned candidates policy", 28);
  const listed = permissionedDatum([{ cross_chain: secpPublic(sidechain), aura: seat.aura, grandpa: seat.grandpa }]);
  const token = { policy: hex(policy), name: Buffer.alloc(0), quantity: 1n };
  const permissionedTx = (d: DatumOption, witnesses: Buffer[], assets = [token]) =>
    tx([{ address: scriptAddress("registration vectors: permissioned list address"), lovelace: 2_000_000n, assets, datum: d }], witnesses);
  const permissionedCase = (name: string, built: { tx_hash: string; cbor: Buffer | null }, policyId = policy): Vector => {
    const input = { op: "permissioned", permissioned_candidates_policy_id: policyId, tx_hash: built.tx_hash, tx_cbor: built.cbor === null ? null : built.cbor.toString("hex"), output_index: 0 };
    return { name, input, expected: permissionedOutcome(input) };
  };

  return [
    registrationCase("the registration of Materios preprod seat 74379dc2", { tx_hash: PREPROD.registration_tx.tx_hash, cbor: hex(PREPROD.registration_tx.tx_cbor) }, preprod),
    registrationCase("an inline registration", at(inline(datum))),
    registrationCase("a registration by datum hash, its preimage in the creating transaction", hashed),
    registrationCase("a legacy datum without a version", at(inline(legacy))),
    registrationCase("a sidechain signature with a high s", at(inline(registrationDatum(highS)))),
    registrationCase("a transaction whose body does not hash to the transaction id", { tx_hash: hashed.tx_hash, cbor: at(inline(datum)).cbor }),
    registrationCase("the creating transaction cannot be had", { tx_hash: hashed.tx_hash, cbor: null }),
    registrationCase("a datum hash whose preimage no witness carries", tx([lovelaceOutput(candidate, byHash(datum))])),
    registrationCase("a witness set that carries another datum", tx([lovelaceOutput(candidate, byHash(datum))], [cborData(legacy)])),
    registrationCase("an output with no datum", at({ kind: "none" })),
    registrationCase("a registration datum at another address", at(inline(datum), scriptAddress("registration vectors: another script"))),
    registrationCase("a datum of version 1", at(inline(versionOne))),
    registrationCase("a 31-byte Aura key", variant({}, { aura: seat.aura.subarray(1) })),
    registrationCase("a 33-byte GRANDPA key", variant({}, { grandpa: Buffer.concat([seat.grandpa, Buffer.from([0])]) })),
    registrationCase("a 32-byte sidechain key", variant({ sidechainKey: secpPublic(sidechain).subarray(1) })),
    registrationCase("a cold-key signature over another message", variant({ coldMessage: Buffer.from("another message") })),
    registrationCase("a cold-key signature whose S is increased by the group order", at(inline(registrationDatum({ ...good, cold_signature: sPlusL })))),
    registrationCase("a registration signed for another partner chain", at(inline(datum)), { genesis: { ...genesis, index: 2 } }),
    registrationCase("a sidechain signature over the SHA-256 of the message", variant({ sidechainPrehash: createHash("sha256").update(registrationMessage(genesis, secpPublic(sidechain), utxo)).digest() })),
    registrationCase("a registration UTxO the creating transaction does not spend", tx([lovelaceOutput(candidate, inline(datum))], [], [fee])),
    registrationCase("a 31-byte Aura key, a bad cold-key signature and an unspent registration UTxO", buildTransaction([fee], [lovelaceOutput(candidate,
      inline(registrationDatum(signedRegistration(pool, sidechain, { ...seat, aura: seat.aura.subarray(1) }, genesis, utxo, { coldMessage: Buffer.from("another message") }))))], [])),
    registrationCase("a bad cold-key signature and a bad sidechain signature", variant({ coldMessage: Buffer.from("another message"), sidechainPrehash: blake2b(Buffer.from("another message"), 32) })),
    registrationCase("a bad sidechain signature and an unspent registration UTxO", buildTransaction([fee], [lovelaceOutput(candidate,
      inline(registrationDatum(signedRegistration(pool, sidechain, seat, genesis, utxo, { sidechainPrehash: blake2b(Buffer.from("another message"), 32) }))))], [])),
    registrationCase("a datum option that is neither a hash nor inline", malformedOption),
    permissionedCase("the permissioned candidates of Materios preprod", { tx_hash: PREPROD.permissioned_tx.tx_hash, cbor: hex(PREPROD.permissioned_tx.tx_cbor) }, PREPROD.permissioned_candidates_policy_id),
    permissionedCase("permissioned candidates by datum hash", permissionedTx(byHash(listed), [cborData(listed)])),
    permissionedCase("permissioned candidates by a hash no witness carries", permissionedTx(byHash(listed), [])),
    permissionedCase("the permissioned candidates transaction cannot be had", { tx_hash: permissionedTx(inline(listed), []).tx_hash, cbor: null }),
    permissionedCase("an output that holds no token of the policy", permissionedTx(inline(listed), [], [])),
  ];
}

// DIF-1 to DIF-3: one period built from record files and Cardano
// transactions. The generator computes its statement from how it built the
// period: which seat sits in which slot and which pool it registered for.
const FIXTURE_FIRST_FILE = "period-fixture/records-0000000001.jsonl";
const FIXTURE_SECOND_FILE = "period-fixture/records-0000014401.jsonl";
let fixture: { vector: Vector; files: Record<string, string>; withBadSeal: () => Record<string, string> } | undefined;

function periodFixture() {
  if (fixture !== undefined) return fixture;
  const [eras, hold, rate, cap] = [1, 2, 5_000_000n, 72_000_000_000n];
  const last = ERA_LENGTH * eras;
  const genesisHash = labelHex("fixture: genesis block", 32);
  const seats = Array.from({ length: 5 }, (_, i) => {
    const secret = sr25519Secret(`fixture: seat ${i}`);
    const aura = sr25519Public(secret);
    return {
      secret,
      auraKey: aura,
      sidechain: secpSecret(`fixture: seat ${i}`),
      seat: { cross_chain: secpPublic(secpSecret(`fixture: seat ${i}`)).toString("hex"), aura: aura.toString("hex"), grandpa: labelHex(`fixture: grandpa key ${i}`, 32) },
    };
  });
  const setOf = (authorities: number[], committee: number[]) => ({
    authorities,
    committee,
    set: { authorities: authorities.map((i) => seats[i].seat.aura), committee: committee.map((i) => seats[i].seat) } as AuthoritySet,
  });
  const before = setOf([0, 1, 2, 3], [0, 1, 2, 3]);
  const after = setOf([0, 1, 2, 4], [0, 1, 2, 4]);
  const swapped = setOf([0, 1, 2, 4], [0, 2, 1, 4]);
  const setAt = (n: number) => (n <= 7200 ? before : n >= 10001 && n <= 10003 ? swapped : after);
  const slotAt = (n: number) => 299_100_000n + BigInt(n) + BigInt(Math.floor(n / 7));
  const mainChain: MainChain = {
    genesis_utxo: { tx_hash: labelHex("fixture: genesis utxo", 32), index: 0 },
    committee_candidate_address: bech32("addr_test", scriptAddress("fixture: candidate address")),
    permissioned_candidates_policy_id: labelHex("fixture: permissioned candidates policy", 28),
  };

  // The record of block n on parent `parent`; a corrupted seal has the first byte of its R flipped.
  const recordAt = (n: number, parent: string, prev: string, corrupt = false) => {
    const { set, authorities } = setAt(n);
    const author = seats[authorities[Number(slotAt(n) % BigInt(authorities.length))]];
    const header = sealed(
      { number: n, parent_hash: parent, state_root: labelHex(`fixture: state root ${n}`, 32), extrinsics_root: labelHex(`fixture: extrinsics root ${n}`, 32), digest_logs: [slotLog(slotAt(n))] },
      author.secret,
      author.auraKey,
    );
    if (corrupt) {
      const at = SEAL_PREFIX.length;
      const log = header.digest_logs[1];
      header.digest_logs[1] = log.slice(0, at) + (parseInt(log.slice(at, at + 2), 16) ^ 1).toString(16).padStart(2, "0") + log.slice(at + 2);
    }
    const startsFile = n === 1 || n === last + 1;
    return recordOf({ prev, header, set, carries_set: startsFile || setAt(n) !== setAt(n - 1), main_chain: mainChain, carries_main_chain: startsFile });
  };
  const lines: string[] = [];
  const hashes = [genesisHash];
  const records = ["00".repeat(32)];
  for (let n = 1; n <= last + hold; n += 1) {
    const entry = recordAt(n, hashes[n - 1], records[n - 1]);
    lines.push(entry.line);
    hashes.push(entry.fields.hash);
    records.push(entry.record);
  }
  const filesOf = (all: string[]) => ({
    [FIXTURE_FIRST_FILE]: `${all.slice(0, last).join("\n")}\n`,
    [FIXTURE_SECOND_FILE]: `${all.slice(last).join("\n")}\n`,
  });
  const files = filesOf(lines);
  // The same records with the seal of the period's last block broken and the chain after it rebuilt.
  const withBadSeal = () => {
    const tail: string[] = [];
    let [parent, prev] = [hashes[last - 1], records[last - 1]];
    for (let n = last; n <= last + hold; n += 1) {
      const entry = recordAt(n, parent, prev, n === last);
      tail.push(entry.line);
      [parent, prev] = [entry.fields.hash, entry.record];
    }
    return filesOf([...lines.slice(0, last - 1), ...tail]);
  };

  const time = Number(slotAt(last) * 6n);
  const cardanoBlocks = [[4_100_000, time - 900], [4_100_001, time - 400], [4_100_002, time], [4_100_003, time + 20]].map(([height, at]) => ({
    height,
    hash: labelHex(`fixture: cardano block ${height}`, 32),
    slot: at - 1_654_041_600,
    time: at,
  }));
  const pools = Array.from({ length: 8 }, (_, i) => testKey(`fixture: pool ${i}`));
  const fee = (i: number): OutputRef => ({ tx_hash: labelHex(`fixture: fee input ${i}`, 32), index: 0 });
  const candidate = scriptAddress("fixture: candidate address");
  const transactions: { block_height: number; tx_hash: string; tx_cbor: string }[] = [];
  const register = (height: number, pool: number, seat: number, how: "inline" | "hash", change: Parameters<typeof signedRegistration>[5] = {}) => {
    const utxo: OutputRef = { tx_hash: labelHex(`fixture: registration utxo ${transactions.length}`, 32), index: 1 };
    const s = seats[seat];
    const datum = registrationDatum(signedRegistration(pools[pool], s.sidechain, { aura: hex(s.seat.aura), grandpa: hex(s.seat.grandpa) }, mainChain.genesis_utxo, utxo, change));
    const built = how === "inline"
      ? buildTransaction([utxo, fee(transactions.length)], [lovelaceOutput(candidate, inline(datum))], [])
      : buildTransaction([utxo, fee(transactions.length)], [lovelaceOutput(candidate, byHash(datum))], [cborData(datum)]);
    transactions.push({ block_height: height, tx_hash: built.tx_hash, tx_cbor: built.cbor.toString("hex") });
  };
  register(4_100_000, 1, 0, "inline");
  register(4_100_000, 1, 3, "hash");
  register(4_100_000, 4, 4, "inline");
  register(4_100_001, 2, 1, "hash");
  register(4_100_001, 3, 2, "inline");
  register(4_100_001, 6, 4, "inline");
  const listed = permissionedDatum([{ cross_chain: hex(seats[2].seat.cross_chain), aura: hex(seats[2].seat.aura), grandpa: hex(seats[2].seat.grandpa) }]);
  const permissioned = buildTransaction(
    [fee(100)],
    [{ address: scriptAddress("fixture: permissioned list address"), lovelace: 2_000_000n, assets: [{ policy: hex(mainChain.permissioned_candidates_policy_id), name: Buffer.alloc(0), quantity: 1n }], datum: inline(listed) }],
    [],
  );
  transactions.push({ block_height: 4_100_001, tx_hash: permissioned.tx_hash, tx_cbor: permissioned.cbor.toString("hex") });
  register(4_100_002, 5, 1, "inline", { coldMessage: Buffer.from("fixture: another message") });
  const unpublished = buildTransaction([fee(101)], [lovelaceOutput(candidate, byHash(con(0)))], []);
  transactions.push({ block_height: 4_100_002, tx_hash: unpublished.tx_hash, tx_cbor: unpublished.cbor.toString("hex") });
  register(4_100_003, 7, 0, "inline");

  const poolOfSeat = new Map([[0, pools[1].vkey], [1, pools[2].vkey], [3, pools[1].vkey]]);
  const counts = new Map<string, number>();
  for (let n = 1; n <= last; n += 1) {
    const { authorities, committee } = setAt(n);
    const i = Number(slotAt(n) % BigInt(authorities.length));
    const vkey = committee[i] === authorities[i] ? poolOfSeat.get(committee[i]) : undefined;
    if (vkey !== undefined) {
      const poolId = blake2b(hex(vkey), 28).toString("hex");
      counts.set(poolId, (counts.get(poolId) ?? 0) + 1);
    }
  }
  const { leaves: poolLeaves } = leavesFor([...counts].map(([pool_id, blocks]) => ({ pool_id, blocks })), rate, cap);
  const paid = poolLeaves.reduce((sum, leaf) => sum + leaf.blocks, 0);
  const deployment: Deployment = { genesis_hash: genesisHash, registry_policy: "00".repeat(28), registry_name: "", period_eras: eras, hold_blocks: hold };

  // Two Cardano epochs: the boundary falls between blocks 8999 and 9000.
  const epochs = {
    cardano_first_epoch: 208,
    cardano_first_epoch_ms: slotAt(9000) * 6000n - 1n - 432n * 432_000_000n,
    cardano_epoch_ms: 432_000_000n,
  };
  const blocksByEpoch = new Map<string, Map<number, number>>();
  for (let n = 1; n <= last; n += 1) {
    const { authorities, committee } = setAt(n);
    const i = Number(slotAt(n) % BigInt(authorities.length));
    const vkey = committee[i] === authorities[i] ? poolOfSeat.get(committee[i]) : undefined;
    if (vkey === undefined) continue;
    const poolId = blake2b(hex(vkey), 28).toString("hex");
    const epoch = epochOf(slotAt(n), epochs)!;
    const byEpoch = blocksByEpoch.get(poolId) ?? new Map<number, number>();
    byEpoch.set(epoch, (byEpoch.get(epoch) ?? 0) + 1);
    blocksByEpoch.set(poolId, byEpoch);
  }
  const holders = ["1", "2", "3", "4", "5"].map((name) => testKey(`fixture: delegator ${name}`));
  const [k1, k2, k3, k4, k5] = holders.map(keyHolder);
  const s1 = `02${labelHex("fixture: delegator script", 28)}`;
  const [poolA, poolB] = [pools[1], pools[2]].map((p) => blake2b(hex(p.vkey), 28).toString("hex"));
  const T = 1_000_000n;
  const sources: { pool_id: string; epoch: number; entries: [string, bigint][] }[] = [
    { pool_id: poolA, epoch: 639, entries: [[k1, 5_000_000n * T], [k2, 300_000n * T], [s1, 1_000_000n * T], [k5, 1_000n * T]] },
    { pool_id: poolA, epoch: 640, entries: [[k1, 5_000_000n * T], [s1, 1_000_000n * T], [k5, 1_000n * T]] },
    { pool_id: poolB, epoch: 639, entries: [] },
    { pool_id: poolB, epoch: 640, entries: [[k2, 300_000n * T], [k3, 2_000_000n * T], [k4, 4_000_000n * T]] },
  ];
  const stakeOf = (poolId: string, epoch: number) => sources.find((x) => x.pool_id === poolId && x.epoch === epoch)?.entries ?? [];
  const staked: Staked[] = poolLeaves.map((leaf) => ({
    terms: DEFAULT_TERMS,
    epochs: [...blocksByEpoch.get(leaf.pool_id)!].sort(([x], [y]) => x - y).map(([epoch, blocks]) => ({ epoch, blocks, stake: stakeOf(leaf.pool_id, epoch) })),
  }));
  const snapshotMs = slotAt(last) * 6000n;
  const p = (payment: string, stake: string) => `00${labelHex(`fixture: payment key ${payment}`, 28)}${stake.slice(2)}`;
  const at = (height: number, ahead: bigint) => ({ position: [height, 0, 0], time_ms: snapshotMs - ahead });
  const posted = (holder: number, address: string, sequence: number, where: { position: number[]; time_ms: bigint }, o: PayoutVariant = {}) =>
    payoutPosted(hex(genesisHash), 0, holders[holder], hex(address), sequence, where, o);
  const sponsor = testKey("fixture: a sponsor");
  const payouts = [
    posted(0, p("1a", k1), 0, at(4_099_000, 9_000_000n)),
    posted(0, p("1b", k1), 1, at(4_099_100, 8_000_000n)),
    posted(1, p("2b", k2), 0, at(4_099_200, 7_000_000n)),
    payoutPosted(hex(genesisHash), 0, sponsor, hex(p("sponsor", k3)), 0, at(4_099_300, 6_000_000n), { credential: k3 }),
    posted(2, p("sponsor", k3), 1, at(4_099_350, 5_500_000n), { signature: sign(null, label("fixture: the body of a sponsor's delegation transaction", 32), holders[2].key) }),
    posted(3, `60${labelHex("fixture: enterprise", 28)}`, 7, at(4_099_400, 5_000_000n)),
    posted(4, p("5", k5), 0, at(4_099_450, 4_500_000n)),
    posted(0, p("1c", k1), 2, { position: [4_100_003, 0, 0], time_ms: snapshotMs + 20_000n }),
  ];
  const payoutVerdicts = payouts.map((x) => payoutVerdict(hex(genesisHash), 0, x.posted));
  const minShare = 100_000_000n;
  const unaddressed = divided(poolLeaves, staked, { cap, min_share: minShare, carry_in: [], addressed: null });
  const addresses = new Map([...unaddressed.fresh.keys()].map((c) => {
    const chosen = payoutInForce(c, snapshotMs, payouts.map((x) => x.posted), payoutVerdicts);
    return [c, chosen === null ? null : (payoutVerdicts[chosen] as { address: string }).address];
  }));
  const { leaves, division } = divided(poolLeaves, staked, {
    cap, min_share: minShare, carry_in: [], addressed: new Set([...addresses].filter(([, address]) => address !== null).map(([c]) => c)),
  });
  const root = merkle(leaves).root;
  const total = sumAmounts(leaves.map((leaf) => BigInt(leaf.amount))).toString();
  const statement: StatementFile = {
    version: 3,
    ...deployment,
    period: 0,
    prev_digest: "00".repeat(32),
    rate: rate.toString(),
    period_cap: cap.toString(),
    min_share: minShare.toString(),
    leaves,
    leaf_count: leaves.length,
    root,
    total,
    digest: blake2b(rootPreimage({ ...deployment, period: 0, prev_digest: "00".repeat(32), root, total, leaf_count: leaves.length }), 32).toString("hex"),
    carry: division.carry,
    evidence: {
      first_block: 1,
      last_block: last,
      last_block_hash: hashes[last],
      finalized_head: { number: last + hold, hash: hashes[last + hold] },
      snapshot_time_ms: (slotAt(last) * 6000n).toString(),
      cardano_snapshot: { slot: cardanoBlocks[2].slot, block_hash: cardanoBlocks[2].hash },
      blocks_paid: paid,
      blocks_unpaid: last - paid,
      pools: division.pools,
      stake: division.stake,
      carry_in: division.carry_in,
      payouts: leaves.filter((leaf): leaf is DelegatorLeaf => !isPool(leaf)).map((leaf) => ({ index: leaf.index, address: addresses.get(leaf.credential)! })),
    },
    signatures: [],
  };
  const certified = [639, 640].map((epoch) => ({
    epoch,
    pools: [poolA, poolB]
      .map((pool_id) => ({ pool_id, stake: sumAmounts(stakeOf(pool_id, epoch).map(([, amount]) => amount)) }))
      .filter((entry) => entry.stake > 0n)
      .map((entry) => ({ pool_id: entry.pool_id, stake: entry.stake.toString() })),
  }));
  const vector: Vector = {
    name: "one period of period_eras 1 and hold_blocks 2, from two record files, ten Cardano transactions and the stake of two Cardano epochs",
    input: {
      config: {
        ...deployment, rate: rate.toString(), period_cap: cap.toString(), first_period: 0, period: 0,
        min_share: minShare.toString(), carry_start: 0, network_id: 0,
        cardano_first_epoch: epochs.cardano_first_epoch, cardano_first_epoch_ms: epochs.cardano_first_epoch_ms.toString(), cardano_epoch_ms: epochs.cardano_epoch_ms.toString(),
      },
      node: { genesis_hash: genesisHash, finalized_number: last + hold, parent_of_first: genesisHash },
      records: Object.entries(files).map(([path, text]) => ({ path, blake2b: blake2b(Buffer.from(text), 32).toString("hex") })),
      cardano: {
        tip_height: cardanoBlocks[2].height + 2160,
        blocks: cardanoBlocks,
        transactions,
        stake: sources.map((x) => ({ pool_id: x.pool_id, epoch: x.epoch, entries: x.entries.map(([credential, amount]) => ({ credential, amount: amount.toString() })) })),
        certified,
        payouts: payouts.map((x) => x.shown),
      },
    },
    expected: { text: statementText(statement) },
  };
  fixture = { vector, files, withBadSeal };
  return fixture;
}

export const buildFiles = () => periodFixture().files;

// The fixture's record files with one bad seal inside the period, for the test that the checker verifies every seal.
export const fixtureFilesWithBadSeal = () => periodFixture().withBadSeal();

export function buildVectors(): Record<string, Vector[]> {
  const cold = Array.from({ length: 8 }, (_, i) => testKey(`cold key ${i}`))
    .map((entry) => ({ ...entry, pool_id: blake2b(hex(entry.vkey), 28).toString("hex") }))
    .sort((a, b) => Buffer.compare(hex(a.pool_id), hex(b.pool_id)));
  const signers = Array.from({ length: 5 }, (_, i) => testKey(`root signer ${i}`)).sort((a, b) =>
    Buffer.compare(hex(a.vkey), hex(b.vkey)),
  );

  const RATE = 2_500_000n;
  const CAP = 1_000_000_000_000n;
  const MIN_SHARE = 1_000_000n;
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
    min_share: MIN_SHARE.toString(),
  };
  type Context = typeof context;

  const blocksOf = (i: number) => 1200 * (i + 1) + 37 * i;
  const poolsOf = (count: number) => cold.slice(0, count).map((pool, i) => ({ pool_id: pool.pool_id, blocks: blocksOf(i) }));
  const honest = (count: number) => leavesFor(poolsOf(count), RATE, CAP).leaves;

  type Under = { period_eras: number; hold_blocks: number; min_share?: string };
  const body = (period: number, leaves: Leaf[], under: Under = base, division: Split = undivided(leaves)) => ({
    period_eras: under.period_eras,
    hold_blocks: under.hold_blocks,
    period,
    min_share: under.min_share ?? MIN_SHARE.toString(),
    leaves,
    leaf_count: leaves.length,
    root: merkle(leaves).root,
    total: leaves.reduce((sum, leaf) => sum + BigInt(leaf.amount), 0n).toString(),
    pools: division.pools,
    carry: division.carry,
    carry_in: division.carry_in,
    stake: division.stake,
  });
  type Body = ReturnType<typeof body>;

  const digestOf = (signedUnder: Context, b: Body) =>
    blake2b(
      rootPreimage({ ...signedUnder, period: b.period, prev_digest: signedUnder.last_digest, root: b.root, total: b.total, leaf_count: b.leaf_count }),
      32,
    );
  const signaturesOver = (message: Buffer, by: number[]): Pair[] =>
    by.map((i) => ({ vkey: signers[i].vkey, signature: sign(null, message, signers[i].key).toString("hex") }));
  // A statement as statement.json holds it: the stake is evidence, which only a file carries.
  const seal = (signedUnder: Context, b: Body, by: number[] = [0, 1, 2]) => {
    const { stake: _stake, ...fields } = b;
    return { ...fields, signatures: signaturesOver(digestOf(signedUnder, b), by) };
  };
  const outcomeOf = (ctx: Context, b: Body) => {
    const digest = digestOf(ctx, b).toString("hex");
    return {
      digest,
      anchor: {
        p: "materios-reward", v: 3, chain: ctx.genesis_hash, eras: ctx.period_eras, hold: ctx.hold_blocks,
        period: b.period, prev: ctx.last_digest, root: b.root, total: b.total, leaves: b.leaf_count, digest,
        carry: carryDigestOf(b.carry),
      },
      posts: b.total === "0" ? "empty" : "pot",
    };
  };

  const five = honest(5);
  const fiveTree = merkle(five);
  const fiveBody = body(7, five);
  const keyCredential = (name: string) => `01${labelHex(name, 28)}`;
  const scriptCredential = (name: string) => `02${labelHex(name, 28)}`;
  const delegatorLeaf = (index: number, credential: string, amount: string): DelegatorLeaf => ({ kind: 2, index, credential, amount });

  const leaf: Vector[] = [
    { name: "an SPO leaf", input: five[2], expected: { encoding: leafBytes(five[2]).toString("hex"), hash: fiveTree.leaf_hashes[2] } },
    ...[
      { name: "smallest values", leaf: { kind: 1, index: 0, pool_id: cold[0].pool_id, blocks: 1, amount: "1" } },
      { name: "largest values", leaf: { kind: 1, index: 1023, pool_id: "ff".repeat(28), blocks: 72000, amount: ((1n << 63n) - 1n).toString() } },
    ].map(({ name, leaf: l }) => ({ name, input: l, expected: { encoding: leafBytes(l).toString("hex"), hash: hashLeaf(l).toString("hex") } })),
    ...[
      { name: "a delegator leaf with a stake key", leaf: delegatorLeaf(5, keyCredential("delegator stake key 0"), "4321000000") },
      { name: "a delegator leaf with a stake script", leaf: delegatorLeaf(6, scriptCredential("delegator stake script 0"), "1") },
      { name: "a delegator leaf of the largest values", leaf: delegatorLeaf(1023, `02${"ff".repeat(28)}`, MAX_AMOUNT.toString()) },
    ].map(({ name, leaf: l }) => ({ name, input: l, expected: { encoding: leafBytes(l).toString("hex"), hash: hashLeaf(l).toString("hex") } })),
    { name: "the reserved attestor kind 3 has no encoding", input: { ...five[2], kind: 3 }, expected: { refused: "reserved-kind" } },
    { name: "kind 0 is not a kind", input: { ...five[2], kind: 0 }, expected: { refused: "unknown-kind" } },
    { name: "kind 4 is not a kind", input: { ...five[2], kind: 4 }, expected: { refused: "unknown-kind" } },
    { name: "a credential tag that is neither key nor script has no encoding", input: delegatorLeaf(5, `03${labelHex("delegator stake key 0", 28)}`, "1"), expected: { refused: "no-encoding" } },
    { name: "a credential without its tag has no encoding", input: delegatorLeaf(5, labelHex("delegator stake key 0", 28), "1"), expected: { refused: "no-encoding" } },
    { name: "a delegator amount above MAX_AMOUNT has no encoding", input: delegatorLeaf(5, keyCredential("delegator stake key 0"), (MAX_AMOUNT + 1n).toString()), expected: { refused: "no-encoding" } },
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

  const mixedPools = honest(2);
  const mixed: Leaf[] = [
    ...mixedPools,
    delegatorLeaf(2, keyCredential("delegator stake key 0"), "4321000000"),
    delegatorLeaf(3, keyCredential("delegator stake key 1"), "2000000"),
    delegatorLeaf(4, scriptCredential("delegator stake script 0"), "1500000"),
  ];
  const tree: Vector[] = [
    ...[0, 1, 2, 3, 5, 8].map((count) => ({ name: `${count} leaves`, input: { leaves: honest(count) }, expected: merkle(honest(count)) })),
    { name: "two pool leaves and three delegator leaves", input: { leaves: mixed }, expected: merkle(mixed) },
  ];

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
  const holder = (name: string) => keyCredential(`delegator ${name}`);
  const [ka, kb, kc, ke, kf, kg, kh, ki] = ["a", "b", "c", "e", "f", "g", "h", "i"].map(holder);
  const sd = scriptCredential("delegator d");
  const fiveStakes: Staked[] = [
    { terms: DEFAULT_TERMS, epochs: [{ epoch: 700, blocks: five[0].blocks, stake: [[ka, 6_000_000_000_000n], [kb, 2_000_000_000_000n], [ke, 1_000_000n], [ki, 2_000_000n]] }] },
    { terms: { mode: 0, value: 500n }, epochs: [
      { epoch: 700, blocks: 1000, stake: [[kc, 3_000_000_000_000n]] },
      { epoch: 701, blocks: five[1].blocks - 1000, stake: [[kc, 3_000_000_000_000n], [sd, 1_000_000_000_000n]] },
    ] },
    { terms: { mode: 1, value: 1n }, epochs: [{ epoch: 700, blocks: five[2].blocks, stake: [[ka, 1_000_000_000_000n], [kf, 700_000_000_000n], [kh, 1_000_000n]] }] },
    { terms: { mode: 1, value: 2_000_000_000n }, epochs: [{ epoch: 700, blocks: 500, stake: [] }, { epoch: 701, blocks: five[3].blocks - 500, stake: [[kb, 5_000_000_000_000n]] }] },
    { terms: DEFAULT_TERMS, epochs: [{ epoch: 701, blocks: five[4].blocks, stake: [] }] },
  ];
  const fiveCarryIn: [string, bigint][] = [[ke, 999_800n], [kg, 5_000_000n]];
  const delegation = (o: Partial<Division> = {}) =>
    divided(five, fiveStakes, { cap: CAP, min_share: MIN_SHARE, carry_in: fiveCarryIn, addressed: null, ...o });
  const delegated = delegation();
  const delegatedBody = body(7, delegated.leaves, base, delegated.division);
  const addressedFive = new Set([ka, kb, kc, ke, kf, kg, kh, ki]);
  const interimDelegated = delegation({ addressed: addressedFive });
  const interimDelegatedBody = body(7, interimDelegated.leaves, base, interimDelegated.division);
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
    statementCase("period 7, five pools and their delegators", context, delegatedBody),
    statementCase("before a registry exists: a script credential is carried", { ...context, registry_policy: "00".repeat(28), registry_name: "" }, interimDelegatedBody),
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
  const claimOf = <L extends Leaf>(leaves: L[], index: number) => ({ ...leaves[index], proof: merkle(leaves).proofs[index] });
  const claimCase = (name: string, leaves: Leaf[], claimed: number[], index: number): Vector => ({
    name,
    input: { pot: pot(leaves, claimed), claim: claimOf(leaves, index) },
    expected: { remaining_after: pot(leaves, [...claimed, index]).remaining, claimed_after: bitmap(leaves.length, [...claimed, index]) },
  });
  const delegatorClaimCase = (name: string, leaves: Leaf[], claimed: number[], index: number, withdrawals: string[]): Vector => {
    const { input, expected } = claimCase(name, leaves, claimed, index);
    return { name, input: { ...(input as object), withdrawals }, expected };
  };
  const credentialOf = (leaf: Leaf) => (leaf as DelegatorLeaf).credential;
  const claim: Vector[] = [
    delegatorClaimCase("a delegator leaf claimed with a withdrawal from its stake key", mixed, [], 2, [credentialOf(mixed[2])]),
    delegatorClaimCase("a delegator leaf of a stake script claimed beside a withdrawal from another credential", mixed, [0, 2], 4, [credentialOf(mixed[3]), credentialOf(mixed[4])]),
    claimCase("a pool leaf claimed beside delegator leaves", mixed, [2], 1),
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
  // A registry datum holds no min_share: that parameter is the statement's alone.
  const datumOf = ({ min_share: _minShare, ...fields }: Context) => fields;
  const postCase = (name: string, registry: Context, b: Body): Vector => ({
    name,
    input: { registry: datumOf(registry), redeemer: redeemerOf(registry, b) },
    expected: {
      next_period: registry.next_period + 1,
      last_digest: digestOf(registry, b).toString("hex"),
      pot: b.total === "0" ? null : { period: registry.next_period, root: b.root, leaf_count: b.leaf_count, remaining: b.total, claimed: bitmap(b.leaf_count, []) },
    },
  });
  const refusedPost = (name: string, refused: string, registry: Context, redeemer: unknown): Vector => ({
    name,
    input: { registry: datumOf(registry), redeemer },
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
    refusedPost("more leaves than MAX_LEAVES", "leaf-count", context, redeemerOf(context, { ...fiveBody, leaf_count: 1025 })),
    refusedPost("a total above the cap", "total-over-cap", { ...context, period_cap: (BigInt(fiveBody.total) - 1n).toString() }, redeemerOf(context, fiveBody)),
    refusedPost("no leaves but a total", "empty-period-total", afterFive, redeemerOf(afterFive, { ...emptyBody, total: "1" })),
    refusedPost("no leaves but a root that is not the empty hash", "empty-period-root", afterFive, redeemerOf(afterFive, { ...emptyBody, root: fiveBody.root })),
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
  type Paid = { value: { lovelace: string; assets: Record<string, string> }; datum: "none" | "hash" | "inline"; reference_script: boolean };
  const held = (lovelace: bigint, cmatra: bigint, extra: Record<string, string> = {}) => ({
    lovelace: lovelace.toString(),
    assets: { ...(cmatra > 0n ? { [CMATRA]: cmatra.toString() } : {}), ...extra },
  });
  const paid = (value: Paid["value"], change: Partial<Paid> = {}): Paid => ({ value, datum: "none", reference_script: false, ...change });
  const TREASURY_LOVELACE = 900_000_000n;
  const TREASURY_CMATRA = 50_000_000n;
  const TOTAL = 1_000_000n;
  // A post that moves TOTAL cMATRA out of one treasury input and gives `given` lovelace toward a pot of `pot_lovelace`.
  const treasuryValue = (pot_lovelace: string, given: string, change: { inputs?: Paid["value"][]; outputs?: Paid[] } = {}) => ({
    rule: "treasury",
    cmatra: CMATRA,
    total: TOTAL.toString(),
    pot_lovelace,
    inputs: change.inputs ?? [held(TREASURY_LOVELACE, TREASURY_CMATRA)],
    outputs: change.outputs ?? [paid(held(TREASURY_LOVELACE - BigInt(given), TREASURY_CMATRA - TOTAL))],
  });
  const change = (extra: Partial<Paid> = {}, assets: Record<string, string> = {}) =>
    [paid(held(TREASURY_LOVELACE - 3_000_000n, TREASURY_CMATRA - TOTAL, assets), extra)];
  const potReturned = held(5_000_000n, 1000n);
  const returnValue = (output: Paid, pot = potReturned) => ({ rule: "return", cmatra: CMATRA, pot, output });
  const eight = Array.from({ length: 8 }, () => held(10_000_000n, TOTAL));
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
    valueCase("treasury: the treasury gains lovelace in a post", treasuryValue("3000000", "-1000000")),
    valueCase("treasury: a pot of exactly MAX_POT_LOVELACE takes all of it", treasuryValue("5000000", "5000000")),
    valueCase("treasury: one cMATRA unit too few kept", treasuryValue("3000000", "3000000", { outputs: [paid(held(TREASURY_LOVELACE - 3_000_000n, TREASURY_CMATRA - TOTAL - 1n))] }), "treasury-cmatra"),
    valueCase("treasury: every cMATRA spent and no change output", treasuryValue("3000000", "0", { inputs: [held(2_000_000n, TOTAL)], outputs: [] })),
    valueCase("treasury: MAX_TREASURY_INPUTS inputs into one output", treasuryValue("3000000", "3000000", { inputs: eight, outputs: [paid(held(77_000_000n, 7n * TOTAL))] })),
    valueCase("treasury: one input more than MAX_TREASURY_INPUTS", treasuryValue("3000000", "3000000", { inputs: [...eight, held(10_000_000n, TOTAL)], outputs: [paid(held(87_000_000n, 8n * TOTAL))] }), "too-many-treasury-inputs"),
    valueCase("treasury: the change split into two outputs", treasuryValue("3000000", "3000000", { outputs: [paid(held(800_000_000n, 40_000_000n)), paid(held(97_000_000n, TREASURY_CMATRA - TOTAL - 40_000_000n))] }), "too-many-treasury-outputs"),
    valueCase("treasury: an input that holds a junk asset", treasuryValue("3000000", "3000000", { inputs: [held(TREASURY_LOVELACE, TREASURY_CMATRA, { [OTHER]: "1" })] }), "treasury-input-asset"),
    valueCase("treasury: a junk asset in the change output", treasuryValue("3000000", "3000000", { outputs: change({}, { [OTHER]: "1" }) }), "treasury-output-asset"),
    valueCase("treasury: the change output carries a datum hash", treasuryValue("3000000", "3000000", { outputs: change({ datum: "hash" }) }), "treasury-datum"),
    valueCase("treasury: the change output carries an inline datum", treasuryValue("3000000", "3000000", { outputs: change({ datum: "inline" }) }), "treasury-datum"),
    valueCase("treasury: the change output carries a reference script", treasuryValue("3000000", "3000000", { outputs: change({ reference_script: true }) }), "treasury-reference-script"),
    valueCase("return: the pot's whole value back to the treasury", returnValue(paid(potReturned))),
    valueCase("return: lovelace added on the way back", returnValue(paid(held(6_000_000n, 1000n)))),
    valueCase("return: an expired pot's output carries a datum hash", returnValue(paid(potReturned, { datum: "hash" })), "return-datum"),
    valueCase("return: a cancelled pot's output carries an inline datum", returnValue(paid(potReturned, { datum: "inline" })), "return-datum"),
    valueCase("return: the output carries a reference script", returnValue(paid(potReturned, { reference_script: true })), "return-reference-script"),
    valueCase("return: a junk asset added to the output", returnValue(paid(held(5_000_000n, 1000n, { [OTHER]: "1" }))), "return-asset"),
    valueCase("return: a pot that holds a junk asset cannot be returned", returnValue(paid(held(5_000_000n, 1000n)), held(5_000_000n, 1000n, { [OTHER]: "1" })), "pot-asset"),
    valueCase("return: one cMATRA unit kept back", returnValue(paid(held(5_000_000n, 999n))), "return-cmatra"),
    valueCase("return: one lovelace kept back", returnValue(paid(held(4_999_999n, 1000n))), "return-lovelace"),
  ];

  const T0 = 1_795_000_000_000n;
  const CHAIN_START = 1_764_892_800_000n;
  const [CLAIM_DELAY, CLAIM_WINDOW, ROTATION_DELAY, HOUR] = [172_800_000n, 15_552_000_000n, 604_800_000n, 3_600_000n];
  const OPEN = T0 + HOUR + CLAIM_DELAY;
  const EXPIRY = OPEN + CLAIM_WINDOW;
  const EFFECTIVE = T0 + HOUR + ROTATION_DELAY;
  const text = (at: bigint | null) => (at === null ? null : at.toString());
  const timeCase = (name: string, input: Record<string, string | number | null>, expected: object): Vector => ({ name, input, expected });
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
    ...[[5, 14400, 7], [1, 14400, 38]].flatMap(([eras, holdBlocks, p]) => {
      const earliest = CHAIN_START + (BigInt((p + 1) * eras * ERA_LENGTH + holdBlocks)) * 6000n;
      const clock = (lo: bigint | null) => ({ op: "post-clock", lo: text(lo), chain_start_ms: text(CHAIN_START), slot_ms: "6000", period: p, period_eras: eras, hold_blocks: holdBlocks });
      return [
        timeCase(`post-clock: period_eras ${eras}, lower bound at the earliest time`, clock(earliest), accepted),
        timeCase(`post-clock: period_eras ${eras}, lower bound one millisecond early`, clock(earliest - 1n), { refused: "too-early" }),
      ];
    }),
    timeCase("post-clock: no lower bound", { op: "post-clock", lo: null, chain_start_ms: text(CHAIN_START), slot_ms: "6000", period: 7, period_eras: 5, hold_blocks: 14400 }, { refused: "unbounded" }),
    ...(() => {
      const chain = (lo: bigint, attempts: number) => ({ op: "post-chain", lo: text(lo), chain_start_ms: text(CHAIN_START), slot_ms: "6000", period_eras: 5, hold_blocks: 14400, next_period: 7, attempts });
      const earliest = (p: number) => CHAIN_START + BigInt((p + 1) * 5 * ERA_LENGTH + 14400) * 6000n;
      return [
        timeCase("post-chain: one validity window posts one period and refuses the next", chain(earliest(7), 10), { posted: 1 }),
        timeCase("post-chain: a lower bound before the period's earliest time posts nothing", chain(earliest(7) - 1n, 10), { posted: 0 }),
        timeCase("post-chain: a backlog whose periods have all ended posts at once", chain(earliest(11), 10), { posted: 5 }),
      ];
    })(),
  ];

  const BLOCK_1_SLOT = CHAIN_START / 6000n + 1n;
  const DAY = 86_400_000n;
  const clockCase = (name: string, chainStart: bigint, slotMs: bigint, expected: object): Vector =>
    ({ name, input: { op: "clock", chain_start_ms: chainStart.toString(), slot_ms: slotMs.toString(), block_1_slot: BLOCK_1_SLOT.toString() }, expected });
  const HONEST_LO = CHAIN_START + BigInt(8 * 5 * ERA_LENGTH + 14400) * 6000n;
  const windowCase = (name: string, chainStart: bigint): Vector => {
    let next = 7;
    while (chainStart + BigInt((next + 1) * 5 * ERA_LENGTH + 14400) * 6000n <= HONEST_LO) next += 1;
    const input = { op: "window", chain_start_ms: chainStart.toString(), slot_ms: "6000", period_eras: 5, hold_blocks: 14400, next_period: 7, lo: HONEST_LO.toString() };
    return { name, input, expected: { posted: next - 7, next_period: next } };
  };
  const delayBounds = { min_claim_delay_ms: DAY.toString(), max_claim_window_ms: (365n * DAY).toString(), min_rotation_delay_ms: (3n * DAY).toString() };
  const delaysCase = (name: string, claimDelay: bigint, claimWindow: bigint, rotationDelay: bigint, expected: object): Vector => ({
    name,
    input: { op: "delays", claim_delay_ms: claimDelay.toString(), claim_window_ms: claimWindow.toString(), rotation_delay_ms: rotationDelay.toString(), ...delayBounds },
    expected,
  });
  const topUpCase = (name: string, cap: bigint, treasury: bigint[], pots: bigint[], topUp: bigint[], refused?: string): Vector => ({
    name,
    input: { op: "top-up", period_cap: cap.toString(), tranche_periods: 18, treasury: treasury.map(String), pots: pots.map(String), top_up: topUp.map(String) },
    expected: refused ? { refused } : { held_after: [...treasury, ...pots, ...topUp].reduce((total, amount) => total + amount, 0n).toString() },
  });
  const capCase = (name: string, rate: bigint, cap: bigint, periodEras: number): Vector => ({
    name,
    input: { op: "cap", rate: rate.toString(), period_cap: cap.toString(), period_eras: periodEras },
    expected: 5n * cap === 6n * rate * BigInt(periodEras * ERA_LENGTH) ? accepted : { refused: "wrong-cap" },
  });
  const deployment: Vector[] = [
    clockCase("clock: chain_start_ms one slot before block 1's slot", (BLOCK_1_SLOT - 1n) * 6000n, 6000n, accepted),
    clockCase("clock: chain_start_ms one slot early", (BLOCK_1_SLOT - 2n) * 6000n, 6000n, { refused: "wrong-chain-start" }),
    clockCase("clock: chain_start_ms 0", 0n, 6000n, { refused: "wrong-chain-start" }),
    clockCase("clock: chain_start_ms one millisecond late", (BLOCK_1_SLOT - 1n) * 6000n + 1n, 6000n, { refused: "wrong-chain-start" }),
    clockCase("clock: a slot length other than SLOT_MS", (BLOCK_1_SLOT - 1n) * 5000n, 5000n, { refused: "wrong-slot-ms" }),
    windowCase("window: the exact clock posts one period", CHAIN_START),
    windowCase("window: chain_start_ms 0 posts thousands of periods", 0n),
    delaysCase("delays: the OPEN-3 defaults", CLAIM_DELAY, CLAIM_WINDOW, ROTATION_DELAY, accepted),
    delaysCase("delays: every delay at its bound", DAY, 365n * DAY, 3n * DAY, accepted),
    delaysCase("delays: a claim delay one millisecond short", DAY - 1n, CLAIM_WINDOW, ROTATION_DELAY, { refused: "claim-delay-short" }),
    delaysCase("delays: a claim window of zero", CLAIM_DELAY, 0n, ROTATION_DELAY, { refused: "claim-window" }),
    delaysCase("delays: a claim window one millisecond over", CLAIM_DELAY, 365n * DAY + 1n, ROTATION_DELAY, { refused: "claim-window" }),
    delaysCase("delays: a rotation delay one millisecond short", CLAIM_DELAY, CLAIM_WINDOW, 3n * DAY - 1n, { refused: "rotation-delay-short" }),
    topUpCase("top-up: to exactly the tranche", CAP, [3n * CAP], [], [10n * CAP, 5n * CAP]),
    topUpCase("top-up: one base unit past the tranche", CAP, [3n * CAP + 1n], [], [10n * CAP, 5n * CAP], "tranche-exceeded"),
    topUpCase("top-up: an open pot's remainder counts toward the tranche", CAP, [3n * CAP], [CAP / 2n], [10n * CAP, 5n * CAP], "tranche-exceeded"),
    topUpCase("top-up: an output below period_cap", CAP, [], [], [CAP, CAP - 1n], "top-up-output-small"),
    topUpCase("top-up: more outputs than MAX_TREASURY_INPUTS", CAP, [], [], Array.from({ length: 9 }, () => CAP), "too-many-top-up-outputs"),
    topUpCase("top-up: the mainnet tranche of 18 periods at six decimals", 432_000n * 10n ** 6n, [], [], [6n, 6n, 6n].map((periods) => periods * 432_000n * 10n ** 6n)),
    capCase("cap: mainnet, 432 000 cMATRA a period at 5 a block, six decimals", 5n * 10n ** 6n, 432_000n * 10n ** 6n, 5),
    capCase("cap: period_eras 1 at the same rate", 5n * 10n ** 6n, 86_400n * 10n ** 6n, 1),
    capCase("cap: revision 3.1's cap, the rate times the period's blocks", 5n * 10n ** 6n, 360_000n * 10n ** 6n, 5),
    capCase("cap: one base unit above", 5n * 10n ** 6n, 432_000n * 10n ** 6n + 1n, 5),
  ];

  const script = (name: string): Address => ({ payment: { kind: "script", hash: labelHex(name, 28) }, stake: null });
  const treasuryAddress = script("treasury script hash");
  const potAddress: Address = { payment: { kind: "script", hash: potScript }, stake: null };
  const guardians = Array.from({ length: 3 }, (_, i) => labelHex(`guardian key hash ${i}`, 28)).sort();
  const mintDatum: RegistryDatum = {
    version: 3,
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
    chain_start_ms: CHAIN_START.toString(),
    slot_ms: "6000",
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
  const claimRedeemer = (leaves: PoolLeaf[], index: number, beneficiary: Address, signed: boolean) => {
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
  const claimDelegator = (leaves: Leaf[], index: number, beneficiary: Address) => {
    const { credential: tagged, amount, proof } = claimOf(leaves, index) as DelegatorLeaf & { proof: string[] };
    const c: Credential = { kind: tagged.startsWith("01") ? "key" : "script", hash: tagged.slice(2) };
    return { name: "ClaimDelegator", index, credential: c, amount, proof, beneficiary };
  };
  const claimDelegatorCase = (name: string, c: ReturnType<typeof claimDelegator>) =>
    typed(name, "pot-redeemer", c, con(3, whole(c.index), credential(c.credential), whole(c.amount), byteList(c.proof), address(c.beneficiary)));
  const termsDatumCase = (name: string, d: { pool_id: string; mode: number; value: string; period: number; sequence: number }) => {
    const secret = secpSecret(`terms datum: ${name}`);
    const declared = { ...d, value: BigInt(d.value) };
    const signature = lowS(secpSign(secret, blake2b(termsMessage(hex(nft.genesis_hash), declared), 32), secpNonce(`terms datum: ${name}`)));
    const shown = { ...d, cross_chain_key: secpPublic(secret).toString("hex"), signature: signature.toString("hex") };
    return typed(name, "terms-datum", shown, termsDatum(declared, secpPublic(secret), signature));
  };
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
    claimDelegatorCase("ClaimDelegator of a stake key's leaf to a base address", claimDelegator(mixed, 2, keyAddress({ kind: "key", hash: credentialOf(mixed[2]).slice(2) }))),
    claimDelegatorCase("ClaimDelegator of a stake script's leaf to a script address", claimDelegator(mixed, 4, { ...treasuryAddress, stake: null })),
    termsDatumCase("the terms datum of a margin declaration", { pool_id: cold[0].pool_id, mode: 0, value: "400", period: 2, sequence: 1 }),
    termsDatumCase("the terms datum of a flat declaration with the largest values", { pool_id: cold[1].pool_id, mode: 1, value: MAX_AMOUNT.toString(), period: 2 ** 32 - 1, sequence: 2 ** 32 - 1 }),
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
    mintCase("the revision 2 datum version", mintInput({}, { version: 2 }), "bad-version"),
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
    mintCase("a slot length of 0", mintInput({}, { slot_ms: "0" }), "bad-clock"),
    mintCase("a negative chain start", mintInput({}, { chain_start_ms: "-1" }), "bad-clock"),
    mintCase("a chain start above MAX_AMOUNT", mintInput({}, { chain_start_ms: (1n << 63n).toString() }), "bad-clock"),
  ];

  const payoutAddress = (credential: string) => `00${labelHex(`payment key of ${credential}`, 28)}${credential.slice(2)}`;
  const evidenceFor = (b: Body, interimFile: boolean): Evidence => {
    const within = bounds(b, b.period);
    const paid = b.leaves.filter(isPool).reduce((sum, l) => sum + l.blocks, 0);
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
      pools: b.pools,
      stake: b.stake,
      carry_in: b.carry_in,
      payouts: interimFile
        ? b.leaves.filter((l): l is DelegatorLeaf => !isPool(l)).map((l) => ({ index: l.index, address: payoutAddress(l.credential) }))
        : [],
    };
  };
  const fileOf = (ctx: Context, b: Body, by: number[] = []): StatementFile => ({
    version: 3,
    genesis_hash: ctx.genesis_hash,
    registry_policy: ctx.registry_policy,
    registry_name: ctx.registry_name,
    period_eras: ctx.period_eras,
    hold_blocks: ctx.hold_blocks,
    period: b.period,
    prev_digest: ctx.last_digest,
    rate: ctx.rate,
    period_cap: ctx.period_cap,
    min_share: b.min_share,
    leaves: b.leaves,
    leaf_count: b.leaf_count,
    root: b.root,
    total: b.total,
    digest: digestOf(ctx, b).toString("hex"),
    carry: b.carry,
    evidence: evidenceFor(b, ctx.registry_policy === "00".repeat(28)),
    signatures: seal(ctx, b, by).signatures,
  });
  const fileCase = (name: string, file: StatementFile): Vector => ({ name, input: { statement: file }, expected: { text: statementText(file) } });
  const interim: Context = { ...context, registry_policy: "00".repeat(28), registry_name: "" };
  const fiveFile = fileOf(context, fiveBody);
  const revisionThreeText = (() => {
    const { min_share: _minShare, carry: _carry, evidence, ...rest } = JSON.parse(statementText(fiveFile));
    const { pools: _pools, stake: _stake, carry_in: _carryIn, payouts: _payouts, ...oldEvidence } = evidence;
    return `${JSON.stringify({ ...rest, version: 2, evidence: oldEvidence }, null, 2)}\n`;
  })();
  const statementFile: Vector[] = [
    fileCase("period 7 as the builder writes it, unsigned", fiveFile),
    fileCase("the same statement with three signatures", fileOf(context, fiveBody, [0, 1, 2])),
    fileCase("an empty period", fileOf(afterFive, emptyBody)),
    fileCase("every amount rounds to zero", fileOf(dustContext, dustBody)),
    fileCase("period_eras 1: period 38", fileOf(eraContext, eraBody)),
    fileCase("before a registry exists", fileOf(interim, fiveBody)),
    fileCase("period 7 with delegator leaves and a carry", fileOf(context, delegatedBody)),
    fileCase("before a registry exists, with the address of each delegator leaf", fileOf(interim, interimDelegatedBody)),
    { name: "a statement with a key this version does not define has no file", input: { statement: { ...fiveFile, note: "" } }, expected: { refused: "not-canonical" } },
    { name: "a revision 3.1 statement file has no version 3 reading", input: { text: revisionThreeText }, expected: { refused: "not-canonical" } },
  ];

  const interimFields = (ctx: Context, b: Body) => {
    const fields: RootFields = {
      genesis_hash: ctx.genesis_hash, registry_policy: ctx.registry_policy, registry_name: ctx.registry_name,
      period_eras: ctx.period_eras, hold_blocks: ctx.hold_blocks,
      period: b.period, prev_digest: ctx.last_digest, root: b.root, total: b.total, leaf_count: b.leaf_count,
    };
    return { ...fields, digest: blake2b(rootPreimage(fields), 32).toString("hex"), carry: [] as Carried[] };
  };
  const deploymentOnly: Deployment = { ...nft, registry_policy: "00".repeat(28), registry_name: "", period_eras: 5, hold_blocks: 14400 };
  const previous38 = interimFields({ ...interim, last_digest: "00".repeat(32) }, body(38, honest(2)));
  const sequenceCase = (name: string, input: object, expected: object): Vector => ({
    name,
    input: { deployment: deploymentOnly, first_period: 38, carry_start: 38, previous: null, registry: null, ...input },
    expected,
  });
  const zero = { prev_digest: "00".repeat(32), carry_in: [] };
  const chained = { prev_digest: previous38.digest, carry_in: [] };
  const owed: Carried[] = [{ credential: kb, amount: "77" }, { credential: sd, amount: "5" }];
  const carrying38 = { ...previous38, carry: owed };
  const registryDeployment: Deployment = { ...nft, period_eras: 5, hold_blocks: 14400 };
  const registryFirst = (input: object) => ({ deployment: registryDeployment, first_period: 39, registry: { next_period: 39, last_digest: "00".repeat(32) }, ...input });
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
    sequenceCase("the carry of the previous file is the carry in", { period: 39, previous: carrying38 }, { prev_digest: previous38.digest, carry_in: owed }),
    sequenceCase("a registry's first period carries in the interim's last file", registryFirst({ period: 39, previous: carrying38 }), { prev_digest: "00".repeat(32), carry_in: owed }),
    sequenceCase("a registry's first period with no interim file to carry from", registryFirst({ period: 39 }), { refused: "wrong-period" }),
    sequenceCase("a registry's first period whose interim file does not hash to its digest", registryFirst({ period: 39, previous: { ...carrying38, total: "1" } }), { refused: "wrong-prev-digest" }),
    sequenceCase("a previous file whose carry is out of order", { period: 39, previous: { ...carrying38, carry: [...owed].reverse() } }, { refused: "wrong-prev-digest" }),
    sequenceCase("a previous file that carries nothing to a credential", { period: 39, previous: { ...carrying38, carry: [{ credential: kb, amount: "0" }] } }, { refused: "wrong-prev-digest" }),
    sequenceCase("a carry that starts after the first period", { period: 38, carry_start: 39 }, { refused: "bad-parameters" }),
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
  const refusedDelegatorClaim = (name: string, refused: string, c: unknown, withdrawals: string[]): Vector => ({
    name,
    input: { type: "claim", pot: pot(mixed, []), claim: c, withdrawals },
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
  const reserved = five.map((l) => (l.index === 2 ? { ...l, kind: 3 } : l));
  const zeroBlocks = five.map((l) => (l.index === 1 ? { ...l, blocks: 0, amount: "0" } : l));
  const overpaid = five.map((l) => (l.index === 0 ? { ...l, amount: (BigInt(l.amount) + 1n).toString() } : l));
  const otherGenesis: Context = { ...context, genesis_hash: labelHex("another genesis", 32) };
  const otherRegistry: Context = { ...context, registry_policy: labelHex("another registry policy", 28) };
  const sealedFive = seal(context, fiveBody);
  const fivePot = pot(five, []);
  const longEra = body(38, [{ kind: 1, index: 0, pool_id: cold[0].pool_id, blocks: 14401, amount: (14401n * RATE).toString() }], ONE_ERA);

  const fiveText = statementText(fiveFile);
  const splitOf = (change: (division: Split) => void): Split => {
    const division = structuredClone(delegated.division);
    change(division);
    return division;
  };
  const withLeaves = (leaves: Leaf[], division = delegated.division, under: Under = base) => seal(context, body(7, reindexed(leaves), under, division));
  const poolPart = delegated.leaves.filter(isPool);
  const delegatorPart = delegated.leaves.filter((l): l is DelegatorLeaf => !isPool(l));
  const smallest = delegatorPart.reduce((least, l) => (BigInt(l.amount) < BigInt(least.amount) ? l : least));
  const raised = (BigInt(smallest.amount) + 1n).toString();
  const atCap: Context = { ...context, period_cap: sumAmounts(five.map((l) => BigInt(l.amount))).toString() };
  const delegatorNegatives: Vector[] = [
    refusedStatement("a delegator leaf ahead of a pool leaf", "unsorted-leaves", { context, statement: withLeaves([...poolPart.slice(0, 4), delegatorPart[0], poolPart[4], ...delegatorPart.slice(1)]) }),
    refusedStatement("two delegator leaves for one credential", "duplicate-credential", { context, statement: withLeaves([...poolPart, delegatorPart[0], ...delegatorPart]) }),
    refusedStatement("delegator leaves out of credential order", "unsorted-leaves", { context, statement: withLeaves([...poolPart, delegatorPart[1], delegatorPart[0], ...delegatorPart.slice(2)]) }),
    refusedStatement("a delegator leaf whose credential tag is 3", "no-encoding", { context, statement: withLeaves([...poolPart, { ...delegatorPart[0], credential: `03${delegatorPart[0].credential.slice(2)}` }, ...delegatorPart.slice(1)]) }),
    refusedStatement("a pool leaf that keeps less than its amount less what it delegated", "amount-mismatch", { context, statement: withLeaves(delegated.leaves, splitOf((d) => { d.pools[0].delegated = (BigInt(d.pools[0].delegated) - 1n).toString(); })) }),
    refusedStatement("a fee that is not the fee of the pool's terms", "amount-mismatch", { context, statement: withLeaves(delegated.leaves, splitOf((d) => { d.pools[1].fee = (BigInt(d.pools[1].fee) + 1n).toString(); })) }),
    refusedStatement("a margin below MIN_MARGIN_BPS with its own fee", "amount-mismatch", { context, statement: withLeaves(delegated.leaves, splitOf((d) => {
      d.pools[0].value = "200";
      d.pools[0].fee = feeOf({ mode: 0, value: 200n }, BigInt(d.pools[0].amount)).toString();
    })) }),
    refusedStatement("a pool that delegates more than its amount less its fee", "amount-mismatch", { context, statement: withLeaves(
      delegated.leaves.map((l) => (isPool(l) && l.pool_id === five[4].pool_id ? { ...l, amount: (BigInt(feeOf(DEFAULT_TERMS, BigInt(five[4].amount))) - 1n).toString() } : l)),
      splitOf((d) => { d.pools[4].delegated = (BigInt(d.pools[4].amount) - BigInt(d.pools[4].fee) + 1n).toString(); })) }),
    refusedStatement("a statement under another min_share", "parameter-mismatch", { context, statement: withLeaves(delegated.leaves, delegated.division, { ...base, min_share: "2000000" }) }),
    refusedStatement("a delegator leaf below min_share", "below-min-share", { context: { ...context, min_share: raised }, statement: withLeaves(delegated.leaves, delegated.division, { ...base, min_share: raised }) }),
    refusedStatement("a total above the cap paid from the carry", "total-over-cap", { context: atCap, statement: seal(atCap, delegatedBody) }),
    refusedStatement("a carry out of credential order", "carry-mismatch", { context, statement: withLeaves(delegated.leaves, splitOf((d) => { d.carry.reverse(); })) }),
    refusedStatement("a carry entry of zero", "carry-mismatch", { context, statement: withLeaves(delegated.leaves, splitOf((d) => { d.carry.push({ credential: scriptCredential("delegator z"), amount: "0" }); })) }),
    refusedStatement("delegator leaves and a carry that do not add up", "carry-mismatch", { context, statement: withLeaves(delegated.leaves, splitOf((d) => { d.carry_in = (BigInt(d.carry_in) + 1n).toString(); })) }),
  ];
  const delegatedText = statementText(fileOf(context, delegatedBody));
  const interimText = statementText(fileOf(interim, interimDelegatedBody));
  const reworked = (source: string, change: (file: any) => void) => {
    const file = JSON.parse(source);
    change(file);
    return `${JSON.stringify(file, null, 2)}\n`;
  };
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
    ...delegatorNegatives,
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
    refusedClaim("a claim of a reserved-kind leaf", "reserved-kind", fivePot, { ...claimOf(five, 2), kind: 3 }),
    refusedDelegatorClaim("a delegator claim with no withdrawal", "no-withdrawal", claimOf(mixed, 2), []),
    refusedDelegatorClaim("a delegator claim that withdraws from another credential", "no-withdrawal", claimOf(mixed, 2), [credentialOf(mixed[3])]),
    refusedDelegatorClaim("a pool leaf's proof presented as a delegator claim", "proof-mismatch",
      { kind: 2, index: 0, credential: `01${mixedPools[0].pool_id}`, amount: mixedPools[0].amount, proof: merkle(mixed).proofs[0] }, [`01${mixedPools[0].pool_id}`]),
    refusedDelegatorClaim("a delegator leaf claimed with a larger amount", "proof-mismatch", { ...claimOf(mixed, 3), amount: "2000001" }, [credentialOf(mixed[3])]),
    refusedDelegatorClaim("a delegator leaf claimed for another credential", "proof-mismatch", { ...claimOf(mixed, 3), credential: credentialOf(mixed[2]) }, [credentialOf(mixed[2])]),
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
    refusedFile("evidence whose pools do not follow the pool leaves", "evidence-mismatch", reworked(delegatedText, (file) => { file.evidence.pools.reverse(); })),
    refusedFile("stake evidence that does not add up to a pool's blocks", "evidence-mismatch", reworked(delegatedText, (file) => { file.evidence.stake[0].blocks += 1; })),
    refusedFile("stake evidence out of epoch order", "evidence-mismatch", reworked(delegatedText, (file) => {
      const [first, second] = file.evidence.stake.slice(1, 3);
      file.evidence.stake.splice(1, 2, second, first);
    })),
    refusedFile("stake evidence for a pool with no leaf", "evidence-mismatch", reworked(delegatedText, (file) => {
      file.evidence.stake.push({ pool_id: "ff".repeat(28), epoch: 700, blocks: 1, active_stake: "0" });
    })),
    refusedFile("a registry statement that lists payouts", "evidence-mismatch", reworked(delegatedText, (file) => {
      file.evidence.payouts = [{ index: 5, address: payoutAddress(file.leaves[5].credential) }];
    })),
    refusedFile("an interim statement with a delegator leaf it gives no address", "evidence-mismatch", reworked(interimText, (file) => { file.evidence.payouts.pop(); })),
    refusedFile("an interim payout under another leaf's index", "evidence-mismatch", reworked(interimText, (file) => { file.evidence.payouts[0].index += 1; })),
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

  const terms = termsVectors(nft.genesis_hash, cold);
  const delegators = delegatorVectors(hex(nft.genesis_hash), keyCredential, scriptCredential);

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
    "deployment.json": deployment,
    "plutus-data.json": plutusData,
    "registry-mint.json": registryMint,
    "ed25519.json": ed25519Vectors(),
    "record.json": record,
    "secp256k1.json": secp256k1Vectors(),
    "seal.json": sealVectors(),
    "registration.json": registrationVectors(),
    "period-fixture.json": [periodFixture().vector],
    "terms.json": terms,
    "delegators.json": delegators,
    "negative.json": negative,
  };
}

// TRM-1 to TRM-8 and ENC-17 to ENC-19.
function termsVectors(genesisHash: string, shared: { vkey: string; pool_id: string }[]): Vector[] {
  const genesis = hex(genesisHash);
  const cold = [
    ...shared,
    ...["two keys, a spend before T_5", "two keys, a spend after T_5", "one key registered three times"].map((name) => {
      const { vkey } = testKey(`terms: cold key of a pool with ${name}`);
      return { vkey, pool_id: blake2b(hex(vkey), 28).toString("hex") };
    }),
  ];
  const feeCase = (name: string, mode: number, value: bigint, amount: bigint): Vector => {
    const refusal = termsRefusal(mode, value);
    return {
      name: `fee: ${name}`,
      input: { op: "fee", mode, value: value.toString(), amount: amount.toString() },
      expected: refusal === null ? { fee: feeOf({ mode, value }, amount).toString() } : { refused: refusal },
    };
  };
  const addressCase = (name: string, chain: Buffer, networkId: number): Vector => ({
    name: `address: ${name}`,
    input: { op: "address", genesis_hash: chain.toString("hex"), network_id: networkId },
    expected: shownAddress(termsAddress(chain, networkId)),
  });
  const messageCase = (name: string, d: { pool_id: string; mode: number; value: bigint; period: number; sequence: number }): Vector => ({
    name: `message: ${name}`,
    input: { op: "message", genesis_hash: genesisHash, ...d, value: d.value.toString() },
    expected: { message: termsMessage(genesis, d).toString("hex") },
  });

  const PERIOD_MS = 432_000_000n;
  const snapshotTimes = Array.from({ length: 10 }, (_, q) => 1_800_000_000_000n + BigInt(q) * PERIOD_MS);
  // An epoch boundary 12 seconds before every snapshot time, so that T_q lies in epoch 680 + q.
  const clock: EpochConfig = { cardano_first_epoch: 208, cardano_first_epoch_ms: snapshotTimes[0] - 12_000n - 472n * PERIOD_MS, cardano_epoch_ms: PERIOD_MS };
  const clockShown = { cardano_first_epoch: clock.cardano_first_epoch, cardano_first_epoch_ms: clock.cardano_first_epoch_ms.toString(), cardano_epoch_ms: clock.cardano_epoch_ms.toString() };
  // Cardano block heights 100 to a period, block 100 q + 100 a thousand seconds into period q + 1.
  const timeAt = (height: number) => snapshotTimes[0] + 1_000_000n + BigInt(height - 100) * (PERIOD_MS / 100n);
  const inPeriod = (q: number) => timeAt(100 * q);
  const secrets = Array.from({ length: 14 }, (_, i) => secpSecret(`terms: cross-chain key of pool ${i}`));
  const keyOf = (i: number) => secpPublic(secrets[i]).toString("hex");
  const spentAt = (height: number, tx: number) => ({ position: [height, tx], time_ms: timeAt(height) });
  const registrations: Registered[] = [
    { cold_vkey: cold[0].vkey, cross_chain_key: keyOf(0), created: [100, 0, 0], spent: null },
    { cold_vkey: cold[1].vkey, cross_chain_key: keyOf(1), created: [100, 1, 0], spent: null },
    { cold_vkey: cold[2].vkey, cross_chain_key: keyOf(2), created: [300, 0, 0], spent: null },
    { cold_vkey: cold[3].vkey, cross_chain_key: keyOf(3), created: [100, 2, 0], spent: spentAt(150, 0) },
    { cold_vkey: cold[4].vkey, cross_chain_key: keyOf(4), created: [100, 3, 0], spent: spentAt(250, 0) },
    { cold_vkey: cold[5].vkey, cross_chain_key: keyOf(5), created: [200, 0, 1], spent: null },
    { cold_vkey: cold[7].vkey, cross_chain_key: keyOf(7), created: [100, 4, 0], spent: spentAt(210, 0) },
    { cold_vkey: cold[7].vkey, cross_chain_key: keyOf(8), created: [210, 0, 0], spent: null },
    // Pools 8 and 9: a registration of each of two keys; the second is spent a second before or after T_5 and made again in the same transaction.
    { cold_vkey: cold[8].vkey, cross_chain_key: keyOf(9), created: [100, 5, 0], spent: null },
    { cold_vkey: cold[8].vkey, cross_chain_key: keyOf(10), created: [100, 6, 0], spent: { position: [599, 0], time_ms: snapshotTimes[5] - 1_000n } },
    { cold_vkey: cold[8].vkey, cross_chain_key: keyOf(10), created: [599, 0, 0], spent: null },
    { cold_vkey: cold[9].vkey, cross_chain_key: keyOf(11), created: [100, 7, 0], spent: null },
    { cold_vkey: cold[9].vkey, cross_chain_key: keyOf(12), created: [100, 8, 0], spent: { position: [600, 0], time_ms: snapshotTimes[5] + 1_000n } },
    { cold_vkey: cold[9].vkey, cross_chain_key: keyOf(12), created: [600, 0, 0], spent: null },
    // Pool 10: one key registered three times, the first two spent in periods 4 and 6, the third made in period 3.
    { cold_vkey: cold[10].vkey, cross_chain_key: keyOf(13), created: [100, 9, 0], spent: spentAt(450, 0) },
    { cold_vkey: cold[10].vkey, cross_chain_key: keyOf(13), created: [100, 10, 0], spent: spentAt(650, 0) },
    { cold_vkey: cold[10].vkey, cross_chain_key: keyOf(13), created: [310, 0, 0], spent: null },
  ];
  const shownRegistrations = registrations.map((r) => ({ ...r, spent: r.spent === null ? null : { position: r.spent.position, time_ms: r.spent.time_ms.toString() } }));
  type Shape = { data?: PlutusData; kind?: "hash" | "none" };
  type Posted = { declaration: Declaration; datum: object };
  // The signature's nonce comes from `name`: a copy reuses its original's Posted, never a second call.
  const declared = (
    name: string,
    o: {
      pool?: number; signer?: number; fields?: Partial<Declared>; signed?: Partial<Declared>; signedFor?: Buffer; time_ms?: bigint; position?: number[];
      highS?: boolean; shape?: Shape; key?: Buffer; bignumTag?: 2 | 3;
    },
  ): Posted => {
    const pool = o.pool ?? 0;
    const signer = o.signer ?? pool;
    const t: Declared = { pool_id: cold[pool].pool_id, mode: 0, value: 400n, period: 2, sequence: 1, ...o.fields };
    const prehash = blake2b(termsMessage(o.signedFor ?? genesis, { ...t, ...o.signed }), 32);
    const low = lowS(secpSign(secrets[signer], prehash, secpNonce(`terms: ${name}`)));
    const signature = o.highS ? withS(low, SECP_N - bigEndianOf(low.subarray(32))) : low;
    const key = o.key ?? secpPublic(secrets[signer]);
    const data = o.shape?.data ?? termsDatum(t, key, signature);
    const wellFormed = o.shape?.data === undefined && key.length === 33 && o.bignumTag !== 3;
    const kind = o.shape?.kind ?? "inline";
    const declaration: Declaration = {
      datum: { kind, terms: t, cross_chain_key: key.toString("hex"), signature: signature.toString("hex"), data_ok: wellFormed },
      position: o.position ?? [200, 1, 0],
      time_ms: o.time_ms ?? inPeriod(2),
    };
    // ENC-18 reads an Int written as a CBOR bignum as the Int the tag gives its bytes: n under tag 2, −1 − n under tag 3.
    const cbor = o.bignumTag !== undefined
      ? Buffer.concat([
        Buffer.from("d8799f", "hex"), cborData(hex(t.pool_id)), cborData(BigInt(t.mode)), Buffer.from([0xc0 | o.bignumTag]), cborData(hex(t.value.toString(16).padStart(4, "0"))),
        ...[BigInt(t.period), BigInt(t.sequence), key, signature].map(cborData), Buffer.from([0xff]),
      ])
      : cborData(data);
    return { declaration, datum: kind === "inline" ? { kind, cbor: cbor.toString("hex") } : { kind } };
  };
  const copied = (d: Posted, position: number[], time_ms: bigint): Posted => ({ declaration: { ...d.declaration, position, time_ms }, datum: d.datum });
  const shownOf = (d: Posted) => ({ datum: d.datum, position: d.declaration.position, time_ms: d.declaration.time_ms.toString() });
  const chainView = { genesis_hash: genesisHash, clock: clockShown, snapshot_times: snapshotTimes.map(String), registrations: shownRegistrations };
  const verdictOf = (d: Posted) => declarationVerdict(genesis, snapshotTimes, clock, registrations, d.declaration);
  const declarationCase = (name: string, o: Parameters<typeof declared>[1]): Vector => {
    const d = declared(name, o);
    return { name: `declaration: ${name}`, input: { op: "declaration", ...chainView, declaration: shownOf(d) }, expected: verdictOf(d) };
  };
  // TRM-6 and TRM-8 over every output at the terms address, for one pool in `period`, whose first block is the slot after T_{period − 1}.
  const resolveCase = (name: string, period: number, outputs: Posted[], pool = 0): Vector => {
    const verdicts = outputs.map(verdictOf);
    const valid = verdicts.flatMap((v, i) => ("landing" in v
      ? [{
        i,
        landed: {
          pool_id: v.pool_id, valid: true, landing: v.landing, epoch: v.epoch, sequence: v.sequence, position: outputs[i].declaration.position,
          mode: v.mode, value: BigInt(v.value), ends_ms: v.ends_ms === null ? null : BigInt(v.ends_ms),
        },
      }]
      : []));
    const firstBlockSlot = snapshotTimes[period - 1] / 6000n + 1n;
    const at = { epoch: epochOf(firstBlockSlot, clock)!, snapshot_ms: snapshotTimes[period] };
    const chosen = termsInForce(cold[pool].pool_id, at, valid.map((entry) => entry.landed));
    const t: Terms = chosen === null ? DEFAULT_TERMS : valid[chosen].landed;
    return {
      name: `resolve: ${name}`,
      input: { op: "resolve", ...chainView, pool_id: cold[pool].pool_id, period, first_block_slot: firstBlockSlot.toString(), outputs: outputs.map(shownOf) },
      expected: { verdicts, mode: t.mode, value: t.value.toString(), declaration: chosen === null ? null : valid[chosen].i },
    };
  };
  const replayed = (older: Posted, newer: Posted, copyAt: number[], copyTime: bigint) => [older, newer, copied(older, copyAt, copyTime)];
  const lateEarlier = declared("late: the earlier terms", { fields: { value: 300n, period: 1 }, time_ms: inPeriod(1), position: [100, 1, 0] });
  const lateOne = declared("late: signed for period 2", { fields: { value: 900n }, time_ms: snapshotTimes[2] + 1n, position: [300, 1, 0] });
  const trap = declared("trap: margin 10000 one second before T_2", { fields: { value: 10000n }, time_ms: snapshotTimes[2] - 1_000n, position: [299, 0, 0] });
  const U32_MAX = 2 ** 32 - 1;
  const lateAgain = declared("late: signed again for period 3", { fields: { value: 900n, period: 3 }, time_ms: snapshotTimes[2] + 1n, position: [300, 2, 0] });
  // Margin 10000 under the pool's first key in period 1, then margin 300 under its second key in period 2.
  const twoKeys = (pool: number, key: number) => [
    declared(`pool ${pool}: margin 10000 under the first key`, { pool, signer: key, fields: { value: 10000n, period: 1 }, time_ms: timeAt(160), position: [160, 0, 0] }),
    declared(`pool ${pool}: margin 300 under the second key`, { pool, signer: key + 1, fields: { value: 300n }, time_ms: timeAt(260), position: [260, 0, 0] }),
  ];
  const spentAfter = twoKeys(9, 11);
  // Pool 7's first key is stolen and declares; the operator rotates to its second key.
  const thief = declared("restore: the thief", { pool: 7, fields: { value: 10000n, sequence: U32_MAX } });
  const restored = declared("restore: the operator", { pool: 7, signer: 8, fields: { value: 250n, sequence: U32_MAX }, time_ms: timeAt(220), position: [220, 1, 0] });
  const restoredLater = declared("restore: the operator in a later period", { pool: 7, signer: 8, fields: { value: 500n, period: 3, sequence: 0 }, time_ms: timeAt(320), position: [320, 1, 0] });
  const feesCase = (name: string, mode: number, value: bigint, amounts: bigint[]): Vector => ({
    name: `fees: ${name}`,
    input: { op: "fees", mode, value: value.toString(), amounts: amounts.map(String) },
    expected: {
      periods: amounts.map((amount) => {
        const fee = feeOf({ mode, value }, amount);
        return { amount: amount.toString(), fee: fee.toString(), after_fee: (amount - fee).toString() };
      }),
    },
  });

  const landed = (o: Partial<Landed> = {}): Landed => ({
    pool_id: cold[0].pool_id, valid: true, landing: 3, epoch: 682, sequence: 1, position: [300, 0, 0], mode: 0, value: 400n, ends_ms: null, ...o,
  });
  const AT = { epoch: 685, snapshot_ms: snapshotTimes[5] };
  const inForceCase = (name: string, declarations: Landed[], at = AT, poolId = cold[0].pool_id): Vector => {
    const chosen = termsInForce(poolId, at, declarations);
    const t: Terms = chosen === null ? DEFAULT_TERMS : declarations[chosen];
    return {
      name: `in force: ${name}`,
      input: {
        op: "in-force", pool_id: poolId, epoch: at.epoch, snapshot_ms: at.snapshot_ms.toString(),
        declarations: declarations.map((d) => ({ ...d, value: d.value.toString(), ends_ms: d.ends_ms === null ? null : d.ends_ms.toString() })),
      },
      expected: { mode: t.mode, value: t.value.toString(), declaration: chosen },
    };
  };

  const windowCase = (name: string, h: Head): Vector => {
    const w = declarationWindow(h);
    return {
      name: `window: ${name}`,
      input: {
        op: "window", last_block_previous: h.last_block_previous, previous_snapshot_ms: h.previous_snapshot_ms.toString(), last_block: h.last_block,
        finalized_number: h.finalized_number, finalized_slot: h.finalized_slot.toString(), now_ms: h.now_ms.toString(),
      },
      expected: w === null ? { refused: "no-window" } : { lo_ms: w.lo_ms.toString(), hi_ms: w.hi_ms.toString() },
    };
  };
  // A period of 72 000 blocks from block 72 001, on a chain whose block 1 has slot 300 000 000 and no missed slot.
  const steady = (finalized: number, nowAhead = 3_000n): Head => ({
    last_block_previous: 72_000, previous_snapshot_ms: (300_000_000n + 71_999n) * 6000n, last_block: 144_000,
    finalized_number: finalized, finalized_slot: 300_000_000n + BigInt(finalized - 1), now_ms: (300_000_000n + BigInt(finalized - 1)) * 6000n + nowAhead,
  });
  // Preprod on 2026-12-15: block 1 at slot 296 231 869, finalized block 3 167 126 at slot 299 554 323, periods of 14 400 blocks.
  // The snapshot time of the period before is illustrative.
  const preprod: Head = {
    last_block_previous: 3_153_600, previous_snapshot_ms: 299_540_000n * 6000n, last_block: 3_168_000,
    finalized_number: 3_167_126, finalized_slot: 299_554_323n, now_ms: 299_554_325n * 6000n,
  };

  const MAINNET_PERIOD = 360_000_000_000n;
  return [
    feeCase("margin 250 on a mainnet period of 360000 cMATRA", 0, 250n, MAINNET_PERIOD),
    feeCase("margin 250 rounds down", 0, 250n, 39n),
    feeCase("margin 777 on an amount it does not divide", 0, 777n, 1_000_003n),
    feeCase("margin 10000 takes the whole amount", 0, 10000n, 1_000_003n),
    feeCase("margin 249 is below MIN_MARGIN_BPS", 0, 249n, MAINNET_PERIOD),
    feeCase("margin 10001 is above MAX_MARGIN_BPS", 0, 10001n, MAINNET_PERIOD),
    feeCase("flat below the 2.5% floor pays the floor", 1, 1_000_000n, MAINNET_PERIOD),
    feeCase("flat above the floor and below the amount", 1, 50_000_000_000n, MAINNET_PERIOD),
    feeCase("flat equal to the floor", 1, 9_000_000_000n, MAINNET_PERIOD),
    feeCase("flat above the amount takes the whole amount", 1, 400_000_000_000n, MAINNET_PERIOD),
    feeCase("flat 0 pays the floor", 1, 0n, MAINNET_PERIOD),
    feeCase("flat MAX_AMOUNT on MAX_AMOUNT", 1, MAX_AMOUNT, MAX_AMOUNT),
    feeCase("margin 9999 on MAX_AMOUNT, past 64 bits", 0, 9999n, MAX_AMOUNT),
    feeCase("margin on an amount of zero", 0, 600n, 0n),
    feeCase("flat on an amount of zero", 1, 5n, 0n),
    feeCase("flat above MAX_AMOUNT", 1, MAX_AMOUNT + 1n, MAINNET_PERIOD),
    feeCase("mode 2 is not a mode", 2, 250n, MAINNET_PERIOD),
    feesCase("a flat fee above one period's amount takes all of it, and the next period starts clean", 1, 50_000_000_000n, [20_000_000_000n, MAINNET_PERIOD]),
    addressCase("the vectors' chain on the test networks", genesis, 0),
    addressCase("the vectors' chain on mainnet", genesis, 1),
    addressCase("another chain has another address", label("another genesis", 32), 0),
    { name: "address: network id 2 is not a Cardano network", input: { op: "address", genesis_hash: genesisHash, network_id: 2 }, expected: { refused: "bad-parameters" } },
    messageCase("margin 250", { pool_id: cold[0].pool_id, mode: 0, value: 250n, period: 2, sequence: 0 }),
    messageCase("flat with the largest values", { pool_id: cold[1].pool_id, mode: 1, value: MAX_AMOUNT, period: 2 ** 32 - 1, sequence: 2 ** 32 - 1 }),
    {
      name: "message: a period past u32 has no encoding",
      input: { op: "message", genesis_hash: genesisHash, pool_id: cold[0].pool_id, mode: 0, value: "250", period: 2 ** 32, sequence: 0 },
      expected: { refused: "no-encoding" },
    },
    declarationCase("a margin declaration by the pool's registered key", {}),
    declarationCase("a flat declaration", { fields: { mode: 1, value: 5_000_000_000n } }),
    declarationCase("one that lands exactly at the snapshot time of its period", { time_ms: snapshotTimes[2] }),
    declarationCase("one millisecond late, it lands in the next period and names the wrong one", { time_ms: snapshotTimes[2] + 1n }),
    declarationCase("one that lands late and names the period it lands in", { time_ms: snapshotTimes[2] + 1n, fields: { period: 3 } }),
    declarationCase("one made before the first snapshot lands in period 0", { time_ms: snapshotTimes[0] - PERIOD_MS, fields: { period: 0 } }),
    declarationCase("a datum by hash is not read", { shape: { kind: "hash" } }),
    declarationCase("an output with no datum", { shape: { kind: "none" } }),
    declarationCase("a datum of another shape", { shape: { data: con(0, hex(cold[0].pool_id), 0n, 400n) } }),
    declarationCase("a 32-byte cross-chain key is not a terms datum", { key: secpPublic(secrets[0]).subarray(1) }),
    declarationCase("a flat value above MAX_AMOUNT is not a terms datum", { fields: { mode: 1, value: MAX_AMOUNT + 1n } }),
    declarationCase("mode 2", { fields: { mode: 2 } }),
    declarationCase("mode 2 with a signature over other terms: the mode is checked first", { fields: { mode: 2 }, signed: { sequence: 9 } }),
    declarationCase("margin 249", { fields: { value: 249n } }),
    declarationCase("margin 10001", { fields: { value: 10001n } }),
    declarationCase("signed over another sequence", { signed: { sequence: 2 } }),
    declarationCase("signed for another chain", { signedFor: label("another genesis", 32) }),
    declarationCase("a high-s signature is valid", { highS: true }),
    declarationCase("a key that a registration binds to another pool", { signer: 1 }),
    declarationCase("a key registered after the declaration", { pool: 2 }),
    declarationCase("a key whose registration was spent before the declaration", { pool: 3 }),
    declarationCase("a key whose registration was spent after the declaration", { pool: 4 }),
    declarationCase("a registration earlier in the same block", { pool: 5 }),
    declarationCase("a key nobody registered", { pool: 6 }),
    declarationCase("a registration spent in the declaration's own transaction still binds it", { pool: 4, position: [250, 0, 0], time_ms: timeAt(250) }),
    declarationCase("a registration created in the declaration's own transaction does not bind it", { pool: 5, position: [200, 0, 0] }),
    declarationCase("a sequence past u32 is not a terms datum", { fields: { sequence: 2 ** 32 } }),
    declarationCase("a value encoded as a CBOR bignum is the same declaration", { bignumTag: 2 }),
    declarationCase("a value encoded as a negative CBOR bignum, tag 3, is not a terms datum", { bignumTag: 3 }),
    declarationCase("bound by three registrations, two of them spent later, it has no end while the third stands", {
      pool: 10, signer: 13, fields: { value: 700n, period: 3 }, time_ms: timeAt(350), position: [350, 0, 0],
    }),
    inForceCase("a pool that never declared has margin 250", []),
    inForceCase("a declaration from two epochs before the period's first block does not apply yet", [landed({ landing: 4, epoch: 683 })]),
    inForceCase("a declaration from three epochs before the period's first block applies", [landed({ mode: 1, value: 7_000_000n })]),
    inForceCase("the latest landing wins", [landed({ landing: 1, epoch: 680, sequence: 9 }), landed({ value: 900n })]),
    inForceCase("in one period the greater sequence wins over the later position", [landed({ sequence: 5, position: [300, 0, 0] }), landed({ sequence: 4, value: 900n, position: [320, 0, 0] })]),
    inForceCase("equal sequences, the earliest position wins", [landed({ position: [300, 1, 0] }), landed({ value: 900n, position: [300, 1, 1] })]),
    inForceCase("an invalid declaration is ignored and the earlier terms stand", [landed({ landing: 2, epoch: 681, value: 300n }), landed({ valid: false, value: 10000n })]),
    inForceCase("another pool's declaration does not apply", [landed({ pool_id: cold[1].pool_id })]),
    inForceCase("a newer declaration not yet in force leaves the older one", [landed({ landing: 1, epoch: 680, value: 300n }), landed({ landing: 4, epoch: 683, value: 900n })]),
    inForceCase("a declaration from before the chain's first block counts like any other", [landed({ landing: 0, epoch: 600 })], { epoch: 603, snapshot_ms: snapshotTimes[0] }),
    inForceCase("a declaration whose registration was spent at or before the period's snapshot gives the default", [
      landed({ landing: 1, epoch: 680, value: 300n }), landed({ value: 900n, ends_ms: AT.snapshot_ms }),
    ]),
    inForceCase("a registration spent after the period's snapshot still counts", [landed({ landing: 1, epoch: 680, value: 300n }), landed({ value: 900n, ends_ms: AT.snapshot_ms + 1n })]),
    inForceCase("a spend never restores an older declaration: with the newest one's registrations spent, the pool has the default", [
      landed({ landing: 1, epoch: 680, value: 10000n }), landed({ value: 300n, ends_ms: AT.snapshot_ms }),
    ]),
    windowCase("no missed slots: the window closes at the slot of the period's last block", steady(100_000)),
    windowCase("155 329 missed slots, as preprod had on 2026-12-15: the window still opens", preprod),
    windowCase("a finalized head past the period's last block, with a clock a minute behind it: the period has ended", steady(144_001, -60_000n)),
    windowCase("the previous period not yet finalized: there is no lower bound", steady(71_990)),
    windowCase("finality stalled: the bound is already past", steady(143_990, 120_000n)),
    resolveCase("an older period's declaration copied after a newer one fails check 4, and the newer terms stand", 6, replayed(
      declared("replay: the older period", { fields: { value: 300n } }),
      declared("replay: the newer period", { fields: { value: 900n, period: 3 }, time_ms: inPeriod(3), position: [300, 1, 0] }),
      [400, 1, 0], inPeriod(4),
    )),
    resolveCase("a lower sequence copied later in its own period loses to the newer declaration", 5, replayed(
      declared("replay: the lower sequence", { fields: { value: 300n } }),
      declared("replay: the higher sequence", { fields: { value: 900n, sequence: 2 }, time_ms: timeAt(210), position: [210, 1, 0] }),
      [220, 1, 0], timeAt(220),
    )),
    resolveCase("an identical copy in the same period changes nothing", 5, (() => {
      const original = declared("replay: the original", { fields: { value: 300n } });
      return [original, copied(original, [220, 0, 0], timeAt(220))];
    })()),
    resolveCase("two declarations of one sequence in one period: the first posted wins, and a copy of it changes nothing", 5, replayed(
      declared("reused sequence: the first", { fields: { value: 300n } }),
      declared("reused sequence: the second", { fields: { value: 900n }, time_ms: timeAt(210), position: [210, 1, 0] }),
      [220, 1, 0], timeAt(220),
    )),
    resolveCase("two declarations of one sequence in one period: a copy of the second changes nothing, and the first stands", 5, (() => {
      const first = declared("sequence 5: the first", { fields: { value: 300n, sequence: 5 } });
      const second = declared("sequence 5: the second", { fields: { value: 900n, sequence: 5 }, time_ms: timeAt(210), position: [210, 1, 0] });
      return [first, second, copied(second, [220, 1, 0], timeAt(220))];
    })()),
    resolveCase("posted before the period it names it is refused, and a copy posted in that period counts", 6, (() => {
      const early = declared("early: signed for period 3", { fields: { value: 900n, period: 3 } });
      return [early, copied(early, [300, 1, 0], inPeriod(3))];
    })()),
    resolveCase("signed for q and landed in q + 1, it is refused and the earlier terms stand", 5, [lateEarlier, lateOne]),
    resolveCase("signed again for q + 1, the new terms apply three epochs after they land", 6, [lateEarlier, lateOne, lateAgain]),
    resolveCase("margin 10000 one second before T_p, just after an epoch boundary: p + 2 keeps the old terms", 4, [trap]),
    resolveCase("margin 10000 one second before T_p, just after an epoch boundary: in force from p + 4", 6, [trap]),
    resolveCase("a stolen key's margin 10000 at the greatest sequence gives the default once the operator rotates, and a restore in the same period does not outrank it", 5, [
      thief, restored,
    ], 7),
    resolveCase("a stolen key's margin 10000 at the greatest sequence: the operator's declaration in a later period takes over three epochs after it lands", 6, [
      thief, restored, restoredLater,
    ], 7),
    resolveCase("two registrations of one cold key: spending the newer declaration's a second before T_p gives the default, not the older margin of 10000", 5, twoKeys(8, 9), 8),
    resolveCase("two registrations of one cold key: spent a second after T_p, the newer declaration holds for p", 5, spentAfter, 9),
    resolveCase("two registrations of one cold key: spent a second after T_p, the pool has the default from p + 1", 6, spentAfter, 9),
    resolveCase("a declaration bound by two registrations counts while one of them is unspent at T_p", 5, [
      declared("pool 10: margin 600 under two registrations of its key", { pool: 10, signer: 13, fields: { value: 600n }, time_ms: timeAt(270), position: [270, 0, 0] }),
    ], 10),
  ];
}

// DLG-1, DLG-3, DLG-5 to DLG-10, ENC-16 and INT-2.
function delegatorVectors(genesis: Buffer, keyCredential: (name: string) => string, scriptCredential: (name: string) => string): Vector[] {
  const MAINNET = { cardano_first_epoch: 208, cardano_first_epoch_ms: 1_596_059_091_000n, cardano_epoch_ms: 432_000_000n };
  const PREPROD = { cardano_first_epoch: 4, cardano_first_epoch_ms: 1_655_769_600_000n, cardano_epoch_ms: 432_000_000n };
  const firstSlot = (epoch: number, c: typeof MAINNET) => {
    const start = c.cardano_first_epoch_ms + BigInt(epoch - c.cardano_first_epoch) * c.cardano_epoch_ms;
    return (start + 5999n) / 6000n;
  };
  const epochCase = (name: string, slot: bigint, c = MAINNET): Vector => {
    const epoch = epochOf(slot, c);
    return {
      name: `epoch: ${name}`,
      input: { op: "epoch", slot: slot.toString(), cardano_first_epoch: c.cardano_first_epoch, cardano_first_epoch_ms: c.cardano_first_epoch_ms.toString(), cardano_epoch_ms: c.cardano_epoch_ms.toString() },
      expected: epoch === null ? { refused: "epoch-range" } : { epoch },
    };
  };

  const [a, b, c, d, e] = ["a", "b", "c", "d", "e"].map((name) => keyCredential(`split holder ${name}`));
  const s = scriptCredential("split holder s");
  type Epoch = { epoch: number; blocks: number; stake: [string, bigint][]; certified?: bigint };
  const splitInput = (amount: bigint, t: Terms, epochs: Epoch[]) => ({
    op: "split",
    amount: amount.toString(),
    terms: { mode: t.mode, value: t.value.toString() },
    epochs: epochs.map((x) => ({
      epoch: x.epoch,
      blocks: x.blocks,
      stake: x.stake.map(([credential, stake]) => ({ credential, amount: stake.toString() })),
      certified: (x.certified ?? x.stake.reduce((sum, [, stake]) => sum + stake, 0n)).toString(),
    })),
  });
  const splitCase = (name: string, amount: bigint, t: Terms, epochs: Epoch[]): Vector => {
    const result = split(amount, t, epochs.map((x) => ({ epoch: x.epoch, blocks: x.blocks, stake: x.stake.map(([credential, stake]) => ({ credential, amount: stake })) })));
    return {
      name: `split: ${name}`,
      input: splitInput(amount, t, epochs),
      expected: {
        fee: result.fee.toString(),
        delegated: result.delegated.toString(),
        pool_leaf: result.pool_leaf.toString(),
        shares: result.shares.map(([credential, share]) => ({ credential, amount: share.toString() })),
      },
    };
  };
  const refusedSplit = (name: string, amount: bigint, epochs: Epoch[]): Vector => ({
    name: `split: ${name}`,
    input: splitInput(amount, DEFAULT_TERMS, epochs),
    expected: { refused: "stake-mismatch" },
  });
  const ADA = 1_000_000n;

  const selectCase = (name: string, o: Omit<Selection, "fresh" | "carry_in" | "addressed"> & { fresh: [string, bigint][]; carry_in: [string, bigint][]; addressed: string[] | null }): Vector => {
    const chosen = select({ ...o, fresh: new Map(o.fresh), carry_in: new Map(o.carry_in), addressed: o.addressed === null ? null : new Set(o.addressed) });
    const listed = (entries: [string, bigint][]) => entries.map(([credential, amount]) => ({ credential, amount: amount.toString() }));
    const encodable = chosen.carry.every(([, amount]) => amount <= MAX_AMOUNT);
    return {
      name: `select: ${name}`,
      input: {
        op: "select", max_leaves: o.max_leaves, pool_leaves: o.pool_leaves, period_cap: o.period_cap.toString(), pools_total: o.pools_total.toString(),
        min_share: o.min_share.toString(), fresh: listed(o.fresh), carry_in: listed(o.carry_in), addressed: o.addressed,
      },
      expected: encodable
        ? { leaves: listed(chosen.leaves), carry: listed(chosen.carry), carry_digest: carryDigest(chosen.carry).toString("hex") }
        : { refused: "no-encoding" },
    };
  };
  const room = { max_leaves: 1024, pool_leaves: 3, period_cap: 1_000_000_000n, pools_total: 900_000_000n, min_share: 1_000n };
  const full = { ...room, pools_total: room.period_cap };
  type Run = Omit<Selection, "fresh" | "carry_in" | "addressed"> & { fresh: [string, bigint][]; carry_in: [string, bigint][]; count: number };
  const periodsCase = (name: string, o: Run): Vector => {
    const listed = (entries: [string, bigint][]) => entries.map(([credential, amount]) => ({ credential, amount: amount.toString() }));
    let carryIn = new Map(o.carry_in);
    const each = Array.from({ length: o.count }, () => {
      const chosen = select({ ...o, fresh: new Map(o.fresh), carry_in: carryIn, addressed: null });
      carryIn = new Map(chosen.carry);
      return { leaves: chosen.leaves.length, paid: sumAmounts(chosen.leaves.map(([, amount]) => amount)).toString(), carry: sumAmounts(chosen.carry.map(([, amount]) => amount)).toString() };
    });
    return {
      name: `periods: ${name}`,
      input: {
        op: "periods", max_leaves: o.max_leaves, pool_leaves: o.pool_leaves, period_cap: o.period_cap.toString(), pools_total: o.pools_total.toString(),
        min_share: o.min_share.toString(), fresh: listed(o.fresh), carry_in: listed(o.carry_in), addressed: null, count: o.count,
      },
      expected: {
        periods: each,
        earned: (sumAmounts(o.fresh.map(([, amount]) => amount)) * BigInt(o.count)).toString(),
        paid: each.reduce((sum, p) => sum + BigInt(p.paid), 0n).toString(),
        carried: sumAmounts([...carryIn.values()]).toString(),
      },
    };
  };
  const fiveEarning: [string, bigint][] = [[a, 100_000n], [b, 100_000n], [c, 100_000n], [d, 100_000n], [e, 100_000n]];
  const carryCase = (name: string, carry: [string, bigint][], refused?: string): Vector => ({
    name: `carry digest: ${name}`,
    input: { op: "carry-digest", carry: carry.map(([credential, amount]) => ({ credential, amount: amount.toString() })) },
    expected: refused ? { refused } : { digest: carryDigest(carry).toString("hex") },
  });

  const owner = testKey("payout: a delegator's stake key");
  const k = keyHolder(owner);
  const thief = testKey("payout: a sponsor's key");
  const base = (payment: string, networkId = 0) => hex(`0${networkId}${labelHex(`payment key ${payment}`, 28)}${k.slice(2)}`);
  const SNAPSHOT = 1_800_000_000_000n;
  const before = (height: number) => ({ position: [height, 0, 0], time_ms: SNAPSHOT - 1_000_000n + BigInt(height) });
  const declare = (address: Buffer, sequence: number, height: number, o: PayoutVariant = {}) => payoutPosted(genesis, 0, owner, address, sequence, before(height), o);
  const payoutCase = (name: string, outputs: ReturnType<typeof payoutPosted>[]): Vector => {
    const verdicts = outputs.map((x) => payoutVerdict(genesis, 0, x.posted));
    const chosen = payoutInForce(k, SNAPSHOT, outputs.map((x) => x.posted), verdicts);
    return {
      name: `payout: ${name}`,
      input: { op: "payout", genesis_hash: genesis.toString("hex"), network_id: 0, credential: k, snapshot_ms: SNAPSHOT.toString(), outputs: outputs.map((x) => x.shown) },
      expected: { verdicts, declaration: chosen, address: chosen === null ? null : (verdicts[chosen] as { address: string }).address },
    };
  };
  const sequenceCase = (name: string, outputs: ReturnType<typeof payoutPosted>[]): Vector => {
    const next = nextPayoutSequence(k, outputs.map((x) => payoutVerdict(genesis, 0, x.posted)));
    return {
      name: `payout sequence: ${name}`,
      input: { op: "payout-sequence", genesis_hash: genesis.toString("hex"), network_id: 0, credential: k, outputs: outputs.map((x) => x.shown) },
      expected: next === null ? { refused: "no-sequence" } : { sequence: next },
    };
  };
  const copiedAt = (x: ReturnType<typeof payoutPosted>, height: number) =>
    ({ posted: { ...x.posted, ...before(height) }, shown: { ...x.shown, position: before(height).position, time_ms: before(height).time_ms.toString() } });
  const first = declare(base("first"), 1, 100);
  const second = declare(base("second"), 2, 200);
  const signedCase = (name: string, address: Buffer, sequence: number, o: PayoutVariant = {}): Vector => {
    const x = declare(address, sequence, 100, o);
    const message = payoutMessage(genesis, x.posted.datum.declared!);
    return {
      name: `payout message: ${name}`,
      input: { op: "payout-message", genesis_hash: genesis.toString("hex"), credential: k, address: address.toString("hex"), sequence, protected: x.posted.datum.protected },
      expected: { message: message.toString("hex"), signed: signedStructure(hex(x.posted.datum.protected!), message).toString("hex") },
    };
  };
  const payoutAddressCase = (name: string, networkId: number): Vector => ({
    name: `payout address: ${name}`,
    input: { op: "payout-address", genesis_hash: genesis.toString("hex"), network_id: networkId },
    expected: shownAddress(payoutDeclarationAddress(genesis, networkId)),
  });

  return [
    epochCase("mainnet, the first slot of Shelley is epoch 208", firstSlot(208, MAINNET)),
    epochCase("mainnet, the first slot of epoch 600", firstSlot(600, MAINNET)),
    epochCase("mainnet, the last slot of epoch 599", firstSlot(600, MAINNET) - 1n),
    epochCase("preprod, the first slot of epoch 4", firstSlot(4, PREPROD), PREPROD),
    epochCase("preprod, a slot late in epoch 300", firstSlot(301, PREPROD) - 7n, PREPROD),
    epochCase("a slot before the first epoch", firstSlot(208, MAINNET) - 1n),
    epochCase("an epoch past u32", 1_000_000_000_000_000n),
    splitCase("one epoch, three credentials, the default margin", 3_000_000_000n, DEFAULT_TERMS, [{ epoch: 700, blocks: 1200, stake: [[a, 6_000_000n * ADA], [b, 2_000_000n * ADA], [c, 1_000n * ADA]] }]),
    splitCase("the remainder of each floor stays in the pool leaf", 1_000_003n, DEFAULT_TERMS, [{ epoch: 700, blocks: 7, stake: [[a, 3n], [b, 3n], [c, 1n]] }]),
    splitCase("two epochs, a credential that moved away and one that joined", 9_185_000_000n, { mode: 0, value: 500n }, [
      { epoch: 700, blocks: 1674, stake: [[a, 3_000_000n * ADA], [b, 1_000_000n * ADA]] },
      { epoch: 701, blocks: 2000, stake: [[a, 3_000_000n * ADA], [c, 4_000_000n * ADA]] },
    ]),
    splitCase("blocks in an epoch with no active stake stay in the pool leaf", 5_000_000_000n, DEFAULT_TERMS, [
      { epoch: 700, blocks: 500, stake: [] },
      { epoch: 701, blocks: 1500, stake: [[a, 1_000n * ADA], [s, 3_000n * ADA]] },
    ]),
    splitCase("a pool with no active stake keeps its whole amount", 5_000_000_000n, DEFAULT_TERMS, [{ epoch: 700, blocks: 2000, stake: [] }]),
    splitCase("a credential with zero stake has no share", 5_000_000_000n, DEFAULT_TERMS, [{ epoch: 700, blocks: 2000, stake: [[a, 0n], [b, 9n * ADA]] }]),
    splitCase("a flat fee below the floor pays the floor", 9_185_000_000n, { mode: 1, value: 1n }, [{ epoch: 700, blocks: 3674, stake: [[a, ADA], [b, 7n * ADA]] }]),
    splitCase("a flat fee above the amount leaves nothing to delegate", 9_185_000_000n, { mode: 1, value: 10_000_000_000n }, [{ epoch: 700, blocks: 3674, stake: [[a, ADA]] }]),
    splitCase("margin 10000 leaves nothing to delegate", 9_185_000_000n, { mode: 0, value: 10000n }, [{ epoch: 700, blocks: 3674, stake: [[a, ADA]] }]),
    splitCase("flooring once per credential pays more than flooring each block", 10_000n, DEFAULT_TERMS, [
      { epoch: 700, blocks: 4, stake: [[a, 1n], [b, 1n], [c, 1n]] },
      { epoch: 701, blocks: 3, stake: [[a, 2n], [d, 1n]] },
    ]),
    splitCase("two epochs whose fractions add up to a whole unit: the credential gets it", 1002n, { mode: 1, value: 100n }, [
      { epoch: 700, blocks: 1, stake: [[a, 1n], [b, 1n]] },
      { epoch: 701, blocks: 1, stake: [[a, 1n], [b, 1n]] },
    ]),
    splitCase("mainnet sizes are exact past 64 bits", 360_000_000_000n, { mode: 0, value: 333n }, [
      { epoch: 700, blocks: 30000, stake: [[a, 31_000_000n * ADA], [b, 7_777_777n * ADA + 1n], [s, 123n]] },
      { epoch: 701, blocks: 42000, stake: [[a, 30_000_000n * ADA], [e, 9_999_999n * ADA]] },
    ]),
    refusedSplit("stake Mithril does not certify", 5_000_000_000n, [{ epoch: 700, blocks: 2000, stake: [[a, 1_000n * ADA]], certified: 1_000n * ADA + 1n }]),
    refusedSplit("a source that lost a pool's stake", 5_000_000_000n, [{ epoch: 700, blocks: 2000, stake: [], certified: 1_000n * ADA }]),
    refusedSplit("a source that lists one credential twice", 5_000_000_000n, [{ epoch: 700, blocks: 2000, stake: [[a, 1_000n * ADA], [a, 1_000n * ADA]] }]),
    selectCase("every credential at or above min_share gets a leaf", { ...room, fresh: [[a, 5_000n], [b, 1_000n], [s, 70_000n]], carry_in: [], addressed: null }),
    selectCase("a share below min_share is carried", { ...room, fresh: [[a, 5_000n], [b, 999n]], carry_in: [], addressed: null }),
    selectCase("a carry that reaches min_share is paid with the fresh share", { ...room, fresh: [[a, 5_000n], [b, 400n]], carry_in: [[b, 600n]], addressed: null }),
    selectCase("a carried amount alone is paid", { ...room, fresh: [[a, 5_000n]], carry_in: [[c, 2_500n]], addressed: null }),
    selectCase("with one slot left the largest debt is paid and the rest carried", { ...room, max_leaves: 4, fresh: [[a, 5_000n], [b, 3_000n]], carry_in: [[b, 2_001n]], addressed: null }),
    selectCase("equal debts take slots in credential order", { ...room, max_leaves: 4, fresh: [[b, 5_000n], [a, 5_000n]], carry_in: [], addressed: null }),
    selectCase("the cap limits what the carry releases", { ...room, pools_total: 999_996_000n, fresh: [[a, 5_000n], [b, 900n]], carry_in: [[a, 9_000n]], addressed: null }),
    selectCase("a release too small to reach min_share carries all of it", { ...room, pools_total: 1_000_000_000n, fresh: [[a, 300n]], carry_in: [[a, 9_000n]], addressed: null }),
    selectCase("interim, a credential with an address is paid and one without is carried", { ...room, fresh: [[a, 5_000n], [s, 70_000n]], carry_in: [], addressed: [a] }),
    selectCase("interim, a credential with no address is carried whatever it is owed", { ...room, fresh: [[a, 5_000n], [s, 70_000n]], carry_in: [[b, 9_000n]], addressed: [] }),
    selectCase("nothing to pay and nothing owed", { ...room, fresh: [], carry_in: [], addressed: null }),
    selectCase("a candidate without a slot funds the release of one with a slot", { ...full, max_leaves: 4, fresh: [[a, 1_000n], [b, 5_000n]], carry_in: [[a, 8_000n]], addressed: null }),
    selectCase("a credential with a slot and no leaf lends its fresh share to the next release", { ...full, max_leaves: 5, fresh: [[a, 600n], [b, 1_000n]], carry_in: [[a, 9_000n], [b, 500n]], addressed: null }),
    selectCase("two releases share one budget", { ...room, pools_total: room.period_cap - 4_000n, fresh: [[a, 5_000n], [b, 5_000n]], carry_in: [[a, 3_000n], [b, 3_000n]], addressed: null }),
    periodsCase("a share below min_share with no room under the cap is never paid", { ...full, pool_leaves: 1, min_share: 10_000n, fresh: [[a, 6_000n]], carry_in: [], count: 6 }),
    periodsCase("the same share with room under the cap is paid once it reaches min_share", { ...full, pool_leaves: 1, period_cap: full.pools_total + 200_000_000n, min_share: 10_000n, fresh: [[a, 6_000n]], carry_in: [], count: 6 }),
    periodsCase("more candidates than slots and no room: the carry stops growing", { ...full, max_leaves: 4, pool_leaves: 1, min_share: 10_000n, fresh: fiveEarning, carry_in: [], count: 6 }),
    periodsCase("a backlog drains by the room under the cap", {
      ...full, max_leaves: 4, pool_leaves: 1, period_cap: full.pools_total + 50_000n, min_share: 10_000n, fresh: fiveEarning,
      carry_in: [[a, 1_000_000n], [b, 1_000_000n], [c, 1_000_000n]], count: 6,
    }),
    periodsCase("a credential that stopped earning waits while every slot goes to a larger debt", {
      ...room, max_leaves: 2, pool_leaves: 1, min_share: 10_000n, fresh: [[a, 100_000n]], carry_in: [[b, 50_000n]], count: 4,
    }),
    selectCase("a carry past MAX_AMOUNT has no encoding", { ...room, pools_total: 1_000_000_000n, fresh: [[a, 10n]], carry_in: [[a, MAX_AMOUNT - 5n]], addressed: null }),
    carryCase("the empty list", []),
    carryCase("a key credential sorts before a script credential", [[a, 77n], [s, 5n]]),
    carryCase("entries out of order have no digest", [[s, 5n], [a, 77n]], "carry-mismatch"),
    carryCase("an entry of zero has no digest", [[a, 0n]], "carry-mismatch"),
    payoutAddressCase("the vectors' chain on the test networks", 0),
    payoutAddressCase("the vectors' chain on mainnet", 1),
    signedCase("a base address, as CIP-30 signData signs it with the reward address", base("first"), 1),
    signedCase("an enterprise address at the greatest sequence", hex(`60${labelHex("payment key enterprise", 28)}`), 0xffffffff),
    signedCase("a protected header of three bytes, the algorithm alone, takes the one-byte length head", base("first"), 1, { protectedHeader: hex("a10127") }),
    signedCase("a protected header of 23 bytes, the longest the one-byte length head holds", base("first"), 1, { protectedHeader: Buffer.alloc(23, 0xa0) }),
    signedCase("a protected header of 24 bytes, the shortest that takes the length head 58 18", base("first"), 1, { protectedHeader: Buffer.alloc(24, 0xa0) }),
    payoutCase("no declaration: the credential has no payout address", []),
    payoutCase("a declaration signed by the stake key names the payout address", [first]),
    payoutCase("a sponsor-built delegation transaction: the stake key's witness over its body is no payout signature", [
      declare(hex(`00${labelHex("payment key of a sponsor", 28)}${k.slice(2)}`), 0xffffffff, 100, { signature: sign(null, label("payout: the body of a sponsor's delegation transaction", 32), owner.key) }),
    ]),
    payoutCase("a sponsor's output naming its own address under its own key", [
      payoutPosted(genesis, 0, thief, hex(`00${labelHex("payment key of a sponsor", 28)}${k.slice(2)}`), 0xffffffff, before(100), { credential: k }),
    ]),
    payoutCase("an older sequence copied after a newer one: the newer address stands", [first, second, copiedAt(first, 300)]),
    payoutCase("a copy of the declaration in force changes nothing", [first, copiedAt(first, 150)]),
    payoutCase("a declaration after the snapshot is not read yet", [first, payoutPosted(genesis, 0, owner, base("second"), 2, { position: [900, 0, 0], time_ms: SNAPSHOT + 1n })]),
    payoutCase("a declaration exactly at the snapshot time is read", [first, payoutPosted(genesis, 0, owner, base("second"), 2, { position: [899, 0, 0], time_ms: SNAPSHOT })]),
    payoutCase("a declaration signed over a protected header of 23 bytes", [declare(base("first"), 1, 100, { protectedHeader: Buffer.alloc(23, 0xa0) })]),
    payoutCase("a declaration signed over a protected header of 24 bytes", [declare(base("first"), 1, 100, { protectedHeader: Buffer.alloc(24, 0xa0) })]),
    payoutCase("a protected header of 255 bytes, the most ENC-21 allows", [declare(base("first"), 1, 100, { protectedHeader: Buffer.alloc(255, 0xa0) })]),
    payoutCase("a protected header of 256 bytes is not a payout datum", [declare(base("first"), 1, 100, { protectedHeader: Buffer.alloc(256, 0xa0) })]),
    payoutCase("a script credential cannot sign", [declare(base("first"), 1, 100, { credential: scriptCredential("payout holder") })]),
    payoutCase("an address on another network", [declare(base("first", 1), 1, 100)]),
    payoutCase("a script payment address", [declare(hex(`10${labelHex("payment script", 28)}${k.slice(2)}`), 1, 100)]),
    payoutCase("signed for another chain", [declare(base("first"), 1, 100, { signedFor: label("another chain", 32) })]),
    payoutCase("a datum of another shape", [declare(base("first"), 1, 100, { data: con(0, hex(k), base("first"), 1n) })]),
    payoutCase("a datum by hash is not read", [declare(base("first"), 1, 100, { byHash: true })]),
    payoutCase("an enterprise address", [declare(hex(`60${labelHex("payment key enterprise", 28)}`), 1, 100)]),
    sequenceCase("a credential that never declared starts at 0", []),
    sequenceCase("one above the greatest valid declaration; an invalid one and another credential's, with greater sequences, do not count", [
      first, second, declare(base("first"), 9, 300, { signedFor: label("another chain", 32) }),
      payoutPosted(genesis, 0, thief, hex(`60${labelHex("payment key of a sponsor", 28)}`), 50, before(400)),
    ]),
    sequenceCase("2^32 − 2 is the last sequence built", [declare(base("first"), 2 ** 32 - 3, 100)]),
    sequenceCase("2^32 − 1 would fix the address for good, so the builder refuses", [declare(base("first"), 2 ** 32 - 2, 100)]),
    sequenceCase("a credential whose greatest valid declaration is already at 2^32 − 1 gets no sequence", [declare(base("first"), 2 ** 32 - 1, 100)]),
  ];
}

export const serialize = (vectors: Vector[]) => `${JSON.stringify(vectors, null, 2)}\n`;

if (import.meta.main) {
  const dir = process.argv[2] ?? join(import.meta.dirname, "vectors");
  mkdirSync(dir, { recursive: true });
  for (const [name, vectors] of Object.entries(buildVectors())) {
    writeFileSync(join(dir, name), serialize(vectors));
    console.log(`${name}: ${vectors.length} vectors`);
  }
  for (const [path, text] of Object.entries(buildFiles())) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), text);
    console.log(`${path}: ${text.split("\n").length - 1} records`);
  }
}
