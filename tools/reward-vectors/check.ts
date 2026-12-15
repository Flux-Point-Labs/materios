// Recomputes every reward-claim vector from its inputs and reports each
// difference from the recorded expectation. It shares nothing with the
// generator except the BLAKE2b primitive: the encoders here assemble hex
// strings and the tree is evaluated top-down, where the generator
// concatenates buffers and builds the tree level by level. Ed25519 here is
// byte-level screening in front of node:crypto, where the generator does its
// own curve arithmetic. secp256k1, sr25519 and the reading of Cardano
// transactions live in check-curves.ts and check-cardano.ts, pool terms and
// delegator shares in check-delegators.ts, and the refusals and fixed-width
// encodings they share in check-encoding.ts. None of them imports anything
// from the generator either.

import { createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { blake2b } from "./blake2b.ts";
import {
  type Output,
  type Transaction,
  Malformed,
  bech32Bytes,
  datumCbor,
  datumData,
  permissionedKeysOf,
  registrationOf,
  transactionOf,
} from "./check-cardano.ts";
import { secp256k1Verdict, sr25519Verdict } from "./check-curves.ts";
import {
  type DelegationTx,
  type EpochClock,
  type Held,
  type StakeEpoch,
  DEFAULT_TERMS,
  carryDigest,
  carryListHolds,
  carrySum,
  credential,
  declaration,
  delegatorLeaves,
  epochOfSlot,
  fee,
  feeOn,
  fees,
  inForce,
  interimAddress,
  resolve,
  select,
  split,
  splitPool,
  termsAddress,
  termsMessage,
  termsRefusal,
} from "./check-delegators.ts";
import {
  MAX_AMOUNT,
  MAX_BLOCK,
  Refusal,
  SLOT_MS,
  ascii,
  be,
  bytes,
  hash,
  isDecimal,
  isHex,
  isU32,
  natural,
  refuse,
  u8,
  u32,
  u64,
} from "./check-encoding.ts";

const ERA_LENGTH = 14400;
const MAX_LEAVES = 1024;
const MAX_SIGNERS = 16;
const MAX_GUARDIANS = 16;
const MAX_POT_LOVELACE = 5_000_000n;
const MAX_POST_VALIDITY_MS = 3_600_000n;
const ZERO_28 = "00".repeat(28);
const ZERO_32 = "00".repeat(32);
const REGISTRY_NAME = "7265776172642d7265676973747279";
const DATUM_VERSION = 3;
const MAX_TREASURY_INPUTS = 8;
const STATEMENT_VERSION = 3;

const reversed = (hex: string) => (hex.match(/../g) ?? []).reverse().join("");
const le = (value: bigint, width: number) => reversed(be(value, width));
const fromLe = (hex: string) => BigInt(`0x${reversed(hex)}`);

type PoolLeaf = { kind: 1; index: number; pool_id: string; blocks: number; amount: string };
type DelegatorLeaf = { kind: 2; index: number; credential: string; amount: string };
type Leaf = PoolLeaf | DelegatorLeaf;
const isPool = (leaf: Leaf): leaf is PoolLeaf => leaf.kind === 1;

// ENC-2: kind 3 is reserved and every other kind is unknown.
function leafEncoding(leaf: Leaf): string {
  if (leaf.kind === 1) return "01" + u32(leaf.index) + bytes(leaf.pool_id, 28) + u32(leaf.blocks) + u64(leaf.amount);
  if (leaf.kind === 2) return "02" + u32(leaf.index) + credential(leaf.credential) + u64(leaf.amount);
  return refuse((leaf as { kind: unknown }).kind === 3 ? "reserved-kind" : "unknown-kind");
}

const leafHash = (leaf: Leaf) => hash("00" + leafEncoding(leaf), 32);
const nodeHash = (left: string, right: string) => hash("01" + bytes(left, 32) + bytes(right, 32), 32);
const EMPTY = hash("02", 32);

function depthOf(leafCount: number): number {
  let depth = 0;
  while (2 ** depth < leafCount) depth += 1;
  return depth;
}

// The hash of the subtree `level` levels above the leaves whose leftmost leaf
// is `position << level`. Positions past the last leaf hold the empty hash.
function subtree(hashes: string[], level: number, position: number): string {
  if (level === 0) return hashes[position] ?? EMPTY;
  return nodeHash(subtree(hashes, level - 1, 2 * position), subtree(hashes, level - 1, 2 * position + 1));
}

const rootOf = (hashes: string[]) => subtree(hashes, depthOf(hashes.length), 0);

function foldProof(leaf: string, index: number, proof: string[]): string {
  return proof.reduce(
    (node, sibling, level) => ((index >> level) & 1 ? nodeHash(sibling, node) : nodeHash(node, sibling)),
    leaf,
  );
}

function tree(input: { leaves: Leaf[] }) {
  const hashes = input.leaves.map(leafHash);
  const depth = depthOf(hashes.length);
  const root = rootOf(hashes);
  const proofs = hashes.map((leaf, index) => {
    const proof = Array.from({ length: depth }, (_, level) => subtree(hashes, level, (index >> level) ^ 1));
    if (foldProof(leaf, index, proof) !== root) throw new Error(`proof ${index} does not fold to the root`);
    return proof;
  });
  return { depth, leaf_hashes: hashes, root, proofs };
}

function bitmapOf(leafCount: number, claimed: number[]): string {
  const map = Buffer.alloc(Math.ceil(leafCount / 8));
  for (const index of claimed) {
    if (!Number.isInteger(index) || index < 0 || index >= leafCount) refuse("index-range");
    map[map.length - 1 - (index >> 3)] |= 1 << (index & 7);
  }
  return map.toString("hex");
}

const bitIsSet = (bitmap: string, index: number) =>
  (parseInt(bitmap.slice(bitmap.length - 2 * (index >> 3) - 2, bitmap.length - 2 * (index >> 3)), 16) >> (index & 7)) & 1;

type Deployment = { genesis_hash: string; registry_policy: string; registry_name: string };
type Parameters = { period_eras: number; hold_blocks: number };

// PER-6: the two period parameters of a deployment, and the blocks in one period.
function parameters(p: Parameters) {
  const { period_eras: eras, hold_blocks: hold } = p;
  if (!isU32(eras) || eras < 1 || eras * ERA_LENGTH > MAX_BLOCK || !isU32(hold)) refuse("bad-parameters");
  return { eras, hold, periodBlocks: eras * ERA_LENGTH };
}

function deploymentBytes(d: Deployment): string {
  if (typeof d.registry_name !== "string" || d.registry_name.length > 64) {
    throw new Error("registry asset name longer than 32 bytes");
  }
  const name = bytes(d.registry_name, d.registry_name.length / 2);
  return bytes(d.genesis_hash, 32) + bytes(d.registry_policy, 28) + u8(name.length / 2) + name;
}

type RootStatement = Deployment & Parameters & {
  period: number;
  prev_digest: string;
  root: string;
  total: string;
  leaf_count: number;
};

function rootDigest(s: RootStatement) {
  const { eras, hold } = parameters(s);
  const preimage =
    ascii("MATERIOS-REWARD-ROOT-v2") + deploymentBytes(s) + u32(eras) + u32(hold) + u32(s.period) +
    bytes(s.prev_digest, 32) + bytes(s.root, 32) + u64(s.total) + u32(s.leaf_count);
  return { preimage, digest: hash(preimage, 32) };
}

function signerSet(signers: string[], threshold: number): string {
  if (!Number.isInteger(threshold) || threshold < 1 || threshold > signers.length) refuse("bad-threshold");
  if (signers.length > MAX_SIGNERS) refuse("too-many-signers");
  signers.forEach((key, i) => {
    bytes(key, 32);
    if (i > 0 && key === signers[i - 1]) refuse("duplicate-signer");
    if (i > 0 && key < signers[i - 1]) refuse("unsorted-signers");
  });
  return u8(threshold) + u8(signers.length) + signers.join("");
}

function rotationDigest(r: Deployment & { rotation_nonce: number; threshold: number; signers: string[] }) {
  const preimage =
    ascii("MATERIOS-REWARD-ROTATE-v1") + deploymentBytes(r) + u32(r.rotation_nonce) +
    signerSet(r.signers, r.threshold);
  return { preimage, digest: hash(preimage, 32) };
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
  const value = fromLe(point);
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

function strictEd25519(input: { vkey: string; message: string; signature: string }) {
  const vkey = bytes(input.vkey, 32);
  const signature = bytes(input.signature, 64);
  const refusedBy = (step: string) => ({ valid: false, refused_by: step });
  if (fromLe(signature.slice(64)) >= GROUP_ORDER) return refusedBy("s-range");
  const key = pointDefect(vkey);
  if (key !== null) return refusedBy(`key-${key}`);
  const r = pointDefect(signature.slice(0, 64));
  if (r !== null) return refusedBy(`r-${r}`);
  if (!opensslVerifies(vkey, bytes(input.message, input.message.length / 2), signature)) return refusedBy("equation");
  return { valid: true };
}

const ed25519Valid = (vkey: string, message: string, signature: string) =>
  strictEd25519({ vkey, message, signature }).valid;

function payable(blocks: number[], rate: unknown, cap: unknown, periodBlocks: number): bigint[] {
  const raw = blocks.map((count) => {
    if (!isU32(count) || count > periodBlocks) refuse("blocks-range");
    return BigInt(count) * natural(rate, MAX_AMOUNT);
  });
  const rawTotal = raw.reduce((sum, amount) => sum + amount, 0n);
  const limit = natural(cap, MAX_AMOUNT);
  return rawTotal <= limit ? raw : raw.map((amount) => (amount * limit) / rawTotal);
}

function amounts(input: { period_eras: number; rate: string; period_cap: string; pools: { pool_id: string; blocks: number }[] }) {
  const { periodBlocks } = parameters({ period_eras: input.period_eras, hold_blocks: 0 });
  payable(input.pools.map((pool) => pool.blocks), input.rate, input.period_cap, periodBlocks);
  const earning = input.pools
    .filter((pool) => pool.blocks > 0)
    .sort((a, b) => (bytes(a.pool_id, 28) < bytes(b.pool_id, 28) ? -1 : 1));
  earning.forEach((pool, i) => {
    if (i > 0 && pool.pool_id === earning[i - 1].pool_id) refuse("duplicate-pool");
  });
  const paid = payable(earning.map((pool) => pool.blocks), input.rate, input.period_cap, periodBlocks);
  const rawTotal = earning.reduce((sum, pool) => sum + BigInt(pool.blocks) * BigInt(input.rate), 0n);
  const total = paid.reduce((sum, amount) => sum + amount, 0n);
  const budget = rawTotal < BigInt(input.period_cap) ? rawTotal : BigInt(input.period_cap);
  return {
    leaves: earning.map((pool, index) => ({
      kind: 1,
      index,
      pool_id: pool.pool_id,
      blocks: pool.blocks,
      amount: paid[index].toString(),
    })),
    raw_total: rawTotal.toString(),
    total: total.toString(),
    residue: (budget - total).toString(),
    posts: total > 0n ? "pot" : "empty",
  };
}

function periodBounds(p: Parameters, index: number) {
  const { eras, hold, periodBlocks } = parameters(p);
  if (!isU32(index)) refuse("period-range");
  const last = periodBlocks * (index + 1);
  if (last + hold > MAX_BLOCK) refuse("period-range");
  return {
    first_block: periodBlocks * index + 1,
    last_block: last,
    first_era: eras * index,
    last_era: eras * index + eras - 1,
    hold_block: last + hold,
  };
}

function period(input: Parameters & { op: string; period?: number; block?: number; finalized_head?: number }) {
  if (input.op === "locate") {
    const { periodBlocks } = parameters(input);
    const block = Number(natural(input.block, BigInt(MAX_BLOCK)));
    if (block === 0) refuse("no-period");
    return { era: Math.floor((block - 1) / ERA_LENGTH), period: Math.floor((block - 1) / periodBlocks) };
  }
  const bounds = periodBounds(input, input.period as number);
  if (input.op === "bounds") return bounds;
  if (input.op === "buildable") {
    return { buildable: Number(natural(input.finalized_head, BigInt(MAX_BLOCK))) >= bounds.hold_block };
  }
  throw new Error(`unknown period op ${input.op}`);
}

type Beneficiary = { payment_key_hash: string; stake: null | { kind: string; hash: string } };

function beneficiaryEncoding(b: Beneficiary): string {
  const payment = "00" + bytes(b.payment_key_hash, 28);
  if (b.stake === null) return payment + "00" + ZERO_28;
  if (b.stake.kind === "key") return payment + "01" + bytes(b.stake.hash, 28);
  if (b.stake.kind === "script") return payment + "02" + bytes(b.stake.hash, 28);
  throw new Error(`unknown stake credential kind ${b.stake.kind}`);
}

function claimMessage(input: {
  pot_script_hash: string;
  registry_policy: string;
  registry_name: string;
  period: number;
  index: number;
  beneficiary: Beneficiary;
  cold_vkey: string;
  signature: string;
}) {
  const beneficiary = beneficiaryEncoding(input.beneficiary);
  const name = bytes(input.registry_name, input.registry_name.length / 2);
  const message =
    ascii("MATERIOS-REWARD-CLAIM-v1") + bytes(input.pot_script_hash, 28) + bytes(input.registry_policy, 28) +
    u8(name.length / 2) + name + u32(input.period) + u32(input.index) + beneficiary;
  return {
    beneficiary_encoding: beneficiary,
    message,
    pool_id: hash(bytes(input.cold_vkey, 32), 28),
    signature_valid: ed25519Valid(input.cold_vkey, message, input.signature),
  };
}

type Signature = { vkey: string; signature: string };

type PoolSplit = { pool_id: string; amount: string; mode: number; value: string; fee: string; delegated: string };

type Statement = Parameters & {
  period: number;
  min_share: string;
  leaves: Leaf[];
  leaf_count: number;
  root: string;
  total: string;
  pools: PoolSplit[];
  carry: Held[];
  carry_in: string;
  signatures: Signature[];
};

// `signers` and `threshold` are absent where no signer set is known (STM-1,
// STM-8): the builder has none, and before a registry exists nobody does.
type Context = Deployment & Parameters & {
  next_period: number;
  last_digest: string;
  signers?: string[];
  threshold?: number;
  rate: string;
  period_cap: string;
  min_share: string;
};

// ENC-13 over `digest`.
function quorum(signatures: Signature[], signers: string[], threshold: number, digest: string) {
  signatures.forEach(({ vkey, signature }, i) => {
    if (i > 0 && vkey === signatures[i - 1].vkey) refuse("duplicate-signature");
    if (i > 0 && vkey < signatures[i - 1].vkey) refuse("unsorted-signatures");
    if (!signers.includes(vkey)) refuse("unknown-signer");
    if (!ed25519Valid(vkey, digest, signature)) refuse("bad-signature");
  });
  if (signatures.length < threshold) refuse("insufficient-signatures");
}

function statement(input: { context: Context; statement: Statement }) {
  const { context, statement: s } = input;
  if (context.signers !== undefined) signerSet(context.signers, context.threshold as number);
  const { periodBlocks } = parameters(context);
  const sameParameters = s.period_eras === context.period_eras && s.hold_blocks === context.hold_blocks && s.min_share === context.min_share;
  if (!sameParameters) refuse("parameter-mismatch");
  if (s.period !== context.next_period) refuse("wrong-period");
  if (s.leaf_count !== s.leaves.length || s.leaf_count > MAX_LEAVES) refuse("leaf-count");

  // STM-4.
  const hashes = s.leaves.map((leaf, position) => {
    const leafHashed = leafHash(leaf);
    if (leaf.index !== position) refuse("bad-index");
    const previous = s.leaves[position - 1];
    if (isPool(leaf)) {
      if (previous !== undefined && !isPool(previous)) refuse("unsorted-leaves");
      if (leaf.blocks === 0) refuse("zero-blocks");
      if (leaf.blocks > periodBlocks) refuse("blocks-range");
      if (previous !== undefined && leaf.pool_id === (previous as PoolLeaf).pool_id) refuse("duplicate-pool");
      if (previous !== undefined && leaf.pool_id < (previous as PoolLeaf).pool_id) refuse("unsorted-leaves");
    } else if (previous !== undefined && !isPool(previous)) {
      if (leaf.credential === previous.credential) refuse("duplicate-credential");
      if (leaf.credential < previous.credential) refuse("unsorted-leaves");
    }
    return leafHashed;
  });

  // STM-5.
  const poolLeaves = s.leaves.filter(isPool);
  const delegatorAmounts = s.leaves.filter((leaf) => !isPool(leaf)).map((leaf) => BigInt(leaf.amount));
  const paid = payable(poolLeaves.map((leaf) => leaf.blocks), context.rate, context.period_cap, periodBlocks);
  const poolHolds = (leaf: PoolLeaf, i: number) => {
    const p = s.pools[i];
    if (p === undefined || p.pool_id !== leaf.pool_id || natural(p.amount, MAX_AMOUNT) !== paid[i]) return false;
    const value = natural(p.value, MAX_AMOUNT);
    if (termsRefusal(p.mode, value) !== null) return false;
    const poolFee = feeOn({ mode: p.mode, value }, paid[i]);
    const delegated = natural(p.delegated, MAX_AMOUNT);
    return natural(p.fee, MAX_AMOUNT) === poolFee && delegated <= paid[i] - poolFee && BigInt(leaf.amount) === paid[i] - delegated;
  };
  if (s.pools.length !== poolLeaves.length || !poolLeaves.every(poolHolds)) refuse("amount-mismatch");

  const total = s.leaves.reduce((sum, leaf) => sum + BigInt(leaf.amount), 0n);
  if (natural(s.total, MAX_AMOUNT) !== total) refuse("total-mismatch");
  if (bytes(s.root, 32) !== rootOf(hashes)) refuse("root-mismatch");

  // STM-13.
  if (delegatorAmounts.some((amount) => amount < natural(s.min_share, MAX_AMOUNT))) refuse("below-min-share");
  if (total > natural(context.period_cap, MAX_AMOUNT)) refuse("total-over-cap");
  const carried = carrySum(s.carry);
  const delegated = s.pools.reduce((sum, p) => sum + BigInt(p.delegated), 0n);
  const sumOf = (amounts: bigint[]) => amounts.reduce((sum, amount) => sum + amount, 0n);
  if (sumOf(delegatorAmounts) + carried !== delegated + natural(s.carry_in, MAX_AMOUNT)) refuse("carry-mismatch");

  const { digest } = rootDigest({
    ...context,
    period: s.period,
    prev_digest: context.last_digest,
    root: s.root,
    total: s.total,
    leaf_count: s.leaf_count,
  });
  if (context.signers !== undefined) quorum(s.signatures, context.signers, context.threshold as number, digest);

  return {
    digest,
    anchor: {
      p: "materios-reward",
      v: 3,
      chain: context.genesis_hash,
      eras: context.period_eras,
      hold: context.hold_blocks,
      period: s.period,
      prev: context.last_digest,
      root: s.root,
      total: s.total,
      leaves: s.leaf_count,
      digest,
      carry: carryDigest(s.carry),
    },
    posts: total > 0n ? "pot" : "empty",
  };
}

function claim(input: {
  pot: { root: string; leaf_count: number; remaining: string; claimed: string };
  claim: Leaf & { proof: string[] };
  withdrawals?: string[];
}) {
  const { pot, claim: c } = input;
  const leaf = leafHash(c);
  if (!Number.isInteger(c.index) || c.index < 0 || c.index >= pot.leaf_count) refuse("index-range");
  if (c.proof.length !== depthOf(pot.leaf_count)) refuse("proof-length");
  if (foldProof(leaf, c.index, c.proof) !== bytes(pot.root, 32)) refuse("proof-mismatch");
  const claimed = bytes(pot.claimed, Math.ceil(pot.leaf_count / 8));
  if (bitIsSet(claimed, c.index)) refuse("already-claimed");
  const amount = BigInt(c.amount);
  if (amount === 0n) refuse("zero-amount");
  const remaining = natural(pot.remaining, MAX_AMOUNT);
  if (amount > remaining) refuse("over-remaining");
  if (!isPool(c) && !(input.withdrawals ?? []).includes(c.credential)) refuse("no-withdrawal");

  const after = Buffer.from(claimed, "hex");
  after[after.length - 1 - (c.index >> 3)] |= 1 << (c.index & 7);
  return { remaining_after: (remaining - amount).toString(), claimed_after: after.toString("hex") };
}

// POST-2 to POST-6, POST-8 and POST-9: what a registry does with a post.
function post(input: {
  registry: Context & { signers: string[]; threshold: number };
  redeemer: { root: string; total: string; leaf_count: number; signatures: Signature[] };
}) {
  const { registry, redeemer: r } = input;
  if (!isU32(r.leaf_count) || r.leaf_count > MAX_LEAVES) refuse("leaf-count");
  if (!isDecimal(r.total) || BigInt(r.total) > natural(registry.period_cap, MAX_AMOUNT)) refuse("total-over-cap");
  if (r.leaf_count === 0 && r.total !== "0") refuse("empty-period-total");
  if (r.leaf_count === 0 && r.root !== EMPTY) refuse("empty-period-root");
  signerSet(registry.signers, registry.threshold);
  const { digest } = rootDigest({
    ...registry,
    period: registry.next_period,
    prev_digest: registry.last_digest,
    root: r.root,
    total: r.total,
    leaf_count: r.leaf_count,
  });
  quorum(r.signatures, registry.signers, registry.threshold, digest);
  return {
    next_period: registry.next_period + 1,
    last_digest: digest,
    pot: r.total === "0" ? null : {
      period: registry.next_period,
      root: r.root,
      leaf_count: r.leaf_count,
      remaining: r.total,
      claimed: "00".repeat(Math.ceil(r.leaf_count / 8)),
    },
  };
}

type Value = { lovelace: string; assets: Record<string, string> };
type PaidOutput = { value: Value; datum: "none" | "hash" | "inline"; reference_script: boolean };

const onlyCmatra = (v: Value, unit: string) => Object.keys(v.assets).every((held) => held === unit);
const cmatraOf = (v: Value, unit: string) => natural(v.assets[unit] ?? "0", MAX_AMOUNT);
const lovelaceOf = (v: Value) => natural(v.lovelace, MAX_AMOUNT);
const sum = (values: bigint[]) => values.reduce((a, b) => a + b, 0n);

// F1: an output paid to a script that must be spent later carries no datum
// and no reference script.
function plainOutput(o: PaidOutput, prefix: string) {
  if (o.datum !== "none") refuse(`${prefix}-datum`);
  if (o.reference_script) refuse(`${prefix}-reference-script`);
}

// REG-2 and CLM-9: what the continuing output of a registry or a pot may hold.
// POST-10 and POST-13: the treasury inputs and outputs of a post. EXP-3 and
// CAN-4: the output that returns a pot to the treasury.
function value(input: any) {
  const unit = input.cmatra as string;
  if (input.rule === "treasury") {
    const inputs = input.inputs as Value[];
    const outputs = input.outputs as PaidOutput[];
    if (inputs.length > MAX_TREASURY_INPUTS) refuse("too-many-treasury-inputs");
    if (outputs.length > 1) refuse("too-many-treasury-outputs");
    if (!inputs.every((v) => onlyCmatra(v, unit))) refuse("treasury-input-asset");
    if (!outputs.every((o) => onlyCmatra(o.value, unit))) refuse("treasury-output-asset");
    outputs.forEach((o) => plainOutput(o, "treasury"));
    const spent = sum(inputs.map((v) => cmatraOf(v, unit)));
    if (sum(outputs.map((o) => cmatraOf(o.value, unit))) !== spent - natural(input.total, MAX_AMOUNT)) refuse("treasury-cmatra");
    const pot = natural(input.pot_lovelace, MAX_AMOUNT);
    const share = pot < MAX_POT_LOVELACE ? pot : MAX_POT_LOVELACE;
    if (sum(outputs.map((o) => lovelaceOf(o.value))) < sum(inputs.map(lovelaceOf)) - share) refuse("treasury-lovelace");
    return { accepted: true };
  }
  if (input.rule === "return") {
    const pot = input.pot as Value;
    const out = input.output as PaidOutput;
    if (!onlyCmatra(pot, unit)) refuse("pot-asset");
    if (!onlyCmatra(out.value, unit)) refuse("return-asset");
    plainOutput(out, "return");
    if (cmatraOf(out.value, unit) < cmatraOf(pot, unit)) refuse("return-cmatra");
    if (lovelaceOf(out.value) < lovelaceOf(pot)) refuse("return-lovelace");
    return { accepted: true };
  }
  const { before, after } = input as { before: Value; after: Value };
  const quantities = (v: Value) =>
    Object.entries(v.assets).map(([held, quantity]) => `${held}=${natural(quantity, MAX_AMOUNT)}`).sort().join(",");
  if (input.rule === "registry") {
    if (quantities(after) !== quantities(before)) refuse("asset-changed");
  } else if (input.rule === "pot") {
    if (!onlyCmatra(after, unit)) refuse("other-asset");
    if (cmatraOf(after, unit) !== cmatraOf(before, unit) - natural(input.amount, MAX_AMOUNT)) refuse("cmatra-mismatch");
  } else {
    throw new Error(`unknown value rule ${input.rule}`);
  }
  if (lovelaceOf(after) < lovelaceOf(before)) refuse("lovelace-removed");
  return { accepted: true };
}

// TIM-1 to TIM-3. A bound is the finite value of the validity interval in
// POSIX milliseconds as decimal text, or null when that side is unbounded.
function time(input: Record<string, string | number | null>) {
  const bound = (name: string) => {
    const text = input[name];
    if (text === null) refuse("unbounded");
    return natural(text, MAX_AMOUNT);
  };
  const at = (name: string) => natural(input[name], MAX_AMOUNT);
  const short = () => {
    const [lo, hi] = [bound("lo"), bound("hi")];
    if (hi - lo > MAX_POST_VALIDITY_MS) refuse("validity-too-long");
    return hi;
  };
  // POST-12: the earliest lower bound at which period p may be posted.
  const earliest = (p: bigint) =>
    at("chain_start_ms") + ((p + 1n) * at("period_eras") * BigInt(ERA_LENGTH) + at("hold_blocks")) * at("slot_ms");
  switch (input.op) {
    case "post-clock":
      if (bound("lo") < earliest(at("period"))) refuse("too-early");
      return { accepted: true };
    case "post-chain": {
      const lo = bound("lo");
      let posted = 0;
      while (BigInt(posted) < at("attempts") && earliest(at("next_period") + BigInt(posted)) <= lo) posted += 1;
      return { posted };
    }
    case "post": {
      const open = short() + at("claim_delay_ms");
      return { open_time: open.toString(), expiry: (open + at("claim_window_ms")).toString() };
    }
    case "propose":
      return { effective_time: (short() + at("rotation_delay_ms")).toString() };
    case "claim": {
      const [lo, hi] = [bound("lo"), bound("hi")];
      if (lo < at("open_time")) refuse("not-open");
      if (hi >= at("expiry")) refuse("window-closed");
      return { accepted: true };
    }
    case "cancel":
      if (bound("hi") >= at("open_time")) refuse("already-open");
      return { accepted: true };
    case "expire":
      if (bound("lo") < at("expiry")) refuse("not-expired");
      return { accepted: true };
    case "activate":
      if (bound("lo") < at("effective_time")) refuse("not-effective");
      return { accepted: true };
    case "veto":
      if (bound("hi") >= at("effective_time")) refuse("already-effective");
      return { accepted: true };
    default:
      throw new Error(`unknown time op ${input.op}`);
  }
}

// DEP-4, DEP-8, DEP-10 and FND-3: the deployment verifier's numeric checks.
// "window" is POST-12 in closed form: the periods one lower bound admits.
function deployment(input: Record<string, any>) {
  const at = (name: string) => natural(input[name], MAX_AMOUNT);
  const sum = (amounts: unknown[]) => amounts.reduce<bigint>((total, amount) => total + natural(amount, MAX_AMOUNT), 0n);
  switch (input.op) {
    case "clock":
      if (at("slot_ms") !== SLOT_MS) refuse("wrong-slot-ms");
      if (at("chain_start_ms") !== (at("block_1_slot") - 1n) * at("slot_ms")) refuse("wrong-chain-start");
      return { accepted: true };
    case "window": {
      const next = at("next_period");
      const elapsed = at("lo") - at("chain_start_ms");
      const slots = elapsed < 0n ? -1n : elapsed / at("slot_ms");
      const reachable = slots < at("hold_blocks") ? 0n : (slots - at("hold_blocks")) / (at("period_eras") * BigInt(ERA_LENGTH));
      const posted = reachable > next ? reachable - next : 0n;
      return { posted: Number(posted), next_period: Number(next + posted) };
    }
    case "delays":
      if (at("claim_delay_ms") < at("min_claim_delay_ms")) refuse("claim-delay-short");
      if (at("claim_window_ms") === 0n || at("claim_window_ms") > at("max_claim_window_ms")) refuse("claim-window");
      if (at("rotation_delay_ms") < at("min_rotation_delay_ms")) refuse("rotation-delay-short");
      return { accepted: true };
    case "top-up": {
      const outputs: unknown[] = input.top_up;
      if (outputs.length > MAX_TREASURY_INPUTS) refuse("too-many-top-up-outputs");
      if (outputs.some((amount) => natural(amount, MAX_AMOUNT) < at("period_cap"))) refuse("top-up-output-small");
      const after = sum(input.treasury) + sum(input.pots) + sum(outputs);
      if (after > at("tranche_periods") * at("period_cap")) refuse("tranche-exceeded");
      return { held_after: after.toString() };
    }
    default:
      throw new Error(`unknown deployment op ${input.op}`);
  }
}

// Plutus Data in the detailed form, with every integer as decimal text.
type Data = { constructor: number; fields: Data[] } | { int: string } | { bytes: string } | { list: Data[] };

const constr = (index: number, ...fields: Data[]): Data => ({ constructor: index, fields });
const int = (value: unknown): Data => ({ int: natural(value, MAX_AMOUNT).toString() });
const raw = (value: unknown, length?: number): Data => {
  if (!isHex(value, length)) throw new Error(`expected ${length ?? "some"} bytes of lowercase hex`);
  return { bytes: value };
};
const listOf = (items: Data[]): Data => ({ list: items });

function cborHead(major: number, argument: bigint): string {
  const lead = (extra: number) => be(BigInt((major << 5) | extra), 1);
  if (argument < 24n) return lead(Number(argument));
  if (argument < 1n << 8n) return lead(24) + be(argument, 1);
  if (argument < 1n << 16n) return lead(25) + be(argument, 2);
  if (argument < 1n << 32n) return lead(26) + be(argument, 4);
  return lead(27) + be(argument, 8);
}

const cborItems = (items: Data[]) => (items.length === 0 ? "80" : "9f" + items.map(cborOf).join("") + "ff");

// The encoding of the Plutus `serialiseData` builtin: indefinite-length
// lists unless empty, byte strings above 64 bytes in 64-byte chunks.
function cborOf(data: Data): string {
  if ("int" in data) return cborHead(0, BigInt(data.int));
  if ("bytes" in data) {
    const size = data.bytes.length / 2;
    if (size <= 64) return cborHead(2, BigInt(size)) + data.bytes;
    const chunks = data.bytes.match(/.{1,128}/g)!;
    return "5f" + chunks.map((chunk) => cborHead(2, BigInt(chunk.length / 2)) + chunk).join("") + "ff";
  }
  if ("list" in data) return cborItems(data.list);
  const tag = data.constructor < 7 ? 121 + data.constructor : 1280 + data.constructor - 7;
  return cborHead(6, BigInt(tag)) + cborItems(data.fields);
}

type Credential = { kind: string; hash: string };
type Address = { payment: Credential; stake: null | Credential };

function credentialData(c: Credential): Data {
  if (c.kind === "key") return constr(0, raw(c.hash, 28));
  if (c.kind === "script") return constr(1, raw(c.hash, 28));
  throw new Error(`unknown credential kind ${c.kind}`);
}

const addressData = (a: Address): Data =>
  constr(0, credentialData(a.payment), a.stake === null ? constr(1) : constr(0, constr(0, credentialData(a.stake))));

type Pending = null | { signers: string[]; threshold: number; effective_time: string };

type RegistryDatum = Parameters & {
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
  pending: Pending;
  chain_start_ms: string;
  slot_ms: string;
};

const keyList = (keys: string[], length: number) => listOf(keys.map((key) => raw(key, length)));
const pairList = (signatures: Signature[]) =>
  listOf(signatures.map(({ vkey, signature }) => listOf([raw(vkey, 32), raw(signature, 64)])));

function registryDatumData(d: RegistryDatum): Data {
  return constr(
    0,
    int(d.version), raw(d.genesis_hash), raw(d.cmatra_policy), raw(d.cmatra_name),
    addressData(d.treasury), addressData(d.pot),
    int(d.rate), int(d.period_cap), int(d.claim_delay_ms), int(d.claim_window_ms), int(d.rotation_delay_ms),
    keyList(d.guardians, 28), int(d.guardian_threshold),
    keyList(d.signers, 32), int(d.threshold),
    int(d.next_period), raw(d.last_digest), int(d.rotation_nonce),
    d.pending === null
      ? constr(0)
      : constr(1, keyList(d.pending.signers, 32), int(d.pending.threshold), int(d.pending.effective_time)),
    int(d.period_eras), int(d.hold_blocks), int(d.chain_start_ms), int(d.slot_ms),
  );
}

function plutusValue(type: string, v: any): Data {
  switch (type) {
    case "address":
      return addressData(v);
    case "output-reference":
      return constr(0, raw(v.transaction_id, 32), int(v.output_index));
    case "registry-datum":
      return registryDatumData(v);
    case "registry-redeemer":
      if (v.name === "PostRoot") return constr(0, raw(v.root, 32), int(v.total), int(v.leaf_count), pairList(v.signatures));
      if (v.name === "ProposeRotation") return constr(1, keyList(v.signers, 32), int(v.threshold), pairList(v.signatures));
      if (v.name === "ActivateRotation") return constr(2);
      if (v.name === "VetoRotation") return constr(3);
      break;
    case "pot-datum":
      return constr(
        0,
        raw(v.registry_policy, 28), raw(v.registry_name), int(v.period), raw(v.root, 32), int(v.leaf_count),
        int(v.remaining), raw(v.claimed), int(v.open_time), int(v.expiry), raw(v.cmatra_policy, 28),
        raw(v.cmatra_name), addressData(v.treasury), keyList(v.guardians, 28), int(v.guardian_threshold),
      );
    case "pot-redeemer":
      if (v.name === "Claim") {
        return constr(
          0,
          int(v.index), raw(v.pool_id, 28), int(v.blocks), int(v.amount), keyList(v.proof, 32),
          addressData(v.beneficiary),
          v.authorization === null
            ? constr(0)
            : constr(1, raw(v.authorization.cold_vkey, 32), raw(v.authorization.signature, 64)),
        );
      }
      if (v.name === "Expire") return constr(1);
      if (v.name === "Cancel") return constr(2);
      if (v.name === "ClaimDelegator") {
        return constr(3, int(v.index), credentialData(v.credential), int(v.amount), keyList(v.proof, 32), addressData(v.beneficiary));
      }
      break;
    case "terms-datum":
      return constr(
        0,
        raw(v.pool_id, 28), int(v.mode), int(v.value), int(v.period), int(v.sequence), raw(v.cross_chain_key, 33), raw(v.signature, 64),
      );
  }
  throw new Error(`no Plutus Data shape for ${type} ${JSON.stringify(v?.name)}`);
}

function plutusData(input: { type: string; value: unknown }) {
  const data = plutusValue(input.type, input.value);
  return { data, cbor: cborOf(data) };
}

// REG-1: the checks of the registry mint, in the order of section 9.1.
function registryMint(input: {
  policy: string;
  seed_spent: boolean;
  minted: Record<string, string>;
  home: { payment: Credential; other_assets: number; reference_script: boolean };
  datum: RegistryDatum;
}) {
  const { home, datum: d } = input;
  const within = (text: unknown, max: bigint) => isDecimal(text) && BigInt(text) <= max;
  const ascending = (keys: string[], length: number) =>
    keys.every((key, i) => isHex(key, length) && (i === 0 || keys[i - 1] < key));
  if (!input.seed_spent) refuse("seed-not-spent");
  if (!isDeepStrictEqual(input.minted, { [REGISTRY_NAME]: "1" })) refuse("bad-mint");
  if (home.payment.kind !== "script" || home.payment.hash !== bytes(input.policy, 28)) refuse("not-at-registry");
  if (home.other_assets !== 0) refuse("extra-asset");
  if (home.reference_script) refuse("reference-script");
  if (d.version !== DATUM_VERSION) refuse("bad-version");
  if (!isHex(d.genesis_hash, 32) || !isHex(d.cmatra_policy, 28) || !isHex(d.cmatra_name) || d.cmatra_name.length > 64) {
    refuse("bad-datum-bytes");
  }
  if (!within(d.rate, MAX_AMOUNT)) refuse("bad-rate");
  if (!within(d.period_cap, MAX_AMOUNT)) refuse("bad-period-cap");
  if (![d.claim_delay_ms, d.claim_window_ms, d.rotation_delay_ms].every((delay) => within(delay, MAX_AMOUNT))) {
    refuse("bad-delay");
  }
  if (!ascending(d.guardians, 28) || d.guardians.length > MAX_GUARDIANS) refuse("bad-guardians");
  if (!Number.isInteger(d.guardian_threshold) || d.guardian_threshold < 1 || d.guardian_threshold > d.guardians.length) {
    refuse("bad-guardian-threshold");
  }
  signerSet(d.signers, d.threshold);
  if (!isU32(d.next_period)) refuse("bad-next-period");
  if (d.last_digest !== ZERO_32) refuse("nonzero-digest");
  if (d.rotation_nonce !== 0) refuse("nonzero-nonce");
  if (d.pending !== null) refuse("pending-rotation");
  parameters(d);
  if (!within(d.chain_start_ms, MAX_AMOUNT) || !within(d.slot_ms, MAX_AMOUNT) || BigInt(d.slot_ms) === 0n) refuse("bad-clock");
  return { accepted: true };
}

type Scalar = "u32" | "u64" | "hex" | "hex28" | "hex29" | "hex32" | "hex57" | "hex64" | "one" | "two" | "mode" | "version";
type Shape = Scalar | { list: Shape } | { object: [string, Shape][] } | { byKind: Record<number, Shape> };

const CARRY_SHAPE: Shape = { list: { object: [["credential", "hex29"], ["amount", "u64"]] } };
const STATEMENT_SHAPE: Shape = {
  object: [
    ["version", "version"], ["genesis_hash", "hex32"], ["registry_policy", "hex28"], ["registry_name", "hex"],
    ["period_eras", "u32"], ["hold_blocks", "u32"], ["period", "u32"], ["prev_digest", "hex32"],
    ["rate", "u64"], ["period_cap", "u64"], ["min_share", "u64"],
    ["leaves", {
      list: {
        byKind: {
          1: { object: [["kind", "one"], ["index", "u32"], ["pool_id", "hex28"], ["blocks", "u32"], ["amount", "u64"]] },
          2: { object: [["kind", "two"], ["index", "u32"], ["credential", "hex29"], ["amount", "u64"]] },
        },
      },
    }],
    ["leaf_count", "u32"], ["root", "hex32"], ["total", "u64"], ["digest", "hex32"],
    ["carry", CARRY_SHAPE],
    ["evidence", {
      object: [
        ["first_block", "u32"], ["last_block", "u32"], ["last_block_hash", "hex32"],
        ["finalized_head", { object: [["number", "u32"], ["hash", "hex32"]] }],
        ["snapshot_time_ms", "u64"],
        ["cardano_snapshot", { object: [["slot", "u32"], ["block_hash", "hex32"]] }],
        ["blocks_paid", "u32"], ["blocks_unpaid", "u32"],
        ["pools", {
          list: { object: [["pool_id", "hex28"], ["amount", "u64"], ["mode", "mode"], ["value", "u64"], ["fee", "u64"], ["delegated", "u64"]] },
        }],
        ["stake", { list: { object: [["pool_id", "hex28"], ["epoch", "u32"], ["blocks", "u32"], ["active_stake", "u64"]] } }],
        ["carry_in", "u64"],
        ["payouts", { list: { object: [["index", "u32"], ["address", "hex57"]] } }],
      ],
    }],
    ["signatures", { list: { object: [["vkey", "hex32"], ["signature", "hex64"]] } }],
  ],
};

// STM-12: the one serialization of a value under a shape, or a refusal when
// the value has a missing or extra key or a field of the wrong type.
function canonical(value: any, shape: Shape, indent: string): string {
  const scalar = (ok: boolean, text: () => string) => (ok ? text() : refuse("not-canonical"));
  if (typeof shape === "string") {
    switch (shape) {
      case "u32": return scalar(isU32(value), () => String(value));
      case "one": return scalar(value === 1, () => "1");
      case "two": return scalar(value === 2, () => "2");
      case "mode": return scalar(value === 0 || value === 1, () => String(value));
      case "version": return scalar(value === STATEMENT_VERSION, () => String(STATEMENT_VERSION));
      case "u64": return scalar(isDecimal(value) && BigInt(value) <= MAX_AMOUNT, () => `"${value}"`);
      case "hex": return scalar(isHex(value) && value.length <= 64, () => `"${value}"`);
      default: return scalar(isHex(value, Number(shape.slice(3))), () => `"${value}"`);
    }
  }
  if ("byKind" in shape) {
    const option = shape.byKind[value?.kind];
    return option === undefined ? refuse("not-canonical") : canonical(value, option, indent);
  }
  const inner = `${indent}  `;
  if ("list" in shape) {
    if (!Array.isArray(value)) refuse("not-canonical");
    if (value.length === 0) return "[]";
    return `[\n${value.map((item: unknown) => inner + canonical(item, shape.list, inner)).join(",\n")}\n${indent}]`;
  }
  if (value === null || typeof value !== "object" || Array.isArray(value)) refuse("not-canonical");
  if (!isDeepStrictEqual(Object.keys(value).sort(), shape.object.map(([key]) => key).sort())) refuse("not-canonical");
  return `{\n${shape.object.map(([key, field]) => `${inner}"${key}": ${canonical(value[key], field, inner)}`).join(",\n")}\n${indent}}`;
}

function parsed(text: string): any {
  try {
    return JSON.parse(text);
  } catch (error) {
    if (error instanceof SyntaxError) return refuse("not-canonical");
    throw error;
  }
}

// STM-12 and STM-11 for a statement file given as an object or as text.
function statementFile(input: { statement?: any; text?: string }) {
  const s = input.text === undefined ? input.statement : parsed(input.text);
  const text = `${canonical(s, STATEMENT_SHAPE, "")}\n`;
  if (input.text !== undefined && input.text !== text) refuse("not-canonical");
  const bounds = periodBounds(s, s.period);
  const { evidence } = s;
  const poolLeaves: PoolLeaf[] = s.leaves.filter(isPool);
  const delegatorLeafList: DelegatorLeaf[] = s.leaves.filter((leaf: Leaf) => !isPool(leaf));
  const leafBlocks = poolLeaves.reduce((sum, leaf) => sum + leaf.blocks, 0);
  const stake: { pool_id: string; epoch: number; blocks: number }[] = evidence.stake;
  const stakeOrdered = stake.every((entry, i) =>
    entry.blocks >= 1 &&
    (i === 0 || stake[i - 1].pool_id < entry.pool_id || (stake[i - 1].pool_id === entry.pool_id && stake[i - 1].epoch < entry.epoch)));
  const stakeAddsUp = poolLeaves.every((leaf) =>
    stake.filter((entry) => entry.pool_id === leaf.pool_id).reduce((sum, entry) => sum + entry.blocks, 0) === leaf.blocks) &&
    stake.every((entry) => poolLeaves.some((leaf) => leaf.pool_id === entry.pool_id));
  const payoutsFollow = s.registry_policy === ZERO_28
    ? evidence.payouts.length === delegatorLeafList.length && delegatorLeafList.every((leaf, i) => evidence.payouts[i].index === leaf.index)
    : evidence.payouts.length === 0;
  const consistent =
    evidence.first_block === bounds.first_block &&
    evidence.last_block === bounds.last_block &&
    evidence.finalized_head.number === bounds.hold_block &&
    evidence.blocks_paid === leafBlocks &&
    evidence.blocks_paid + evidence.blocks_unpaid === bounds.last_block - bounds.first_block + 1 &&
    evidence.pools.length === poolLeaves.length &&
    poolLeaves.every((leaf, i) => evidence.pools[i].pool_id === leaf.pool_id) &&
    stakeOrdered && stakeAddsUp && payoutsFollow;
  if (!consistent) refuse("evidence-mismatch");
  return { text };
}

// BLD-6 and BLD-13: the previous digest a statement for `period` chains from.
function sequence(input: {
  deployment: Deployment & Parameters;
  first_period: number;
  carry_start: number;
  period: number;
  previous: null | (RootStatement & { digest: string; carry: Held[] });
  registry: null | { next_period: number; last_digest: string };
}) {
  const { deployment, previous } = input;
  if (input.carry_start > input.first_period) refuse("bad-parameters");
  if (input.period < input.first_period) refuse("wrong-period");
  const chained = input.period > input.first_period;
  const carries = input.period > input.carry_start;
  if ((chained || carries) && previous === null) refuse("wrong-period");
  if (previous !== null && (chained || carries)) {
    const sameAs = (fields: readonly (keyof Deployment | keyof Parameters)[]) => fields.every((field) => previous[field] === deployment[field]);
    const sameChain = sameAs(["genesis_hash", "period_eras", "hold_blocks"]);
    const sameRegistry = sameAs(["registry_policy", "registry_name"]);
    if (!sameChain || (chained && !sameRegistry) || previous.period !== input.period - 1 || rootDigest(previous).digest !== previous.digest) {
      refuse("wrong-prev-digest");
    }
  }
  const prev = chained ? (previous as { digest: string }).digest : ZERO_32;
  const carryIn = carries ? (previous as { carry: Held[] }).carry : [];
  if (!carryListHolds(carryIn)) refuse("wrong-prev-digest");
  if (input.registry !== null) {
    if (input.registry.next_period !== input.period) refuse("wrong-period");
    if (input.registry.last_digest !== prev) refuse("wrong-prev-digest");
  }
  return { prev_digest: prev, carry_in: carryIn };
}

type Seat = { cross_chain: string; aura: string; grandpa: string };
type AuthoritySet = { authorities: string[]; committee: Seat[] };
type MainChain = {
  genesis_utxo: { tx_hash: string; index: number };
  committee_candidate_address: string;
  permissioned_candidates_policy_id: string;
};

const setDigest = (set: AuthoritySet) =>
  hash(
    ascii("MATERIOS-REWARD-SET-v1") + u32(set.authorities.length) + set.authorities.map((key) => bytes(key, 32)).join("") +
      u32(set.committee.length) +
      set.committee.map((seat) => bytes(seat.cross_chain, 33) + bytes(seat.aura, 32) + bytes(seat.grandpa, 32)).join(""),
    32,
  );

function mainChainDigest(config: MainChain) {
  if (!/^[\x21-\x7e]*$/.test(config.committee_candidate_address)) throw new Error("the address is not printable ASCII");
  return hash(
    ascii("MATERIOS-REWARD-MAINCHAIN-v1") + bytes(config.genesis_utxo.tx_hash, 32) + u32(config.genesis_utxo.index) +
      u32(config.committee_candidate_address.length) + ascii(config.committee_candidate_address) +
      bytes(config.permissioned_candidates_policy_id, 28),
    32,
  );
}

type Header = { number: number; parent_hash: string; state_root: string; extrinsics_root: string; digest_logs: string[] };

function scaleCompact(value: number): string {
  if (value < 2 ** 6) return le(BigInt(value * 4), 1);
  if (value < 2 ** 14) return le(BigInt(value * 4 + 1), 2);
  if (value < 2 ** 30) return le(BigInt(value * 4 + 2), 4);
  return "03" + le(BigInt(value), 4);
}

const headerHash = (h: Header) =>
  hash(
    bytes(h.parent_hash, 32) + scaleCompact(Number(natural(h.number, BigInt(MAX_BLOCK)))) + bytes(h.state_root, 32) +
      bytes(h.extrinsics_root, 32) + scaleCompact(h.digest_logs.length) +
      h.digest_logs.map((log) => bytes(log, log.length / 2)).join(""),
    32,
  );

function auraSlot(logs: string[]): bigint {
  const found = logs.filter((log) => log.startsWith("06" + ascii("aura")));
  if (found.length === 0) refuse("missing-aura-digest");
  if (found.length > 1) refuse("duplicate-aura-digest");
  const payload = found[0].slice(10);
  if (payload.length !== 18 || !payload.startsWith("20")) refuse("bad-aura-digest");
  return fromLe(payload.slice(2));
}

type RecordFields = Header & {
  v: number;
  hash: string;
  slot: string;
  author: string;
  set_digest: string;
  set: AuthoritySet | null;
  main_chain_digest: string;
  main_chain: MainChain | null;
  authorship_root: null;
  prev: string;
  record: string;
};

const recordHash = (r: RecordFields) =>
  hash(
    ascii("MATERIOS-REWARD-RECORD-v1") + bytes(r.prev, 32) + u32(r.number) + bytes(r.hash, 32) + bytes(r.parent_hash, 32) +
      bytes(r.state_root, 32) + bytes(r.extrinsics_root, 32) + u32(r.digest_logs.length) +
      r.digest_logs.map((log) => u32(log.length / 2) + bytes(log, log.length / 2)).join("") +
      u64(r.slot) + bytes(r.author, 32) + bytes(r.set_digest, 32) + bytes(r.main_chain_digest, 32) + "00",
    32,
  );

const quotedList = (items: string[]) => `[${items.map((item) => `"${item}"`).join(",")}]`;

// RCD-2: the one line that holds a record.
function recordLine(r: RecordFields): string {
  const set = r.set === null ? "null" :
    `{"authorities":${quotedList(r.set.authorities)},"committee":[${r.set.committee
      .map((seat) => `{"cross_chain":"${seat.cross_chain}","aura":"${seat.aura}","grandpa":"${seat.grandpa}"}`)
      .join(",")}]}`;
  const mainChain = r.main_chain === null ? "null" :
    `{"genesis_utxo":{"tx_hash":"${r.main_chain.genesis_utxo.tx_hash}","index":${r.main_chain.genesis_utxo.index}},` +
    `"committee_candidate_address":"${r.main_chain.committee_candidate_address}",` +
    `"permissioned_candidates_policy_id":"${r.main_chain.permissioned_candidates_policy_id}"}`;
  return (
    `{"v":${r.v},"number":${r.number},"hash":"${r.hash}","parent_hash":"${r.parent_hash}","state_root":"${r.state_root}",` +
    `"extrinsics_root":"${r.extrinsics_root}","digest_logs":${quotedList(r.digest_logs)},"slot":"${r.slot}",` +
    `"author":"${r.author}","set_digest":"${r.set_digest}","set":${set},"main_chain_digest":"${r.main_chain_digest}",` +
    `"main_chain":${mainChain},"authorship_root":null,"prev":"${r.prev}","record":"${r.record}"}`
  );
}

// A line is canonical when writing its parsed content back gives the same
// bytes; content the writer cannot place makes it throw, which is the same
// verdict.
function parsedRecord(line: string): RecordFields {
  const r = parsed(line);
  let rewritten: string;
  try {
    rewritten = recordLine(r);
  } catch (error) {
    if (error instanceof TypeError) return refuse("not-canonical");
    throw error;
  }
  return rewritten === line ? r : refuse("not-canonical");
}

// RCD-4 for one line, given the record and the set before it.
function nextRecord(line: string, before: RecordFields | undefined, inForce: AuthoritySet | undefined) {
  const r = parsedRecord(line);
  if (r.v !== 1) refuse("bad-record");
  if (headerHash(r) !== r.hash) refuse("header-hash-mismatch");
  if (auraSlot(r.digest_logs).toString() !== r.slot) refuse("bad-record");
  const setMatches = r.set === null ? before?.set_digest === r.set_digest : setDigest(r.set) === r.set_digest;
  const mainChainMatches = r.main_chain === null
    ? before?.main_chain_digest === r.main_chain_digest
    : mainChainDigest(r.main_chain) === r.main_chain_digest;
  if (!setMatches || !mainChainMatches) refuse("bad-record");
  const set = r.set ?? (inForce as AuthoritySet);
  if (set.authorities.length === 0) refuse("author-not-in-authority-set");
  if (set.authorities[Number(BigInt(r.slot) % BigInt(set.authorities.length))] !== r.author) refuse("bad-record");
  if (recordHash(r) !== r.record) refuse("record-hash-mismatch");
  if (before !== undefined) {
    if (r.prev !== before.record) refuse("record-chain-broken");
    if (r.number !== before.number + 1) refuse("block-gap");
    if (r.parent_hash !== before.hash) refuse("broken-chain");
  }
  return { r, set };
}

// RCD-3 to RCD-5: reads record lines in order and returns what a statement
// for blocks `first_block` to `last_block` may take from them.
function recordChain(input: {
  first_block: number;
  last_block: number;
  parent_of_first: string;
  last_block_hash: string;
  lines: string[];
}) {
  let before: RecordFields | undefined;
  let set: AuthoritySet | undefined;
  let lastRecord = "";
  let covered = 0;
  const authored = new Map<string, number>();
  for (const line of input.lines) {
    const step = nextRecord(line, before, set);
    const r = step.r;
    set = step.set;
    if (r.number >= input.first_block && r.number <= input.last_block) {
      if (r.number !== input.first_block + covered) refuse("block-gap");
      if (covered === 0 && r.parent_hash !== input.parent_of_first) refuse("broken-chain");
      if (r.number === input.last_block && r.hash !== input.last_block_hash) refuse("not-finalized");
      covered += 1;
      lastRecord = r.record;
      authored.set(r.author, (authored.get(r.author) ?? 0) + 1);
    }
    before = r;
  }
  if (covered !== input.last_block - input.first_block + 1) refuse("block-gap");
  return {
    records: covered,
    last_record: lastRecord,
    authored: [...authored].sort(([a], [b]) => (a < b ? -1 : 1)).map(([author, blocks]) => ({ author, blocks })),
  };
}

function record(input: any) {
  switch (input.op) {
    case "header":
      return { hash: headerHash(input.header), slot: auraSlot(input.header.digest_logs).toString() };
    case "set":
      return { digest: setDigest(input.set) };
    case "main-chain":
      return { digest: mainChainDigest(input.main_chain) };
    case "record": {
      const slot = auraSlot(input.header.digest_logs);
      const filled: RecordFields = {
        ...input.header,
        v: 1,
        hash: headerHash(input.header),
        slot: slot.toString(),
        author: input.set.authorities[Number(slot % BigInt(input.set.authorities.length))],
        set_digest: setDigest(input.set),
        set: input.carries_set ? input.set : null,
        main_chain_digest: mainChainDigest(input.main_chain),
        main_chain: input.carries_main_chain ? input.main_chain : null,
        authorship_root: null,
        prev: input.prev,
        record: "",
      };
      filled.record = recordHash(filled);
      return { record: filled.record, line: recordLine(filled) };
    }
    case "chain":
      return recordChain(input);
    default:
      throw new Error(`unknown record op ${input.op}`);
  }
}

// POST-5 alone: whether a post's signatures satisfy ENC-13 over the digest of
// its own fields, so that a refused post vector isolates the rule it names.
export function postQuorumHolds(input: {
  registry: Context & { signers: string[]; threshold: number };
  redeemer: { root: string; total: string; leaf_count: number; signatures: Signature[] };
}): boolean {
  const { registry, redeemer: r } = input;
  const { digest } = rootDigest({
    ...registry,
    period: registry.next_period,
    prev_digest: registry.last_digest,
    root: r.root,
    total: r.total,
    leaf_count: r.leaf_count,
  });
  try {
    quorum(r.signatures, registry.signers, registry.threshold, digest);
    return true;
  } catch (error) {
    if (error instanceof Refusal) return false;
    throw error;
  }
}

// MAP-9 and HSH-6: the seal is the header's last log, DigestItem::Seal with
// engine id `aura` and a payload of exactly 64 bytes, over the hash of the
// header without it.
const SEAL_PREFIX = `05${ascii("aura")}0101`;
function seal(input: { header: Header; author: string }) {
  const last = input.header.digest_logs.at(-1);
  if (last === undefined || !last.startsWith(SEAL_PREFIX) || last.length !== SEAL_PREFIX.length + 128) refuse("bad-seal");
  const preHash = headerHash({ ...input.header, digest_logs: input.header.digest_logs.slice(0, -1) });
  return { pre_hash: preHash, ...sr25519Verdict({ public_key: input.author, message: preHash, signature: last!.slice(SEAL_PREFIX.length) }) };
}

type Utxo = { tx_hash: string; index: number };
const utxoData = (u: Utxo) => constr(0, constr(0, raw(u.tx_hash, 32)), int(u.index));
const registrationMessage = (genesis: Utxo, sidechainKey: string, utxo: Utxo) =>
  cborOf(constr(0, utxoData(genesis), raw(sidechainKey), utxoData(utxo)));

// MAP-12: the creating transaction, from its own bytes and under its own id.
function creatingTransaction(input: { tx_hash: string; tx_cbor: string | null }): Transaction {
  if (input.tx_cbor === null) return refuse("datum-unavailable");
  let tx: Transaction;
  try {
    tx = transactionOf(input.tx_cbor);
  } catch (error) {
    if (error instanceof Malformed) return refuse("datum-unavailable");
    throw error;
  }
  return tx.id === input.tx_hash ? tx : refuse("datum-unavailable");
}

function datumOf(tx: Transaction, output: Output) {
  const datum = datumCbor(tx, output);
  if (!("cbor" in datum)) return { kind: datum.kind, data: null };
  try {
    return { kind: datum.kind, data: datumData(datum.cbor) };
  } catch (error) {
    if (error instanceof Malformed) return { kind: datum.kind, data: null };
    throw error;
  }
}

// MAP-3: the checks of validate_registration_data, in its order.
function registrationVerdict(tx: Transaction, output: Output, genesis: Utxo) {
  const { kind, data } = datumOf(tx, output);
  if (kind === "none" || kind === "unpublished") return { datum: kind };
  const reg = data === null ? null : registrationOf(data);
  const invalid = (step: string) => ({ datum: kind, valid: false, refused_by: step });
  if (reg === null) return invalid("datum");
  if (reg.aura.length !== 64) return invalid("aura-key");
  if (reg.grandpa.length !== 64) return invalid("grandpa-key");
  if (reg.sidechain_key.length !== 66) return invalid("sidechain-key");
  const message = registrationMessage(genesis, reg.sidechain_key, reg.utxo);
  const coldSigned = reg.cold_signature.length === 128 &&
    strictEd25519({ vkey: reg.cold_vkey, message, signature: reg.cold_signature }).valid;
  if (!coldSigned) return invalid("cold-signature");
  if (!secp256k1Verdict({ public_key: reg.sidechain_key, message, signature: reg.sidechain_signature }).valid) {
    return invalid("sidechain-signature");
  }
  if (!tx.inputs.includes(`${reg.utxo.tx_hash}#${reg.utxo.index}`)) return invalid("registration-utxo");
  return { datum: kind, valid: true, pool_id: hash(reg.cold_vkey, 28), cross_chain: reg.sidechain_key, aura: reg.aura, grandpa: reg.grandpa };
}

function permissionedVerdict(tx: Transaction, output: Output) {
  const { kind, data } = datumOf(tx, output);
  if (kind === "none" || kind === "unpublished") return { datum: kind };
  return { datum: kind, keys: (data === null ? null : permissionedKeysOf(data)) ?? [] };
}

function registration(input: any) {
  const tx = creatingTransaction(input);
  const output = tx.outputs[input.output_index];
  if (output === undefined) throw new Error(`the transaction has no output ${input.output_index}`);
  if (input.op === "registration") {
    if (output.address !== bech32Bytes(input.committee_candidate_address)) return { candidate: false };
    return registrationVerdict(tx, output, input.genesis_utxo);
  }
  if (input.op === "permissioned") {
    if (!output.policies.includes(input.permissioned_candidates_policy_id)) return { holds_token: false };
    return permissionedVerdict(tx, output);
  }
  throw new Error(`unknown registration op ${input.op}`);
}

type FixtureInput = {
  config: Deployment & Parameters & EpochClock & {
    rate: string;
    period_cap: string;
    min_share: string;
    first_period: number;
    carry_start: number;
    period: number;
    network_id: number;
  };
  node: { genesis_hash: string; finalized_number: number; parent_of_first: string };
  records: { path: string; blake2b: string }[];
  cardano: {
    tip_height: number;
    blocks: { height: number; hash: string; slot: number; time: number }[];
    transactions: { block_height: number; tx_hash: string; tx_cbor: string }[];
    stake: { pool_id: string; epoch: number; entries: Held[] }[];
    certified: { epoch: number; pools: { pool_id: string; stake: string }[] }[];
    delegations: DelegationTx[];
  };
};

const CARDANO_STABILITY_BLOCKS = 2160;
const fixtureResults = new Map<string, unknown>();

// DIF-1 to DIF-3: the statement of one period, built from record files and
// the transactions of a Cardano snapshot.
function periodFixture(input: FixtureInput, dir: string) {
  const lines = input.records.flatMap((file) => {
    const content = readFileSync(join(dir, file.path));
    if (blake2b(content, 32).toString("hex") !== file.blake2b) throw new Error(`${file.path} is not the file the vector names`);
    const fileLines = content.toString("utf8").split("\n");
    if (fileLines.pop() !== "") refuse("not-canonical");
    return fileLines;
  });
  const key = `${dir}\u0000${JSON.stringify(input)}`;
  if (!fixtureResults.has(key)) fixtureResults.set(key, buildFixture(input, lines));
  return fixtureResults.get(key);
}

function buildFixture(input: FixtureInput, lines: string[]) {
  const { config: c, node } = input;
  const { periodBlocks } = parameters(c);
  const bounds = periodBounds(c, c.period);
  if (c.period !== c.first_period || c.period !== c.carry_start) throw new Error("the fixture is the first period of its deployment and of its carry");
  type Recorded = { r: RecordFields; set: AuthoritySet; mainChain: MainChain };
  const recorded = new Map<number, Recorded>();
  let before: RecordFields | undefined;
  let set: AuthoritySet | undefined;
  let mainChain: MainChain | undefined;
  for (const line of lines) {
    const step = nextRecord(line, before, set);
    set = step.set;
    mainChain = step.r.main_chain ?? mainChain;
    recorded.set(step.r.number, { r: step.r, set, mainChain: mainChain as MainChain });
    before = step.r;
  }
  if (node.genesis_hash !== c.genesis_hash) refuse("genesis-mismatch");
  if (node.finalized_number < bounds.hold_block) refuse("hold-not-reached");
  const held = recorded.get(bounds.hold_block) ?? refuse("not-finalized");
  for (let n = bounds.first_block; n <= bounds.last_block; n += 1) if (!recorded.has(n)) refuse("block-gap");
  const first = recorded.get(bounds.first_block) as Recorded;
  const last = recorded.get(bounds.last_block) as Recorded;
  if (first.r.parent_hash !== node.parent_of_first) refuse("broken-chain");

  const snapshotMs = BigInt(last.r.slot) * 6000n;
  const inSnapshot = input.cardano.blocks.filter((block) => BigInt(block.time) * 1000n <= snapshotMs);
  if (inSnapshot.length === 0) refuse("state-unavailable");
  const snapshot = inSnapshot.reduce((a, b) => (b.height > a.height ? b : a));
  if (input.cardano.tip_height - snapshot.height < CARDANO_STABILITY_BLOCKS) refuse("cardano-not-stable");
  const config = last.mainChain;
  const candidateAddress = bech32Bytes(config.committee_candidate_address);
  const registrations: { pool_id: string; cross_chain: string; aura: string; grandpa: string }[] = [];
  const permissioned = new Set<string>();
  for (const entry of input.cardano.transactions.filter((t) => t.block_height <= snapshot.height)) {
    const tx = creatingTransaction(entry);
    for (const output of tx.outputs) {
      if (output.address === candidateAddress) {
        const verdict = registrationVerdict(tx, output, config.genesis_utxo);
        if ("valid" in verdict && verdict.valid) registrations.push(verdict as (typeof registrations)[number]);
      }
      if (output.policies.includes(config.permissioned_candidates_policy_id)) {
        const verdict = permissionedVerdict(tx, output);
        for (const k of "keys" in verdict ? verdict.keys : []) permissioned.add(k);
      }
    }
  }
  const poolOf = (seat: Seat) => {
    if (permissioned.has(seat.cross_chain)) return null;
    const pools = new Set(
      registrations
        .filter((g) => g.cross_chain === seat.cross_chain && g.aura === seat.aura && g.grandpa === seat.grandpa)
        .map((g) => g.pool_id),
    );
    return pools.size === 1 ? [...pools][0] : null;
  };

  // DLG-4: each pool's blocks, by the Cardano epoch of their slots.
  const blocksOf = new Map<string, Map<number, number>>();
  let unpaid = 0;
  for (let n = bounds.first_block; n <= bounds.last_block; n += 1) {
    const { r, set: inForce } = recorded.get(n) as Recorded;
    if (!seal({ header: r, author: r.author }).valid) refuse("bad-seal");
    const i = Number(BigInt(r.slot) % BigInt(inForce.authorities.length));
    const sits = inForce.committee.length === inForce.authorities.length && inForce.committee[i].aura === inForce.authorities[i];
    const pool = sits ? poolOf(inForce.committee[i]) : null;
    if (pool === null) {
      unpaid += 1;
      continue;
    }
    const epoch = epochOfSlot(BigInt(r.slot), c);
    const byEpoch = blocksOf.get(pool) ?? new Map<number, number>();
    byEpoch.set(epoch, (byEpoch.get(epoch) ?? 0) + 1);
    blocksOf.set(pool, byEpoch);
  }

  const pools = [...blocksOf]
    .sort(([a], [b]) => (a < b ? -1 : 1))
    .map(([pool_id, byEpoch]) => ({ pool_id, epochs: [...byEpoch].sort(([a], [b]) => a - b), blocks: [...byEpoch.values()].reduce((a, b) => a + b, 0) }));
  const paid = payable(pools.map((p) => p.blocks), c.rate, c.period_cap, periodBlocks);

  // DLG-2 and DLG-3: each pool's stake in each epoch, against the certified totals.
  const stakeEpochs = pools.map((p): StakeEpoch[] =>
    p.epochs.map(([epoch, blocks]) => {
      const source = input.cardano.stake.find((x) => x.pool_id === p.pool_id && x.epoch === epoch) ?? refuse("stake-unavailable");
      const distribution = input.cardano.certified.find((x) => x.epoch === epoch) ?? refuse("stake-unavailable");
      return { epoch, blocks, stake: source.entries, certified: distribution.pools.find((x) => x.pool_id === p.pool_id)?.stake ?? "0" };
    }));
  // TRM-8: no declaration lands two periods before the first, so every pool has the default terms.
  const splits = pools.map((_, i) => splitPool(paid[i], DEFAULT_TERMS, stakeEpochs[i]));

  // DLG-8, DLG-9 and INT-2. The carry in is empty: this is carry_start.
  const fresh = new Map<string, bigint>();
  const paying = new Map<string, string[]>();
  splits.forEach((s, i) => {
    for (const share of s.shares) {
      fresh.set(share.credential, (fresh.get(share.credential) ?? 0n) + BigInt(share.amount));
      paying.set(share.credential, [...(paying.get(share.credential) ?? []), pools[i].pool_id]);
    }
  });
  const interim = c.registry_policy === ZERO_28;
  const addresses = new Map([...fresh.keys()].map((holder) => [holder, interim
    ? interimAddress({
      credential: holder, network_id: c.network_id, snapshot_time_ms: snapshotMs.toString(),
      paying_pools: paying.get(holder) as string[], transactions: input.cardano.delegations,
    }).address
    : null]));
  const chosen = delegatorLeaves({
    max_leaves: MAX_LEAVES,
    pool_leaves: pools.length,
    period_cap: natural(c.period_cap, MAX_AMOUNT),
    pools_total: paid.reduce((sum, amount) => sum + amount, 0n),
    min_share: natural(c.min_share, MAX_AMOUNT),
    fresh,
    carry_in: new Map(),
    addressed: interim ? new Set([...addresses].filter(([, address]) => address !== null).map(([holder]) => holder)) : null,
  });

  const delegatorPart: DelegatorLeaf[] = chosen.leaves.map((leaf, j) => ({ kind: 2, index: pools.length + j, credential: leaf.credential, amount: leaf.amount }));
  const leaves: Leaf[] = [
    ...pools.map((p, index): PoolLeaf => ({ kind: 1, index, pool_id: p.pool_id, blocks: p.blocks, amount: splits[index].pool_leaf })),
    ...delegatorPart,
  ];
  const total = leaves.reduce((sum, leaf) => sum + BigInt(leaf.amount), 0n).toString();
  const root = rootOf(leaves.map(leafHash));
  const { digest } = rootDigest({ ...c, period: c.period, prev_digest: ZERO_32, root, total, leaf_count: leaves.length });
  const statementValue = {
    version: STATEMENT_VERSION,
    genesis_hash: c.genesis_hash,
    registry_policy: c.registry_policy,
    registry_name: c.registry_name,
    period_eras: c.period_eras,
    hold_blocks: c.hold_blocks,
    period: c.period,
    prev_digest: ZERO_32,
    rate: c.rate,
    period_cap: c.period_cap,
    min_share: c.min_share,
    leaves,
    leaf_count: leaves.length,
    root,
    total,
    digest,
    carry: chosen.carry,
    evidence: {
      first_block: bounds.first_block,
      last_block: bounds.last_block,
      last_block_hash: last.r.hash,
      finalized_head: { number: bounds.hold_block, hash: held.r.hash },
      snapshot_time_ms: snapshotMs.toString(),
      cardano_snapshot: { slot: snapshot.slot, block_hash: snapshot.hash },
      blocks_paid: periodBlocks - unpaid,
      blocks_unpaid: unpaid,
      pools: pools.map((p, i) => ({
        pool_id: p.pool_id, amount: paid[i].toString(), mode: DEFAULT_TERMS.mode, value: DEFAULT_TERMS.value.toString(),
        fee: splits[i].fee, delegated: splits[i].delegated,
      })),
      stake: pools.flatMap((p, i) => stakeEpochs[i].map((e) => ({ pool_id: p.pool_id, epoch: e.epoch, blocks: e.blocks, active_stake: e.certified }))),
      carry_in: "0",
      payouts: interim ? delegatorPart.map((leaf) => ({ index: leaf.index, address: addresses.get(leaf.credential) as string })) : [],
    },
    signatures: [],
  };
  return { text: `${canonical(statementValue, STATEMENT_SHAPE, "")}\n` };
}

const REQUIRED_TREE_SIZES = [1, 2, 3, 5, 8];
const REQUIRED_REFUSALS = [
  "wrong-period",
  "bad-signature",
  "unsorted-leaves",
  "proof-mismatch",
  "proof-length",
  "duplicate-pool",
  "reserved-kind",
  "parameter-mismatch",
  "blocks-range",
  "not-canonical",
  "evidence-mismatch",
  "record-hash-mismatch",
  "record-chain-broken",
  "block-gap",
  "broken-chain",
  "not-finalized",
  "header-hash-mismatch",
  "bad-record",
  "author-not-in-authority-set",
  "duplicate-credential",
  "below-min-share",
  "total-over-cap",
  "carry-mismatch",
  "no-withdrawal",
];
const REQUIRED_PERIOD_ERAS = [1, 5];
const REQUIRED_ED25519_STEPS = ["s-range", "key-encoding", "key-order", "r-encoding", "r-order", "equation"];
const REQUIRED_SECP256K1_STEPS = ["key-length", "signature-length", "r-range", "s-range", "no-point", "other-key"];
const REQUIRED_SEAL_STEPS = ["not-marked", "s-range", "key-encoding", "equation"];
const REQUIRED_DATUM_KINDS = ["inline", "hash", "unpublished", "none"];
const REQUIRED_TERMS_STEPS = ["datum", "mode", "value-range", "period", "signature", "not-registered"];
const REQUIRED_DELEGATOR_REFUSALS = ["epoch-range", "stake-mismatch", "carry-mismatch", "no-encoding"];
const REQUIRED_DEPLOYMENT_REFUSALS = [
  "wrong-slot-ms", "wrong-chain-start", "claim-delay-short", "claim-window", "rotation-delay-short",
  "too-many-top-up-outputs", "top-up-output-small", "tranche-exceeded",
];

type Recompute = (input: any) => unknown;
const byOp = (what: string, ops: Record<string, Recompute>) => (input: { op: string }) => {
  const recompute = ops[input.op];
  if (!recompute) throw new Error(`unknown ${what} op ${input.op}`);
  return recompute(input);
};

const TERMS: Record<string, Recompute> = {
  fee,
  fees,
  address: termsAddress,
  message: (input) => ({ message: termsMessage(input.genesis_hash, input) }),
  declaration,
  "in-force": inForce,
  resolve,
};

const DELEGATORS: Record<string, Recompute> = {
  epoch: (input) => ({ epoch: epochOfSlot(natural(input.slot, MAX_AMOUNT), input) }),
  split,
  select,
  "carry-digest": (input) => ({ digest: carryDigest(input.carry) }),
  "interim-address": interimAddress,
};

const NEGATIVE: Record<string, (input: any) => unknown> = {
  statement,
  claim,
  "statement-file": statementFile,
  records: recordChain,
};

const RECOMPUTE: Record<string, (input: any, dir: string) => unknown> = {
  "leaf.json": (leaf: Leaf) => ({ encoding: leafEncoding(leaf), hash: leafHash(leaf) }),
  "node.json": (input) =>
    "left" in input ? { hash: nodeHash(input.left, input.right) } : { hash: EMPTY },
  "tree.json": tree,
  "bitmap.json": (input) => ({ bitmap: bitmapOf(input.leaf_count, input.claimed) }),
  "digest.json": rootDigest,
  "rotation.json": rotationDigest,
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
  "ed25519.json": strictEd25519,
  "record.json": record,
  "secp256k1.json": secp256k1Verdict,
  "seal.json": seal,
  "registration.json": registration,
  "period-fixture.json": periodFixture,
  "terms.json": byOp("terms", TERMS),
  "delegators.json": byOp("delegator", DELEGATORS),
  "negative.json": (input) => {
    const recompute = NEGATIVE[input.type];
    if (!recompute) throw new Error(`unknown negative vector type ${input.type}`);
    return recompute(input);
  },
};

export const VECTOR_FILES = Object.keys(RECOMPUTE);
const DEFAULT_DIR = join(import.meta.dirname, "vectors");

export function checkFile(name: string, vectors: unknown, dir = DEFAULT_DIR): string[] {
  const recompute = RECOMPUTE[name];
  if (!recompute) return [`${name}: not a vector file this checker knows`];
  if (!Array.isArray(vectors) || vectors.length === 0) return [`${name}: holds no vectors`];

  const failures: string[] = [];
  const names = new Set<string>();
  for (const vector of vectors) {
    if (names.has(vector.name)) failures.push(`${name}: duplicate vector name ${vector.name}`);
    names.add(vector.name);
    let actual: unknown;
    try {
      actual = recompute(vector.input, dir);
    } catch (error) {
      actual = error instanceof Refusal ? { refused: error.message } : { threw: String(error) };
    }
    if (!isDeepStrictEqual(actual, vector.expected)) {
      failures.push(
        `${name}: ${vector.name}: recorded ${JSON.stringify(vector.expected)} but recomputed ${JSON.stringify(actual)}`,
      );
    }
  }

  const need = (present: Set<unknown>, required: unknown[], what: string) => {
    for (const item of required) {
      if (!present.has(item)) failures.push(`${name}: no ${what} ${item}`);
    }
  };
  if (name === "tree.json") {
    const sizes = new Set(vectors.map((vector) => vector.input.leaves?.length));
    for (const size of REQUIRED_TREE_SIZES) {
      if (!sizes.has(size)) failures.push(`${name}: no tree of ${size} leaves`);
    }
  }
  if (["period.json", "digest.json", "statement.json"].includes(name)) {
    const eras = new Set(vectors.map((vector) => (vector.input.context ?? vector.input).period_eras));
    need(eras, REQUIRED_PERIOD_ERAS, "vector with period_eras");
  }
  if (name === "leaf.json") {
    need(new Set(vectors.map((vector) => vector.expected?.refused)), ["no-encoding"], "leaf refused as");
  }
  if (name === "ed25519.json") {
    need(new Set(vectors.map((vector) => vector.expected?.refused_by)), REQUIRED_ED25519_STEPS, "signature refused by");
  }
  if (name === "statement.json") {
    need(new Set(vectors.map((vector) => vector.expected?.posts)), ["pot", "empty"], "statement that posts as");
    if (!vectors.some((vector) => vector.expected?.posts === "empty" && vector.input.statement?.leaf_count > 0)) {
      failures.push(`${name}: no statement whose amounts all round to zero`);
    }
  }
  if (name === "secp256k1.json") {
    need(new Set(vectors.map((vector) => vector.expected?.refused_by)), REQUIRED_SECP256K1_STEPS, "signature refused by");
  }
  if (name === "seal.json") {
    need(new Set(vectors.map((vector) => vector.expected?.refused_by ?? vector.expected?.refused)), [...REQUIRED_SEAL_STEPS, "bad-seal"], "seal refused by");
  }
  if (name === "registration.json") {
    need(new Set(vectors.map((vector) => vector.expected?.datum)), REQUIRED_DATUM_KINDS, "registration whose datum is");
    need(new Set(vectors.map((vector) => vector.expected?.refused)), ["datum-unavailable"], "registration refused as");
  }
  if (name === "value.json") {
    for (const vector of vectors) {
      if (vector.input?.rule === "treasury" && vector.input.pot_lovelace === "0") {
        failures.push(`${name}: ${vector.name}: POST-9: a post without a pot spends no treasury input`);
      }
    }
  }
  if (name === "deployment.json") {
    need(new Set(vectors.map((vector) => vector.expected?.refused)), REQUIRED_DEPLOYMENT_REFUSALS, "deployment refused as");
  }
  if (name === "terms.json") {
    need(new Set(vectors.map((vector) => vector.expected?.refused_by)), REQUIRED_TERMS_STEPS, "declaration refused by");
  }
  if (name === "delegators.json") {
    need(new Set(vectors.map((vector) => vector.expected?.refused)), REQUIRED_DELEGATOR_REFUSALS, "delegator vector refused as");
  }
  if (name === "negative.json") {
    need(new Set(vectors.map((vector) => vector.expected?.refused)), REQUIRED_REFUSALS, "vector refused as");
    for (const vector of vectors) {
      if (typeof vector.expected?.refused !== "string") {
        failures.push(`${name}: ${vector.name}: a negative vector must record a refusal`);
      }
    }
  }
  return failures;
}

export function checkVectors(dir: string): string[] {
  return VECTOR_FILES.flatMap((name) => {
    let text: string;
    try {
      text = readFileSync(join(dir, name), "utf8");
    } catch (error) {
      return [`${name}: cannot be read: ${(error as Error).message}`];
    }
    return checkFile(name, JSON.parse(text), dir);
  });
}

if (import.meta.main) {
  const dir = process.argv[2] ?? join(import.meta.dirname, "vectors");
  const failures = checkVectors(dir);
  for (const failure of failures) console.error(failure);
  if (failures.length > 0) {
    console.error(`${failures.length} mismatch(es) in ${dir}`);
    process.exit(1);
  }
  for (const name of VECTOR_FILES) {
    console.log(`${name}: ${JSON.parse(readFileSync(join(dir, name), "utf8")).length} vectors recomputed`);
  }
}
