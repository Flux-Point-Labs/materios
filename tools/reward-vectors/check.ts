// Recomputes every reward-claim vector from its inputs and reports each
// difference from the recorded expectation. It shares nothing with the
// generator except the BLAKE2b primitive: the encoders here assemble hex
// strings and the tree is evaluated top-down, where the generator
// concatenates buffers and builds the tree level by level.

import { createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { blake2b } from "./blake2b.ts";

const ERA_LENGTH = 14400;
const PERIOD_BLOCKS = 5 * ERA_LENGTH;
const HOLD_BLOCKS = ERA_LENGTH;
const MAX_BLOCK = 2 ** 32 - 1;
const MAX_LEAVES = 1024;
const MAX_SIGNERS = 16;
const MAX_AMOUNT = (1n << 63n) - 1n;
const ZERO_28 = "00".repeat(28);

class Refusal extends Error {}
const refuse = (code: string): never => {
  throw new Refusal(code);
};

const ascii = (text: string) => Buffer.from(text, "ascii").toString("hex");
const hash = (hex: string, length: number) => blake2b(Buffer.from(hex, "hex"), length).toString("hex");

function bytes(value: unknown, length: number): string {
  if (typeof value !== "string" || !/^([0-9a-f]{2})*$/.test(value) || value.length !== length * 2) {
    throw new Error(`expected ${length} bytes of lowercase hex, got ${JSON.stringify(value)}`);
  }
  return value;
}

function natural(value: unknown, max: bigint): bigint {
  const ok =
    typeof value === "number" ? Number.isSafeInteger(value) && value >= 0
    : typeof value === "string" && /^(0|[1-9][0-9]*)$/.test(value);
  if (!ok) throw new Error(`expected a natural number, got ${JSON.stringify(value)}`);
  const parsed = BigInt(value as number | string);
  if (parsed > max) throw new Error(`${parsed} exceeds ${max}`);
  return parsed;
}

const be = (value: bigint, width: number) => value.toString(16).padStart(width * 2, "0");
const u8 = (value: unknown) => be(natural(value, 0xffn), 1);
const u32 = (value: unknown) => be(natural(value, 0xffffffffn), 4);
const u64 = (value: unknown) => be(natural(value, MAX_AMOUNT), 8);

type Leaf = { kind: number; index: number; pool_id: string; blocks: number; amount: string };

function leafEncoding(leaf: Leaf): string {
  if (leaf.kind === 2) refuse("reserved-kind");
  if (leaf.kind !== 1) refuse("unknown-kind");
  return "01" + u32(leaf.index) + bytes(leaf.pool_id, 28) + u32(leaf.blocks) + u64(leaf.amount);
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

function deploymentBytes(d: Deployment): string {
  if (typeof d.registry_name !== "string" || d.registry_name.length > 64) {
    throw new Error("registry asset name longer than 32 bytes");
  }
  const name = bytes(d.registry_name, d.registry_name.length / 2);
  return bytes(d.genesis_hash, 32) + bytes(d.registry_policy, 28) + u8(name.length / 2) + name;
}

type RootStatement = Deployment & {
  period: number;
  prev_digest: string;
  root: string;
  total: string;
  leaf_count: number;
};

function rootDigest(s: RootStatement) {
  const preimage =
    ascii("MATERIOS-REWARD-ROOT-v1") + deploymentBytes(s) + u32(s.period) + bytes(s.prev_digest, 32) +
    bytes(s.root, 32) + u64(s.total) + u32(s.leaf_count);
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

function ed25519Valid(vkey: string, message: string, signature: string): boolean {
  const key = createPublicKey({
    key: Buffer.from("302a300506032b6570032100" + bytes(vkey, 32), "hex"),
    format: "der",
    type: "spki",
  });
  return verify(null, Buffer.from(message, "hex"), key, Buffer.from(bytes(signature, 64), "hex"));
}

function payable(blocks: number[], rate: unknown, cap: unknown): bigint[] {
  const raw = blocks.map((count) => natural(count, BigInt(PERIOD_BLOCKS)) * natural(rate, MAX_AMOUNT));
  const rawTotal = raw.reduce((sum, amount) => sum + amount, 0n);
  const limit = natural(cap, MAX_AMOUNT);
  return rawTotal <= limit ? raw : raw.map((amount) => (amount * limit) / rawTotal);
}

function amounts(input: { rate: string; period_cap: string; pools: { pool_id: string; blocks: number }[] }) {
  const earning = input.pools
    .filter((pool) => natural(pool.blocks, BigInt(PERIOD_BLOCKS)) > 0n)
    .sort((a, b) => (bytes(a.pool_id, 28) < bytes(b.pool_id, 28) ? -1 : 1));
  earning.forEach((pool, i) => {
    if (i > 0 && pool.pool_id === earning[i - 1].pool_id) refuse("duplicate-pool");
  });
  const paid = payable(earning.map((pool) => pool.blocks), input.rate, input.period_cap);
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
  };
}

function period(input: { op: string; period?: number; block?: number; finalized_head?: number }) {
  if (input.op === "locate") {
    const block = Number(natural(input.block, BigInt(MAX_BLOCK)));
    if (block === 0) refuse("no-period");
    return { era: Math.floor((block - 1) / ERA_LENGTH), period: Math.floor((block - 1) / PERIOD_BLOCKS) };
  }
  const index = Number(natural(input.period, BigInt(MAX_BLOCK)));
  const last = PERIOD_BLOCKS * (index + 1);
  if (last > MAX_BLOCK) refuse("period-range");
  const earliest = last + HOLD_BLOCKS;
  if (input.op === "bounds") {
    return {
      first_block: PERIOD_BLOCKS * index + 1,
      last_block: last,
      first_era: 5 * index,
      last_era: 5 * index + 4,
      earliest_finalized_head: earliest,
    };
  }
  if (input.op === "buildable") {
    return { buildable: Number(natural(input.finalized_head, BigInt(MAX_BLOCK))) >= earliest };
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

type Statement = {
  period: number;
  leaves: Leaf[];
  leaf_count: number;
  root: string;
  total: string;
  signatures: { vkey: string; signature: string }[];
};

type Context = Deployment & {
  next_period: number;
  last_digest: string;
  signers: string[];
  threshold: number;
  rate: string;
  period_cap: string;
};

function statement(input: { context: Context; statement: Statement }) {
  const { context, statement: s } = input;
  signerSet(context.signers, context.threshold);
  if (s.period !== context.next_period) refuse("wrong-period");
  if (s.leaf_count !== s.leaves.length || s.leaf_count > MAX_LEAVES) refuse("leaf-count");

  const hashes = s.leaves.map((leaf, position) => {
    const leafHashed = leafHash(leaf);
    if (leaf.index !== position) refuse("bad-index");
    if (leaf.blocks === 0) refuse("zero-blocks");
    if (leaf.blocks > PERIOD_BLOCKS) refuse("blocks-range");
    if (position > 0 && leaf.pool_id === s.leaves[position - 1].pool_id) refuse("duplicate-pool");
    if (position > 0 && leaf.pool_id < s.leaves[position - 1].pool_id) refuse("unsorted-leaves");
    return leafHashed;
  });

  const paid = payable(s.leaves.map((leaf) => leaf.blocks), context.rate, context.period_cap);
  if (s.leaves.some((leaf, i) => BigInt(leaf.amount) !== paid[i])) refuse("amount-mismatch");
  if (natural(s.total, MAX_AMOUNT) !== paid.reduce((sum, amount) => sum + amount, 0n)) refuse("total-mismatch");
  if (bytes(s.root, 32) !== rootOf(hashes)) refuse("root-mismatch");

  const { digest } = rootDigest({
    ...context,
    period: s.period,
    prev_digest: context.last_digest,
    root: s.root,
    total: s.total,
    leaf_count: s.leaf_count,
  });
  s.signatures.forEach(({ vkey, signature }, i) => {
    if (i > 0 && vkey === s.signatures[i - 1].vkey) refuse("duplicate-signature");
    if (i > 0 && vkey < s.signatures[i - 1].vkey) refuse("unsorted-signatures");
    if (!context.signers.includes(vkey)) refuse("unknown-signer");
    if (!ed25519Valid(vkey, digest, signature)) refuse("bad-signature");
  });
  if (s.signatures.length < context.threshold) refuse("insufficient-signatures");

  return {
    digest,
    anchor: {
      p: "materios-reward",
      v: 1,
      chain: context.genesis_hash,
      period: s.period,
      prev: context.last_digest,
      root: s.root,
      total: s.total,
      leaves: s.leaf_count,
      digest,
    },
  };
}

function claim(input: {
  pot: { root: string; leaf_count: number; remaining: string; claimed: string };
  claim: Leaf & { proof: string[] };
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

  const after = Buffer.from(claimed, "hex");
  after[after.length - 1 - (c.index >> 3)] |= 1 << (c.index & 7);
  return { remaining_after: (remaining - amount).toString(), claimed_after: after.toString("hex") };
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
];

const RECOMPUTE: Record<string, (input: any) => unknown> = {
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
  "claim.json": claim,
  "negative.json": (input) => (input.type === "statement" ? statement(input) : claim(input)),
};

export const VECTOR_FILES = Object.keys(RECOMPUTE);

export function checkFile(name: string, vectors: unknown): string[] {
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
      actual = recompute(vector.input);
    } catch (error) {
      actual = error instanceof Refusal ? { refused: error.message } : { threw: String(error) };
    }
    if (!isDeepStrictEqual(actual, vector.expected)) {
      failures.push(
        `${name}: ${vector.name}: recorded ${JSON.stringify(vector.expected)} but recomputed ${JSON.stringify(actual)}`,
      );
    }
  }

  if (name === "tree.json") {
    const sizes = new Set(vectors.map((vector) => vector.input.leaves.length));
    for (const size of REQUIRED_TREE_SIZES) {
      if (!sizes.has(size)) failures.push(`${name}: no tree of ${size} leaves`);
    }
  }
  if (name === "negative.json") {
    const refusals = new Set(vectors.map((vector) => vector.expected.refused));
    for (const code of REQUIRED_REFUSALS) {
      if (!refusals.has(code)) failures.push(`${name}: no vector refused as ${code}`);
    }
    for (const vector of vectors) {
      if (typeof vector.expected.refused !== "string") {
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
    return checkFile(name, JSON.parse(text));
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
