// Writes the reward-claim vectors. Every key here is derived from a public
// label and exists only to make the vectors reproducible.

import { createPrivateKey, createPublicKey, sign, type KeyObject } from "node:crypto";
import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { blake2b } from "./blake2b.ts";

type Leaf = { kind: number; index: number; pool_id: string; blocks: number; amount: string };
type Vector = { name: string; input: unknown; expected: unknown };

const label = (text: string, length: number) => blake2b(Buffer.from(`materios reward vectors: ${text}`), length);

function testKey(name: string): { key: KeyObject; vkey: string } {
  const key = createPrivateKey({
    key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), label(name, 32)]),
    format: "der",
    type: "pkcs8",
  });
  const vkey = createPublicKey(key).export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
  return { key, vkey };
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

type Deployment = { genesis_hash: string; registry_policy: string; registry_name: string };

const deployment = (d: Deployment) =>
  Buffer.concat([hex(d.genesis_hash), hex(d.registry_policy), Buffer.from([d.registry_name.length / 2]), hex(d.registry_name)]);

type RootFields = Deployment & { period: number; prev_digest: string; root: string; total: string; leaf_count: number };

const rootPreimage = (s: RootFields) =>
  Buffer.concat([
    Buffer.from("MATERIOS-REWARD-ROOT-v1"),
    deployment(s),
    be32(s.period),
    hex(s.prev_digest),
    hex(s.root),
    be64(BigInt(s.total)),
    be32(s.leaf_count),
  ]);

type Rotation = Deployment & { rotation_nonce: number; threshold: number; signers: string[] };

const rotationPreimage = (r: Rotation) =>
  Buffer.concat([
    Buffer.from("MATERIOS-REWARD-ROTATE-v1"),
    deployment(r),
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
  };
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
  const base: Deployment = {
    genesis_hash: label("genesis", 32).toString("hex"),
    registry_policy: label("registry policy", 28).toString("hex"),
    registry_name: Buffer.from("reward-registry").toString("hex"),
  };
  const context = {
    ...base,
    next_period: 7,
    last_digest: label("digest of period 6", 32).toString("hex"),
    signers: signers.map((signer) => signer.vkey),
    threshold: 3,
    rate: RATE.toString(),
    period_cap: CAP.toString(),
  };
  type Context = typeof context;

  const blocksOf = (i: number) => 1200 * (i + 1) + 37 * i;
  const poolsOf = (count: number) => cold.slice(0, count).map((pool, i) => ({ pool_id: pool.pool_id, blocks: blocksOf(i) }));
  const honest = (count: number) => leavesFor(poolsOf(count), RATE, CAP).leaves;

  const body = (period: number, leaves: Leaf[]) => ({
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
  const seal = (signedUnder: Context, b: Body, by: number[] = [0, 1, 2]) => ({
    ...b,
    signatures: by.map((i) => ({
      vkey: signers[i].vkey,
      signature: sign(null, digestOf(signedUnder, b), signers[i].key).toString("hex"),
    })),
  });
  const anchorOf = (ctx: Context, b: Body) => {
    const digest = digestOf(ctx, b).toString("hex");
    return {
      digest,
      anchor: { p: "materios-reward", v: 1, chain: ctx.genesis_hash, period: b.period, prev: ctx.last_digest, root: b.root, total: b.total, leaves: b.leaf_count, digest },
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

  const rootCases: [string, RootFields][] = [
    ["period 7 with five leaves", { ...base, period: 7, prev_digest: context.last_digest, root: fiveBody.root, total: fiveBody.total, leaf_count: 5 }],
    ["the first period has an all-zero previous digest", { ...base, period: 0, prev_digest: "00".repeat(32), root: merkle(honest(1)).root, total: body(0, honest(1)).total, leaf_count: 1 }],
    ["an empty period", { ...base, period: 8, prev_digest: digestOf(context, fiveBody).toString("hex"), root: EMPTY.toString("hex"), total: "0", leaf_count: 0 }],
    ["an empty registry asset name", { ...base, registry_name: "", period: 7, prev_digest: context.last_digest, root: fiveBody.root, total: fiveBody.total, leaf_count: 5 }],
    ["a 32-byte registry asset name", { ...base, registry_name: label("long name", 32).toString("hex"), period: 7, prev_digest: context.last_digest, root: fiveBody.root, total: fiveBody.total, leaf_count: 5 }],
    ["the largest period and total", { ...base, period: 59651, prev_digest: context.last_digest, root: fiveBody.root, total: ((1n << 63n) - 1n).toString(), leaf_count: 1024 }],
  ];
  const digest: Vector[] = rootCases.map(([name, input]) => ({
    name,
    input,
    expected: { preimage: rootPreimage(input).toString("hex"), digest: blake2b(rootPreimage(input), 32).toString("hex") },
  }));

  const rotate = (threshold: number, keys: string[], rotation_nonce = 0): Rotation => ({ ...base, rotation_nonce, threshold, signers: keys });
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

  const amountCase = (name: string, rate: bigint, cap: bigint, pools: { pool_id: string; blocks: number }[]): Vector => ({
    name,
    input: { rate: rate.toString(), period_cap: cap.toString(), pools },
    expected: leavesFor(pools, rate, cap),
  });
  const three = poolsOf(3);
  const rawThree = three.reduce((sum, pool) => sum + BigInt(pool.blocks) * RATE, 0n);
  const amounts: Vector[] = [
    amountCase("rate times blocks, under the cap", RATE, CAP, three),
    amountCase("pools given out of order are sorted by pool id", RATE, CAP, [three[2], three[0], three[1]]),
    amountCase("a total equal to the cap is not scaled", RATE, rawThree, three),
    amountCase("one unit over the cap scales every leaf down, rounding down", RATE, rawThree - 1n, three),
    amountCase("cap reached: the residue stays in the treasury", RATE, 10_000_000_007n, poolsOf(5)),
    amountCase("a pool with zero blocks is omitted", RATE, CAP, [three[0], { pool_id: three[1].pool_id, blocks: 0 }, three[2]]),
    amountCase("no pool authored a block", RATE, CAP, [{ pool_id: three[0].pool_id, blocks: 0 }]),
    amountCase("a leaf scaled down to zero is kept", 1n, 1n, [{ pool_id: cold[0].pool_id, blocks: 1 }, { pool_id: cold[1].pool_id, blocks: 71999 }]),
    amountCase("one pool authors a whole period", RATE, CAP, [{ pool_id: cold[0].pool_id, blocks: 72000 }]),
    { name: "a pool listed twice", input: { rate: RATE.toString(), period_cap: CAP.toString(), pools: [three[0], three[0]] }, expected: { refused: "duplicate-pool" } },
  ];

  const bounds = (p: number) => ({
    first_block: 72000 * p + 1,
    last_block: 72000 * (p + 1),
    first_era: 5 * p,
    last_era: 5 * p + 4,
    earliest_finalized_head: 72000 * (p + 1) + 14400,
  });
  const located = (block: number) => ({ era: Math.floor((block - 1) / 14400), period: Math.floor((block - 1) / 72000) });
  const period: Vector[] = [
    ...[0, 1, 7, 59651].map((p) => ({ name: `bounds of period ${p}`, input: { op: "bounds", period: p }, expected: bounds(p) })),
    { name: "period 59652 ends past the last u32 block", input: { op: "bounds", period: 59652 }, expected: { refused: "period-range" } },
    { name: "the genesis block is in no period", input: { op: "locate", block: 0 }, expected: { refused: "no-period" } },
    ...[1, 14400, 14401, 72000, 72001, 576000, 576001, 4294967295].map((block) => ({
      name: `block ${block}`,
      input: { op: "locate", block },
      expected: located(block),
    })),
    ...(
      [
        [0, 86399, false], [0, 86400, true], [7, 590399, false], [7, 590400, true], [7, 576000, false],
      ] as [number, number, boolean][]
    ).map(([p, finalized_head, buildable]) => ({
      name: `period ${p} with finalized head ${finalized_head}`,
      input: { op: "buildable", period: p, finalized_head },
      expected: { buildable },
    })),
  ];

  const potScript = label("pot script hash", 28).toString("hex");
  const paymentKey = label("beneficiary payment key", 28).toString("hex");
  const stakeHash = label("beneficiary stake credential", 28).toString("hex");
  const authorization = (beneficiary: Beneficiary, index = 2, claimPeriod = 7): ClaimAuthorization => ({
    pot_script_hash: potScript,
    registry_policy: base.registry_policy,
    registry_name: base.registry_name,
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
  const statementCase = (name: string, ctx: Context, b: Body, by?: number[]): Vector => ({
    name,
    input: { context: ctx, statement: seal(ctx, b, by) },
    expected: anchorOf(ctx, b),
  });
  const statement: Vector[] = [
    statementCase("period 7, five pools, three of five signers", context, fiveBody),
    statementCase("the same statement signed by all five", context, fiveBody, [0, 1, 2, 3, 4]),
    statementCase("the first period, one pool", firstContext, body(0, honest(1))),
    statementCase("an empty period", afterFive, body(8, [])),
    statementCase("a period scaled down to the cap", tightContext, tightBody),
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
  const reindexed = (leaves: Leaf[]) => leaves.map((l, index) => ({ ...l, index }));
  const swapped = reindexed([five[1], five[0], ...five.slice(2)]);
  const duplicated = reindexed([five[0], five[0], ...five.slice(1)]);
  const reserved = five.map((l) => (l.index === 2 ? { ...l, kind: 2 } : l));
  const zeroBlocks = five.map((l) => (l.index === 1 ? { ...l, blocks: 0, amount: "0" } : l));
  const overpaid = five.map((l) => (l.index === 0 ? { ...l, amount: (BigInt(l.amount) + 1n).toString() } : l));
  const otherGenesis: Context = { ...context, genesis_hash: label("another genesis", 32).toString("hex") };
  const otherRegistry: Context = { ...context, registry_policy: label("another registry policy", 28).toString("hex") };
  const sealedFive = seal(context, fiveBody);
  const scaledToZero = leavesFor([{ pool_id: cold[0].pool_id, blocks: 1 }, { pool_id: cold[1].pool_id, blocks: 71999 }], 1n, 1n).leaves;
  const fivePot = pot(five, []);

  const negative: Vector[] = [
    refusedStatement("wrong period: a statement for period 8 when period 7 is due", "wrong-period", { context, statement: seal(context, body(8, five)) }),
    refusedStatement("wrong period: period 7 replayed after it was posted", "wrong-period", { context: afterFive, statement: sealedFive }),
    refusedStatement("wrong genesis: signatures made for another chain", "bad-signature", { context, statement: seal(otherGenesis, fiveBody) }),
    refusedStatement("signatures made for another registry", "bad-signature", { context, statement: seal(otherRegistry, fiveBody) }),
    refusedStatement("signatures made over another previous digest", "bad-signature", { context, statement: seal({ ...context, last_digest: "00".repeat(32) }, fiveBody) }),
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
    refusedClaim("a leaf worth nothing", "zero-amount", pot(scaledToZero, []), claimOf(scaledToZero, 0)),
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
    "claim.json": claim,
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
