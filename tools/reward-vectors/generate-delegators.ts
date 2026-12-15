// Pool terms and delegator shares as the generator decides them (sections
// 7.4, 7.5 and 18). Buffers and bigints throughout; the checker's twin works
// on hex text and reduced fractions.

import { blake2b } from "./blake2b.ts";
import { type PlutusData, cborTx, con } from "./generate-cardano.ts";
import { ed25519Verdicts, secpVerdict } from "./generate-crypto.ts";

export const MAX_AMOUNT = (1n << 63n) - 1n;
const MIN_MARGIN_BPS = 250n;
const MAX_MARGIN_BPS = 10000n;
const SLOT_MS = 6000n;

export type Terms = { mode: number; value: bigint };
export const DEFAULT_TERMS: Terms = { mode: 0, value: MIN_MARGIN_BPS };

const be = (value: bigint, width: number) => Buffer.from(value.toString(16).padStart(width * 2, "0"), "hex");
const sumOf = (values: bigint[]) => values.reduce((a, b) => a + b, 0n);
const byKey = <T>(entries: [string, T][]) => entries.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));

// TRM-1: the refusal of terms the rules do not allow, or null.
export function termsRefusal(mode: number, value: bigint): string | null {
  if (mode === 0) return value < MIN_MARGIN_BPS || value > MAX_MARGIN_BPS ? "value-range" : null;
  if (mode === 1) return value < 0n || value > MAX_AMOUNT ? "value-range" : null;
  return "mode";
}

export function feeOf(terms: Terms, amount: bigint): bigint {
  if (terms.mode === 0) return (amount * terms.value) / 10000n;
  const floor = (amount * MIN_MARGIN_BPS) / 10000n;
  const fee = terms.value > floor ? terms.value : floor;
  return fee < amount ? fee : amount;
}

const TERMS_TAG = Buffer.from("MATERIOS-REWARD-TERMS-v1");
const PAYOUT_TAG = Buffer.from("MATERIOS-REWARD-PAYOUT-v1");

// ENC-19 and ENC-22: the enterprise address of a native script no transaction can satisfy, one for each tag and chain.
function declarationAddress(domain: Buffer, genesisHash: Buffer, networkId: number) {
  const tag = blake2b(Buffer.concat([domain, genesisHash]), 28);
  const script = cborTx([1n, [[0n, tag], [2n, []]]]);
  const scriptHash = blake2b(Buffer.concat([Buffer.from([0x00]), script]), 28);
  return { tag, script, script_hash: scriptHash, address: Buffer.concat([Buffer.from([0x70 | networkId]), scriptHash]) };
}
export const termsAddress = (genesisHash: Buffer, networkId: number) => declarationAddress(TERMS_TAG, genesisHash, networkId);
export const payoutDeclarationAddress = (genesisHash: Buffer, networkId: number) => declarationAddress(PAYOUT_TAG, genesisHash, networkId);

export type Declared = { pool_id: string; mode: number; value: bigint; period: number; sequence: number };

// ENC-17.
export const termsMessage = (genesisHash: Buffer, d: Declared) =>
  Buffer.concat([TERMS_TAG, genesisHash, Buffer.from(d.pool_id, "hex"), Buffer.from([d.mode]), be(d.value, 8), be(BigInt(d.period), 4), be(BigInt(d.sequence), 4)]);

// ENC-18.
export const termsDatum = (d: Declared, crossChainKey: Buffer, signature: Buffer): PlutusData =>
  con(0, Buffer.from(d.pool_id, "hex"), BigInt(d.mode), d.value, BigInt(d.period), BigInt(d.sequence), crossChainKey, signature);

// TRM-4: the least period whose snapshot time is at or after `timeMs`.
export const landingPeriod = (timeMs: bigint, snapshotTimes: bigint[]) => snapshotTimes.findIndex((t) => timeMs <= t);

export type Position = number[];
const before = (a: Position, b: Position) => {
  for (let i = 0; i < Math.min(a.length, b.length); i += 1) if (a[i] !== b[i]) return a[i] < b[i];
  return false;
};

export type Registered = { cold_vkey: string; cross_chain_key: string; created: Position; spent: { position: Position; time_ms: bigint } | null };
export type Declaration = {
  datum: { kind: "inline" | "hash" | "none"; terms?: Declared; cross_chain_key?: string; signature?: string; data_ok?: boolean };
  position: Position;
  time_ms: bigint;
};

export type EpochConfig = { cardano_first_epoch: number; cardano_first_epoch_ms: bigint; cardano_epoch_ms: bigint };

// DLG-1 on a time in milliseconds: null where DLG-1 refuses with epoch-range.
export function epochAt(time: bigint, c: EpochConfig): number | null {
  if (time < c.cardano_first_epoch_ms) return null;
  const epoch = BigInt(c.cardano_first_epoch) + (time - c.cardano_first_epoch_ms) / c.cardano_epoch_ms;
  return epoch > 0xffffffffn ? null : Number(epoch);
}

// DLG-1.
export const epochOf = (slot: bigint, c: EpochConfig) => epochAt(slot * SLOT_MS, c);

const U32 = 0xffffffff;

// TRM-6, check by check, and the registrations that bind a valid declaration (TRM-8).
export function declarationVerdict(genesisHash: Buffer, snapshotTimes: bigint[], clock: EpochConfig, registrations: Registered[], d: Declaration) {
  const refused = (step: string) => ({ valid: false, refused_by: step });
  const { datum } = d;
  if (datum.kind !== "inline" || datum.data_ok === false || datum.terms === undefined) return refused("datum");
  const t = datum.terms;
  const fits = t.mode >= 0 && t.mode <= 0xff && t.value >= 0n && t.value <= MAX_AMOUNT && t.period >= 0 && t.period <= U32 && t.sequence >= 0 && t.sequence <= U32;
  if (!fits) return refused("datum");
  const rangeRefusal = termsRefusal(t.mode, t.value);
  if (rangeRefusal !== null) return refused(rangeRefusal);
  const landing = landingPeriod(d.time_ms, snapshotTimes);
  if (landing !== t.period) return refused("period");
  const key = Buffer.from(datum.cross_chain_key!, "hex");
  if (!secpVerdict(key, blake2b(termsMessage(genesisHash, t), 32), Buffer.from(datum.signature!, "hex")).valid) return refused("signature");
  const transaction = d.position.slice(0, 2);
  const bound = registrations.filter((r) =>
    r.cross_chain_key === datum.cross_chain_key &&
    blake2b(Buffer.from(r.cold_vkey, "hex"), 28).toString("hex") === t.pool_id &&
    before(r.created.slice(0, 2), transaction) &&
    (r.spent === null || !before(r.spent.position, transaction)));
  if (bound.length === 0) return refused("not-registered");
  const spends = bound.flatMap((r) => (r.spent === null ? [] : [r.spent.time_ms]));
  const ends = spends.length < bound.length ? null : spends.reduce((a, b) => (a > b ? a : b));
  const epoch = epochAt(d.time_ms, clock);
  if (epoch === null) throw new Error("the vectors hold no declaration before the first Cardano epoch");
  return {
    valid: true, pool_id: t.pool_id, landing, epoch, mode: t.mode, value: t.value.toString(), sequence: t.sequence,
    ends_ms: ends === null ? null : ends.toString(),
  };
}

export type Head = { last_block_previous: number; previous_snapshot_ms: bigint; last_block: number; finalized_number: number; finalized_slot: bigint; now_ms: bigint };

// BLD-17: the validity interval of a declaration for period q, or null when none can land in q.
export function declarationWindow(h: Head): { lo_ms: bigint; hi_ms: bigint } | null {
  if (h.finalized_number < h.last_block_previous || h.finalized_number > h.last_block) return null;
  const lo = h.previous_snapshot_ms + 1n;
  const hi = (h.finalized_slot + BigInt(h.last_block - h.finalized_number)) * SLOT_MS;
  return hi <= (lo > h.now_ms ? lo : h.now_ms) ? null : { lo_ms: lo, hi_ms: hi };
}

export type Landed = {
  pool_id: string; valid: boolean; landing: number; epoch: number; sequence: number; position: Position; mode: number; value: bigint; ends_ms: bigint | null;
};

// TRM-8: the index of the declaration in force for the period whose first block is in Cardano epoch `at.epoch` and whose snapshot time is `at.snapshot_ms`, or null for the default.
// The spends are read only after the selection: a declaration whose registrations are all spent gives the default and never hands the period to an older one.
export function termsInForce(poolId: string, at: { epoch: number; snapshot_ms: bigint }, declarations: Landed[]): number | null {
  let best: number | null = null;
  declarations.forEach((d, i) => {
    if (d.pool_id !== poolId || !d.valid || d.epoch + 3 > at.epoch) return;
    if (best === null) return void (best = i);
    const b = declarations[best];
    const wins = d.landing !== b.landing ? d.landing > b.landing : d.sequence !== b.sequence ? d.sequence > b.sequence : before(d.position, b.position);
    if (wins) best = i;
  });
  if (best === null) return null;
  const ends = declarations[best].ends_ms;
  return ends !== null && ends <= at.snapshot_ms ? null : best;
}

export type Stake = { credential: string; amount: bigint };
export type EpochStake = { epoch: number; blocks: number; stake: Stake[] };

// DLG-5 to DLG-7, by one common denominator: the product of the epochs' totals.
export function split(amount: bigint, terms: Terms, epochs: EpochStake[]) {
  const fee = feeOf(terms, amount);
  const rest = amount - fee;
  const blocks = BigInt(epochs.reduce((sum, e) => sum + e.blocks, 0));
  const staked = epochs.map((e) => ({ ...e, total: sumOf(e.stake.map((s) => s.amount)) })).filter((e) => e.total > 0n);
  const common = staked.reduce((product, e) => product * e.total, 1n);
  const weights = new Map<string, bigint>();
  for (const e of staked) {
    for (const s of e.stake) weights.set(s.credential, (weights.get(s.credential) ?? 0n) + BigInt(e.blocks) * s.amount * (common / e.total));
  }
  const shares = byKey([...weights].map(([credential, weight]): [string, bigint] => [credential, (rest * weight) / (blocks * common)]))
    .filter(([, share]) => share > 0n);
  const delegated = sumOf(shares.map(([, share]) => share));
  return { fee, delegated, pool_leaf: amount - delegated, shares };
}

export type Selection = {
  max_leaves: number;
  pool_leaves: number;
  period_cap: bigint;
  pools_total: bigint;
  min_share: bigint;
  fresh: Map<string, bigint>;
  carry_in: Map<string, bigint>;
  addressed: Set<string> | null;
};

// DLG-8 to DLG-10.
export function select(o: Selection) {
  const owed = new Map<string, bigint>();
  for (const [c, amount] of [...o.carry_in, ...o.fresh]) owed.set(c, (owed.get(c) ?? 0n) + amount);
  const freshOf = (c: string) => o.fresh.get(c) ?? 0n;
  const isCandidate = (c: string) => owed.get(c)! >= o.min_share && (o.addressed === null || o.addressed.has(c));
  const order = [...owed.keys()].filter(isCandidate).sort((a, b) => {
    const [x, y] = [owed.get(a)!, owed.get(b)!];
    return x !== y ? (x > y ? -1 : 1) : a < b ? -1 : 1;
  });
  const slotted = order.slice(0, Math.max(0, o.max_leaves - o.pool_leaves));
  const holds = new Set(slotted);
  let budget = o.period_cap - o.pools_total + sumOf([...o.fresh].filter(([c]) => !holds.has(c)).map(([, amount]) => amount));
  const leaves = new Map<string, bigint>();
  for (const c of slotted) {
    const carried = o.carry_in.get(c) ?? 0n;
    const released = carried < budget ? carried : budget;
    if (freshOf(c) + released >= o.min_share) {
      leaves.set(c, freshOf(c) + released);
      budget -= released;
    } else {
      budget += freshOf(c);
    }
  }
  const carry = byKey([...owed].map(([c, amount]): [string, bigint] => [c, amount - (leaves.get(c) ?? 0n)])).filter(([, amount]) => amount > 0n);
  return { leaves: byKey([...leaves]), carry };
}

// ENC-16.
export const carryDigest = (carry: [string, bigint][]) =>
  blake2b(
    Buffer.concat([Buffer.from("MATERIOS-REWARD-CARRY-v1"), be(BigInt(carry.length), 4), ...carry.flatMap(([c, amount]) => [Buffer.from(c, "hex"), be(amount, 8)])]),
    32,
  );

export type PayoutDeclared = { credential: string; address: Buffer; sequence: number };

// ENC-20.
export const payoutMessage = (genesisHash: Buffer, d: PayoutDeclared) =>
  Buffer.concat([PAYOUT_TAG, genesisHash, Buffer.from(d.credential, "hex"), Buffer.from([d.address.length]), d.address, be(BigInt(d.sequence), 4)]);

// ENC-20: the COSE Sig_structure that a CIP-30 signData signature covers.
export const signedStructure = (protectedHeader: Buffer, payload: Buffer) =>
  Buffer.concat([Buffer.from([0x84, 0x6a]), Buffer.from("Signature1"), cborTx(protectedHeader), Buffer.from([0x40]), cborTx(payload)]);

// ENC-21.
export const payoutDatum = (d: PayoutDeclared, publicKey: Buffer, protectedHeader: Buffer, signature: Buffer): PlutusData =>
  con(0, Buffer.from(d.credential, "hex"), d.address, BigInt(d.sequence), publicKey, protectedHeader, signature);

export type PayoutPosted = {
  datum: { kind: "inline" | "hash"; declared?: PayoutDeclared; public_key?: string; protected?: string; signature?: string; data_ok?: boolean };
  position: Position;
  time_ms: bigint;
};

// INT-2: AUT-1's beneficiaries as Shelley address bytes, by header type: base with a stake key or a stake script, and enterprise.
const PAYOUT_KINDS = new Map([[0x0, 57], [0x2, 57], [0x6, 29]]);

// INT-2, check by check.
export function payoutVerdict(genesisHash: Buffer, networkId: number, p: PayoutPosted) {
  const refused = (step: string) => ({ valid: false, refused_by: step });
  const { datum } = p;
  if (datum.kind !== "inline" || datum.data_ok === false || datum.declared === undefined) return refused("datum");
  const d = datum.declared;
  const fits = ["01", "02"].includes(d.credential.slice(0, 2)) && [29, 57].includes(d.address.length) && d.sequence >= 0 && d.sequence <= U32 &&
    Buffer.from(datum.protected!, "hex").length <= 255;
  if (!fits) return refused("datum");
  if (!d.credential.startsWith("01")) return refused("credential");
  if ((d.address[0] & 0x0f) !== networkId || PAYOUT_KINDS.get(d.address[0] >> 4) !== d.address.length) return refused("address");
  if (blake2b(Buffer.from(datum.public_key!, "hex"), 28).toString("hex") !== d.credential.slice(2)) return refused("key");
  const signed = signedStructure(Buffer.from(datum.protected!, "hex"), payoutMessage(genesisHash, d));
  if (!ed25519Verdicts({ vkey: datum.public_key!, message: signed.toString("hex"), signature: datum.signature! }).strict.valid) return refused("signature");
  return { valid: true, credential: d.credential, address: d.address.toString("hex"), sequence: d.sequence };
}

// BLD-18: the sequence of the credential's next declaration, one above its greatest valid one, or null when that is 2^32 − 1 or more.
export function nextPayoutSequence(credential: string, verdicts: ReturnType<typeof payoutVerdict>[]): number | null {
  const held = verdicts.flatMap((v) => ("credential" in v && v.credential === credential ? [v.sequence] : []));
  const next = held.length === 0 ? 0 : Math.max(...held) + 1;
  return next >= U32 ? null : next;
}

// INT-2: the index of the declaration that gives `credential` its payout address at `snapshotMs`, or null.
export function payoutInForce(credential: string, snapshotMs: bigint, posted: PayoutPosted[], verdicts: ReturnType<typeof payoutVerdict>[]): number | null {
  let best: number | null = null;
  verdicts.forEach((v, i) => {
    if (!("credential" in v) || v.credential !== credential || posted[i].time_ms > snapshotMs) return;
    if (best === null) return void (best = i);
    const b = verdicts[best] as { sequence: number };
    if (v.sequence > b.sequence || (v.sequence === b.sequence && before(posted[i].position, posted[best].position))) best = i;
  });
  return best;
}
