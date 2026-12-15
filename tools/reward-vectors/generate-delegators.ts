// Pool terms and delegator shares as the generator decides them (sections
// 7.4, 7.5 and 18). Buffers and bigints throughout; the checker's twin works
// on hex text and reduced fractions.

import { blake2b } from "./blake2b.ts";
import { type PlutusData, cborTx, con } from "./generate-cardano.ts";
import { secpVerdict } from "./generate-crypto.ts";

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

// ENC-19.
export function termsAddress(genesisHash: Buffer, networkId: number) {
  const tag = blake2b(Buffer.concat([TERMS_TAG, genesisHash]), 28);
  const script = cborTx([1n, [[0n, tag], [2n, []]]]);
  const scriptHash = blake2b(Buffer.concat([Buffer.from([0x00]), script]), 28);
  return { tag, script, script_hash: scriptHash, address: Buffer.concat([Buffer.from([0x70 | networkId]), scriptHash]) };
}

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

export type Registered = { cold_vkey: string; cross_chain_key: string; created: Position; spent: Position | null };
export type Declaration = {
  datum: { kind: "inline" | "hash" | "none"; terms?: Declared; cross_chain_key?: string; signature?: string; data_ok?: boolean };
  position: Position;
  time_ms: bigint;
};

// TRM-6, check by check.
export function declarationVerdict(genesisHash: Buffer, snapshotTimes: bigint[], registrations: Registered[], d: Declaration) {
  const refused = (step: string) => ({ valid: false, refused_by: step });
  const { datum } = d;
  if (datum.kind !== "inline" || datum.data_ok === false || datum.terms === undefined) return refused("datum");
  const t = datum.terms;
  const rangeRefusal = termsRefusal(t.mode, t.value);
  if (rangeRefusal !== null) return refused(rangeRefusal);
  const landing = landingPeriod(d.time_ms, snapshotTimes);
  if (landing !== t.period) return refused("period");
  const key = Buffer.from(datum.cross_chain_key!, "hex");
  if (!secpVerdict(key, blake2b(termsMessage(genesisHash, t), 32), Buffer.from(datum.signature!, "hex")).valid) return refused("signature");
  const transaction = d.position.slice(0, 2);
  const bound = registrations.some((r) =>
    r.cross_chain_key === datum.cross_chain_key &&
    blake2b(Buffer.from(r.cold_vkey, "hex"), 28).toString("hex") === t.pool_id &&
    before(r.created.slice(0, 2), transaction) &&
    (r.spent === null || !before(r.spent, transaction)));
  if (!bound) return refused("not-registered");
  return { valid: true, pool_id: t.pool_id, landing, effective: landing + 2, mode: t.mode, value: t.value.toString(), sequence: t.sequence };
}

export type Landed = { pool_id: string; valid: boolean; landing: number; sequence: number; position: Position; mode: number; value: bigint };

// TRM-8: the index of the declaration in force, or null for the default.
export function termsInForce(poolId: string, period: number, declarations: Landed[]): number | null {
  let best: number | null = null;
  declarations.forEach((d, i) => {
    if (d.pool_id !== poolId || !d.valid || d.landing > period - 2) return;
    if (best === null) return void (best = i);
    const b = declarations[best];
    const later = d.landing !== b.landing ? d.landing > b.landing : d.sequence !== b.sequence ? d.sequence > b.sequence : before(b.position, d.position);
    if (later) best = i;
  });
  return best;
}

export type EpochConfig = { cardano_first_epoch: number; cardano_first_epoch_ms: bigint; cardano_epoch_ms: bigint };

// DLG-1: null where DLG-1 refuses with epoch-range.
export function epochOf(slot: bigint, c: EpochConfig): number | null {
  const time = slot * SLOT_MS;
  if (time < c.cardano_first_epoch_ms) return null;
  const epoch = BigInt(c.cardano_first_epoch) + (time - c.cardano_first_epoch_ms) / c.cardano_epoch_ms;
  return epoch > 0xffffffffn ? null : Number(epoch);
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
  let budget = o.period_cap - o.pools_total + sumOf([...o.fresh].filter(([c]) => !isCandidate(c)).map(([, amount]) => amount));
  let slots = o.max_leaves - o.pool_leaves;
  const order = [...owed.keys()].filter(isCandidate).sort((a, b) => {
    const [x, y] = [owed.get(a)!, owed.get(b)!];
    return x !== y ? (x > y ? -1 : 1) : a < b ? -1 : 1;
  });
  const leaves = new Map<string, bigint>();
  for (const c of order) {
    const carried = o.carry_in.get(c) ?? 0n;
    const released = carried < budget ? carried : budget;
    if (slots > 0 && freshOf(c) + released >= o.min_share) {
      leaves.set(c, freshOf(c) + released);
      slots -= 1;
      budget -= released;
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

export type Certificate = { kind: number; credential: string; pool_id: string };
export type Delegation = { position: Position; time_ms: bigint; certificates: Certificate[]; inputs: { address: string; lovelace: bigint }[] };

const DELEGATING = [2, 10, 11, 13];

// INT-2: the interim address, or null.
export function interimAddress(credential: string, networkId: number, snapshotMs: bigint, paying: Set<string>, transactions: Delegation[]): string | null {
  if (!credential.startsWith("01")) return null;
  const delegations = transactions.filter((tx) =>
    tx.time_ms <= snapshotMs &&
    tx.certificates.some((cert) => DELEGATING.includes(cert.kind) && cert.credential === credential && paying.has(cert.pool_id)));
  if (delegations.length === 0) return null;
  const latest = delegations.reduce((a, b) => (before(a.position, b.position) ? b : a));
  const header = Buffer.from([networkId]).toString("hex");
  const kept = latest.inputs.filter((input) => input.address.length === 114 && input.address.startsWith(header) && input.address.slice(58) === credential.slice(2));
  if (kept.length === 0) return null;
  return kept.reduce((a, b) => (b.lovelace > a.lovelace ? b : a)).address;
}
