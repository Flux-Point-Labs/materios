// Pool terms (section 7.4), delegator shares (section 7.5) and the interim
// address (section 18), recomputed from the rules with nothing from the
// generator. A credential's weight here is a sum of reduced fractions, one
// for each epoch, where the generator scales every epoch to one common
// denominator.

import { type Data, Malformed, datumData } from "./check-cardano.ts";
import { secp256k1Verdict, strictEd25519 } from "./check-curves.ts";
import {
  MAX_AMOUNT,
  MAX_BLOCK,
  SLOT_MS,
  ascii,
  be,
  bytes,
  hash,
  isDecimal,
  isHex,
  natural,
  refuse,
  u8,
  u32,
  u64,
} from "./check-encoding.ts";

const MIN_MARGIN_BPS = 250n;
const MAX_MARGIN_BPS = 10000n;
const TERMS_TAG = ascii("MATERIOS-REWARD-TERMS-v1");
const PAYOUT_TAG = ascii("MATERIOS-REWARD-PAYOUT-v1");
const CARRY_TAG = ascii("MATERIOS-REWARD-CARRY-v1");

export type Terms = { mode: number; value: bigint };
export const DEFAULT_TERMS: Terms = { mode: 0, value: MIN_MARGIN_BPS };

// TRM-1: why the rules refuse these terms, or null when they allow them.
export function termsRefusal(mode: unknown, value: bigint): string | null {
  if (mode !== 0 && mode !== 1) return "mode";
  const [low, high] = mode === 0 ? [MIN_MARGIN_BPS, MAX_MARGIN_BPS] : [0n, MAX_AMOUNT];
  return value < low || value > high ? "value-range" : null;
}

const marginFee = (amount: bigint, bps: bigint) => (amount * bps) / 10000n;
const atLeast = (value: bigint, floor: bigint) => (value < floor ? floor : value);
const atMost = (value: bigint, ceiling: bigint) => (value > ceiling ? ceiling : value);

export const feeOn = (t: Terms, amount: bigint) =>
  t.mode === 0 ? marginFee(amount, t.value) : atMost(atLeast(t.value, marginFee(amount, MIN_MARGIN_BPS)), amount);

const decimal = (value: unknown) => (isDecimal(value) ? BigInt(value) : refuse("no-encoding"));

export function fee(input: { mode: number; value: string; amount: string }) {
  const value = decimal(input.value);
  const refusal = termsRefusal(input.mode, value);
  if (refusal !== null) refuse(refusal);
  return { fee: feeOn({ mode: input.mode, value }, natural(input.amount, MAX_AMOUNT)).toString() };
}

// TRM-1 over consecutive periods: each period's fee is computed from that period's amount alone.
export function fees(input: { mode: number; value: string; amounts: string[] }) {
  return {
    periods: input.amounts.map((amount) => {
      const charged = fee({ mode: input.mode, value: input.value, amount }).fee;
      return { amount, fee: charged, after_fee: (BigInt(amount) - BigInt(charged)).toString() };
    }),
  };
}

// ENC-15.
export const credential = (value: unknown): string =>
  isHex(value, 29) && (value.startsWith("01") || value.startsWith("02")) ? value : refuse("no-encoding");

// ENC-19 and ENC-22: the enterprise address of a native script no transaction can satisfy, one for each tag and chain.
function declarationAddress(domain: string, input: { genesis_hash: string; network_id: number }) {
  if (input.network_id !== 0 && input.network_id !== 1) refuse("bad-parameters");
  const tag = hash(domain + bytes(input.genesis_hash, 32), 28);
  const script = `8201828200581c${tag}820280`;
  const scriptHash = hash(`00${script}`, 28);
  return { tag, script, script_hash: scriptHash, address: be(BigInt(0x70 | input.network_id), 1) + scriptHash };
}
export const termsAddress = (input: { genesis_hash: string; network_id: number }) => declarationAddress(TERMS_TAG, input);
export const payoutAddress = (input: { genesis_hash: string; network_id: number }) => declarationAddress(PAYOUT_TAG, input);

type Declared = { pool_id: string; mode: unknown; value: unknown; period: unknown; sequence: unknown };

// ENC-17.
export const termsMessage = (genesisHash: string, d: Declared) =>
  TERMS_TAG + bytes(genesisHash, 32) + bytes(d.pool_id, 28) + u8(d.mode) + u64(d.value) + u32(d.period) + u32(d.sequence);

type TermsDatum = { pool_id: string; mode: number; value: bigint; period: number; sequence: number; cross_chain_key: string; signature: string };

// The fields of constructor 0 with `count` fields, or null when the datum is not one.
function fieldsOf(cbor: string, count: number): Data[] | null {
  let data: Data;
  try {
    data = datumData(cbor);
  } catch (error) {
    if (error instanceof Malformed) return null;
    throw error;
  }
  return "fields" in data && data.constructor === 0 && data.fields.length === count ? data.fields : null;
}
const fixed = (d: Data, length: number) => ("bytes" in d && d.bytes.length === 2 * length ? d.bytes : null);
const bounded = (d: Data, max: bigint) => ("int" in d && BigInt(d.int) >= 0n && BigInt(d.int) <= max ? BigInt(d.int) : null);

// ENC-18: the declaration a datum holds, or null when it is not a TermsDatum.
function termsDatumOf(cbor: string): TermsDatum | null {
  const fields = fieldsOf(cbor, 7);
  if (fields === null) return null;
  const [pool, mode, value, period, sequence, key, signature] = fields;
  const read = {
    pool_id: fixed(pool, 28), mode: bounded(mode, 0xffn), value: bounded(value, MAX_AMOUNT),
    period: bounded(period, BigInt(MAX_BLOCK)), sequence: bounded(sequence, BigInt(MAX_BLOCK)),
    cross_chain_key: fixed(key, 33), signature: fixed(signature, 64),
  };
  if (Object.values(read).includes(null)) return null;
  return {
    pool_id: read.pool_id as string, mode: Number(read.mode), value: read.value as bigint, period: Number(read.period),
    sequence: Number(read.sequence), cross_chain_key: read.cross_chain_key as string, signature: read.signature as string,
  };
}

type PayoutDeclared = { credential: string; address: string; sequence: number };

// ENC-20.
const payoutMessageOf = (genesisHash: string, d: PayoutDeclared) =>
  PAYOUT_TAG + bytes(genesisHash, 32) + credential(d.credential) + u8(d.address.length / 2) + d.address + u32(d.sequence);

// ENC-20: the CBOR byte string header and bytes, for at most 255 bytes.
const bstr = (value: string) => (value.length / 2 < 24 ? u8(0x40 + value.length / 2) : `58${u8(value.length / 2)}`) + value;
const coseSigned = (protectedHeader: string, payload: string) => `846a${ascii("Signature1")}${bstr(protectedHeader)}40${bstr(payload)}`;

export function payoutMessage(input: { genesis_hash: string; credential: string; address: string; sequence: number; protected: string }) {
  if (!isHex(input.address) || ![29, 57].includes(input.address.length / 2) || !isHex(input.protected) || input.protected.length > 510) refuse("no-encoding");
  const message = payoutMessageOf(input.genesis_hash, input);
  return { message, signed: coseSigned(input.protected, message) };
}

// ENC-21: the declaration a datum holds, or null when it is not a PayoutDatum.
function payoutDatumOf(cbor: string) {
  const fields = fieldsOf(cbor, 6);
  if (fields === null) return null;
  const [held, address, sequence, key, protectedHeader, signature] = fields;
  const read = {
    credential: fixed(held, 29), address: "bytes" in address && [58, 114].includes(address.bytes.length) ? address.bytes : null,
    public_key: fixed(key, 32), protected: "bytes" in protectedHeader && protectedHeader.bytes.length <= 510 ? protectedHeader.bytes : null, signature: fixed(signature, 64),
  };
  const counter = bounded(sequence, 0xffffffffn);
  if (counter === null || Object.values(read).includes(null) || !["01", "02"].includes(read.credential!.slice(0, 2))) return null;
  return { ...(read as Record<keyof typeof read, string>), sequence: Number(counter) };
}

// INT-2: AUT-1's beneficiaries by Shelley header type, with their lengths: base with a stake key or a stake script, and enterprise.
const PAYOUT_KINDS = new Map([[0x0, 114], [0x2, 114], [0x6, 58]]);

type PayoutOutput = { datum: { kind: string; cbor?: string }; position: Position; time_ms: string };

// INT-2, check by check.
function payoutVerdict(genesisHash: string, networkId: number, output: PayoutOutput) {
  const refused = (step: string) => ({ valid: false, refused_by: step });
  const d = output.datum.kind === "inline" && output.datum.cbor !== undefined ? payoutDatumOf(output.datum.cbor) : null;
  if (d === null) return refused("datum");
  if (!d.credential.startsWith("01")) return refused("credential");
  const header = parseInt(d.address.slice(0, 2), 16);
  if ((header & 0x0f) !== networkId || PAYOUT_KINDS.get(header >> 4) !== d.address.length) return refused("address");
  if (hash(d.public_key, 28) !== d.credential.slice(2)) return refused("key");
  const signed = coseSigned(d.protected, payoutMessageOf(genesisHash, d));
  if (!strictEd25519({ vkey: d.public_key, message: signed, signature: d.signature }).valid) return refused("signature");
  return { valid: true, credential: d.credential, address: d.address, sequence: d.sequence };
}

// INT-2: the payout address in force for `credential` at the snapshot: the greatest sequence, then the earliest position.
export function payout(input: { genesis_hash: string; network_id: number; credential: string; snapshot_ms: string; outputs: PayoutOutput[] }) {
  const holder = credential(input.credential);
  const snapshot = natural(input.snapshot_ms, MAX_AMOUNT);
  const verdicts = input.outputs.map((output) => payoutVerdict(input.genesis_hash, input.network_id, output));
  let chosen: number | null = null;
  verdicts.forEach((v, i) => {
    if (!("credential" in v) || v.credential !== holder || BigInt(input.outputs[i].time_ms) > snapshot) return;
    const best = chosen === null ? null : (verdicts[chosen] as { sequence: number });
    if (best === null || v.sequence > best.sequence || (v.sequence === best.sequence && compare(input.outputs[i].position, input.outputs[chosen!].position) < 0)) chosen = i;
  });
  return { verdicts, declaration: chosen, address: chosen === null ? null : (verdicts[chosen] as { address: string }).address };
}

// BLD-18: the sequence of the credential's next payout declaration, one above its greatest valid one; 2^32 − 1 would fix its address for good.
export function payoutSequence(input: { genesis_hash: string; network_id: number; credential: string; outputs: PayoutOutput[] }) {
  const holder = credential(input.credential);
  const held = input.outputs
    .map((output) => payoutVerdict(input.genesis_hash, input.network_id, output))
    .flatMap((v) => ("credential" in v && v.credential === holder ? [v.sequence] : []));
  const next = held.reduce((greatest, sequence) => Math.max(greatest, sequence + 1), 0);
  if (next >= 0xffffffff) refuse("no-sequence");
  return { sequence: next };
}

// TRM-5: chain positions compared component by component.
type Position = number[];
function compare(a: Position, b: Position): number {
  for (let i = 0; i < Math.min(a.length, b.length); i += 1) if (a[i] !== b[i]) return a[i] - b[i];
  return 0;
}

type Registered = { cold_vkey: string; cross_chain_key: string; created: Position; spent: { position: Position; time_ms: string } | null };

// TRM-4 and TRM-6, check by check; a valid declaration ends when the last registration that binds it is spent (TRM-8).
export function declaration(input: {
  genesis_hash: string;
  clock: EpochClock;
  snapshot_times: string[];
  registrations: Registered[];
  declaration: { datum: { kind: string; cbor?: string }; position: Position; time_ms: string };
}) {
  const refused = (step: string) => ({ valid: false, refused_by: step });
  const { datum, position, time_ms: time } = input.declaration;
  const d = datum.kind === "inline" && datum.cbor !== undefined ? termsDatumOf(datum.cbor) : null;
  if (d === null) return refused("datum");
  const range = termsRefusal(d.mode, d.value);
  if (range !== null) return refused(range);
  const landing = input.snapshot_times.findIndex((snapshot) => BigInt(time) <= BigInt(snapshot));
  if (landing !== d.period) return refused("period");
  const message = termsMessage(input.genesis_hash, { ...d, value: d.value.toString() });
  if (!secp256k1Verdict({ public_key: d.cross_chain_key, message, signature: d.signature }).valid) return refused("signature");
  const transaction = position.slice(0, 2);
  const binding = input.registrations.filter((r) =>
    r.cross_chain_key === d.cross_chain_key &&
    hash(bytes(r.cold_vkey, 32), 28) === d.pool_id &&
    compare(r.created.slice(0, 2), transaction) < 0 &&
    (r.spent === null || compare(r.spent.position, transaction) >= 0));
  if (binding.length === 0) return refused("not-registered");
  const ends = binding.every((r) => r.spent !== null)
    ? binding.map((r) => BigInt((r.spent as { time_ms: string }).time_ms)).reduce((a, b) => (b > a ? b : a)).toString()
    : null;
  const epoch = epochAtMs(BigInt(time), input.clock);
  return { valid: true, pool_id: d.pool_id, landing, epoch, mode: d.mode, value: d.value.toString(), sequence: d.sequence, ends_ms: ends };
}

type Landed = { pool_id: string; valid: boolean; landing: number; epoch: number; sequence: number; position: Position; mode: number; value: string; ends_ms: string | null };

// TRM-8: for the period whose first block is in Cardano epoch `epoch` and whose snapshot time is `snapshot_ms`.
// The declaration is chosen by notice alone; a spend of every registration that binds it then gives the default.
export function inForce(input: { pool_id: string; epoch: number; snapshot_ms: string; declarations: Landed[] }) {
  const wins = (a: Landed, b: Landed) => a.landing - b.landing || a.sequence - b.sequence || compare(b.position, a.position);
  const noticed = (d: Landed) => d.epoch + 3 <= input.epoch;
  const ended = (d: Landed) => d.ends_ms !== null && BigInt(d.ends_ms) <= BigInt(input.snapshot_ms);
  let chosen: number | null = null;
  input.declarations.forEach((d, i) => {
    if (!d.valid || d.pool_id !== input.pool_id || !noticed(d)) return;
    if (chosen === null || wins(d, input.declarations[chosen]) > 0) chosen = i;
  });
  if (chosen === null || ended(input.declarations[chosen])) return { mode: DEFAULT_TERMS.mode, value: DEFAULT_TERMS.value.toString(), declaration: null };
  const { mode, value } = input.declarations[chosen];
  return { mode, value, declaration: chosen };
}

type Output = { datum: { kind: string; cbor?: string }; position: Position; time_ms: string };

// TRM-6, TRM-8 and TRM-10: every output at the terms address, checked, and the terms they leave in force for `period`.
export function resolve(input: {
  genesis_hash: string;
  clock: EpochClock;
  snapshot_times: string[];
  registrations: Registered[];
  pool_id: string;
  period: number;
  first_block_slot: string;
  outputs: Output[];
}) {
  const verdicts = input.outputs.map((output) => declaration({ ...input, declaration: output }));
  const declarations = verdicts.map((verdict, i) => ({ ...verdict, position: input.outputs[i].position }) as Landed);
  const epoch = epochOfSlot(natural(input.first_block_slot, MAX_AMOUNT), input.clock);
  const snapshotMs = natural(input.snapshot_times[input.period], MAX_AMOUNT).toString();
  return { verdicts, ...inForce({ pool_id: input.pool_id, epoch, snapshot_ms: snapshotMs, declarations }) };
}

// BLD-17: a declaration for period q lands in q when its block time is past T_{q−1} and before the time
// of last_block(q), which is no earlier than the finalized head's slot plus one slot for each block still to come.
export function window(input: {
  last_block_previous: number;
  previous_snapshot_ms: string;
  last_block: number;
  finalized_number: number;
  finalized_slot: string;
  now_ms: string;
}) {
  const [previous, last, head] = [input.last_block_previous, input.last_block, input.finalized_number].map((n) => natural(n, BigInt(MAX_BLOCK)));
  if (head < previous || head > last) refuse("no-window");
  const lo = natural(input.previous_snapshot_ms, MAX_AMOUNT) + 1n;
  const hi = (natural(input.finalized_slot, MAX_AMOUNT) + last - head) * SLOT_MS;
  if (hi <= lo || hi <= natural(input.now_ms, MAX_AMOUNT)) refuse("no-window");
  return { lo_ms: lo.toString(), hi_ms: hi.toString() };
}

export type EpochClock = { cardano_first_epoch: number; cardano_first_epoch_ms: string; cardano_epoch_ms: string };

// DLG-1.
export const epochOfSlot = (slot: bigint, clock: EpochClock) => epochAtMs(slot * SLOT_MS, clock);

// DLG-1 on a time in milliseconds.
function epochAtMs(time: bigint, clock: EpochClock): number {
  const elapsed = time - BigInt(clock.cardano_first_epoch_ms);
  if (elapsed < 0n) refuse("epoch-range");
  const epoch = BigInt(clock.cardano_first_epoch) + elapsed / BigInt(clock.cardano_epoch_ms);
  if (epoch > BigInt(MAX_BLOCK)) refuse("epoch-range");
  return Number(epoch);
}

type Fraction = { num: bigint; den: bigint };
const gcd = (a: bigint, b: bigint): bigint => (b === 0n ? a : gcd(b, a % b));
function plus(a: Fraction, b: Fraction): Fraction {
  const num = a.num * b.den + b.num * a.den;
  const den = a.den * b.den;
  const g = gcd(num, den);
  return { num: num / g, den: den / g };
}

export type Held = { credential: string; amount: string };
export type StakeEpoch = { epoch: number; blocks: number; stake: Held[]; certified: string };
const byCredential = (a: { credential: string }, b: { credential: string }) => (a.credential < b.credential ? -1 : 1);

// DLG-3 and DLG-5 to DLG-7: one pool's amount, split by the stake behind its blocks.
export function splitPool(amount: bigint, terms: Terms, epochs: StakeEpoch[]) {
  const poolFee = feeOn(terms, amount);
  const rest = amount - poolFee;
  const blocks = BigInt(epochs.reduce((sum, e) => sum + e.blocks, 0));
  const weights = new Map<string, Fraction>();
  for (const e of epochs) {
    const listed = new Set(e.stake.map((s) => credential(s.credential)));
    const total = e.stake.reduce((sum, s) => sum + natural(s.amount, MAX_AMOUNT), 0n);
    if (listed.size !== e.stake.length || total !== natural(e.certified, MAX_AMOUNT)) refuse("stake-mismatch");
    if (total === 0n) continue;
    for (const s of e.stake) {
      const part = { num: BigInt(e.blocks) * BigInt(s.amount), den: total };
      weights.set(s.credential, plus(weights.get(s.credential) ?? { num: 0n, den: 1n }, part));
    }
  }
  const shares = [...weights]
    .map(([c, w]) => ({ credential: c, amount: ((rest * w.num) / (w.den * blocks)).toString() }))
    .filter((share) => share.amount !== "0")
    .sort(byCredential);
  const delegated = shares.reduce((sum, share) => sum + BigInt(share.amount), 0n);
  return { fee: poolFee.toString(), delegated: delegated.toString(), pool_leaf: (amount - delegated).toString(), shares };
}

export function split(input: { amount: string; terms: { mode: number; value: string }; epochs: StakeEpoch[] }) {
  return splitPool(natural(input.amount, MAX_AMOUNT), { mode: input.terms.mode, value: BigInt(input.terms.value) }, input.epochs);
}

// DLG-10 and ENC-16: strictly ascending credentials, each with 1 to MAX_AMOUNT.
export const carryListHolds = (carry: Held[]) =>
  carry.every((entry, i) =>
    isHex(entry.credential, 29) && ["01", "02"].includes(entry.credential.slice(0, 2)) &&
    isDecimal(entry.amount) && BigInt(entry.amount) >= 1n && BigInt(entry.amount) <= MAX_AMOUNT &&
    (i === 0 || carry[i - 1].credential < entry.credential));

export function carrySum(carry: Held[]): bigint {
  if (!carryListHolds(carry)) refuse("carry-mismatch");
  return carry.reduce((sum, entry) => sum + BigInt(entry.amount), 0n);
}

export function carryDigest(carry: Held[]): string {
  carrySum(carry);
  return hash(CARRY_TAG + u32(carry.length) + carry.map((entry) => entry.credential + u64(entry.amount)).join(""), 32);
}

export type Choice = {
  max_leaves: number;
  pool_leaves: number;
  period_cap: bigint;
  pools_total: bigint;
  min_share: bigint;
  fresh: Map<string, bigint>;
  carry_in: Map<string, bigint>;
  addressed: Set<string> | null;
};

// DLG-8 to DLG-10: the delegator leaves and the carry list, in credential order.
export function delegatorLeaves(o: Choice) {
  const everyone = [...new Set([...o.fresh.keys(), ...o.carry_in.keys()])].sort();
  const fresh = (c: string) => o.fresh.get(c) ?? 0n;
  const carried = (c: string) => o.carry_in.get(c) ?? 0n;
  const owed = (c: string) => fresh(c) + carried(c);
  const candidate = (c: string) => owed(c) >= o.min_share && (o.addressed === null || o.addressed.has(c));
  const queue = everyone.filter(candidate).sort((a, b) => (owed(a) === owed(b) ? (a < b ? -1 : 1) : owed(a) > owed(b) ? -1 : 1));
  const withSlot = queue.slice(0, Math.max(0, o.max_leaves - o.pool_leaves));
  let budget = everyone.filter((c) => !withSlot.includes(c)).reduce((sum, c) => sum + fresh(c), o.period_cap - o.pools_total);
  const paid = new Map<string, bigint>();
  for (const c of withSlot) {
    const released = atMost(carried(c), budget);
    if (fresh(c) + released < o.min_share) {
      budget += fresh(c);
      continue;
    }
    paid.set(c, fresh(c) + released);
    budget -= released;
  }
  const carryOut = everyone.map((c) => ({ credential: c, amount: owed(c) - (paid.get(c) ?? 0n) })).filter((entry) => entry.amount > 0n);
  if (carryOut.some((entry) => entry.amount > MAX_AMOUNT)) refuse("no-encoding");
  return {
    leaves: everyone.filter((c) => paid.has(c)).map((c) => ({ credential: c, amount: (paid.get(c) as bigint).toString() })),
    carry: carryOut.map((entry) => ({ credential: entry.credential, amount: entry.amount.toString() })),
  };
}

type Selecting = {
  max_leaves: number;
  pool_leaves: number;
  period_cap: string;
  pools_total: string;
  min_share: string;
  fresh: Held[];
  carry_in: Held[];
  addressed: string[] | null;
};
const mapOf = (entries: Held[]) => new Map(entries.map((entry) => [credential(entry.credential), BigInt(entry.amount)]));
const choiceOf = (input: Selecting): Choice => ({
  max_leaves: input.max_leaves,
  pool_leaves: input.pool_leaves,
  period_cap: BigInt(input.period_cap),
  pools_total: BigInt(input.pools_total),
  min_share: BigInt(input.min_share),
  fresh: mapOf(input.fresh),
  carry_in: mapOf(input.carry_in),
  addressed: input.addressed === null ? null : new Set(input.addressed),
});
const amountOf = (entries: Held[]) => entries.reduce((sum, entry) => sum + BigInt(entry.amount), 0n);

export function select(input: Selecting) {
  const chosen = delegatorLeaves(choiceOf(input));
  return { ...chosen, carry_digest: carryDigest(chosen.carry) };
}

// DLG-12: the same fresh shares for `count` periods, each period's carry the next one's carry in.
export function periods(input: Selecting & { count: number }) {
  let carryIn = input.carry_in;
  const each = Array.from({ length: input.count }, () => {
    const chosen = delegatorLeaves(choiceOf({ ...input, carry_in: carryIn }));
    carryIn = chosen.carry;
    return { leaves: chosen.leaves.length, paid: amountOf(chosen.leaves).toString(), carry: amountOf(chosen.carry).toString() };
  });
  return {
    periods: each,
    earned: (amountOf(input.fresh) * BigInt(input.count)).toString(),
    paid: each.reduce((sum, p) => sum + BigInt(p.paid), 0n).toString(),
    carried: amountOf(carryIn).toString(),
  };
}

