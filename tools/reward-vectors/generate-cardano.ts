// The generator's Cardano side: Plutus Data and its CBOR, Cardano
// transactions built and read back, bech32 addresses, and the partner-chains
// registration and permissioned-candidate datums as the v1.5.1 decoders read
// them. The checker does not import it.

import { blake2b } from "./blake2b.ts";

// Bytes that are not the CBOR, Plutus Data or transaction they are read as.
export class Malformed extends Error {}

// Plutus Data: a bigint is an integer, a Buffer a byte string, an array a
// list, and `{ constr, fields }` a constructor.
export type PlutusData = bigint | Buffer | PlutusData[] | { constr: number; fields: PlutusData[] };

export const con = (constr: number, ...fields: PlutusData[]): PlutusData => ({ constr, fields });

export function cborHeader(major: number, argument: number | bigint): Buffer {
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

// The encoding of the Plutus `serialiseData` builtin, which is also what
// partner-chains' `minicbor::to_vec(datum)` writes.
export function cborData(data: PlutusData): Buffer {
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

// A CBOR item with the span of bytes it was read from.
export type Item =
  | { kind: "uint" | "nint"; value: bigint; start: number; end: number }
  | { kind: "bytes"; value: Buffer; start: number; end: number }
  | { kind: "text"; value: string; start: number; end: number }
  | { kind: "array"; items: Item[]; start: number; end: number }
  | { kind: "map"; entries: [Item, Item][]; start: number; end: number }
  | { kind: "tag"; tag: bigint; item: Item; start: number; end: number }
  | { kind: "simple"; value: number; start: number; end: number };

export function decodeCbor(buffer: Buffer): Item {
  const item = decodeAt(buffer, 0);
  if (item.end !== buffer.length) throw new Malformed("trailing bytes after the CBOR item");
  return item;
}

function decodeAt(buffer: Buffer, start: number): Item {
  if (start >= buffer.length) throw new Malformed("CBOR ends early");
  const initial = buffer[start];
  const major = initial >> 5;
  const info = initial & 31;
  let at = start + 1;
  let argument = 0n;
  const indefinite = info === 31;
  if (info < 24) argument = BigInt(info);
  else if (info <= 27) {
    const width = 1 << (info - 24);
    if (at + width > buffer.length) throw new Malformed("CBOR ends early");
    argument = BigInt(`0x${buffer.subarray(at, at + width).toString("hex")}`);
    at += width;
  } else if (!indefinite || major < 2 || major === 6) throw new Malformed(`unsupported CBOR initial byte ${initial}`);
  const until = (read: (from: number) => Item) => {
    const items: Item[] = [];
    let cursor = at;
    if (indefinite) {
      while (buffer[cursor] !== 0xff) {
        const next = read(cursor);
        items.push(next);
        cursor = next.end;
      }
      return { items, end: cursor + 1 };
    }
    for (let i = 0n; i < argument; i += 1n) {
      const next = read(cursor);
      items.push(next);
      cursor = next.end;
    }
    return { items, end: cursor };
  };
  switch (major) {
    case 0:
      return { kind: "uint", value: argument, start, end: at };
    case 1:
      return { kind: "nint", value: -1n - argument, start, end: at };
    case 2:
    case 3: {
      let value: Buffer;
      let end: number;
      if (indefinite) {
        const chunks = until((from) => decodeAt(buffer, from));
        value = Buffer.concat(chunks.items.map((chunk) => {
          if (chunk.kind !== (major === 2 ? "bytes" : "text")) throw new Malformed("a chunk of another type");
          return chunk.kind === "bytes" ? chunk.value : Buffer.from(chunk.value as string);
        }));
        end = chunks.end;
      } else {
        end = at + Number(argument);
        if (end > buffer.length) throw new Malformed("CBOR ends early");
        value = buffer.subarray(at, end);
      }
      return major === 2 ? { kind: "bytes", value, start, end } : { kind: "text", value: value.toString("utf8"), start, end };
    }
    case 4: {
      const { items, end } = until((from) => decodeAt(buffer, from));
      return { kind: "array", items, start, end };
    }
    case 5: {
      const entries: [Item, Item][] = [];
      const { items, end } = until((from) => {
        const key = decodeAt(buffer, from);
        const value = decodeAt(buffer, key.end);
        entries.push([key, value]);
        return { ...value, start: from };
      });
      if (items.length !== entries.length) throw new Malformed("map entries out of step");
      return { kind: "map", entries, start, end };
    }
    case 6: {
      const item = decodeAt(buffer, at);
      return { kind: "tag", tag: argument, item, start, end: item.end };
    }
    default:
      if (info > 23) throw new Malformed("unsupported CBOR simple value");
      return { kind: "simple", value: info, start, end: at };
  }
}

// Plutus Data from CBOR as cardano-serialization-lib reads it.
export function plutusFrom(item: Item): PlutusData {
  switch (item.kind) {
    case "uint":
    case "nint":
      return item.value;
    case "bytes":
      return item.value;
    case "array":
      return item.items.map(plutusFrom);
    case "tag": {
      const tag = Number(item.tag);
      const fields = () => {
        if (item.item.kind !== "array") throw new Malformed("constructor fields are not a list");
        return item.item.items.map(plutusFrom);
      };
      if (tag >= 121 && tag <= 127) return con(tag - 121, ...fields());
      if (tag >= 1280 && tag <= 1400) return con(tag - 1280 + 7, ...fields());
      if (tag === 102 && item.item.kind === "array" && item.item.items.length === 2) {
        const [alternative, rest] = item.item.items;
        if (alternative.kind !== "uint" || rest.kind !== "array") throw new Malformed("a malformed constructor");
        return con(Number(alternative.value), ...rest.items.map(plutusFrom));
      }
      if ((tag === 2 || tag === 3) && item.item.kind === "bytes") {
        const magnitude = BigInt(`0x${item.item.value.toString("hex") || "0"}`);
        return tag === 2 ? magnitude : -1n - magnitude;
      }
      throw new Malformed(`tag ${tag} is not Plutus Data`);
    }
    default:
      throw new Malformed(`a CBOR ${item.kind} is not Plutus Data this interface reads`);
  }
}

// Definite-length CBOR for transactions. A Buffer is a byte string; `raw`
// is an item already encoded.
export type TxValue =
  | bigint
  | Buffer
  | TxValue[]
  | { map: [TxValue, TxValue][] }
  | { tag: number; value: TxValue }
  | { raw: Buffer }
  | boolean
  | null;

export function cborTx(value: TxValue): Buffer {
  if (value === null) return Buffer.from([0xf6]);
  if (value === true) return Buffer.from([0xf5]);
  if (value === false) return Buffer.from([0xf4]);
  if (typeof value === "bigint") return cborHeader(0, value);
  if (Buffer.isBuffer(value)) return Buffer.concat([cborHeader(2, value.length), value]);
  if (Array.isArray(value)) return Buffer.concat([cborHeader(4, value.length), ...value.map(cborTx)]);
  if ("raw" in value) return value.raw;
  if ("tag" in value) return Buffer.concat([cborHeader(6, value.tag), cborTx(value.value)]);
  return Buffer.concat([cborHeader(5, value.map.length), ...value.map.flatMap(([k, v]) => [cborTx(k), cborTx(v)])]);
}

export type OutputRef = { tx_hash: string; index: number };
export type DatumOption = { kind: "none" } | { kind: "hash"; hash: Buffer } | { kind: "inline"; bytes: Buffer };
export type TxOutput = { address: Buffer; lovelace: bigint; assets: { policy: Buffer; name: Buffer; quantity: bigint }[]; datum: DatumOption };

// A Conway-era transaction [body, witnesses, true, null] whose body holds
// inputs, outputs (as maps) and a fee, and whose witness set holds Plutus
// data only.
export function buildTransaction(inputs: OutputRef[], outputs: TxOutput[], witnessDatums: Buffer[]) {
  const output = (o: TxOutput): TxValue => {
    const entries: [TxValue, TxValue][] = [
      [0n, o.address],
      [1n, o.assets.length === 0 ? o.lovelace : [o.lovelace, { map: groupAssets(o.assets) }]],
    ];
    if (o.datum.kind === "hash") entries.push([2n, [0n, o.datum.hash]]);
    if (o.datum.kind === "inline") entries.push([2n, [1n, { tag: 24, value: o.datum.bytes }]]);
    return { map: entries };
  };
  const body = cborTx({
    map: [
      [0n, { tag: 258, value: inputs.map((i) => [Buffer.from(i.tx_hash, "hex"), BigInt(i.index)]) }],
      [1n, outputs.map(output)],
      [2n, 180_000n],
    ],
  });
  const witnesses: TxValue = { map: witnessDatums.length === 0 ? [] : [[4n, witnessDatums.map((raw) => ({ raw }))]] };
  const bytes = Buffer.concat([cborHeader(4, 4), body, cborTx(witnesses), cborTx(true), cborTx(null)]);
  return { tx_hash: blake2b(body, 32).toString("hex"), cbor: bytes };
}

function groupAssets(assets: TxOutput["assets"]): [TxValue, TxValue][] {
  const byPolicy = new Map<string, [TxValue, TxValue][]>();
  for (const { policy, name, quantity } of assets) {
    const key = policy.toString("hex");
    byPolicy.set(key, [...(byPolicy.get(key) ?? []), [name, quantity]]);
  }
  return [...byPolicy].map(([policy, names]) => [Buffer.from(policy, "hex"), { map: names }]);
}

const mapGet = (item: Item, key: number) =>
  item.kind === "map" ? item.entries.find(([k]) => k.kind === "uint" && k.value === BigInt(key))?.[1] : undefined;
const elements = (item: Item | undefined): Item[] => {
  if (item === undefined) return [];
  const inner = item.kind === "tag" && item.tag === 258n ? item.item : item;
  if (inner.kind !== "array") throw new Malformed("expected a list or a set");
  return inner.items;
};

// A transaction as the chain holds it: its id is the BLAKE2b-256 of its body.
export function readTransaction(bytes: Buffer) {
  const tx = decodeCbor(bytes);
  if (tx.kind !== "array" || tx.items.length < 2) throw new Malformed("a transaction is a list of its body and witnesses");
  const [body, witnesses] = tx.items;
  if (body.kind !== "map") throw new Malformed("a transaction body is a map");
  const inputs = elements(mapGet(body, 0)).map((input): OutputRef => {
    if (input.kind !== "array" || input.items[0].kind !== "bytes" || input.items[1].kind !== "uint") throw new Malformed("a malformed input");
    return { tx_hash: input.items[0].value.toString("hex"), index: Number(input.items[1].value) };
  });
  const outputs = elements(mapGet(body, 1)).map(readOutput);
  const witnessDatums = elements(mapGet(witnesses, 4)).map((datum) => bytes.subarray(datum.start, datum.end));
  return { tx_hash: blake2b(bytes.subarray(body.start, body.end), 32).toString("hex"), inputs, outputs, witnessDatums };
}

function readOutput(output: Item): TxOutput {
  const [address, value, datumField] =
    output.kind === "array" ? [output.items[0], output.items[1], output.items[2]] : [mapGet(output, 0), mapGet(output, 1), mapGet(output, 2)];
  if (address?.kind !== "bytes" || value === undefined) throw new Malformed("a malformed output");
  const assets: TxOutput["assets"] = [];
  let lovelace: bigint;
  if (value.kind === "uint") lovelace = value.value;
  else if (value.kind === "array" && value.items[0].kind === "uint" && value.items[1].kind === "map") {
    lovelace = value.items[0].value;
    for (const [policy, names] of value.items[1].entries) {
      if (policy.kind !== "bytes" || names.kind !== "map") throw new Malformed("a malformed multi-asset");
      for (const [name, quantity] of names.entries) {
        if (name.kind !== "bytes" || quantity.kind !== "uint") throw new Malformed("a malformed asset");
        assets.push({ policy: policy.value, name: name.value, quantity: quantity.value });
      }
    }
  } else throw new Malformed("a malformed value");
  let datum: DatumOption = { kind: "none" };
  if (datumField?.kind === "bytes") datum = { kind: "hash", hash: datumField.value };
  else if (datumField?.kind === "array") {
    const [which, content] = datumField.items;
    if (which.kind === "uint" && which.value === 0n && content.kind === "bytes") datum = { kind: "hash", hash: content.value };
    else if (which.kind === "uint" && which.value === 1n && content.kind === "tag" && content.tag === 24n && content.item.kind === "bytes") {
      datum = { kind: "inline", bytes: content.item.value };
    } else throw new Malformed("a malformed datum option");
  }
  return { address: address.value, lovelace, assets, datum };
}

// MAP-12: the datum an output carries, as bytes, from its creating
// transaction: inline in the body, or the witness-set element whose
// BLAKE2b-256 is the output's datum hash.
export function datumOf(output: TxOutput, witnessDatums: Buffer[]): { kind: "none" | "unpublished" } | { kind: "inline" | "hash"; bytes: Buffer } {
  if (output.datum.kind === "none") return { kind: "none" };
  if (output.datum.kind === "inline") return { kind: "inline", bytes: output.datum.bytes };
  const hash = output.datum.hash;
  const found = witnessDatums.find((raw) => blake2b(raw, 32).equals(hash));
  return found === undefined ? { kind: "unpublished" } : { kind: "hash", bytes: found };
}

const BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
function polymod(values: number[]): number {
  const generator = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let check = 1;
  for (const value of values) {
    const top = check >>> 25;
    check = ((check & 0x1ffffff) << 5) ^ value;
    for (let i = 0; i < 5; i += 1) if ((top >>> i) & 1) check ^= generator[i];
  }
  return check >>> 0;
}

export function bech32(prefix: string, data: Buffer): string {
  const words: number[] = [];
  let [accumulator, bits] = [0, 0];
  for (const byte of data) {
    accumulator = (accumulator << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      words.push((accumulator >>> bits) & 31);
    }
  }
  if (bits > 0) words.push((accumulator << (5 - bits)) & 31);
  const expanded = [...[...prefix].map((c) => c.charCodeAt(0) >> 5), 0, ...[...prefix].map((c) => c.charCodeAt(0) & 31)];
  const check = polymod([...expanded, ...words, 0, 0, 0, 0, 0, 0]) ^ 1;
  const checksum = Array.from({ length: 6 }, (_, i) => (check >>> (5 * (5 - i))) & 31);
  return `${prefix}1${[...words, ...checksum].map((w) => BECH32[w]).join("")}`;
}

export type Registration = {
  own_pkh: Buffer;
  cold_vkey: Buffer;
  cold_signature: Buffer;
  sidechain_key: Buffer;
  sidechain_signature: Buffer;
  registration_utxo: OutputRef;
  aura: Buffer;
  grandpa: Buffer;
};

const isConstr0 = (d: PlutusData | undefined, atLeast: number): d is { constr: number; fields: PlutusData[] } =>
  d !== undefined && typeof d === "object" && !Buffer.isBuffer(d) && !Array.isArray(d) && d.constr === 0 && d.fields.length >= atLeast;
const asBytes = (d: PlutusData | undefined) => (Buffer.isBuffer(d) ? d : null);

// partner-chains plutus-data lib.rs plutus_data_version_and_payload: a list
// of exactly three whose third element is a u64.
function versionedParts(d: PlutusData) {
  if (!Array.isArray(d) || d.length !== 3 || typeof d[2] !== "bigint" || d[2] < 0n || d[2] >= 1n << 64n) return null;
  return { datum: d[0], appendix: d[1], version: d[2] };
}

function outputRef(d: PlutusData | undefined): OutputRef | null {
  if (!isConstr0(d, 2) || !isConstr0(d.fields[0], 1)) return null;
  const txHash = asBytes(d.fields[0].fields[0]);
  const index = d.fields[1];
  if (txHash === null || txHash.length !== 32 || typeof index !== "bigint" || index < 0n || index > 0xffffn) return null;
  return { tx_hash: txHash.toString("hex"), index: Number(index) };
}

// RegisterValidatorDatum::V0 as registered_candidates.rs decodes it, versioned or legacy.
export function decodeRegistration(d: PlutusData): Registration | null {
  const versioned = versionedParts(d);
  let fields: PlutusData[];
  let ownPkh: Buffer | null;
  let keys: [PlutusData, PlutusData];
  if (versioned !== null) {
    if (versioned.version !== 0n || !isConstr0(versioned.appendix, 6)) return null;
    fields = versioned.appendix.fields;
    ownPkh = asBytes(versioned.datum);
    keys = [fields[4], fields[5]];
  } else {
    if (!isConstr0(d, 7)) return null;
    fields = d.fields;
    ownPkh = asBytes(fields[4]);
    keys = [fields[5], fields[6]];
  }
  const ownership = fields[0];
  if (!isConstr0(ownership, 2)) return null;
  const parts = {
    cold_vkey: asBytes(ownership.fields[0]),
    cold_signature: asBytes(ownership.fields[1]),
    sidechain_key: asBytes(fields[1]),
    sidechain_signature: asBytes(fields[2]),
    registration_utxo: outputRef(fields[3]),
    aura: asBytes(keys[0]),
    grandpa: asBytes(keys[1]),
  };
  if (ownPkh === null || ownPkh.length !== 28 || parts.cold_vkey?.length !== 32) return null;
  if (Object.values(parts).includes(null)) return null;
  return { own_pkh: ownPkh, ...(parts as Omit<Registration, "own_pkh">) };
}

// The cross-chain keys of PermissionedCandidateDatums, versioned or legacy.
export function decodePermissioned(d: PlutusData): Buffer[] | null {
  const versioned = versionedParts(d);
  if (versioned !== null && versioned.version !== 0n) return null;
  const list = versioned === null ? d : versioned.appendix;
  if (!Array.isArray(list)) return null;
  const keys: Buffer[] = [];
  for (const entry of list) {
    if (!Array.isArray(entry) || entry.length !== 3 || !entry.every(Buffer.isBuffer)) return null;
    keys.push(entry[0] as Buffer);
  }
  return keys;
}

const utxoData = (ref: OutputRef) => con(0, con(0, Buffer.from(ref.tx_hash, "hex")), BigInt(ref.index));

// RegisterValidatorSignedMessage { genesis_utxo, sidechain_pub_key,
// registration_utxo } as its ToDatum makes it, encoded as minicbor does.
export const registrationMessage = (genesisUtxo: OutputRef, sidechainKey: Buffer, registrationUtxo: OutputRef) =>
  cborData(con(0, utxoData(genesisUtxo), sidechainKey, utxoData(registrationUtxo)));

export function registrationDatum(r: Registration): PlutusData {
  return [
    r.own_pkh,
    con(0, con(0, r.cold_vkey, r.cold_signature), r.sidechain_key, r.sidechain_signature, utxoData(r.registration_utxo), r.aura, r.grandpa),
    0n,
  ];
}

export const permissionedDatum = (candidates: { cross_chain: Buffer; aura: Buffer; grandpa: Buffer }[]): PlutusData =>
  [con(0), candidates.map((c) => [c.cross_chain, c.aura, c.grandpa]), 0n];
