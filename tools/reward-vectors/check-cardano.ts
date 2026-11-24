// The checker's own reading of Cardano transactions (MAP-12), their datums
// and bech32 addresses. It works on hex text and on the detailed Plutus Data
// form, where the generator builds and reads buffers.

import { blake2b } from "./blake2b.ts";

export class Malformed extends Error {}
const fail = (why: string): never => {
  throw new Malformed(why);
};

export type Data = { constructor: number; fields: Data[] } | { int: string } | { bytes: string } | { list: Data[] } | { map: [Data, Data][] };

// A CBOR item over a hex string, with its span in hex characters.
type Node = {
  major: number;
  value: bigint;
  bytes?: string;
  children?: Node[];
  pairs?: [Node, Node][];
  inner?: Node;
  from: number;
  to: number;
};

function readNode(hex: string, from: number): Node {
  if (from + 2 > hex.length) fail("the CBOR ends early");
  const head = parseInt(hex.slice(from, from + 2), 16);
  const major = head >> 5;
  const low = head & 31;
  let at = from + 2;
  let value = BigInt(low);
  if (low >= 24 && low <= 27) {
    const width = 2 << (low - 24);
    if (at + width > hex.length) fail("the CBOR ends early");
    value = BigInt(`0x${hex.slice(at, at + width)}`);
    at += width;
  } else if (low > 27 && !(low === 31 && [2, 3, 4, 5].includes(major))) {
    fail(`CBOR head ${head} is not read here`);
  }
  const open = low === 31;
  const sequence = (count: bigint | null, step: (cursor: number) => Node): { children: Node[]; end: number } => {
    const children: Node[] = [];
    let cursor = at;
    for (let i = 0n; count === null ? hex.slice(cursor, cursor + 2) !== "ff" : i < count; i += 1n) {
      const child = step(cursor);
      children.push(child);
      cursor = child.to;
    }
    return { children, end: count === null ? cursor + 2 : cursor };
  };
  switch (major) {
    case 0:
    case 1:
    case 7:
      return { major, value, from, to: at };
    case 2:
    case 3: {
      if (open) {
        const { children, end } = sequence(null, (cursor) => readNode(hex, cursor));
        if (children.some((chunk) => chunk.major !== major)) fail("a chunk of another type");
        return { major, value, bytes: children.map((chunk) => chunk.bytes).join(""), from, to: end };
      }
      const end = at + 2 * Number(value);
      if (end > hex.length) fail("the CBOR ends early");
      return { major, value, bytes: hex.slice(at, end), from, to: end };
    }
    case 4: {
      const { children, end } = sequence(open ? null : value, (cursor) => readNode(hex, cursor));
      return { major, value, children, from, to: end };
    }
    case 5: {
      const pairs: [Node, Node][] = [];
      const { end } = sequence(open ? null : value, (cursor) => {
        const key = readNode(hex, cursor);
        const entry = readNode(hex, key.to);
        pairs.push([key, entry]);
        return { ...entry, from: cursor };
      });
      return { major, value, pairs, from, to: end };
    }
    default: {
      const inner = readNode(hex, at);
      return { major, value, inner, from, to: inner.to };
    }
  }
}

function readWhole(hex: string): Node {
  const node = readNode(hex, 0);
  if (node.to !== hex.length) fail("bytes after the CBOR item");
  return node;
}

// Plutus Data in the detailed form, from its CBOR.
export function dataOf(node: Node): Data {
  switch (node.major) {
    case 0:
      return { int: node.value.toString() };
    case 1:
      return { int: (-1n - node.value).toString() };
    case 2:
      return { bytes: node.bytes as string };
    case 4:
      return { list: (node.children as Node[]).map(dataOf) };
    case 5:
      return { map: (node.pairs as [Node, Node][]).map(([k, v]) => [dataOf(k), dataOf(v)]) };
    case 6: {
      const tag = Number(node.value);
      const inner = node.inner as Node;
      if (tag >= 121 && tag <= 127 && inner.major === 4) return { constructor: tag - 121, fields: (inner.children as Node[]).map(dataOf) };
      if (tag >= 1280 && tag <= 1400 && inner.major === 4) return { constructor: tag - 1273, fields: (inner.children as Node[]).map(dataOf) };
      if (tag === 102 && inner.major === 4 && inner.children?.length === 2) {
        const [alternative, fields] = inner.children;
        if (alternative.major === 0 && fields.major === 4) return { constructor: Number(alternative.value), fields: (fields.children as Node[]).map(dataOf) };
      }
      if ((tag === 2 || tag === 3) && inner.major === 2) {
        const magnitude = BigInt(`0x${inner.bytes || "0"}`);
        return { int: (tag === 2 ? magnitude : -1n - magnitude).toString() };
      }
      return fail(`tag ${tag} is not Plutus Data`);
    }
    default:
      return fail("not Plutus Data");
  }
}

export const datumData = (hex: string): Data => dataOf(readWhole(hex));

const field = (map: Node, key: number) =>
  map.major === 5 ? (map.pairs as [Node, Node][]).find(([k]) => k.major === 0 && k.value === BigInt(key))?.[1] : undefined;
const members = (node: Node | undefined): Node[] => {
  if (node === undefined) return [];
  const list = node.major === 6 && node.value === 258n ? (node.inner as Node) : node;
  return list.major === 4 ? (list.children as Node[]) : fail("not a list or a set");
};

export type Output = {
  address: string;
  policies: string[];
  datum: { option: "none" } | { option: "hash"; hash: string } | { option: "inline"; cbor: string };
};
export type Transaction = { id: string; inputs: string[]; outputs: Output[]; witnessDatums: string[] };

function outputOf(node: Node): Output {
  const parts = node.major === 4 ? (node.children as Node[]) : [field(node, 0), field(node, 1), field(node, 2)];
  const [address, value, datum] = parts;
  if (address?.major !== 2 || value === undefined) fail("an output with no address or value");
  const policies: string[] = [];
  if (value!.major === 4) {
    const assets = (value!.children as Node[])[1];
    if (assets?.major !== 5) fail("a value without its assets");
    for (const [policy] of assets.pairs as [Node, Node][]) policies.push(policy.bytes as string);
  } else if (value!.major !== 0) fail("a value that is neither coin nor coin and assets");
  let read: Output["datum"] = { option: "none" };
  if (datum?.major === 2) read = { option: "hash", hash: datum.bytes as string };
  else if (datum?.major === 4) {
    const [kind, content] = datum.children as Node[];
    if (kind.major === 0 && kind.value === 0n && content.major === 2) read = { option: "hash", hash: content.bytes as string };
    else if (kind.major === 0 && kind.value === 1n && content.major === 6 && content.value === 24n && content.inner?.major === 2) {
      read = { option: "inline", cbor: content.inner.bytes as string };
    } else fail("a datum option that is neither a hash nor inline");
  }
  return { address: address!.bytes as string, policies, datum: read };
}

// MAP-12: a transaction read from its own bytes. Its id is the BLAKE2b-256 of
// its body as encoded; a witness datum's hash is that of its own encoding.
export function transactionOf(hex: string): Transaction {
  const tx = readWhole(hex);
  if (tx.major !== 4 || (tx.children as Node[]).length < 2) fail("a transaction is a list of its body and witnesses");
  const [body, witnesses] = tx.children as Node[];
  if (body.major !== 5) fail("a transaction body is a map");
  const inputs = members(field(body, 0)).map((input) => {
    const [id, index] = input.children ?? [];
    if (input.major !== 4 || id?.major !== 2 || index?.major !== 0) fail("a malformed input");
    return `${id.bytes}#${index.value}`;
  });
  return {
    id: blake2b(Buffer.from(hex.slice(body.from, body.to), "hex"), 32).toString("hex"),
    inputs,
    outputs: members(field(body, 1)).map(outputOf),
    witnessDatums: witnesses.major === 5 ? members(field(witnesses, 4)).map((d) => hex.slice(d.from, d.to)) : [],
  };
}

export function datumCbor(tx: Transaction, output: Output): { kind: "none" | "unpublished" } | { kind: "inline" | "hash"; cbor: string } {
  if (output.datum.option === "none") return { kind: "none" };
  if (output.datum.option === "inline") return { kind: "inline", cbor: output.datum.cbor };
  const wanted = output.datum.hash;
  const preimage = tx.witnessDatums.find((d) => blake2b(Buffer.from(d, "hex"), 32).toString("hex") === wanted);
  return preimage === undefined ? { kind: "unpublished" } : { kind: "hash", cbor: preimage };
}

const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
// The payload of a bech32 address as hex, checksum checked.
export function bech32Bytes(text: string): string {
  const split = text.lastIndexOf("1");
  if (split < 1 || text !== text.toLowerCase()) fail("not a bech32 address");
  const prefix = text.slice(0, split);
  const values = [...text.slice(split + 1)].map((c) => CHARSET.indexOf(c));
  if (values.includes(-1) || values.length < 6) fail("not a bech32 address");
  let check = 1;
  for (const v of [...[...prefix].map((c) => c.charCodeAt(0) >> 5), 0, ...[...prefix].map((c) => c.charCodeAt(0) & 31), ...values]) {
    const top = check >>> 25;
    check = ((check & 0x1ffffff) << 5) ^ v;
    [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3].forEach((g, i) => {
      if ((top >>> i) & 1) check ^= g;
    });
  }
  if (check >>> 0 !== 1) fail("a bech32 checksum that does not hold");
  let bits = "";
  for (const v of values.slice(0, -6)) bits += v.toString(2).padStart(5, "0");
  return (bits.slice(0, bits.length - (bits.length % 8)).match(/.{8}/g) ?? []).map((b) => parseInt(b, 2).toString(16).padStart(2, "0")).join("");
}

export type Registration = {
  cold_vkey: string;
  cold_signature: string;
  sidechain_key: string;
  sidechain_signature: string;
  utxo: { tx_hash: string; index: number };
  aura: string;
  grandpa: string;
};

const bytesOf = (d: Data | undefined) => (d !== undefined && "bytes" in d ? d.bytes : null);
const fieldsOf = (d: Data | undefined, atLeast: number) =>
  d !== undefined && "constructor" in d && d.constructor === 0 && d.fields.length >= atLeast ? d.fields : null;

// The version and appendix of a versioned partner-chains datum: a list of
// exactly three whose last element is an integer that fits a u64.
function versionOf(d: Data): { datum: Data; appendix: Data; version: bigint } | null {
  if (!("list" in d) || d.list.length !== 3) return null;
  const last = d.list[2];
  if (!("int" in last)) return null;
  const version = BigInt(last.int);
  return version >= 0n && version < 1n << 64n ? { datum: d.list[0], appendix: d.list[1], version } : null;
}

export function registrationOf(d: Data): Registration | null {
  const versioned = versionOf(d);
  let fields: Data[] | null;
  let ownKeyHash: string | null;
  let keyFields: [Data | undefined, Data | undefined];
  if (versioned === null) {
    fields = fieldsOf(d, 7);
    ownKeyHash = bytesOf(fields?.[4]);
    keyFields = [fields?.[5], fields?.[6]];
  } else {
    if (versioned.version !== 0n) return null;
    fields = fieldsOf(versioned.appendix, 6);
    ownKeyHash = bytesOf(versioned.datum);
    keyFields = [fields?.[4], fields?.[5]];
  }
  if (fields === null || ownKeyHash?.length !== 56) return null;
  const ownership = fieldsOf(fields[0], 2);
  const utxo = fieldsOf(fields[3], 2);
  const txHash = bytesOf(fieldsOf(utxo?.[0], 1)?.[0]);
  const indexField = utxo?.[1];
  const index = indexField !== undefined && "int" in indexField ? BigInt(indexField.int) : -1n;
  const coldKey = bytesOf(ownership?.[0]);
  const parts = [coldKey, bytesOf(ownership?.[1]), bytesOf(fields[1]), bytesOf(fields[2]), bytesOf(keyFields[0]), bytesOf(keyFields[1])];
  if (parts.includes(null) || coldKey?.length !== 64 || txHash?.length !== 64 || index < 0n || index > 65535n) return null;
  const [cold_vkey, cold_signature, sidechain_key, sidechain_signature, aura, grandpa] = parts as string[];
  return { cold_vkey, cold_signature, sidechain_key, sidechain_signature, utxo: { tx_hash: txHash, index: Number(index) }, aura, grandpa };
}

export function permissionedKeysOf(d: Data): string[] | null {
  const versioned = versionOf(d);
  if (versioned !== null && versioned.version !== 0n) return null;
  const list = versioned === null ? d : versioned.appendix;
  if (!("list" in list)) return null;
  const keys: string[] = [];
  for (const entry of list.list) {
    if (!("list" in entry) || entry.list.length !== 3) return null;
    const [cross, aura, grandpa] = entry.list.map(bytesOf);
    if (cross === null || aura === null || grandpa === null) return null;
    keys.push(cross);
  }
  return keys;
}
