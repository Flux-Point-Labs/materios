// The checker's refusals and its fixed-width encodings (ENC-1), shared by
// check.ts and check-delegators.ts.

import { blake2b } from "./blake2b.ts";

export const MAX_BLOCK = 2 ** 32 - 1;
export const MAX_AMOUNT = (1n << 63n) - 1n;
export const SLOT_MS = 6000n;

export class Refusal extends Error {}
export const refuse = (code: string): never => {
  throw new Refusal(code);
};

export const ascii = (text: string) => Buffer.from(text, "ascii").toString("hex");
export const hash = (hex: string, length: number) => blake2b(Buffer.from(hex, "hex"), length).toString("hex");
export const isHex = (value: unknown, length?: number): value is string =>
  typeof value === "string" && /^([0-9a-f]{2})*$/.test(value) && (length === undefined || value.length === length * 2);
export const isDecimal = (value: unknown): value is string => typeof value === "string" && /^(0|[1-9][0-9]*)$/.test(value);
export const isU32 = (value: unknown): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= MAX_BLOCK;

// ENC-1: a value outside its width has no encoding.
export function bytes(value: unknown, length: number): string {
  return isHex(value, length) ? value : refuse("no-encoding");
}

export function natural(value: unknown, max: bigint): bigint {
  const ok = typeof value === "number" ? Number.isSafeInteger(value) && value >= 0 : isDecimal(value);
  if (!ok || BigInt(value as number | string) > max) refuse("no-encoding");
  return BigInt(value as number | string);
}

export const be = (value: bigint, width: number) => value.toString(16).padStart(width * 2, "0");
export const u8 = (value: unknown) => be(natural(value, 0xffn), 1);
export const u32 = (value: unknown) => be(natural(value, 0xffffffffn), 4);
export const u64 = (value: unknown) => be(natural(value, MAX_AMOUNT), 8);
