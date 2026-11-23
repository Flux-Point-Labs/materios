import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { VECTOR_FILES, checkFile, checkVectors } from "./check.ts";

const DIR = join(import.meta.dirname, "vectors");
const load = (name: string) => JSON.parse(readFileSync(join(DIR, name), "utf8"));

type Path = (string | number)[];

function mutationsOf(value: unknown, path: Path, out: { path: Path; replacement: unknown }[]) {
  if (Array.isArray(value)) {
    out.push({ path, replacement: value.length === 0 ? ["00"] : value.slice(0, -1) });
    value.forEach((item, i) => mutationsOf(item, [...path, i], out));
  } else if (value !== null && typeof value === "object") {
    for (const [key, item] of Object.entries(value)) mutationsOf(item, [...path, key], out);
  } else if (typeof value === "string") {
    const flipped = /^[0-9a-f]+$/.test(value)
      ? (value[0] === "0" ? "1" : "0") + value.slice(1)
      : `${value}x`;
    out.push({ path, replacement: flipped });
  } else if (typeof value === "number") {
    out.push({ path, replacement: value + 1 });
  } else if (typeof value === "boolean") {
    out.push({ path, replacement: !value });
  } else {
    out.push({ path, replacement: 0 });
  }
}

function replaceAt(root: unknown, path: Path, replacement: unknown): unknown {
  if (path.length === 0) return replacement;
  const copy: any = Array.isArray(root) ? [...root] : { ...(root as object) };
  copy[path[0]] = replaceAt(copy[path[0]], path.slice(1), replacement);
  return copy;
}

test("the committed vectors pass the checker", () => {
  assert.deepEqual(checkVectors(DIR), []);
});

test("the committed vectors are exactly what the generator writes", async () => {
  const { buildVectors, serialize } = await import("./generate.ts");
  const built = buildVectors();
  assert.deepEqual(Object.keys(built).sort(), [...VECTOR_FILES].sort());
  for (const name of VECTOR_FILES) {
    assert.equal(readFileSync(join(DIR, name), "utf8"), serialize(built[name]), name);
  }
});

for (const name of VECTOR_FILES) {
  test(`${name}: changing any expected value is caught`, () => {
    const vectors = load(name);
    let mutants = 0;
    vectors.forEach((vector: { name: string; expected: unknown }, index: number) => {
      const found: { path: Path; replacement: unknown }[] = [];
      mutationsOf(vector.expected, [index, "expected"], found);
      for (const { path, replacement } of found) {
        const failures = checkFile(name, replaceAt(vectors, path, replacement));
        assert.notDeepEqual(failures, [], `${vector.name}: ${path.join(".")} survived`);
        mutants += 1;
      }
    });
    assert.ok(mutants > 0, "no expected values to mutate");
  });
}

test("a vector whose input was altered no longer matches its expected value", () => {
  const leaves = load("leaf.json");
  leaves[0].input.blocks += 1;
  assert.notDeepEqual(checkFile("leaf.json", leaves), []);

  const digests = load("digest.json");
  digests[0].input.period += 1;
  assert.notDeepEqual(checkFile("digest.json", digests), []);
});

test("coverage the spec requires cannot be dropped", () => {
  const withoutFive = load("tree.json").filter(
    (vector: { input: { leaves: unknown[] } }) => vector.input.leaves.length !== 5,
  );
  assert.match(checkFile("tree.json", withoutFive).join("\n"), /5 leaves/);

  const withoutTruncated = load("negative.json").filter(
    (vector: { expected: { refused?: string } }) => vector.expected.refused !== "proof-length",
  );
  assert.match(checkFile("negative.json", withoutTruncated).join("\n"), /proof-length/);

  assert.notDeepEqual(checkFile("leaf.json", []), []);
  assert.notDeepEqual(checkFile("unknown.json", []), []);
});

test("a missing vector file is a failure", () => {
  assert.match(checkVectors(join(DIR, "absent")).join("\n"), /leaf\.json/);
});

const named = (file: string, name: string) => {
  const vector = load(file).find((entry: { name: string }) => entry.name === name);
  assert.ok(vector, `${file} has no vector named ${name}`);
  return vector;
};
const without = (file: string, drop: (vector: any) => boolean) => checkFile(file, load(file).filter((vector: any) => !drop(vector))).join("\n");

test("ENC-10: the root digest binds period_eras and hold_blocks under the v2 tag", () => {
  const mainnet = named("digest.json", "period 7 with five leaves");
  const oneEra = named("digest.json", "the same statement under period_eras 1");
  const otherHold = named("digest.json", "the same statement under another holding delay");
  const tag = Buffer.from("MATERIOS-REWARD-ROOT-v2").toString("hex");
  for (const vector of [mainnet, oneEra, otherHold]) assert.ok(vector.expected.preimage.startsWith(tag), vector.name);
  assert.deepEqual({ ...oneEra.input, period_eras: 5 }, mainnet.input);
  assert.deepEqual({ ...otherHold.input, hold_blocks: 14400 }, mainnet.input);
  assert.equal(new Set([mainnet, oneEra, otherHold].map((vector) => vector.expected.digest)).size, 3);
});

test("PER-2 to PER-4: periods follow period_eras and hold_blocks", () => {
  assert.deepEqual(named("period.json", "bounds of period 7").expected, {
    first_block: 504001, last_block: 576000, first_era: 35, last_era: 39, hold_block: 590400,
  });
  assert.deepEqual(named("period.json", "period_eras 1: bounds of period 38").expected, {
    first_block: 547201, last_block: 561600, first_era: 38, last_era: 38, hold_block: 576000,
  });
  assert.match(without("period.json", (vector) => vector.input.period_eras === 1), /period_eras 1/);
});

test("POST-3 and AMT-3: a statement whose amounts all round to zero posts as an empty period", () => {
  const allZero = named("statement.json", "every amount rounds to zero");
  assert.equal(allZero.input.statement.leaf_count, 2);
  assert.equal(allZero.input.statement.total, "0");
  assert.equal(allZero.expected.posts, "empty");
  assert.match(without("statement.json", (vector) => vector.name === allZero.name), /all round to zero/);

  const posted = named("post.json", "every amount rounds to zero: no pot, the period advances");
  assert.equal(posted.expected.pot, null);
  assert.equal(posted.expected.next_period, posted.input.registry.next_period + 1);
  assert.equal(posted.expected.last_digest, allZero.expected.digest);
  assert.equal(named("post.json", "an empty period: no pot, the period advances").expected.pot, null);
});

test("ENC-1: a value that does not fit its width is refused as no-encoding", () => {
  const refused = load("leaf.json").filter((vector: any) => vector.expected.refused === "no-encoding");
  assert.ok(refused.length >= 3, "an amount, an index and a pool id outside their widths");
  assert.match(without("leaf.json", (vector) => vector.expected.refused === "no-encoding"), /no-encoding/);
});

test("HSH-4: the spec's eight small-order encodings are the keys the checker refuses by order", () => {
  const spec = readFileSync(join(import.meta.dirname, "../../docs/REWARD_CLAIM_SPEC.md"), "utf8");
  const listed = spec.split("The eight encodings of small order:")[1].split("```")[1].trim().split("\n").map((line) => line.trim());
  assert.equal(listed.length, 8);
  const base = "5866666666666666666666666666666666666666666666666666666666666666";
  const vectors = listed.map((vkey, i) => ({
    name: `small-order key ${i}`,
    input: { vkey, message: "", signature: base + "00".repeat(32) },
    expected: { valid: false, refused_by: "key-order" },
  }));
  assert.deepEqual(checkFile("ed25519.json", vectors).filter((failure) => !failure.includes("no signature refused by")), []);
});

test("HSH-4: every step of strict Ed25519 verification has a refused vector", () => {
  const vectors = load("ed25519.json");
  assert.match(without("ed25519.json", (vector) => vector.expected.refused_by === "r-order"), /r-order/);
  const lenient = vectors.filter((vector: any) => vector.input.zip215_accepts && !vector.expected.valid);
  assert.ok(lenient.length >= 3, "signatures ZIP-215 accepts and strict verification refuses");
  assert.ok(vectors.some((vector: any) => vector.expected.valid === true));
});

test("STM-4, STM-12, RCD-4 and MAP-1: a vector pins each check that another check could shadow", () => {
  const refusal = (file: string, name: string) => named(file, name).expected.refused;
  assert.equal(refusal("negative.json", "period_eras 1: a leaf over one era's blocks ahead of two leaves out of order"), "blocks-range");
  assert.equal(refusal("statement-file.json", "a statement with a key this version does not define has no file"), "not-canonical");
  assert.equal(refusal("negative.json", "a carried set whose committee does not hash to its digest"), "bad-record");
  assert.equal(refusal("negative.json", "a file whose first record carries the configuration but no set"), "bad-record");
  assert.equal(refusal("negative.json", "a set with no authorities"), "author-not-in-authority-set");
  assert.match(without("negative.json", (vector) => vector.expected.refused === "author-not-in-authority-set"), /author-not-in-authority-set/);
});

test("STM-12: statement files are two-space JSON with LF and one trailing newline", () => {
  for (const vector of load("statement-file.json").filter((entry: any) => entry.expected.text !== undefined)) {
    const { text } = vector.expected;
    assert.ok(text.endsWith("\n}\n") && !text.includes("\r") && !/[ \t]\n/.test(text), vector.name);
    assert.deepEqual(Object.keys(JSON.parse(text)).slice(0, 7), [
      "version", "genesis_hash", "registry_policy", "registry_name", "period_eras", "hold_blocks", "period",
    ]);
    assert.equal(JSON.parse(text).evidence.finalized_head.number, JSON.parse(text).evidence.last_block + JSON.parse(text).hold_blocks);
  }
  assert.match(without("negative.json", (vector) => vector.expected.refused === "not-canonical"), /not-canonical/);
});

test("RCD-1: the header hash is the block hash of a recorded Materios preprod block", () => {
  const real = named("record.json", "the header of Materios preprod block 2860018");
  assert.equal(real.input.header.number, 0x2ba3f2);
  assert.equal(real.expected.hash, "9dd0a2f4e3cea5ccb75800aeb9be6fafd860060567a5ed04918b14e42298336a");
});

test("section 9: datums, redeemers, value and time rules have vectors", () => {
  const types = new Set(load("plutus-data.json").map((vector: any) => vector.input.type));
  for (const type of ["address", "output-reference", "registry-datum", "registry-redeemer", "pot-datum", "pot-redeemer"]) {
    assert.ok(types.has(type), type);
  }
  const refusals = (file: string) => new Set(load(file).map((vector: any) => vector.expected.refused));
  for (const code of ["lovelace-removed", "asset-changed", "other-asset", "cmatra-mismatch"]) assert.ok(refusals("value.json").has(code), code);
  for (const code of ["unbounded", "validity-too-long", "not-open", "window-closed", "already-open", "not-expired", "not-effective", "already-effective"]) {
    assert.ok(refusals("time.json").has(code), code);
  }
  for (const code of ["bad-mint", "not-at-registry", "bad-version", "bad-parameters", "extra-asset"]) assert.ok(refusals("registry-mint.json").has(code), code);
  for (const code of ["wrong-period", "wrong-prev-digest"]) assert.ok(refusals("sequence.json").has(code), code);
});

test("POST-8, POST-10 and REG-1: no cap on a pot's lovelace, a cap on the treasury's share, a bound on guardians", () => {
  const capped = named("value.json", "treasury: a pot above MAX_POT_LOVELACE takes MAX_POT_LOVELACE and no more");
  assert.equal(BigInt(capped.input.before.lovelace) - BigInt(capped.input.after.lovelace), 5_000_000n);
  assert.ok(BigInt(capped.input.pot_lovelace) > 5_000_000n);
  assert.deepEqual(capped.expected, { accepted: true });
  assert.equal(named("value.json", "treasury: one lovelace more than MAX_POT_LOVELACE leaves").expected.refused, "treasury-lovelace");
  assert.equal(named("value.json", "treasury: one lovelace more than the pot holds leaves").expected.refused, "treasury-lovelace");
  assert.equal(named("value.json", "treasury: an empty period takes one lovelace").expected.refused, "treasury-lovelace");
  assert.deepEqual(named("registry-mint.json", "sixteen guardians").expected, { accepted: true });
  assert.equal(named("registry-mint.json", "more guardians than MAX_GUARDIANS").expected.refused, "bad-guardians");
});
