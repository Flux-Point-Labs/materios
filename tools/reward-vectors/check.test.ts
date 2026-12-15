import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { VECTOR_FILES, checkFile, checkVectors, postQuorumHolds } from "./check.ts";
import { blake2b } from "./blake2b.ts";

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
  const { buildVectors, buildFiles, serialize } = await import("./generate.ts");
  const built = buildVectors();
  assert.deepEqual(Object.keys(built).sort(), [...VECTOR_FILES].sort());
  for (const name of VECTOR_FILES) {
    assert.equal(readFileSync(join(DIR, name), "utf8"), serialize(built[name]), name);
  }
  const files = buildFiles();
  assert.ok(Object.keys(files).length > 0);
  for (const [path, text] of Object.entries(files)) assert.equal(readFileSync(join(DIR, path), "utf8"), text, path);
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
  assert.equal(BigInt(capped.input.inputs[0].lovelace) - BigInt(capped.input.outputs[0].value.lovelace), 5_000_000n);
  assert.ok(BigInt(capped.input.pot_lovelace) > 5_000_000n);
  assert.deepEqual(capped.expected, { accepted: true });
  assert.equal(named("value.json", "treasury: one lovelace more than MAX_POT_LOVELACE leaves").expected.refused, "treasury-lovelace");
  assert.equal(named("value.json", "treasury: one lovelace more than the pot holds leaves").expected.refused, "treasury-lovelace");
  assert.deepEqual(named("registry-mint.json", "sixteen guardians").expected, { accepted: true });
  assert.equal(named("registry-mint.json", "more guardians than MAX_GUARDIANS").expected.refused, "bad-guardians");
});

test("POST-2 and POST-3: each refused post carries a quorum that verifies over its own fields", () => {
  for (const name of ["more leaves than MAX_LEAVES", "a total above the cap", "no leaves but a total", "no leaves but a root that is not the empty hash"]) {
    assert.equal(postQuorumHolds(named("post.json", name).input), true, name);
  }
  assert.equal(postQuorumHolds(named("post.json", "signatures made for the period after").input), false);
});

test("POST-9: no treasury vector describes a post without a pot", () => {
  const treasury = load("value.json").filter((vector: any) => vector.input.rule === "treasury");
  assert.ok(treasury.length >= 5);
  for (const vector of treasury) assert.notEqual(BigInt(vector.input.pot_lovelace), 0n, vector.name);
  const withEmpty = [...load("value.json"), { ...treasury[0], name: "a post without a pot", input: { ...treasury[0].input, pot_lovelace: "0" } }];
  assert.match(checkFile("value.json", withEmpty).join("\n"), /POST-9/);
});

test("HSH-5: secp256k1 by recovery over BLAKE2b-256, high s accepted, every refusal step", () => {
  const vectors = load("secp256k1.json");
  const refusedBy = new Set(vectors.map((vector: any) => vector.expected.refused_by));
  for (const step of ["key-length", "signature-length", "r-range", "s-range", "no-point", "other-key"]) assert.ok(refusedBy.has(step), step);
  assert.deepEqual(named("secp256k1.json", "the same signature with s replaced by n - s").expected, { valid: true });
  assert.deepEqual(named("secp256k1.json", "the sidechain signature of a Materios preprod registration").expected, { valid: true });
  assert.equal(named("secp256k1.json", "a signature over the SHA-256 of the message").expected.refused_by, "other-key");
  assert.match(without("secp256k1.json", (vector) => vector.expected.refused_by === "no-point"), /no-point/);
});

test("MAP-9 and HSH-6: real preprod seals verify under the substrate context; a tampered header does not", () => {
  const real = load("seal.json").filter((vector: any) => vector.name.startsWith("Materios preprod block"));
  assert.ok(real.length >= 3);
  assert.ok(new Set(real.map((vector: any) => vector.input.author)).size >= 3, "seals of three authorities");
  for (const vector of real) assert.equal(vector.expected.valid, true, vector.name);
  assert.equal(named("seal.json", "a preprod header whose state root was changed").expected.refused_by, "equation");
  for (const step of ["not-marked", "s-range", "key-encoding", "equation"]) {
    assert.ok(load("seal.json").some((vector: any) => vector.expected.refused_by === step), step);
  }
  assert.ok(load("seal.json").some((vector: any) => vector.expected.refused === "bad-seal"));
});

test("MAP-3, MAP-10 and MAP-12: inline and hash datums, bytes that do not match and bytes that are not there", () => {
  const preprod = named("registration.json", "the registration of Materios preprod seat 74379dc2");
  assert.equal(preprod.expected.datum, "inline");
  assert.equal(preprod.expected.pool_id, "9dad1298e000107e55a0efbd8b6fc5c0be08901303b25dbfb89dbe71");
  assert.equal(preprod.expected.valid, true);
  assert.equal(named("registration.json", "an inline registration").expected.valid, true);
  assert.deepEqual(
    { datum: named("registration.json", "a registration by datum hash, its preimage in the creating transaction").expected.datum, valid: true },
    { datum: "hash", valid: true },
  );
  assert.deepEqual(named("registration.json", "a transaction whose body does not hash to the transaction id").expected, { refused: "datum-unavailable" });
  assert.deepEqual(named("registration.json", "the creating transaction cannot be had").expected, { refused: "datum-unavailable" });
  assert.deepEqual(named("registration.json", "a datum hash whose preimage no witness carries").expected, { datum: "unpublished" });
  const permissioned = named("registration.json", "the permissioned candidates of Materios preprod");
  assert.ok(permissioned.expected.keys.includes("03f2c1c50d62f023c637afe79996843157c6914e929605cde3c53de47a6896fc0e"));
  const steps = new Set(load("registration.json").map((vector: any) => vector.expected.refused_by));
  for (const step of ["datum", "aura-key", "grandpa-key", "sidechain-key", "cold-signature", "sidechain-signature", "registration-utxo"]) {
    assert.ok(steps.has(step), step);
  }
  assert.equal(named("registration.json", "a 31-byte Aura key, a bad cold-key signature and an unspent registration UTxO").expected.refused_by, "aura-key");
  assert.equal(named("registration.json", "a bad cold-key signature and a bad sidechain signature").expected.refused_by, "cold-signature");
  assert.equal(named("registration.json", "a bad sidechain signature and an unspent registration UTxO").expected.refused_by, "sidechain-signature");
});

test("DIF-1 to DIF-3: the synthetic period is one canonical statement from its record files and transactions", () => {
  const [fixture] = load("period-fixture.json");
  const statement = JSON.parse(fixture.expected.text);
  assert.equal(statement.period_eras, 1);
  assert.equal(statement.hold_blocks, 2);
  assert.equal(statement.evidence.finalized_head.number, 14402);
  assert.deepEqual(fixture.input.records.map((file: any) => file.path), ["period-fixture/records-0000000001.jsonl", "period-fixture/records-0000014401.jsonl"]);
  for (const file of fixture.input.records) {
    assert.equal(blake2b(readFileSync(join(DIR, file.path)), 32).toString("hex"), file.blake2b, file.path);
  }
  assert.ok(statement.leaves.length >= 2 && statement.evidence.blocks_unpaid > 0);
  const altered = { ...fixture, input: { ...fixture.input, records: [{ ...fixture.input.records[0], blake2b: "00".repeat(32) }, fixture.input.records[1]] } };
  assert.notDeepEqual(checkFile("period-fixture.json", [altered]), []);
});

test("section 11: the vector table counts every file", () => {
  const spec = readFileSync(join(import.meta.dirname, "../../docs/REWARD_CLAIM_SPEC.md"), "utf8");
  const table = spec.split("## 11. Vectors")[1].split("## 12.")[0];
  let total = 0;
  for (const name of VECTOR_FILES) {
    const row = table.split("\n").find((line) => line.startsWith(`| \`${name}\` |`));
    assert.ok(row, `no row for ${name}`);
    const count = Number(row.split("|")[2].trim());
    assert.equal(count, load(name).length, name);
    total += count;
  }
  assert.match(table, new RegExp(`${total} vectors in ${VECTOR_FILES.length} files`));
});

test("MAP-9 and DIF-2: one bad seal inside the period refuses the whole period", async () => {
  const { fixtureFilesWithBadSeal } = await import("./generate.ts");
  const [fixture] = load("period-fixture.json");
  const dir = mkdtempSync(join(tmpdir(), "reward-fixture-"));
  try {
    const files = fixtureFilesWithBadSeal();
    for (const [path, text] of Object.entries(files)) {
      mkdirSync(dirname(join(dir, path)), { recursive: true });
      writeFileSync(join(dir, path), text);
    }
    const records = fixture.input.records.map((file: any) => ({ ...file, blake2b: blake2b(Buffer.from(files[file.path]), 32).toString("hex") }));
    const refused = { ...fixture, input: { ...fixture.input, records }, expected: { refused: "bad-seal" } };
    assert.deepEqual(checkFile("period-fixture.json", [refused], dir), []);
  } finally {
    rmSync(dir, { recursive: true });
  }
});

const refusalsOf = (file: string) => new Set(load(file).map((vector: any) => vector.expected.refused));

test("F1 (POST-10, EXP-3, CAN-4): an output paid to the treasury carries no datum and no reference script", () => {
  const refused = refusalsOf("value.json");
  for (const code of ["treasury-datum", "treasury-reference-script", "return-datum", "return-reference-script"]) assert.ok(refused.has(code), code);
  assert.equal(named("value.json", "treasury: the change output carries a datum hash").expected.refused, "treasury-datum");
  assert.equal(named("value.json", "return: an expired pot's output carries a datum hash").expected.refused, "return-datum");
  assert.deepEqual(named("value.json", "return: the pot's whole value back to the treasury").expected, { accepted: true });
});

test("F3 (POST-10, POST-13, EXP-3): treasury values hold lovelace and cMATRA only, and a post spends a bounded number of them", () => {
  const refused = refusalsOf("value.json");
  for (const code of ["treasury-input-asset", "treasury-output-asset", "treasury-cmatra", "too-many-treasury-inputs", "too-many-treasury-outputs", "return-asset", "pot-asset"]) {
    assert.ok(refused.has(code), code);
  }
  assert.equal(named("value.json", "treasury: a junk asset in the change output").expected.refused, "treasury-output-asset");
  assert.equal(named("value.json", "treasury: an input that holds a junk asset").expected.refused, "treasury-input-asset");
  assert.deepEqual(named("value.json", "treasury: MAX_TREASURY_INPUTS inputs into one output").expected, { accepted: true });
});

test("F2 (POST-12): a period is posted no earlier than its hold block could have been made", () => {
  for (const eras of [5, 1]) {
    const at = named("time.json", `post-clock: period_eras ${eras}, lower bound at the earliest time`);
    const early = named("time.json", `post-clock: period_eras ${eras}, lower bound one millisecond early`);
    assert.deepEqual(at.expected, { accepted: true });
    assert.deepEqual(early.expected, { refused: "too-early" });
    assert.equal(BigInt(at.input.lo) - BigInt(early.input.lo), 1n);
    assert.equal(at.input.period_eras, eras);
  }
  assert.deepEqual(named("time.json", "post-chain: one validity window posts one period and refuses the next").expected, { posted: 1 });
  assert.ok(named("time.json", "post-chain: a backlog whose periods have all ended posts at once").expected.posted >= 5);
});

test("F2 (REG-1, section 9.1): the registry datum carries the chain clock and is version 3", () => {
  const datum = named("plutus-data.json", "the registry datum at mint");
  assert.equal(datum.expected.data.fields.length, 23);
  assert.equal(datum.expected.data.fields[0].int, "3");
  assert.equal(datum.input.value.slot_ms, "6000");
  for (const code of ["bad-clock", "bad-version"]) assert.ok(refusalsOf("registry-mint.json").has(code), code);
});

test("DEP-4: chain_start_ms is exactly one slot before the slot of Materios block 1", () => {
  const exact = named("deployment.json", "clock: chain_start_ms one slot before block 1's slot");
  const early = named("deployment.json", "clock: chain_start_ms one slot early");
  const zero = named("deployment.json", "clock: chain_start_ms 0");
  assert.deepEqual(exact.expected, { accepted: true });
  assert.equal(BigInt(exact.input.chain_start_ms), (BigInt(exact.input.block_1_slot) - 1n) * 6000n);
  assert.equal(BigInt(exact.input.chain_start_ms) - BigInt(early.input.chain_start_ms), 6000n);
  assert.equal(zero.input.chain_start_ms, "0");
  for (const vector of [early, zero]) assert.deepEqual(vector.expected, { refused: "wrong-chain-start" }, vector.name);
  assert.deepEqual(named("deployment.json", "clock: chain_start_ms one millisecond late").expected, { refused: "wrong-chain-start" });
  assert.deepEqual(named("deployment.json", "clock: a slot length other than SLOT_MS").expected, { refused: "wrong-slot-ms" });
});

test("DEP-4: an early clock lets one validity window push next_period decades ahead", () => {
  const exact = named("deployment.json", "window: the exact clock posts one period");
  const zero = named("deployment.json", "window: chain_start_ms 0 posts thousands of periods");
  assert.equal(exact.input.lo, zero.input.lo);
  assert.deepEqual(exact.expected, { posted: 1, next_period: exact.input.next_period + 1 });
  assert.ok(zero.expected.posted >= 1000, "thousands of periods");
  const reached = BigInt(exact.input.chain_start_ms) + BigInt((zero.expected.next_period + 1) * 5 * 14400 + 14400) * 6000n;
  assert.ok((reached - BigInt(zero.input.lo)) / (365n * 86_400_000n) >= 20n, "the next period an honest quorum can post is decades away");
});

test("DEP-8: the delays leave the guardians time to act and bound the claim window", () => {
  assert.deepEqual(named("deployment.json", "delays: the OPEN-3 defaults").expected, { accepted: true });
  assert.deepEqual(named("deployment.json", "delays: every delay at its bound").expected, { accepted: true });
  assert.deepEqual(named("deployment.json", "delays: a claim delay one millisecond short").expected, { refused: "claim-delay-short" });
  assert.deepEqual(named("deployment.json", "delays: a claim window of zero").expected, { refused: "claim-window" });
  assert.deepEqual(named("deployment.json", "delays: a claim window one millisecond over").expected, { refused: "claim-window" });
  assert.deepEqual(named("deployment.json", "delays: a rotation delay one millisecond short").expected, { refused: "rotation-delay-short" });
});

test("FND-3 and DEP-10: a top-up never takes the treasury past tranche_periods times period_cap", () => {
  const full = named("deployment.json", "top-up: to exactly the tranche");
  assert.equal(BigInt(full.expected.held_after), BigInt(full.input.tranche_periods) * BigInt(full.input.period_cap));
  assert.deepEqual(named("deployment.json", "top-up: one base unit past the tranche").expected, { refused: "tranche-exceeded" });
  const pot = named("deployment.json", "top-up: an open pot's remainder counts toward the tranche");
  assert.ok(pot.input.pots.length > 0);
  assert.deepEqual(pot.expected, { refused: "tranche-exceeded" });
  assert.deepEqual(named("deployment.json", "top-up: an output below period_cap").expected, { refused: "top-up-output-small" });
  assert.deepEqual(named("deployment.json", "top-up: more outputs than MAX_TREASURY_INPUTS").expected, { refused: "too-many-top-up-outputs" });
  const mainnet = named("deployment.json", "top-up: the mainnet tranche of 18 periods at six decimals");
  assert.equal(mainnet.input.period_cap, (432_000n * 10n ** 6n).toString());
  assert.equal(mainnet.expected.held_after, (7_776_000n * 10n ** 6n).toString());
});

test("DEP-4: 5 × period_cap = 6 × rate × period_blocks, which leaves the room of DLG-12", () => {
  const cap = (name: string) => named("deployment.json", `cap: ${name}`);
  const mainnet = cap("mainnet, 432 000 cMATRA a period at 5 a block, six decimals");
  assert.deepEqual([mainnet.input.rate, mainnet.input.period_cap, mainnet.input.period_eras], [(5n * 10n ** 6n).toString(), (432_000n * 10n ** 6n).toString(), 5]);
  assert.deepEqual(mainnet.expected, { accepted: true });
  assert.deepEqual(cap("period_eras 1 at the same rate").expected, { accepted: true });
  assert.deepEqual(cap("revision 3.1's cap, the rate times the period's blocks").expected, { refused: "wrong-cap" });
  assert.deepEqual(cap("one base unit above").expected, { refused: "wrong-cap" });
});

test("ENC-2 and ENC-15: kind 0x02 is the delegator leaf of a stake credential, and 0x03 is reserved", () => {
  const key = named("leaf.json", "a delegator leaf with a stake key");
  assert.equal(key.expected.encoding.length, 42 * 2);
  assert.equal(key.expected.encoding.slice(0, 12), "020000000501");
  assert.equal(key.expected.encoding.slice(12, 68), key.input.credential.slice(2));
  assert.equal(named("leaf.json", "a delegator leaf with a stake script").expected.encoding.slice(10, 12), "02");
  assert.deepEqual(named("leaf.json", "the reserved attestor kind 3 has no encoding").expected, { refused: "reserved-kind" });
  assert.deepEqual(named("leaf.json", "a credential tag that is neither key nor script has no encoding").expected, { refused: "no-encoding" });
  const mixed = named("tree.json", "two pool leaves and three delegator leaves");
  assert.deepEqual(mixed.input.leaves.map((leaf: { kind: number }) => leaf.kind), [1, 1, 2, 2, 2]);
});

test("TRM-1 and TRM-2: one fee mode per pool, a flat fee never below 2.5% nor above the amount, margin 250 by default", () => {
  const fee = (name: string) => named("terms.json", name);
  const floor = fee("fee: flat below the 2.5% floor pays the floor");
  assert.equal(BigInt(floor.expected.fee), (BigInt(floor.input.amount) * 250n) / 10000n);
  assert.ok(BigInt(floor.input.value) < BigInt(floor.expected.fee));
  const capped = fee("fee: flat above the amount takes the whole amount");
  assert.equal(capped.expected.fee, capped.input.amount);
  const wide = fee("fee: margin 9999 on MAX_AMOUNT, past 64 bits");
  assert.equal(BigInt(wide.expected.fee), (((1n << 63n) - 1n) * 9999n) / 10000n);
  assert.deepEqual(fee("fee: margin 249 is below MIN_MARGIN_BPS").expected, { refused: "value-range" });
  assert.deepEqual(fee("fee: margin 10001 is above MAX_MARGIN_BPS").expected, { refused: "value-range" });
  assert.deepEqual(fee("in force: a pool that never declared has margin 250").expected, { mode: 0, value: "250", declaration: null });
});

test("TRM-1: a flat fee above one period's amount takes all of it, and the next period starts clean", () => {
  const { input, expected } = named("terms.json", "fees: a flat fee above one period's amount takes all of it, and the next period starts clean");
  const flat = BigInt(input.value);
  const [first, second] = expected.periods;
  assert.ok(flat > BigInt(input.amounts[0]));
  assert.deepEqual(first, { amount: input.amounts[0], fee: input.amounts[0], after_fee: "0" });
  assert.ok(BigInt(input.amounts[1]) > flat && flat > (BigInt(input.amounts[1]) * 250n) / 10000n);
  assert.deepEqual(second, { amount: input.amounts[1], fee: input.value, after_fee: (BigInt(input.amounts[1]) - flat).toString() });
});

test("TRM-8 and TRM-10: at one period and sequence the earliest position wins, so a replayed declaration never changes the terms in force", () => {
  const resolved = (name: string) => named("terms.json", `resolve: ${name}`);
  const later = resolved("an older period's declaration copied after a newer one fails check 4, and the newer terms stand");
  assert.deepEqual(later.expected.verdicts.at(-1), { valid: false, refused_by: "period" });
  assert.equal(later.input.outputs.at(-1).datum.cbor, later.input.outputs[0].datum.cbor);
  assert.equal(later.expected.declaration, 1);
  assert.equal(later.expected.value, later.expected.verdicts[1].value);

  const lower = resolved("a lower sequence copied later in its own period loses to the newer declaration");
  assert.equal(lower.input.outputs.at(-1).datum.cbor, lower.input.outputs[0].datum.cbor);
  assert.equal(lower.expected.verdicts.at(-1).valid, true);
  assert.equal(lower.expected.declaration, 1);

  const identical = resolved("an identical copy in the same period changes nothing");
  assert.equal(identical.input.outputs[1].datum.cbor, identical.input.outputs[0].datum.cbor);
  assert.equal(identical.expected.declaration, 0);

  for (const [name, copiedIndex] of [
    ["two declarations of one sequence in one period: the first posted wins, and a copy of it changes nothing", 0],
    ["two declarations of one sequence in one period: a copy of the second changes nothing, and the first stands", 1],
  ] as const) {
    const reused = resolved(name);
    const [first, second, copy] = reused.input.outputs;
    assert.equal(copy.datum.cbor, reused.input.outputs[copiedIndex].datum.cbor);
    assert.notEqual(first.datum.cbor, second.datum.cbor);
    assert.equal(reused.expected.verdicts[0].sequence, reused.expected.verdicts[1].sequence);
    assert.equal(reused.expected.declaration, 0);
    assert.notEqual(reused.expected.value, reused.expected.verdicts[1].value);
  }

  const early = resolved("posted before the period it names it is refused, and a copy posted in that period counts");
  assert.equal(early.input.outputs[1].datum.cbor, early.input.outputs[0].datum.cbor);
  assert.deepEqual(early.expected.verdicts[0], { valid: false, refused_by: "period" });
  assert.equal(early.expected.declaration, 1);

  const late = resolved("signed for q and landed in q + 1, it is refused and the earlier terms stand");
  assert.deepEqual(late.expected.verdicts[1], { valid: false, refused_by: "period" });
  assert.equal(late.expected.declaration, 0);
  const again = resolved("signed again for q + 1, the new terms apply three epochs after they land");
  assert.equal(again.expected.declaration, 2);
  assert.equal(again.expected.verdicts[2].epoch + 3, firstBlockEpoch(again));
});

test("TRM-8: terms apply from the first period whose first block is three Cardano epochs after the declaration, so a delegator who leaves at once is never trapped", () => {
  const notYet = named("terms.json", "resolve: margin 10000 one second before T_p, just after an epoch boundary: p + 2 keeps the old terms");
  const applies = named("terms.json", "resolve: margin 10000 one second before T_p, just after an epoch boundary: in force from p + 4");
  for (const vector of [notYet, applies]) {
    const [output] = vector.input.outputs;
    const landing = vector.expected.verdicts[0].landing;
    assert.equal(BigInt(output.time_ms), BigInt(vector.input.snapshot_times[landing]) - 1000n);
    const e = vector.expected.verdicts[0].epoch;
    assert.equal(e, epochAt(BigInt(output.time_ms), vector.input.clock));
    assert.ok(epochAt(BigInt(output.time_ms) - 12_000n, vector.input.clock) < e, "an epoch boundary lies just before the declaration");
  }
  assert.equal(notYet.input.period, notYet.expected.verdicts[0].landing + 2);
  assert.equal(notYet.expected.declaration, null);
  assert.ok(firstBlockEpoch(notYet) < notYet.expected.verdicts[0].epoch + 3);
  assert.equal(applies.input.period, applies.expected.verdicts[0].landing + 4);
  assert.equal(applies.expected.declaration, 0);
  assert.equal(firstBlockEpoch(applies), applies.expected.verdicts[0].epoch + 3);
});

test("TRM-6 and TRM-7: a declaration is bound to the registrations it verified against and gives the default once they are spent", () => {
  const restore = named("terms.json", "resolve: a stolen key's margin 10000 at the greatest sequence gives the default once the operator rotates, and a restore in the same period does not outrank it");
  const [thief, operator] = restore.expected.verdicts;
  assert.equal(thief.sequence, 2 ** 32 - 1);
  assert.equal(operator.sequence, 2 ** 32 - 1);
  assert.equal(thief.valid && operator.valid, true);
  assert.ok(BigInt(thief.ends_ms) <= BigInt(restore.input.snapshot_times[restore.input.period]));
  assert.equal(operator.ends_ms, null);
  assert.deepEqual([restore.expected.value, restore.expected.declaration], ["250", null]);
  const later = named("terms.json", "resolve: a stolen key's margin 10000 at the greatest sequence: the operator's declaration in a later period takes over three epochs after it lands");
  assert.equal(later.input.outputs[0].datum.cbor, restore.input.outputs[0].datum.cbor);
  assert.equal(later.expected.verdicts[2].landing, later.expected.verdicts[0].landing + 1);
  assert.equal(later.expected.verdicts[2].epoch + 3, firstBlockEpoch(later));
  assert.deepEqual([later.expected.value, later.expected.declaration], [later.expected.verdicts[2].value, 2]);
  const spentBy = named("terms.json", "in force: a declaration whose registration was spent at or before the period's snapshot gives the default");
  assert.deepEqual(spentBy.expected, { mode: 0, value: "250", declaration: null });
  assert.equal(named("terms.json", "in force: a registration spent after the period's snapshot still counts").expected.declaration, 1);
  const sameSpent = named("terms.json", "declaration: a registration spent in the declaration's own transaction still binds it");
  assert.equal(sameSpent.expected.valid, true);
  assert.equal(sameSpent.expected.ends_ms, sameSpent.input.declaration.time_ms);
  assert.equal(named("terms.json", "declaration: a registration created in the declaration's own transaction does not bind it").expected.refused_by, "not-registered");
});

test("TRM-8: a spend of the registrations that bind the selected declaration gives the default and never restores an older declaration", () => {
  const restored = named("terms.json", "in force: a spend never restores an older declaration: with the newest one's registrations spent, the pool has the default");
  const [older, newest] = restored.input.declarations;
  assert.deepEqual([older.value, older.ends_ms, newest.ends_ms], ["10000", null, restored.input.snapshot_ms]);
  assert.ok(older.landing < newest.landing && newest.epoch + 3 <= restored.input.epoch);
  assert.deepEqual(restored.expected, { mode: 0, value: "250", declaration: null });

  const resolved = (name: string) => named("terms.json", `resolve: two registrations of one cold key: ${name}`);
  const before = resolved("spending the newer declaration's a second before T_p gives the default, not the older margin of 10000");
  const snapshot = (vector: any) => BigInt(vector.input.snapshot_times[vector.input.period]);
  const [high, low] = before.expected.verdicts;
  assert.deepEqual([high.value, high.ends_ms, low.value], ["10000", null, "300"]);
  assert.ok(high.landing < low.landing);
  for (const verdict of [high, low]) assert.ok(verdict.epoch + 3 <= firstBlockEpoch(before), "both declarations have had their notice");
  assert.equal(BigInt(low.ends_ms), snapshot(before) - 1000n);
  const spent = before.input.registrations.find((r: any) => r.spent !== null && BigInt(r.spent.time_ms) === snapshot(before) - 1000n);
  const remade = before.input.registrations.find((r: any) => r.cross_chain_key === spent.cross_chain_key && r.spent === null);
  assert.deepEqual([remade.cold_vkey, remade.created.slice(0, 2)], [spent.cold_vkey, spent.spent.position], "the spending transaction registers the key again");
  assert.deepEqual([before.expected.value, before.expected.declaration], ["250", null]);

  const held = resolved("spent a second after T_p, the newer declaration holds for p");
  assert.equal(BigInt(held.expected.verdicts[1].ends_ms), snapshot(held) + 1000n);
  assert.deepEqual([held.expected.value, held.expected.declaration], ["300", 1]);
  const next = resolved("spent a second after T_p, the pool has the default from p + 1");
  assert.deepEqual(next.input.outputs, held.input.outputs);
  assert.equal(next.input.period, held.input.period + 1);
  assert.deepEqual([next.expected.value, next.expected.declaration], ["250", null]);

  const poolOf = (r: any) => blake2b(Buffer.from(r.cold_vkey, "hex"), 28).toString("hex");
  const two = named("terms.json", "resolve: a declaration bound by two registrations counts while one of them is unspent at T_p");
  const [bound] = two.expected.verdicts;
  const spends = two.input.registrations.filter((r: any) => poolOf(r) === bound.pool_id && r.spent !== null).map((r: any) => BigInt(r.spent.time_ms));
  assert.equal(spends.length, 2);
  assert.ok(spends.some((t: bigint) => t <= snapshot(two)) && spends.some((t: bigint) => t > snapshot(two)), "one binder spent before T_p and one after");
  assert.equal(BigInt(bound.ends_ms), spends.reduce((a: bigint, b: bigint) => (a > b ? a : b)));
  assert.deepEqual([two.expected.value, two.expected.declaration], ["600", 0]);
  const three = named("terms.json", "declaration: bound by three registrations, two of them spent later, it has no end while the third stands");
  assert.equal(three.input.registrations.filter((r: any) => poolOf(r) === three.expected.pool_id).length, 3);
  assert.deepEqual([three.expected.valid, three.expected.ends_ms], [true, null]);
});

test("BLD-17: the declaration window opens after T_{q-1} and closes by a bound from the finalized head that holds after missed slots", () => {
  const window = (name: string) => named("terms.json", `window: ${name}`);
  const plain = window("no missed slots: the window closes at the slot of the period's last block");
  const slotOfLast = BigInt(plain.input.finalized_slot) + BigInt(plain.input.last_block - plain.input.finalized_number);
  assert.equal(BigInt(plain.expected.hi_ms), slotOfLast * 6000n);
  assert.equal(BigInt(plain.expected.lo_ms), BigInt(plain.input.previous_snapshot_ms) + 1n);
  const missed = window("155 329 missed slots, as preprod had on 2026-12-15: the window still opens");
  const blockOneSlot = BigInt(missed.input.finalized_slot) - BigInt(missed.input.finalized_number - 1) - 155_329n;
  const chainStartBound = (blockOneSlot - 1n + BigInt(missed.input.last_block)) * 6000n;
  assert.ok(chainStartBound < BigInt(missed.input.now_ms), "the bound from chain_start_ms is already past");
  assert.ok(BigInt(missed.expected.hi_ms) > BigInt(missed.input.now_ms));
  for (const name of [
    "a finalized head past the period's last block, with a clock a minute behind it: the period has ended",
    "the previous period not yet finalized: there is no lower bound",
    "finality stalled: the bound is already past",
  ]) assert.deepEqual(window(name).expected, { refused: "no-window" }, name);
});

test("ENC-19: the terms address is the enterprise address of a native script no transaction can satisfy", () => {
  for (const [name, header] of [["address: the vectors' chain on the test networks", "70"], ["address: the vectors' chain on mainnet", "71"]]) {
    const { input, expected } = named("terms.json", name);
    const tag = blake2b(Buffer.concat([Buffer.from("MATERIOS-REWARD-TERMS-v1"), Buffer.from(input.genesis_hash, "hex")]), 28).toString("hex");
    assert.equal(expected.script, `8201828200581c${tag}820280`);
    assert.equal(expected.script_hash, blake2b(Buffer.from(`00${expected.script}`, "hex"), 28).toString("hex"));
    assert.equal(expected.address, `${header}${expected.script_hash}`);
  }
});

const epochAt = (ms: bigint, clock: { cardano_first_epoch: number; cardano_first_epoch_ms: string; cardano_epoch_ms: string }) =>
  clock.cardano_first_epoch + Number((ms - BigInt(clock.cardano_first_epoch_ms)) / BigInt(clock.cardano_epoch_ms));
const firstBlockEpoch = (vector: any) => epochAt(BigInt(vector.input.first_block_slot) * 6000n, vector.input.clock);

test("TRM-4, TRM-6 and TRM-8: a declaration lands in the first period whose snapshot holds it, in the Cardano epoch of its block", () => {
  const bignum = named("terms.json", "declaration: a value encoded as a CBOR bignum is the same declaration");
  assert.ok(bignum.input.declaration.datum.cbor.includes("c242"));
  assert.deepEqual([bignum.expected.valid, bignum.expected.value], [true, "400"]);
  const negative = named("terms.json", "declaration: a value encoded as a negative CBOR bignum, tag 3, is not a terms datum");
  assert.ok(negative.input.declaration.datum.cbor.includes("c3420190"));
  assert.deepEqual(negative.expected, { valid: false, refused_by: "datum" });
  const atBoundary = named("terms.json", "declaration: one that lands exactly at the snapshot time of its period");
  assert.equal(atBoundary.input.declaration.time_ms, atBoundary.input.snapshot_times[atBoundary.expected.landing]);
  assert.equal(atBoundary.expected.epoch, epochAt(BigInt(atBoundary.input.declaration.time_ms), atBoundary.input.clock));
  assert.equal(named("terms.json", "declaration: one millisecond late, it lands in the next period and names the wrong one").expected.refused_by, "period");
  const steps = new Set(load("terms.json").map((vector: any) => vector.expected.refused_by));
  for (const step of ["datum", "mode", "value-range", "period", "signature", "not-registered"]) assert.ok(steps.has(step), step);
  assert.equal(named("terms.json", "declaration: a high-s signature is valid").expected.valid, true);
  assert.equal(named("terms.json", "in force: a declaration from two epochs before the period's first block does not apply yet").expected.declaration, null);
  assert.equal(named("terms.json", "in force: a declaration from three epochs before the period's first block applies").expected.declaration, 0);
  assert.equal(named("terms.json", "declaration: a sequence past u32 is not a terms datum").expected.refused_by, "datum");
  assert.equal(named("terms.json", "in force: in one period the greater sequence wins over the later position").expected.declaration, 0);
  assert.equal(named("terms.json", "in force: equal sequences, the earliest position wins").expected.declaration, 0);
});

test("DLG-1: a block's Cardano epoch is partner-chains' timestamp_to_mainchain_epoch of its slot time", () => {
  assert.deepEqual(named("delegators.json", "epoch: mainnet, the first slot of Shelley is epoch 208").expected, { epoch: 208 });
  const first = named("delegators.json", "epoch: mainnet, the first slot of epoch 600");
  const last = named("delegators.json", "epoch: mainnet, the last slot of epoch 599");
  assert.equal(Number(first.input.slot) - Number(last.input.slot), 1);
  assert.deepEqual([last.expected.epoch, first.expected.epoch], [599, 600]);
  assert.deepEqual(named("delegators.json", "epoch: a slot before the first epoch").expected, { refused: "epoch-range" });
});

test("DLG-5 to DLG-7: one exact floor per credential, stakeless epochs and dust stay in the pool leaf", () => {
  const split = named("delegators.json", "split: flooring once per credential pays more than flooring each block");
  const { input, expected } = split;
  const amount = BigInt(input.amount);
  const shares = expected.shares.reduce((sum: bigint, share: { amount: string }) => sum + BigInt(share.amount), 0n);
  assert.equal(BigInt(expected.pool_leaf) + shares, amount);
  const blocks = input.epochs.reduce((sum: number, epoch: { blocks: number }) => sum + epoch.blocks, 0);
  const delegated = amount - BigInt(expected.fee);
  let perBlock = 0n;
  for (const epoch of input.epochs) {
    const total = epoch.stake.reduce((sum: bigint, entry: { amount: string }) => sum + BigInt(entry.amount), 0n);
    for (const entry of epoch.stake) perBlock += BigInt(epoch.blocks) * ((delegated * BigInt(entry.amount)) / (total * BigInt(blocks)));
  }
  assert.ok(perBlock < shares, "flooring each block pays less");
  const halves = named("delegators.json", "split: two epochs whose fractions add up to a whole unit: the credential gets it");
  const halvesBlocks = halves.input.epochs.reduce((sum: number, epoch: { blocks: number }) => sum + epoch.blocks, 0);
  const halvesDelegated = BigInt(halves.input.amount) - BigInt(halves.expected.fee);
  const holder = halves.expected.shares[0];
  const perEpoch = halves.input.epochs.reduce((sum: bigint, epoch: { blocks: number; stake: { credential: string; amount: string }[] }) => {
    const total = epoch.stake.reduce((all, entry) => all + BigInt(entry.amount), 0n);
    const own = BigInt(epoch.stake.find((entry) => entry.credential === holder.credential)!.amount);
    return sum + (halvesDelegated * BigInt(epoch.blocks) * own) / (total * BigInt(halvesBlocks));
  }, 0n);
  assert.equal(BigInt(holder.amount), perEpoch + 1n, "flooring each epoch pays one unit less");
  const stakeless = named("delegators.json", "split: blocks in an epoch with no active stake stay in the pool leaf");
  assert.ok(stakeless.input.epochs.some((epoch: { stake: unknown[] }) => epoch.stake.length === 0));
  assert.ok(BigInt(stakeless.expected.pool_leaf) > BigInt(stakeless.expected.fee));
  assert.deepEqual(named("delegators.json", "split: stake Mithril does not certify").expected, { refused: "stake-mismatch" });
});

test("DLG-9 to DLG-11: delegator leaves fit MAX_LEAVES and the cap, and what does not fit is carried and conserved", () => {
  for (const vector of load("delegators.json").filter((entry: any) => entry.input.op === "select" && entry.expected.leaves !== undefined)) {
    const { input, expected } = vector;
    const sum = (list: { amount: string }[]) => list.reduce((total, entry) => total + BigInt(entry.amount), 0n);
    assert.ok(expected.leaves.length <= input.max_leaves - input.pool_leaves, vector.name);
    assert.ok(BigInt(input.pools_total) - sum(input.fresh) + sum(expected.leaves) <= BigInt(input.period_cap), vector.name);
    assert.equal(sum(expected.leaves) + sum(expected.carry), sum(input.fresh) + sum(input.carry_in), vector.name);
    for (const leaf of expected.leaves) assert.ok(BigInt(leaf.amount) >= BigInt(input.min_share), vector.name);
  }
  const slots = named("delegators.json", "select: with one slot left the largest debt is paid and the rest carried");
  assert.equal(slots.expected.leaves.length, 1);
  assert.equal(named("delegators.json", "select: interim, a credential with no address is carried whatever it is owed").expected.leaves.length, 0);

  const amountOf = (vector: any, credential: string) => vector.expected.leaves.find((leaf: { credential: string }) => leaf.credential === credential)?.amount;
  const funded = named("delegators.json", "select: a candidate without a slot funds the release of one with a slot");
  const [slotted, waiting] = [funded.input.carry_in[0].credential, funded.input.fresh.find((f: any) => f.credential !== funded.input.carry_in[0].credential)];
  assert.equal(funded.input.period_cap, funded.input.pools_total);
  assert.equal(amountOf(funded, slotted), (BigInt(funded.input.fresh.find((f: any) => f.credential === slotted).amount) + BigInt(waiting.amount)).toString());
  assert.equal(amountOf(funded, waiting.credential), undefined);

  const lent = named("delegators.json", "select: a credential with a slot and no leaf lends its fresh share to the next release");
  assert.equal(lent.expected.leaves.length, 1);
  const lender = lent.input.fresh.find((f: any) => amountOf(lent, f.credential) === undefined);
  const borrower = lent.expected.leaves[0];
  const carriedIn = BigInt(lent.input.carry_in.find((c: any) => c.credential === borrower.credential).amount);
  assert.ok(BigInt(lender.amount) >= carriedIn);
  assert.equal(BigInt(borrower.amount), BigInt(lent.input.fresh.find((f: any) => f.credential === borrower.credential).amount) + carriedIn);

  const shared = named("delegators.json", "select: two releases share one budget");
  const room = BigInt(shared.input.period_cap) - BigInt(shared.input.pools_total);
  const released = shared.expected.leaves.reduce((sum: bigint, leaf: any) =>
    sum + BigInt(leaf.amount) - BigInt(shared.input.fresh.find((f: any) => f.credential === leaf.credential).amount), 0n);
  assert.equal(released, room);
  assert.ok(shared.input.carry_in.reduce((sum: bigint, c: any) => sum + BigInt(c.amount), 0n) > room);
});

test("DLG-12: over many periods each credential is paid at most what it earned, the room drains the carry, and the limits are pinned", () => {
  const runs = load("delegators.json").filter((vector: any) => vector.input.op === "periods");
  assert.ok(runs.length >= 5);
  const sum = (list: { amount: string }[]) => list.reduce((total, entry) => total + BigInt(entry.amount), 0n);
  for (const { name, input, expected } of runs) {
    assert.equal(expected.periods.length, input.count, name);
    assert.equal(BigInt(expected.earned), sum(input.fresh) * BigInt(input.count), name);
    assert.equal(BigInt(expected.paid), expected.periods.reduce((total: bigint, p: any) => total + BigInt(p.paid), 0n), name);
    assert.equal(sum(input.carry_in) + BigInt(expected.earned), BigInt(expected.paid) + BigInt(expected.carried), name);
    let carried = sum(input.carry_in);
    for (const p of expected.periods) {
      carried += sum(input.fresh) - BigInt(p.paid);
      assert.equal(BigInt(p.carry), carried, name);
    }
  }
  const run = (name: string) => named("delegators.json", `periods: ${name}`);
  const stuck = run("a share below min_share with no room under the cap is never paid");
  assert.equal(stuck.expected.paid, "0");
  const roomy = run("the same share with room under the cap is paid once it reaches min_share");
  assert.ok(BigInt(roomy.expected.paid) > 0n && BigInt(roomy.expected.carried) < BigInt(roomy.input.min_share));
  const crowded = run("more candidates than slots and no room: the carry stops growing");
  const carries = crowded.expected.periods.map((p: any) => BigInt(p.carry));
  assert.ok(carries.every((c: bigint) => c === carries[1]));
  const draining = run("a backlog drains by the room under the cap");
  const room = BigInt(draining.input.period_cap) - BigInt(draining.input.pools_total);
  draining.expected.periods.slice(1).forEach((p: any, i: number) => assert.equal(BigInt(draining.expected.periods[i].carry) - BigInt(p.carry), room));
  const waiting = run("a credential that stopped earning waits while every slot goes to a larger debt");
  assert.ok(waiting.expected.periods.every((p: any) => BigInt(p.carry) === sum(waiting.input.carry_in)));
});

test("DCL-2 and DCL-3: a delegator claim needs a withdrawal from its credential, and no claim pays a leaf of the other kind", () => {
  const paid = named("claim.json", "a delegator leaf claimed with a withdrawal from its stake key");
  assert.ok(paid.input.withdrawals.includes(paid.input.claim.credential));
  assert.equal(named("negative.json", "a delegator claim with no withdrawal").expected.refused, "no-withdrawal");
  assert.equal(named("negative.json", "a delegator claim that withdraws from another credential").expected.refused, "no-withdrawal");
  assert.equal(named("negative.json", "a pool leaf's proof presented as a delegator claim").expected.refused, "proof-mismatch");
  const types = load("plutus-data.json").filter((vector: any) => vector.input.value?.name === "ClaimDelegator");
  assert.ok(types.length >= 2);
  for (const vector of types) assert.equal(vector.expected.data.constructor, 3);
  assert.ok(load("plutus-data.json").some((vector: any) => vector.input.type === "terms-datum"));
});

test("INT-2 and ENC-20 to ENC-22: a payout address is declared in a message the stake key signs, and no transaction input stands for one", () => {
  const payout = (name: string) => named("delegators.json", `payout: ${name}`);
  assert.equal(payout("no declaration: the credential has no payout address").expected.address, null);
  const declared = payout("a declaration signed by the stake key names the payout address");
  assert.deepEqual([declared.expected.verdicts[0].valid, declared.expected.address], [true, declared.expected.verdicts[0].address]);
  const sponsor = payout("a sponsor-built delegation transaction: the stake key's witness over its body is no payout signature");
  assert.deepEqual(sponsor.expected.verdicts[0], { valid: false, refused_by: "signature" });
  assert.equal(sponsor.expected.address, null);
  assert.equal(payout("a sponsor's output naming its own address under its own key").expected.verdicts[0].refused_by, "key");
  const replay = payout("an older sequence copied after a newer one: the newer address stands");
  assert.equal(replay.input.outputs[2].datum.cbor, replay.input.outputs[0].datum.cbor);
  assert.deepEqual([replay.expected.declaration, replay.expected.address], [1, replay.expected.verdicts[1].address]);
  const tie = payout("a copy of the declaration in force changes nothing");
  assert.equal(tie.expected.declaration, 0);
  assert.equal(payout("a declaration after the snapshot is not read yet").expected.declaration, 0);
  const atSnapshot = payout("a declaration exactly at the snapshot time is read");
  assert.equal(atSnapshot.input.outputs[1].time_ms, atSnapshot.input.snapshot_ms);
  assert.equal(atSnapshot.expected.declaration, 1);
  for (const length of [23, 24]) {
    const boundary = payout(`a declaration signed over a protected header of ${length} bytes`);
    assert.deepEqual([boundary.expected.verdicts[0].valid, boundary.expected.declaration], [true, 0], `${length} bytes`);
  }
  assert.equal(payout("a protected header of 255 bytes, the most ENC-21 allows").expected.verdicts[0].valid, true);
  assert.deepEqual(payout("a protected header of 256 bytes is not a payout datum").expected.verdicts[0], { valid: false, refused_by: "datum" });
  for (const [name, step] of [
    ["a script credential cannot sign", "credential"],
    ["an address on another network", "address"],
    ["a script payment address", "address"],
    ["signed for another chain", "signature"],
    ["a datum of another shape", "datum"],
    ["a datum by hash is not read", "datum"],
  ]) assert.equal(payout(name).expected.verdicts[0].refused_by, step, name);
  assert.equal(payout("an enterprise address").expected.verdicts[0].valid, true);

  const message = named("delegators.json", "payout message: a base address, as CIP-30 signData signs it with the reward address");
  const bstr = (hex: string) => (hex.length / 2 < 24 ? (0x40 + hex.length / 2).toString(16) : `58${(hex.length / 2).toString(16).padStart(2, "0")}`) + hex;
  const sigStructure = `846a${Buffer.from("Signature1").toString("hex")}`;
  assert.equal(message.expected.signed, `${sigStructure}${bstr(message.input.protected)}40${bstr(message.expected.message)}`);
  assert.ok(message.expected.message.startsWith(Buffer.from("MATERIOS-REWARD-PAYOUT-v1").toString("hex") + message.input.genesis_hash + message.input.credential));
  const short = named("delegators.json", "payout message: a protected header of three bytes, the algorithm alone, takes the one-byte length head");
  assert.equal(short.input.protected, "a10127");
  assert.equal(short.expected.signed, `${sigStructure}43a1012740${bstr(short.expected.message)}`);
  for (const [name, length, head] of [
    ["a protected header of 23 bytes, the longest the one-byte length head holds", 23, "57"],
    ["a protected header of 24 bytes, the shortest that takes the length head 58 18", 24, "5818"],
  ] as const) {
    const boundary = named("delegators.json", `payout message: ${name}`);
    assert.equal(boundary.input.protected.length, 2 * length, name);
    assert.equal(boundary.expected.signed, `${sigStructure}${head}${boundary.input.protected}40${bstr(boundary.expected.message)}`, name);
  }
  const terms = named("terms.json", "address: the vectors' chain on the test networks");
  const board = named("delegators.json", "payout address: the vectors' chain on the test networks");
  assert.notEqual(board.expected.address, terms.expected.address);
  assert.equal(board.expected.script, `8201828200581c${board.expected.tag}820280`);
});

test("BLD-18: a payout declaration takes the sequence one above the credential's greatest valid one, and never 2^32 − 1", () => {
  const sequence = (name: string) => named("delegators.json", `payout sequence: ${name}`);
  assert.deepEqual(sequence("a credential that never declared starts at 0").expected, { sequence: 0 });
  const next = sequence("one above the greatest valid declaration; an invalid one and another credential's, with greater sequences, do not count");
  assert.equal(next.input.outputs.length, 4);
  assert.deepEqual(next.expected, { sequence: 3 });
  assert.deepEqual(sequence("2^32 − 2 is the last sequence built").expected, { sequence: 2 ** 32 - 2 });
  assert.deepEqual(sequence("2^32 − 1 would fix the address for good, so the builder refuses").expected, { refused: "no-sequence" });
  const top = sequence("a credential whose greatest valid declaration is already at 2^32 − 1 gets no sequence");
  assert.equal(top.input.outputs.length, 1);
  assert.ok(top.input.outputs[0].datum.cbor.includes("1affffffff"));
  assert.deepEqual(top.expected, { refused: "no-sequence" });
});

test("STM-5, STM-13 and ANC-1: statements carry the pool split and the carry, and the anchor is version 3", () => {
  const mixed = named("statement.json", "period 7, five pools and their delegators");
  assert.ok(mixed.input.statement.leaves.some((leaf: { kind: number }) => leaf.kind === 2));
  assert.equal(mixed.expected.anchor.v, 3);
  assert.equal(typeof mixed.expected.anchor.carry, "string");
  for (const code of ["below-min-share", "carry-mismatch", "total-over-cap", "duplicate-credential"]) {
    assert.ok(load("negative.json").some((vector: any) => vector.expected.refused === code), code);
  }
  for (const vector of load("statement-file.json").filter((entry: any) => entry.expected.text !== undefined)) {
    assert.equal(JSON.parse(vector.expected.text).version, 3, vector.name);
  }
  assert.equal(named("statement-file.json", "a revision 3.1 statement file has no version 3 reading").expected.refused, "not-canonical");
});

test("DIF-1 and section 18: the synthetic period pays delegators across two Cardano epochs, carries the rest, and lists interim payouts", () => {
  const [fixture] = load("period-fixture.json");
  const statement = JSON.parse(fixture.expected.text);
  assert.ok(statement.leaves.some((leaf: { kind: number }) => leaf.kind === 2));
  assert.ok(statement.carry.length > 0);
  assert.equal(statement.evidence.payouts.length, statement.leaves.filter((leaf: { kind: number }) => leaf.kind === 2).length);
  assert.ok(new Set(statement.evidence.stake.map((entry: { epoch: number }) => entry.epoch)).size >= 2);
  assert.ok(statement.evidence.stake.some((entry: { active_stake: string }) => entry.active_stake === "0"));
  assert.ok(fixture.input.cardano.payouts.length > 0);
  assert.ok(statement.carry.some((entry: { credential: string }) => entry.credential.startsWith("01")), "a key credential with no payout declaration is carried");
});
