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
