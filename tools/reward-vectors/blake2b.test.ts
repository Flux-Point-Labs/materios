import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { blake2b } from "./blake2b.ts";

const hex = (data: string, outLen: number) => blake2b(Buffer.from(data), outLen).toString("hex");

test("RFC 7693 appendix A: BLAKE2b-512 of abc", () => {
  assert.equal(
    hex("abc", 64),
    "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1" +
      "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
  );
});

test("BLAKE2b-256 and BLAKE2b-224 of the empty string", () => {
  assert.equal(hex("", 32), "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8");
  assert.equal(hex("", 28), "836cc68931c2e4e3e838602eca1902591d216837bafddfe6f0c8cb07");
});

test("agrees with node:crypto blake2b512 across block boundaries", () => {
  for (const size of [0, 1, 63, 64, 127, 128, 129, 255, 256, 257, 1000]) {
    const data = Buffer.alloc(size, 0).map((_, i) => (i * 31 + 7) & 0xff);
    assert.equal(
      blake2b(data, 64).toString("hex"),
      createHash("blake2b512").update(data).digest("hex"),
      `size ${size}`,
    );
  }
});

test("refuses an output length outside 1..64", () => {
  assert.throws(() => blake2b(Buffer.alloc(0), 0));
  assert.throws(() => blake2b(Buffer.alloc(0), 65));
});
