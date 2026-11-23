# Reward claim interface, revision 2

This document is the normative interface for paying Materios block authors in cMATRA on Cardano without trusting a single payer. Every implementation lane builds against it and against the vectors in `tools/reward-vectors/vectors/`. Where this text and a vector disagree, that is a defect in this lane. Stop and report it; neither side wins by default.

The words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119. Rules are numbered so that tests can cite them. A rule's number never changes; a removed rule keeps its number and is marked removed. Section 14 lists every rule that revision 2 changed or added, and section 15 says what each build lane has to change.

Revision 2 changes bytes: the root digest, the statement file, the 8746 anchor and the registry datum all carry version 2. Nothing made under revision 1 is accepted under revision 2.

Code citations are relative to the repository root at `origin/main` 6ae94d8. Partner-chains citations are to the dependency pinned in `partnerchain/Cargo.lock` (tag v1.5.1, commit 20e607f). Citations of lane C are to `cardano/reward-claim/` at 52650c2a, and of lane B1 to `tools/reward-statement/` at fe30dd80.

## 1. Model

Once per period, an off-chain builder computes how many finalized Materios blocks each Cardano stake pool authored and writes a statement: one leaf per pool, a Merkle root over the leaves, and a total. M of N independent signers each recompute the statement from their own node and sign a digest of it. Anyone posts the signed root to the registry on Cardano. Posting moves exactly the statement's total from the treasury into a new pot for that period. After a delay, each pool claims its leaf from the pot with a Merkle proof and its cold key. After the pot expires, anyone returns what is left to the treasury.

The same statement is published under Cardano metadata label 8746. Plutus cannot read metadata, so that copy is for watchers: a guardian compares it, the posted root and its own recomputation, and cancels the pot before it opens if they differ.

Trust: a claim is correct if M of N signers are honest, or if the guardian cancels a wrong pot before it opens. A colluding signer quorum can misallocate at most one period's cap per period. It cannot reach the rest of the treasury, pay a pool's leaf to an address the pool did not choose, or cause a leaf to be paid twice. The guardian can only send an unopened pot back to the treasury and clear a pending signer rotation.

This interface changes nothing in the runtime. A root committed by the runtime is a later lane and will be a new statement source under the same leaf, tree and digest encodings.

## 2. Constants and deployment parameters

### 2.1 Constants

| Name | Value | Source |
|---|---|---|
| `ERA_LENGTH` | 14400 blocks | `partnerchain/pallets/orinq-receipts/src/lib.rs:1008` |
| `SLOT_MS` | 6000 | `partnerchain/runtime/src/lib.rs:309` |
| `MAX_LEAVES` | 1024 | OPEN-11 |
| `MAX_SIGNERS` | 16 | OPEN-11 |
| `MAX_GUARDIANS` | 16 | bounds the registry and pot datums |
| `MAX_AMOUNT` | 2^63 − 1 | largest quantity used for a Cardano native asset |
| `CARDANO_STABILITY_BLOCKS` | 2160 | Cardano security parameter k |
| `MAX_POST_VALIDITY_MS` | 3 600 000 | OPEN-3 |
| `MAX_POT_LOVELACE` | 5 000 000 | the most lovelace the treasury gives a pot (POST-10) |
| `REGISTRY_NAME` | the 15 ASCII bytes `reward-registry` (`7265776172642d7265676973747279`) | asset name of the registry NFT (REG-5) |

`ERAS_PER_PERIOD`, `PERIOD_BLOCKS` and `HOLD_BLOCKS` were constants in revision 1. They are removed: the period length and the holding delay are deployment parameters.

### 2.2 Deployment parameters

A deployment fixes these values once. With a registry they are fields of the registry datum, set at mint and never changed (REG-3). Before a registry exists they are settings of the builder and of every recomputer (section 10.1).

| Parameter | Meaning | Range |
|---|---|---|
| `period_eras` | eras in one period | 1 to 298261, so that `period_blocks` fits `u32` |
| `hold_blocks` | finalized blocks required past the end of a period | 0 to 2^32 − 1 |
| `rate` | cMATRA base units per block | 0 to `MAX_AMOUNT` |
| `period_cap` | most base units one period may pay | 0 to `MAX_AMOUNT` |
| the cMATRA asset | policy id and asset name | |
| `claim_delay_ms`, `claim_window_ms`, `rotation_delay_ms` | delays on Cardano (OPEN-3) | 0 to `MAX_AMOUNT` |
| the signer set and the guardian set | ENC-12, REG-1 | |
| `first_period` | the first period the deployment's digest chain covers | 0 to 2^32 − 1 |

`period_blocks = ERA_LENGTH × period_eras`.

- **PER-6.** `period_eras` and `hold_blocks` are part of the signed root digest (section 4.4), so a statement built under one pair of values cannot be posted, anchored or paid under another. A value outside its range has no encoding and is refused as `bad-parameters`.

### 2.3 Mainnet values (informative)

These are the values decided for the mainnet deployment. They are inputs to the registry mint, not constants of this interface, and the vectors do not depend on them.

| Parameter | Mainnet value |
|---|---|
| `period_eras` | 5, so a period is 72 000 blocks, five days at six seconds a block |
| `hold_blocks` | 14400, one era, about a day |
| `rate` | 5 cMATRA per block |
| `period_cap` | 360 000 cMATRA, which is 5 × 72 000 |
| source of funds | the published 115M validator bucket |

`rate` and `period_cap` are stored in base units: with `d` decimals, `rate = 5 × 10^d` and `period_cap = 360 000 × 10^d`. The cMATRA policy id and its decimals are deployment inputs that this document does not set; `d` can be at most 13 for the cap to stay below `MAX_AMOUNT`. Because the cap equals the rate times the blocks of a period, AMT-2 never scales a mainnet period down. A period pays at most 360 000 cMATRA and a year has 73 periods, so the bucket lasts at least 319 periods, a little over four years, and longer for every block authored by a seat that earns nothing (MAP-6).

Preprod may use `period_eras` 1, a period of one day. A deployment that changes `period_eras` SHOULD keep `period_cap = rate × 14400 × period_eras`. The vectors use `period_eras` 5 with `hold_blocks` 14400 by default and carry cases for `period_eras` 1; their rate of 2500000 and cap of 10^12 are arbitrary numbers.

## 3. Hashes and signatures

| Use | Function | Why |
|---|---|---|
| Leaf, node and empty hashes; root digest; rotation digest; record, set and configuration digests | BLAKE2b-256 (RFC 7693, 32-byte digest, no key) | Plutus V3 builtin `blake2b_256`; one function for the whole interface |
| Pool id from a cold verification key | BLAKE2b-224 (28-byte digest, no key) | It is how Cardano derives a pool id and a key hash, so the pool id equals the hash a required signer is listed under; Plutus V3 builtin `blake2b_224`. Partner-chains derives the same value at `MainchainKeyHash::from_vkey` |
| Root-signer, rotation, claim and registration signatures | Ed25519 (RFC 8032), verified as HSH-4 says | Plutus builtin `verify_ed25519_signature`; the key type of a Cardano cold key |

- **HSH-1.** BLAKE2b-256 is not BLAKE2b-512 truncated: the digest length is part of the parameter block. An implementation MUST use a real 32-byte (or 28-byte) BLAKE2b. `node:crypto` offers only `blake2b512` and rejects other lengths, which is why `tools/reward-vectors/blake2b.ts` exists.
- **HSH-2.** SHA-256 is not used anywhere in this interface. The checkpoint tree in operator-kit (`daemon/merkle.py`: SHA-256, a single leaf is its own root, an odd level duplicates its last node, no leaf or node tags) MUST NOT be reused for reward statements. Duplicating the last node makes two different leaf lists hash to the same root, and without tags an interior node can be presented as a leaf.
- **HSH-3.** Signers sign the 32-byte digest itself as the Ed25519 message. A cold key signs the claim message of section 8 itself, with no prior hashing.

### 3.1 Strict Ed25519 verification

- **HSH-4.** A signature `R ‖ S` (32 bytes each) by the key `A` (32 bytes) over a message is valid when all of these hold, checked in this order. The name in brackets is the `refused_by` value in `ed25519.json`.
  1. `S`, read as a little-endian integer, is below the group order `L = 2^252 + 27742317777372353535851937790883648493` [`s-range`].
  2. `A` is a canonical encoding: its low 255 bits, read as the little-endian integer `y`, are below `p = 2^255 − 19`, and the sign bit is not set when `x` is 0, that is when `y` is 1 or `p − 1` [`key-encoding`].
  3. `A` is not a point of small order: `[8]A` is not the identity [`key-order`]. Among canonical encodings these are exactly the eight listed below.
  4. `R` is a canonical encoding, by the test of step 2 [`r-encoding`].
  5. `R` is not a point of small order, by the test of step 3 [`r-order`].
  6. `A` and `R` decode to points of the curve, and `[S]B = R + [k]A`, where `k` is SHA-512 of `R ‖ A ‖ message` read as a little-endian integer and reduced modulo `L` before the multiplication. The equation is the plain one, with no multiplication by the cofactor [`equation`].

  The eight encodings of small order:

  ```
  0100000000000000000000000000000000000000000000000000000000000000
  ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f
  0000000000000000000000000000000000000000000000000000000000000000
  0000000000000000000000000000000000000000000000000000000000000080
  26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05
  26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85
  c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a
  c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa
  ```

  HSH-4 is REQUIRED for the registration signature of MAP-3, because that check decides who is paid and every implementation has to reach the same answer. Off-chain checks of root-signer signatures (STM-8) and claim signatures (AUT-3) SHOULD use it too; for those the Plutus builtin has the last word.

  Substrate verifies a registration with the ZIP-215 rules, which accept non-canonical encodings, points of small order and any signature that satisfies the equation after multiplying by 8. A registration that Substrate accepts and HSH-4 refuses earns nothing. That is deliberate: such a signature can only be made on purpose, and paying it would make the statement depend on which library a recomputer links. `ed25519.json` holds signatures of each kind; `zip215_accepts` in their input is informative and is computed by the generator only.

  A library that already checks steps 1 and 6 as written (OpenSSL through `node:crypto` does) needs only the byte tests of steps 2 to 5 in front of it. A library that multiplies by the cofactor, or that does not reduce `k`, gives other answers for a key with a small-order component and MUST NOT be used.

## 4. Encodings

All integers are unsigned, big-endian and fixed-width. `u8`, `u32` and `u64` are 1, 4 and 8 bytes. Byte strings are written raw with no length prefix unless one is stated. `‖` is concatenation. Tags are ASCII bytes with no terminator.

- **ENC-1.** A value that does not fit its width, a byte string of the wrong length, and a `u64` above `MAX_AMOUNT` have no encoding. An implementation MUST refuse them with `no-encoding`. It MUST NOT truncate or wrap them.

### 4.1 Leaf

A leaf is 45 bytes:

| Offset | Width | Field | Rule |
|---|---|---|---|
| 0 | 1 | `kind` | `0x01` = SPO block author |
| 1 | 4 | `index` | `u32`, the leaf's position in the tree and its bit in the claimed bitmap |
| 5 | 28 | `pool_id` | BLAKE2b-224 of the pool's cold verification key |
| 33 | 4 | `blocks` | `u32`, blocks the pool authored in the period, 1 to `period_blocks` |
| 37 | 8 | `amount` | `u64`, cMATRA base units |

- **ENC-2.** `kind` `0x02` is reserved for attestor leaves. Its body is not specified. Every implementation MUST refuse to encode, sign, accept or pay a leaf whose kind is not `0x01`. Every other value is unassigned and refused the same way.
- **ENC-3.** `leaf_hash = BLAKE2b-256(0x00 ‖ leaf)`.

Example (`leaf.json`, "an SPO leaf"): index 2, blocks 3674, amount 9185000000 encodes as `01 00000002 4f6aa058…43e5148d 00000e5a 000000022377fa40`.

### 4.2 Tree

- **ENC-4.** `node_hash(left, right) = BLAKE2b-256(0x01 ‖ left ‖ right)`, with `left` and `right` 32 bytes each.
- **ENC-5.** `EMPTY = BLAKE2b-256(0x02)` = `bb30a42c1e62f0afda5f0a4e8a562f7a13a24cea00ee81917b86b89e801314aa`.
- **ENC-6.** For `n` leaves, `depth` is the smallest `d ≥ 0` with `2^d ≥ n` (so 0 for `n` = 0 or 1). The bottom level has `2^depth` positions: position `i < n` holds `leaf_hash(leaf i)` and every other position holds `EMPTY`. Each level above is `node_hash` of consecutive pairs. The root is the single hash at the top. For `n` = 1 the root is the leaf hash; for `n` = 0 the root is `EMPTY`.
- **ENC-7.** The proof for leaf `i` is a list of exactly `depth` sibling hashes, bottom level first. Verification starts from `acc = leaf_hash` and, for level `l` from 0, sets `acc = node_hash(sibling_l, acc)` if bit `l` of `i` is 1 and `node_hash(acc, sibling_l)` otherwise. The proof is valid when the final `acc` equals the root.
- **ENC-8.** A verifier MUST check `index < leaf_count` and `len(proof) == depth(leaf_count)` before folding.

Why this shape cannot be exploited: the three one-byte tags make a leaf, a node and a padding position distinct preimages, so an interior node cannot be presented as a leaf and padding cannot be claimed (a claimable leaf is always `0x00` followed by 45 bytes). No node is ever duplicated, so two different leaf lists cannot share a root by repetition. The leaf carries its own index and the verifier walks left or right by the bits of that index, so a leaf proves only at its own position. `leaf_count` is in the signed digest, which fixes the depth and so the proof length.

### 4.3 Claimed bitmap

- **ENC-9.** The bitmap for `n` leaves is `ceil(n / 8)` bytes. Bit `i` is the bit of value `2^(i mod 8)` in the byte at offset `length − 1 − floor(i / 8)`. This is the indexing of the Plutus bitwise builtins (CIP-122): bit 0 is the least significant bit of the last byte. Bits at positions `n` and above MUST be zero.

### 4.4 Root digest

```
root_digest = BLAKE2b-256(
    "MATERIOS-REWARD-ROOT-v2"   23 bytes
  ‖ genesis_hash                32   Materios genesis block hash
  ‖ registry_policy             28   policy id of the registry NFT
  ‖ u8(len(registry_name))       1   0 to 32
  ‖ registry_name                    asset name of the registry NFT
  ‖ u32(period_eras)             4   PER-6
  ‖ u32(hold_blocks)             4   PER-6
  ‖ u32(period)                  4
  ‖ prev_digest                 32   root_digest of the previous period
  ‖ root                        32
  ‖ u64(total)                   8   sum of the leaf amounts
  ‖ u32(leaf_count)              4
)
```

- **ENC-10.** The preimage is the one above: the tag ends in `v2`, and `period_eras` and `hold_blocks` stand between the registry NFT and the period. `prev_digest` is the registry's `last_digest`: the digest of the statement posted for `period − 1`, or 32 zero bytes for the first period a registry accepts.
- **ENC-11.** With a registry, `registry_policy` is the registry script hash and `registry_name` is `REGISTRY_NAME` (REG-5). Before a registry exists (the interim, where FPS pays from a float against the same statements), `registry_policy` is 28 zero bytes and `registry_name` is empty, and `prev_digest` is 32 zero bytes for the period `first_period`. A registry never accepts an interim digest because its own policy id is in the preimage. The digest chain starts again from zero bytes when a registry is deployed.

The length byte stays in the preimage so that the interim and a registry share one layout. `digest.json` also encodes a 32-byte name, which no registry has, to pin the layout for every length.

### 4.5 Rotation digest

```
rotation_digest = BLAKE2b-256(
    "MATERIOS-REWARD-ROTATE-v1" 25 bytes
  ‖ genesis_hash ‖ registry_policy ‖ u8(len(registry_name)) ‖ registry_name
  ‖ u32(rotation_nonce)          4
  ‖ u8(threshold)                1
  ‖ u8(signer_count)             1
  ‖ signer keys                 32 each, in the order of the list
)
```

The rotation digest is unchanged from revision 1. A rotation does not depend on the period parameters.

### 4.6 Signer sets

- **ENC-12.** A signer set is a list of 1 to `MAX_SIGNERS` Ed25519 verification keys in strictly ascending byte order, with a threshold `t` such that `1 ≤ t ≤ count`. Strict order makes a repeated key unrepresentable. Threshold 0 is invalid everywhere: at deployment, in a rotation, and when checking signatures.
- **ENC-13.** A signature list is a list of `(vkey, signature)` pairs in strictly ascending `vkey` order. It is accepted when every `vkey` is in the signer set, every signature verifies over the digest, and the list has at least `t` pairs. One invalid pair rejects the whole list.

### 4.7 Plutus Data

- **ENC-14.** Datums and redeemers are Plutus Data with exactly the shapes of sections 9.1 and 9.4 and of the table below. A pair is a two-element list with no constructor tag. An implementation MUST NOT wrap a pair in a constructor: the validators refuse it.

| Type | Plutus Data |
|---|---|
| `Int` | integer |
| `Bytes`, `Bytes(n)` | byte string (of exactly `n` bytes) |
| `List<T>` | list |
| `(A, B)` | list of two elements `[A, B]` |
| `Credential` | constructor 0 `[Bytes(28)]` for a verification key hash; constructor 1 `[Bytes(28)]` for a script hash |
| `Address` | constructor 0 `[payment: Credential, stake: Option<StakeCredential>]` |
| `Option<T>` | constructor 0 `[T]` for a value; constructor 1 `[]` for none |
| `StakeCredential` | constructor 0 `[Credential]` (inline); constructor 1 `[Int, Int, Int]` (pointer: slot, transaction index, certificate index) |
| `OutputReference` | constructor 0 `[transaction_id: Bytes(32), output_index: Int]` |

Validators compare Plutus Data, not bytes, so any CBOR encoding of the same data is accepted. `plutus-data.json` gives each value in two forms. `data` is the detailed form used by cardano-cli and by chain indexers (`{"constructor": n, "fields": [...]}`, `{"int": ...}`, `{"bytes": hex}`, `{"list": [...]}`), except that every integer is written as decimal text. `cbor` is the encoding of the Plutus `serialiseData` builtin: constructor `i` below 7 is tag `121 + i`, a non-empty list or field list has indefinite length, an empty one is `80`, and a byte string longer than 64 bytes is split into 64-byte chunks. The vectors were checked against Aiken's `cbor.serialise` on lane C's types.

## 5. Periods

Blocks are numbered from 0 (genesis). Block 0 has no author.

- **PER-1.** Era `e ≥ 0` covers blocks `14400·e + 1` to `14400·(e + 1)` inclusive. For a block `b ≥ 1`, `era(b) = floor((b − 1) / 14400)`.
- **PER-2.** Period `p ≥ 0` covers eras `period_eras·p` to `period_eras·(p + 1) − 1`: `first_block(p) = period_blocks·p + 1`, `last_block(p) = period_blocks·(p + 1)`. For `b ≥ 1`, `period(b) = floor((b − 1) / period_blocks)`. With the mainnet values period 7 is blocks 504001 to 576000; with `period_eras` 1, period 38 is blocks 547201 to 561600.
- **PER-3.** `hold_block(p) = last_block(p) + hold_blocks`. A period exists only if `hold_block(p) ≤ 2^32 − 1` (the runtime's `BlockNumber` is `u32`); otherwise it is refused as `period-range`. With the mainnet values the last period is 59651.
- **PER-4.** A statement for period `p` MUST NOT be built or signed until the builder's own node reports a GRANDPA-finalized head `F` with `F ≥ hold_block(p)`. Until then the builder refuses with `hold-not-reached`.
- **PER-5.** Periods are defined by block number alone. Eras coincide with the pallet's eras on a chain that started from a fresh genesis, because `EraStartBlock` defaults to 0 and an era closes in the block where `n − EraStartBlock ≥ 14400`, after that block's author is counted (`orinq-receipts/src/lib.rs:978`, `:1013`, `:1150`). The statement does not read `EraStartBlock` or `BlocksAuthored`.
- **PER-7 (finality).** The builder and every recomputer establish finality from their own node, in these steps:
  1. Ask the node for its finalized head `F` and require `number(F) ≥ hold_block(p)` (PER-4).
  2. Take the node's block at number `hold_block(p)`; it is at or below `F`. Refuse with `not-finalized` if the node has none.
  3. From that block, walk parent hashes down to number `last_block(p)`, checking for every header that its hash is the BLAKE2b-256 of its SCALE encoding (`header-hash-mismatch`) and that its number is one less than its child's (`broken-chain`). The block reached is the period's last block.
  4. Continue the same walk from `last_block(p)` down to `first_block(p)`. These are the period's blocks.

  The hash and number of the block of step 2 are `evidence.finalized_head`, and the hash reached in step 3 is `evidence.last_block_hash`. Step 2 relies on the node's own index from a number to its finalized block; everything below it is proven by hashes. An implementation SHOULD also walk from `F` down to the hold block when the distance is small, which removes that reliance.

## 6. From a block to a pool

### 6.1 Data needed

From a Materios node the implementer operates, for every block `n` of the period:

1. The header: number, parent hash, state root, extrinsics root and digest logs. The slot is the payload of the one `PreRuntime` digest whose engine id is `aura`, a SCALE `u64` (8 bytes, little-endian). The last log is the Aura seal (MAP-9).
2. Proof that the block is finalized (PER-7).
3. At the state of the parent block: `Aura.Authorities` (a list of 32-byte sr25519 keys) and `SessionCommitteeManagement.CurrentCommittee` (a list of pairs of a 33-byte ECDSA cross-chain key and `SessionKeys { aura: 32 bytes, grandpa: 32 bytes }`; `runtime/src/lib.rs:159`, `:926-927`; `vendor/pallet-session-validator-management/src/lib.rs:103`).

Once per period, at the state of `last_block(p)`: `Sidechain.GenesisUtxo` and `SessionCommitteeManagement.MainChainScriptsConfiguration` (`committee_candidate_address`, `permissioned_candidates_policy_id`).

From Cardano, up to the snapshot of MAP-5:

4. Every transaction output ever created at `committee_candidate_address` that carries an inline datum, with the inputs of the transaction that created it and the block it is in. Spent outputs are included.
5. Every output ever created that holds a token of `permissioned_candidates_policy_id`, with its datum.

### 6.2 Rules

- **MAP-1 (author).** Let `A = Aura.Authorities` at the parent of `n` and `s` the slot of `n`. The author index is `i = s mod len(A)` and the author key is `A[i]`. This is the pallet's rule (`orinq-receipts/src/lib.rs:1210-1218`). `OrinqReceipts` has pallet index 11 and the session pallet index 17 (`runtime/src/lib.rs:1488`, `:1497`), so the pallet reads the authority set before any rotation in block `n`: the set at the parent state. An empty `A` has no author and the period is refused with `author-not-in-authority-set`.
- **MAP-2 (seat).** Let `C = CurrentCommittee.committee` at the parent of `n`. The block's seat is `C[i]` if `len(C) == len(A)` and `C[i].keys.aura == A[i]`. Otherwise the block is unattributed. The committee and the session's validator list are replaced together, in order (`rotate_committee_to_next_epoch`, `vendor/pallet-session-validator-management/src/lib.rs:421`), so a mismatch means that assumption broke.
- **MAP-3 (valid registration).** A registration is an output of item 4 whose datum decodes as `RegisterValidatorDatum::V0` (partner-chains `toolkit/primitives/plutus-data/src/registered_candidates.rs:38`) and which passes the three checks of `validate_registration_data` (`vendor/authority-selection-inherents/src/filter_invalid_candidates.rs:169`):
  1. `stake_ownership.signature` is an Ed25519 signature, valid under HSH-4, by `stake_ownership.pub_key` (the pool's cold key) over the CBOR encoding of the Plutus datum of `RegisterValidatorSignedMessage { genesis_utxo, sidechain_pub_key, registration_utxo }` (`:17`, `:222`);
  2. `sidechain_signature` is an ECDSA signature by `sidechain_pub_key` over the same bytes (`:247`);
  3. `registration_utxo` is one of the inputs of the transaction that created the output (`:268`).

  Stake is not checked. Materios state already records which seats sat, so the Ariadne selection is never re-run. Check 1 is stricter than the runtime's (HSH-4): a registration the runtime accepted can earn nothing here.
- **MAP-4 (pool of a seat).** A registration matches a seat when its `sidechain_pub_key`, `aura_pub_key` and `grandpa_pub_key` equal the seat's cross-chain key, Aura key and GRANDPA key. Let `K` be the set of distinct `stake_ownership.pub_key` values over all valid registrations in the snapshot that match the seat. If `K` has exactly one key `k`, the seat's pool is `BLAKE2b-224(k)`. If `K` is empty or has more than one key, the seat has no pool.

  The Aura key alone is not a binding: the registration signatures do not cover it, so anyone could register another operator's Aura key. The cross-chain key is covered by both signatures, and its signature is bound to a transaction input only its holder's registration can spend. Only the holder of a cross-chain key can create a second match, so an ambiguous seat is self-inflicted (OPEN-6).
- **MAP-5 (Cardano snapshot).** Let `T_p = slot(last_block(p)) × SLOT_MS`, a Unix time in milliseconds. The snapshot is every Cardano block whose slot start time is at or before `T_p`. A statement MUST NOT be built until the builder's Cardano source has at least `CARDANO_STABILITY_BLOCKS` blocks after the last block of the snapshot.
- **MAP-6 (permissioned seats earn nothing).** A seat has no pool if its cross-chain key appears in the permissioned candidates list of any output of item 5 in the snapshot (OPEN-5). The genesis committee, a pinned committee (`runtime/src/lib.rs:945`) and every permissioned seat therefore earn nothing unless a pool registered the same three keys and the key was never listed as permissioned. This covers FPS's own seats, which are all permissioned.
- **MAP-7 (count).** `blocks(P)` is the number of blocks in the period whose seat's pool is `P`. A pool with several seats has one leaf. Blocks that are unattributed or whose seat has no pool are counted in the statement's evidence as `blocks_unpaid` and paid to no one; their share is never moved out of the treasury.
- **MAP-8.** An implementation MAY cache parent-state reads across blocks only if it proves the two storage values unchanged between them (for example by comparing storage hashes at each block). It MUST NOT assume they change only at fixed block numbers.
- **MAP-9 (Aura seal).** The last digest log of a header is the seal: SCALE `DigestItem::Seal` (first byte `0x05`), engine id `aura`, and a 64-byte sr25519 signature. It is valid when it verifies, under the Schnorrkel signing context `substrate`, by the author key `A[i]` of MAP-1, over the BLAKE2b-256 hash of the SCALE-encoded header with the seal log removed. A header whose last log is not such a seal, or whose seal does not verify, is refused with `bad-seal`.

  A recomputer (lane B2) MUST verify the seal of every block of the period. A builder SHOULD. A builder that does not says so in its report; its statement is still checked by recomputers that do. Without the seal, the author is whoever the slot arithmetic names, and a header that claims another slot is caught only by its hash being finalized.
- **MAP-10 (datum source).** The bytes of a datum, its CBOR as it is on chain, are what counts. An implementation MAY read a provider's JSON form of a datum only if it encodes that form to CBOR and the BLAKE2b-256 of the result equals the datum hash the chain records for the output. Otherwise it MUST obtain the bytes, check them against that hash, and decode them itself. When it can do neither for an output of item 4 or 5 it refuses the period with `datum-unavailable`; it does not skip the output.

  A provider can return a JSON form that no longer encodes to the on-chain bytes, because JSON does not keep the choice between definite and indefinite lengths. The check above catches that and a provider that returns another datum altogether.

### 6.3 State availability

Item 3 of section 6.1 needs the state of the parent of every block of the period, which reaches back at least `period_blocks + hold_blocks` blocks from the finalized head, and more whenever the build runs late. A node with default pruning keeps the last 256 states.

- **MAP-11.** When the parent state of any block of the period, or the state of `last_block(p)` for the once-per-period read, is not available from the implementer's own node or from its own record file (section 6.4), the period is refused with `state-unavailable`. An implementation MUST NOT take the missing state from another party, assume it unchanged since the nearest state it holds, or leave the block out.

Informative: there are two ways to have the state. An archive node, with state pruning off from the first block of the first period onward, answers every read directly. A recorder (section 6.4) reads each block's facts while a pruning node still holds them and keeps them in a file.

The planned replacement is a per-era authorship root committed by the runtime (lane A), which a light client could check without any historical state. The record format reserves a field for it.

### 6.4 Record files

A recorder follows the finalized head of a node its operator runs and appends one record per finalized block, in block order, to an append-only file. A record holds exactly what sections 5 and 6 need from that block.

- **RCD-1 (record).** A record has these fields. Hashes and keys are lowercase hex without a prefix.

  | Field | Value |
  |---|---|
  | `v` | 1 |
  | `number` | block number, `u32` |
  | `hash` | block hash: BLAKE2b-256 of the SCALE-encoded header |
  | `parent_hash`, `state_root`, `extrinsics_root` | from the header, 32 bytes each |
  | `digest_logs` | the header's digest logs, each the hex of its SCALE encoding, in order |
  | `slot` | the Aura slot of the header, `u64` as decimal text |
  | `author` | `A[slot mod len(A)]`, the author key of MAP-1 |
  | `set_digest` | digest of `Aura.Authorities` and the committee at the parent state |
  | `set` | that content, or `null` |
  | `main_chain_digest` | digest of the main chain configuration at the block's own state |
  | `main_chain` | that content, or `null` |
  | `authorship_root` | `null`. Reserved for the runtime's per-era authorship root (lane A) |
  | `prev` | `record` of the previous record; 32 zero bytes in the first record a recorder ever writes |
  | `record` | the record hash below |

  ```
  set_digest = BLAKE2b-256(
      "MATERIOS-REWARD-SET-v1"        22 bytes
    ‖ u32(len(A)) ‖ A keys             32 each
    ‖ u32(len(C))
    ‖ for each seat of C: cross_chain (33) ‖ aura (32) ‖ grandpa (32)
  )

  main_chain_digest = BLAKE2b-256(
      "MATERIOS-REWARD-MAINCHAIN-v1"  28 bytes
    ‖ genesis_utxo.tx_hash             32
    ‖ u32(genesis_utxo.index)           4
    ‖ u32(len(address)) ‖ address          committee_candidate_address, its ASCII text
    ‖ permissioned_candidates_policy_id 28
  )

  record = BLAKE2b-256(
      "MATERIOS-REWARD-RECORD-v1"     25 bytes
    ‖ prev                            32
    ‖ u32(number)
    ‖ hash ‖ parent_hash ‖ state_root ‖ extrinsics_root     32 each
    ‖ u32(len(digest_logs)) ‖ for each log: u32(len(log)) ‖ log
    ‖ u64(slot)
    ‖ author                          32
    ‖ set_digest ‖ main_chain_digest   32 each
    ‖ 0x00                                 no authorship root; 0x01 ‖ root (32) is reserved
  )
  ```

- **RCD-2 (file).** A record file is UTF-8 text with one record per line and a line feed after every record. A line is the JSON object with the keys of RCD-1 in the order of the table and no whitespace. `set` is `{"authorities":[...],"committee":[{"cross_chain":...,"aura":...,"grandpa":...}]}` and `main_chain` is `{"genesis_utxo":{"tx_hash":...,"index":n},"committee_candidate_address":...,"permissioned_candidates_policy_id":...}`. `number`, `v` and `index` are JSON numbers. `set` MUST be present in the first record of a file and in every record whose `set_digest` differs from the previous record's; the same holds for `main_chain`. A recorder MAY start a new file at any block; its first record continues the chain through `prev`.
- **RCD-3 (writing).** A recorder writes a record only for a block at or below its node's finalized head, and only from state it read from its own node. When it cannot read the parent state of the next block (it was down for longer than the node keeps states), it stops. It does not skip the block, and the file cannot serve any period that contains it.
- **RCD-4 (reading).** A reader takes the lines of one or more files in order from the first line of a file, and for each record checks, in this order: the line is the canonical line of its content (`not-canonical`); `v` is 1 (`bad-record`); `hash` is the hash of the header fields (`header-hash-mismatch`); the header has one Aura pre-runtime digest (`missing-aura-digest`, `duplicate-aura-digest`, `bad-aura-digest`) and `slot` is its payload (`bad-record`); `set` hashes to `set_digest`, or is `null` with `set_digest` equal to the previous record's, and likewise `main_chain` (`bad-record`); the set in force is not empty (`author-not-in-authority-set`) and `author` is the key the set and the slot give (`bad-record`); `record` is the record hash (`record-hash-mismatch`); `prev` is the previous record's `record` (`record-chain-broken`); `number` is the previous record's plus one (`block-gap`); `parent_hash` is the previous record's `hash` (`broken-chain`). The first line read is exempt from the three checks against a previous record, and must carry `set` and `main_chain`.
- **RCD-5 (use).** A statement for period `p` may be built from record files only if the records read under RCD-4 include one for every block from `first_block(p)` to `last_block(p)` (`block-gap`), the `parent_hash` of the record of `first_block(p)` is the hash of block `first_block(p) − 1` as the implementer's own node reports it at or below its finalized head (`broken-chain`), and the `hash` of the record of `last_block(p)` is the hash reached in step 3 of PER-7 (`not-finalized`). The records then stand in for steps 4 of PER-7 and for items 1 and 3 of section 6.1, and the record of `last_block(p)`, with the latest `main_chain` at or before it, for the once-per-period read. PER-7 steps 1 to 3 are still run against the live node. The seal of MAP-9 is checked from `digest_logs`.
- **RCD-6 (whose records).** A record file is evidence only to the operator whose recorder wrote it. A recomputer MUST NOT build from a record file made by the builder or by any other party (REC-1). The hash chain makes a file tamper-evident to its owner, and nothing more.

`record.json` gives the header hash of a real Materios preprod block, the two digests, three records with their lines, and whole chains. The record entries of `negative.json` break one check each.

## 7. Amounts and the statement

- **AMT-1.** `raw(P) = blocks(P) × rate`. `raw_total` is the sum over pools with `blocks(P) ≥ 1`.
- **AMT-2.** If `raw_total ≤ period_cap`, `amount(P) = raw(P)`. Otherwise `amount(P) = floor(raw(P) × period_cap / raw_total)`. The arithmetic MUST be exact (arbitrary precision); a 64-bit product overflows.
- **AMT-3.** A pool with zero blocks has no leaf. A pool with at least one block has a leaf even if AMT-2 rounds its amount to zero; that leaf cannot be claimed (CLM-7). A statement whose amounts all round to zero keeps its leaves, has `total = 0`, and is posted without a pot (AMT-6).
- **AMT-4.** Leaves are sorted by `pool_id` in ascending byte order and numbered from 0. A `pool_id` appears at most once.
- **AMT-5.** `total` is the sum of the leaf amounts. `total ≤ period_cap` always holds. Whatever rounding leaves over (`min(raw_total, period_cap) − total`) never leaves the treasury.
- **AMT-6.** A period in which no pool authored a block has the empty statement: `leaf_count = 0`, `total = 0`, `root = EMPTY`. A period in which pools authored blocks but every amount rounds to zero has `leaf_count ≥ 1`, `total = 0` and the root of its leaves. Both are signed, anchored and posted, and both are posted as an empty period: no pot is created, the registry's period advances by one, and the digest binds the root, the total of 0 and the leaf count exactly as for any other period (POST-3, POST-9, OPEN-13). No period is ever skipped and no statement that is valid off chain is refused on chain.

### 7.1 Statement file

The statement exchanged between builder, signers and transaction builders is one JSON file.

```
{
  "version": 2,
  "genesis_hash", "registry_policy", "registry_name",
  "period_eras", "hold_blocks",
  "period", "prev_digest", "rate", "period_cap",
  "leaves": [ { "kind": 1, "index", "pool_id", "blocks", "amount" } ],
  "leaf_count", "root", "total", "digest",
  "evidence": {
    "first_block", "last_block", "last_block_hash",
    "finalized_head": { "number", "hash" },
    "snapshot_time_ms", "cardano_snapshot": { "slot", "block_hash" },
    "blocks_paid", "blocks_unpaid"
  },
  "signatures": [ { "vkey", "signature" } ]
}
```

| Field | Type |
|---|---|
| `version` | the number 2 |
| `period_eras`, `hold_blocks`, `period`, `leaf_count`, `index`, `blocks`, `first_block`, `last_block`, `finalized_head.number`, `cardano_snapshot.slot`, `blocks_paid`, `blocks_unpaid` | `u32` |
| `kind` | the number 1 |
| `rate`, `period_cap`, `total`, `amount`, `snapshot_time_ms` | `u64` |
| `genesis_hash`, `prev_digest`, `root`, `digest`, `last_block_hash`, `finalized_head.hash`, `cardano_snapshot.block_hash`, `vkey` | 32 bytes |
| `registry_policy`, `pool_id` | 28 bytes |
| `registry_name` | 0 to 32 bytes |
| `signature` | 64 bytes |

- **STM-12 (canonical serialization).** A statement has exactly one file. The keys are the ones above, all present, none added, in the order shown. The file is UTF-8 without a byte order mark, indented by two spaces per level, with one key or array element per line, `": "` between a key and its value, no other whitespace, line feeds only, and one line feed after the closing brace. An empty array is `[]`. A `u32` is a JSON number in decimal with no sign, fraction, exponent or leading zero. A `u64` is a JSON string holding the same decimal form. Bytes are a JSON string of lowercase hex with no `0x`. This is what `JSON.stringify(statement, null, 2)` followed by a line feed writes for an object built in that key order. A reader MUST refuse a file whose bytes are not the canonical serialization of what it parses to, with `not-canonical`. `statement-file.json` holds whole files; the statement-file entries of `negative.json` break the form one way each.
- **STM-11 (evidence).** `evidence` is not signed. It lets a second party reproduce the inputs, and two honest runs over the same chain MUST write the same evidence. `first_block` and `last_block` are those of PER-2. `finalized_head` is the block at exactly `hold_block(p)`, by number and hash, whenever the run happens (PER-7); it is not the node's head at the time of the run. `last_block_hash` is the hash reached in step 3 of PER-7. `snapshot_time_ms` is `T_p` of MAP-5 and `cardano_snapshot` is the last Cardano block of the snapshot. `blocks_paid` is the sum of the leaves' `blocks`, and `blocks_paid + blocks_unpaid` equals `period_blocks`. A file whose evidence breaks one of the relations a reader can check from the file alone (the two block numbers, `finalized_head.number`, the two sums) is refused with `evidence-mismatch`.

### 7.2 Checking a statement

A recomputer or signer applies these checks in this order and refuses with the first code that applies. The codes are the `refused` values in `negative.json`.

| Rule | Check | Code |
|---|---|---|
| **STM-12** | The file is canonical | `not-canonical` |
| **STM-11** | The evidence is consistent with the file | `evidence-mismatch` |
| **STM-1** | The signer set satisfies ENC-12. Checked only where a signer set is known (below) | `bad-threshold`, `too-many-signers`, `duplicate-signer`, `unsorted-signers` |
| **STM-10** | `period_eras` and `hold_blocks` equal the checker's own, which with a registry are the registry datum's. So do `genesis_hash`, `registry_policy`, `registry_name`, `rate` and `period_cap` | `parameter-mismatch` |
| **STM-2** | `period` equals the next period: the registry's `next_period`, or in the interim the one section 10.1 derives | `wrong-period` |
| **STM-3** | `leaf_count` equals the number of leaves and is at most `MAX_LEAVES` | `leaf-count` |
| **STM-4** | For each leaf in order: kind is `0x01`; `index` equals its position; `blocks` is 1 to `period_blocks`; `pool_id` is strictly greater than the previous leaf's | `reserved-kind`, `unknown-kind`, `bad-index`, `zero-blocks`, `blocks-range`, `duplicate-pool`, `unsorted-leaves` |
| **STM-5** | Every `amount` equals AMT-2 applied to the leaves' `blocks`, the `rate` and the `period_cap` | `amount-mismatch` |
| **STM-6** | `total` equals the sum of the amounts | `total-mismatch` |
| **STM-7** | `root` equals the root of the leaves (ENC-6) | `root-mismatch` |
| **STM-8** | The signatures satisfy ENC-13 over the root digest built from the checker's own `genesis_hash`, registry NFT, period parameters, next period and last digest. Checked only where a signer set is known | `duplicate-signature`, `unsorted-signatures`, `unknown-signer`, `bad-signature`, `insufficient-signatures` |
| **STM-9** | The leaves equal the ones the checker derived itself under sections 5 and 6 | (recomputer only; see REC-4) |

A statement signed for another chain, another registry, another previous digest or other period parameters fails STM-8 as `bad-signature`.

Where a signer set is known: the builder holds no signer set. It runs STM-1 and STM-8 only when one is supplied to it, and otherwise runs every other check and writes a statement with an empty `signatures` list. A recomputer that signs for a registry MUST take the signer set from that registry's datum and MUST run STM-1, and STM-8 over the signatures already on the statement (REC-9). In the interim no signer set exists on chain; whoever pays from the float checks signatures against the keys it has configured.

The `statement.json` vectors hold the fields these checks read, not whole files. Their expected value names the digest, the 8746 anchor, and `posts`: `pot` when `total > 0` and `empty` when it is 0 (AMT-6).

### 7.3 Anchor under label 8746

- **ANC-1.** For every statement the builder publishes a Cardano transaction with metadata label 8746 holding the map below. Text values are lowercase hex, 64 characters at most, which fits the 64-byte metadata string limit.

  ```
  { "p": "materios-reward", "v": 2, "chain": genesis_hash, "eras": period_eras, "hold": hold_blocks,
    "period": int, "prev": prev_digest, "root": root, "total": decimal text, "leaves": int, "digest": digest }
  ```

- **ANC-2.** `"p": "materios-reward"` distinguishes these from receipt checkpoints, which use `"p": "materios"` under the same label. A consumer MUST ignore entries whose `p` or `v` it does not know. Revision 1 anchors have `"v": 1`.
- **ANC-3.** The anchor is published before the root is posted, by a key that is not a root signer's. The guardian watcher compares three things for each period: its own recomputed digest, the anchored digest and the digest the registry accepted. If any two differ, or the registry accepted a digest with no anchor, it cancels the pot (section 9.6). A period posted without a pot has nothing to cancel; the watcher reports the difference.

## 8. Claim authorization

A leaf is paid to a beneficiary address chosen by the holder of the pool's cold key and by no one else.

- **AUT-1 (beneficiary).** A beneficiary is a Shelley address with a verification-key payment credential and an optional stake credential. It encodes to 58 bytes: `0x00 ‖ payment_key_hash(28) ‖ stake_tag(1) ‖ stake_hash(28)`, where `stake_tag` is `0x00` (none; `stake_hash` is 28 zero bytes), `0x01` (stake key hash) or `0x02` (stake script hash). The leading `0x00` marks a key payment credential; script payment credentials and pointer addresses are not supported (OPEN-8).
- **AUT-2 (required signer).** A claim is authorized if the transaction lists `pool_id` among its required signers. The pool id is the key hash of the cold key, so the ledger has already checked the cold key's witness.
- **AUT-3 (signed message).** Otherwise a claim is authorized by `cold_vkey` and `signature` such that `BLAKE2b-224(cold_vkey) == pool_id` and `signature` is an Ed25519 signature by `cold_vkey` over:

  ```
  claim_message =
      "MATERIOS-REWARD-CLAIM-v1"  24 bytes
    ‖ pot_script_hash             28   hash of the pot validator being spent
    ‖ registry_policy             28
    ‖ u8(len(registry_name))       1
    ‖ registry_name
    ‖ u32(period)                  4   nonce, part 1
    ‖ u32(index)                   4   nonce, part 2
    ‖ beneficiary                 58
  ```

  The nonce is the pair (period, leaf index). A leaf is paid at most once (CLM-6), so a signed message can be used at most once in a given deployment, and the registry NFT keeps it from being used in another. The message layout is unchanged from revision 1; the pot script hash in it is new because the pot validator changed (CLM-9).
- **AUT-4.** With AUT-3 anyone may submit the claim; with either path the payout goes only to the beneficiary. A root signer never sees or chooses a payout address, because a leaf carries a pool id and no address.

## 9. Cardano state and transitions

There are three scripts: the registry (one UTxO, identified by the registry NFT), the treasury (any number of UTxOs at one script address) and the pot (one UTxO per period). Every datum named below is an inline datum. Constructor fields are listed in order with their index; the types are those of ENC-14.

### 9.0 Inputs, value and time

"Script input" means a transaction input whose payment credential is a script. That includes an address held by a native script, such as a multisig wallet: a Plutus validator sees only that the credential is a script. Reference inputs and collateral are not inputs in this sense.

- **INP-1.** Every input that pays the fee of a post, claim, expire, cancel or rotation, and every other input that is not the registry, the treasury or the pot as the transition allows, MUST be held by a verification key. A transaction that takes its fee from a native-script address is refused by POST-11, ROT-2 or POT-1. Funding (FND-1) runs no script and may come from any address.

Lovelace may be added to the registry in any registry transition and to a pot in a claim. It is never removed, and no other quantity may differ from what the rules state (REG-2, CLM-9). `value.json` holds accepted and refused values for both, and for the treasury's lovelace in a post (POST-10).

Time bounds are the transaction's validity interval in POSIX milliseconds.

- **TIM-1.** `lo` is the finite value of the interval's lower bound and `hi` the finite value of its upper bound. A transition that names a bound requires that bound to be finite and refuses the transaction otherwise. The validator does not read whether the ledger marks a bound inclusive or exclusive.
- **TIM-2.** "Not before `T`" is `lo ≥ T`: inclusive, the lower bound may equal `T`. "Before `T`" is `hi < T`: strict, the upper bound may not equal `T`. Every time rule is one of these two, or the width test `hi − lo ≤ MAX_POST_VALIDITY_MS`, which is inclusive:

  | Rule | Transition | Comparison |
  |---|---|---|
  | POST-7, ROT-3 | post, propose | `hi − lo ≤ MAX_POST_VALIDITY_MS` |
  | POST-8 | post | `open_time = hi + claim_delay_ms`, `expiry = open_time + claim_window_ms` |
  | ROT-3 | propose | `effective_time = hi + rotation_delay_ms` |
  | CLM-2 | claim | `lo ≥ open_time` and `hi < expiry` |
  | CAN-2 | cancel | `hi < open_time` |
  | EXP-2 | expire | `lo ≥ expiry` |
  | ROT-4 | activate | `lo ≥ effective_time` |
  | ROT-5 | veto | `hi < effective_time` |

- **TIM-3.** This is the reading lane C built, adopted unchanged, and it is safe. The ledger makes a transaction valid from the start of its `invalid_before` slot (an inclusive lower bound) to just before the start of its `invalid_hereafter` slot (an exclusive upper bound), so a transaction lands at a time `t` with `lo ≤ t < hi`. A cancel therefore lands strictly before `open_time` and a claim at or after it; a claim lands strictly before `expiry` and an expire at or after it; a veto lands strictly before `effective_time` and an activation at or after it. Each pair is disjoint under either marking of either bound. Treating the upper bound as if it were inclusive costs one slot: a transaction whose `invalid_hereafter` slot starts exactly at `T` is refused although it could only land before `T`. A builder sets `invalid_hereafter` to a slot that starts before `T`. `time.json` holds each comparison at its boundary.

### 9.1 Registry datum

`RegistryDatum` = constructor 0:

| # | Field | Type | Changes |
|---|---|---|---|
| 0 | `version` | `Int` = 2 | never |
| 1 | `genesis_hash` | `Bytes(32)` | never |
| 2 | `cmatra_policy` | `Bytes(28)` | never |
| 3 | `cmatra_name` | `Bytes` (0 to 32) | never |
| 4 | `treasury` | `Address` | never |
| 5 | `pot` | `Address` | never |
| 6 | `rate` | `Int` | never |
| 7 | `period_cap` | `Int` | never |
| 8 | `claim_delay_ms` | `Int` | never |
| 9 | `claim_window_ms` | `Int` | never |
| 10 | `rotation_delay_ms` | `Int` | never |
| 11 | `guardians` | `List<Bytes(28)>` key hashes | never |
| 12 | `guardian_threshold` | `Int` | never |
| 13 | `signers` | `List<Bytes(32)>` | ActivateRotation |
| 14 | `threshold` | `Int` | ActivateRotation |
| 15 | `next_period` | `Int` | PostRoot |
| 16 | `last_digest` | `Bytes(32)` | PostRoot |
| 17 | `rotation_nonce` | `Int` | ActivateRotation, VetoRotation |
| 18 | `pending` | `Pending` | ProposeRotation, ActivateRotation, VetoRotation |
| 19 | `period_eras` | `Int` | never |
| 20 | `hold_blocks` | `Int` | never |

`Pending` = constructor 0 `[]` (no rotation) or constructor 1 `[signers: List<Bytes(32)>, threshold: Int, effective_time: Int]`.

`RegistryRedeemer`:

| Constructor | Name | Fields |
|---|---|---|
| 0 | `PostRoot` | `[root: Bytes(32), total: Int, leaf_count: Int, signatures: List<(Bytes(32), Bytes(64))>]` |
| 1 | `ProposeRotation` | `[signers: List<Bytes(32)>, threshold: Int, signatures: List<(Bytes(32), Bytes(64))>]` |
| 2 | `ActivateRotation` | `[]` |
| 3 | `VetoRotation` | `[]` |

Each element of `signatures` is the two-element list `[vkey, signature]` (ENC-14). The mint redeemer is any Plutus Data and is not read.

The registry script takes one parameter, `seed: OutputReference`, the output whose spending makes the mint a single one. The treasury script takes one parameter, `registry_policy: Bytes(28)`. The pot script takes none.

- **REG-5 (the NFT).** The registry is one script with a mint purpose and a spend purpose. The policy id of the registry NFT is therefore the registry's own script hash, and `registry_policy` in every digest, claim message and pot datum is that hash. The asset name is `REGISTRY_NAME`. The registry learns its NFT from its own input: the policy is the script hash of the address it is spent from, and the input holds exactly one token of that policy.
- **REG-1 (mint).** The policy mints only in a transaction that spends `seed`, so it mints once. That transaction mints exactly one token under the policy, with asset name `REGISTRY_NAME` and quantity 1, into exactly one output. That output has the registry script as its payment credential, no reference script, a value of lovelace and the NFT and nothing else, and an inline `RegistryDatum` that satisfies every constraint below. There is no burn. The code in brackets is the `refused` value in `registry-mint.json`, in the order the vectors apply them.

  | Constraint | Code |
  |---|---|
  | `seed` is spent | `seed-not-spent` |
  | one token, named `REGISTRY_NAME`, quantity 1 | `bad-mint` |
  | the output is at the registry script | `not-at-registry` |
  | the output holds no other asset | `extra-asset` |
  | the output has no reference script | `reference-script` |
  | `version` is 2 | `bad-version` |
  | `genesis_hash` is 32 bytes, `cmatra_policy` 28 bytes, `cmatra_name` at most 32 bytes | `bad-datum-bytes` |
  | `0 ≤ rate ≤ MAX_AMOUNT` | `bad-rate` |
  | `0 ≤ period_cap ≤ MAX_AMOUNT` | `bad-period-cap` |
  | the three delays are not negative | `bad-delay` |
  | `guardians` is 1 to `MAX_GUARDIANS` key hashes of 28 bytes in strictly ascending order | `bad-guardians` |
  | `1 ≤ guardian_threshold ≤ len(guardians)` | `bad-guardian-threshold` |
  | `signers` and `threshold` satisfy ENC-12 | the codes of STM-1 |
  | `0 ≤ next_period ≤ 2^32 − 1` | `bad-next-period` |
  | `last_digest` is 32 zero bytes | `nonzero-digest` |
  | `rotation_nonce` is 0 | `nonzero-nonce` |
  | `pending` is no rotation | `pending-rotation` |
  | `period_eras` and `hold_blocks` are in the ranges of section 2.2 | `bad-parameters` |

  The mint checks all of them because none can be corrected later (REG-3). It cannot check that `treasury` and `pot` are the real scripts; section 9.8 does.
- **REG-2.** Every registry transition has exactly one input holding the registry NFT and puts it back in output 0: at the same address (payment and stake credential), with an inline datum and no reference script, holding exactly the same quantity of every asset other than lovelace, and at least as much lovelace as the input (`asset-changed`, `lovelace-removed` in `value.json`). Anyone may add lovelace in any transition; no transition can take any out.

  The registry's datum grows by about 1.1 kB when a rotation is pending and a larger signer set is installed, and the ledger's minimum for an output rises with its size and with the protocol's price per byte. Because lovelace can be added, neither can leave the registry unable to move. A deployment SHOULD still mint the registry with 50 ada. The largest datum (16 guardians, 16 signers, 16 pending signers) needs about 9.3 ada at 4310 lovelace per byte, by this lane's estimate.
- **REG-3.** A transition changes only the fields its row above allows. A new deployment is the only way to change the others (OPEN-9).
- **REG-4.** No registry transition mints or burns any token.

### 9.2 Post root

- **POST-1.** REG-2, REG-3 and REG-4 hold.
- **POST-2.** `0 ≤ leaf_count ≤ MAX_LEAVES` and `0 ≤ total ≤ period_cap` (`leaf-count`, `total-over-cap` in `post.json`).
- **POST-3.** If `leaf_count == 0` then `total == 0` and `root == EMPTY` (`empty-period-total`, `empty-period-root`). A `total` of 0 with `leaf_count ≥ 1` is accepted: it is the statement whose amounts all round to zero (AMT-6). A pot is created if and only if `total > 0`.
- **POST-4.** The validator builds the root digest (section 4.4) from the datum's `genesis_hash`, its own NFT (REG-5), the datum's `period_eras` and `hold_blocks`, `period = next_period`, `prev_digest = last_digest`, and the redeemer's `root`, `total` and `leaf_count`.
- **POST-5.** `signatures` satisfies ENC-13 against the datum's `signers` and `threshold`, and `threshold ≥ 1`.
- **POST-6.** The output datum has `next_period + 1` and `last_digest` equal to the digest of POST-4. The period therefore advances by exactly one per post, with or without a pot, and a digest cannot be posted twice.
- **POST-7.** `lo` and `hi` are finite and `hi − lo ≤ MAX_POST_VALIDITY_MS` (TIM-2).
- **POST-8.** If `total > 0`, output 1 is the pot: at the datum's `pot` address exactly (payment and stake credential), with no reference script, holding exactly `total` of the cMATRA asset, lovelace, and no other asset. Its inline datum is the `PotDatum` of section 9.4 with every field fixed by the registry: the registry NFT, `period = next_period` (before the increment), `root`, `leaf_count`, `remaining = total`, `claimed` = `ceil(leaf_count / 8)` zero bytes, `open_time = hi + claim_delay_ms`, `expiry = open_time + claim_window_ms`, and the datum's cMATRA asset, `treasury`, `guardians` and `guardian_threshold`. The pot's lovelace has no upper bound; what the treasury may give toward it has one (POST-10).
- **POST-9.** If `total == 0`, no output has the payment credential of the datum's `pot` address, under any stake credential, and no input has the treasury's payment credential.
- **POST-10 (conservation).** Let `IN` be the sum of the values of all inputs whose payment credential is the treasury script, and `OUT` the sum of the values of all outputs whose address equals `treasury` exactly (payment and stake credential). Then cMATRA in `OUT` equals cMATRA in `IN` minus `total`; lovelace in `OUT` is at least lovelace in `IN` minus the smaller of the pot's lovelace and `MAX_POT_LOVELACE` (`treasury-lovelace` in `value.json`); every other asset in `OUT` is at least its quantity in `IN`. Treasury outputs carry no reference script.
- **POST-11.** The only script inputs are the registry input and treasury inputs (INP-1).

Inputs are recognized by payment credential because anyone can send funds to the treasury script under a different stake credential, and those funds still belong to the treasury. Outputs are matched on the whole address so that a transaction cannot move treasury funds to an address that delegates their stake elsewhere. The pot of a period is output 1 of the transaction that posted it. A watcher identifies it that way and never by its address alone, since anyone can pay to the pot script.

The ledger sets the least lovelace a pot may hold; the registry does not check it. A pot of 1024 leaves needs about 3.0 ada with 3 guardians and about 4.8 ada with 16, at 4310 lovelace per byte, by this lane's estimate. When the ledger's minimum is above `MAX_POT_LOVELACE` the poster pays the difference, so a rise in the price per byte cannot stop posts.

### 9.3 Treasury

- **TRS-1.** A treasury UTxO may be spent only in a transaction that also spends the UTxO holding the registry NFT. The treasury validator checks nothing else; POST-10 and ROT-2 do the rest. The treasury datum and redeemer are any Plutus Data and are ignored, and a UTxO with no datum is spendable.
- **FND-1 (fund).** Funding is a plain payment of cMATRA and ada to the `treasury` address. It runs no script and needs no datum, so the offline multisig station, which signs only plain payments, can do it.
- **FND-2.** There is no withdrawal other than POST-10. No key can take funds out of the treasury.

### 9.4 Pot datum

`PotDatum` = constructor 0:

| # | Field | Type |
|---|---|---|
| 0 | `registry_policy` | `Bytes(28)` |
| 1 | `registry_name` | `Bytes` |
| 2 | `period` | `Int` |
| 3 | `root` | `Bytes(32)` |
| 4 | `leaf_count` | `Int` |
| 5 | `remaining` | `Int` |
| 6 | `claimed` | `Bytes` (ENC-9) |
| 7 | `open_time` | `Int` |
| 8 | `expiry` | `Int` |
| 9 | `cmatra_policy` | `Bytes(28)` |
| 10 | `cmatra_name` | `Bytes` |
| 11 | `treasury` | `Address` |
| 12 | `guardians` | `List<Bytes(28)>` |
| 13 | `guardian_threshold` | `Int` |

The pot datum is unchanged from revision 1. The pot validator takes no parameters and reads no reference input: everything it needs is in the datum, which POST-8 pins. A UTxO sent to the pot address by anyone else holds only the sender's own funds, and every exit from it is a claim against its own root or a transfer to the address in its own datum, so a counterfeit pot cannot touch a real one (POT-1).

`PotRedeemer`:

| Constructor | Name | Fields |
|---|---|---|
| 0 | `Claim` | `[index: Int, pool_id: Bytes(28), blocks: Int, amount: Int, proof: List<Bytes(32)>, beneficiary: Address, authorization: Authorization]` |
| 1 | `Expire` | `[]` |
| 2 | `Cancel` | `[]` |

`Authorization` = constructor 0 `[]` (required signer, AUT-2) or constructor 1 `[cold_vkey: Bytes(32), signature: Bytes(64)]` (signed message, AUT-3).

- **POT-1.** In every pot transition the pot input is the only script input of the transaction (INP-1). Two pots, or a pot and the registry or treasury, can never be spent together, so one output can never satisfy two validators.
- **POT-2.** No pot transition mints or burns any token.

### 9.5 Claim

- **CLM-1.** POT-1 and POT-2 hold.
- **CLM-2.** `lo` and `hi` are finite, `lo ≥ open_time` and `hi < expiry` (TIM-2).
- **CLM-3.** The validator builds the leaf (section 4.1) with kind `0x01` and the redeemer's `index`, `pool_id`, `blocks` and `amount`. It has no way to build a leaf of another kind.
- **CLM-4.** `0 ≤ index < leaf_count` and `len(proof) == depth(leaf_count)`.
- **CLM-5.** The proof folds to `root` (ENC-7).
- **CLM-6.** Bit `index` of `claimed` is 0.
- **CLM-7.** `0 < amount ≤ remaining`.
- **CLM-8.** The claim is authorized by AUT-2 or AUT-3 for `pool_id`, with the claim message built from this pot's script hash, the datum's registry NFT and `period`, the redeemer's `index`, and the encoding of `beneficiary`. `beneficiary` has a key payment credential and no pointer.
- **CLM-9.** Output 0 is the pot's continuation: the same address as the pot input, no reference script, and an inline datum equal to the input datum except `remaining − amount` and bit `index` of `claimed` set. Its value holds lovelace and cMATRA and no other asset: cMATRA is the input's quantity less exactly `amount`, and lovelace is at least the input's (`other-asset`, `cmatra-mismatch`, `lovelace-removed` in `value.json`). "No other asset" is the strict reading: the continuing output holds nothing but lovelace and cMATRA, whatever the input held. A real pot never holds anything else (POST-8).
- **CLM-10.** Output 1 is at `beneficiary` exactly (payment and stake credential) and holds at least `amount` of the cMATRA asset.

The pot remains after its last claim with `remaining = 0` and returns its ada to the treasury at expiry. A pot whose lovelace falls below a raised ledger minimum can be topped up by any claimer, and if nobody does, it still expires to the treasury, because EXP-3 asks for at least the pot's value.

### 9.6 Expire and cancel

- **EXP-1.** POT-1 and POT-2 hold.
- **EXP-2.** `lo` is finite and `lo ≥ expiry` (TIM-2).
- **EXP-3.** Output 0 is at the datum's `treasury` address exactly, carries no reference script, and holds at least the pot input's whole value (every asset, including lovelace).
- **EXP-4.** No signature is required. Anyone may expire a pot.
- **CAN-1.** POT-1 and POT-2 hold.
- **CAN-2.** `hi` is finite and `hi < open_time` (TIM-2).
- **CAN-3.** At least `guardian_threshold` distinct key hashes from `guardians` are among the transaction's required signers, and `guardian_threshold ≥ 1`.
- **CAN-4.** Output 0 satisfies EXP-3. A cancelled pot can go nowhere but the treasury.

CLM-2 and CAN-2 are disjoint, so no claim can precede a cancel and no cancel can follow the open time. A cancelled period is not posted again (OPEN-4).

### 9.7 Rotate signers

- **ROT-1.** REG-2, REG-3 and REG-4 hold for all three rotation redeemers.
- **ROT-2.** The registry input is the only script input (INP-1). A rotation cannot spend the treasury.
- **ROT-3 (propose).** `pending` is none. The proposed `signers` and `threshold` satisfy ENC-12. `signatures` satisfies ENC-13 against the current `signers` and `threshold` over the rotation digest (section 4.5) built with the datum's `rotation_nonce` and the proposed set. `lo` and `hi` are finite with `hi − lo ≤ MAX_POST_VALIDITY_MS`. The output datum's `pending` is `[signers, threshold, hi + rotation_delay_ms]`.
- **ROT-4 (activate).** `pending` is set, `lo` is finite and `lo ≥ effective_time`. The output datum has the pending `signers` and `threshold`, `pending` none and `rotation_nonce + 1`. Anyone may activate.
- **ROT-5 (veto).** `pending` is set, `hi` is finite and `hi < effective_time`, and at least `guardian_threshold` guardians are required signers. The output datum has `pending` none and `rotation_nonce + 1`, so the vetoed proposal's signatures cannot be used again (OPEN-10).
- **ROT-6.** Until a rotation is activated the current set keeps posting roots. A rotation does not touch `next_period` or `last_digest`.

### 9.8 Verifying a deployment

Nothing on chain can check that the registry datum names the real treasury and pot, or that the parameters are the ones that were announced. A deployment verifier does, off chain, from the compiled blueprint (`cardano/reward-claim/plutus.json`) and the chain.

- **DEP-1.** The registry script is the blueprint's registry with `seed` applied, `seed` was spent by the transaction that minted the NFT, the NFT's policy id is that script's hash, its asset name is `REGISTRY_NAME`, and exactly one unit exists.
- **DEP-2.** The payment credential of the datum's `pot` address is the hash of the blueprint's pot script. The payment credential of the datum's `treasury` address is the hash of the blueprint's treasury script with the registry policy id applied. Both stake credentials are the ones the deployment published.
- **DEP-3.** The registry UTxO is at the registry script, under the stake credential the deployment published, and its datum decodes as section 9.1 with `version` 2.
- **DEP-4.** `genesis_hash` is the Materios chain's, the cMATRA asset is the real one, and `rate`, `period_cap`, `period_eras`, `hold_blocks`, the three delays, the guardians and their threshold, the signers and their threshold, and `next_period` (the deployment's `first_period`) equal the published values.
- **DEP-5.** The registry holds the lovelace REG-2 recommends, and a pot datum of `MAX_LEAVES` leaves with the deployment's guardians fits the transaction size limit together with a post's signatures.
- **DEP-6.** Until DEP-1 to DEP-5 pass, nothing is paid to the treasury address (FND-1), no signer signs a statement for the registry (REC-9), and no statement builder is configured with its policy id. A verifier that finds a difference reports the field and both values.

## 10. Refusal lists

A refusal is a code from this document and a free-text detail. The code is normative; the detail is not. A refusal happens before any output is written.

### 10.1 Statement builder

- **BLD-1.** The node's genesis hash is not the configured one, or (once a registry exists) not the registry's `genesis_hash`: `genesis-mismatch`.
- **BLD-2.** PER-4 or PER-7 does not hold: `hold-not-reached`, `not-finalized`, `header-hash-mismatch`, `broken-chain`. The blocks handed to the statement are not exactly the period's, once each: `block-out-of-period`, `duplicate-block`, `block-gap`.
- **BLD-3.** MAP-5's stability bound does not hold, or the Cardano source cannot return spent outputs, or a datum cannot be had as MAP-10 requires: `cardano-not-stable`, `cardano-no-spent-outputs`, `datum-unavailable`.
- **BLD-4.** A header in the period has no `aura` pre-runtime digest, more than one, or one whose payload is not a SCALE `u64`: `missing-aura-digest`, `duplicate-aura-digest`, `bad-aura-digest`. A seal that is checked and does not verify: `bad-seal` (MAP-9). An empty authority set: `author-not-in-authority-set` (MAP-1).
- **BLD-5.** The statement would need more than `MAX_LEAVES` leaves (`too-many-leaves`), or the statement it built fails any of STM-10 and STM-2 to STM-7, or STM-1 and STM-8 when a signer set was supplied to it (the codes of section 7.2).
- **BLD-6 (with a registry).** The builder reads the registry datum from its own Cardano source: the unspent output holding the registry NFT. It refuses with `parameter-mismatch` when the datum's `genesis_hash`, `period_eras`, `hold_blocks`, `rate` or `period_cap` differ from its configuration, with `wrong-period` when `period` is not the datum's `next_period`, and with `wrong-prev-digest` when the previous digest BLD-13 derives from its own files is not the datum's `last_digest`. The statement's `prev_digest` is the datum's `last_digest`.
- **BLD-13 (the builder's own chain).** The builder keeps one statement file per period and derives the next period and the previous digest from them and from `first_period`. For `period < first_period` it refuses with `wrong-period`. For `period == first_period` the previous digest is 32 zero bytes. Otherwise it needs its own file for `period − 1`: with none it refuses with `wrong-period`; if that file is not canonical (STM-12), is not for `period − 1`, has another `genesis_hash`, registry NFT, `period_eras` or `hold_blocks` than the configuration, or its `digest` is not the root digest of its own fields, it refuses with `wrong-prev-digest`. The previous digest is that file's `digest`. In the interim this is the only source of the next period and the last digest, and the digest uses the zero registry id of ENC-11. With a registry, BLD-6 is applied as well. `sequence.json` holds these cases.
- **BLD-14.** State the period needs is not available: `state-unavailable` (MAP-11). A record file fails RCD-4 or RCD-5: the codes named there.
- **BLD-12.** Any leaf has a kind other than `0x01`: `reserved-kind`, `unknown-kind`.
- **BLD-15 (order).** Where more than one refusal applies, the builder reports the one from the earliest step below. Within a step that ranges over blocks, any failing block may be the one reported; for one block the codes apply in the order listed.

  | Step | What is checked | Codes, in order |
  |---|---|---|
  | 1 | the configuration and the period have encodings | `no-encoding`, `bad-parameters`, `period-range` |
  | 2 | the builder's own chain of statement files (BLD-13) | `wrong-period`, `wrong-prev-digest` |
  | 3 | the node's chain (BLD-1) | `genesis-mismatch` |
  | 4 | the registry, when one exists (BLD-6) | `parameter-mismatch`, `wrong-period`, `wrong-prev-digest` |
  | 5 | the holding delay (PER-4) | `hold-not-reached` |
  | 6 | the hold block and the walk down to the last block (PER-7 steps 2 and 3) | `not-finalized`, `header-hash-mismatch`, `broken-chain` |
  | 7 | the Cardano snapshot (MAP-5, MAP-10) | `state-unavailable` (the once-per-period read), `cardano-no-spent-outputs`, `cardano-not-stable`, `datum-unavailable` |
  | 8 | the period's blocks (PER-7 step 4, section 6.1, or RCD-4 and RCD-5) | `state-unavailable`, `not-canonical`, `not-finalized`, `header-hash-mismatch`, `missing-aura-digest`, `duplicate-aura-digest`, `bad-aura-digest`, `bad-record`, `author-not-in-authority-set`, `bad-seal`, `record-hash-mismatch`, `record-chain-broken`, `block-out-of-period`, `duplicate-block`, `block-gap`, `broken-chain` |
  | 9 | the statement (BLD-5) | `too-many-leaves`, then the codes of section 7.2 in its order |
  | 10 | the output directory | `period-already-built` |

  `period-already-built`: a file for the period exists and, with its signatures removed, is not byte for byte the statement just built. Building a period again and getting the same bytes changes nothing and is not a refusal.

### 10.2 Transaction builders

- **BLD-7 (post).** The signatures fail ENC-13, the treasury inputs hold less than `total` cMATRA, a fee input is not key-held (INP-1), or the transaction it built does not satisfy POST-1 to POST-11 when evaluated against the compiled scripts. For `total == 0` it builds a post with no pot and no treasury input (POST-9).
- **BLD-8 (claim).** The leaf is not in the statement, the proof does not fold to the pot's root, the leaf's bit is set, the amount is zero, the validity interval does not satisfy CLM-2 as TIM-2 reads it, the beneficiary is not a key-payment Shelley address, or the authorization does not verify for the leaf's `pool_id`. A claim builder never accepts a beneficiary from the statement or from a signer: it comes from the pool operator's own input or signed message.
- **BLD-9 (expire, cancel).** The time condition of EXP-2 or CAN-2 does not hold, or the output would not be the datum's `treasury` address.
- **BLD-10 (fund).** The destination is not the registry's `treasury` address byte for byte, or the transaction carries a datum, a script or a reference script, or the deployment has not passed section 9.8.
- **BLD-11 (rotate).** The proposed set fails ENC-12, a rotation is already pending, or the signatures were made over a different `rotation_nonce`.

### 10.3 Independent recomputer and signer

A recomputer MUST refuse to sign, and MUST report the difference, when:

- **REC-1.** Any of BLD-1 to BLD-4 or BLD-14 applies to its own node, its own record files and its own Cardano source. It MUST NOT take headers, state, records or registrations from the builder or from a node it does not operate.
- **REC-2.** The statement fails any of STM-12, STM-11, STM-10 and STM-2 to STM-7.
- **REC-3.** It cannot derive the statement itself (missing state for a parent block, a pruned node with no record file of its own, an unreadable datum). It does not sign what it could not recompute.
- **REC-4.** The leaves it derived differ from the statement's in any byte, or the statement file it would write, with the signatures removed, differs from the one it was given in any byte. Evidence is part of that comparison.
- **REC-5.** The digest it computed differs from the one it is asked to sign, or from the one anchored under label 8746 for that period.
- **REC-6.** It has already signed a different digest for the same registry and period. A signer signs at most one digest per period.
- **REC-7.** The registry's `next_period` or `last_digest` is not what the statement assumes.
- **REC-8.** The Aura seal of any block of the period does not verify (MAP-9). A recomputer that cannot verify sr25519 does not sign.
- **REC-9.** It signs for a registry and does not have the signer set from that registry's datum, read from its own Cardano source, or its own key is not in that set, or STM-1 or STM-8 fails for the signatures already on the statement, or the deployment has not passed section 9.8.

The recomputer is written from this document by a different author and model than the builder and shares no code with it.

## 11. Vectors

`tools/reward-vectors/` holds a generator (`generate.ts`), an independent checker (`check.ts`) and the vectors. They need Node 24.2 or later and nothing else. The repository has no `@noble/hashes`, and `node:crypto` has no 32-byte BLAKE2b, so `blake2b.ts` implements RFC 7693 and is tested against the RFC's vector and against `node:crypto`'s 64-byte BLAKE2b. The generator does Ed25519 with its own curve arithmetic; the checker screens bytes and calls `node:crypto`.

```
node tools/reward-vectors/check.ts
node --test tools/reward-vectors/blake2b.test.ts tools/reward-vectors/check.test.ts
```

Each vector is `{ name, input, expected }`. `expected` is either the recomputed values or `{ "refused": code }`. `check.test.ts` changes every expected value in every file, one at a time, and requires the checker to notice each.

| File | Vectors | Covers | Rules |
|---|---|---|---|
| `leaf.json` | 8 | leaf encoding and hash; reserved and unknown kinds; values outside their widths | ENC-1 to ENC-3 |
| `node.json` | 4 | node hash, order sensitivity, `EMPTY` | ENC-4, ENC-5 |
| `tree.json` | 6 | roots and every proof for 0, 1, 2, 3, 5 and 8 leaves | ENC-6, ENC-7 |
| `bitmap.json` | 9 | claimed bitmap layout | ENC-9 |
| `digest.json` | 10 | root digest preimage and digest under several period parameters | ENC-10, ENC-11, PER-6 |
| `rotation.json` | 7 | rotation digest; invalid signer sets | ENC-12, ROT-3 |
| `amounts.json` | 15 | rate times blocks, cap reached, zero-block pool omitted, sorting, all-zero and mixed-zero statements, `period_eras` 1 | AMT-1 to AMT-6 |
| `period.json` | 39 | period and era bounds, block to period, hold block, for three parameter pairs | PER-1 to PER-4, PER-6 |
| `claim-message.json` | 6 | beneficiary encoding, claim message, pool id, signature check | AUT-1, AUT-3 |
| `statement.json` | 9 | signed statements, their 8746 anchors and whether they post a pot | STM-1 to STM-10, ANC-1, AMT-6 |
| `statement-file.json` | 7 | whole statement files in canonical form, and a statement with an undefined key that has none | STM-11, STM-12 |
| `sequence.json` | 12 | the previous digest from the builder's own files and from a registry | BLD-6, BLD-13 |
| `claim.json` | 7 | accepted claims and the pot state after them | CLM-3 to CLM-7, CLM-9 |
| `post.json` | 15 | what a registry does with a post: digest, next period, pot or none | POST-2 to POST-6, POST-8, POST-9 |
| `value.json` | 21 | lovelace and assets of the registry, the pot and the treasury across a transition | REG-2, CLM-9, POST-10 |
| `time.json` | 24 | every time comparison at its boundary | TIM-1, TIM-2 |
| `plutus-data.json` | 22 | every datum, redeemer and address shape, as data and as CBOR | ENC-14, sections 9.1 and 9.4 |
| `registry-mint.json` | 31 | the constraints of the registry mint | REG-1, REG-5 |
| `ed25519.json` | 20 | strict Ed25519 verification, step by step | HSH-4 |
| `record.json` | 12 | header hash, set and configuration digests, records, record chains | RCD-1 to RCD-5 |
| `negative.json` | 73 | statements (26), claims (11), statement files (18) and record chains (18) that must be refused, with the code | STM-*, CLM-*, RCD-*, MAP-1 |

357 vectors in 21 files. Revision 1 had 114 in 12.

The keys in the vectors are derived from public labels in `generate.ts` and protect nothing. No vector covers the Aura seal (MAP-9): the tools have no sr25519. No vector covers the ECDSA signature of MAP-3.

## 12. Lanes

Each lane implements the rules listed and tests them against the vectors named. A lane that finds a rule it cannot implement as written reports it; it does not reinterpret it.

| Lane | Builds | Rules it MUST implement | Vectors it MUST pass |
|---|---|---|---|
| C: Aiken contracts (`cardano/reward-claim/`) | registry, treasury and pot validators, the registry NFT policy, leaf and Merkle libraries, the committee signature check with threshold at least 1 | HSH-1 to HSH-3; ENC-1 to ENC-14; AUT-1 to AUT-4; INP-1; TIM-1 to TIM-3; REG-1 to REG-5; POST-1 to POST-11; TRS-1; POT-1, POT-2; CLM-1 to CLM-10; EXP-1 to EXP-4; CAN-1 to CAN-4; ROT-1 to ROT-6 | `leaf`, `node`, `tree`, `bitmap`, `digest`, `rotation`, `claim-message`, `claim`, `post`, `value`, `time`, `plutus-data`, `registry-mint`, and the claim entries of `negative`; one failing test per numbered rule |
| B1: statement builder (`tools/reward-statement/`) | statement file and 8746 anchor from a node or its own record files and a Cardano source; the recorder | HSH-4; PER-1 to PER-7; MAP-1 to MAP-11 (MAP-9 as SHOULD); RCD-1 to RCD-6; AMT-1 to AMT-6; ENC-1 to ENC-11; STM-1 to STM-7, STM-10 to STM-12; ANC-1 to ANC-3; BLD-1 to BLD-6, BLD-12 to BLD-15 | `leaf`, `node`, `tree`, `digest`, `amounts`, `period`, `statement`, `statement-file`, `sequence`, `ed25519`, `record`, and the statement, statement-file and record entries of `negative` |
| B2: independent recomputer and signer (operator-kit) | the same statement from a second node, and the signature | everything in B1 except ANC-1, with MAP-9 as MUST; STM-8, STM-9; ENC-12, ENC-13; REC-1 to REC-9 | the same as B1; a differential test that B1 and B2 write byte-identical statement files for a recorded period |
| D: transaction builders, claim CLI and deployment verifier (`tools/reward-claim/`) | post-root, claim, expire, cancel, rotate and fund transactions; the checks of section 9.8 | ENC-1 to ENC-14; AUT-1 to AUT-4; INP-1; TIM-1 to TIM-3; FND-1, FND-2; DEP-1 to DEP-6; BLD-7 to BLD-12; and it MUST produce transactions that satisfy every POST, CLM, EXP, CAN and ROT rule when evaluated against lane C's blueprint | `tree`, `bitmap`, `digest`, `rotation`, `claim-message`, `claim`, `post`, `value`, `time`, `plutus-data`, `registry-mint`, `negative` |
| A: runtime root (after genesis) | an on-chain authorship root per era | PER-1 to PER-3; MAP-1; ENC-2 to ENC-6. It replaces the parent-state reads of section 6.1 item 3 and fills `authorship_root` of RCD-1; the Cardano side is unchanged | `leaf`, `node`, `tree`, `period` |
| F: operator documentation | the claim, signer, recorder and deployment runbooks | describes AUT-2 and AUT-3, FND-1, INP-1, REC-6, section 6.3, section 9.8 and the guardian duties of ANC-3 | none |

Lanes B1, B2, C and D depend only on this document and the vectors. D also depends on C's compiled blueprint.

## 13. Open questions

Each is decided by default here so that the lanes can proceed. Changing a default that affects bytes (OPEN-8, OPEN-11) needs a new vector set.

- **OPEN-1. The rate and the cMATRA asset.** The rate and the cap are decided for mainnet (section 2.3). Still open: the cMATRA policy id and decimals, which are inputs to the mint.
- **OPEN-2. Holding delay.** Closed in revision 2: `hold_blocks` is a deployment parameter, 14400 on mainnet.
- **OPEN-3. Delays on Cardano.** Defaults: `claim_delay_ms` 172 800 000 (48 hours, the guardian's window), `claim_window_ms` 15 552 000 000 (180 days), `rotation_delay_ms` 604 800 000 (7 days), `MAX_POST_VALIDITY_MS` one hour. A post's `open_time` is computed from the transaction's upper bound, so the real guardian window is at least `claim_delay_ms`.
- **OPEN-4. A cancelled period. OPEN, for the CEO.** Default, unchanged in revision 2: it is not posted again; the registry has already advanced. The funds are back in the treasury, and paying the affected pools is an off-chain decision. The alternative, letting the guardian's cancel rewind the registry, makes the pot depend on the registry and gives the guardian a way to stall every later period.
- **OPEN-5. Which seats count as permissioned.** Default: any cross-chain key that was ever in a permissioned candidates list up to the snapshot (MAP-6). A key that leaves the permissioned list and later registers through a pool stays excluded and needs a new cross-chain key. The alternative is to reproduce Ariadne's own input for every sidechain epoch, which needs the selection's exact Cardano epoch mapping.
- **OPEN-6. Ambiguous seats.** Default: a seat matched by registrations under more than one cold key earns nothing (MAP-4).
- **OPEN-7. The Cardano snapshot.** Default: by the timestamp of the period's last Materios block (MAP-5), with 2160 blocks of depth. It includes registrations that were later spent, so a pool that deregisters during a period is still paid for the blocks it authored.
- **OPEN-8. Script beneficiaries.** Default: refused. A script address may need a specific datum to be spendable, and with AUT-3 a third party submits the transaction.
- **OPEN-9. Changing parameters.** Default: `rate`, `period_cap`, `period_eras`, `hold_blocks`, the delays and the guardian set never change in a deployment. A change is a new registry, treasury funding and digest chain.
- **OPEN-10. Guardian veto of a rotation.** Default: allowed until the rotation's effective time (ROT-5). Without it the rotation delay protects nothing. It lets the guardian block rotations but not posts or claims.
- **OPEN-11. Size limits.** Defaults: 1024 leaves, 16 signers, 16 guardians. The committee holds at most 32 seats at a time (`runtime/src/lib.rs:834`); 1024 allows for turnover within a period.
- **OPEN-12. Signing the claim message with a cold key.** Default: AUT-3 signs the raw message bytes. Whether the tools pool operators already use for cold keys, and hardware wallets in particular, can sign an arbitrary message of 147 bytes plus the registry asset name has not been checked. AUT-2 needs only an ordinary transaction witness. Lane F decides which path the runbook leads with.
- **OPEN-13. Empty periods.** Decided in revision 2: a period with no leaves and a period whose amounts all round to zero are both posted, without a pot (AMT-6), so that every period has a signed digest and the chain of digests has no gaps.
- **OPEN-14. Who signs.** The size of the signer set and its threshold are a deployment decision. This interface requires only `1 ≤ threshold ≤ count ≤ 16`. While every signer is FPS, claims are not trustless.
- **OPEN-15. Plutus builtins.** Closed by lane C: `integerToByteString`, `readBit`, `writeBits`, `replicateByte`, `blake2b_256`, `blake2b_224` and `verifyEd25519Signature` are available in Plutus V3 as compiled by Aiken v1.1.22, and the encodings needed no arithmetic fallback. Lane C ran them in Aiken's machine and on no network.
- **OPEN-16. Unattributed blocks.** Default: a block that fails MAP-2 is unpaid and counted, and the statement is still produced. Refusing the whole period instead would let one inconsistent block stall every pool's reward.
- **OPEN-17. The interim signer set.** Before a registry exists no signer set is on chain (section 7.2). Which keys the float's payer checks statements against is an operational decision this interface does not fix.

## 14. Changes in revision 2

Every rule whose meaning or bytes changed, and every rule added. A rule not listed here reads as it did in revision 1. No rule is removed. Three constants are removed (`ERAS_PER_PERIOD`, `PERIOD_BLOCKS`, `HOLD_BLOCKS`); `MAX_GUARDIANS` and `REGISTRY_NAME` are added; `MAX_POT_LOVELACE` now bounds the treasury's share and not the pot.

Lane reports are cited as C1 to C9 (contracts) and B1 to B10 (statement builder).

### Changed

| Rule | What changed | Answers |
|---|---|---|
| ENC-1 | The refusal has a code, `no-encoding` | B4 |
| ENC-10 | The root digest tag is `MATERIOS-REWARD-ROOT-v2` and the preimage gains `u32(period_eras) ‖ u32(hold_blocks)` after the registry NFT | PER-6 |
| ENC-11 | `registry_policy` is the registry script hash and the name is `REGISTRY_NAME`; the interim chain starts at `first_period` | C1, B5 |
| PER-2 | Periods are `period_eras` eras long | |
| PER-3 | A period exists only if its hold block fits `u32`; the hold block is defined here | |
| PER-4 | The delay is `hold_blocks`; the ancestry clause moved to PER-7 | |
| PER-5 | Eras, not periods, coincide with the pallet's eras | |
| MAP-1 | An empty authority set is refused with `author-not-in-authority-set` | B7 |
| MAP-3 | The cold key's signature is verified under HSH-4 | B9 |
| AMT-3, AMT-6 | A statement whose amounts all round to zero is valid and is posted without a pot | C5 |
| STM-1, STM-8 | Run only where a signer set is known; the builder has none unless supplied | B8 |
| STM-2 | In the interim the next period comes from BLD-13 | B5 |
| STM-4 | `blocks` is bounded by `period_blocks` | |
| STM-5 | The rate and the cap are the checker's own (STM-10), which in the interim are not a registry's | B5 |
| ANC-1 | `v` is 2 and the map gains `eras` and `hold` | |
| ANC-2 | Revision 1 anchors are the ones with `v` 1 | |
| ANC-3 | A period posted without a pot has nothing to cancel; the watcher reports the difference | C5 |
| AUT-3 | The layout is unchanged; the pot script hash it carries changes with CLM-9, so every claim message of a deployment changes | C4, C7 |
| REG-1 | The mint is specified in full: where the NFT goes, its name, and every datum constraint, including the new `version` 2, `rate ≤ MAX_AMOUNT`, at most `MAX_GUARDIANS` guardians, `next_period` in `u32`, the period parameters, and a value of lovelace and the NFT only | C1, "the mint enforces the field constraints" |
| REG-2 | Lovelace may rise and never fall; every other asset stays exactly equal | C3 |
| REG-3 | Two new rows, `period_eras` and `hold_blocks`, that never change | |
| TRS-1 | The treasury datum and redeemer are any Plutus Data | C2 |
| POST-2 | Names its refusal codes | |
| POST-3 | `total == 0` with leaves is accepted; a pot exists if and only if `total > 0` | C5 |
| POST-4 | The digest takes the datum's `period_eras` and `hold_blocks`, and the NFT as REG-5 defines it | C1 |
| POST-8 | Applies when `total > 0`; the upper bound on the pot's lovelace is removed | C5, C3 |
| POST-6 | The period advances by one with or without a pot | C5 |
| POST-9 | Applies when `total == 0`; forbids any output with the pot's payment credential | C5, C8 |
| POST-10 | The treasury gives at most `min(pot lovelace, MAX_POT_LOVELACE)` | C3 |
| POST-11, POT-1, ROT-2 | Unchanged in meaning; INP-1 states that fee inputs must be key-held | C6 |
| CLM-2, CAN-2, EXP-2, ROT-3, ROT-4, ROT-5, POST-7 | Unchanged comparisons, now specified as inclusive or strict by TIM-2 | C9 |
| CLM-9 | Lovelace may rise and never fall; the continuing output holds lovelace and cMATRA only | C4, C7 |
| BLD-1 to BLD-5, BLD-12 | Each names its refusal codes | B4 |
| BLD-6 | Reads the registry datum; applies only when a registry exists | B5 |
| BLD-7 | A fee input that is not key-held is refused; a total of 0 builds a post with no pot and no treasury input | C5, C6 |
| BLD-8 | The time test is CLM-2 as TIM-2 reads it | C9 |
| BLD-10 | No funding until the deployment passes section 9.8 | "nothing on chain checks the addresses" |
| REC-1, REC-2, REC-3, REC-4 | Cover record files, the canonical file and the evidence | B2, B3 |
| OPEN-1 | The mainnet rate and cap are decided (section 2.3); the cMATRA policy id and decimals stay open | |
| OPEN-2, OPEN-13, OPEN-15 | Closed | |
| OPEN-4 | Marked OPEN for the CEO; the default is unchanged | |
| OPEN-9 | `period_eras` and `hold_blocks` never change either | |
| OPEN-11 | Adds 16 guardians | |

### Added

| Rule | What it says | Answers |
|---|---|---|
| HSH-4 | Strict Ed25519 verification, step by step | B9 |
| ENC-14 | Plutus Data shapes; a pair is a two-element list | C2 |
| PER-6 | The period parameters, their ranges, and that the digest binds them | |
| PER-7 | Finality: the hold block from the node, then parent hashes down through the period | B6 |
| MAP-9 | The Aura seal: required of the recomputer, recommended for the builder | B7 |
| MAP-10 | Datum bytes are what counts; a JSON form is usable only if it re-encodes to the on-chain hash | B10 |
| MAP-11 | Missing state is refused with `state-unavailable` | B1 |
| RCD-1 to RCD-6 | The recorder and its hash-chained record file | B1 |
| STM-10 | The statement's deployment fields equal the checker's | |
| STM-11 | The evidence, with `finalized_head` at exactly the hold block | B2 |
| STM-12 | The canonical serialization of the statement file | B3 |
| INP-1 | Fee inputs are key-held | C6 |
| TIM-1 to TIM-3 | How bounds are read, each comparison, and why the reading is safe | C9 |
| REG-5 | One registry script for mint and spend; policy id equals script hash; fixed asset name | C1 |
| DEP-1 to DEP-6 | The off-chain deployment verifier | "nothing on chain checks the addresses" |
| BLD-13 | The builder's own chain of statement files and `first_period` | B5 |
| BLD-14 | `state-unavailable` and the record-file refusals | B1 |
| BLD-15 | The order of the builder's checks | B4 |
| REC-8 | The recomputer verifies every seal | B7 |
| REC-9 | A signer takes the signer set from the registry datum | B8 |
| OPEN-17 | The interim signer set | B8 |

### Two things the decisions did not name

- **The pot's lovelace (POST-8, POST-10).** The decision allowed lovelace to be added to the registry in any transition and to a pot in a claim. That left one way for a rise in the ledger minimum to stop posts: revision 1 capped a new pot's lovelace at `MAX_POT_LOVELACE`, and a pot of 1024 leaves with 16 guardians already needs about 4.8 ada. Revision 2 removes the cap on the pot and keeps it on what the treasury contributes, which is what the constant was for.
- **`MAX_GUARDIANS` (REG-1).** Revision 1 did not bound the guardian list. Every pot carries it, so its size sets the pot's minimum ada and the size of every post. Revision 2 bounds it at 16, the same as the signer set.

## 15. Change lists for the lanes

Each item names the rule, the file as it stands at the cited commit, and the change. Tests come first in each lane: the item's vectors or a test named after the rule must fail before the code changes.

### 15.1 Lane C: contracts (`cardano/reward-claim/`, from 52650c2a)

Nothing changes in `lib/leaf.ak`, `lib/merkle.ak`, `lib/bitmap.ak`, `lib/uint.ak`, `lib/committee.ak`, `lib/spending.ak`, `validators/treasury.ak`, the rotation digest, the claim message, or the time comparisons.

1. **`lib/types.ak`, `RegistryDatum` (section 9.1).** Append `period_eras: Int` and `hold_blocks: Int` after `pending`, in that order, as fields 19 and 20. No other type changes.
2. **`lib/digest.ak`, `root_preimage` and `root_digest` (ENC-10).** Change the tag to `"MATERIOS-REWARD-ROOT-v2"`. Add parameters `period_eras: Int` and `hold_blocks: Int` and write `u32(period_eras)` then `u32(hold_blocks)` between `registry_nft(...)` and `u32(period)`. `rotation_preimage` and `claim_message` stay as they are.
3. **`validators/registry.ak`, `mint` (REG-1, REG-5).** Add: the minted asset name equals the constant `"reward-registry"`; `datum.version == 2` (was 1); `datum.rate <= uint.max_amount`; `list.length(datum.guardians) <= 16`; `datum.next_period <= 4294967295`; `datum.period_eras >= 1` and `14400 * datum.period_eras <= 4294967295`; `0 <= datum.hold_blocks <= 4294967295`; the home output's value without lovelace equals exactly one unit of the NFT. Keep every existing check.
4. **`validators/registry.ak`, `spend`, `reg_2` (REG-2).** Replace `continuation.value == own.output.value` with: the values without lovelace are equal, and `lovelace_of(continuation.value) >= lovelace_of(own.output.value)`.
5. **`validators/registry.ak`, `PostRoot`, `signed` (POST-4).** Pass `datum.period_eras` and `datum.hold_blocks` to `digest.root_digest`.
6. **`validators/registry.ak`, `PostRoot`, `post_3` (POST-3).** The `else` branch becomes `True`: when `leaf_count > 0` the total may be 0. The `leaf_count == 0` branch is unchanged.
7. **`validators/registry.ak`, `PostRoot`, `post_8_9` (POST-8, POST-9).** Branch on `total > 0`, not on `leaf_count > 0`. In the pot branch remove `assets.lovelace_of(pot.value) <= max_pot_lovelace`. In the no-pot branch replace `output.address == datum.pot` with a comparison of `output.address.payment_credential` to `datum.pot.payment_credential`.
8. **`validators/registry.ak`, `PostRoot`, `post_10` (POST-10).** The lovelace line becomes `lovelace_of(treasury_out) >= lovelace_of(treasury_in) - min(pot_lovelace, max_pot_lovelace)`.
9. **`validators/pot.ak`, `Claim`, `clm_9` (CLM-9).** Replace `first.value == kept` with: `assets.without_lovelace(first.value) == assets.without_lovelace(kept)` and `assets.lovelace_of(first.value) >= assets.lovelace_of(own.output.value)`. This changes the pot script hash, which is in every claim message.
10. **Time (TIM-1 to TIM-3).** No code change: the comparisons are the ones built. Add one test per row of `time.json` at its boundary, through the validators.
11. **`lib/fixture.ak`.** `registry_datum` and `posted` gain the two fields; `version` is 2; the NFT name is `"reward-registry"`; the registry input's lovelace can differ from the output's in the REG-2 tests.
12. **`generate-tests.ts`.** `leaf.json`: three new entries are refused as `no-encoding` (an amount of 2^63, an index of 2^32, a 27-byte pool id); the replay now treats every refused entry as a kind refusal, so these three become `fail` tests that call `leaf.encode` and expect it to fail. `digest.json`: inputs carry `period_eras` and `hold_blocks`, and one vector is refused (`bad-parameters`), which `u32` cannot tell from an encodable value, so it is shown as a mint constraint instead. `statement.json`: the context carries the two parameters, there are 9 vectors, and one has no signer set and is skipped. `negative.json`: filter by `input.type`; there are 26 statement entries (the registry sees the 12 about period, signatures and signer sets), 11 claim entries, and two new types to skip. `claim.json` has 7. New replays: `post.json` (through `PostRoot`), `value.json` (REG-2, CLM-9, POST-10), `time.json`, `plutus-data.json` (compare `cbor.serialise` of the value with `cbor`), `registry-mint.json` (through `mint`).
13. **`validators/registry_test.ak`, `validators/pot_test.ak`.** New or changed tests, named after the rule: `reg_1_*` for each new constraint; `reg_2_*` for lovelace added, lovelace removed and an asset changed; `reg_5_*` for the name; `post_3_*` for an all-zero statement accepted without a pot, which replaces the `fail` test `post_3_leaves_and_no_total` (that post is now valid); `post_8_*` for a pot above `MAX_POT_LOVELACE` accepted; `post_9_*` for an output at the pot script under another stake credential refused, and for an all-zero statement with a pot refused; `post_10_*` for the treasury's share; `clm_9_*` for lovelace added, lovelace removed, another asset; `post_4_*` for signatures made under other period parameters refused.
14. **`mutate.ts`.** Add a mutant for each new or changed check (each line of items 3 to 9). Remove the mutant "leaves and a total of zero" (`total != 0` to `True`), whose replacement is now the code. "No leaves but a total" is no longer redundant: once item 7 branches on `total > 0`, a post with no leaves and a positive total would move the total into a pot that nobody can claim, so drop its `redundantWith`; the existing `fail` test `post_3_no_leaves_and_a_total` must then fail at `post_3` and kill it. The run must again end with no mutant unnoticed.
15. **`measure.ts`, `README.md`, `plutus.json`.** Rebuild the blueprint, re-measure, and update the hashes, the rule table, the vector table and "Where the spec could not be followed as written", whose nine points are answered by section 14.

### 15.2 Lane B1: statement builder (`tools/reward-statement/`, from fe30dd80)

1. **`src/period.ts` (PER-2 to PER-4, PER-6).** Remove `ERAS_PER_PERIOD`, `PERIOD_BLOCKS` and `HOLD_BLOCKS`. `periodBounds`, `locateBlock` and `isBuildable` take `{ period_eras, hold_blocks }`. The result field `earliest_finalized_head` is renamed `hold_block`. `period-range` is `last_block + hold_blocks > 2^32 − 1`. Out-of-range parameters refuse with `bad-parameters`.
2. **`src/encoding.ts`, `rootDigest` (ENC-10).** `ROOT_TAG` is `MATERIOS-REWARD-ROOT-v2`; `RootDigestFields` gains `period_eras` and `hold_blocks`, written as two `u32` after the registry name.
3. **`src/amounts.ts` (AMT-2, STM-4).** `payable` and `allocate` take the period's block count; a count above it refuses with `blocks-range`. `allocate` returns `posts` (`pot` or `empty`) as `amounts.json` expects.
4. **`src/ed25519.ts` (new; HSH-4).** One strict verifier: the byte tests of steps 1 to 5, then `node:crypto`. `src/registration.ts` `ed25519Valid` and `src/statement.ts` `ed25519Valid` both become calls to it. Replay `ed25519.json`.
5. **`src/statement.ts` (STM-1, STM-8, STM-10, ANC-1).** `Statement.version` is 2 and the type gains `period_eras` and `hold_blocks`; `RegistryContext` gains them too. `checkStatement` refuses `parameter-mismatch` after STM-1 and before STM-2, bounds `blocks` by the context's period, returns the v2 anchor (`v: 2`, `eras`, `hold`) and `posts`. The `signers === undefined` path stays as built.
6. **`src/builder.ts` (STM-11, STM-12).** `BuildInput` gains the two parameters. `serializeStatement` writes them after `registry_name`. Add a reader that parses a statement file and refuses `not-canonical` when its bytes are not `serializeStatement` of what it parsed, or a field has the wrong type or an unknown or missing key, then `evidence-mismatch` per STM-11. `src/pipeline.ts` `readStatement` uses it; today it is a bare `JSON.parse`. `serializeStatement` refuses `not-canonical` for an object with a key the version does not define, where today it would drop the key. Replay `statement-file.json` (one entry is that refusal) and the statement-file entries of `negative.json`.
7. **`src/pipeline.ts`, `Config` and `previousDigest` (BLD-13).** `Config` gains `period_eras` and `hold_blocks`. `sameDeployment` also compares them. Replay `sequence.json`.
8. **`src/pipeline.ts`, `computePeriod` (PER-7).** The hold block comes from the node by number, as built. Replace the direct read of the last block's hash with the walk of PER-7 step 3 from the hold block down to `last_block`, checking each header hash, and hand that hash to `readBlockFacts`. `evidence.finalized_head` is already the hold block.
9. **`src/pipeline.ts` and `src/cardano.ts` (BLD-6).** When `registry_policy` is not the zero id, read the registry datum from the Cardano source and refuse `parameter-mismatch`, `wrong-period` or `wrong-prev-digest` as BLD-6 says. This needs one new read on `CardanoReader` and its Koios implementation.
10. **`src/koios.ts`, `src/registration.ts` (MAP-10).** For every candidate and permissioned datum, either obtain the datum bytes and check their BLAKE2b-256 against the output's datum hash, or encode the JSON form to CBOR and check that hash. Refuse the period with `datum-unavailable` when neither matches. Today the JSON form is used unchecked.
11. **`src/records.ts` (new; RCD-1 to RCD-6) and `src/cli.ts`.** A `record` command that follows the node's finalized head and appends records, and a `records` setting that lets `build` and `verify` read a period from record files under RCD-4 and RCD-5. `readBlockFacts` keeps its node path and refuses `state-unavailable` as built when neither source has the state. Replay `record.json` and the record entries of `negative.json`.
12. **`src/substrate.ts` (MAP-9).** RECOMMENDED: verify the Aura seal. It needs an sr25519 verifier, which the standard library lacks; if it is left out, the report says the seals were not verified. `attributeBlocks` keeps `author-not-in-authority-set` for an empty set.
13. **Order of checks (BLD-15).** The order built matches steps 2, 3, 5, 6, 7, 8, 9 and 10. Step 4 is new (item 9), and step 1 must come before the first file or node read.
14. **`src/cli.ts`, `evidence/preprod-config.json`.** The configuration gains `period_eras` and `hold_blocks`, both required, with no default. The usage text names them.
15. **Tests.** `test/vectors.test.ts`: the counts are `leaf` 8, `digest` 10, `amounts` 15, `period` 39, `statement` 9, `negative` statement entries 26 and record entries 18; `period.json` and `amounts.json` inputs carry parameters; add the new files. `test/rules.test.ts`, `test/pipeline.test.ts`, `test/mutants.ts`: one test and one mutant per item above.
