# Reward claim interface, version 1

This document is the normative interface for paying Materios block authors in cMATRA on Cardano without trusting a single payer. Every implementation lane builds against it and against the vectors in `tools/reward-vectors/vectors/`. Where this text and a vector disagree, that is a defect in this lane. Stop and report it; neither side wins by default.

The words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119. Rules are numbered so that tests can cite them. A rule's number never changes; a retired rule keeps its number and is marked retired.

Code citations are relative to the repository root at `origin/main` 6ae94d8. Partner-chains citations are to the dependency pinned in `partnerchain/Cargo.lock` (tag v1.5.1, commit 20e607f).

## 1. Model

Once per period, an off-chain builder computes how many finalized Materios blocks each Cardano stake pool authored and writes a statement: one leaf per pool, a Merkle root over the leaves, and a total. M of N independent signers each recompute the statement from their own node and sign a digest of it. Anyone posts the signed root to the registry on Cardano. Posting moves exactly the statement's total from the treasury into a new pot for that period. After a delay, each pool claims its leaf from the pot with a Merkle proof and its cold key. After the pot expires, anyone returns what is left to the treasury.

The same statement is published under Cardano metadata label 8746. Plutus cannot read metadata, so that copy is for watchers: a guardian compares it, the posted root and its own recomputation, and cancels the pot before it opens if they differ.

Trust: a claim is correct if M of N signers are honest, or if the guardian cancels a wrong pot before it opens. A colluding signer quorum can misallocate at most one period's cap per period. It cannot reach the rest of the treasury, pay a pool's leaf to an address the pool did not choose, or cause a leaf to be paid twice. The guardian can only send an unopened pot back to the treasury and clear a pending signer rotation.

Version 1 changes nothing in the runtime. A root committed by the runtime is a later lane and will be a new statement source under the same leaf, tree and digest encodings.

## 2. Constants

| Name | Value | Source |
|---|---|---|
| `ERA_LENGTH` | 14400 blocks | `partnerchain/pallets/orinq-receipts/src/lib.rs:1008` |
| `ERAS_PER_PERIOD` | 5 | decided |
| `PERIOD_BLOCKS` | 72000 | `ERA_LENGTH × ERAS_PER_PERIOD` |
| `HOLD_BLOCKS` | 14400 | OPEN-2 |
| `SLOT_MS` | 6000 | `partnerchain/runtime/src/lib.rs:309` |
| `MAX_LEAVES` | 1024 | OPEN-11 |
| `MAX_SIGNERS` | 16 | OPEN-11 |
| `MAX_AMOUNT` | 2^63 − 1 | largest quantity used for a Cardano native asset |
| `CARDANO_STABILITY_BLOCKS` | 2160 | Cardano security parameter k |
| `MAX_POST_VALIDITY_MS` | 3 600 000 | OPEN-3 |
| `MAX_POT_LOVELACE` | 5 000 000 | bound on the ada that leaves the treasury with a pot |

Per-deployment parameters live in the registry datum (section 9.1): the cMATRA asset, `rate`, `period_cap`, the three delays, the signer set and the guardian set.

## 3. Hashes and signatures

| Use | Function | Why |
|---|---|---|
| Leaf, node and empty hashes; root digest; rotation digest | BLAKE2b-256 (RFC 7693, 32-byte digest, no key) | Plutus V3 builtin `blake2b_256`; one function for the whole tree |
| Pool id from a cold verification key | BLAKE2b-224 (28-byte digest, no key) | It is how Cardano derives a pool id and a key hash, so the pool id equals the hash a required signer is listed under; Plutus V3 builtin `blake2b_224`. Partner-chains derives the same value at `MainchainKeyHash::from_vkey` |
| Root-signer, rotation and claim signatures | Ed25519 (RFC 8032) | Plutus builtin `verify_ed25519_signature`; the key type of a Cardano cold key |

- **HSH-1.** BLAKE2b-256 is not BLAKE2b-512 truncated: the digest length is part of the parameter block. An implementation MUST use a real 32-byte (or 28-byte) BLAKE2b. `node:crypto` offers only `blake2b512` and rejects other lengths, which is why `tools/reward-vectors/blake2b.ts` exists.
- **HSH-2.** SHA-256 is not used anywhere in this interface. The checkpoint tree in operator-kit (`daemon/merkle.py`: SHA-256, a single leaf is its own root, an odd level duplicates its last node, no leaf or node tags) MUST NOT be reused for reward statements. Duplicating the last node makes two different leaf lists hash to the same root, and without tags an interior node can be presented as a leaf.
- **HSH-3.** Signers sign the 32-byte digest itself as the Ed25519 message. A cold key signs the claim message of section 8 itself, with no prior hashing.

## 4. Encodings

All integers are unsigned, big-endian and fixed-width. `u8`, `u32` and `u64` are 1, 4 and 8 bytes. Byte strings are written raw with no length prefix unless one is stated. `‖` is concatenation. Tags are ASCII bytes with no terminator.

- **ENC-1.** A value that does not fit its width, a byte string of the wrong length, and a `u64` above `MAX_AMOUNT` have no encoding. An implementation MUST refuse them. It MUST NOT truncate or wrap them.

### 4.1 Leaf

A leaf is 45 bytes:

| Offset | Width | Field | Rule |
|---|---|---|---|
| 0 | 1 | `kind` | `0x01` = SPO block author |
| 1 | 4 | `index` | `u32`, the leaf's position in the tree and its bit in the claimed bitmap |
| 5 | 28 | `pool_id` | BLAKE2b-224 of the pool's cold verification key |
| 33 | 4 | `blocks` | `u32`, blocks the pool authored in the period, 1 to 72000 |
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
    "MATERIOS-REWARD-ROOT-v1"   23 bytes
  ‖ genesis_hash                32   Materios genesis block hash
  ‖ registry_policy             28   policy id of the registry NFT
  ‖ u8(len(registry_name))       1   0 to 32
  ‖ registry_name                    asset name of the registry NFT
  ‖ u32(period)                  4
  ‖ prev_digest                 32   root_digest of the previous period
  ‖ root                        32
  ‖ u64(total)                   8   sum of the leaf amounts
  ‖ u32(leaf_count)              4
)
```

- **ENC-10.** `prev_digest` is the registry's `last_digest`: the digest of the statement posted for `period − 1`, or 32 zero bytes for the first period a registry accepts.
- **ENC-11.** Before a registry exists (the interim, where FPS pays from a float against the same statements), `registry_policy` is 28 zero bytes and `registry_name` is empty. A registry never accepts such a digest because its own policy id is in the preimage. The digest chain starts again from zero bytes when a registry is deployed.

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

### 4.6 Signer sets

- **ENC-12.** A signer set is a list of 1 to `MAX_SIGNERS` Ed25519 verification keys in strictly ascending byte order, with a threshold `t` such that `1 ≤ t ≤ count`. Strict order makes a repeated key unrepresentable. Threshold 0 is invalid everywhere: at deployment, in a rotation, and when checking signatures.
- **ENC-13.** A signature list is a list of `(vkey, signature)` pairs in strictly ascending `vkey` order. It is accepted when every `vkey` is in the signer set, every signature verifies over the digest, and the list has at least `t` pairs. One invalid pair rejects the whole list.

## 5. Periods

Blocks are numbered from 0 (genesis). Block 0 has no author.

- **PER-1.** Era `e ≥ 0` covers blocks `14400·e + 1` to `14400·(e + 1)` inclusive. For a block `b ≥ 1`, `era(b) = floor((b − 1) / 14400)`.
- **PER-2.** Period `p ≥ 0` covers eras `5p` to `5p + 4`: `first_block(p) = 72000·p + 1`, `last_block(p) = 72000·(p + 1)`. For `b ≥ 1`, `period(b) = floor((b − 1) / 72000)`.
- **PER-3.** A period exists only if `last_block(p) ≤ 2^32 − 1` (the runtime's `BlockNumber` is `u32`), so the last period is 59651.
- **PER-4.** A statement for period `p` MUST NOT be built or signed until the builder's own node reports a GRANDPA-finalized head `F` with `F ≥ last_block(p) + HOLD_BLOCKS`, that is `F ≥ 72000·(p + 1) + 14400`. Every block of the period MUST be an ancestor of that finalized head.
- **PER-5.** Periods are defined by block number alone. They coincide with the pallet's eras on a chain that started from a fresh genesis, because `EraStartBlock` defaults to 0 and an era closes in the block where `n − EraStartBlock ≥ 14400`, after that block's author is counted (`orinq-receipts/src/lib.rs:978`, `:1013`, `:1150`). The statement does not read `EraStartBlock` or `BlocksAuthored`.

## 6. From a block to a pool

### 6.1 Data needed

From a Materios node the implementer operates, for every block `n` of the period:

1. The header: number, parent hash, and the first `PreRuntime` digest whose engine id is `aura`. Its payload is the slot as a SCALE `u64` (8 bytes, little-endian).
2. Proof that the block is finalized (PER-4).
3. At the state of the parent block: `Aura.Authorities` (a list of 32-byte sr25519 keys) and `SessionCommitteeManagement.CurrentCommittee` (a list of pairs of a 33-byte ECDSA cross-chain key and `SessionKeys { aura: 32 bytes, grandpa: 32 bytes }`; `runtime/src/lib.rs:159`, `:926-927`; `vendor/pallet-session-validator-management/src/lib.rs:103`).

Once per period, at the state of `last_block(p)`: `Sidechain.GenesisUtxo` and `SessionCommitteeManagement.MainChainScriptsConfiguration` (`committee_candidate_address`, `permissioned_candidates_policy_id`).

From Cardano, up to the snapshot of MAP-5:

4. Every transaction output ever created at `committee_candidate_address` that carries an inline datum, with the inputs of the transaction that created it and the block it is in. Spent outputs are included.
5. Every output ever created that holds a token of `permissioned_candidates_policy_id`, with its datum.

### 6.2 Rules

- **MAP-1 (author).** Let `A = Aura.Authorities` at the parent of `n` and `s` the slot of `n`. The author index is `i = s mod len(A)` and the author key is `A[i]`. This is the pallet's rule (`orinq-receipts/src/lib.rs:1210-1218`). `OrinqReceipts` has pallet index 11 and the session pallet index 17 (`runtime/src/lib.rs:1488`, `:1497`), so the pallet reads the authority set before any rotation in block `n`: the set at the parent state.
- **MAP-2 (seat).** Let `C = CurrentCommittee.committee` at the parent of `n`. The block's seat is `C[i]` if `len(C) == len(A)` and `C[i].keys.aura == A[i]`. Otherwise the block is unattributed. The committee and the session's validator list are replaced together, in order (`rotate_committee_to_next_epoch`, `vendor/pallet-session-validator-management/src/lib.rs:421`), so a mismatch means that assumption broke.
- **MAP-3 (valid registration).** A registration is an output of item 4 whose datum decodes as `RegisterValidatorDatum::V0` (partner-chains `toolkit/primitives/plutus-data/src/registered_candidates.rs:38`) and which passes the three checks of `validate_registration_data` (`vendor/authority-selection-inherents/src/filter_invalid_candidates.rs:169`):
  1. `stake_ownership.signature` is an Ed25519 signature by `stake_ownership.pub_key` (the pool's cold key) over the CBOR encoding of the Plutus datum of `RegisterValidatorSignedMessage { genesis_utxo, sidechain_pub_key, registration_utxo }` (`:17`, `:222`);
  2. `sidechain_signature` is an ECDSA signature by `sidechain_pub_key` over the same bytes (`:247`);
  3. `registration_utxo` is one of the inputs of the transaction that created the output (`:268`).

  Stake is not checked. Materios state already records which seats sat, so the Ariadne selection is never re-run.
- **MAP-4 (pool of a seat).** A registration matches a seat when its `sidechain_pub_key`, `aura_pub_key` and `grandpa_pub_key` equal the seat's cross-chain key, Aura key and GRANDPA key. Let `K` be the set of distinct `stake_ownership.pub_key` values over all valid registrations in the snapshot that match the seat. If `K` has exactly one key `k`, the seat's pool is `BLAKE2b-224(k)`. If `K` is empty or has more than one key, the seat has no pool.

  The Aura key alone is not a binding: the registration signatures do not cover it, so anyone could register another operator's Aura key. The cross-chain key is covered by both signatures, and its signature is bound to a transaction input only its holder's registration can spend. Only the holder of a cross-chain key can create a second match, so an ambiguous seat is self-inflicted (OPEN-6).
- **MAP-5 (Cardano snapshot).** Let `T_p = slot(last_block(p)) × SLOT_MS`, a Unix time in milliseconds. The snapshot is every Cardano block whose slot start time is at or before `T_p`. A statement MUST NOT be built until the builder's Cardano source has at least `CARDANO_STABILITY_BLOCKS` blocks after the last block of the snapshot.
- **MAP-6 (permissioned seats earn nothing).** A seat has no pool if its cross-chain key appears in the permissioned candidates list of any output of item 5 in the snapshot (OPEN-5). The genesis committee, a pinned committee (`runtime/src/lib.rs:945`) and every permissioned seat therefore earn nothing unless a pool registered the same three keys and the key was never listed as permissioned. This covers FPS's own seats, which are all permissioned.
- **MAP-7 (count).** `blocks(P)` is the number of blocks in the period whose seat's pool is `P`. A pool with several seats has one leaf. Blocks that are unattributed or whose seat has no pool are counted in the statement's evidence as `blocks_unpaid` and paid to no one; their share is never moved out of the treasury.
- **MAP-8.** An implementation MAY cache parent-state reads across blocks only if it proves the two storage values unchanged between them (for example by comparing storage hashes at each block). It MUST NOT assume they change only at fixed block numbers.

## 7. Amounts and the statement

- **AMT-1.** `raw(P) = blocks(P) × rate`. `raw_total` is the sum over pools with `blocks(P) ≥ 1`.
- **AMT-2.** If `raw_total ≤ period_cap`, `amount(P) = raw(P)`. Otherwise `amount(P) = floor(raw(P) × period_cap / raw_total)`. The arithmetic MUST be exact (arbitrary precision); a 64-bit product overflows.
- **AMT-3.** A pool with zero blocks has no leaf. A pool with at least one block has a leaf even if AMT-2 rounds its amount to zero; that leaf cannot be claimed (CLM-7).
- **AMT-4.** Leaves are sorted by `pool_id` in ascending byte order and numbered from 0. A `pool_id` appears at most once.
- **AMT-5.** `total` is the sum of the leaf amounts. `total ≤ period_cap` always holds. Whatever rounding leaves over (`min(raw_total, period_cap) − total`) never leaves the treasury.
- **AMT-6.** A period in which no pool authored a block has the empty statement: `leaf_count = 0`, `total = 0`, `root = EMPTY`. It is still signed and posted (OPEN-13).

### 7.1 Statement file

The statement exchanged between builder, signers and transaction builders is a JSON object. Hashes and keys are lowercase hex without a prefix. `u64` values are decimal strings; `u32` values are JSON numbers.

```
{
  "version": 1,
  "genesis_hash", "registry_policy", "registry_name",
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

`evidence` is not signed. It lets a second party reproduce the inputs; `blocks_paid + blocks_unpaid` MUST equal 72000.

### 7.2 Checking a statement

A recomputer or signer applies these checks in this order and refuses with the first code that applies. The codes are the `refused` values in `negative.json`.

| Rule | Check | Code |
|---|---|---|
| **STM-1** | The signer set satisfies ENC-12 | `bad-threshold`, `too-many-signers`, `duplicate-signer`, `unsorted-signers` |
| **STM-2** | `period` equals the registry's `next_period` | `wrong-period` |
| **STM-3** | `leaf_count` equals the number of leaves and is at most `MAX_LEAVES` | `leaf-count` |
| **STM-4** | For each leaf in order: kind is `0x01`; `index` equals its position; `blocks` is 1 to 72000; `pool_id` is strictly greater than the previous leaf's | `reserved-kind`, `unknown-kind`, `bad-index`, `zero-blocks`, `blocks-range`, `duplicate-pool`, `unsorted-leaves` |
| **STM-5** | Every `amount` equals AMT-2 applied to the leaves' `blocks`, the registry's `rate` and `period_cap` | `amount-mismatch` |
| **STM-6** | `total` equals the sum of the amounts | `total-mismatch` |
| **STM-7** | `root` equals the root of the leaves (ENC-6) | `root-mismatch` |
| **STM-8** | The signatures satisfy ENC-13 over the root digest built from the registry's own `genesis_hash`, NFT, `next_period` and `last_digest` | `duplicate-signature`, `unsorted-signatures`, `unknown-signer`, `bad-signature`, `insufficient-signatures` |
| **STM-9** | The leaves equal the ones the checker derived itself under sections 5 and 6 | (recomputer only; see REC-4) |

A statement signed for another chain, another registry or another previous digest fails STM-8 as `bad-signature`.

### 7.3 Anchor under label 8746

- **ANC-1.** For every statement the builder publishes a Cardano transaction with metadata label 8746 holding the map below. Text values are lowercase hex, 64 characters at most, which fits the 64-byte metadata string limit.

  ```
  { "p": "materios-reward", "v": 1, "chain": genesis_hash, "period": int,
    "prev": prev_digest, "root": root, "total": decimal text, "leaves": int, "digest": digest }
  ```

- **ANC-2.** `"p": "materios-reward"` distinguishes these from receipt checkpoints, which use `"p": "materios"` under the same label. A consumer MUST ignore entries whose `p` or `v` it does not know.
- **ANC-3.** The anchor is published before the root is posted, by a key that is not a root signer's. The guardian watcher compares three things for each period: its own recomputed digest, the anchored digest and the digest the registry accepted. If any two differ, or the registry accepted a digest with no anchor, it cancels the pot (section 9.6).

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

  The nonce is the pair (period, leaf index). A leaf is paid at most once (CLM-6), so a signed message can be used at most once in a given deployment, and the registry NFT keeps it from being used in another.
- **AUT-4.** With AUT-3 anyone may submit the claim; with either path the payout goes only to the beneficiary. A root signer never sees or chooses a payout address, because a leaf carries a pool id and no address.

## 9. Cardano state and transitions

There are three scripts: the registry (one UTxO, identified by the registry NFT), the treasury (any number of UTxOs at one script address) and the pot (one UTxO per period). Every datum named below is an inline datum. Constructor fields are listed in order; `Int` is a Plutus integer, `Bytes(n)` a byte string of exactly `n` bytes, `Address` the Plutus ledger address type.

"Script input" below means a transaction input whose payment credential is a script. Time bounds are the transaction's validity interval in POSIX milliseconds; `lo` and `hi` are its lower and upper bounds.

### 9.1 Registry datum

`RegistryDatum` = constructor 0:

| # | Field | Type | Changes |
|---|---|---|---|
| 0 | `version` | `Int` = 1 | never |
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
| 11 | `guardians` | `List<Bytes(28)>` key hashes, strictly ascending | never |
| 12 | `guardian_threshold` | `Int`, 1 to `len(guardians)` | never |
| 13 | `signers` | `List<Bytes(32)>` | ActivateRotation |
| 14 | `threshold` | `Int` | ActivateRotation |
| 15 | `next_period` | `Int` | PostRoot |
| 16 | `last_digest` | `Bytes(32)` | PostRoot |
| 17 | `rotation_nonce` | `Int` | ActivateRotation, VetoRotation |
| 18 | `pending` | constructor 0 `[]` (none) or constructor 1 `[signers, threshold, effective_time]` | ProposeRotation, ActivateRotation, VetoRotation |

- **REG-1.** The registry NFT is minted once, with quantity 1, under a policy that can never mint again, into an output whose datum satisfies ENC-12 for `signers` and `threshold`, has `last_digest` of 32 zero bytes, `rotation_nonce` 0 and `pending` none.
- **REG-2.** Every registry transition has exactly one input holding the registry NFT and puts it back in output 0, at the same address (payment and stake credential), with the same value, an inline datum and no reference script.
- **REG-3.** A transition changes only the fields its row above allows. A new deployment is the only way to change the others (OPEN-9).
- **REG-4.** No registry transition mints or burns any token.

Registry redeemers: constructor 0 `PostRoot [root, total, leaf_count, signatures]`; 1 `ProposeRotation [signers, threshold, signatures]`; 2 `ActivateRotation []`; 3 `VetoRotation []`. `signatures` is `List<(Bytes(32), Bytes(64))>`.

### 9.2 Post root

- **POST-1.** REG-2, REG-3 and REG-4 hold.
- **POST-2.** `0 ≤ leaf_count ≤ MAX_LEAVES` and `0 ≤ total ≤ period_cap`.
- **POST-3.** `leaf_count == 0` if and only if `total == 0`, and then `root == EMPTY`.
- **POST-4.** The validator builds the root digest (section 4.4) from the datum's `genesis_hash`, its own NFT, `period = next_period`, `prev_digest = last_digest`, and the redeemer's `root`, `total` and `leaf_count`.
- **POST-5.** `signatures` satisfies ENC-13 against the datum's `signers` and `threshold`, and `threshold ≥ 1`.
- **POST-6.** The output datum has `next_period + 1` and `last_digest` equal to the digest of POST-4. The period therefore advances by exactly one per post and a digest cannot be posted twice.
- **POST-7.** `lo` and `hi` are finite and `hi − lo ≤ MAX_POST_VALIDITY_MS`.
- **POST-8.** If `leaf_count > 0`, output 1 is the pot: at the datum's `pot` address exactly, with no reference script, holding exactly `total` of the cMATRA asset, between the ledger minimum and `MAX_POT_LOVELACE` lovelace, and no other asset. Its inline datum is the `PotDatum` of section 9.4 with every field fixed by the registry: the registry NFT, `period = next_period` (before the increment), `root`, `leaf_count`, `remaining = total`, `claimed` = `ceil(leaf_count / 8)` zero bytes, `open_time = hi + claim_delay_ms`, `expiry = open_time + claim_window_ms`, and the datum's cMATRA asset, `treasury`, `guardians` and `guardian_threshold`.
- **POST-9.** If `leaf_count == 0`, no output is at the `pot` address and no input has the treasury's payment credential.
- **POST-10 (conservation).** Let `IN` be the sum of the values of all inputs whose payment credential is the treasury script, and `OUT` the sum of the values of all outputs whose address equals `treasury` exactly (payment and stake credential). Then cMATRA in `OUT` equals cMATRA in `IN` minus `total`; lovelace in `OUT` is at least lovelace in `IN` minus the pot's lovelace; every other asset in `OUT` is at least its quantity in `IN`. Treasury outputs carry no reference script.
- **POST-11.** The only script inputs are the registry input and treasury inputs.

Inputs are recognized by payment credential because anyone can send funds to the treasury script under a different stake credential, and those funds still belong to the treasury. Outputs are matched on the whole address so that a transaction cannot move treasury funds to an address that delegates their stake elsewhere.

### 9.3 Treasury

- **TRS-1.** A treasury UTxO may be spent only in a transaction that also spends the UTxO holding the registry NFT. The treasury validator checks nothing else; POST-10 and ROT-2 do the rest. The treasury datum and redeemer are ignored, and a UTxO with no datum is spendable.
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

The pot validator takes no parameters and reads no reference input: everything it needs is in the datum, which POST-8 pins. A UTxO sent to the pot address by anyone else holds only the sender's own funds, and every exit from it is a claim against its own root or a transfer to the address in its own datum, so a counterfeit pot cannot touch a real one (POT-1).

Pot redeemers: constructor 0 `Claim [index, pool_id, blocks, amount, proof, beneficiary, authorization]`; 1 `Expire []`; 2 `Cancel []`. `proof` is `List<Bytes(32)>`; `beneficiary` is an `Address`; `authorization` is constructor 0 `[]` (AUT-2) or constructor 1 `[cold_vkey, signature]` (AUT-3).

- **POT-1.** In every pot transition the pot input is the only script input of the transaction. Two pots, or a pot and the registry or treasury, can never be spent together, so one output can never satisfy two validators.
- **POT-2.** No pot transition mints or burns any token.

### 9.5 Claim

- **CLM-1.** POT-1 and POT-2 hold.
- **CLM-2.** `lo` and `hi` are finite, `lo ≥ open_time` and `hi < expiry`.
- **CLM-3.** The validator builds the leaf (section 4.1) with kind `0x01` and the redeemer's `index`, `pool_id`, `blocks` and `amount`. It has no way to build a leaf of another kind.
- **CLM-4.** `0 ≤ index < leaf_count` and `len(proof) == depth(leaf_count)`.
- **CLM-5.** The proof folds to `root` (ENC-7).
- **CLM-6.** Bit `index` of `claimed` is 0.
- **CLM-7.** `0 < amount ≤ remaining`.
- **CLM-8.** The claim is authorized by AUT-2 or AUT-3 for `pool_id`, with the claim message built from this pot's script hash, the datum's registry NFT and `period`, the redeemer's `index`, and the encoding of `beneficiary`. `beneficiary` has a key payment credential and no pointer.
- **CLM-9.** Output 0 is the pot's continuation: the same address as the pot input, no reference script, the same lovelace, cMATRA reduced by exactly `amount`, no other asset, and an inline datum equal to the input datum except `remaining − amount` and bit `index` of `claimed` set.
- **CLM-10.** Output 1 is at `beneficiary` exactly (payment and stake credential) and holds at least `amount` of the cMATRA asset.

The pot remains after its last claim with `remaining = 0` and returns its ada to the treasury at expiry.

### 9.6 Expire and cancel

- **EXP-1.** POT-1 and POT-2 hold.
- **EXP-2.** `lo` is finite and `lo ≥ expiry`.
- **EXP-3.** Output 0 is at the datum's `treasury` address exactly, carries no reference script, and holds at least the pot input's whole value (every asset, including lovelace).
- **EXP-4.** No signature is required. Anyone may expire a pot.
- **CAN-1.** POT-1 and POT-2 hold.
- **CAN-2.** `hi` is finite and `hi < open_time`.
- **CAN-3.** At least `guardian_threshold` distinct key hashes from `guardians` are among the transaction's required signers, and `guardian_threshold ≥ 1`.
- **CAN-4.** Output 0 satisfies EXP-3. A cancelled pot can go nowhere but the treasury.

CLM-2 and CAN-2 are disjoint, so no claim can precede a cancel and no cancel can follow the open time. A cancelled period is not posted again (OPEN-4).

### 9.7 Rotate signers

- **ROT-1.** REG-2, REG-3 and REG-4 hold for all three rotation redeemers.
- **ROT-2.** The registry input is the only script input. A rotation cannot spend the treasury.
- **ROT-3 (propose).** `pending` is none. The proposed `signers` and `threshold` satisfy ENC-12. `signatures` satisfies ENC-13 against the current `signers` and `threshold` over the rotation digest (section 4.5) built with the datum's `rotation_nonce` and the proposed set. `lo` and `hi` are finite with `hi − lo ≤ MAX_POST_VALIDITY_MS`. The output datum's `pending` is `[signers, threshold, hi + rotation_delay_ms]`.
- **ROT-4 (activate).** `pending` is set, `lo` is finite and `lo ≥ effective_time`. The output datum has the pending `signers` and `threshold`, `pending` none and `rotation_nonce + 1`. Anyone may activate.
- **ROT-5 (veto).** `pending` is set, `hi` is finite and `hi < effective_time`, and at least `guardian_threshold` guardians are required signers. The output datum has `pending` none and `rotation_nonce + 1`, so the vetoed proposal's signatures cannot be used again (OPEN-10).
- **ROT-6.** Until a rotation is activated the current set keeps posting roots. A rotation does not touch `next_period` or `last_digest`.

## 10. Refusal lists

### 10.1 Statement builder and transaction builders

A builder MUST refuse, before producing any output, when:

- **BLD-1.** The node's genesis hash is not the configured one, or (once a registry exists) not the registry's `genesis_hash`.
- **BLD-2.** PER-4 does not hold, or a block of the period is not an ancestor of the finalized head.
- **BLD-3.** MAP-5's stability bound does not hold, or the Cardano source cannot return spent outputs.
- **BLD-4.** A header in the period has no `aura` pre-runtime digest or more than one.
- **BLD-5.** The statement it built fails any of STM-1 to STM-7, or would need more than `MAX_LEAVES` leaves.
- **BLD-6.** `period` is not the registry's `next_period`, or `prev_digest` is not its `last_digest`.
- **BLD-7 (post).** The signatures fail ENC-13, the treasury inputs hold less than `total` cMATRA, or the transaction it built does not satisfy POST-1 to POST-11 when evaluated against the compiled scripts.
- **BLD-8 (claim).** The leaf is not in the statement, the proof does not fold to the pot's root, the leaf's bit is set, the amount is zero, the current time is outside `[open_time, expiry)`, the beneficiary is not a key-payment Shelley address, or the authorization does not verify for the leaf's `pool_id`. A claim builder never accepts a beneficiary from the statement or from a signer: it comes from the pool operator's own input or signed message.
- **BLD-9 (expire, cancel).** The time condition of EXP-2 or CAN-2 does not hold, or the output would not be the datum's `treasury` address.
- **BLD-10 (fund).** The destination is not the registry's `treasury` address byte for byte, or the transaction carries a datum, a script or a reference script.
- **BLD-11 (rotate).** The proposed set fails ENC-12, a rotation is already pending, or the signatures were made over a different `rotation_nonce`.
- **BLD-12.** Any leaf has a kind other than `0x01`.

### 10.2 Independent recomputer and signer

A recomputer MUST refuse to sign, and MUST report the difference, when:

- **REC-1.** Any of BLD-1 to BLD-4 applies to its own node and its own Cardano source. It MUST NOT take headers, state or registrations from the builder or from a node it does not operate.
- **REC-2.** The statement fails any of STM-1 to STM-7.
- **REC-3.** It cannot derive the statement itself (missing state for a parent block, a pruned node, an unreadable datum). It does not sign what it could not recompute.
- **REC-4.** The leaves it derived differ from the statement's in any byte, or its `blocks_paid` and `blocks_unpaid` differ from the evidence.
- **REC-5.** The digest it computed differs from the one it is asked to sign, or from the one anchored under label 8746 for that period.
- **REC-6.** It has already signed a different digest for the same registry and period. A signer signs at most one digest per period.
- **REC-7.** The registry's `next_period` or `last_digest` is not what the statement assumes.

The recomputer is written from this document by a different author and model than the builder and shares no code with it.

## 11. Vectors

`tools/reward-vectors/` holds a generator (`generate.ts`), an independent checker (`check.ts`) and the vectors. They need Node 24.2 or later and nothing else. The repository has no `@noble/hashes`, and `node:crypto` has no 32-byte BLAKE2b, so `blake2b.ts` implements RFC 7693 and is tested against the RFC's vector and against `node:crypto`'s 64-byte BLAKE2b.

```
node tools/reward-vectors/check.ts
node --test tools/reward-vectors/blake2b.test.ts tools/reward-vectors/check.test.ts
```

Each vector is `{ name, input, expected }`. `expected` is either the recomputed values or `{ "refused": code }`.

| File | Covers | Rules |
|---|---|---|
| `leaf.json` | leaf encoding and hash; reserved and unknown kinds | ENC-1 to ENC-3 |
| `node.json` | node hash, order sensitivity, `EMPTY` | ENC-4, ENC-5 |
| `tree.json` | roots and every proof for 0, 1, 2, 3, 5 and 8 leaves | ENC-6, ENC-7 |
| `bitmap.json` | claimed bitmap layout | ENC-9 |
| `digest.json` | root digest preimage and digest | ENC-10 |
| `rotation.json` | rotation digest; invalid signer sets | ENC-12, ROT-3 |
| `amounts.json` | rate times blocks, cap reached, zero-block pool omitted, sorting | AMT-1 to AMT-5 |
| `period.json` | period and era bounds, block to period, holding delay | PER-1 to PER-4 |
| `claim-message.json` | beneficiary encoding, claim message, pool id, signature check | AUT-1, AUT-3 |
| `statement.json` | signed statements and their 8746 anchors | STM-1 to STM-8, ANC-1 |
| `claim.json` | accepted claims and the pot state after them | CLM-3 to CLM-7, CLM-9 |
| `negative.json` | statements and claims that must be refused, with the code | STM-*, CLM-* |

The keys in the vectors are derived from public labels in `generate.ts` and protect nothing.

## 12. Lanes

Each lane implements the rules listed and tests them against the vectors named. A lane that finds a rule it cannot implement as written reports it; it does not reinterpret it.

| Lane | Builds | Rules it MUST implement | Vectors it MUST pass |
|---|---|---|---|
| C: Aiken contracts (`cardano/reward-claim/`) | registry, treasury and pot validators, the registry NFT policy, leaf and Merkle libraries, the committee signature check with threshold at least 1 | HSH-1 to HSH-3; ENC-1 to ENC-13; AUT-1 to AUT-4; REG-1 to REG-4; POST-1 to POST-11; TRS-1; POT-1, POT-2; CLM-1 to CLM-10; EXP-1 to EXP-4; CAN-1 to CAN-4; ROT-1 to ROT-6 | `leaf`, `node`, `tree`, `bitmap`, `digest`, `rotation`, `claim-message`, `claim`, and the claim entries of `negative`; one failing test per numbered rule |
| B1: statement builder (`tools/reward-statement/`) | statement file and 8746 anchor from a node and a Cardano source | PER-1 to PER-5; MAP-1 to MAP-8; AMT-1 to AMT-6; ENC-1 to ENC-11; STM-1 to STM-7; ANC-1 to ANC-3; BLD-1 to BLD-6, BLD-12 | `leaf`, `node`, `tree`, `digest`, `amounts`, `period`, `statement`, and the statement entries of `negative` |
| B2: independent recomputer and signer (operator-kit) | the same statement from a second node, and the signature | everything in B1 except ANC-1; STM-8, STM-9; ENC-12, ENC-13; REC-1 to REC-7 | the same as B1; a differential test that B1 and B2 produce byte-identical statements for a recorded period |
| D: transaction builders and claim CLI (`tools/reward-claim/`) | post-root, claim, expire, cancel, rotate and fund transactions | ENC-1 to ENC-13; AUT-1 to AUT-4; FND-1, FND-2; BLD-6 to BLD-12; and it MUST produce transactions that satisfy every POST, CLM, EXP, CAN and ROT rule when evaluated against lane C's blueprint | `tree`, `bitmap`, `digest`, `rotation`, `claim-message`, `claim`, `negative` |
| A: runtime root (after genesis) | an on-chain root per period | PER-1 to PER-3; MAP-1; ENC-2 to ENC-6. It replaces only the header scan of section 6.1 item 1; the Cardano side is unchanged | `leaf`, `node`, `tree`, `period` |
| F: operator documentation | the claim and signer runbooks | describes AUT-2 and AUT-3, FND-1, REC-6 and the guardian duties of ANC-3 | none |

Lanes B1, B2, C and D depend only on this document and the vectors. D also depends on C's compiled blueprint.

## 13. Open questions

Each is decided by default here so that the lanes can proceed. Changing a default that affects bytes (OPEN-1, OPEN-8, OPEN-11) needs a new vector set.

- **OPEN-1. The rate and the cMATRA asset.** Default: `rate` is a whole number of cMATRA base units per block and is fixed in the registry datum. Its value, `period_cap`, and the cMATRA policy id and decimals are not set by this document. The vectors use rate 2500000 and cap 10^12 as arbitrary numbers.
- **OPEN-2. Holding delay.** Default: 14400 blocks (one era, about a day) of finality past the end of the period.
- **OPEN-3. Delays on Cardano.** Defaults: `claim_delay_ms` 172 800 000 (48 hours, the guardian's window), `claim_window_ms` 15 552 000 000 (180 days), `rotation_delay_ms` 604 800 000 (7 days), `MAX_POST_VALIDITY_MS` one hour. A post's `open_time` is computed from the transaction's upper bound, so the real guardian window is at least `claim_delay_ms`.
- **OPEN-4. A cancelled period.** Default: it is not posted again; the registry has already advanced. The funds are back in the treasury, and paying the affected pools is an off-chain decision. The alternative, letting the guardian's cancel rewind the registry, makes the pot depend on the registry and gives the guardian a way to stall every later period.
- **OPEN-5. Which seats count as permissioned.** Default: any cross-chain key that was ever in a permissioned candidates list up to the snapshot (MAP-6). A key that leaves the permissioned list and later registers through a pool stays excluded and needs a new cross-chain key. The alternative is to reproduce Ariadne's own input for every sidechain epoch, which needs the selection's exact Cardano epoch mapping.
- **OPEN-6. Ambiguous seats.** Default: a seat matched by registrations under more than one cold key earns nothing (MAP-4).
- **OPEN-7. The Cardano snapshot.** Default: by the timestamp of the period's last Materios block (MAP-5), with 2160 blocks of depth. It includes registrations that were later spent, so a pool that deregisters during a period is still paid for the blocks it authored.
- **OPEN-8. Script beneficiaries.** Default: refused. A script address may need a specific datum to be spendable, and with AUT-3 a third party submits the transaction.
- **OPEN-9. Changing parameters.** Default: `rate`, `period_cap`, the delays and the guardian set never change in a deployment. A change is a new registry, treasury funding and digest chain.
- **OPEN-10. Guardian veto of a rotation.** Default: allowed until the rotation's effective time (ROT-5). Without it the rotation delay protects nothing. It lets the guardian block rotations but not posts or claims.
- **OPEN-11. Size limits.** Defaults: 1024 leaves and 16 signers. The committee holds at most 32 seats at a time (`runtime/src/lib.rs:834`); 1024 allows for turnover within a period.
- **OPEN-12. Signing the claim message with a cold key.** Default: AUT-3 signs the raw message bytes. Whether the tools pool operators already use for cold keys, and hardware wallets in particular, can sign an arbitrary message of 147 bytes plus the registry asset name has not been checked. AUT-2 needs only an ordinary transaction witness. Lane F decides which path the runbook leads with.
- **OPEN-13. Empty periods.** Default: posted like any other (AMT-6, POST-9), so that every period has a signed digest and the chain of digests has no gaps.
- **OPEN-14. Who signs.** The size of the signer set and its threshold are a deployment decision. This interface requires only `1 ≤ threshold ≤ count ≤ 16`. While every signer is FPS, claims are not trustless.
- **OPEN-15. Plutus builtins.** The fixed-width big-endian integers match `integerToByteString` and the bitmap matches `readBit` and `writeBits`. Their availability and cost in the Plutus version lane C targets were not measured in this lane. If lane C cannot use them it implements the same bytes with arithmetic; the encodings do not change.
- **OPEN-16. Unattributed blocks.** Default: a block that fails MAP-2 is unpaid and counted, and the statement is still produced. Refusing the whole period instead would let one inconsistent block stall every pool's reward.
