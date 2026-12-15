# Reward claim interface, revision 4

This document is the normative interface for paying Materios block authors in cMATRA on Cardano without trusting a single payer. Every implementation lane builds against it and against the vectors in `tools/reward-vectors/vectors/`. Where this text and a vector disagree, that is a defect in this lane. Stop and report it; neither side wins by default.

The words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119. Rules are numbered so that tests can cite them. A rule's number never changes; a removed rule keeps its number and is marked removed. Section 14 lists every rule that revision 3 changed or added, section 15 says what each build lane has to change, section 16 keeps the list of revision 2, section 17 lists what revision 3.1 changed and what lane D has to change for it, section 18 is how the float pays delegator leaves before a registry exists, and section 19 lists what revision 4 changed and what each lane has to change for it. Section numbers 1 to 17 are kept as revision 3.1 had them, because the lanes cite them.

Revision 3 changes one encoding: the registry datum gains `chain_start_ms` and `slot_ms` (POST-12) and carries version 3, so no registry minted under revision 2 is a revision 3 registry. The root digest, the statement file, the 8746 anchor and the record keep version 2 and their bytes. Revision 3 also changes which Cardano outputs count as registrations (MAP-3, MAP-10, MAP-12), so a statement built under revision 2's literal reading of MAP-3 can differ from the one revision 3 builds, and it closes three ways to freeze or drain the treasury that a red team of lane C found (POST-10, POST-12, POST-13, EXP-3).

Revision 3.1 changes no encoding, no contract rule and no vector of revision 3. A second red team of lane C found the contracts sound and the deployment verifier's rules too weak. Revision 3.1 requires `chain_start_ms` to be exact (DEP-4), funds the treasury in tranches (FND-3, DEP-10), states as numbered checks every property the contracts rely on the deployment verifier for (section 9.8, DEP-7 to DEP-12), corrects the trust paragraph of section 1, and adds `deployment.json`.

Revision 4 passes each pool's cMATRA to the stake delegated to it. A pool declares fee terms, a margin or a flat fee that never undercuts 2.5%, in an output at a fixed address no transaction can spend, signed by the cross-chain key its registration binds to its cold key; terms take effect from the first period that starts three Cardano epochs after they land, so a delegator who leaves at once is never paid under them (section 7.4). After the fee, the pool's amount is split over the stake credentials delegated to it, block by block, under the stake distribution of the Cardano epoch each block falls in, which is the one that epoch's ADA rewards use (section 7.5). Each credential is paid by a new leaf, kind `0x02`, claimed by a transaction that withdraws from the credential (AUT-5, DCL-3). A share below `min_share`, and what a period cannot fit, carries to later periods (DLG-8 to DLG-11). Before a registry exists, the float pays each delegator leaf to an address the credential's stake key declared in a signed message, and carries the shares of a credential that declared none (section 18). Kind `0x02` changes from a reserved kind to the delegator leaf, and the attestor reservation moves to `0x03` (ENC-2). The root digest, the rotation digest, the claim message, the registry datum, its redeemers and the pot datum keep their revision 3 bytes, so the registry script needs no change and no digest version bumps. The pot redeemer gains a constructor, so the pot script and its hash change. The statement file and the 8746 anchor carry version 3.

Code citations are relative to the repository root at `origin/main` 6ae94d8. Partner-chains citations are to the dependency pinned in `partnerchain/Cargo.lock` (tag v1.5.1, commit 20e607f), or to its vendored copy under `partnerchain/vendor/`. Substrate citations are to polkadot-sdk tag `polkadot-stable2409-4` (commit c455194), the pin of `partnerchain/Cargo.lock`, under `substrate/`, and to the crates it locks: schnorrkel 0.11.5, merlin 3.0.0 and secp256k1 0.28.2. Citations of lane C are to `cardano/reward-claim/` at d72f2b0f, of lane B1 to `tools/reward-statement/` at 626cc4f6, and of lane B2 to `tools/reward-recomputer/` at 3e5e5227.

## 1. Model

Once per period, an off-chain builder computes how many finalized Materios blocks each Cardano stake pool authored and how each pool's amount divides between the pool's fee and the stake delegated to it, and writes a statement: one pool leaf per pool, one delegator leaf per stake credential that is due a payment, a Merkle root over the leaves, a total, and the amounts carried to later periods. M of N independent signers each recompute the statement from their own node and Cardano sources and sign a digest of it. Anyone posts the signed root to the registry on Cardano. Posting moves exactly the statement's total from the treasury into a new pot for that period. After a delay, each pool claims its leaf from the pot with a Merkle proof and its cold key, and each delegator claims its leaf with a Merkle proof and a withdrawal from its stake credential. After the pot expires, anyone returns what is left to the treasury.

The same statement is published under Cardano metadata label 8746. Plutus cannot read metadata, so that copy is for watchers: a guardian compares it, the posted root and its own recomputation, and cancels the pot before it opens if they differ.

Trust: a claim is correct if M of N signers are honest, or if the guardian cancels a wrong pot before it opens. A colluding signer quorum can move at most `period_cap` for each period that can have ended: by any time `t`, at most `period_cap` times the number of periods `p` whose earliest posting time `chain_start_ms + hold_block(p) × slot_ms` (POST-12) is at or before `t`, less what the guardian cancels. The bound holds only with `chain_start_ms` exact (DEP-4). A Materios block takes at least one slot, so no honest post waits longer than the chain itself, a backlog after an outage is posted at once, and a quorum can never post ahead of the slot clock. The bound counts Aura slots, and blocks can lag them: after a Materios outage the chain has fewer blocks than the slots that have passed, and a quorum on a correct clock can be ahead of the real chain by up to one period for every `period_blocks × slot_ms` of missed slots, which is five days on mainnet. A colluding quorum cannot reach the rest of the treasury, pay a pool's leaf to an address the pool did not choose, pay a delegator's leaf in a transaction the delegator's stake credential did not authorize, or cause a leaf to be paid twice. The guardian can only send an unopened pot back to the treasury and clear a pending signer rotation. A pool's fee terms are not the quorum's to set: they come from declarations on Cardano that every signer reads for itself. A stolen cross-chain key can declare any terms TRM-1 allows for its pool, from the first period three Cardano epochs after its declaration lands, and it can zero the pool's pay outright by registering the key under a second cold key, which makes the seat ambiguous (MAP-4, TRM-7).

Availability depends on the quorum. Only PostRoot spends the treasury, so a quorum that stops signing, loses its keys or colludes freezes everything the treasury holds and every pot remainder that returns to it. Version 1 has no recovery path, because any path that moves treasury funds without a quorum is a second way to take them. The treasury is funded in tranches instead: it never holds more than `tranche_periods × period_cap` (FND-3), so a frozen or stolen treasury loses at most one tranche.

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
| `MAX_TREASURY_INPUTS` | 8 | the most treasury inputs a post spends (POST-13) |
| `REGISTRY_NAME` | the 15 ASCII bytes `reward-registry` (`7265776172642d7265676973747279`) | asset name of the registry NFT (REG-5) |
| `MIN_MARGIN_BPS` | 250 | the least margin, and the floor of a flat fee (TRM-1) |
| `MAX_MARGIN_BPS` | 10000 | a margin of the whole amount (TRM-1) |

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
| `chain_start_ms` | a POSIX time in milliseconds equal to one slot before the slot of Materios block 1: `(slot(1) − 1) × slot_ms` (DEP-4) | 0 to `MAX_AMOUNT` |
| `slot_ms` | the Materios slot length, equal to `SLOT_MS` (DEP-4) | 1 to `MAX_AMOUNT` |

`period_blocks = ERA_LENGTH × period_eras`.

The deployment verifier (section 9.8) has four settings of its own. The deployment publishes them with the registry; they are not fields of the registry datum and no script reads them.

| Setting | Meaning | Range |
|---|---|---|
| `tranche_periods` | the most periods' worth of cMATRA the treasury may hold (FND-3) | 1 to 2^32 − 1 |
| `min_claim_delay_ms` | the least `claim_delay_ms` the verifier accepts (DEP-8) | 0 to `MAX_AMOUNT` |
| `max_claim_window_ms` | the greatest `claim_window_ms` the verifier accepts (DEP-8) | 1 to `MAX_AMOUNT` |
| `min_rotation_delay_ms` | the least `rotation_delay_ms` the verifier accepts (DEP-8) | 0 to `MAX_AMOUNT` |

Revision 4 adds six parameters of the same kind: fixed once, published with the registry, and not fields of the registry datum, because no script reads them. Before a registry exists they are settings of the builder and of every recomputer, like the others.

| Parameter | Meaning | Range |
|---|---|---|
| `min_share` | the least amount of a delegator leaf (DLG-9) | 1 to `MAX_AMOUNT` |
| `carry_start` | the period whose carry in is empty (DLG-10) | 0 to 2^32 − 1 |
| `cardano_first_epoch` | the Cardano epoch that starts at `cardano_first_epoch_ms`: the `MC__FIRST_EPOCH_NUMBER` the Materios nodes run with (DLG-1) | 0 to 2^32 − 1 |
| `cardano_first_epoch_ms` | `MC__FIRST_EPOCH_TIMESTAMP_MILLIS` | 0 to `MAX_AMOUNT` |
| `cardano_epoch_ms` | `MC__EPOCH_DURATION_MILLIS` | 1 to `MAX_AMOUNT` |
| `network_id` | the Cardano network id: 1 for mainnet, 0 for the test networks (ENC-19) | 0 or 1 |

- **PER-6.** `period_eras` and `hold_blocks` are part of the signed root digest (section 4.4), so a statement built under one pair of values cannot be posted, anchored or paid under another. A value outside its range has no encoding and is refused as `bad-parameters`.

### 2.3 Mainnet values (informative)

These are the values decided for the mainnet deployment. They are inputs to the registry mint and the deployment verifier. This interface does not fix them, and the vectors do not depend on them.

| Parameter | Mainnet value |
|---|---|
| `period_eras` | 5, so a period is 72 000 blocks, five days at six seconds a block |
| `hold_blocks` | 14400, one era, about a day |
| `rate` | 5 cMATRA per block |
| `period_cap` | 432 000 cMATRA, which is 1.2 × 5 × 72 000: a fifth of what a period's blocks earn, 72 000 cMATRA, is room to release the carry (DLG-12) |
| source of funds | the published 115M validator bucket |
| `tranche_periods` | 18: at most 18 × 432 000 = 7 776 000 cMATRA in the treasury, about 90 days of periods at five eras a period |
| `min_claim_delay_ms` | 86 400 000, 24 hours |
| `max_claim_window_ms` | 31 536 000 000, 365 days |
| `min_rotation_delay_ms` | 259 200 000, 72 hours |
| `cardano_first_epoch`, `cardano_first_epoch_ms`, `cardano_epoch_ms` | 208, 1 596 059 091 000 and 432 000 000: the start of the Shelley era, as `partnerchain/node/src/chain_spec_mainnet.rs:56-58` sets them |
| `network_id` | 1 |
| `carry_start` | the interim's `first_period`, the first period paid at all |
| `min_share` | not decided (OPEN-21) |

`rate` and `period_cap` are stored in base units: with `d` decimals, `rate = 5 × 10^d` and `period_cap = 432 000 × 10^d`. The cMATRA policy id and its decimals are deployment inputs that this document does not set; `d` can be at most 13 for the cap to stay below `MAX_AMOUNT`. Because the cap is above the rate times the blocks of a period, AMT-2 never scales a mainnet period down, and at least 72 000 cMATRA of room stays under the cap each period to release what earlier periods carried (DLG-9). The room is a ceiling and not a payment: every release is a share that blocks already earned, so all periods together pay no more than their blocks earned (DLG-12). The blocks of a period earn at most 360 000 cMATRA and a year has 73 periods, so the bucket lasts at least 319 periods, a little over four years, and longer for every block authored by a seat that earns nothing (MAP-6). A mainnet period of 72 000 blocks is 432 000 seconds of slots, exactly one Cardano epoch, so a period falls in two Cardano epochs unless it starts on an epoch boundary, and in more after missed slots (DLG-1).

Protocol parameters, informative, as read from preprod Koios `cli_protocol_params` on 2026-11-23 (protocol version 11): `maxTxExecutionUnits` 17 500 000 memory and 10 000 000 000 steps, `maxBlockExecutionUnits` 77 500 000 and 20 000 000 000, `maxValueSize` 5000 bytes, `maxTxSize` 16 384 bytes, `utxoCostPerByte` 4310. The red team of lane C measured against a mainnet transaction limit of 16 500 000 memory and 10 000 000 000 steps, which this lane did not read from mainnet. Lane C measures against the lower of the two networks' limits.

Preprod may use `period_eras` 1, a period of one day. A deployment that changes `period_eras` SHOULD keep `period_cap = 1.2 × rate × 14400 × period_eras`, so that the carry has room to drain (DLG-12). The vectors use `period_eras` 5 with `hold_blocks` 14400 by default and carry cases for `period_eras` 1; their rate of 2500000 and cap of 10^12 are arbitrary numbers.

## 3. Hashes and signatures

| Use | Function | Why |
|---|---|---|
| Leaf, node and empty hashes; root digest; rotation digest; record, set and configuration digests; carry digest | BLAKE2b-256 (RFC 7693, 32-byte digest, no key) | Plutus V3 builtin `blake2b_256`; one function for the whole interface |
| Pool id from a cold verification key | BLAKE2b-224 (28-byte digest, no key) | It is how Cardano derives a pool id and a key hash, so the pool id equals the hash a required signer is listed under; Plutus V3 builtin `blake2b_224`. Partner-chains derives the same value at `MainchainKeyHash::from_vkey` |
| Root-signer, rotation, claim and registration signatures | Ed25519 (RFC 8032), verified as HSH-4 says | Plutus builtin `verify_ed25519_signature`; the key type of a Cardano cold key |
| The terms and payout addresses (ENC-19, ENC-22) | BLAKE2b-224 of `0x00` and a native script | how the ledger hashes a native script |
| The signature of a payout declaration (INT-2 check 5) | Ed25519 over the COSE `Sig_structure` of ENC-20, verified as HSH-4 says | what CIP-30 `signData` makes with a stake key, which is an Ed25519 key |
| The sidechain signature of a registration (MAP-3 check 3) | secp256k1 ECDSA by public-key recovery over BLAKE2b-256, verified as HSH-5 says | the runtime's check; the registration tooling signs so |
| The signature of a terms declaration (TRM-6 check 5) | the same, by the same key | the key a registration binds to the pool's cold key, held on the validator host |
| The Aura seal of a Materios header (MAP-9) | sr25519 (Schnorrkel over Ristretto255, Merlin transcript), verified as HSH-6 says | Substrate's Aura authority key type |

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

  HSH-4 is REQUIRED for the registration signature of MAP-3 and the payout signature of INT-2, because those checks decide who is paid and every implementation has to reach the same answer. Off-chain checks of root-signer signatures (STM-8) and claim signatures (AUT-3) SHOULD use it too; for those the Plutus builtin has the last word.

  Substrate verifies a registration with the ZIP-215 rules, which accept non-canonical encodings, points of small order and any signature that satisfies the equation after multiplying by 8. A registration that Substrate accepts and HSH-4 refuses earns nothing. That is deliberate: such a signature can only be made on purpose, and paying it would make the statement depend on which library a recomputer links. `ed25519.json` holds signatures of each kind; `zip215_accepts` in their input is informative and is computed by the generator only.

  A library that already checks steps 1 and 6 as written (OpenSSL through `node:crypto` does) needs only the byte tests of steps 2 to 5 in front of it. A library that multiplies by the cofactor, or that does not reduce `k`, gives other answers for a key with a small-order component and MUST NOT be used.

### 3.2 The sidechain signature

- **HSH-5.** The sidechain signature of MAP-3 check 3 is decided exactly as the runtime decides it. `verify_sidechain_signature` (`vendor/authority-selection-inherents/src/filter_invalid_candidates.rs:247-266`) appends a recovery byte `v` of 27 and then 28 to the 64 signature bytes and calls `ecdsa::Signature::verify` (sp_runtime `primitives/runtime/src/traits.rs:129-139`), which hashes the message with BLAKE2b-256 and calls the host function `secp256k1_ecdsa_recover_compressed` version 2 (`primitives/io/src/lib.rs:1192-1205`). That maps `v` 27 and 28 to recovery ids 0 and 1, parses `r ‖ s` as a compact recoverable signature, recovers the key with libsecp256k1 and compares its 33-byte compressed encoding with the signer's key. With the key `K` (the datum's `sidechain_pub_key`), the signature `σ` (its `sidechain_signature`) and the message `M` (the same CBOR bytes MAP-3 check 2 covers), the signature is valid when all of these hold, checked in this order. The name in brackets is the `refused_by` value in `secp256k1.json`.
  1. `K` is 33 bytes [`key-length`]. The runtime refuses another length before any signature (`:182-184`); MAP-3 names that step `sidechain-key`.
  2. `σ` is 64 bytes [`signature-length`] (`:252-253`). A 65-byte signature that carries its own `v` is refused.
  3. `r` and `s`, the two 32-byte halves of `σ` read big-endian, satisfy `1 ≤ r < n` [`r-range`] and `1 ≤ s < n` [`s-range`], where `n` is the order of secp256k1. libsecp256k1 refuses an `r` or `s` of `n` or more when it parses the signature and refuses 0 when it recovers.
  4. `e` is BLAKE2b-256 of `M`, read big-endian and reduced modulo `n`. The message is not hashed with SHA-256, and the hash is not hashed again.
  5. `r` is the x-coordinate of a point of the curve [`no-point`].
  6. For recovery id 0 and then 1, `R` is the point with x-coordinate `r` and an even (id 0) or odd (id 1) y-coordinate, and `Q = r⁻¹(sR − eG)`. The signature is valid if, for either id, `Q` is not the identity and its compressed encoding is `K` byte for byte [`other-key`].

  There is no low-s rule: libsecp256k1 recovers from a signature with `s > n/2`, and the runtime accepts it, so HSH-5 accepts it. Recovery ids 2 and 3, whose `R` has x-coordinate `r + n`, are never tried. A `K` whose first byte is not `02` or `03`, or that encodes no point, is never the recovered key and is refused as `other-key`. Where `K` encodes a point `Q`, the rule is the same as: `X = [e/s]G + [r/s]Q` is not the identity and the x-coordinate of `X` is `r` itself, not merely `r` modulo `n`; the checker computes it that way.

  HSH-5 decides the signature of a terms declaration the same way (TRM-6 check 5), with `K` the declaration's `cross_chain_key`, `σ` its `signature` and `M` the terms message of ENC-17. A signature that fails any step fails that check; `secp256k1.json` pins the steps.

  Known to match: lane B2's `reward_recomputer/secp256k1.py`, the generator's `generate-crypto.ts` (both by recovery) and the checker's `check-curves.ts` (by the equation above) agree on every entry of `secp256k1.json`, which holds the sidechain signature of a real preprod registration. A verifier that enforces low s (libsecp256k1's `secp256k1_ecdsa_verify`, BIP 62) refuses signatures the runtime accepts and MUST NOT be used as it is. A verifier that accepts an `X` whose x-coordinate is `r + n` differs from HSH-5 only on signatures that need a nonce whose point has an x-coordinate of `n` or more, which nobody can find (about one nonce in 2^127).

### 3.3 The Aura seal

- **HSH-6.** A seal is decided exactly as `sp_core::sr25519::Pair::verify` decides it (`primitives/core/src/sr25519.rs:261-265`), which Aura calls with the header's pre-hash (`client/consensus/aura/src/standalone.rs:313-315`). With the public key `A` (32 bytes), the message `m` (the 32-byte pre-hash of MAP-9) and the signature `σ` (64 bytes), the seal is valid when all of these hold, checked in this order. The name in brackets is the `refused_by` value in `seal.json`.
  1. `σ` is 64 bytes [`signature-length`].
  2. The top bit of `σ[63]` is set [`not-marked`]: schnorrkel's `Signature::from_bytes` (`schnorrkel-0.11.5/src/sign.rs:115-133`) refuses a signature without it, which is how it tells sr25519 from Ed25519.
  3. `s`, the bytes `σ[32..64]` with that bit cleared, read little-endian, is below `L = 2^252 + 27742317777372353535851937790883648493` [`s-range`] (`check_scalar`, `sign.rs:64-79`).
  4. `A` is a canonical Ristretto255 encoding: RFC 9496 section 4.3.1 decodes it [`key-encoding`] (`PublicKey::from_bytes`).
  5. The challenge `k` comes from a Merlin 3.0 transcript, which is STROBE-128 over Keccak-f[1600] with the protocol label `Merlin v1.0`: `T = Transcript::new("SigningContext")`, then `T.append_message("", "substrate")`, `T.append_message("sign-bytes", m)`, `T.append_message("proto-name", "Schnorr-sig")`, `T.append_message("sign:pk", A)`, `T.append_message("sign:R", σ[0..32])`, and `k` is the 64 bytes of `T.challenge_bytes("sign:c")` read little-endian and reduced modulo `L`. This is schnorrkel's `verify_simple` under the signing context `substrate` (`SIGNING_CTX`, `sr25519.rs:49`; `context.rs:190-206`; `sign.rs:228-258`) on Merlin's `append_message` and `challenge_bytes` (`merlin-3.0.0/src/transcript.rs:69-100`, `:175-179`).
  6. `R' = [s]B − [k]A`, with `B` the Ristretto255 base point, encodes by RFC 9496 section 4.3.2 to exactly the bytes `σ[0..32]` [`equation`]. `σ[0..32]` is compared as bytes and is never decoded.

  The verdict and the pre-hash are normative. The step names are informative for an implementation whose library reports only a verdict; one that names a step names the first that fails.

  Known to match: py-sr25519-bindings 0.2.3 (`sr25519.verify(signature, message, public_key)`), the generator's `generate-crypto.ts` and the checker's `check-curves.ts`. All three accept the four preprod seals of `seal.json` and refuse its tampered ones, the generator accepts all 501 seals of lane B1's preprod record file `records-0002861399.jsonl`, and py-sr25519-bindings accepts signatures the generator makes. Lane B2 verifies real preprod seals with py-sr25519-bindings. Lane B1 has no sr25519. A Schnorrkel verifier that does not take the signing context `substrate` and the `sign-bytes` label, or that accepts an unmarked signature (schnorrkel's `verify_simple_preaudit_deprecated`), MUST NOT be used.

## 4. Encodings

All integers are unsigned, big-endian and fixed-width. `u8`, `u32` and `u64` are 1, 4 and 8 bytes. Byte strings are written raw with no length prefix unless one is stated. `‖` is concatenation. Tags are ASCII bytes with no terminator.

- **ENC-1.** A value that does not fit its width, a byte string of the wrong length, and a `u64` above `MAX_AMOUNT` have no encoding. An implementation MUST refuse them with `no-encoding`. It MUST NOT truncate or wrap them.

### 4.1 Leaf

A leaf is a pool leaf or a delegator leaf. A pool leaf is 45 bytes:

| Offset | Width | Field | Rule |
|---|---|---|---|
| 0 | 1 | `kind` | `0x01` = SPO block author |
| 1 | 4 | `index` | `u32`, the leaf's position in the tree and its bit in the claimed bitmap |
| 5 | 28 | `pool_id` | BLAKE2b-224 of the pool's cold verification key |
| 33 | 4 | `blocks` | `u32`, blocks the pool authored in the period, 1 to `period_blocks` |
| 37 | 8 | `amount` | `u64`, cMATRA base units: the pool's own part (AMT-7) |

A delegator leaf is 42 bytes:

| Offset | Width | Field | Rule |
|---|---|---|---|
| 0 | 1 | `kind` | `0x02` = delegator |
| 1 | 4 | `index` | `u32`, as for a pool leaf |
| 5 | 29 | `credential` | the stake credential (ENC-15) |
| 34 | 8 | `amount` | `u64`, cMATRA base units, at least `min_share` (DLG-9) |

- **ENC-2 (kinds).** Kind `0x01` is the pool leaf and kind `0x02` the delegator leaf. Kind `0x03` is reserved for attestor leaves; its body is not specified. Every implementation MUST refuse to encode, sign, accept or pay a leaf of kind `0x03` (`reserved-kind`) or of any kind other than `0x01` and `0x02` (`unknown-kind`). In revisions 1 to 3.1 `0x02` was the reserved kind, so an implementation of those revisions refuses every statement that has a delegator leaf.
- **ENC-3.** `leaf_hash = BLAKE2b-256(0x00 ‖ leaf)`, for a leaf of either kind.

Examples (`leaf.json`): "an SPO leaf", index 2, blocks 3674, amount 9185000000, encodes as `01 00000002 4f6aa058…43e5148d 00000e5a 000000022377fa40`. "a delegator leaf with a stake key", index 5, amount 4321000000, encodes as `02 00000005 01 482f2237…72ffeaf616 00000001018d3a40`.

### 4.2 Tree

- **ENC-4.** `node_hash(left, right) = BLAKE2b-256(0x01 ‖ left ‖ right)`, with `left` and `right` 32 bytes each.
- **ENC-5.** `EMPTY = BLAKE2b-256(0x02)` = `bb30a42c1e62f0afda5f0a4e8a562f7a13a24cea00ee81917b86b89e801314aa`.
- **ENC-6.** For `n` leaves, `depth` is the smallest `d ≥ 0` with `2^d ≥ n` (so 0 for `n` = 0 or 1). The bottom level has `2^depth` positions: position `i < n` holds `leaf_hash(leaf i)` and every other position holds `EMPTY`. Each level above is `node_hash` of consecutive pairs. The root is the single hash at the top. For `n` = 1 the root is the leaf hash; for `n` = 0 the root is `EMPTY`.
- **ENC-7.** The proof for leaf `i` is a list of exactly `depth` sibling hashes, bottom level first. Verification starts from `acc = leaf_hash` and, for level `l` from 0, sets `acc = node_hash(sibling_l, acc)` if bit `l` of `i` is 1 and `node_hash(acc, sibling_l)` otherwise. The proof is valid when the final `acc` equals the root.
- **ENC-8.** A verifier MUST check `index < leaf_count` and `len(proof) == depth(leaf_count)` before folding.

Why this shape cannot be exploited: the three one-byte tags make a leaf, a node and a padding position distinct preimages, so an interior node cannot be presented as a leaf and padding cannot be claimed (a claimable leaf is always `0x00` followed by the 45 bytes of a pool leaf or the 42 bytes of a delegator leaf). The kind byte that follows the tag keeps the two kinds of leaf apart, so a delegator leaf cannot be claimed as a pool leaf or the other way round, and a credential cannot be read as a pool id. No node is ever duplicated, so two different leaf lists cannot share a root by repetition. The leaf carries its own index and the verifier walks left or right by the bits of that index, so a leaf proves only at its own position. `leaf_count` is in the signed digest, which fixes the depth and so the proof length.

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
- **ENC-11.** With a registry, `registry_policy` is the registry script hash and `registry_name` is `REGISTRY_NAME` (REG-5). Before a registry exists (the interim, where FPS pays from a float against the same statements), `registry_policy` is 28 zero bytes and `registry_name` is empty, and `prev_digest` is 32 zero bytes for the period `first_period`. A registry never accepts an interim digest because its own policy id is in the preimage. The digest chain starts again from zero bytes when a registry is deployed. The two fields are a pair: a configuration with the zero policy id and a name, or with another policy id and a name other than `REGISTRY_NAME`, names no deployment and is refused as `bad-parameters` (BLD-15 step 1). The root digest itself encodes any name of 0 to 32 bytes, which `digest.json` pins.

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

- **ENC-14.** Datums and redeemers are Plutus Data with exactly the shapes of sections 9.1 and 9.4, of ENC-18 and of the table below. A pair is a two-element list with no constructor tag. An implementation MUST NOT wrap a pair in a constructor: the validators refuse it.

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

Validators compare Plutus Data as data, so any CBOR encoding of the same data is accepted. `plutus-data.json` gives each value in two forms. `data` is the detailed form used by cardano-cli and by chain indexers (`{"constructor": n, "fields": [...]}`, `{"int": ...}`, `{"bytes": hex}`, `{"list": [...]}`), except that every integer is written as decimal text. `cbor` is the encoding of the Plutus `serialiseData` builtin: constructor `i` below 7 is tag `121 + i`, a non-empty list or field list has indefinite length, an empty one is `80`, and a byte string longer than 64 bytes is split into 64-byte chunks. The revision 3 vectors were checked against Aiken's `cbor.serialise` on lane C's types. The `ClaimDelegator` and terms datum vectors of revision 4 were not; lane C checks them (section 19.1).

### 4.8 Stake credentials

- **ENC-15 (credential).** A stake credential is 29 bytes: a tag and a 28-byte hash. Tag `0x01` is a verification-key hash and tag `0x02` a script hash, the values AUT-1 uses. A Cardano reward address holds the same credential after its header byte: `0xe0` or `0xe1` for a key hash and `0xf0` or `0xf1` for a script hash (CIP-19), which is how a credential is read from db-sync's `stake_address.hash_raw`. Another tag has no encoding (`no-encoding`). Credentials are ordered by their 29 bytes, so every key hash comes before every script hash. In Plutus Data a credential is a `Credential` (ENC-14): constructor 0 for tag `0x01` and constructor 1 for tag `0x02`.

### 4.9 Carry digest

```
carry_digest = BLAKE2b-256(
    "MATERIOS-REWARD-CARRY-v1"  24 bytes
  ‖ u32(count)                   4
  ‖ for each entry, in credential order:
        credential              29   ENC-15
      ‖ u64(amount)              8
)
```

- **ENC-16.** The entries are the carry list of DLG-10: strictly ascending credentials, each with an amount of 1 to `MAX_AMOUNT`. The digest of the empty list is BLAKE2b-256 of the tag and four zero bytes. The carry digest is not part of the root digest; it is in the 8746 anchor (ANC-1).

### 4.10 Terms declarations

```
terms_message =
    "MATERIOS-REWARD-TERMS-v1"  24 bytes
  ‖ genesis_hash                32   the Materios chain
  ‖ pool_id                     28
  ‖ u8(mode)                     1   0 margin, 1 flat (TRM-1)
  ‖ u64(value)                   8
  ‖ u32(period)                  4   the period the declaration lands in (TRM-4)
  ‖ u32(sequence)                4
```

- **ENC-17 (terms message).** The terms message is the 101 bytes above. It names the Materios chain and no registry, so one declaration holds for the interim and for any registry of the chain, and for no other chain.
- **ENC-18 (terms datum).** `TermsDatum` = constructor 0 `[pool_id: Bytes(28), mode: Int, value: Int, period: Int, sequence: Int, cross_chain_key: Bytes(33), signature: Bytes(64)]`. `mode` fits `u8`, `value` fits `u64` and is at most `MAX_AMOUNT`, and `period` and `sequence` fit `u32`. Data of another shape, or a field outside its width or length, is not a terms datum.
- **ENC-19 (terms address).** The terms address of a chain is the enterprise address of the native script

  ```
  terms_script = [1, [[0, TAG], [2, []]]]
  TAG = BLAKE2b-224("MATERIOS-REWARD-TERMS-v1" ‖ genesis_hash)
  ```

  in the CDDL of native scripts: all of (a signature by the key hash `TAG`, any of nothing). Its bytes are the definite-length CBOR `82 01 82 82 00 58 1c ‖ TAG ‖ 82 02 80`, 38 bytes. Its script hash is `BLAKE2b-224(0x00 ‖ terms_script)`, and the address is the 29 bytes `(0x70 | network_id) ‖ script hash`: CIP-19 header type 7, a script payment credential and no stake credential. No transaction can spend an output there. The ledger evaluates `any` of an empty list as false and `all` of a list that holds a false as false (`RequireAnyOf` and `RequireAllOf` in cardano-ledger's `evalTimelock`), whatever the transaction's signatures and validity interval. `TAG` only makes the address unique to the chain: nobody holds a key whose hash it is, and the script stays unsatisfiable if somebody did. With no stake credential, the lovelace locked there earns rewards for nobody. `terms.json` gives the script, its hash and the address under both network ids for the vectors' chain.

### 4.11 Payout declarations

```
payout_message =
    "MATERIOS-REWARD-PAYOUT-v1"  25 bytes
  ‖ genesis_hash                 32   the Materios chain
  ‖ credential                   29   ENC-15
  ‖ u8(length)                    1   29 or 57
  ‖ address                  length   a beneficiary of AUT-1 (INT-2)
  ‖ u32(sequence)                 4
```

- **ENC-20 (payout message).** The payout message is the 120 or 148 bytes above. A stake key signs it as CIP-30 `signData` signs a payload with a reward address (CIP-8): the Ed25519 message is the COSE `Sig_structure` `["Signature1", protected, h'', payload]`, whose bytes are `84 6a "Signature1" ‖ bstr(protected) ‖ 40 ‖ bstr(payout_message)`, where `bstr(x)` is the definite-length CBOR byte string of `x`: the byte `0x40 + length` below 24 bytes, or `0x58 ‖ u8(length)` from 24 to 255, then `x`. `protected` is the serialized COSE protected header the wallet signed, at most 255 bytes, carried in the datum as it was signed; nothing reads its fields. The payload is the message itself: a wallet that sets `hashed` signs another payload, and its signature fails check 5 of INT-2. Like ENC-17, the message names the chain and no registry. `delegators.json` gives the message and the signed bytes for a base and an enterprise address, with the `protected` a CIP-30 wallet writes for a reward address: `a2 01 27 67 "address" 58 1d ‖ reward address`, and for the three-byte `protected` `a1 01 27`, whose length takes the one-byte head.
- **ENC-21 (payout datum).** `PayoutDatum` = constructor 0 `[credential: Bytes(29), address: Bytes, sequence: Int, public_key: Bytes(32), protected: Bytes, signature: Bytes(64)]`. `credential` is the 29 bytes of ENC-15 with tag `0x01` or `0x02`, not the `Credential` of ENC-14; `address` is 29 or 57 bytes, `sequence` fits `u32` and `protected` is at most 255 bytes. Data of another shape, or a field outside its width or length, is not a payout datum.
- **ENC-22 (payout address).** The payout address of a chain is built as ENC-19 builds the terms address, with `TAG = BLAKE2b-224("MATERIOS-REWARD-PAYOUT-v1" ‖ genesis_hash)`: the enterprise address of a native script no transaction can satisfy, unique to the chain and other than its terms address. `delegators.json` gives it under both network ids for the vectors' chain.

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

From Cardano, up to the snapshot of MAP-5, each output with the bytes of the transaction that created it and the block that transaction is in (MAP-12):

4. Every transaction output ever created at `committee_candidate_address`, whatever datum it carries: inline, by hash, or none. Spent outputs are included.
5. Every output ever created that holds a token of `permissioned_candidates_policy_id`, whatever datum it carries.
6. Every output ever created at the terms address (ENC-19), with its block and the position of its transaction in the block (TRM-9).
7. For each registration of item 4, the transaction that spent it, if one did, with its block and position (TRM-6 check 6).
8. For each pool with a leaf and each Cardano epoch its blocks fall in (DLG-1), the pool's active stake distribution in that epoch (DLG-2) and the Mithril-certified stake distribution that matches it (DLG-3).
9. Before a registry exists, every output ever created at the payout address (ENC-22), with its block and the position of its transaction in the block (INT-2).

Items 6, 7 and 9 are read from transaction bytes under MAP-12, as items 4 and 5 are. Item 8 is not in any transaction.

### 6.2 Rules

- **MAP-1 (author).** Let `A = Aura.Authorities` at the parent of `n` and `s` the slot of `n`. The author index is `i = s mod len(A)` and the author key is `A[i]`. This is the pallet's rule (`orinq-receipts/src/lib.rs:1210-1218`). `OrinqReceipts` has pallet index 11 and the session pallet index 17 (`runtime/src/lib.rs:1488`, `:1497`), so the pallet reads the authority set before any rotation in block `n`: the set at the parent state. An empty `A` has no author and the period is refused with `author-not-in-authority-set`.
- **MAP-2 (seat).** Let `C = CurrentCommittee.committee` at the parent of `n`. The block's seat is `C[i]` if `len(C) == len(A)` and `C[i].keys.aura == A[i]`. Otherwise the block is unattributed. The committee and the session's validator list are replaced together, in order (`rotate_committee_to_next_epoch`, `vendor/pallet-session-validator-management/src/lib.rs:421`), so a mismatch means that assumption broke.
- **MAP-3 (valid registration).** A registration is an output of item 4 that carries a datum, inline or by hash, whose bytes MAP-10 and MAP-12 establish and which decode as `RegisterValidatorDatum::V0`: the versioned form `[own_pkh, appendix, 0]` or the legacy constructor (partner-chains `toolkit/primitives/plutus-data/src/registered_candidates.rs:119-170`, `lib.rs:94-102`). It is valid when it passes the checks of `validate_registration_data` (`vendor/authority-selection-inherents/src/filter_invalid_candidates.rs:169-207`) in that function's order. The name in brackets is the `refused_by` value in `registration.json`; a datum that does not decode is refused as [`datum`].
  1. `aura_pub_key` is 32 bytes [`aura-key`], `grandpa_pub_key` is 32 bytes [`grandpa-key`] and `sidechain_pub_key` is 33 bytes [`sidechain-key`] (`:174-185`).
  2. `stake_ownership.signature` is 64 bytes and an Ed25519 signature, valid under HSH-4, by `stake_ownership.pub_key` (the pool's cold key) over `M`, the CBOR encoding of the Plutus datum of `RegisterValidatorSignedMessage { genesis_utxo, sidechain_pub_key, registration_utxo }` as `serialiseData` writes it (`:17-22`, `:187-196`, `:222-241`) [`cold-signature`].
  3. `sidechain_signature` is valid under HSH-5 for `sidechain_pub_key` over `M` (`:197-201`) [`sidechain-signature`].
  4. `registration_utxo` is one of the inputs of the transaction that created the output, as that transaction's body lists them (`:268-274`) [`registration-utxo`].

  An output of item 4 that carries no datum, or a datum hash whose preimage its creating transaction does not carry (MAP-10), is not a registration and is skipped; the period is not refused. A pool's stake plays no part in whether its registration counts; section 7.5 uses stake only to split the pool's amount. Materios state already records which seats sat, so the Ariadne selection is never re-run. Check 2 is stricter than the runtime's (HSH-4): a registration the runtime accepted can earn nothing here.

  The runtime counts a registration by hash as it counts an inline one. The db-sync follower, the node's default (`node/src/main_chain_follower.rs:26-60`), selects each output's datum with `LEFT JOIN datum ON tx_out.data_hash = datum.hash` (`vendor/db-sync-follower/src/db_model.rs:515`, `:526`). db-sync sets `tx_out.data_hash` for an output with a datum hash and for one with an inline datum, and its `datum` table holds every datum it has seen inline or in a witness set. `parse_candidates` (`vendor/db-sync-follower/src/candidates/mod.rs:242-277`) then requires a datum and decodes it the same way whichever kind the output carries; an output with no datum it can find is logged and skipped (`:246-249`, `:269-274`). The yaci follower reads only the inline datum (`vendor/yaci-follower/src/db_model.rs:155`, `:162-165`, `:474`) and does not see a registration by hash (OPEN-18).

  Every registration and every permissioned candidates output on Materios preprod is inline on chain: the body of each creating transaction holds the datum option `[1, #6.24(bytes)]`. Koios preprod reports these outputs with `inline_datum` set to `{"bytes": null, "value": null}` and with a `datum_hash`, the hash of the inline datum. That report is why lane B1 counted them (it fetched the bytes by hash) and lane B2 did not (it took the missing bytes to mean no inline datum). Neither reading of the report is safe, which is why MAP-12 takes outputs from the transaction's own bytes. `registration.json` holds the preprod registration of seat `74379dc2…` read that way: inline, valid, pool `9dad1298e000107e55a0efbd8b6fc5c0be08901303b25dbfb89dbe71`.
- **MAP-4 (pool of a seat).** A registration matches a seat when its `sidechain_pub_key`, `aura_pub_key` and `grandpa_pub_key` equal the seat's cross-chain key, Aura key and GRANDPA key. Let `K` be the set of distinct `stake_ownership.pub_key` values over all valid registrations in the snapshot that match the seat. If `K` has exactly one key `k`, the seat's pool is `BLAKE2b-224(k)`. If `K` is empty or has more than one key, the seat has no pool.

  The Aura key alone is not a binding: the registration signatures do not cover it, so anyone could register another operator's Aura key. The cross-chain key is covered by both signatures, and its signature is bound to a transaction input only its holder's registration can spend. Only the holder of a cross-chain key can create a second match, so an ambiguous seat is self-inflicted (OPEN-6).
- **MAP-5 (Cardano snapshot).** Let `T_p = slot(last_block(p)) × SLOT_MS`, a Unix time in milliseconds. The snapshot is every Cardano block whose slot start time is at or before `T_p`. A statement MUST NOT be built until the builder's Cardano source has at least `CARDANO_STABILITY_BLOCKS` blocks after the last block of the snapshot.
- **MAP-6 (permissioned seats earn nothing).** A seat has no pool if its cross-chain key appears in the permissioned candidates list of any output of item 5 in the snapshot (OPEN-5). The genesis committee, a pinned committee (`runtime/src/lib.rs:945`) and every permissioned seat therefore earn nothing unless a pool registered the same three keys and the key was never listed as permissioned. This covers FPS's own seats, which are all permissioned.
- **MAP-7 (count).** `blocks(P)` is the number of blocks in the period whose seat's pool is `P`. A pool with several seats has one leaf. Blocks that are unattributed or whose seat has no pool are counted in the statement's evidence as `blocks_unpaid` and paid to no one; their share is never moved out of the treasury.
- **MAP-8.** An implementation MAY cache parent-state reads across blocks only if it proves the two storage values unchanged between them (for example by comparing storage hashes at each block). It MUST NOT assume they change only at fixed block numbers.
- **MAP-9 (Aura seal).** The last digest log of a header is the seal: SCALE `DigestItem::Seal` (first byte `0x05`), engine id `aura`, and a SCALE `Vec<u8>` payload of exactly 64 bytes, so that the log is the 69 bytes `05 61757261 0101` followed by the signature. Substrate decodes the payload with `DecodeAll` (`primitives/runtime/src/generic/digest.rs:376-380`), so a payload of another length is no seal. Aura pops the last log and hashes what remains (`client/consensus/aura/src/standalone.rs:297-313`): the pre-hash is BLAKE2b-256 of the SCALE-encoded header with that log removed, its digest length prefix counting one log fewer. The seal is valid when HSH-6 accepts it for the author key `A[i]` of MAP-1 and the 32-byte pre-hash as the message. A header whose last log is not such a seal, or whose seal HSH-6 refuses, is refused with `bad-seal`. `seal.json` holds four preprod headers with their seals and authors, a seal the generator made, and seals and headers that fail each step.

  A recomputer (lane B2) MUST verify the seal of every block of the period. A builder SHOULD. A builder that does not says so in its report; its statement is still checked by recomputers that do. Without the seal, the author is whoever the slot arithmetic names, and a header that claims another slot is caught only by its hash being finalized.
- **MAP-10 (datum source).** The bytes of a datum, its CBOR as it is on chain, are what counts, and they come from the transaction that created the output (MAP-12). An inline datum's bytes are the bytes the output carries in the transaction body. The bytes of a datum by hash `h` are the element of the creating transaction's witness-set Plutus data whose BLAKE2b-256, taken over that element's own encoding, is `h`; the implementation MUST check that hash. An output whose datum hash no element of its creating transaction's witness set matches carries no datum this interface reads: it is not a registration (item 4), it lists no permissioned candidate (item 5), and the period is not refused. When the implementation cannot obtain the creating transaction, or the bytes it obtains do not hash to the transaction id, it refuses the period with `datum-unavailable`; it does not skip the output.

  A provider's JSON form of a datum, its datum hash field and its datum lookup by hash are not sources. JSON does not keep the choice between definite and indefinite lengths, and preprod Koios reports inline datums as missing (MAP-3).

  The preimage of a hash counts only from the creating transaction, for two reasons. Anyone can create an output at the candidate address with a datum hash whose preimage was never published; if such an output refused the period, every later period would be refused too, for the price of one output. And a preimage published later, in another transaction's witness set, would make the statement depend on when it was built. A registrant who wants its registration counted publishes the preimage in the registration's own transaction, so only a registrant can lose a registration this way. The runtime's db-sync path would take a preimage published later; such a registration earns nothing here.
- **MAP-12 (Cardano transaction bytes).** An implementation reads every output of items 4 and 5, and the inputs MAP-3 check 4 needs, from the bytes of the transaction that created the output, taken from its own Cardano source (REC-1):
  1. The transaction id is BLAKE2b-256 of the transaction body exactly as it is encoded in those bytes. It MUST equal the id under which the source listed the transaction; otherwise the bytes are not that transaction's and the period is refused with `datum-unavailable`.
  2. The body gives the inputs (key 0, a list or a tag-258 set of `[transaction_id, index]`) and the outputs (key 1). An output is a map (key 0 address, key 1 value, key 2 datum option) or a legacy list `[address, value, datum_hash?]`. The address is compared byte for byte with the payload of the bech32 text of `committee_candidate_address`; the value holds a token of `permissioned_candidates_policy_id` when its multi-asset map has that policy; the datum option is `[0, h]` or a bare `h` for a hash and `[1, #6.24(bytes)]` for an inline datum.
  3. The witness set, the second element of the transaction, gives the Plutus data (key 4, a list or a tag-258 set) that MAP-10 searches for a preimage.

  A provider's JSON form of the outputs, inputs or datums is not used. The provider still decides which transactions exist and which block holds each, and so the snapshot boundary of MAP-5 and whether items 4 and 5 are complete; two recomputers on independent sources check each other on that (REC-1, REC-4). Koios serves the bytes as `tx_cbor`. `registration.json` holds the preprod registration and permissioned candidates transactions, and synthetic transactions with a datum by hash, with an unpublished preimage, with no datum and with bytes that are not the named transaction's.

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

- **RCD-2 (file).** A record file is UTF-8 text with one record per line and a line feed after every record. A line is the JSON object with the keys of RCD-1 in the order of the table and no whitespace. `set` is `{"authorities":[...],"committee":[{"cross_chain":...,"aura":...,"grandpa":...}]}` and `main_chain` is `{"genesis_utxo":{"tx_hash":...,"index":n},"committee_candidate_address":...,"permissioned_candidates_policy_id":...}`. `number`, `v` and `index` are JSON numbers. `set` MUST be present in the first record of a file and in every record whose `set_digest` differs from the previous record's; the same holds for `main_chain`. A recorder starts a new file when it starts and at the first block of every era (block `14400·e + 1`), and names each file `records-<n>.jsonl`, where `<n>` is the number of the file's first record in ten decimal digits with leading zeros. The first record of a file continues the chain through `prev`. A reader takes the files of its directory in the order of those numbers and reads no other file there.
- **RCD-3 (writing).** A recorder writes a record only for a block at or below its node's finalized head, and only from state it read from its own node. When it cannot read the parent state of the next block (it was down for longer than the node keeps states), it stops. It does not skip the block, and the file cannot serve any period that contains it.
- **RCD-4 (reading).** A reader takes the lines of one or more files in order from the first line of a file, and for each record checks, in this order: the line is the canonical line of its content (`not-canonical`); `v` is 1 (`bad-record`); `hash` is the hash of the header fields (`header-hash-mismatch`); the header has one Aura pre-runtime digest (`missing-aura-digest`, `duplicate-aura-digest`, `bad-aura-digest`) and `slot` is its payload (`bad-record`); `set` hashes to `set_digest`, or is `null` with `set_digest` equal to the previous record's, and likewise `main_chain` (`bad-record`); the set in force is not empty (`author-not-in-authority-set`) and `author` is the key the set and the slot give (`bad-record`); `record` is the record hash (`record-hash-mismatch`); `prev` is the previous record's `record` (`record-chain-broken`); `number` is the previous record's plus one (`block-gap`); `parent_hash` is the previous record's `hash` (`broken-chain`). The first line read is exempt from the three checks against a previous record, and must carry `set` and `main_chain`.
- **RCD-5 (use).** A statement for period `p` may be built from record files only if the records read under RCD-4 include one for every block from `first_block(p)` to `last_block(p)` (`block-gap`), the `parent_hash` of the record of `first_block(p)` is the hash of block `first_block(p) − 1` as the implementer's own node reports it at or below its finalized head (`broken-chain`), and the `hash` of the record of `last_block(p)` is the hash reached in step 3 of PER-7 (`not-finalized`). The records then stand in for steps 4 of PER-7 and for items 1 and 3 of section 6.1, and the record of `last_block(p)`, with the latest `main_chain` at or before it, for the once-per-period read. Nothing is taken from a record file before every line read from it has passed RCD-4 and the three checks above have passed: the configuration of the once-per-period read comes after them (BLD-15 step 7). PER-7 steps 1 to 3 are still run against the live node. The seal of MAP-9 is checked from `digest_logs`.
- **RCD-6 (whose records).** A record file is evidence only to the operator whose recorder wrote it. A recomputer MUST NOT build from a record file made by the builder or by any other party (REC-1). The hash chain makes a file tamper-evident to its owner, and nothing more. The rule is operational, because no code can tell who wrote a file: an implementation reads record files only from the one directory its configuration names, its own recorder writes there and nothing else does, and the operator runbook (lane F) says so. The record files of the differential fixture (section 11.1) are the one exception: they are test input, shared on purpose, and never evidence.

`record.json` gives the header hash of a real Materios preprod block, the two digests, three records with their lines, and whole chains. The record entries of `negative.json` break one check each.

## 7. Amounts and the statement

- **AMT-1.** `raw(P) = blocks(P) × rate`. `raw_total` is the sum over pools with `blocks(P) ≥ 1`.
- **AMT-2.** If `raw_total ≤ period_cap`, `amount(P) = raw(P)`. Otherwise `amount(P) = floor(raw(P) × period_cap / raw_total)`. The arithmetic MUST be exact (arbitrary precision); a 64-bit product overflows.
- **AMT-3.** A pool with zero blocks has no pool leaf. A pool with at least one block has a pool leaf even if AMT-2 rounds its amount to zero or its delegators take all of it; such a leaf cannot be claimed (CLM-7). A statement whose amounts all round to zero keeps its leaves, has `total = 0`, and is posted without a pot (AMT-6).
- **AMT-4.** Pool leaves come first, sorted by `pool_id` in ascending byte order, then delegator leaves, sorted by credential (ENC-15). Leaves are numbered from 0 in that order. A `pool_id` appears at most once, and so does a credential.
- **AMT-5.** `total` is the sum of the leaf amounts. `total ≤ period_cap` always holds (DLG-9). Whatever rounding leaves over (`min(raw_total, period_cap) − Σ amount(P)`) never leaves the treasury, and what a period carries (DLG-10) stays in the treasury until a later period pays it.
- **AMT-6.** A period with no leaf has the empty statement: `leaf_count = 0`, `total = 0`, `root = EMPTY`. That is a period in which no pool authored a block and no carried amount was paid. A period whose leaves are all pool leaves of amount zero has `leaf_count ≥ 1`, `total = 0` and the root of its leaves. Both are signed, anchored and posted, and both are posted as an empty period: no pot is created, the registry's period advances by one, and the digest binds the root, the total of 0 and the leaf count exactly as for any other period (POST-3, POST-9, OPEN-13). No period is ever skipped and no statement that is valid off chain is refused on chain.
- **AMT-7 (the pool leaf).** `amount(P)` of AMT-2 is the pool's whole amount, fee and delegators together. The pool leaf of `P` has `blocks(P)` and the amount `amount(P) − delegated(P)`, where `delegated(P)` is what DLG-5 gives `P`'s delegators. That is the fee of TRM-1, the rounding of DLG-7 and the part of DLG-6. `amounts.json` holds pools with no active stake, whose pool leaf is `amount(P)`.

### 7.1 Statement file

The statement exchanged between builder, signers and transaction builders is one JSON file.

```
{
  "version": 3,
  "genesis_hash", "registry_policy", "registry_name",
  "period_eras", "hold_blocks",
  "period", "prev_digest", "rate", "period_cap", "min_share",
  "leaves": [ { "kind": 1, "index", "pool_id", "blocks", "amount" },
              { "kind": 2, "index", "credential", "amount" } ],
  "leaf_count", "root", "total", "digest",
  "carry": [ { "credential", "amount" } ],
  "evidence": {
    "first_block", "last_block", "last_block_hash",
    "finalized_head": { "number", "hash" },
    "snapshot_time_ms", "cardano_snapshot": { "slot", "block_hash" },
    "blocks_paid", "blocks_unpaid",
    "pools": [ { "pool_id", "amount", "mode", "value", "fee", "delegated" } ],
    "stake": [ { "pool_id", "epoch", "blocks", "active_stake" } ],
    "carry_in",
    "payouts": [ { "index", "address" } ]
  },
  "signatures": [ { "vkey", "signature" } ]
}
```

| Field | Type |
|---|---|
| `version` | the number 3 |
| `period_eras`, `hold_blocks`, `period`, `leaf_count`, `index`, `blocks`, `first_block`, `last_block`, `finalized_head.number`, `cardano_snapshot.slot`, `blocks_paid`, `blocks_unpaid`, `epoch` | `u32` |
| `kind` | the number 1 or 2 |
| `mode` | the number 0 or 1 |
| `rate`, `period_cap`, `min_share`, `total`, `amount`, `snapshot_time_ms`, `value`, `fee`, `delegated`, `active_stake`, `carry_in` | `u64` |
| `genesis_hash`, `prev_digest`, `root`, `digest`, `last_block_hash`, `finalized_head.hash`, `cardano_snapshot.block_hash`, `vkey` | 32 bytes |
| `registry_policy`, `pool_id` | 28 bytes |
| `credential` | 29 bytes (ENC-15) |
| `address` | 29 or 57 bytes, a beneficiary of AUT-1 (INT-2) |
| `registry_name` | 0 to 32 bytes |
| `signature` | 64 bytes |

A leaf object has the keys of its kind, in the order shown. `carry` is the carry list of DLG-10. `evidence.pools` holds, for each pool leaf in leaf order, the pool's whole amount `amount(P)`, the terms in force (TRM-8), the fee and `delegated(P)`. `evidence.stake` holds, for each pool leaf and each Cardano epoch of its blocks, in order of `pool_id` and then `epoch`, `n(P, e)` and `T(P, e)` (DLG-2, DLG-4). `evidence.carry_in` is the sum of the carry in. `evidence.payouts` holds, before a registry exists, the payout address INT-2 gives each delegator leaf, in leaf order; with a registry it is `[]`.

- **STM-12 (canonical serialization).** A statement has exactly one file. The keys are the ones above, all present, none added, in the order shown. The file is UTF-8 without a byte order mark, indented by two spaces per level, with one key or array element per line, `": "` between a key and its value, no other whitespace, line feeds only, and one line feed after the closing brace. An empty array is `[]`. A `u32` is a JSON number in decimal with no sign, fraction, exponent or leading zero. A `u64` is a JSON string holding the same decimal form. Bytes are a JSON string of lowercase hex with no `0x`. This is what `JSON.stringify(statement, null, 2)` followed by a line feed writes for an object built in that key order. A reader MUST refuse a file whose bytes are not the canonical serialization of what it parses to, with `not-canonical`. `statement-file.json` holds whole files; the statement-file entries of `negative.json` break the form one way each.
- **STM-11 (evidence).** `evidence` is not signed. It lets a second party reproduce the inputs, and two honest runs over the same chain MUST write the same evidence. `first_block` and `last_block` are those of PER-2. `finalized_head` is the block at exactly `hold_block(p)`, by number and hash, whenever the run happens (PER-7); it is not the node's head at the time of the run. `last_block_hash` is the hash reached in step 3 of PER-7. `snapshot_time_ms` is `T_p` of MAP-5 and `cardano_snapshot` is the last Cardano block of the snapshot. `blocks_paid` is the sum of the pool leaves' `blocks`, and `blocks_paid + blocks_unpaid` equals `period_blocks`. `pools` has one entry for each pool leaf, in leaf order, with the leaf's `pool_id`. `stake` is in strictly ascending order of `pool_id` and then `epoch`, names only pools that have a leaf, has `blocks` of at least 1 in each entry, and a pool's entries add up to its leaf's `blocks`. `payouts` has, before a registry exists (the zero registry id of ENC-11), one entry for each delegator leaf in leaf order with the leaf's `index`, and with a registry none. A file whose evidence breaks one of the relations a reader can check from the file alone (the two block numbers, `finalized_head.number`, the two sums, and the relations of `pools`, `stake` and `payouts` to the leaves) is refused with `evidence-mismatch`.

### 7.2 Checking a statement

A recomputer or signer applies these checks in this order and refuses with the first code that applies. The codes are the `refused` values in `negative.json`.

| Rule | Check | Code |
|---|---|---|
| **STM-12** | The file is canonical | `not-canonical` |
| **STM-11** | The evidence is consistent with the file | `evidence-mismatch` |
| **STM-1** | The signer set satisfies ENC-12. Checked only where a signer set is known (below) | `bad-threshold`, `too-many-signers`, `duplicate-signer`, `unsorted-signers` |
| **STM-10** | `period_eras` and `hold_blocks` equal the checker's own, which with a registry are the registry datum's. So do `genesis_hash`, `registry_policy`, `registry_name`, `rate`, `period_cap` and `min_share` | `parameter-mismatch` |
| **STM-2** | `period` equals the next period: the registry's `next_period`, or in the interim the one section 10.1 derives | `wrong-period` |
| **STM-3** | `leaf_count` equals the number of leaves and is at most `MAX_LEAVES` | `leaf-count` |
| **STM-4** | For each leaf in order: its kind is `0x01` or `0x02` and its fields have encodings (ENC-1, ENC-2, ENC-15); `index` equals its position; no pool leaf follows a delegator leaf; for a pool leaf, `blocks` is 1 to `period_blocks` and `pool_id` is strictly greater than the previous pool leaf's; for a delegator leaf, `credential` is strictly greater than the previous delegator leaf's | `reserved-kind`, `unknown-kind`, `no-encoding`, `bad-index`, `unsorted-leaves`, `zero-blocks`, `blocks-range`, `duplicate-pool`, `duplicate-credential` |
| **STM-5** | For each pool leaf and its `pools` entry: `amount` equals AMT-2 applied to the pool leaves' `blocks`, the `rate` and the `period_cap`; `mode` and `value` are terms TRM-1 allows; `fee` is TRM-1's fee of `amount`; `delegated ≤ amount − fee`; and the leaf's amount is `amount − delegated` | `amount-mismatch` |
| **STM-6** | `total` equals the sum of the amounts | `total-mismatch` |
| **STM-7** | `root` equals the root of the leaves (ENC-6) | `root-mismatch` |
| **STM-13** | Every delegator leaf's amount is at least `min_share`; `total ≤ period_cap`; the carry list is in strictly ascending credential order with amounts of 1 or more; and the delegator leaves and the carry add up to the delegated amounts and the carry in (DLG-11) | `below-min-share`, `total-over-cap`, `carry-mismatch` |
| **STM-8** | The signatures present satisfy ENC-13's checks of each pair over the root digest built from the checker's own `genesis_hash`, registry NFT, period parameters, next period and last digest; where the statement must be complete, there are at least `threshold` of them. Checked only where a signer set is known | `duplicate-signature`, `unsorted-signatures`, `unknown-signer`, `bad-signature`, then `insufficient-signatures` where the statement must be complete |
| **STM-9** | The leaves and the carry list equal the ones the checker derived itself under sections 5, 6, 7.4 and 7.5 (recomputer only; REC-4) | `leaves-mismatch` |

A statement signed for another chain, another registry, another previous digest or other period parameters fails STM-8 as `bad-signature`.

Where a signer set is known: the builder holds no signer set. It runs STM-1 and STM-8 only when one is supplied to it, and otherwise runs every other check and writes a statement with an empty `signatures` list. A recomputer that signs for a registry MUST take the signer set from that registry's datum and MUST run STM-1, and STM-8 over the signatures already on the statement (REC-9). In the interim no signer set exists on chain; whoever pays from the float checks signatures against the keys it has configured.

Where the statement must be complete: a statement is collected by adding signatures to it, so it is complete only when it is posted or paid. STM-8 refuses `insufficient-signatures` at posting (POST-5, BLD-7), when paying from the float, and when a statement is checked as final (lane B2's `check-statement`). A recomputer that adds its own signature checks every pair already present and not their number. That is lane B2's reading, adopted: the threshold protects the treasury, and it is enforced where the treasury is spent.

The `statement.json` vectors hold only the fields these checks read, with `pools`, `carry` and `carry_in` beside the leaves; whole files are in `statement-file.json`. Their expected value names the digest, the 8746 anchor, and `posts`: `pot` when `total > 0` and `empty` when it is 0 (AMT-6).

### 7.3 Anchor under label 8746

- **ANC-1.** For every statement the builder publishes a Cardano transaction with metadata label 8746 holding the map below. Text values are lowercase hex, 64 characters at most, which fits the 64-byte metadata string limit.

  ```
  { "p": "materios-reward", "v": 3, "chain": genesis_hash, "eras": period_eras, "hold": hold_blocks,
    "period": int, "prev": prev_digest, "root": root, "total": decimal text, "leaves": int, "digest": digest,
    "carry": carry_digest }
  ```

  `carry` is the carry digest of the statement's carry list (ENC-16). It makes the amounts owed to delegators a public record, and a recomputer compares it with its own before it signs (REC-5).
- **ANC-2.** `"p": "materios-reward"` distinguishes these from receipt checkpoints, which use `"p": "materios"` under the same label. A consumer MUST ignore entries whose `p` or `v` it does not know. Revision 1 anchors have `"v": 1`, and revisions 2 to 3.1 `"v": 2`.
- **ANC-3.** The anchor is published before the root is posted, by a key that is not a root signer's. The guardian watcher compares three things for each period: its own recomputed digest, the anchored digest and the digest the registry accepted. If any two differ, or the registry accepted a digest with no anchor, it cancels the pot (section 9.6). A period posted without a pot has nothing to cancel; the watcher reports the difference. A watcher also compares the anchored carry digest with its own and reports a difference; it does not cancel for it, because the pot pays the leaves the digest binds and the carry is paid only by later statements, which every recomputer derives from its own carry (DLG-10). A watcher that reads only `"v": 2` finds no anchor for a revision 4 statement and cancels its pot, so every watcher reads `"v": 3` before the first revision 4 statement is posted.

### 7.4 Pool terms

A pool chooses one fee mode. The fee comes out of the pool's whole amount, and the rest belongs to the stake delegated to it (section 7.5).

- **TRM-1 (fee).** A pool's terms are a mode and a value. In margin mode (0) the value is in basis points, `MIN_MARGIN_BPS` to `MAX_MARGIN_BPS`, and the fee on a pool amount `A` is `floor(A × value / 10000)`. In flat mode (1) the value is in cMATRA base units, 0 to `MAX_AMOUNT`, and the fee is `min(A, max(value, floor(A × MIN_MARGIN_BPS / 10000)))`: never less than the 2.5% margin fee and never more than `A`. The arithmetic is exact; `A × value` overflows 64 bits. The margin may be as high as `MAX_MARGIN_BPS`, 100%, by design: every pool's terms are public at the terms address before they apply, and a delegator who moves its stake by the end of the Cardano epoch after a declaration lands is out of the pool before the new terms reach any of its blocks (TRM-8), so delegators compare pools and move their stake, and the market sets the fee. While `committee_candidate_address` stays the same, only a declaration raises a pool's fee: a spend of the registrations that bind the declaration in force takes the pool to the default of TRM-2 at once, and never back to an older declaration (TRM-8). A move of that address can raise the fee with no new declaration (OPEN-28). A flat value above `A` takes all of `A` for that period: the fee is `A`, the pool's delegators get nothing for that period, and the excess `value − A` is owed by nobody. Each period's fee is computed from that period's amount alone, so the next period starts clean (`fees` in `terms.json`). The fee is paid in the pool leaf (AMT-7), which is claimed as in revision 3 (AUT-1 to AUT-4), so only the cold key chooses where it goes.
- **TRM-2 (default).** A pool with no declaration in force (TRM-8) has margin 250. Its fee on `A`, `floor(A × MIN_MARGIN_BPS / 10000)`, is the least fee that any terms TRM-1 allows take, in either mode.
- **TRM-3 (declaring).** A pool declares terms in a transaction output at the terms address of the chain (ENC-19) with an inline `TermsDatum` (ENC-18), signed by a cross-chain key that a registration binds to the pool's cold key (MAP-3). That key is the node's `crch` key, held on the validator host, so a declaration needs no cold-key sitting. The output's lovelace is locked for good, which makes spam cost its sender. Informative: partner-chains' `sc_public_key_and_signature` (`toolkit/cli/commands/src/signing.rs:11-15`) applied to the BLAKE2b-256 of the terms message makes a signature HSH-5 accepts.
- **TRM-4 (landing).** A declaration lands in the least period `q` with `t ≤ T_q`, where `t` is the slot start time in milliseconds of the Cardano block that holds it and `T_q = slot(last_block(q)) × SLOT_MS` (MAP-5). It lands in the first period whose Cardano snapshot holds it. A declaration in a block at or before `T_0` lands in period 0.
- **TRM-5 (position).** Declarations and registrations are ordered by chain position: block height, then the transaction's position in the block, then the output's index in the transaction.
- **TRM-6 (validity).** An output at the terms address is a declaration for `pool_id` when all of these hold, checked in this order. The name in brackets is the `refused_by` value in `terms.json`.
  1. Its datum is inline, read from its creating transaction's bytes (MAP-10, MAP-12), and is a `TermsDatum` (ENC-18) [`datum`]. A datum by hash, or none, fails this check.
  2. `mode` is 0 or 1 [`mode`].
  3. `value` is in the range TRM-1 gives its mode [`value-range`].
  4. `period` is the period the declaration lands in (TRM-4) [`period`].
  5. `signature` is valid under HSH-5 for `cross_chain_key` over the terms message (ENC-17) built from the chain's genesis hash and the datum's fields [`signature`].
  6. `cross_chain_key` is the `sidechain_pub_key` of a valid registration (MAP-3, under the configuration of the period being built) whose `stake_ownership.pub_key` has BLAKE2b-224 `pool_id`, and whose output was created by a transaction before the declaration's and not spent by a transaction before it (TRM-5) [`not-registered`]. A registration spent by the declaration's own transaction passes, and one created by it does not. Every registration that passes binds the declaration. A declaration whose registrations are all spent at or before `T_p` still takes part in the selection of TRM-8 for period `p`, and when it is selected the pool has the default terms.

  An output there that fails a check is ignored: it changes no pool's terms, the terms of TRM-8 stand, and the period is built as if the output were absent. A declaration signed for period `q` whose transaction lands in `q + 1`, because it waited past `T_q`, fails check 4, and the pool signs it again with `period = q + 1`. A transaction BLD-17 builds cannot land late: its validity interval ends at or before `T_q`, so it expires instead.
- **TRM-7 (a stolen key).** Whoever holds a pool's cross-chain key can declare any terms TRM-1 allows for that pool, in force from the first period that starts three Cardano epochs after they land (TRM-8), and at any sequence, the greatest included. It can also register the key under a cold key of its own: the seat then matches registrations under two cold keys and earns nothing while both stand (MAP-4, OPEN-6). So a stolen key can zero the pool's pay, not only move its split, and lane F's runbook treats it so. It cannot change where the pool leaf is paid (AUT-1 to AUT-4), pay a delegator leaf to anyone (AUT-5, INT-2), or declare for another pool (check 6). An operator who rotates the key spends the registration that binds it. From the first period whose snapshot holds that spend, while TRM-8 selects a declaration bound only by that registration, the pool has the default terms, whatever the declaration's sequence, and no older declaration takes its place. A declaration under the new key takes over only by winning TRM-8's order: against a thief's sequence of `2^32 − 1` it lands in a later period than the thief's, and it applies three Cardano epochs after it lands. `terms.json` resolves such a rotation with the thief's margin of 10000 at sequence `2^32 − 1`: the operator's declaration in the thief's period loses to the thief's earlier position and the pool has the default terms, and the operator's declaration in the next period takes over three Cardano epochs after it lands.
- **TRM-8 (terms in force).** A declaration's epoch is the Cardano epoch of the block that holds it, DLG-1 applied to its time `t` (TRM-4). The terms of `P` for `p` are those of the declaration with the greatest landing period (TRM-4), then the greatest `sequence`, then the earliest chain position (TRM-5), among the valid declarations for `P` whose epoch `e` has `e + 3 ≤ epoch(first_block(p))` (DLG-1). If there is none, or if every registration that binds that declaration (TRM-6 check 6) is spent by a transaction in a Cardano block at or before `T_p`, they are the default of TRM-2. A spend can therefore only lower a pool's fee to the floor, which needs no notice; it never restores an older declaration. A declaration posted again changes nothing (TRM-10).

  The notice follows Cardano's stake lag. A delegator that moves its stake in epoch `e` moves it in the distribution of epoch `e + 2` (DLG-2). Terms declared in epoch `e` that applied to blocks of `e + 1` or `e + 2` would bind stake that had no way out. Counting periods instead, from two after landing, does exactly that: with a period of one epoch, a margin of 10000 that lands a second before `T_p`, when `T_p` falls just after an epoch boundary, would govern `p + 2`, and 71 998 of that period's 72 000 blocks fall in `e + 1`, where a delegator that left at once is still in the pool; with periods of one day, as on preprod, nobody could leave in time. Three epochs is the two of the lag and one whole epoch, `e + 1`, to see the declaration and move: a delegator that moves by the end of `e + 1` has no stake in the pool in any epoch from `e + 3`, and every block of a period whose first block is in `e + 3` or later is in such an epoch. Each period still has one set of terms, chosen by the epoch of its first block, and they depend only on data inside its own Cardano snapshot (TRM-9). `terms.json` resolves that alignment both ways: the old terms at `p + 2` and the new ones from `p + 4`. On mainnet a period lasts one epoch, so terms apply three or four periods after they land; on preprod with `period_eras` 1 it is about fifteen.

  The spends are read after the selection. A cold key can hold registrations of two cross-chain keys at once. If the selection passed over a declaration whose registrations are spent, an operator could declare a margin of 10000 under one key, replace it with a lower margin under the other, and later spend the second key's registration a second before `T_p`, registering that key again in the same transaction to keep the seat: the margin of 10000 would govern `p` with no notice, and a delegator that moved its stake at once would stay under it for two to three mainnet periods. Read after the selection, that spend gives the default, the least fee TRM-1 allows (TRM-2). `terms.json` resolves that chain with the spend a second before `T_p` and a second after it.
- **TRM-9 (data).** The terms for period `p` depend only on declarations in Cardano epochs at most `epoch(first_block(p)) − 3`, all at least two epochs before `T_p`, and on the spends at or before `T_p` of the registrations that bind the one TRM-8 selects, all inside the Cardano snapshot of `p` (MAP-5) and stable under it. An implementation reads them and the spends of check 6 from its own Cardano source (REC-1), and each `T_q` from its own node or its own statement file for `q` (`snapshot_time_ms`, STM-11).
- **TRM-10 (replay).** Anyone can copy the datum of a signed declaration into a new output at the terms address, and the copy carries a valid signature. The signed terms message (ENC-17) binds the genesis hash, the pool id, the mode, the value, the period and the sequence, so a copy declares exactly what the pool signed, for that chain and that pool only. No copy changes the terms in force:
  1. A copy that lands in a later period than the one it names fails check 4 of TRM-6 [`period`] and is ignored. That covers every copy of a declaration from an earlier period.
  2. A copy that lands in the period it names has its original's period and sequence. A copy made from the chain lands after its original, so under TRM-8 it loses to its original and to every declaration its original loses to. A copy made from a transaction that has not landed yet can land first, and then it holds exactly the terms its original would.

  So the terms in force depend only on what the pool signed, where each signed declaration first landed valid and the spends TRM-8 reads; later copies change nothing. A pool that signs two declarations with one sequence for one period gets the one that landed first, and copies of either change nothing. An output that fails any check of TRM-6, a missing or wrong signature among them, is ignored. Checks 4 and 6 are the only ones that can refuse an original and pass its copy: an original that landed before the period it names, or before the registration it needs, is refused, and a copy that lands inside that period counts. A signature therefore stays usable for its whole period, and a pool that changes its mind signs the replacement with a greater sequence. The `resolve` entries of `terms.json` hold each case.

### 7.5 Delegator shares

A block's reward after the pool's fee belongs to the stake that backed the pool in the Cardano epoch the block falls in, in proportion to each credential's active stake in that epoch's snapshot: the snapshot Cardano pays that epoch's ADA rewards from.

- **DLG-1 (a block's epoch).** The Cardano epoch of Materios block `b` with Aura slot `s` is `epoch(b) = cardano_first_epoch + floor((s × SLOT_MS − cardano_first_epoch_ms) / cardano_epoch_ms)`. This is partner-chains' `timestamp_to_mainchain_epoch` (`toolkit/primitives/domain/src/mainchain_epoch.rs:67-89`) applied to the block's slot time, the time MAP-5 uses. A slot time before `cardano_first_epoch_ms`, or an epoch past `2^32 − 1`, refuses the period with `epoch-range`.
- **DLG-2 (active stake).** `S(P, e)` maps each stake credential delegated to pool `P` in the stake distribution of Cardano epoch `e` to its stake in lovelace. That is the distribution taken at the end of epoch `e − 2`, which the ledger uses for epoch `e`'s leader schedule and for the ADA rewards of epoch `e`'s blocks. In cardano-db-sync it is the rows of `epoch_stake` with `epoch_no = e` and the `pool_id` of `P`, each credential read from its `stake_address.hash_raw` (ENC-15); the follower's per-pool query sums the same rows (`partnerchain/vendor/db-sync-follower/src/db_model.rs:443-452`). In yaci-store it is the rows of `epoch_stake` with `active_epoch = e`; that table's `epoch` column is `e − 2` (`partnerchain/vendor/yaci-follower/src/db_model.rs:324-347`). The pool's owners and its pledge are credentials like any other. A credential with zero stake has no weight. `T(P, e)` is the sum of `S(P, e)`.
- **DLG-3 (sources).** The builder and every recomputer read `S(P, e)` from a Cardano source they operate (REC-1). A recomputer's stake source MUST NOT be the builder's: not the same database and not the same provider. It SHOULD also be other software, so that one side runs cardano-db-sync and the other yaci-store, whose stake tables come from separate implementations of the ledger rules. A recomputer MUST, and a builder SHOULD, check for each `P` and `e` it uses that `T(P, e)` equals the stake of `P` in the Mithril-certified Cardano stake distribution labelled `e − 2`, verified against the network's Mithril genesis verification key, where a pool the distribution does not list has 0. A mismatch refuses the period with `stake-mismatch`, and so does a source that lists one credential twice for one pool and epoch. A builder that does not check says so in its report. A source that cannot give `S(P, e)` refuses with `stake-unavailable`. The label offset is the one the follower locks (`partnerchain/vendor/yaci-follower/src/mithril_stake.rs:11-39` and its test `epoch_alignment_offset_is_two`), which records the per-pool totals of db-sync and Mithril as equal on two preprod epoch pairs; the live comparison `mithril_stake_distribution_matches_db_sync_golden_active_epoch_297` (`partnerchain/vendor/yaci-follower/src/candidates/tests.rs:159-184`) needs a Mithril aggregator and is ignored in CI.

  Mithril certifies each pool's total and not how it divides. Two sources that agree byte for byte on the leaves and the carry (REC-4) check the division; Mithril checks that neither source left stake out or added stake that was not there (OPEN-24).
- **DLG-4 (blocks by epoch).** `n(P, e)` is the number of the period's blocks counted for `P` under MAP-7 whose epoch (DLG-1) is `e`. Summed over `e` it is `blocks(P)`.
- **DLG-5 (shares).** Let `A = amount(P)` (AMT-2), `F` the fee of `P`'s terms in force on `A` (TRM-1, TRM-8), and `D = A − F`. The share of `P`'s amount that belongs to credential `c` is

  ```
  share(P, c) = floor( D × Σ_e [ n(P, e) × S(P, e)(c) / T(P, e) ] / blocks(P) )
  ```

  summed over the epochs with `T(P, e) > 0`, computed exactly in rational arithmetic and floored once. That is the exact sum, over `P`'s blocks, of each block's part of `D`, which is `D / blocks(P)`, divided by stake in the block's epoch, floored once for each pool and credential. Splitting block by block and flooring each block gives another result and does not conform. One exact method, the one `delegators.json` shows: with `L` the product of the nonzero `T(P, e)`, `share(P, c) = floor(D × Σ_e n(P, e) × S(P, e)(c) × (L / T(P, e)) / (blocks(P) × L))`. Every exact method floors the same rational. `delegated(P)` is the sum of `share(P, c)` over every credential.
- **DLG-6 (an epoch with no stake).** A block in an epoch where `T(P, e) = 0` adds no weight, so its part of `D` stays in the pool leaf. No credential backed that block: paying its part to another epoch's delegators would pay stake that did not back it, and holding it back would take it from the operator who authored the block. The rule never takes anything from a credential that had stake behind a block, so an operator gains nothing by arranging it. A seat can author blocks while its pool has no active stake, because Ariadne selects seats from the data of an earlier Cardano epoch (`data_epoch` in partner-chains' `toolkit/primitives/authority-selection-inherents/src/ariadne_inherent_data_provider.rs:74`): a pool whose delegators all left, or a new pool. A pool with no active stake in any epoch of its blocks keeps all of `A`.
- **DLG-7 (rounding).** Flooring leaves less than one base unit for each credential with weight. That remainder stays in the pool leaf with the fee and the part of DLG-6, so the pool leaf and its delegators' shares add up to `amount(P)` exactly, and AMT-2 and AMT-5 hold unchanged.
- **DLG-8 (owed).** A credential's fresh amount is `fresh(c) = Σ_P share(P, c)` over every pool with a leaf. A credential can have shares from several pools in one period, one for each epoch it moved its delegation. Its owed amount is `owed(c) = carry_in(c) + fresh(c)`, with the carry in of DLG-10.
- **DLG-9 (delegator leaves).** A credential is a candidate when `owed(c) ≥ min_share`, and, before a registry exists, it has a payout address (INT-3). Take the candidates in order of `owed` descending, then credential ascending. The first `slots = MAX_LEAVES −` (the number of pool leaves) of them hold a slot, and no other credential does. Let `budget = period_cap − Σ_P amount(P) + Σ fresh(c)` over every credential that holds no slot, candidate or not. Then, for each credential that holds a slot, in that order, let `r = min(carry_in(c), budget)`. If `fresh(c) + r ≥ min_share`, the credential has a delegator leaf of amount `fresh(c) + r`, and `budget` falls by `r`. Otherwise it has no leaf, and `budget` grows by `fresh(c)`. A credential that holds no slot has no leaf.

  The leaves cannot outgrow `MAX_LEAVES`, because pool leaves come first and only a credential that holds a slot has a delegator leaf. `total` cannot pass `period_cap`: it is `Σ_P amount(P)`, less the fresh amounts of the credentials without a leaf, plus the `r` released, and each `r` is at most what is left of the room under `period_cap` and of the fresh amounts of the credentials without a leaf counted so far. Choosing the slots before any release means that a fresh amount this period does not pay funds the release of a carry instead: the largest debts are paid first, and a carry too large for one period's budget is paid over several (DLG-12).
- **DLG-10 (carry).** A credential carries `carry_out(c) = owed(c) −` its delegator leaf's amount, or `owed(c)` when it has none. The carry list of period `p` is every credential with `carry_out(c) > 0`, in credential order, with that amount. The carry in of period `p` is the carry list of the statement for `p − 1`, taken from the implementer's own statement file for `p − 1` (BLD-13) whatever registry id that file has, so the interim's last period carries into a registry's first. For `p = carry_start` the carry in is empty. A carried amount above `MAX_AMOUNT` has no encoding and refuses the period with `no-encoding`. Nothing carried expires (OPEN-23).

  The carry is not in the root digest, and nothing on chain reads it. It is in the statement file, which a recomputer compares byte for byte with its own (REC-4), and its digest is in the 8746 anchor (ANC-1), which a recomputer compares with its own before it signs (REC-5). A carry that two implementations compute differently stops the signing of the period in which it first differs.
- **DLG-11 (conservation).** The delegator leaves and the carry list add up to the delegated amounts and the carry in: `Σ delegator leaves + Σ carry_out = Σ_P delegated(P) + Σ carry_in`. A reader checks it from the statement file alone (STM-13).
- **DLG-12 (what the carry does over time).** Over any run of periods from `carry_start`, a credential's delegator leaves and its last carry out add up to its fresh amounts, so no credential is paid more than it earned, and all periods together pay their delegators at most the sum of their pools' `delegated(P)`. In one period the total carry changes by `u − room`, where `room = period_cap − Σ_P amount(P)` and `u` is the budget DLG-9 leaves after the last slot. If `u ≥ min_share`, every credential that holds a slot was paid all it was owed, and the carry is only what the credentials without a slot are owed; otherwise `u < min_share`. So:
  1. With room under the cap, a period in which a credential that holds a slot keeps a carry lowers the total carry by more than `room − min_share`, so with room above `min_share` the backlog drains. The mainnet cap leaves at least 72 000 cMATRA of room a period (section 2.3).
  2. With no room, as under `period_cap = rate × period_blocks` with every block paid, the total carry never falls: each release is paid from fresh amounts the period does not pay, and in a period in which a credential that holds a slot keeps a carry the total grows by less than `min_share`. A credential that earns alone, less than `min_share` a period, is never paid, because its release has nothing to come from.
  3. When candidates outnumber slots in every period, each period pays at most `slots` delegator leaves and the total carry moves as items 1 and 2 say. Who waits depends on who is owed most: a credential still earning climbs the order by its fresh amount in each period it holds no slot, and a credential that has stopped earning does not climb, so it waits for as long as `slots` others are owed more, which can be for good. What it is owed stays owed (OPEN-23); OPEN-22 is the way out.

  The `periods` entries of `delegators.json` run several periods for each case.

`delegators.json` holds the epoch of a block, the split of one pool's amount, the selection of delegator leaves and the carry, runs of several periods, and the payout declarations of section 18.

## 8. Claim authorization

A pool leaf is paid to a beneficiary address chosen by the holder of the pool's cold key and by no one else (AUT-1 to AUT-4). A delegator leaf is paid to a beneficiary address chosen by whoever can withdraw from its stake credential (AUT-5).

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
- **AUT-5 (delegator leaf).** A delegator leaf is paid to a beneficiary chosen by whoever can withdraw from its stake credential, and by no one else. A claim of a delegator leaf is authorized if the transaction's withdrawals name the leaf's credential, with any amount, zero included. The ledger then has checked the credential's witness: the stake key's signature over the transaction body for a key hash, and the script for a script hash. That witness covers the whole body, so it also fixes the beneficiary, and a delegator claim needs no signed message. The ledger accepts the withdrawal only when the amount is the reward account's whole balance and the account is registered, and since protocol version 10 refuses a withdrawal from a key-hash account that is not delegated to a DRep (`ConwayWdrlNotDelegatedToDRep`). A credential that has deregistered since its stake was counted, or a key hash with no DRep, registers or delegates its vote (to the always-abstain DRep, for example) in a transaction before the claim. A credential whose script anyone can satisfy lets anyone claim its leaf, as it lets anyone withdraw its ADA rewards.

## 9. Cardano state and transitions

There are three scripts: the registry (one UTxO, identified by the registry NFT), the treasury (any number of UTxOs at one script address) and the pot (one UTxO per period). Every datum named below is an inline datum. Constructor fields are listed in order with their index; the types are those of ENC-14.

### 9.0 Inputs, value and time

"Script input" means a transaction input whose payment credential is a script. That includes an address held by a native script, such as a multisig wallet: a Plutus validator sees only that the credential is a script. Reference inputs and collateral are not inputs in this sense.

- **INP-1.** Every input that pays the fee of a post, claim, expire, cancel or rotation, and every other input that is not the registry, the treasury or the pot as the transition allows, MUST be held by a verification key. A transaction that takes its fee from a native-script address is refused by POST-11, ROT-2 or POT-1. Funding (FND-1) runs no script and may come from any address.

Lovelace may be added to the registry in any registry transition and to a pot in a claim. It is never removed, and no other quantity may differ from what the rules state (REG-2, CLM-9). `value.json` holds accepted and refused values for both, for the treasury inputs and outputs of a post (POST-10, POST-13), and for the output that returns a pot to the treasury (EXP-3, CAN-4).

- **OUT-1 (outputs that are spent later).** Every output a transition pays to one of the three scripts carries a datum the scripts fix or no datum at all, and no reference script. The registry's continuation carries an inline `RegistryDatum` fixed by REG-2 and REG-3, a new pot an inline `PotDatum` fixed by POST-8, and a pot's continuation an inline datum fixed by CLM-9. An output paid to the treasury carries no datum (POST-10, EXP-3, CAN-4). Under Plutus V3 a script output with no datum can be spent (CIP-69), but one whose datum hash has no known preimage can never be: a treasury output with a datum hash would freeze everything in it. An output paid to a key (a claim's beneficiary, CLM-10) is the payee's to spend.

Time bounds are the transaction's validity interval in POSIX milliseconds.

- **TIM-1.** `lo` is the finite value of the interval's lower bound and `hi` the finite value of its upper bound. A transition that names a bound requires that bound to be finite and refuses the transaction otherwise. The validator does not read whether the ledger marks a bound inclusive or exclusive.
- **TIM-2.** "Not before `T`" is `lo ≥ T`: inclusive, the lower bound may equal `T`. "Before `T`" is `hi < T`: strict, the upper bound may not equal `T`. Every time rule is one of these two, or the width test `hi − lo ≤ MAX_POST_VALIDITY_MS`, which is inclusive:

  | Rule | Transition | Comparison |
  |---|---|---|
  | POST-7, ROT-3 | post, propose | `hi − lo ≤ MAX_POST_VALIDITY_MS` |
  | POST-12 | post | `lo ≥ chain_start_ms + ((next_period + 1) × period_eras × 14400 + hold_blocks) × slot_ms` |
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
| 0 | `version` | `Int` = 3 | never |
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
| 21 | `chain_start_ms` | `Int` | never |
| 22 | `slot_ms` | `Int` | never |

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
  | `version` is 3 | `bad-version` |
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
  | `chain_start_ms` and `slot_ms` are in the ranges of section 2.2 | `bad-clock` |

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
- **POST-10 (conservation).** Let `IN` be the sum of the values of all inputs whose payment credential is the treasury script, and `OUT` the sum of the values of all outputs whose address equals `treasury` exactly (payment and stake credential). Every treasury input holds lovelace and the cMATRA asset and nothing else (`treasury-input-asset` in `value.json`), and so does every treasury output (`treasury-output-asset`). cMATRA in `OUT` equals cMATRA in `IN` minus `total` (`treasury-cmatra`); lovelace in `OUT` is at least lovelace in `IN` minus the smaller of the pot's lovelace and `MAX_POT_LOVELACE` (`treasury-lovelace`). Treasury outputs carry no datum (`treasury-datum`) and no reference script (`treasury-reference-script`), as OUT-1 requires.

  Why no other asset: comparing values costs a validator time that grows with the square of the number of assets in them. With "every other asset at least its quantity", about 75 assets minted by anyone into one treasury output (390 bytes, under `maxValueSize`) put every later post over the memory limit, for good; the red team measured 16 039 257 memory units for 74 such assets and a refusal at 76 (`skeptics/s3/measure_s3_fine.log` of its run). A UTxO that anyone sends to the treasury address with another asset is never spent by a post. That is harmless: it holds only what its sender gave, and the treasury's own funds stay in clean outputs. A post builder (BLD-7) and the deployment verifier never select such a UTxO, and funding (BLD-10) never makes one.
- **POST-11.** The only script inputs are the registry input and treasury inputs (INP-1).
- **POST-12 (the chain's clock).** `lo` is finite and at least `chain_start_ms + hold_block(next_period) × slot_ms`, which is `chain_start_ms + ((next_period + 1) × period_eras × 14400 + hold_blocks) × slot_ms` (TIM-2; `too-early` in `time.json`). A Materios block has a later slot than its parent, and block 1's slot starts exactly `slot_ms` after `chain_start_ms` (section 2.2, DEP-4), so block `n` cannot exist before `chain_start_ms + n × slot_ms`. A statement for period `p` needs block `hold_block(p)` finalized (PER-4), so an honest post is never refused. A quorum that signs future periods cannot post them before the slot clock says they could have ended, and so can never move more than the trust paragraph of section 1 states. The registry cannot read Materios, so it takes `chain_start_ms` on trust; DEP-4 is what makes it right. Without this rule a quorum could post periods `p, p + 1, …, p + k` in one validity window, each moving `period_cap`, and the guardian would have to cancel each before its open time, with every cancelled period lost (OPEN-4). The root digest does not carry `chain_start_ms` or `slot_ms`: they are fields of the registry datum, which the digest binds through the registry NFT (REG-5) and which never change (REG-3).
- **POST-13.** A post spends at most `MAX_TREASURY_INPUTS` treasury inputs (`too-many-treasury-inputs`) and pays at most one output to `treasury` (`too-many-treasury-outputs`). The second bound keeps posts from splitting the treasury into pieces too small for the first. The red team measured a post of five leaves with one treasury input at 583 685 memory units and 387 851 209 steps (3.5% and 3.9% of the mainnet limits). With values of lovelace and cMATRA only, each further treasury input adds a constant cost. The second red team measured the worst case this rule allows (eight inputs, a pot of 1024 leaves, 16 guardians and 16 signatures), the registry once and the treasury eight times, at 3 056 514 memory units and 1 896 508 888 steps (18.5% and 19.0% of the mainnet limits). Inputs and outputs that are none of these still add to the cost of every script that reads the transaction (DEP-11).

Inputs are recognized by payment credential because anyone can send funds to the treasury script under a different stake credential, and those funds still belong to the treasury. Outputs are matched on the whole address so that a transaction cannot move treasury funds to an address that delegates their stake elsewhere. The pot of a period is output 1 of the transaction that posted it. A watcher identifies it that way and never by its address alone, since anyone can pay to the pot script (DEP-12).

The ledger sets the least lovelace a pot may hold; the registry does not check it. A pot of 1024 leaves needs about 3.0 ada with 3 guardians and about 4.8 ada with 16, at 4310 lovelace per byte, by this lane's estimate. When the ledger's minimum is above `MAX_POT_LOVELACE` the poster pays the difference, so a rise in the price per byte cannot stop posts.

### 9.3 Treasury

- **TRS-1.** A treasury UTxO may be spent only in a transaction that also spends the UTxO holding the registry NFT. The treasury validator checks nothing else; POST-10, POST-13 and ROT-2 do the rest. The treasury datum and redeemer are any Plutus Data and are ignored, and a UTxO with no datum is spendable.
- **FND-1 (fund).** Funding is a plain payment of cMATRA and ada to the `treasury` address, with no datum, no reference script and no other asset (OUT-1, POST-10). It runs no script, so the offline multisig station, which signs only plain payments, can do it. A payment with a datum hash freezes what it pays; one with another asset is never spent by a post.
- **FND-2.** There is no withdrawal other than POST-10. No key can take funds out of the treasury.
- **FND-3 (tranches).** The treasury never holds more than `tranche_periods × period_cap` cMATRA (section 2.2; on mainnet 18 periods, 7 776 000 cMATRA). What it holds is the cMATRA of every UTxO whose payment credential is the treasury script, under any stake credential and whatever else the UTxO holds, plus the `remaining` of every real pot (DEP-12) that has not been expired or cancelled, because that returns to the treasury. The count errs high on purpose: it never undercounts what a frozen treasury would hold. The treasury is topped up from the funding multisig by plain payment (FND-1), and a top-up is made only when the count plus the top-up stays within the bound. The deployment verifier checks the count before each top-up (DEP-10). A frozen or stolen treasury then loses at most one tranche (section 1). The bound does not stop a freeze; DEP-4 and the quorum's honesty do.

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
| 3 | `ClaimDelegator` | `[index: Int, credential: Credential, amount: Int, proof: List<Bytes(32)>, beneficiary: Address]` |

`Authorization` = constructor 0 `[]` (required signer, AUT-2) or constructor 1 `[cold_vkey: Bytes(32), signature: Bytes(64)]` (signed message, AUT-3).

Constructors 0 to 2 keep their revision 3 bytes. Constructor 3 is new in revision 4, so the pot validator, its script hash and the pot address change, and the registry datum's `pot` address carries the new hash (DEP-2). A pot created under the revision 3 validator stays under it and cannot pay a delegator leaf; a deployment verifier checks DEP-2 against a blueprint whose pot has `ClaimDelegator`, so a registry that names a revision 3 pot fails it.

- **POT-1.** In every pot transition the pot input is the only script input of the transaction (INP-1). Two pots, or a pot and the registry or treasury, can never be spent together, so one output can never satisfy two validators.
- **POT-2.** No pot transition mints or burns any token.

### 9.5 Claim

- **CLM-1.** POT-1 and POT-2 hold.
- **CLM-2.** `lo` and `hi` are finite, `lo ≥ open_time` and `hi < expiry` (TIM-2).
- **CLM-3.** The validator builds the leaf (section 4.1) with kind `0x01` and the redeemer's `index`, `pool_id`, `blocks` and `amount`. A `Claim` has no way to build a leaf of another kind.
- **CLM-4.** `0 ≤ index < leaf_count` and `len(proof) == depth(leaf_count)`.
- **CLM-5.** The proof folds to `root` (ENC-7).
- **CLM-6.** Bit `index` of `claimed` is 0.
- **CLM-7.** `0 < amount ≤ remaining`.
- **CLM-8.** The claim is authorized by AUT-2 or AUT-3 for `pool_id`, with the claim message built from this pot's script hash, the datum's registry NFT and `period`, the redeemer's `index`, and the encoding of `beneficiary`. `beneficiary` has a key payment credential and no pointer.
- **CLM-9.** Output 0 is the pot's continuation: the same address as the pot input, no reference script, and an inline datum equal to the input datum except `remaining − amount` and bit `index` of `claimed` set. Its value holds lovelace and cMATRA and no other asset: cMATRA is the input's quantity less exactly `amount`, and lovelace is at least the input's (`other-asset`, `cmatra-mismatch`, `lovelace-removed` in `value.json`). "No other asset" is the strict reading: the continuing output holds nothing but lovelace and cMATRA, whatever the input held. A real pot never holds anything else (POST-8).
- **CLM-10.** Output 1 is at `beneficiary` exactly (payment and stake credential) and holds at least `amount` of the cMATRA asset.

A `ClaimDelegator` pays a delegator leaf:

- **DCL-1.** CLM-1, CLM-2, CLM-4, CLM-5, CLM-6, CLM-7 and CLM-9 hold, with the redeemer's `index`, `amount` and `proof`.
- **DCL-2.** The validator builds the leaf (section 4.1) with kind `0x02`, the redeemer's `index` and `amount`, and the credential of ENC-15: tag `0x01` for constructor 0 of `Credential` and tag `0x02` for constructor 1, then the 28-byte hash. A credential whose hash is not 28 bytes builds no leaf and is refused. A `ClaimDelegator` has no way to build a leaf of another kind, so it cannot pay a pool leaf, and a `Claim` cannot pay a delegator leaf.
- **DCL-3.** The claim is authorized by AUT-5: `credential` is a key of the transaction's withdrawals (`no-withdrawal` in `claim.json`).
- **DCL-4.** Output 1 is at `beneficiary` exactly and holds at least `amount` of the cMATRA asset. `beneficiary` is any address the Plutus `Address` type holds, with a key or a script payment credential; the credential's witness fixed it (AUT-5), so a mistaken address costs only the claimer. A builder pays to a key address or to a script that can spend an output with no datum.

The pot remains after its last claim with `remaining = 0` and returns its ada to the treasury at expiry. A pot whose lovelace falls below a raised ledger minimum can be topped up by any claimer, and if nobody does, it still expires to the treasury, because EXP-3 asks for at least the pot's value.

### 9.6 Expire and cancel

- **EXP-1.** POT-1 and POT-2 hold.
- **EXP-2.** `lo` is finite and `lo ≥ expiry` (TIM-2).
- **EXP-3.** The pot input holds lovelace and the cMATRA asset and nothing else (`pot-asset` in `value.json`). Output 0 is at the datum's `treasury` address exactly, carries no datum (`return-datum`) and no reference script (`return-reference-script`), holds lovelace and the cMATRA asset and nothing else (`return-asset`), and holds at least the pot input's cMATRA (`return-cmatra`) and lovelace (`return-lovelace`). A real pot never holds another asset (POST-8, CLM-9); an output that someone else sent to the pot address with one cannot be expired or cancelled, which costs only its sender. Without the datum rule anyone could expire a pot into a treasury output with a datum hash that has no preimage and freeze its remainder.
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

Nothing on chain can check that the registry datum names the real treasury and pot, or that the parameters are the ones that were announced. A deployment verifier does, off chain, from the compiled blueprint (`cardano/reward-claim/plutus.json`), the chain, and a Materios node its operator runs. The contracts are sound only together with these checks: each states a property the on-chain code takes for granted. The second red team of lane C listed twelve such properties. The table maps each to the rule that checks it, and lane D builds exactly these rules.

| Check | What the contracts rely on | Rule |
|---|---|---|
| 1 | the registry script, its NFT and its seed | DEP-1 |
| 2 | the treasury's payment credential | DEP-2 |
| 3 | the pot's payment credential | DEP-2 |
| 4 | the stake credentials of the treasury and the pot | DEP-2 |
| 5 | three distinct credentials, and a cMATRA asset that is not the registry NFT | DEP-7 |
| 6 | the published values | DEP-4 |
| 7 | the delays | DEP-8 |
| 8 | the first period | DEP-9 |
| 9 | the clock | DEP-4 |
| 10 | funding | DEP-6, DEP-10, FND-3 |
| 11 | the post builder | DEP-11 |
| 12 | how a real pot is found | DEP-12 |
| 13 | the parameters of revision 4, which no script reads and every signer applies | DEP-13 |

Where `deployment.json` names a refusal, the code is in brackets. Every other difference the verifier reports by field, with both values (DEP-6).

- **DEP-1.** The registry script is the blueprint's registry with `seed` applied, `seed` was spent by the transaction that minted the NFT, the NFT's policy id is that script's hash, its asset name is `REGISTRY_NAME`, and exactly one unit exists.
- **DEP-2.** The payment credential of the datum's `treasury` address is `Script(hash(treasury(registry_policy)))`: the hash of the blueprint's treasury script with the registry policy id applied. The payment credential of the datum's `pot` address is `Script(hash(pot))`, the hash of the blueprint's pot script. The stake credential of each address is the one the deployment published, either none or an inline credential. It is not a pointer, and it is not the treasury, pot or registry script: none of the three validators has a withdrawal purpose, so rewards earned under any of them could never be withdrawn.
- **DEP-3.** The registry UTxO is at the registry script, under the stake credential the deployment published, and its datum decodes as section 9.1 with `version` 3.
- **DEP-4 (published values and the clock).** `genesis_hash` is the Materios chain's, read from the verifier's own node. `cmatra_policy` and `cmatra_name` are the real cMATRA asset, and its published decimals `d` are at most 13 (section 2.3). `rate`, `period_cap`, `period_eras`, `hold_blocks`, the signers and their threshold, and the guardians and their threshold equal the published values, and `5 × period_cap = 6 × rate × period_blocks` [`wrong-cap`], which leaves the room of DLG-12. `slot_ms` equals `SLOT_MS` [`wrong-slot-ms`]. `chain_start_ms` equals `(slot(1) − 1) × slot_ms` exactly, where `slot(1)` is the Aura slot of Materios block 1 read from the verifier's own node [`wrong-chain-start`].

  The clock must be exact because POST-12 is the only rule that ties a post to the chain, and it reads the chain's age from `chain_start_ms`. A later value delays every honest post by the difference. An earlier value tells the registry the chain is older than it is, and a colluding quorum can then post, in one validity window, every period the false clock says has ended, each up to `period_cap` and the rest as empty periods that spend nothing (AMT-6). With `chain_start_ms` 0 that is thousands of periods: in `deployment.json` one window posts 4086 periods where the exact clock posts one, and the second red team had the compiled registry accept 4159 chained posts on a registry minted with `chain_start_ms` 0. Even if the guardian cancels every pot, `next_period` is left at 4093, whose hold block the real chain reaches about 56 years after block 1. No honest statement can be posted before then (PER-4, STM-2), and because only PostRoot spends the treasury, the treasury is frozen for that long. The mint accepts any `chain_start_ms` in range (REG-1), so this check is the only defence.
- **DEP-5.** The registry holds the lovelace REG-2 recommends, and a pot datum of `MAX_LEAVES` leaves with the deployment's guardians fits the transaction size limit together with a post's signatures.
- **DEP-6.** Until DEP-1 to DEP-5, DEP-7 to DEP-9 and DEP-13 pass, nothing is paid to the treasury address (FND-1, DEP-10), no signer signs a statement for the registry (REC-9), and no statement builder is configured with its policy id. A verifier that finds a difference reports the field and both values.
- **DEP-7 (distinct credentials).** The registry script hash, the treasury's payment credential and the pot's payment credential are pairwise distinct, and the cMATRA asset is not the registry NFT. POST-10 counts treasury inputs and outputs by credential, POST-8 and POST-9 find the pot by its credential, and REG-5 finds the registry by its NFT, so a shared credential would let one output play two roles, and a cMATRA asset equal to the NFT would count the registry's own token as treasury funds.
- **DEP-8 (delays).** `claim_delay_ms ≥ min_claim_delay_ms` [`claim-delay-short`], so that the guardians have time to compare the anchor and cancel (ANC-3). `0 < claim_window_ms ≤ max_claim_window_ms` [`claim-window`], so that a pot can be claimed at all and its remainder returns to the treasury in bounded time. `rotation_delay_ms ≥ min_rotation_delay_ms` [`rotation-delay-short`], so that the guardians have time to veto (ROT-5). The mint accepts any delay that is not negative (REG-1). On mainnet the bounds are 24 hours, 365 days and 72 hours (section 2.3), and the defaults of OPEN-3 meet them.
- **DEP-9 (the first period).** `next_period` equals the deployment's `first_period`, and `first_period` is the period right after the last period paid from the interim float, as the float's payer publishes it, so that the interim's last statement file carries into the registry's first statement (DLG-10). Revisions 3 and 3.1 asked only that it be after; a gap would leave the periods between unpaid and break the carry chain. A period at or before it would be paid twice: once from the float against its interim digest and again by the registry against its own (ENC-11). The verifier reports the backlog, the periods from `first_period` to the latest that has ended, and the most it can move, the backlog times `period_cap`. Every period of the backlog can be posted as soon as the registry exists (POST-12), so the deployment accepts the backlog before DEP-6 lets funding start.
- **DEP-10 (funding).** Every output of a top-up is at the registry's `treasury` address exactly (payment and stake credential), carries no datum and no reference script, and holds lovelace and cMATRA and nothing else (FND-1, BLD-10). A top-up has at most `MAX_TREASURY_INPUTS` outputs [`too-many-top-up-outputs`], each holding at least `period_cap` cMATRA [`top-up-output-small`], so that one clean input covers any post and POST-13's input bound never binds. Before each top-up the verifier counts what the treasury holds under FND-3 and refuses a top-up that would take it past `tranche_periods × period_cap` [`tranche-exceeded`]. Nothing is paid to the treasury before DEP-6 allows it.
- **DEP-11 (the post builder).** A post spends at most `MAX_TREASURY_INPUTS` clean treasury inputs, each holding lovelace and cMATRA only and no datum hash, and pays one change output (POST-10, POST-13, BLD-7). Its `lo` is at or after the period's POST-12 time, and its fee comes from inputs held by a key (INP-1). It adds no other input or output, because each one adds to the cost of every script that reads the transaction: with a pending rotation of 16 signers, eight treasury inputs and 100 extra wallet inputs and outputs, a post reaches 96.9% of the mainnet memory limit (the second red team measured 3 815 294 memory units for the registry and 1 521 315 for each treasury input, against 16 500 000). A builder keeps posts small and evaluates each against the compiled scripts before it submits it (BLD-7).
- **DEP-12 (finding a pot).** A real pot is output 1 of a transaction that spent the registry NFT with `PostRoot` and a `total` above 0. Guardians, watchers, claim builders and the FND-3 count find pots that way and never by the pot address, because anyone can pay to the pot script with any datum (section 9.4).
- **DEP-13 (the parameters of revision 4).** `cardano_first_epoch`, `cardano_first_epoch_ms` and `cardano_epoch_ms` equal the `MC__FIRST_EPOCH_NUMBER`, `MC__FIRST_EPOCH_TIMESTAMP_MILLIS` and `MC__EPOCH_DURATION_MILLIS` the verifier's own Materios node runs with. `network_id` is the network id in the header of the registry's `treasury` address. `carry_start` is the interim's first period, as the float's payer publishes it, and `min_share` is the published value, at least 1. A recomputer configured with another value derives other leaves and refuses to sign (STM-9, STM-10), so the verifier publishes the six values with its report, and builders and recomputers are configured from that report.

## 10. Refusal lists

A refusal is a code from this document and a free-text detail. The code is normative; the detail is not. A refusal happens before any output is written.

### 10.1 Statement builder

- **BLD-1.** The node's genesis hash is not the configured one, or (once a registry exists) not the registry's `genesis_hash`: `genesis-mismatch`.
- **BLD-2.** PER-4 or PER-7 does not hold: `hold-not-reached`, `not-finalized`, `header-hash-mismatch`, `broken-chain`. The blocks handed to the statement are not exactly the period's, once each: `block-out-of-period`, `duplicate-block`, `block-gap`.
- **BLD-3.** MAP-5's stability bound does not hold, or the Cardano source cannot return spent outputs, or a creating transaction cannot be had or is not the transaction its id names, as MAP-10 and MAP-12 require: `cardano-not-stable`, `cardano-no-spent-outputs`, `datum-unavailable`.
- **BLD-4.** A header in the period has no `aura` pre-runtime digest, more than one, or one whose payload is not a SCALE `u64`: `missing-aura-digest`, `duplicate-aura-digest`, `bad-aura-digest`. A seal that is checked and does not verify: `bad-seal` (MAP-9). An empty authority set: `author-not-in-authority-set` (MAP-1).
- **BLD-5.** The statement would need more than `MAX_LEAVES` leaves (`too-many-leaves`), or the statement it built fails any of STM-10 and STM-2 to STM-7, or STM-1 and STM-8 when a signer set was supplied to it (the codes of section 7.2).
- **BLD-6 (with a registry).** The builder reads the registry datum from its own Cardano source: the unspent output holding the registry NFT. It refuses with `parameter-mismatch` when not exactly one unspent output holds the NFT, when that output carries no inline datum or one that is not a version 3 `RegistryDatum` (section 9.1), and when the datum's `genesis_hash`, `period_eras`, `hold_blocks`, `rate` or `period_cap` differ from its configuration. It refuses with `wrong-period` when `period` is not the datum's `next_period`, and with `wrong-prev-digest` when the previous digest BLD-13 derives from its own files is not the datum's `last_digest`. The statement's `prev_digest` is the datum's `last_digest`. Using `parameter-mismatch` for the holder and the datum is lane B1's reading, adopted: either way the builder is not looking at the registry it was configured for.
- **BLD-13 (the builder's own chain).** The builder keeps one statement file per period and derives the next period and the previous digest from them and from `first_period`. For `period < first_period` it refuses with `wrong-period`. For `period == first_period` the previous digest is 32 zero bytes. Otherwise it needs its own file for `period − 1`: with none it refuses with `wrong-period`; if that file is not canonical (STM-12), its evidence fails STM-11, it is not for `period − 1`, it has another `genesis_hash`, registry NFT, `period_eras` or `hold_blocks` than the configuration, or its `digest` is not the root digest of its own fields, it refuses with `wrong-prev-digest`. The previous digest is that file's `digest`. In the interim this is the only source of the next period and the last digest, and the digest uses the zero registry id of ENC-11. With a registry, BLD-6 is applied as well. `sequence.json` holds these cases.

  The carry in (DLG-10) comes from the same files. For `period == carry_start` it is empty and needs no file. For `period > carry_start` it is the carry list of the builder's own file for `period − 1`, and that file is needed even when `period == first_period`: there it is the interim's last file, whose registry id is the zero one. With no such file the builder refuses with `wrong-period`. If the file is not canonical, its evidence fails STM-11, it fails STM-13, it is not for `period − 1`, it has another `genesis_hash`, `period_eras` or `hold_blocks` than the configuration, or its `digest` is not the root digest of its own fields, it refuses with `wrong-prev-digest`. A configuration with `carry_start > first_period` has no carry for the periods between and is refused with `bad-parameters`.
- **BLD-14.** State the period needs is not available: `state-unavailable` (MAP-11). A record file fails RCD-4 or RCD-5: the codes named there.
- **BLD-12.** Any leaf has kind `0x03` (`reserved-kind`) or a kind other than `0x01` and `0x02` (`unknown-kind`).
- **BLD-15 (order).** Where more than one refusal applies, the builder reports the one from the earliest step below. Within a step that ranges over blocks, any failing block may be the one reported; for one block the codes apply in the order listed.

  | Step | What is checked | Codes, in order |
  |---|---|---|
  | 1 | the configuration and the period have encodings | `no-encoding`, `bad-parameters`, `period-range` |
  | 2 | the builder's own chain of statement files (BLD-13) | `wrong-period`, `wrong-prev-digest` |
  | 3 | the node's chain (BLD-1) | `genesis-mismatch` |
  | 4 | the registry, when one exists (BLD-6) | `parameter-mismatch`, `wrong-period`, `wrong-prev-digest` |
  | 5 | the holding delay (PER-4) | `hold-not-reached` |
  | 6 | the hold block and the walk down to the last block (PER-7 steps 2 and 3) | `not-finalized`, `header-hash-mismatch`, `broken-chain` |
  | 7 | the record files, when the period is read from them: every line read under RCD-4, then RCD-5 | `not-canonical`, `bad-record`, `header-hash-mismatch`, `missing-aura-digest`, `duplicate-aura-digest`, `bad-aura-digest`, `author-not-in-authority-set`, `record-hash-mismatch`, `record-chain-broken`, `block-gap`, `broken-chain`, `not-finalized` |
  | 8 | the Cardano snapshot (MAP-5, MAP-10, MAP-12) | `state-unavailable` (the once-per-period read), `cardano-no-spent-outputs`, `cardano-not-stable`, `datum-unavailable` |
  | 9 | the period's blocks (PER-7 step 4 and section 6.1, or the records of step 7) | `state-unavailable`, `not-finalized`, `header-hash-mismatch`, `missing-aura-digest`, `duplicate-aura-digest`, `bad-aura-digest`, `author-not-in-authority-set`, `bad-seal`, `block-out-of-period`, `duplicate-block`, `block-gap`, `broken-chain` |
  | 10 | the epochs of the blocks and the stake behind them (DLG-1 to DLG-3), then the carry (DLG-10) | `epoch-range`, `stake-unavailable`, `stake-mismatch`, then `no-encoding` |
  | 11 | the statement (BLD-5) | `too-many-leaves`, then the codes of section 7.2 in its order |
  | 12 | the output directory | `period-already-built` |

  The terms declarations (TRM-9) and, before a registry exists, the payout declarations (INT-2) are part of the Cardano snapshot of step 8, read with the same codes. Step 10 is new in revision 4, and the steps that were 10 and 11 are now 11 and 12. Step 11 cannot report `too-many-leaves` for delegator leaves, because DLG-9 never makes more than `MAX_LEAVES`.

  Step 7 comes before the Cardano snapshot because the snapshot's configuration is read from the records (RCD-5): a record file that fails RCD-4 is reported as such, and no Cardano read is made with a configuration nobody has checked. Lane B1 at 626cc4f6 reads that configuration before it checks the files; the outcome is still a refusal, but the code it reports for a damaged file can be a Cardano one.

  `period-already-built`: a file for the period exists and, with its signatures removed, is not byte for byte the statement just built. Building a period again and getting the same bytes changes nothing and is not a refusal.

### 10.2 Transaction builders

- **BLD-7 (post).** The signatures fail ENC-13, the treasury inputs it may select (at most `MAX_TREASURY_INPUTS`, each holding lovelace and cMATRA only and no datum hash, DEP-11) hold less than `total` cMATRA, a fee input is not key-held (INP-1), the time is before the period's earliest posting time (POST-12), or the transaction it built does not satisfy POST-1 to POST-13 when evaluated against the compiled scripts. It pays the change to one treasury output with no datum and no reference script. For `total == 0` it builds a post with no pot and no treasury input (POST-9).
- **BLD-8 (claim).** The leaf is not in the statement, the proof does not fold to the pot's root, the leaf's bit is set, the amount is zero, the validity interval does not satisfy CLM-2 as TIM-2 reads it, the beneficiary is not a key-payment Shelley address, or the authorization does not verify for the leaf's `pool_id`. A claim builder never accepts a beneficiary from the statement or from a signer: it comes from the pool operator's own input or signed message.
- **BLD-9 (expire, cancel).** The time condition of EXP-2 or CAN-2 does not hold, the pot holds another asset, or the output would not be the datum's `treasury` address with no datum, no reference script and lovelace and cMATRA only (EXP-3).
- **BLD-10 (fund).** The destination is not the registry's `treasury` address byte for byte, or the transaction carries a datum, a script or a reference script, or the output to the treasury holds an asset other than lovelace and cMATRA, or the deployment has not passed section 9.8, or the top-up fails DEP-10: more than `MAX_TREASURY_INPUTS` outputs, an output below `period_cap`, or a count under FND-3 past `tranche_periods × period_cap` (`too-many-top-up-outputs`, `top-up-output-small`, `tranche-exceeded`).
- **BLD-11 (rotate).** The proposed set fails ENC-12, a rotation is already pending, or the signatures were made over a different `rotation_nonce`.
- **BLD-16 (claim of a delegator leaf).** The leaf is not in the statement, the proof does not fold to the pot's root, the leaf's bit is set, the amount is zero, the validity interval does not satisfy CLM-2 as TIM-2 reads it, or the transaction does not withdraw the whole reward balance of the leaf's credential, read from the builder's own Cardano source. It refuses with `not-registered` when the reward account is not registered and with `no-drep` when a key-hash credential has no DRep delegation (AUT-5), and names the certificate the claimer submits first. The beneficiary comes from the claimer's own input, never from the statement or a signer.
- **BLD-17 (declare terms).** The mode or value is outside TRM-1 [`value-range`], or the key is not the `sidechain_pub_key` of a registration of the pool that is unspent at the builder's Cardano tip [`not-registered`]. The builder sets `period` to the period `q` the declaration is for, and the validity interval from its own node's finalized head `F`, a block number whose Aura slot is `slot(F)`: `lo = T_{q−1} + 1` and `hi = (slot(F) + last_block(q) − F) × SLOT_MS`. Aura slots strictly increase, one block to a slot (the runtime does not allow several blocks per slot), so `slot(last_block(q)) ≥ slot(F) + last_block(q) − F` and `hi ≤ T_q`, however many slots were missed; a bound from `chain_start_ms` instead falls behind the clock once missed slots reach `period_blocks`, which preprod passed with 155 329 missed slots by 2026-12-15. A Cardano block in the interval has a time `t` with `T_{q−1} < t < hi ≤ T_q`, so the declaration lands in `q` (TRM-4). The transaction carries the interval in Cardano slots, which start on whole seconds: `invalid_before` is the slot that starts at POSIX second `ceil(lo / 1000)` and `invalid_hereafter` the slot that starts at POSIX second `floor(hi / 1000)`, so every slot the transaction is valid in starts at or after `lo` and before `hi` (TIM-3). The builder refuses with `no-window` when `F < last_block(q − 1)`, because `T_{q−1}` is not final; when `F > last_block(q)`, because `q` has ended; and when `hi ≤ max(lo, now)`, with `now` the builder's clock, because no transaction can then land in `q`. The operator then declares for a later period. It pays the output to the terms address of ENC-19 for the deployment's `network_id`, with the inline datum and the least lovelace the ledger asks, and reports that the terms count from the first period whose first block is three Cardano epochs after the epoch its transaction lands in (TRM-8). The `window` entries of `terms.json` hold the interval with no missed slot and with preprod's, and each refusal.
- **BLD-18 (declare a payout address).** Before a registry exists, a delegator's tool builds the payout message (ENC-20) for the credential, an address the delegator gives, and a sequence one above the greatest of the credential's valid declarations at its Cardano tip, or 0 with none. It refuses with `no-sequence` when that sequence is `2^32 − 1` or more, because a declaration at `2^32 − 1` fixes the payout address for good (INT-2). It asks the wallet for CIP-30 `signData` over the message with the credential's reward address, and checks the result under INT-2 checks 2 to 5 before it builds anything [the `refused_by` value]. It pays an output to the payout address of ENC-22 for the deployment's `network_id`, with the inline `PayoutDatum` (ENC-21) and the least lovelace the ledger asks, from any wallet: who builds, funds or submits the transaction does not matter, because only the signature in the datum does. The `payout sequence` entries of `delegators.json` hold the sequence and the refusal.

### 10.3 Independent recomputer and signer

A recomputer MUST refuse to sign, and MUST report the difference, when one of these holds. The code in brackets is its refusal; the codes of lane B2 at 3e5e5227 are adopted.

- **REC-1.** Any of BLD-1 to BLD-4 or BLD-14 applies to its own node, its own record files and its own Cardano source [the codes named there]. It MUST NOT take headers, state, records or registrations from the builder or from a node it does not operate. Like RCD-6, the rule is operational: no code can tell which node answered or who wrote a file, so a recomputer takes its node and Cardano endpoints and its record directory from its own configuration only, and the signer runbook (lane F) says that each points at something its operator runs.
- **REC-2.** The statement fails any of STM-12, STM-11, STM-10 and STM-2 to STM-7 [the codes of section 7.2].
- **REC-3.** It cannot derive the statement itself (missing state for a parent block, a pruned node with no record file of its own, a creating transaction it cannot have) [`state-unavailable`, `datum-unavailable`]. It does not sign what it could not recompute.
- **REC-4.** The leaves it derived differ from the statement's in any byte (STM-9) [`leaves-mismatch`], or the statement file it would write, with the signatures removed, differs from the one it was given in any byte [`statement-mismatch`]. Evidence is part of that comparison.
- **REC-5.** The digest it computed differs from the one it is asked to sign [`digest-mismatch`], or from the one anchored under label 8746 for that period, or the carry digest it computed differs from the anchored one (ANC-1) [`anchor-mismatch`].
- **REC-6.** It has already signed a different digest for the same registry and period [`already-signed`]. A signer signs at most one digest per period.
- **REC-7.** The registry's `next_period` or `last_digest` is not what the statement assumes [`wrong-period`, `wrong-prev-digest`].
- **REC-8.** The Aura seal of any block of the period does not verify (MAP-9) [`bad-seal`]. A recomputer that cannot verify sr25519 does not sign [`seal-unverified`].
- **REC-9.** It signs for a registry and does not have the signer set from that registry's datum, read from its own Cardano source [`signer-set-unavailable`], or its own key is not in that set [`not-a-signer`], or STM-1 or STM-8 fails for the signatures already on the statement [the codes of STM-1 and STM-8, without `insufficient-signatures`], or the deployment has not passed section 9.8 [`deployment-unverified`].
- **REC-10.** Its signing key cannot be read, or the file holds no Ed25519 secret key whose public key is the one it signs as [`bad-key-file`].
- **REC-11 (stake and terms).** Its stake source is the builder's, or it has not checked the stake it used against the Mithril-certified distribution (DLG-3) [`stake-unavailable`]; the check fails [`stake-mismatch`]; or it cannot read the terms declarations, the registrations they name or the spends of those registrations, or before a registry exists the payout declarations, from its own Cardano source (TRM-9, INT-2) [`datum-unavailable`]. Like REC-1, whether two sources are independent is operational: the signer runbook names the stake source of each signer and of the builder, and no two are the same database or provider.
- **REC-12 (carry).** Its own file for `period − 1` is missing or damaged as BLD-13 reads it for the carry in [`wrong-period`, `wrong-prev-digest`]. A recomputer keeps its own statement files from `carry_start` on, as the builder does, so that its carry is its own and never the builder's.

The recomputer is written from this document by a different author and model than the builder and shares no code with it.

## 11. Vectors

`tools/reward-vectors/` holds a generator (`generate.ts`, with `generate-crypto.ts`, `generate-cardano.ts` and `generate-delegators.ts`), an independent checker (`check.ts`, with `check-curves.ts`, `check-cardano.ts`, `check-delegators.ts` and `check-encoding.ts`) and the vectors. They need Node 24.2 or later and nothing else. The repository has no `@noble/hashes`, and `node:crypto` has no 32-byte BLAKE2b, so `blake2b.ts` implements RFC 7693 and is tested against the RFC's vector and against `node:crypto`'s 64-byte BLAKE2b; it is the one file the two sides share. The generator does Ed25519, secp256k1 and sr25519 with its own arithmetic, recovering secp256k1 keys in affine coordinates and signing sr25519 on extended Edwards coordinates, and builds and reads Cardano transactions with its own CBOR. The checker screens Ed25519 bytes and calls `node:crypto`, checks secp256k1 by the verification equation in Jacobian coordinates and sr25519 on projective coordinates with its own Keccak, and reads transactions and datums with its own CBOR reader over hex. The generator splits a pool's amount over one common denominator, the product of the epochs' stake totals; the checker adds a reduced fraction for each epoch (DLG-5). `preprod-inputs.json` holds the real preprod headers and transactions the generator reads, with where they came from.

```
node tools/reward-vectors/check.ts
node --test tools/reward-vectors/blake2b.test.ts tools/reward-vectors/check.test.ts
```

Each vector is `{ name, input, expected }`. `expected` is either the recomputed values or `{ "refused": code }`. `check.test.ts` changes every expected value in every file, one at a time, and requires the checker to notice each.

| File | Vectors | Covers | Rules |
|---|---|---|---|
| `leaf.json` | 15 | pool and delegator leaf encodings and hashes; the reserved kind 3 and unknown kinds; credential tags that are neither key nor script; values outside their widths | ENC-1 to ENC-3, ENC-15 |
| `node.json` | 4 | node hash, order sensitivity, `EMPTY` | ENC-4, ENC-5 |
| `tree.json` | 7 | roots and every proof for 0, 1, 2, 3, 5 and 8 pool leaves, and for two pool leaves and three delegator leaves | ENC-6, ENC-7, AMT-4 |
| `bitmap.json` | 9 | claimed bitmap layout | ENC-9 |
| `digest.json` | 10 | root digest preimage and digest under several period parameters | ENC-10, ENC-11, PER-6 |
| `rotation.json` | 7 | rotation digest; invalid signer sets | ENC-12, ROT-3 |
| `amounts.json` | 15 | rate times blocks, cap reached, zero-block pool omitted, sorting, all-zero and mixed-zero statements, `period_eras` 1 | AMT-1 to AMT-6 |
| `period.json` | 39 | period and era bounds, block to period, hold block, for three parameter pairs | PER-1 to PER-4, PER-6 |
| `claim-message.json` | 6 | beneficiary encoding, claim message, pool id, signature check | AUT-1, AUT-3 |
| `statement.json` | 11 | signed statements, their 8746 anchors with the carry digest, and whether they post a pot; five pools and their delegators under four kinds of terms, with a carry in and a carry out; the interim, where a script credential is carried | STM-1 to STM-10, STM-13, ANC-1, AMT-6, AMT-7 |
| `statement-file.json` | 10 | whole statement files of version 3 in canonical form, with delegator leaves, a carry and interim payouts; a statement with an undefined key and a revision 3.1 file, which have none | STM-11, STM-12 |
| `sequence.json` | 19 | the previous digest and the carry in from the builder's own files and from a registry; a registry's first period carrying in the interim's last file | BLD-6, BLD-13, DLG-10 |
| `claim.json` | 10 | accepted claims and the pot state after them; delegator leaves claimed with a withdrawal from their credential | CLM-3 to CLM-7, CLM-9, DCL-1 to DCL-3 |
| `post.json` | 15 | what a registry does with a post: digest, next period, pot or none; each refused post carries a quorum over its own fields, so it is refused only by the rule it names | POST-2 to POST-6, POST-8, POST-9 |
| `value.json` | 40 | lovelace and assets of the registry, the pot and the treasury across a transition; the treasury inputs and outputs of a post, each a post with a pot, with junk assets, datums, reference scripts and too many inputs or outputs; the output that returns a pot | REG-2, CLM-9, POST-10, POST-13, EXP-3, CAN-4, OUT-1 |
| `time.json` | 32 | every time comparison at its boundary; the earliest posting time at and one millisecond before it for `period_eras` 5 and 1; how many periods one validity window can post | TIM-1, TIM-2, POST-12 |
| `deployment.json` | 23 | the clock exact, one slot early, zero, one millisecond late and with another slot length; how many periods one window posts under the exact clock and under `chain_start_ms` 0; the delays at and past their bounds; top-ups to the tranche, past it, with an open pot, with a small output and with too many outputs; the mainnet tranche at the revision 4 cap; the cap against the rate at mainnet's values, at `period_eras` 1, at revision 3.1's cap and one base unit above | DEP-4, DEP-8, DEP-10, FND-3 |
| `plutus-data.json` | 26 | every datum, redeemer and address shape, as data and as CBOR; the registry datum of version 3 with its 23 fields; `ClaimDelegator` and the terms datum | ENC-14, ENC-18, sections 9.1 and 9.4 |
| `registry-mint.json` | 35 | the constraints of the registry mint, with the revision 2 version and the clock fields refused | REG-1, REG-5 |
| `ed25519.json` | 20 | strict Ed25519 verification, step by step | HSH-4 |
| `record.json` | 12 | header hash, set and configuration digests, records, record chains | RCD-1 to RCD-5 |
| `secp256k1.json` | 16 | the sidechain signature of a preprod registration; both recovery ids; a high `s`; every refusal step | HSH-5 |
| `seal.json` | 14 | four preprod headers with their seals and authors, a seal the generator made, a tampered header, every refusal step and every malformed seal log | MAP-9, HSH-6 |
| `registration.json` | 29 | the preprod registration of seat `74379dc2…` and the preprod permissioned candidates, from their transactions' bytes; inline, by hash, unpublished and missing datums; a transaction that is not the one named, one that cannot be had, and one whose datum option is neither kind; every MAP-3 step, and three registrations that fail two or three checks, to pin their order | MAP-3, MAP-6, MAP-10, MAP-12, HSH-5 |
| `period-fixture.json` | 1 | a whole period of `period_eras` 1 and `hold_blocks` 2 from two record files, ten Cardano transactions, the stake of two Cardano epochs and eight outputs at the payout address, and its statement file | DIF-1 to DIF-3 |
| `terms.json` | 89 | the fee in both modes at the floor, at the whole amount and past 64 bits (17); a flat fee above one period's amount and the clean period after it (1); the terms address on both networks (4); the terms message (3); declarations through each check of TRM-6, at and one millisecond past a snapshot time, with a high `s`, a value written as a positive CBOR bignum and as a negative one, and a sequence past `u32`, against spent, later and foreign registrations and registrations spent or created by the declaration's own transaction, and bound by three registrations of one key (30); the terms in force, by Cardano epoch, landing, sequence and position, with a registration spent at and after the snapshot, and with an older declaration that a spend does not restore (13); the declaration window of BLD-17 with no missed slot and with preprod's, and each refusal (5); whole sets of outputs resolved: replays in a later period and in the same one, an identical copy, two declarations with one sequence and a copy of each, a declaration posted before its period and copied into it, one that lands late and is signed again, a margin of 10000 landed a second before a snapshot time just after an epoch boundary, a stolen key's declaration ended by a rotation with the operator's declaration in the same period and in the next, a cold key with registrations of two keys whose newer declaration's registration is spent a second before and a second after a snapshot time, and a declaration bound by two registrations, one spent before a snapshot time and one after (16) | TRM-1, TRM-2, TRM-4, TRM-6 to TRM-8, TRM-10, ENC-17 to ENC-19, BLD-17 |
| `delegators.json` | 77 | the Cardano epoch of a slot (7); the split of one pool's amount across epochs, with epochs of no stake, both fee modes, fractions that add up across epochs and the Mithril check (15); delegator leaves and the carry under `min_share`, `MAX_LEAVES` and the cap, with the slots chosen before any release (15); runs of several periods with and without room under the cap (5); the carry digest (4); the payout address on both networks (2); the payout message, with a `protected` of 3, 23 and 24 bytes, the last two on either side of the one-byte length head (5); payout declarations through each check of INT-2, with replays, a sponsor's outputs, one after the snapshot and one exactly at it, and a `protected` of 23, 24, 255 and 256 bytes (19); the sequence of BLD-18 and its refusal, with the greatest valid declaration at 2^32 − 2 and at 2^32 − 1 (5) | DLG-1, DLG-3, DLG-5 to DLG-12, ENC-16, ENC-20 to ENC-22, INT-2, BLD-18 |
| `negative.json` | 99 | statements (40), claims (16), statement files (25) and record chains (18) that must be refused, with the code | STM-*, CLM-*, DCL-3, RCD-*, MAP-1 |

690 vectors in 28 files, and the two record files of `vectors/period-fixture/`. Revision 3.1 had 467 in 26, revision 3 had 448 in 25, and revision 2 had 357 in 21.

The keys in the vectors are derived from public labels in `generate.ts` and protect nothing.

### 11.1 Cross-implementation differential

Lanes B1 and B2 are written by different authors and share no code. The differential is how they show they read this document the same way.

- **DIF-1 (input).** `period-fixture.json` holds one period's inputs: the deployment (`config`: the interim registry id, `period_eras` 1, `hold_blocks` 2, `rate`, `period_cap`, `min_share`, `first_period`, `carry_start` and `period` 0, `network_id` 0, and the three Cardano epoch parameters of DLG-1), the node (`genesis_hash`, `finalized_number`, `parent_of_first`), the record files (`records`: a path under `vectors/` and its BLAKE2b-256 for each) and the Cardano source (`cardano`: `tip_height`; `blocks`, each with `height`, `hash`, `slot` and `time` in Unix seconds; `transactions`, each with `block_height`, `tx_hash` and `tx_cbor`; `stake`, the source's `S(P, e)` for each pool and epoch the period needs, as `pool_id`, `epoch` and `entries` of `credential` and `amount`; `certified`, the Mithril-certified total of each pool for each epoch, where a pool the list leaves out has 0; and `payouts`, the outputs at the payout address (ENC-22) that INT-2 reads, each with its `datum` (`kind`, and for an inline datum the `cbor` its creating transaction holds), its chain `position` and the `time_ms` of its block). Its `expected.text` is the statement file.
- **DIF-2 (procedure).** Each implementation builds the period with its own code, changing only where the inputs come from. Its record reader reads the record files in their order (RCD-4, RCD-5). The node is the records: its genesis hash and finalized head are those of `node`, its block at each number is that number's record, and the block before the first is `parent_of_first`. Its Cardano reader answers from `cardano`: the snapshot of MAP-5 is the blocks whose `time × 1000 ≤ T_p`, its last block is the one with the greatest height among them, stability is `tip_height` minus that height, and items 4 and 5 are the outputs of the transactions at or below that height, read from `tx_cbor` under MAP-12. Every seal is verified (MAP-9). Its stake source answers from `cardano.stake`, and a pool and epoch it does not list refuses with `stake-unavailable`; its Mithril check answers from `cardano.certified`; its INT-2 reader answers from `cardano.payouts`, which stand for the transaction bytes MAP-12 reads. The fixture holds no output at the terms address, so every pool has the default terms. The statement file it writes MUST be `expected.text` byte for byte, so the two lanes' files are byte-identical to each other. Each lane runs this as a test of its own, and a change that breaks it is a defect in that lane or in this document, reported as section 12 says.
- **DIF-3 (what the fixture holds).** Five seats in sets that change at block 7201, three blocks (10001 to 10003) whose committee order disagrees with the authorities (MAP-2), a slot skipped every seventh block, two record files split at the first block of era 1, an inline registration, two registrations by hash with their preimages, a seat both registered and permissioned (MAP-6), a seat registered under two cold keys (MAP-4), a registration with a bad cold-key signature, an output whose datum hash has no preimage, a registration after the snapshot that would make a paid seat ambiguous if it were counted, and a stability margin of exactly 2160 blocks. The stake spans two Cardano epochs whose boundary falls between blocks 8999 and 9000. One pool has no active stake in the first epoch, so its blocks there stay in its pool leaf (DLG-6). One credential has shares from both pools, its stake having moved between them. Four key credentials declared payout addresses: one twice, and a third time after the snapshot, which is not read; one an enterprise address. A script credential, a credential whose share is below `min_share` and a credential that declared nothing are carried. Two outputs name a sponsor's address for the last of these, one under the sponsor's own key and one with the credential's witness over a delegation transaction's body, and INT-2 refuses both. Two pools earn leaves, three delegator leaves are paid and 5143 blocks are unpaid.
- **DIF-4 (a recorded period).** The fixture does not replace the comparison on a real period. For a recorded preprod period, each implementation runs on its own node, its own record files and its own Cardano source, and the two statement files MUST be byte-identical (REC-4).

A period is at least one era: `period_eras` is 1 or more, and `ERA_LENGTH` is the runtime's 14400 blocks, which a test cannot shorten. `hold_blocks` has no floor; 0 is allowed (PER-3), and the fixture uses 2 so that the walk of PER-7 crosses blocks past the period. The first record file holds 14400 records, about 14 MB.

## 12. Lanes

Each lane implements the rules listed and tests them against the vectors named. A lane that finds a rule it cannot implement as written reports it; it does not reinterpret it.

| Lane | Builds | Rules it MUST implement | Vectors it MUST pass |
|---|---|---|---|
| C: Aiken contracts (`cardano/reward-claim/`) | registry, treasury and pot validators, the registry NFT policy, leaf and Merkle libraries, the committee signature check with threshold at least 1 | HSH-1 to HSH-3; ENC-1 to ENC-15; AUT-1 to AUT-5; INP-1; TIM-1 to TIM-3; REG-1 to REG-5; POST-1 to POST-13; OUT-1; TRS-1; POT-1, POT-2; CLM-1 to CLM-10; DCL-1 to DCL-4; EXP-1 to EXP-4; CAN-1 to CAN-4; ROT-1 to ROT-6 | `leaf`, `node`, `tree`, `bitmap`, `digest`, `rotation`, `claim-message`, `claim`, `post`, `value`, `time`, `plutus-data`, `registry-mint`, and the claim entries of `negative`, every entry through the validator; one failing test per numbered rule |
| B1: statement builder (`tools/reward-statement/`) | statement file and 8746 anchor from a node or its own record files and a Cardano source; the recorder | HSH-4, HSH-5, and HSH-6 where it verifies seals; PER-1 to PER-7; MAP-1 to MAP-12 (MAP-9 as SHOULD); RCD-1 to RCD-6; AMT-1 to AMT-7; ENC-1 to ENC-11, ENC-15 to ENC-22; STM-1 to STM-7, STM-10 to STM-13; ANC-1 to ANC-3; TRM-1 to TRM-10; DLG-1 to DLG-12; INT-2 to INT-4; BLD-1 to BLD-6, BLD-12 to BLD-15; DIF-2 | `leaf`, `node`, `tree`, `digest`, `amounts`, `period`, `statement`, `statement-file`, `sequence`, `ed25519`, `record`, `secp256k1`, `registration`, `period-fixture`, `terms`, `delegators`, `seal` where it verifies seals, and the statement, statement-file and record entries of `negative` |
| B2: independent recomputer and signer (`tools/reward-recomputer/`) | the same statement from a second node, and the signature | everything in B1 except ANC-1, with MAP-9 and HSH-6 as MUST; STM-8, STM-9; ENC-12, ENC-13; REC-1 to REC-12; DIF-2, DIF-4 | the same as B1 with `seal`; DIF-4 on a recorded period |
| D: transaction builders, claim CLI and deployment verifier (`tools/reward-claim/`) | post-root, claim, expire, cancel, rotate and fund transactions; the checks of section 9.8 | ENC-1 to ENC-22; AUT-1 to AUT-5; INP-1; TIM-1 to TIM-3; FND-1 to FND-3; DEP-1 to DEP-13; BLD-7 to BLD-12, BLD-16 to BLD-18; TRM-1, TRM-3, TRM-4; INT-2; and it MUST produce transactions that satisfy every POST, CLM, DCL, EXP, CAN and ROT rule when evaluated against lane C's blueprint | `tree`, `bitmap`, `digest`, `rotation`, `claim-message`, `claim`, `post`, `value`, `time`, `deployment`, `plutus-data`, `registry-mint`, `terms`, the payout address, payout message, payout and payout sequence entries of `delegators`, `negative` |
| A: runtime root (after genesis) | an on-chain authorship root per era | PER-1 to PER-3; MAP-1; ENC-2 to ENC-6. It replaces the parent-state reads of section 6.1 item 3 and fills `authorship_root` of RCD-1; the Cardano side is unchanged | `leaf`, `node`, `tree`, `period` |
| F: operator documentation | the claim, signer, recorder and deployment runbooks | describes AUT-2 and AUT-3, FND-1, FND-3, INP-1, REC-6, section 6.3, section 9.8 and the guardian duties of ANC-3; for delegators AUT-5, OPEN-26, INT-2 and BLD-18; for operators TRM-3, TRM-7, TRM-8 and BLD-17, with a stolen cross-chain key treated as able to zero the pool's pay; for the float's payer INT-5 | none |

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
- **OPEN-18. The yaci follower and registrations by hash. OPEN, for the runtime lane.** The launch manifest lets each authority run its node on `MAIN_CHAIN_FOLLOWER` `db-sync` or `yaci` (`tools/launch-preflight/README.md`, rule 9). The db-sync follower reads a registration's datum whether it is inline or by hash; the yaci follower reads only inline datums (MAP-3). A registration by hash would be a candidate to db-sync nodes and not to yaci nodes, so the two would compute different Ariadne inputs, which is the disagreement `vendor/yaci-follower/src/db_model.rs:409-412` warns wedges GRANDPA finality. Every preprod registration today is inline, so no current period is affected. This interface counts registrations by hash (MAP-3), as the db-sync follower does. The fix belongs to the follower: read `datum.datum` for a hash datum, or refuse to start next to a db-sync quorum.
- **OPEN-19. Malformed Aura pre-runtime items.** Default: a header with an `aura` pre-runtime item whose payload is not exactly a SCALE `u64`, or with two such items, refuses the period (`bad-aura-digest`, `duplicate-aura-digest`; RCD-4, BLD-4). Substrate's Aura client ignores an `aura` pre-runtime item that does not decode (`DecodeAll`, `primitives/runtime/src/generic/digest.rs:396-400`; `client/consensus/aura/src/standalone.rs:170-187`), and `pallet_aura` reads the first such item with `Decode`, which accepts a longer payload (`frame/aura/src/lib.rs:233-243`). An authority could therefore author a block that Materios imports and every implementation of this interface refuses, which stops the reward of that period for every pool until a later revision says how to read it. Not changed in revision 3; the alternative, reading the slot exactly as `pallet_aura` reads it, needs its own vectors.
- **OPEN-20. The terms signer.** Default: a declaration is signed with the node's cross-chain key, the `crch` key in its keystore, as partner-chains' `sc_public_key_and_signature` signs a registration (TRM-3), and lane F gives operators a command on the validator host that builds the terms message, signs it and prints the datum, so that the key never leaves the host. No such command exists yet; partner-chains at the pinned revision has no general message signer for that key.
- **OPEN-21. The value of `min_share`. OPEN, for the CEO.** It is the least delegator leaf and the least amount worth a claim. A claim costs the delegator a transaction fee of about 0.3 ADA, and before a registry exists every delegator leaf costs FPS about 1.2 ADA of minimum lovelace (OPEN-25). A higher value means fewer, larger leaves and longer waits for small delegators (OPEN-22).
- **OPEN-22. Small delegators wait. OPEN, for the CEO and lane C.** One pot per period with at most `MAX_LEAVES` leaves pays at most about 990 delegators a period, since a few dozen leaves go to pools (OPEN-11). With the mainnet cap the delegated amount is about 351 000 cMATRA a period, so in steady state the average delegator leaf is about 350 cMATRA, and a credential is paid about once every `350 / fresh(c)` periods. With 700 million ADA behind the paying pools, a delegator with 7 000 ADA is paid about every 100 periods (1.4 years) and one with 700 ADA about every 1 000 periods. What a credential is owed stays owed, but the carry drains only as fast as the room under the cap and the fresh amounts a period does not pay allow (DLG-12), so the wait is long. Raising `MAX_LEAVES` alone does not scale: claims of one pot spend one UTxO in turn, about one a Cardano block, so 16 384 leaves would take about 91 hours of uncontested claiming in a 120-hour period, and the bitmap grows to 2 KB. The two ways out are several pots per period, one per range of leaves, each under its own root bound by the digest, or a cumulative claim: a leaf carries what a credential has earned in total and the claim pays the difference from a per-credential record on chain. Both change the registry and the pot, and both are a revision 5.
- **OPEN-23. Carried amounts never expire. OPEN, for the CEO.** A credential that never reaches `min_share`, or that stops claiming, stays in the carry list for good, so the list and the statement file grow with every credential that ever earned anything. An expiry, after a number of periods without a fresh share, would bound the list and return the amounts to the treasury, and would take them from delegators. A delegator leaf that is not claimed before its pot expires is already lost to its delegator, as a pool leaf is.
- **OPEN-24. Mithril does not certify the division.** The Mithril stake distribution certifies each pool's total, so DLG-3 proves that the sources neither added nor removed stake, but not how they divide it among credentials. Two independent sources check the division (REC-11). A Mithril-certified Cardano database snapshot holds the ledger state the distribution comes from, and reading the per-credential stake from it would certify the division too. The follower does not read it yet.
- **OPEN-25. The interim's cost to FPS.** Each delegator leaf paid in the interim is an output holding cMATRA, which needs about 1.2 ADA of minimum lovelace at today's parameters. At up to about 990 leaves a period and 73 periods a year that is up to about 87 000 ADA a year, which `min_share` and the number of delegators bound. Default: FPS pays it (INT-5); a smaller interim bound on delegator leaves is a CEO decision and changes the statements, so it is a deployment parameter if it is taken.
- **OPEN-26. Claims need a registered, DRep-delegated account.** A delegator who has deregistered its stake key since the snapshot pays the 2 ADA deposit again to claim, and a key-hash credential with no DRep delegation submits one first (AUT-5). Default: the claim builder tells the claimer which certificate is missing (BLD-16). The alternative, authorization by a signature from the stake key over a claim message, needs no ledger state but asks every wallet to sign arbitrary data with a stake key, and gives script credentials no path at all.
- **OPEN-27. The mainnet terms address.** The terms address depends on the mainnet genesis hash (ENC-19). It is published with the genesis, and the operator kit reads it from there.
- **OPEN-28. A move of the candidate address. OPEN, for the runtime lane and lane F.** Check 6 of TRM-6 judges registrations under the configuration of the period being built: the registrations are the outputs at that period's `committee_candidate_address` (section 6.1). A Root `set_main_chain_scripts` that moves the address changes which declarations are valid in every later period, and each keeps its old landing period and epoch. A declaration bound by a registration the operator placed at the new address long ago becomes valid again and applies at once, with no notice: a pool whose terms in force are a margin of 300, bound at the old address, gets a margin of 10000 that it declared earlier under a key whose registration still stands at the new address. A move back to an address used before needs no foreknowledge, since the registrations made while it was in use still stand there. An honest pool whose declaration is bound only at the old address fails check 6 from the move on (`not-registered`) and silently has the default terms until a declaration bound at the new address is in force (TRM-8), three Cardano epochs after that declaration lands. The generator and the checker both reproduce each case when each period's registrations are those at that period's address. On mainnet the move is a Root call that waits seven days in the root timelock, where the guardian can veto it, and that bounds the attack; seven days is shorter than the three Cardano epochs an honest pool's new declaration needs. This revision does not change check 6. The proposed fix judges check 6, and the spends TRM-8 reads, under the configuration of the period the declaration lands in, or treats the registrations at an address the configuration dropped as spent at the move. Lane F's runbook: an operator who rotates the cross-chain key registers the new key, declares the pool's terms under it, and spends the old key's registration only during a period whose terms in force are the new declaration (TRM-8), which is at least three Cardano epochs after it lands. A spend before then gives the pool the default terms until the new declaration applies.

## 14. Changes in revision 3

Every rule whose meaning changed, and every rule added. A rule not listed here reads as it did in revision 2. No rule is removed. The one encoding that changes is the registry datum (version 3). Lane reports are cited by lane: C (lane C's README, "Where the spec could not be followed as written", at d72f2b0f), B1 and B2 (the issues lanes B1 and B2 raised against revision 2), P1 for the disagreement between them on preprod, and RT for the red team of lane C.

### The disagreement on preprod (P1)

Lane B1 mapped preprod seat `74379dc2…`, 96 blocks of its survey, to pool `9dad1298e000107e55a0efbd8b6fc5c0be08901303b25dbfb89dbe71`; lane B2, following MAP-3's "inline datum" literally, would have paid that seat nothing. The decision: a registration may carry its datum inline or by hash, a hash datum's bytes are checked against the hash, and bytes that cannot be proven refuse the period with `datum-unavailable`. Revision 3 makes that decision and adds what checking it found:

- The registration of seat `74379dc2…` is inline on chain. So are the other seven preprod registrations and the seven preprod permissioned candidates outputs: each creating transaction's body holds datum option `[1, #6.24(bytes)]`. Koios preprod reports them as `inline_datum: {"bytes": null, "value": null}` with a `datum_hash`. B1 read the bytes back through `datum_info`; B2 took `{"bytes": null}` to mean "not inline". B2's reading is not adopted: it is false on the chain this interface pays from. MAP-12 reads outputs from the transaction's bytes instead.
- The runtime counts registrations by hash through its default db-sync follower (MAP-3, with citations). The yaci follower does not (OPEN-18).
- "Cannot prove the bytes" is made exact so that it cannot be used to stop rewards. A hash datum's preimage comes from the creating transaction's witness set (MAP-10). A creating transaction that cannot be had, or whose bytes do not hash to its id, refuses the period. A hash whose preimage the creating transaction does not carry is no registration and does not refuse the period: refusing would let anyone stop every later period with one output at the candidate address.

### The red team of lane C (RT)

A red team ran against lane C at d72f2b0f and returned BLOCK with three exploits, each a flaw of revision 2 as well as of the code. The decisions are written here, with vectors.

- **F1, critical: a treasury output with a datum hash.** POST-10 checked only that treasury outputs carry no reference script, and EXP-3 and CAN-4 the same for a pot's return. Under Conway a Plutus-locked output whose datum hash has no known preimage can never be spent, so one post, by anyone who holds a signed statement, could put the whole treasury change in such an output, and anyone could expire a pot into one. Now every output paid to the treasury carries no datum and no reference script (OUT-1, POST-10, EXP-3, CAN-4). The registry's continuation, a new pot and a pot's continuation already carry inline datums the rules fix (REG-2, REG-3, POST-8, CLM-9), which OUT-1 states.
- **F3, critical: junk assets.** POST-10 let any other asset reach the treasury if its quantity did not fall, and the cost of comparing values grows with the square of the number of assets: about 75 self-minted assets in one change output put every later post over the memory limit, for good, and F1's fix does not stop it. Now every treasury input and output, and a pot's return, holds lovelace and cMATRA only (POST-10, EXP-3); a post spends at most `MAX_TREASURY_INPUTS` = 8 treasury inputs and pays one treasury output (POST-13). A UTxO someone sends to the treasury address with another asset is never spent, which costs only its sender.
- **F2, high: posts not tied to time.** A colluding quorum could post periods `p` to `p + k` in one validity window, `k` caps instead of one, each needing its own cancel within 48 hours and each lost once cancelled. Now the registry datum carries `chain_start_ms` and `slot_ms` (version 3), and a post's lower bound is at least the earliest time the period's hold block could exist (POST-12). The trust paragraph of section 1 says what that bounds. The root digest is unchanged: the registry NFT in it already binds the datum.
- **Smaller.** Lane C's `measure.ts` measured against a limit of 14 000 000 memory units; section 2.3 states the networks' current limits, and lane C measures against the lower. The deployment verifier refuses a treasury whose stake credential is the treasury script (DEP-2).

### Changed

| Rule | What changed | Answers |
|---|---|---|
| MAP-3 | A registration's datum is inline or by hash, read under MAP-10 and MAP-12; the checks are named and ordered as `validate_registration_data` orders them, with the key lengths first; check 3 is HSH-5; check 4 reads the inputs from the transaction body; the runtime's handling of hash datums is cited | P1, B1 |
| MAP-9 | The seal log is exactly `05 61757261 0101` and 64 bytes, as `DecodeAll` requires; the pre-hash is the header with that log popped; verification is HSH-6 | B2 |
| MAP-10 | Datum bytes come from the creating transaction: inline from its body, by hash from its witness set; an unpublished preimage is no datum; a transaction that cannot be had or is not the one named refuses with `datum-unavailable`; provider JSON, datum hash fields and datum lookups are not sources | P1, B1 ("MAP-10 trusts the provider's reported datum hash"), B2 (Koios `{"bytes": null}`) |
| Section 6.1 items 4 and 5 | Outputs whatever their datum, each with its creating transaction's bytes | P1 |
| ENC-11 | The registry policy id and name are a pair; another pair is `bad-parameters` | B1 |
| RCD-2 | Files are named `records-<first block, ten digits>.jsonl`, a new one at each era's first block; a reader reads them in that order | B1 |
| RCD-5 | Nothing is taken from a record file before its lines pass RCD-4 and RCD-5 | B1 (BLD-15 and RCD-5 order) |
| RCD-6 | Stated as an operational rule; the differential fixture's files are the one shared record file | B1 |
| STM-8 | The pairs present are checked wherever a signer set is known; the threshold only where the statement must be complete: at posting, when paying from the float, and in a check of a final statement | B2 |
| STM-9 | Refuses with `leaves-mismatch` | B2 |
| BLD-3 | `datum-unavailable` covers a creating transaction that cannot be had or is not the one named | P1 |
| BLD-6 | `parameter-mismatch` also when not exactly one unspent output holds the NFT, or its datum is not a version 3 `RegistryDatum` | B1 |
| BLD-13 | A previous file whose evidence fails STM-11 is `wrong-prev-digest` | B1 |
| BLD-15 | The record files are a step of their own (7), before the Cardano snapshot (8); the later steps renumber | B1 |
| REC-1 | Stated as an operational rule | B2 |
| REC-1 to REC-9 | Each names its refusal code: `leaves-mismatch`, `statement-mismatch`, `digest-mismatch`, `anchor-mismatch`, `already-signed`, `seal-unverified`, `signer-set-unavailable`, `not-a-signer`, `deployment-unverified` | B2 |
| Section 3 | The table lists the secp256k1 and sr25519 signatures | B2 |
| `post.json` | "more leaves than MAX_LEAVES", "no leaves but a total" and "no leaves but a root that is not the empty hash" carry a quorum over their own fields, so only POST-2 or POST-3 refuses them | C point 1 |
| Section 1 | The trust paragraph bounds a colluding quorum by the chain's clock | RT F2 |
| Section 2 | `MAX_TREASURY_INPUTS`; the deployment parameters `chain_start_ms` and `slot_ms`; current protocol parameters, informative | RT F2, F3 |
| Section 9.1, REG-1 | `RegistryDatum` is version 3 with fields 21 `chain_start_ms` and 22 `slot_ms`, fixed at mint; the mint refuses them out of range as `bad-clock` | RT F2 |
| POST-10 | Treasury inputs and outputs hold lovelace and cMATRA only; treasury outputs carry no datum; cMATRA is conserved exactly as before | RT F1, F3 |
| EXP-3, CAN-4 | The pot input and the returning output hold lovelace and cMATRA only; the output carries no datum | RT F1, F3 |
| TRS-1, FND-1 | Funding carries no datum and no other asset | RT F1, F3 |
| TIM-2 | A row for POST-12 | RT F2 |
| DEP-2, DEP-3, DEP-4 | No treasury staked under its own script; version 3; `chain_start_ms` and `slot_ms` checked against the chain | RT |
| BLD-6 | The registry datum is version 3 | RT F2 |
| BLD-7, BLD-9, BLD-10 | The transaction builders select clean treasury inputs, pay one clean change output, wait for POST-12, and fund with clean outputs | RT |
| `value.json` | The two empty-period treasury entries, which POST-9 makes impossible, are replaced by "the treasury gains lovelace in a post" and "a pot of exactly MAX_POT_LOVELACE takes all of it"; the checker refuses a treasury entry without a pot | C point 2 |

### Added

| Rule | What it says | Answers |
|---|---|---|
| HSH-5 | The sidechain signature: BLAKE2b-256 of the CBOR message, recovery ids 0 and 1, `s` above `n/2` accepted, step by step | B2 (it implemented the runtime's behaviour, which this rule confirms from `filter_invalid_candidates.rs`, sp_runtime and sp_io) |
| HSH-6 | The Aura seal: Schnorrkel's `verify_simple` under the signing context `substrate`, the Merlin transcript, the marker bit, and the libraries known to match | B2 |
| MAP-12 | Outputs, inputs and datums are read from the creating transaction's bytes, whose body hashes to its id | P1, B1, B2 |
| REC-10 | An unreadable signing key refuses with `bad-key-file` | B2 |
| OUT-1 | Outputs paid to a script that is spent later carry a fixed datum or none, and no reference script | RT F1 |
| POST-12 | A period is posted no earlier than its hold block could exist | RT F2 |
| POST-13 | At most `MAX_TREASURY_INPUTS` treasury inputs and one treasury output per post | RT F3 |
| DIF-1 to DIF-4 | The cross-implementation differential: a synthetic full period both lanes reproduce byte for byte, and the comparison on a recorded period | the lane plan of revision 2 named the differential without saying how |
| OPEN-18 | The yaci follower ignores registrations by hash | found checking P1 |
| OPEN-19 | A malformed Aura pre-runtime item refuses a period that Materios imports | found checking MAP-9 |

### Read as the lane implemented it, and why that is safe

- STM-8 for a statement still collecting signatures (B2): a signer that checks the pairs present and not their number signs nothing the registry would post without a quorum.
- The REC refusal codes (B2): codes are normative, so B2's names become the interface's; none changes when a recomputer refuses.
- REC-1 and RCD-6 as operational rules (B2, B1): no implementation can prove where a file or an answer came from; the configuration and the runbook carry the rule.
- BLD-6's codes (B1): both are refusals, before anything is built.
- RCD-2 file naming (B1): the recorder already writes one file per era under that name; a reader now relies on it.

Not adopted: B2's reading of Koios `{"bytes": null}` as "not inline", which is false on preprod; and B1's order of reading the configuration from records before checking them (BLD-15 step 7).

## 15. Change lists for the lanes

Each item names the rule, the file at the cited commit, and the change. Tests come first: the item's vectors or a test named after the rule must fail before the code changes.

### 15.1 Lane C: contracts (`cardano/reward-claim/`, from d72f2b0f)

The registry and pot scripts change, so their hashes, the pot script hash in every claim message, and the blueprint change. The red team's tests (`redteam_test.ak` of its run) are the RED for items 3 to 6: each exploit must succeed against d72f2b0f and fail after the change.

1. **`lib/types.ak`, `RegistryDatum`, `lib/fixture.ak` (section 9.1).** Append `chain_start_ms: Int` and `slot_ms: Int` as fields 21 and 22; `version` is 3.
2. **`validators/registry.ak`, `mint` (REG-1).** `datum.version == 3`; `0 <= chain_start_ms <= max_amount` and `1 <= slot_ms <= max_amount`, else the mint fails (`bad-clock`).
3. **`validators/registry.ak`, `PostRoot`, `post_10` (POST-10, OUT-1).** Each treasury input's value, without lovelace, is at most one asset, the datum's cMATRA; each treasury output's likewise; each treasury output has `NoDatum` and no reference script. Replace "every other asset at least its quantity" with these, and keep the cMATRA equation and the lovelace bound.
4. **`validators/registry.ak`, `PostRoot` (POST-13).** Count the treasury inputs (at most 8) and the outputs at `treasury` (at most 1).
5. **`validators/registry.ak`, `PostRoot` (POST-12).** `lo >= datum.chain_start_ms + ((datum.next_period + 1) * datum.period_eras * 14400 + datum.hold_blocks) * datum.slot_ms`, with `lo` finite.
6. **`validators/pot.ak`, `Expire` and `Cancel` (EXP-3, CAN-4).** The pot input's value without lovelace is at most the cMATRA asset; output 0 has `NoDatum`, no reference script, lovelace and cMATRA only, and at least the input's cMATRA and lovelace. Replace "at least the whole value".
7. **`generate-tests.ts`.** Replay the new `value.json` shape (`treasury` with `inputs`, `outputs`, `total`, `pot_lovelace`; `return` with `pot` and `output`) through `PostRoot` and through `Expire` and `Cancel`; the POST-2 and POST-3 entries of `post.json` through `PostRoot` with their real signatures, dropping the note that kept them as refusals whatever the reason; the `post-clock` and `post-chain` entries of `time.json` through `PostRoot` (a chain of posts in one validity window must stop after `posted` posts); `registry-mint.json` and `plutus-data.json` with the version 3 datum.
8. **`validators/registry_test.ak`, `validators/pot_test.ak`.** Tests named after the rules: `post_10_*` for a datum hash, an inline datum, a reference script and a junk asset on the change output and a junk asset on an input; `post_12_*` at and one millisecond before the bound for `period_eras` 5 and 1, and a second post in the same window refused; `post_13_*` for nine inputs and for two treasury outputs; `exp_3_*` and `can_4_*` for a datum hash and a junk asset on output 0 and a junk asset on the pot.
9. **`mutate.ts`.** A mutant for each new check of items 2 to 6, each killed by a named test and by the replays. The POST-2 and POST-3 mutants are now killed by the `post.json` replays as well.
10. **`measure.ts`.** Measure against the lower of the networks' `maxTxExecutionUnits` (section 2.3: 16 500 000 memory units on mainnet as the red team gives it, 17 500 000 on preprod), not 14 000 000. Measure the worst post POST-13 allows: eight treasury inputs, one treasury output, a pot of 1024 leaves, 16 guardians and 16 signatures. If it does not fit within half the memory limit, report it; `MAX_TREASURY_INPUTS` is then lowered in a later revision, not in the code.
11. **`README.md`, `plutus.json`.** Rebuild, re-measure, and update the hashes, the rule table, the vector table (`post.json` 15, `value.json` 40, `time.json` 32, `registry-mint.json` 35, `plutus-data.json` 22) and "Where the spec could not be followed as written", whose two points are answered by section 14.

### 15.2 Lane B1: statement builder (`tools/reward-statement/`, from 626cc4f6)

1. **`src/koios.ts`, `src/cardano.ts` (MAP-10, MAP-12).** For every transaction of `address_txs` and `asset_txs`, fetch its bytes (`tx_cbor`), check that BLAKE2b-256 of the body as encoded is the transaction id, and take its inputs, outputs, datum options and witness-set Plutus data from the bytes. Remove the filter `output.inline_datum === null` (line 151), the `provenDatum` path through the JSON form and `datum_info`, and the use of `tx_info` inputs. An output by hash whose preimage the witness set does not carry is skipped; a transaction that cannot be had or does not hash to its id refuses with `datum-unavailable`. Replay `registration.json`.
2. **`src/registration.ts` (MAP-3).** Order the checks and name the defects as MAP-3 does: `datum`, `aura-key`, `grandpa-key`, `sidechain-key`, `cold-signature`, `sidechain-signature`, `registration-utxo`.
3. **`src/secp256k1.ts` (HSH-5).** Replay `secp256k1.json`: a high `s` is valid and both recovery ids are tried.
4. **`src/substrate.ts` (MAP-9, HSH-6).** RECOMMENDED, as before: verify seals. If the builder takes an sr25519 verifier, replay `seal.json`; otherwise its report keeps saying the seals were not verified.
5. **`src/pipeline.ts`, `computePeriod` (BLD-15, RCD-5).** When the period is read from record files, run `periodFromFiles` before `snapshotAt` reads the configuration from them, so that a damaged file refuses with its RCD-4 code before any Cardano read.
6. **`src/pipeline.ts`, `previousDigest` (BLD-13).** A previous statement file whose evidence fails STM-11 refuses with `wrong-prev-digest`.
7. **`src/cli.ts` and the configuration (ENC-11).** A configuration whose registry policy id and name are not one of the two pairs ENC-11 allows refuses with `bad-parameters` before any read.
8. **`src/records.ts` (RCD-2).** The reader takes only files named `records-<ten digits>.jsonl`, in the order of those numbers.
9. **`test/` (DIF-2).** A test that builds `period-fixture.json` through an adapter (a `MateriosReader` answering from the records, a `CardanoReader` answering from the fixture's blocks and transactions) and requires the statement file to be `expected.text` byte for byte. Lane B1's `periodRecords` already reads the fixture's 14400 period records under RCD-4 and RCD-5.
10. **`src/cardano.ts` (BLD-6).** The registry datum is version 3 with 23 fields; `chain_start_ms` and `slot_ms` are read and not compared with the configuration, which does not carry them.
11. **`test/vectors.test.ts`.** The counts: `post` 15, `secp256k1` 16, `registration` 29, `period-fixture` 1, and `seal` 14 if item 4 is done.

### 15.3 Lane B2: recomputer and signer (`tools/reward-recomputer/`, from 3e5e5227)

1. **`reward_recomputer/cardano.py` (MAP-10, MAP-12).** Replace `has_inline_datum` and `datum_bytes`: fetch each candidate and permissioned transaction's `tx_cbor`, check its body hash against the id, and read outputs, inputs, datum options and witness-set datums from the bytes. With that, preprod seat `74379dc2…` maps to pool `9dad1298e000107e55a0efbd8b6fc5c0be08901303b25dbfb89dbe71`, as `registration.json` records. Replay `registration.json`.
2. **`reward_recomputer/registration.py` (MAP-3).** The order and names of MAP-3's checks, as in B1 item 2.
3. **`reward_recomputer/secp256k1.py` (HSH-5).** No change: it agrees with every entry of `secp256k1.json`. Replay the file.
4. **`reward_recomputer/seal.py` (MAP-9, HSH-6).** Replay `seal.json`: the pre-hash, the verdict, and `bad-seal` for a malformed seal log. py-sr25519-bindings reports only a verdict, so the step names are not compared (HSH-6).
5. **STM-8, REC-1 to REC-10.** No change: revision 3 adopts the codes and the STM-8 reading as built.
6. **`tests/` (DIF-2).** A test that recomputes `period-fixture.json` through an adapter over the fixture's records and transactions and requires `expected.text` byte for byte. Lane B2's `summarize_period` already reads the fixture's records under RCD-4 and RCD-5.
7. **DIF-4.** Once B1 and B2 both pass DIF-2, compare their statement files for a recorded preprod period, each on its own node, record files and Cardano source.
8. **`reward_recomputer/cardano.py`, the registry datum (REC-9).** Decode the version 3 datum with its 23 fields when reading the signer set.

### 15.4 Lane D: transaction builders (`tools/reward-claim/`)

1. **BLD-7.** Select only treasury inputs that hold lovelace and cMATRA, at most eight; pay the change to one treasury output with no datum and no reference script; set the lower bound at or after POST-12's time.
2. **BLD-9.** Refuse a pot that holds another asset; pay output 0 with no datum and no reference script.
3. **BLD-10.** Fund with outputs of lovelace and cMATRA only, with no datum.
4. **DEP-2, DEP-4.** Refuse a treasury staked under its own script; check `chain_start_ms` against block 1's Aura slot and `slot_ms` against `SLOT_MS`.
5. Replay `value.json`, `time.json`, `registry-mint.json` and `plutus-data.json` in their revision 3 shapes.

## 16. Changes in revision 2

Kept from revision 2. Every rule whose meaning or bytes changed in revision 2, and every rule it added. A rule not listed here or in section 14 reads as it did in revision 1. No rule is removed. Three constants are removed (`ERAS_PER_PERIOD`, `PERIOD_BLOCKS`, `HOLD_BLOCKS`); `MAX_GUARDIANS` and `REGISTRY_NAME` are added; `MAX_POT_LOVELACE` now bounds the treasury's share and not the pot.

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
| PER-5 | Eras coincide with the pallet's eras; periods need not | |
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

## 17. Changes in revision 3.1

Every rule whose meaning changed, and every rule added, after the second red team of lane C (RT2). RT2 found the contract code sound and the deployment verifier's rules too weak. A rule not listed here reads as it did in revision 3. No rule is removed, no encoding changes, no contract rule changes, and no vector of revision 3 changes.

### The second red team of lane C (RT2)

- **Medium: the clock (DEP-4).** Revision 3 accepted any `chain_start_ms` at or before `(slot(1) − 1) × slot_ms` and said an earlier value cost nothing. RT2 minted a registry with `chain_start_ms` 0 and had the compiled registry accept 4159 chained posts. Thousands of periods posted in one window push `next_period` decades ahead, and the treasury, which only PostRoot spends, is frozen until the real chain gets there. Now the verifier requires `chain_start_ms` to be exact and `slot_ms` to be `SLOT_MS`.
- **Low: availability (section 1).** Revision 3 said a colluding quorum cannot freeze the treasury. It can, and so can a quorum that stops signing or loses its keys, because only PostRoot spends the treasury. Version 1 adds no recovery path, which would be a second way to take the treasury. The treasury is funded in tranches of at most `tranche_periods × period_cap` (FND-3), and the verifier checks each top-up against that bound (DEP-10).
- **What the contracts rely on the verifier for.** RT2 listed twelve properties the on-chain code takes for granted. Section 9.8 maps each to a rule; the rules new in this revision are DEP-7 to DEP-12.
- **Informational: slots and blocks (section 1).** POST-12 counts Aura slots. After a Materios outage a quorum on a correct clock can be ahead of the real chain by up to one period for every five days of missed slots on mainnet.

### Changed

| Rule | What changed | Answers |
|---|---|---|
| Section 1 | Availability depends on the quorum and the treasury is funded in tranches; the bound holds only with an exact clock and counts slots | RT2 low, informational |
| Section 2.2 | `chain_start_ms` and `slot_ms` are equal to their values; the deployment verifier has four settings | RT2 medium |
| Section 2.3 | Mainnet values of the four settings: `tranche_periods` 18, 24 hours, 365 days, 72 hours | RT2 |
| POST-12 | Block 1's slot starts exactly one slot after `chain_start_ms`; the registry takes the value on trust and DEP-4 makes it right | RT2 medium |
| POST-13 | The worst case the rule allows is measured: 18.5% of mainnet memory and 19.0% of its steps | RT2 |
| DEP-2 | A stake credential is none or inline, never a pointer, and never the treasury, pot or registry script | RT2 check 4 |
| DEP-4 | `chain_start_ms == (slot(1) − 1) × slot_ms` and `slot_ms == SLOT_MS`, with refusal codes; decimals at most 13; `period_cap = rate × period_blocks`; the delays move to DEP-8 and `next_period` to DEP-9 | RT2 medium, checks 6 and 9 |
| DEP-6 | The gate before funding and signing covers DEP-7 to DEP-9 as well | RT2 check 10 |
| BLD-7 | A post selects no treasury input with a datum hash | RT2 check 11 |
| BLD-10 | A top-up is refused under DEP-10 | RT2 check 10 |
| Section 9.8 | A table of the twelve checks and their rules | RT2 |
| Section 12 | Lane D implements FND-3 and DEP-7 to DEP-12 and passes `deployment`; lane F describes FND-3 | |

### Added

| Rule | What it says | Answers |
|---|---|---|
| FND-3 | The treasury, counted with the remainders of open pots, never holds more than `tranche_periods × period_cap` | RT2 low |
| DEP-7 | The registry, treasury and pot credentials are pairwise distinct, and cMATRA is not the registry NFT | RT2 check 5 |
| DEP-8 | `claim_delay_ms`, `claim_window_ms` and `rotation_delay_ms` against the verifier's bounds | RT2 check 7 |
| DEP-9 | `next_period` is `first_period`, which is after the last period paid from the float; the backlog is reported and accepted | RT2 check 8 |
| DEP-10 | Top-ups: clean outputs at the exact address, at most `MAX_TREASURY_INPUTS` of them, each at least `period_cap`, within the tranche | RT2 check 10 |
| DEP-11 | The post builder: clean inputs, one change output, `lo` at POST-12, key-held fees, no extra inputs or outputs | RT2 check 11 |
| DEP-12 | A real pot is output 1 of a post, never found by its address | RT2 check 12 |
| `deployment.json` | 19 vectors for DEP-4, DEP-8, DEP-10 and FND-3 | RT2 |

### 17.1 Lane D: deployment verifier and transaction builders (`tools/reward-claim/`)

Tests come first: the item's `deployment.json` entries, or a test named after the rule, must fail before the code changes. Lanes C, B1 and B2 have no change in this revision.

1. **DEP-4, the clock.** Read the header of Materios block 1 from the verifier's own node, take `slot(1)` from its Aura pre-runtime digest, and require `chain_start_ms == (slot(1) − 1) × slot_ms` and `slot_ms == 6000` (`wrong-chain-start`, `wrong-slot-ms`). Remove the "at most" comparison. Replay the `clock` entries.
2. **DEP-4, the values.** Require the published decimals of cMATRA to be at most 13 and `period_cap == rate × period_blocks`, alongside the existing comparisons with the published values.
3. **DEP-2.** Refuse a treasury or pot stake credential that is a pointer or that is the treasury, pot or registry script hash.
4. **DEP-7.** Refuse a deployment whose registry, treasury and pot credentials are not pairwise distinct, or whose cMATRA asset is the registry NFT.
5. **DEP-8.** Take `min_claim_delay_ms`, `max_claim_window_ms` and `min_rotation_delay_ms` as settings and refuse the delays outside them (`claim-delay-short`, `claim-window`, `rotation-delay-short`). Replay the `delays` entries.
6. **DEP-9.** Require `next_period == first_period`; take the last period paid from the float as an input and require `first_period` to be after it; report the backlog and its most cMATRA, and require the operator to accept it before funding.
7. **FND-3, DEP-10, BLD-10.** Before building a top-up, count the cMATRA of every UTxO with the treasury's payment credential and the `remaining` of every open real pot (DEP-12), and refuse a top-up that takes the count past `tranche_periods × period_cap` (`tranche-exceeded`), that has more than `MAX_TREASURY_INPUTS` outputs (`too-many-top-up-outputs`) or that has an output below `period_cap` (`top-up-output-small`). Replay the `top-up` entries.
8. **DEP-11, BLD-7.** Select no treasury input with a datum hash, add no input or output beyond those the post needs, and evaluate the post against the compiled scripts before submitting it.
9. **DEP-12.** The watcher, the claim builder and the FND-3 count find a pot as output 1 of a transaction that spent the registry NFT with `PostRoot`; remove any lookup of pots by address.
10. **DEP-6.** The gate on funding, signing and builder configuration covers DEP-7 to DEP-9.
11. **POST-12.** Replay the `window` entries of `deployment.json` through the function the post builder uses to set `lo`: the exact clock posts one period in the window, `chain_start_ms` 0 posts 4086.
12. **Tests.** Count 19 vectors in `deployment.json`.

## 18. Paying delegator leaves before a registry exists (interim)

This section holds only while no registry exists: for statement files with the zero registry id (ENC-11), from `carry_start` to the period before the registry's `first_period` (DEP-9). It is not part of the contracts, and nothing in it applies once a registry exists. Until then the float's payer, FPS, pays each complete statement (STM-8): the pool leaves as in revision 3.1, and each delegator leaf to the address its stake key declared, because no pot exists to claim from.

- **INT-1 (removed).** It read the address from the inputs of the credential's delegation transaction. Whoever builds and funds that transaction chooses its inputs, so a sponsor could add an input at a base address of its own payment key and the credential's stake key and be paid the credential's leaves, and the stake key's witness, made over the whole body, does not tell which input it meant. No address is read from a transaction's inputs.
- **INT-2 (payout declarations).** A credential declares its payout address in a transaction output at the payout address of the chain (ENC-22) with an inline `PayoutDatum` (ENC-21). An output there is a valid declaration when all of these hold, checked in this order. The name in brackets is the `refused_by` value in `delegators.json`.
  1. Its datum is inline, read from its creating transaction's bytes (MAP-10, MAP-12), and is a `PayoutDatum` [`datum`]. A datum by hash, or none, fails this check.
  2. `credential` is a key hash, tag `0x01` [`credential`]. A script credential has no key to sign with: in the interim it is carried, and with a registry it claims under AUT-5.
  3. `address` is a beneficiary of AUT-1 on the deployment's network: a Shelley address with a key payment credential, 57 bytes with header type 0 (a stake key) or 2 (a stake script) or 29 bytes with header type 6 (no stake credential), and network bits `network_id` [`address`].
  4. BLAKE2b-224 of `public_key` is the hash in `credential` [`key`].
  5. `signature` is valid under HSH-4 for `public_key` over the `Sig_structure` of ENC-20, built from the chain's genesis hash, the datum's `protected` and its other fields [`signature`].

  The payout address of credential `c` for period `p` is the `address` of the valid declaration for `c`, among those in Cardano blocks at or before `T_p` (MAP-5), with the greatest `sequence`, then the earliest chain position (TRM-5). With none, `c` has no payout address. A declaration counts in the first period whose snapshot holds it: it moves only its own credential's payments, so it needs none of TRM-8's notice.

  Only the stake key can make a signature that passes check 5. The witness of `c` in a transaction that delegates `c` signs only that transaction's body, so whoever builds, funds or submits such a transaction gains nothing by it: an output it posts that names its own address fails check 4 under its own key and check 5 under `c`'s. Anyone can copy a signed declaration into a new output, and the copy declares exactly what `c` signed: a copy of an older sequence loses to the newer declaration, and a copy of the one in force has its sequence and a later position, so it changes nothing. A credential that wants another address signs a greater sequence. A declaration at sequence `2^32 − 1` fixes the credential's payout address for good: no declaration can have a greater sequence, and one at the same sequence that lands later loses to it. BLD-18 never builds one. A stolen stake key can redirect the credential's payouts, as it can already withdraw its ADA rewards, and at sequence `2^32 − 1` it does so for good.
- **INT-3 (candidates).** In the interim a credential is a candidate of DLG-9 only if it has a payout address. A credential without one has no leaf and carries what it is owed (DLG-10), which never expires (OPEN-23): once it declares, it is a candidate like any other, and with a registry it claims under AUT-5.
- **INT-4 (evidence).** `evidence.payouts` holds the payout address of each delegator leaf, in leaf order (STM-11). A recomputer derives it from its own Cardano source and compares it byte for byte (REC-4). The root digest does not bind the addresses: they are the instructions to a payer who already holds the float.
- **INT-5 (paying).** The payer pays each delegator leaf of a complete statement once, in a transaction output at its payout address holding the leaf's amount of cMATRA and the least lovelace the ledger asks, which the payer provides. It pays nothing that is not a leaf and never pays a carried amount before a statement makes it a leaf. It publishes, for each period, the transactions that paid it, so that DEP-9 can take the last period paid.
- **INT-6 (into the registry).** The registry's first statement carries in the interim's last carry list (DLG-10, DEP-9). A credential carried for want of a payout address is a candidate there, and claims its leaf under AUT-5.

`delegators.json` holds INT-2's cases: no declaration; a declaration that names an address; a sponsor's output that reuses the stake key's witness over a delegation transaction, and one under the sponsor's own key; an older sequence copied after a newer one; a copy of the declaration in force; one after the snapshot and one exactly at it; a script credential; an address on the other network and one with a script payment credential; one signed for another chain; a datum of another shape and one by hash; an enterprise address; and a `protected` of 255 bytes and one of 256. It also holds the sequence BLD-18 declares with, and its refusal.

## 19. Changes in revision 4

Every rule whose meaning changed, and every rule added, so that each pool's cMATRA reaches the stake delegated to it. A rule not listed here reads as it did in revision 3.1.

### What revision 4 breaks

- **Kind `0x02` (ENC-2).** Revisions 1 to 3.1 reserve it, so their builders, signers, contracts and transaction builders refuse every revision 4 statement that has a delegator leaf (`reserved-kind`). The attestor reservation moves to `0x03`, and the reserved-kind entries of `leaf.json` and `negative.json` move with it.
- **The pot script (section 9.4).** `ClaimDelegator` is constructor 3 of the pot redeemer, so the pot validator, its hash, the pot address and the pot script hash in every claim message (AUT-3) change. A registry whose datum names a revision 3 pot fails DEP-2 against the revision 4 blueprint. The registry and treasury scripts and every datum keep their bytes.
- **The statement file and the anchor (section 7.1, ANC-1).** Both carry version 3. A revision 3.1 reader refuses a version 3 file as `not-canonical`. A watcher that reads only `"v": 2` finds no anchor for a revision 4 statement and cancels its pot (ANC-3), so every watcher and recomputer moves to revision 4 before the first revision 4 statement is posted.
- **Pool leaf amounts (AMT-7).** A pool leaf holds the fee and the parts of DLG-6 and DLG-7, so a pool with active stake gets less in its own leaf than in revision 3.1. `amount(P)`, the total, the cap and the root digest are computed as before.
- **DEP-9.** `first_period` is the period right after the last interim period. Revisions 3 and 3.1 accepted any later period.
- **DEP-4.** `5 × period_cap = 6 × rate × period_blocks`, so a revision 3.1 deployment verifier, which requires `period_cap = rate × period_blocks`, refuses the mainnet registry.
- **BLD-15.** Reading the stake is step 10, and the steps after it are renumbered.
- **Vectors.** `leaf`, `tree`, `claim` and `plutus-data` keep every revision 3.1 entry but the reserved-kind entry of `leaf`, and add their own. The entries of `statement`, `statement-file`, `sequence` and `period-fixture`, and the statement, statement-file and reserved-kind entries of `negative`, gain the fields of revision 4. `deployment` moves its mainnet top-up entry to the revision 4 cap and tranche and adds the cap entries of DEP-4. Every other file keeps its bytes.

### What revision 4 makes riskier

- **A new trust input.** The split depends on the Cardano stake distribution. A builder and a recomputer that read it from one database would agree on a wrong one, so DLG-3 requires independent sources and checks each pool's total against Mithril. The division among credentials rests on the two sources alone (OPEN-24).
- **The carry lives off chain.** The carry list stays outside the root digest, and no script reads it. A colluding quorum can sign a statement that drops what a credential is owed. The anchored carry digest makes that public and every honest recomputer refuses to sign it (REC-5, ANC-3), but the pot still pays. The bound of section 1 holds: no period pays more than `period_cap`.
- **A stolen cross-chain key** sets the split between its pool and the pool's delegators, within TRM-1, from the first period three Cardano epochs after its declaration lands, until the operator rotates the key (TRM-7). It could already zero the pool's pay in revision 3.1, by registering under a second cold key (MAP-4); the split is new.
- **A larger cap.** The mainnet `period_cap` is 1.2 times what a period's blocks earn, so a colluding quorum can move a fifth more each period than in revision 3.1 (section 1). Honest statements still pay no more than the blocks earned (DLG-12).
- **Claims cost delegators.** A delegator claims by withdrawing, which needs a registered stake credential and, for a key hash, a DRep delegation (AUT-5, OPEN-26). Shares below `min_share` and leaves past `MAX_LEAVES` wait in the carry (OPEN-21 to OPEN-23).
- **The interim pays by address.** Before a registry exists, the float pays each delegator leaf to the address its stake key last declared (INT-2), which a delegator may since have stopped using, and which a stolen stake key can change.

### Changed

| Rule | What changed |
|---|---|
| Section 1 | The model has delegator leaves and a carry; the trust paragraph covers delegator claims, the terms and what a stolen cross-chain key can do |
| Section 2 | `MIN_MARGIN_BPS`, `MAX_MARGIN_BPS`, six parameters published with the registry, and their mainnet values; the mainnet `period_cap` is 432 000 cMATRA and the tranche 7 776 000 |
| Section 3 | The carry digest, the terms and payout addresses, the terms signature (HSH-5) and the payout signature (HSH-4) |
| ENC-2, ENC-3 | `0x02` is the delegator leaf and `0x03` the reserved kind; the leaf hash covers both kinds |
| ENC-14 | The terms datum is one of the shapes (ENC-18) |
| Section 6.1 | Items 6 to 9: the terms declarations, the spends of registrations, the stake distribution and the Mithril totals, and the payout declarations |
| AMT-3 to AMT-6 | A pool leaf exists even when its delegators take all of its amount; pool leaves come before delegator leaves; the total stays within the cap with the carry; an empty period has no leaf of either kind |
| Section 7.1, STM-11, STM-12 | Version 3: `min_share`, delegator leaves, `carry`, and the evidence `pools`, `stake`, `carry_in` and `payouts`, with their relations to the leaves |
| STM-4, STM-5 | Two kinds of leaf and their order; the pool's whole amount, its terms, its fee and what it delegated |
| STM-9, STM-10 | The checker derives the carry too; `min_share` is a parameter |
| ANC-1 to ANC-3 | Anchor version 3 carries the carry digest; a watcher reads version 3 and reports a different carry |
| Section 8 | A delegator leaf is paid where its stake credential chooses |
| Section 9.4 | `ClaimDelegator`, constructor 3, and a new pot script hash |
| CLM-3 | A `Claim` builds a pool leaf only |
| BLD-12 | The reserved kind is `0x03` |
| BLD-13 | The carry in comes from the builder's own file for `period − 1`, across the interim and a registry's first period; `carry_start > first_period` is `bad-parameters` |
| BLD-15 | Step 10 reads the stake (`epoch-range`, `stake-unavailable`, `stake-mismatch`); the terms and payout declarations are read in step 8 |
| REC-5 | The recomputer compares the anchored carry digest with its own |
| DEP-4 | `5 × period_cap = 6 × rate × period_blocks`, refused as `wrong-cap` |
| DEP-6 | The gate covers DEP-13 |
| DEP-9 | `first_period` is right after the last interim period |
| REC-11 | The recomputer reads the payout declarations from its own Cardano source |
| Sections 11, 11.1, 12 | The new vector files, the fixture's stake and payout declarations, and the lanes' rules |

### Added

| Rule | What it says |
|---|---|
| ENC-15 | A stake credential is a tag and a 28-byte hash, ordered by its 29 bytes |
| ENC-16 | The carry digest |
| ENC-17 to ENC-19 | The terms message, the terms datum and the terms address, an output there being unspendable |
| ENC-20 to ENC-22 | The payout message and the COSE structure a stake key signs, the payout datum and the payout address |
| AMT-7 | The pool leaf is the pool's amount less what its delegators get |
| STM-13 | `min_share`, the cap and the carry list, and conservation, checked from the file |
| TRM-1 to TRM-10 | Fee terms in two modes with no ceiling below the whole amount, the default, declaring, landing, validity, a stolen key, the terms in force from the first period three Cardano epochs after they land and the default once every registration that binds them is spent, their data, and why a replayed declaration changes nothing |
| DLG-1 to DLG-12 | A block's Cardano epoch, the active stake and its sources, shares floored once, epochs with no stake, rounding, leaves under `min_share`, `MAX_LEAVES` and the cap with the slots chosen first, the carry, conservation, and what the carry does over many periods |
| AUT-5, DCL-1 to DCL-4 | A delegator leaf is claimed by a withdrawal from its credential and paid to any address |
| BLD-16 to BLD-18 | The delegator claim builder, the terms declaration builder with its window from the finalized head, and the payout declaration builder |
| REC-11, REC-12 | The recomputer's own stake source, Mithril check and terms, and its own carry |
| DEP-13 | The parameters of revision 4 against their sources |
| INT-1 to INT-6 | Section 18: paying delegator leaves from the float to the address the stake key declared; INT-1 is removed |
| OPEN-20 to OPEN-28 | The terms signer, `min_share`, small delegators, the carry's lifetime, Mithril and the division, the interim's cost, registered accounts, the mainnet terms address, a move of the candidate address |
| `terms.json`, `delegators.json` | 89 and 77 vectors |

### 19.1 Lane C: contracts (`cardano/reward-claim/`)

The pot script changes, so its hash, the pot script hash in every claim message and the blueprint change. The registry and treasury scripts keep their code. Tests come first: each item's vectors, or a test named after the rule, fail before the code changes.

1. **`lib/types.ak` (section 9.4).** Add `ClaimDelegator { index: Int, credential: Credential, amount: Int, proof: List<ByteArray>, beneficiary: Address }` as constructor 3 of the pot redeemer, after `Cancel`. Replay the `ClaimDelegator` entries of `plutus-data.json`, and check them and the terms datum entries against `cbor.serialise`.
2. **`lib/leaf.ak` (ENC-2, DCL-2).** A delegator leaf: `0x02 ‖ u32(index) ‖ tag ‖ hash ‖ u64(amount)`, with tag `0x01` for a `VerificationKey` credential and `0x02` for a `Script` credential, and a hash of 28 bytes. Kind `0x03` stays unbuildable. Replay `leaf.json` and `tree.json`.
3. **`validators/pot.ak`, `ClaimDelegator` (DCL-1, DCL-3, DCL-4).** CLM-1, CLM-2, CLM-4 to CLM-7 and CLM-9 as for `Claim`; the credential is a key of `self.withdrawals`; output 1 is at `beneficiary` exactly with at least `amount` of cMATRA. Replay the delegator entries of `claim.json` and the claim entries of `negative.json`: `no-withdrawal` for a claim that withdraws from no credential or from another, and `proof-mismatch` for a pool leaf's proof presented as a delegator claim.
4. **`validators/pot_test.ak`.** Tests named `dcl_*` for each check of item 3, and a `Claim` whose fields would encode a delegator leaf refused (CLM-3).
5. **`mutate.ts`.** Mutants for the withdrawal check, the kind byte, the credential tag and the beneficiary check, each killed by a named test and by the replays.
6. **`measure.ts`.** Measure a `ClaimDelegator` of a pot of 1024 leaves against the lower of the networks' limits (section 2.3).
7. **`README.md`, `plutus.json`.** Rebuild and update the pot hash, the rule table and the vector table (`leaf.json` 15, `tree.json` 7, `claim.json` 10, `plutus-data.json` 26, `negative.json` 99).

### 19.2 Lane B1: statement builder (`tools/reward-statement/`)

1. **`src/encoding.ts` (ENC-2, ENC-15, ENC-16).** The delegator leaf, the reserved kind `0x03`, credentials and the carry digest. Replay `leaf.json`, `tree.json` and the carry digest entries of `delegators.json`.
2. **`src/cardano.ts`, `src/koios.ts` (TRM-3 to TRM-10, ENC-17 to ENC-19).** Read the outputs at the terms address from transaction bytes (MAP-12) up to `T_p`, with the spends of the registrations they name, check each under TRM-6 in its order, and take the terms in force under TRM-8: select from the Cardano epoch of each declaration and of the period's first block, then read the spends of the selected declaration's registrations. Replay the address, message, declaration, in-force and resolve entries of `terms.json`.
3. **A stake source (DLG-1 to DLG-4).** Read `S(P, e)` from cardano-db-sync's `epoch_stake` or yaci-store's, with each block's epoch from its slot, and check each pool's total against the Mithril stake distribution labelled `e − 2`. Refuse with `epoch-range`, `stake-unavailable` and `stake-mismatch` at BLD-15 step 10. Replay the epoch and split entries of `delegators.json`.
4. **`src/amounts.ts` (TRM-1, DLG-5 to DLG-10, AMT-7).** The fee, the split floored once per pool and credential, the selection under `min_share`, `MAX_LEAVES` and the cap with the slots chosen first, and the carry from the builder's own file for `period − 1` (BLD-13). Replay the fee and fees entries of `terms.json`, the select and periods entries of `delegators.json`, and `sequence.json`.
5. **The interim (INT-2 to INT-4, ENC-20 to ENC-22).** Read the outputs at the payout address from transaction bytes, check each under INT-2 in its order, with HSH-4 over the COSE `Sig_structure`, and take each credential's payout address. Replay the payout address, payout message and payout entries of `delegators.json`.
6. **`src/statement.ts`, `src/canonical.ts` (section 7.1, STM-11 to STM-13, ANC-1).** The version 3 file, its evidence and the version 3 anchor with the carry digest. Replay `statement.json`, `statement-file.json` and the statement and statement-file entries of `negative.json`.
7. **`test/fixture.test.ts` (DIF-2).** Answer the stake source, the Mithril check and the INT-2 reader from the fixture's `stake`, `certified` and `payouts`, and require `expected.text` byte for byte.

### 19.3 Lane B2: recomputer and signer (`tools/reward-recomputer/`)

1. Items 1 to 7 of section 19.2, in `reward_recomputer/`.
2. **REC-11.** A stake source of other software than the builder's (yaci-store where the builder runs cardano-db-sync, or the other way round), and the Mithril check as MUST.
3. **REC-12, `reward_recomputer/sequence.py`.** Keep its own statement files from `carry_start` on, and take the carry in from them.
4. **REC-5.** Compare the anchored carry digest with its own before signing.

### 19.4 Lane D: transaction builders, claim CLI and deployment verifier (`tools/reward-claim/`)

1. **`src/plutus.ts`, `src/encoding.ts`.** `ClaimDelegator` and the terms datum. Replay `plutus-data.json` and the address and message entries of `terms.json`.
2. **`src/builders.ts`, BLD-16.** The delegator claim: a withdrawal of the credential's whole reward balance, the pot input, output 0 as DCL-1 requires and output 1 at the beneficiary. Refuse with `not-registered` for an account that is not registered and with `no-drep` for a key-hash account with no DRep delegation, before building. Replay the delegator entries of `claim.json`.
3. **`src/builders.ts`, BLD-17.** The terms declaration: the inline datum, the terms address for `network_id`, and the validity interval from the finalized head that lands it in its period, refusing `no-window`. Replay the window entries of `terms.json`.
4. **BLD-18.** The payout declaration: the payout message, CIP-30 `signData` with the reward address, the checks of INT-2 before building, the sequence one above the credential's greatest valid declaration with the refusal `no-sequence`, and the inline datum at the payout address. Replay the payout address, payout message, payout and payout sequence entries of `delegators.json`.
5. **`src/deployment.ts`, DEP-2, DEP-4, DEP-9, DEP-13.** The pot hash of the revision 4 blueprint; `5 × period_cap = 6 × rate × period_blocks`, refusing `wrong-cap`; `first_period` right after the last interim period; the six parameters of revision 4. Replay the cap entries and the mainnet top-up entry of `deployment.json`.

### 19.5 Lane F: operator documentation

1. **Delegators.** How to claim a delegator leaf with a withdrawal, and what to do first when the stake key is deregistered or has no DRep (AUT-5, OPEN-26). Before a registry exists, how to declare a payout address with the stake key, that nothing is paid until one is declared, and that a stolen stake key can redirect it, for good at sequence `2^32 − 1` (INT-2, BLD-18).
2. **Operators.** How to declare terms with the node's cross-chain key, that they take effect three Cardano epochs after they land, and what a rotated key ends (TRM-3, TRM-7, TRM-8, BLD-17). A stolen cross-chain key can zero the pool's pay (MAP-4), so the runbook rotates at the first sign of theft.
3. **The float's payer.** What it pays, to which address, and what it publishes for DEP-9 (INT-5).
4. **Watchers.** The version 3 anchor and the carry digest (ANC-3).
