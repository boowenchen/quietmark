# Ed25519 on BSC: library choice

## Decision

`contracts/src/lib/Ed25519.sol` = a strict-encoding wrapper (about 100 lines) over the **Smooth Crypto Lib (SCL)** Ed25519 engine, vendored unmodified.

| Item | Value |
|---|---|
| Repository | https://github.com/get-smooth/crypto-lib |
| Commit | `5d261bd33446a6eb974f4478e36ff7dacf924120` (version 0.2.1, 2026-11-17) |
| Licence | MIT (copied to `contracts/src/lib/scl/LICENSE`) |
| Files used | 13 files under `contracts/src/lib/scl/` at their upstream paths; git blob ids equal upstream (`contracts/src/lib/scl/SOURCE.txt`) |
| What we use | `ecGenMulmuladdB4W_core` (uG + vQ, 2-bit joint window), `SCL_EIP6565.ecMulmuladd_edCompress` (Weierstrass result to compressed Edwards with one inversion), `SCL_EIP6565.SHA512_modq`, `SCL_EIP6565.Edwards2WeierStrass`, `SCL_sha512` (assembly SHA-512), curve constants |
| What we add | strict decoding and the verification glue: `verify`, `verifyPrepared`, `decodePublicKey`, `isSmallOrderY` |

## Why this one

| Candidate | Result |
|---|---|
| SCL (get-smooth/crypto-lib) | Maintained (last release 2026-11-17), MIT, Foundry-native, 0.8.x. Earlier engine audited by Veridise (P256, Ed25519) and CryptoExperts (P256). Its own tests cover RFC 8032 and differential checks against the previous engines. Measured here: 293K execution gas for our 209-byte message. |
| chengwenxi/Ed25519 (used by farcaster-solidity) | Apache-2.0, Solidity 0.6, last commit 2021-09-06, plain-Solidity SHA-512 (about 1M gas per the farcaster-solidity README). Porting to 0.8 needs `unchecked` blocks around its wrap-around arithmetic. Not used. |
| Others found in the search (Rainbow Bridge's Ed25519, FreshCryptoLib's older `FCL_eddsa.sol`) | Not evaluated further: FCL is the predecessor of SCL by the same team; SCL is its maintained successor. |

The SCL `Verify_LE` function itself is not called: it is a `public` library function (needs linking), takes the pre-computed extended key, rejects nothing about R except by comparison, and accepts some degenerate cases (below). The wrapper calls SCL's internal functions, so C1 is one contract with no linked library (12.3 KB runtime).

## Strict rules enforced by the wrapper

| Rule | Where | Test |
|---|---|---|
| Signature is exactly 64 bytes | `verify`, C1 `_witnessSigned` | Wycheproof `TruncatedSignature`, `SignatureWithGarbage`; C1 63/65/0-byte cases |
| 0 < S < L (S read little endian) | `verifyPrepared` | Wycheproof `SignatureMalleability`; `test_rejects_S_not_below_L` (S+L, L, 2^256-1, 0) |
| R canonical (y < p) | `verifyPrepared` | all 19 values y in [p, 2^255) with both sign bits |
| R not of small order (8 points) | `verifyPrepared` | all 8 encodings; `test_weak_key_with_small_order_R_rejected` |
| A canonical (y < p), on the curve, sign bit consistent | `decodePublicKey` | 38 non-canonical encodings, y = 2 off curve, x = 0 with sign bit |
| A not of small order, A in the prime-order subgroup ([L]A = O) | `decodePublicKey` | 8 small-order points; live key plus the order-2 point; Wycheproof `SmallOrderPublicKey` and `MixedOrderPublicKey` |
| Cofactorless equation, compared as canonical encodings: R == [S]B - [k]A | `verifyPrepared` | RFC 8032, Wycheproof valid set, differential set |

Accepted set: a subset of RFC 8032 section 5.1.7. It also rejects S = 0 and R = identity, which an honest signer produces with probability about 2^-252.

Cross-check with the verifier the official SDK 0.9.8 uses (`@noble/curves` 2.5.1, `ed25519.verify(..., { zip215: false })`, `fixtures/sol/gen/noble_crosscheck.mjs`, output `noble-crosscheck.txt`): 575 of 596 verdicts agree (Wycheproof, differential, RFC 8032, live). The 21 differences are all Wycheproof `MixedOrderPublicKey` vectors marked "acceptable": noble accepts them, this library rejects keys outside the prime-order subgroup. C1's key is fixed at deployment and is checked to be in the subgroup, so this policy difference cannot affect C1.

Why the small-order R check matters beyond hygiene: SCL's engine returns the point at infinity for "weak" keys A = ±c·B, c in {1, 2, 3, 1/2, 3/2, 1/3, 2/3} (its ADR-3), and infinity compresses to `0x00…00`, which is the encoding of an order-4 point. Without the check, R = `0x00…00` with any S verifies under A = B. The production witness key is not such a key (it verifies the live signatures), and the check closes the case for any key.

## Results (from `forge test`, see `forge-test.log`)

| Set | Count | Result |
|---|---|---|
| RFC 8032 section 7.1 (TEST 1, 2, 3, 1024, SHA(abc)) | 5 | all accepted; each re-signed by Node and compared; one-bit change rejected |
| Wycheproof `testvectors_v1/ed25519_test.json` (C2SP, commit `cb2308fa39a7451e03405ef4796d62dc9924d82d`) | 210 | 117 valid accepted, 64 invalid rejected, 29 "acceptable" (small-order and mixed-order keys) rejected by policy; 0 mismatches |
| Differential vs Node/OpenSSL (64 keys, messages 0..300 bytes; R, S, message, key bit flips; S+L) | 380 | 0 mismatches (64 accepted) |
| Live witness response, size 17,024 (key `598165a1…a11101`) | 1 | accepted; bit flips in message (every 13th byte) and signature (fuzzed bit) rejected |
| Fuzz: arbitrary key, R, S, message | 512 runs | never accepted, never reverted |

## Gas (BSC testnet fork, see `gas.md`)

| Call | Execution gas | Transaction gasUsed |
|---|---:|---:|
| `verifyPrepared` (key decoded once, as in C1), 209-byte witness message | 292,795 | 320,103 |
| `verify` (decodes and subgroup-checks the key every call) | 437,768 | 464,332 |

Message cost: the hash input is R ‖ A ‖ M = 273 bytes, three SHA-512 blocks. Optimizer runs 1,000,000 instead of 200 save about 11K gas (4%) for +3 KB of code; left at 200 because the shared Foundry profile also has to compile the generated ZK verifier.

## Residual risk

SCL's own README (ADR-7) states that the rewritten engines and the assembly SHA-512 (0.1.0 and later) are outside the CryptoExperts and Veridise audits and the Formal Land proofs; SCL checks them against its previous engines and a Python oracle. Our evidence for the code we ship is the test table above. If the final red team wants audited code only, the previous engine (SCL `test/ref`) can replace `ecGenMulmuladdB4W_core` at roughly +300K gas per verification (SCL's figures for a one-block message: 506K for the previous engines, 211K now).
