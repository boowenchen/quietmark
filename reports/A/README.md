# Work order A — C1 WitnessedLogClient: evidence index

Every result below has the command that produced it (run from `contracts/` unless noted) and its saved output.

| Result | Command | Output |
|---|---|---|
| Full test suite | `forge test` | `forge-test.log` |
| Gas on a chain-97 fork (Ed25519 verify, live `submitHead`, `verifyInclusion` depth 15) | see `gas.md` (anvil fork on port 8611, `forge script script/LiveForkRun.s.sol …`, `node script/fork-gas-table.mjs …`) | `gas.md`, `fork-live-run.log`, `fork-gas-table.md` |
| Same precompile prices on the fork and on BSC testnet | `eth_call` of `ModexpProbe.sol` initcode on both | `gas.md` (setup) |
| Ed25519 library choice and strict rules | — | `ed25519-choice.md` |
| Ed25519 verdicts vs the SDK's verifier (`@noble/curves`, `zip215: false`) | `node fixtures/sol/gen/noble_crosscheck.mjs <noble>/ed25519.js` (repository root) | `noble-crosscheck.txt` |
| Live witness head and tiles (4 requests to public NEAR Intents endpoints) | `node fixtures/sol/gen/live_head.mjs` (repository root) | `live-fetch.log`, `fixtures/sol/live/head-17076.json`, `fixtures/sol/live/log-17076/` |
| Deliberate-break checks | `python script/mutation_check.py ../reports/A/mutation.md` | `mutation.md`, `mutation-run.log` |
| Static analysis | `slither .` (and Aderyn, see `static-analysis.md`) | `slither.txt`, `static-analysis.md` |

Fixture generators (repository root): `node fixtures/sol/gen/ed25519_vectors.mjs`, `python fixtures/sol/gen/merkle_vectors.py`, `python fixtures/sol/gen/payload_vectors.py`, `node fixtures/sol/gen/mock_heads.mjs`. All are deterministic except `live_head.mjs`, which fetches the current live head.

## For work order D

- Interface: `contracts/src/IWitnessedLogClient.sol` (C1 implements it; events and custom errors are declared there). C3 needs `verifyInclusion(headIndex, leafIndex, entry, path)`, `frozen()`, `head(i)` → `(size, root, acceptedAt)` and `headCount()`; `acceptedAt` never decreases with the index, which the revocation clock relies on.
- Deployment: `forge script script/DeployC1.s.sol --rpc-url <rpc> --broadcast …`; defaults are the production origin, witness key and the 17,024 checkpoint; override with `C1_ORIGIN`, `C1_WITNESS_KEY`, `C1_INITIAL_SIZE`, `C1_INITIAL_ROOT`; `C1_OUT=deployments/<name>.json` writes the address.
- Mock log for fork tests: `fixtures/sol/heads/mock.json` (test witness key from a public seed, origin `mock.quietmark.test/log`, heads at 19 sizes of two forked trees, all consistency proofs) and its loader `contracts/test/utils/MockHeads.sol`. Work order C's mock log is the canonical one; this set exists so C1 could be tested before C reports.

## Interface decisions where SPEC §5 is silent, and deviations

| Item | Decision | Why |
|---|---|---|
| `ORIGIN` "immutable" | Strings cannot be `immutable`; stored as two immutable words plus a length, 1–64 bytes of printable ASCII without `"` or `\` (checked in the constructor), readable with `origin()` | the production origin (27 bytes) fits; no JSON escaping is ever needed, so the rebuild stays byte-exact |
| `witnessSig` type | `bytes` that must be exactly 64 bytes (R ‖ S) | same as the witness response after base64 decoding |
| Ed25519 acceptance | strict subset of RFC 8032 (see `ed25519-choice.md`): also rejects S = 0, small-order R, and public keys outside the prime-order subgroup | honest signatures always pass; the SDK's verifier agrees on 575/596 vectors, the 21 differences are mixed-order keys, which C1's fixed key cannot be |
| Equal size in `submitHead` | after the signature check: same root and an empty proof → no-op returning the latest index; different root → `RootMismatch` | SPEC step 3; the empty-proof rule keeps calldata canonical |
| Initial checkpoint of size 0 | allowed only with the empty-tree root; the next head then needs an empty proof | mirrors the SDK's `verifyCheckpointContinuation` |
| `RFC6962.verifyConsistency(0, n, …)` | returns false | the SDK rejects a proof from the empty tree as meaningless; C1 handles an empty previous head itself |
| `verifyInclusion` | returns false (no revert) for an unknown head index; does not read `frozen` | C3 checks `frozen()` itself (SPEC §7 step 2) |
| `reportEquivocation` | reverts with `Frozen` once frozen, `SameRoot` for equal roots; needs no accepted head at that size | frozen is terminal |
| Extra views and events | `latestHead()`, `origin()`, `witnessMessage(nonce, size, root)`; events `HeadAccepted(index, size, root, nonce)` (also for the initial head, nonce 0) and `Equivocation(size, rootA, rootB, reporter)` | relayer and explorer need them |
| `fixtures/live/log-17024/` | copied as WO-A step 3 asks; WO-C step 6 copies the same files to the same path, so the merge sees identical blobs | — |
| Root `.gitmodules` | forge-std v1.18.0 as a submodule at `contracts/lib/forge-std` | Foundry needs it; it is the only file outside A's paths |
| OpenZeppelin | not installed | C1 does not use it; work order D adds v5.7.0 for C3 |
| Compiler profile | solc 0.8.30, optimizer 200 runs, `evm_version = prague` | shared with B's generated verifier (size-sensitive) |

## Aderyn

Not run: it did not install cleanly on this machine (Windows, Rust 1.100.1 stable), so the WO's condition was not met.

| Channel | Result |
|---|---|
| npm | `aderyn` on npm is an unrelated placeholder package; `@cyfrin/aderyn` does not exist |
| crates.io | `cargo install aderyn` → "it has been yanked from registry crates-io" (only 0.0.0 is listed) |
| GitHub release `aderyn-v0.6.8` (2026-01-22) | assets are checksums and a shell installer only; no Windows binary |
| Source build of tag `aderyn-v0.6.8` | `aderyn_driver` fails: `error[E0554]: #![feature] may not be used on the stable release channel` (needs a nightly toolchain) |

Options if the S3 session wants it: run Aderyn in a Linux CI job (`cyfrinup`), or build with a nightly Rust toolchain.
