# Static analysis of `contracts/src`

## Slither 0.11.6

Command (from `contracts/`): `slither . --filter-paths "lib/forge-std|test/|script/"` → `slither.txt`.
83 results: 21 in our code (`WitnessedLogClient.sol`, `IWitnessedLogClient.sol`, `lib/Ed25519.sol`, `lib/RFC6962.sol`, `lib/WitnessPayload.sol`), the rest in the vendored, unmodified SCL files. No high or medium impact finding in our code.

| Detector | Where | Count | Disposition |
|---|---|---:|---|
| incorrect-equality (medium, "dangerous strict equality") | `submitHead`: `size == latest.size`, `latest.size == 0` | 2 | **Accept, false positive.** The detector targets balance/timestamp equality; these are tree sizes and the equality is the intended rule (SPEC §5 step 3; empty-tree case). |
| timestamp (low) | `submitHead`, `verifyInclusion` | 2 | **Accept, false positive.** The flagged comparisons are on tree sizes, roots and the head count; Slither taints them because the `Head` struct also stores `block.timestamp`. No decision depends on time. |
| assembly (informational) | constructor and `_origin` (origin packing), `Ed25519.verify` (reading R, S), `Ed25519.expmod` (modexp precompile), `RFC6962.leafHash`/`nodeHash` (SHA-256 precompile), `WitnessPayload.message` | 8 | **Accept.** All blocks are `memory-safe`; precompile calls revert on failure; the payload encoder is checked byte for byte against two independent encoders (250 Python vectors, 512 fuzz runs against Foundry's Rust encoders) and the live payload. |
| naming-convention (informational) | `WITNESS_KEY` and the other immutables | 7 | **Accept.** Upper case for immutables; `WITNESS_KEY` is the name in SPEC §5. |
| pragma / solc-version (informational) | our files pin `0.8.30`; vendored SCL uses `>=0.8.19 <0.9.0` | 2 | **Accept.** The project compiles everything with solc 0.8.30 (`foundry.toml`); vendored pragmas left unmodified. |

Earlier run, fixed: `unindexed-event-address` on `Equivocation(…, address reporter)` → `reporter` is now `indexed`; `solc-version` on the interface's `^0.8.20` → pinned to `0.8.30`.

Vendored SCL (62 results, not modified, dispositions for the record):

| Detector | Count | Disposition |
|---|---:|---|
| assembly | 17 | Engine and SHA-512 are assembly by design (SCL ADR-1, ADR-5). |
| naming-convention | 26 | Upstream style. |
| dead-code | 8 | Unused helpers (`SqrtMod`, `nModInv`, `ec_isOnCurve`, unused Yul helpers); not reached by our code. |
| uninitialized-local (3), divide-before-multiply (1), too-many-digits (4) | 8 | All in `external/sha512/Sha2Ext.sol` and `LibBytes.sol`, the legacy SHA-512 that SCL keeps for reference; imported by `libSCL_EIP6565.sol` but never called on our path (we use the assembly `SCL_sha512.sha512`, checked by every Ed25519 vector). The flagged patterns are intended (Solidity zero-initialises locals; block-length rounding). |
| write-after-write | 2 | `ecMulmuladd_edCompress` reuses `X`, `Y` from the engine output; intended. |
| cyclomatic-complexity | 1 | `ecGenMulmuladdB4W_core`, the engine. |

## forge lint (Foundry 1.8.6)

Command: `forge lint src` → `forge-lint.txt` (vendored SCL is excluded in `foundry.toml` for build-time linting but included in this run).

| Lint | Where (ours) | Disposition |
|---|---|---|
| reentrancy-events | 3 `emit`s in `WitnessedLogClient` | **Accept, false positive.** The only external calls are `staticcall`s to the SHA-256 and modexp precompiles; no contract code runs. |
| require-revert-in-loop | `RFC6962.nodeHash` | **Accept.** The revert fires only if the SHA-256 precompile call fails (out of gas). |
| unsafe-typecast | `uint64(block.timestamp)` (2) | **Fixed** with an inline justification; timestamps fit in 64 bits. |

The vendored files' lints (type casts and `abi.encodePacked` in the legacy `Sha2Ext`, shorthand `uint`) are left as upstream.

## Aderyn

See the "Aderyn" note at the end of `README.md` in this folder: it did not install cleanly on this machine.
