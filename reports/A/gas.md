# C1 gas, measured on a local fork of BSC testnet (chain 97)

## Setup

- `anvil --fork-url https://bsc-testnet-rpc.publicnode.com --fork-block-number 149165076 --chain-id 97 --port 8611` (anvil 1.8.6, default hardfork).
- Contracts: solc 0.8.30, optimizer 200 runs, `evm_version = prague`, no via-IR.
- Run: `forge script script/LiveForkRun.s.sol --rpc-url http://127.0.0.1:8611 --broadcast --unlocked --sender 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 --slow` (from `contracts/`), log in `fork-live-run.log`; table below from `node script/fork-gas-table.mjs broadcast/LiveForkRun.s.sol/97/run-latest.json http://127.0.0.1:8611`, which re-reads every receipt from the node.
- Precompile pricing on the fork equals BSC testnet today: `ModexpProbe.sol` (this folder) run with `eth_call` on both returns 4,185 gas for one 32-byte modexp (EIP-7883 pricing) and 217 for one SHA-256 of 65 bytes, on BSC testnet (publicnode, block 149,165,076 era) and on the fork alike. The engine uses modexp for its two field inversions, so this matters.

## Headline numbers

| What | Execution gas | Transaction gasUsed | Notes |
|---|---:|---:|---|
| Ed25519 verify of the real witness message (209 bytes), key decoded once (the C1 path) | **292,795** | 320,103 | `Ed25519Harness.verifyPrepared`; live response for size 17,024 |
| Ed25519 verify incl. key decoding and subgroup check | 437,768 | 464,332 | `Ed25519Harness.verify`; C1 pays decoding once, in its constructor |
| `submitHead` with the live witness head 17,024 → 17,076 and its real 4-hash consistency proof | **370,589** | **396,449** | signature + payload rebuild + proof + two new storage slots + event |
| `verifyInclusion` at depth 15 (leaf 0 of the 17,024 head, 15-hash path) | **17,860** | 47,652 | sent as a transaction to measure; C3 calls it as a view |
| Deploy C1 | — | 3,040,256 | 12,343-byte runtime; constructor decodes and subgroup-checks the witness key |

Execution gas = gasUsed − 21,000 − calldata gas (− 32,000 and initcode words for a deployment). EIP-7623's calldata floor did not bind for any of these transactions.

## All transactions of the run

| # | transaction | gasUsed (receipt) | calldata gas | execution gas | status | tx hash (local fork) |
|---|---|---:|---:|---:|---|---|
| 1 | deploy WitnessedLogClient | 3,040,256 | 294,292 | 2,691,784 | 0x1 | `0xcd958b3bdcefd651d21c176dfc6703122de4fba9796925a911a13a6588e5594e` |
| 2 | WitnessedLogClient.submitHead | 396,449 | 4,860 | 370,589 | 0x1 | `0xf1c4811475f052cb1d43cc658a66ec6389b2cf1f6f63693ffe86ec9420d7de58` |
| 3 | deploy Ed25519Harness | 2,105,659 | 150,860 | 1,901,203 | 0x1 | `0x0440eedd352b3168eed40d436b4873d3f8008f30051d2db725dbeea98cb06be6` |
| 4 | Ed25519Harness.verifyPrepared | 320,103 | 6,308 | 292,795 | 0x1 | `0x1590ede517ff07d627d87a1629d228e95ecb6dd55d1857402af25e6d7e48bba9` |
| 5 | Ed25519Harness.verify | 464,332 | 5,564 | 437,768 | 0x1 | `0xb73bdf3de9b48259001cea387e9dcd572fc44cedd7c68043f452d534e5966922` |
| 6 | WitnessedLogClient.verifyInclusion | 47,652 | 8,792 | 17,860 | 0x1 | `0xfa62514745c15340e9fedffe4a5595898f8f6fe152fc9683328aa59adcf3817f` |

These are local-fork transactions (not on BSC testnet). After the run, on the fork: `headCount() = 2`, `head(1) = (17076, 0xa4a32bf1…efd872)`, `frozen() = false`.

## What dominates submitHead

The Ed25519 verification measured alone is 292,795 execution gas (row 4), about 79% of `submitHead`'s 370,589. Two new storage slots (root; size and acceptedAt packed) cost 2 × 22,100 under EIP-2929/2200. The payload rebuild costs about 12,500 gas measured as a separate external call (`witnessMessage`, in-test), and each proof hash is one SHA-256 precompile call (217 gas measured, plus loop overhead).

## Options not taken

- Optimizer runs 1,000,000: about −11K gas per verification (−4%), +3 KB code. Not set because the Foundry profile is shared with the generated ZK verifier (work order B), whose size limit is tighter.
- SCL's pre-rewrite engine (the code line its audits covered, kept in SCL's `test/ref`): about +300K gas per verification (SCL's own figures for a one-block message: 506K before the rewrite, 211K after; see `ed25519-choice.md`).
