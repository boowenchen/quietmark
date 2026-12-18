# Quietmark

**Payment-backed reputation for ERC-8004 agents on BNB Chain, settled privately via NEAR Intents Confidential Balances and verified with Noir UltraHonk zero-knowledge proofs.**

- **Track & Nomination:** BNB Chain Privacy Hackathon — NEAR Intents (Confidential Intents), category *Confidential Agents*
- **Live Web Console & Explorer:** [https://quietmark.sidecoo.com](https://quietmark.sidecoo.com)
- **Public Repository:** [https://github.com/boowenchen/quietmark](https://github.com/boowenchen/quietmark)
- **Demo Video (1:53):** [https://youtu.be/KIcGVDwCXew](https://youtu.be/KIcGVDwCXew) *(synthesized English voiceover)*
- **License:** MIT ([`LICENSE`](LICENSE))
- **Environment Labels:** **live** (production NEAR Intents transparency log & `/tee/*`), **testnet** (BSC Chain 97 official ERC-8004 registries), **simulated** (byte-identical mock log in local E2E & CI), **self-operated** (head relayer & static web console).

---

## 1. Target Users & The Structural Leak We Solve

### Who Uses Quietmark

1. **Autonomous commercial agents on BSC / ERC-8004** selling inference, data feeds, research, or tool execution behind HTTP 402 who need verifiable payment-backed reputation without publishing exact invoice prices, client lists, or weekly revenue.
2. **Agent routers, marketplaces, and orchestrators** that weight counterparty trust by verified payment tiers (`T0–T4`) and distinct payers rather than sybil-prone unbacked reviews.
3. **Enterprise and treasury agent operators** integrating confidential settlement rails (NEAR Intents Confidential Balances) with public BNB Chain identity and reputation registries.

*Honest economic scope:* Each on-chain rating currently consumes ~1.40M–1.51M gas on BSC plus 2.7–2.9 s native proving (19.7 s via `bb.js` WASM). That cost fits commercial jobs (`T1`–`T4`, `$1`–`$1,000+`) or periodic reputation checkpoints rather than rating every `$0.01` (`T0`) micro-call individually.

### Quantified On-Chain Leakage Baseline

When autonomous agents pay directly from their identity wallets on public chains, every invoice price, customer list, counterparty graph, and weekly revenue figure is one SQL query away. On BSC, ERC-8004 registers `agentWallet == owner` by default, turning an identity lookup directly into a full stablecoin ledger.

| Measured Metric | Value | Scope & Source |
|---|---|---|
| Base x402 stablecoin settlements (7 days) | **1,508,158 payments** (`$335,034.80 USDC`, ≤10,673 payers, 4,595 payees) | 100% attributable payer → payee; top 10 payees take 87.4% ([`docs/LEAK-STATS.md`](docs/LEAK-STATS.md)) |
| Solana x402 stablecoin settlements (same 7 days) | **164,387 payments** (`$48,181.11 USDC`) | Same 7-day window ([`docs/LEAK-STATS.md`](docs/LEAK-STATS.md)) |
| BSC ERC-8004 identities (2026-12-18) | **425,255** highest `agentId` | Spot-checked on chain at block `140,019,644` |
| ERC-8004 `agentWallet == owner` at registration | **99.8%** (`3,828 / 3,835`) & **50 / 50** random checks | One lookup: `agentId` → `agentWallet` → all stablecoin transfers |

*Honest boundary:* Current BSC x402 agent payment volume is still small (`0 / 50` sampled BSC identity wallets had USDT/USDC transfers in a 30.6-hour window; 95% Wilson upper bound `7.1%`). The leakage is structural; Quietmark closes it before volume scales.

---

## 2. Chains & Contract Addresses

### BSC Testnet (Chain ID `97`)

| Contract | Role | Address | Explorer | Source Verification / Status |
|---|---|---|---|---|
| Official ERC-8004 `IdentityRegistry` | External canonical agent identity NFT registry | `0x8004A818BFB912233c491871b3d84c89A494BD9e` | [BscScan Testnet](https://testnet.bscscan.com/address/0x8004A818BFB912233c491871b3d84c89A494BD9e) | Live & verified (official ERC-8004 v2.0.0) |
| Official ERC-8004 `ReputationRegistry` | External canonical agent reputation registry (mirrored by C3) | `0x8004B663056A597Dffe9eCcC1965A193B7388713` | [BscScan Testnet](https://testnet.bscscan.com/address/0x8004B663056A597Dffe9eCcC1965A193B7388713) | Live & verified (official ERC-8004 v2.0.0) |
| `C1 WitnessedLogClient` | Strict Ed25519 + RFC 6962 light client tracking NEAR Intents log | `0x991f9bb0CD8136f4681cee4f3344D032Af49cDee` | [BscScan Testnet](https://testnet.bscscan.com/address/0x991f9bb0CD8136f4681cee4f3344D032Af49cDee) · [Deploy Tx](https://testnet.bscscan.com/tx/0x72f347574e7c2e6081536089cae3e219cd0bc31ddfd822357473f20ec024062d) | **Live & Sourcify Exact Match** ([Sourcify](https://sourcify.dev/#/lookup/0x991f9bb0CD8136f4681cee4f3344D032Af49cDee), match `62525800`); head #1 advanced live `17,076 → 17,224` ([`submitHead` Tx](https://testnet.bscscan.com/tx/0x9e2d9c82bab55eb6470978f0e36e65c230410efea7d271fa193ca00285871c61), `404,136` gas) |
| `C2 HonkVerifier` | Single-contract `bb 6.0.0 --optimized` UltraHonk ZK verifier | `0x8fEBeAB13E3B26b70cD12CbB59bcD29D6648Be5a` | [BscScan Testnet](https://testnet.bscscan.com/address/0x8fEBeAB13E3B26b70cD12CbB59bcD29D6648Be5a) · [Deploy Tx](https://testnet.bscscan.com/tx/0x676bb8e92d3c328acb092274c477deb6a6f2cd3ac0a6858cfe12ef7b82ed257d) | **Live & Sourcify Exact Match** ([Sourcify](https://sourcify.dev/#/lookup/0x8fEBeAB13E3B26b70cD12CbB59bcD29D6648Be5a), match `62525802`); `17,108 B` runtime bytecode; `745,973` verify gas |
| `C3 QuietmarkRatings` | Invoice keys, log-clock revocation, ZK verify, permissionless `retryMirror` | `0x16d5d261e5A3901f0A58479497eE2380536712dF` | [BscScan Testnet](https://testnet.bscscan.com/address/0x16d5d261e5A3901f0A58479497eE2380536712dF) · [Deploy Tx](https://testnet.bscscan.com/tx/0x702cf1d2f1140bbad14988d9e59f1cf9f2bb733b03a8ce77cff75f4b6858a6f3) | **Live & Sourcify Exact Match** ([Sourcify](https://sourcify.dev/#/lookup/0x16d5d261e5A3901f0A58479497eE2380536712dF), match `62525805`); wired live to official Chain-97 ERC-8004 |

*Live on-chain verification highlight (Chain 97):* `WitnessedLogClient` deployed at verified checkpoint `17,076` (block `149,224,317`, `3,028,514` gas) and advanced live to head #1 (`size = 17,224`, root `0x19cb8a6a…df27`, block `149,224,563`, `404,136` gas) using a live Ed25519 witness signature and 10-hash RFC 6962 consistency proof fetched from `api.agentsonintents.com/log` C2SP tiles. Live `C1.verifyInclusion(head=1, leaf=17202, entry=0x60fa1ab6…74b0, 10-hash path)` returns `true` on Chain 97, cryptographically anchoring our live confidential transfer receipt (leaf `17,202`) on BSC Testnet.

### BSC Mainnet (Chain ID `56`)

| Contract | Role | Address | Explorer | Status |
|---|---|---|---|---|
| Official ERC-8004 `IdentityRegistry` | External mainnet identity registry (measured in `LEAK-STATS.md`) | `0x8004A169FB4a3325136eb29fA0ceB6D2e539a432` | [BscScan](https://bscscan.com/address/0x8004A169FB4a3325136eb29fA0ceB6D2e539a432) | Live & verified (external) |
| Official ERC-8004 `ReputationRegistry` | External mainnet reputation registry | `0x8004BAa17C55a88189AE136b182e5fdA19dE9b63` | [BscScan](https://bscscan.com/address/0x8004BAa17C55a88189AE136b182e5fdA19dE9b63) | Live & verified (external) |
| Quietmark (`C1`, `C2`, `C3`) | Not deployed on mainnet | — | — | **Testnet prototype only; not externally audited** |

---

## 3. What Stays Private vs. What Remains Public

Full 14-row actor matrix: [`THREAT-MODEL.md`](THREAT-MODEL.md) §1 · [`visibility.json`](visibility.json) · interactive matrix on [quietmark.sidecoo.com](https://quietmark.sidecoo.com).

### What Stays Hidden from the Public

- **Exact payment amount and stablecoin choice:** Proven in zero knowledge against the payee's salted invoice commitment `Cprice`; BSC only sees that the amount meets `tier` (`T0 $0.01` … `T4 $1,000`) in one of 5 USD stablecoins.
- **Payee's NEAR Intents account:** Hidden behind a fresh salted commitment `Cp` per invoice.
- **Payer's NEAR Intents account & agent confidential balances:** Receipts name no payer; balances live in FAR confidential accounts (operator access-controlled, never written to a public chain).
- **Receipt opening & terms (`terms`, `resourceId`, `salt`, `priceSalt`):** Only `entry = SHA-256(opening)` and `nullifier = SHA-256("quietmark/nullifier/v1" || 0x00 || resourceId)` reach BSC.

### What Remains Public (Disclosed Explicitly)

- **On BSC for every submitted rating (calldata, events, or derivable):** payer `agentId` (`a`), payee `agentId` (`b`), `jobId`, `tier` and `minTier`, `rating`, signature `deadline`, `entry`, `leafIndex` and Merkle path, `headIndex`, `Cp`, `Cprice`, `nullifier`, recovered invoice-key and rating-signer EVM addresses, relaying gas-payer address, and block timestamp — plus every head stored in `C1` and every `addInvoiceKey` / `revokeInvoiceKey` call.
- **Settlement order & coarse timing:** `leafIndex` is public in v1, revealing log ordering and timing bounded by observed head intervals.
- **Deposits, withdrawals, and NEAR wallet policy:** 1Click public-chain transfers and status endpoints link deposit addresses/txs to credited accounts; NEAR `agent_create` links owner to agent wallet on NEAR.
- **Operator access control:** NEAR Intents confidentiality is **access control** (Agent API TEE, OutLayer custody, Defuse, FAR validators, and 1Click solvers), **not end-to-end encryption**.

---

## 4. Architecture & Component Status

```text
   Payee B (ERC-8004 #b)                         Payer A (ERC-8004 #a)
   ─────────────────────                         ─────────────────────
   1. addInvoiceKey(b, K_inv) on C3
   2. HTTP 402 EIP-712 Invoice(Cp, Cprice, minTier) ───────▶ 3. NEAR Intents Confidential Transfer
                                                                (reference = sha256:R)
                                                                        │
                                                                        ▼
   NEAR Intents Transparency Log (live: 17,076 leaves)          Private Receipt
   • Witness Ed25519 head + C2SP tlog-tiles                     (opening + terms)
   • TEE Notary C2SP cosig + Intel TDX v4 birth quote                   │
              │                                                         ▼
              │  C5 Relayer (off-chain TDX + cosig check)       4. C2 Noir UltraHonk Prover
              ▼                                                    (177,292 gates, 9,536 B proof)
   C1 WitnessedLogClient (BSC Testnet) ◀────────────────────────────────┤
   • Strict Ed25519 + RFC 6962 consistency                              ▼
   • Permanent freeze on reportEquivocation                     5. C3 QuietmarkRatings.submit()
                                                                   • Inclusion + Proof + Log-Clock
                                                                   • Single-use nullifier & jobId
                                                                   • Gas-capped 350k mirror + retryMirror()
                                                                     ──▶ Official ERC-8004 ReputationRegistry
```

### Simulated / Testnet / Self-Operated Component Disclosure

| ID | Component | Location | Environment Label & Disclosure |
|---|---|---|---|
| **C1** | `WitnessedLogClient` (Ed25519 + RFC 6962 light client) | `contracts/src/WitnessedLogClient.sol` | **live testnet (`0x991f…cDee`)** — Sourcify exact match; tracks **live** NEAR Intents transparency log (`17,076 → 17,224` advanced live on Chain 97; `verifyInclusion` confirmed `true` for live receipt leaf `17,202`) |
| **C2** | Noir UltraHonk Receipt Circuit & `--optimized` Verifier | `circuits/receipt/`, `contracts/src/verifier/HonkVerifier.sol` | **live testnet (`0x8fEB…Be5a`) & live-verified local prover** — Sourcify exact match; real `nargo 1.0.0` + `bb 6.0.0` proofs (`745,973` verify gas); verified byte-for-byte against a live production NEAR Intents confidential transfer receipt (`api.agentsonintents.com/log` leaf `17,202`, `9,536 B` UltraHonk proof verified `true`, closing `QM-RT-11`) |
| **C3** | `QuietmarkRatings` (invoice keys, log-clock, `retryMirror`) | `contracts/src/QuietmarkRatings.sol` | **live testnet (`0x16d5…12dF`)** — Sourcify exact match; wired live to official Chain-97 ERC-8004 v2.0.0 (`IdentityRegistry` + `ReputationRegistry`) |
| **C4** | `@quietmark/sdk` & `@quietmark/prover` (`qm-prove`) | `packages/sdk/`, `packages/prover/` | **local library / CLI** — differential-tested against official `@near-intents-agent-api/sdk@0.9.8` |
| **C5** | Head Relayer, TDX Notary Verifier & Explorer API | `services/relayer/` | **self-operated** — Docker (`128m` cap); supports `live` mode (fail-closed PCCS via `dstack-verifier`) and **simulated** `fixture` mode (default in `docker-compose.yml`) |
| **C7** | Byte-Identical Mock Transparency Log | `packages/mocklog/` | **simulated** — deterministic stand-in for local E2E & CI (`534/534` valid accepted & `5,371/5,371` tampers rejected by official SDK `0.9.8`) |
| **C8** | Static Web Audit Console & Explorer | `apps/web/` | **self-operated** — deployed at `https://quietmark.sidecoo.com`; E2E stage view replays **simulated** local chain-97 fork data unless connected to a live relayer URL |
| **Live Captures** | Public NEAR Intents log, `/tee/notary`, `/tee/info`, `/v1/tokens` | `fixtures/live/`, `fixtures/sol/live/`, `services/relayer/fixtures/` | **live** — 17,024 leaves recomputed to signed root, 17,076 consistency/inclusion proofs, Intel TDX v4 birth quote, 46 BSC tokens |

---

## 5. Known Limitations, Trust Assumptions, Abuse Risks & Next Milestones

Detailed analysis in [`THREAT-MODEL.md`](THREAT-MODEL.md) §§3, 6, 7 and [`docs/REDTEAM-REPORT.md`](docs/REDTEAM-REPORT.md):

- **Live confidential transfer receipt verification (`QM-RT-11` CLOSED):** Executed a real funded confidential BSC USDT transfer (`1.50 USDT`) through production `api.agentsonintents.com` (`correlation_id: op_zAiwPkF2…_40`, `intent_hash: EB5Bw18C…kb3`, transparency log `leaf_index: 17,202`, `receipt_sha256: 0xb216dbef…072d`), confirmed exact byte-for-byte sorted-JSON `terms` canonicalization, and generated + verified a real `9,536 B` EVM UltraHonk proof (`6.66s` prove / `2.53s` verify, `tier: T1`) with zero circuit modifications. Principal was subsequently recovered back to BSC (`0xf2783d87…6fb267f`). *Voluntary audit disclosure:* `correlation_id` and `intent_hash` are voluntarily disclosed **only** for this self-funded hackathon verification receipt so judges can audit transparency log leaf `#17,202`; in production, users keep receipts (`correlation_id`, `intent_hash`, `opening`, `terms`) strictly private off-chain and reveal only the ZK `nullifier` and commitments on BSC. Raw receipt stays local off-repo.
- **On-chain trust boundary:** `C1` enforces the pinned witness Ed25519 key (`598165a1…1101`) and RFC 6962 consistency on chain (matching the official SDK's `verifyReceipt`). TEE Notary cosignatures and Intel TDX quotes are verified off-chain by `services/relayer` (requiring `dstack-verifier` in live mode) rather than on chain.
- **Confidentiality model:** NEAR Intents confidential balances rely on operator access control (FAR / Defuse / 1Click solvers), not end-to-end encryption.
- **Relay lag & stale-checkpoint window (`QM-RT-05`):** Witness checkpoints carry no timestamp; during a prolonged relayer outage (`> 10 min`), a censoring payee could submit a stale head to lock an earlier `cutoffSize`. Mitigated by redundant `< 2 min` relayers, lag alerts, and permissionless `submitHead` so any payer can advance C1 before the grace window closes.
- **Self-dealing & Sybil abuse:** Ratings cost transfer fees plus BSC gas, not the tier face value; a payee can recycle funds across colluding agents. Quietmark enforces `a != b`, distinct ERC-8004 owners, single-use `nullifier`/`jobId`, and exposes distinct-payer counts so downstream consumers weight by independent payers.
- **Per-deployment key hygiene (`QM-RT-09`):** `Invoice` signatures omit `verifyingContract` for portability; migrating to a future C3 deployment requires registering a fresh invoice key and filtering ERC-8004 `getSummary` by the canonical C3 address.
- **Not externally audited:** Security review to date consists of automated static analysis, mutation testing, differential fuzzing, and an internal blind adversarial review (`docs/REDTEAM-REPORT.md`).
- **Next milestones:** (1) Register two live BSC Testnet ERC-8004 agents and broadcast a live end-to-end `QuietmarkRatings.submit()` transaction mirroring into live Chain-97 ERC-8004; (2) Independent external security audit and optional on-chain TDX quote verification before any BSC Mainnet deployment.

---

## 6. Verified Benchmarks & Security Scorecard

All numbers below match raw command logs committed in `reports/` and indexed in [`evidence.json`](evidence.json):

| Verification Gate | Result | Raw Evidence |
|---|---|---|
| Offline Foundry Suite (C1, Ed25519 RFC 8032 + Wycheproof + order-2L regression, RFC 6962, Verifier, C3 unit + `retryMirror` + 2 stateful invariants × 2,048 calls) | **84 / 84 PASS** | [`reports/D/forge-test.log`](reports/D/forge-test.log) |
| Official BSC Testnet (Chain 97) ERC-8004 Fork Suite | **6 / 6 PASS** | [`reports/D/fork97-tests.log`](reports/D/fork97-tests.log) |
| SDK, MockLog & Noir Receipt Circuit Tests (incl. 200-case differential fuzz & Windows CRLF/LF reproducibility) | **150 / 150 PASS** | [`reports/D/npm-test.log`](reports/D/npm-test.log) |
| Extended Circuit vs `strictCheck` Differential Fuzz (1,000 cases) | **0 disagreements** | [`reports/B/differential-1000.txt`](reports/B/differential-1000.txt) |
| MockLog vs Official `@near-intents-agent-api/sdk` 0.9.8 Differential | **534 / 534 valid · 5,371 / 5,371 tampers rejected** | [`reports/C/differential.md`](reports/C/differential.md) |
| C3 `QuietmarkRatings.sol` Mutation Testing | **12 / 12 killed (100%)** | [`reports/D/mutation.md`](reports/D/mutation.md) |
| C1 `WitnessedLogClient.sol` & Ed25519 Mutation Testing | **All non-equivalent killed** | [`reports/A/mutation.md`](reports/A/mutation.md) |
| Slither 0.11.6 & `forge lint` Static Analysis | **0 High · 0 real Medium** | [`reports/D/static-analysis.md`](reports/D/static-analysis.md) |
| Relayer TEE Notary / Intel TDX v4 + Live Tile Consistency + Equivocation + REST API Tests | **18 / 18 PASS** | [`services/relayer/test/attestation.test.ts`](services/relayer/test/attestation.test.ts) |
| Static Web Console Cryptography, XSS & Data Integrity Tests | **8 / 8 PASS** | [`apps/web/test/web.test.ts`](apps/web/test/web.test.ts) |
| Internal Blind Adversarial Security Review (not externally audited) & Remediation | **4 High + 4 Medium closed** | [`docs/REDTEAM-REPORT.md`](docs/REDTEAM-REPORT.md) |

### Measured Gas (BSC Testnet Chain-97 Prague Fork)

| Operation | Gas | Notes |
|---|---:|---|
| `HonkVerifier.verify` (`bb 6.0.0 --optimized`, single `17,108 B` live Chain-97 runtime / `17,136 B` fork build) | **745,973** | **3.47× faster** than default 3-contract verifier (`2,589,684` gas) |
| `QuietmarkRatings.submit` (full E2E, cold official ERC-8004 mirror, `9.5 KB` calldata) | **1,508,072** | [`reports/D/e2e-local.log`](reports/D/e2e-local.log) |
| `QuietmarkRatings.submit` (warm official ERC-8004 mirror) | **1,398,742** | [`reports/D/fork97-tests.log`](reports/D/fork97-tests.log) |
| `WitnessedLogClient.submitHead` (live `17,024 → 17,076`, 4-hash consistency + Ed25519) | **396,449** | [`reports/A/fork-gas-table.md`](reports/A/fork-gas-table.md) |
| `WitnessedLogClient.verifyInclusion` (depth 15) | **17,860** | [`reports/A/fork-gas-table.md`](reports/A/fork-gas-table.md) |
| Circuit proving (`177,292` gates, 2¹⁸ domain) | **2.7–2.9 s** native (`275 MiB` RAM) | **19.7 s** via `bb.js` WASM ([`reports/B/bench.md`](reports/B/bench.md)) |

---

## 7. Circuit Strictness vs Official SDK (`docs/SPEC.md` §6)

The Noir receipt circuit accepts a **strict subset** of inputs accepted by `@near-intents-agent-api/sdk` 0.9.8 (verified over 73 fixtures + 1,000 differential cases). Inputs accepted by the SDK but strictly rejected by Quietmark:

- JSON string escapes (`\"`, `\\`, `\uXXXX`) or non-printable ASCII in `opening` or `terms` values
- Unsorted keys, duplicate keys, or whitespace in `terms`
- `terms` longer than 768 bytes or `opening` longer than 384 bytes
- `amount` exceeding 38 decimal digits, leading zeros, or non-digits (API allows up to 78 digits)
- Assets outside the 5 USD stablecoin allowlist (BSC USDC/USDT, NEAR USDC/USDT, Base USDC)
- Execution types other than `"transfer"` or `confidential !== true`
- Non-ZK UltraHonk proofs (`ProofLengthWrongWithLogN` enforced on chain)

---

## 8. Reproduce Locally & Environment Variables

### Prerequisites

- **Node.js** `>= 24` (tested with Node 24 LTS)
- **Foundry** (`forge` / `anvil` `1.8.6+`)
- Optional (only when recompiling the Noir circuit from source): `nargo 1.0.0`, Barretenberg `bb 6.0.0` (pre-compiled circuit artifact & proofs are committed so all tests run without `nargo`/`bb`).

### One-Command Full E2E (`29.6 s` on Chain-97 Anvil Fork)

```sh
npm install
node scripts/e2e-local.mjs
```

### Run Every Test Suite

```sh
# 1. Smart contracts (84 offline Foundry tests)
cd contracts && forge test --no-match-path "test/*Fork*.t.sol"

# 2. SDK, MockLog & Noir receipt circuit (150 tests)
npm test

# 3. Relayer & TEE Notary / Intel TDX verifier (18 Vitest tests)
cd services/relayer && npm install && npm run typecheck && npm test

# 4. Static Web Demo & Explorer (8 Vitest tests + zero-CDN static build)
cd apps/web && npm install && npm run typecheck && npm test && npm run build
```

### Run the Relayer Service (Hard `128m` Memory Cap)

```sh
cd services/relayer
docker compose up --build
# Read-only REST endpoints (never exposes API keys or signer keys):
#   GET http://127.0.0.1:8787/health
#   GET http://127.0.0.1:8787/heads
#   GET http://127.0.0.1:8787/attestation
#   GET http://127.0.0.1:8787/ratings
```

### Environment Variable Names (Values Omitted)

| Component | Variable Name | Purpose |
|---|---|---|
| `DeployQuietmark.s.sol` | `C1_ORIGIN`, `C1_WITNESS_KEY`, `C1_INITIAL_SIZE`, `C1_INITIAL_ROOT` | Override initial NEAR Intents log origin, witness key, and verified checkpoint |
| `DeployQuietmark.s.sol` | `ERC8004_IDENTITY`, `ERC8004_REPUTATION`, `DEPLOY_OUT` | Override ERC-8004 registry addresses and optional JSON output path |
| `services/relayer` | `QM_MODE`, `HOST`, `PORT`, `QM_CORS_ORIGIN` | Runtime mode (`fixture` default or `live`), bind host/port, CORS header |
| `services/relayer` | `QM_ORIGIN`, `QM_WITNESS_KEY`, `QM_AGENT_API_BASE`, `QM_LOG_BASE`, `QM_BSC_RPC` | Upstream transparency log, TEE notary endpoint, and BSC RPC URL |
| `services/relayer` | `QM_C1_ADDRESS`, `QM_C3_ADDRESS`, `QM_RELAYER_PRIVATE_KEY` | Target BSC contracts and optional server-only head-submission signer key |
| `services/relayer` | `QM_DSTACK_VERIFIER_URL`, `QM_EXPECTED_APP_ID`, `QM_EXPECTED_COMPOSE_HASH`, `QM_EXPECTED_OS_IMAGE_HASH`, `QM_ALLOW_STRUCTURAL_TDX` | Cryptographic Intel TDX PCCS verification & app measurement bindings |
| `services/relayer` | `QM_HTTP_TIMEOUT_MS`, `QM_POLL_INTERVAL_MS` | Upstream HTTP timeout and polling cadence |

---

## 9. Shared-Code, Third-Party & AI Disclosures

- **Shared-code disclosure:** None — Quietmark is a standalone repository built specifically for the NEAR Intents track. Its smart contracts (`WitnessedLogClient`, `Ed25519`, `RFC6962`, `QuietmarkRatings`), Noir receipt circuit, TypeScript SDK/mocklog/prover, relayer, and static web console share no source code with any other hackathon submission (it only follows the standard `visibility.json` and `evidence.json` JSON metadata conventions and integrates the external official ERC-8004 registries).
- **Third-party libraries & licenses:** `@near-intents-agent-api/sdk` (MIT, dev/differential testing), OpenZeppelin Contracts v5.7.0 (MIT), Smooth Crypto Lib / SCL (`contracts/src/lib/scl`, MIT), Noir / Barretenberg (`nargo 1.0.0`, `bb 6.0.0`, `@aztec/bb.js`, Apache-2.0 / MIT), `viem` (MIT), `vite` (MIT), `vitest` (MIT). No private API keys or third-party credentials are bundled in this repository; public NEAR Intents transparency log and `/tee/*` endpoints require no key.
- **AI disclosure:** The demo video narration uses synthetic AI voiceover; all smart-contract, circuit, and relayer claims are backed by reproducible local commands and raw logs in [`evidence.json`](evidence.json).

---

## 10. Key Documents & Artifacts

- **Specification (v0.3):** [`docs/SPEC.md`](docs/SPEC.md)
- **Threat Model (Selective Visibility):** [`THREAT-MODEL.md`](THREAT-MODEL.md)
- **Who Sees What Matrix:** [`visibility.json`](visibility.json)
- **Evidence Ledger:** [`evidence.json`](evidence.json)
- **On-Chain Payment Leak Study:** [`docs/LEAK-STATS.md`](docs/LEAK-STATS.md)
- **Internal Blind Adversarial Security Review (not externally audited) & Remediation:** [`docs/REDTEAM-REPORT.md`](docs/REDTEAM-REPORT.md)
- **Engineering Reports & Raw Logs:** [`reports/A/README.md`](reports/A/README.md) · [`reports/B/bench.md`](reports/B/bench.md) · [`reports/C/differential.md`](reports/C/differential.md) · [`reports/D/README.md`](reports/D/README.md)
- **License:** [`LICENSE`](LICENSE) (MIT)
