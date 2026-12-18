# On-Chain Agent Payment Transparency: Empirical Baseline (`LEAK-STATS`)

Public empirical appendix supporting [`THREAT-MODEL.md`](../THREAT-MODEL.md) §5. Every figure below is labeled **[measured]** (directly queried from public chain data or public x402 settlement indices) or **[inferred]** (derived from measured samples). All observations use strictly public on-chain records; no personal names, handles, or non-public datasets are included.

---

## 1. Executive Summary

- **[measured]** Over a fixed 7-day window (`2026-10-31 18:58 UTC` – `2026-11-07 18:58 UTC`), **Base** recorded **1,508,158** x402 stablecoin settlements totaling **335,034.80 USDC** across **≤10,673** payer addresses and **4,595** payee addresses; **Solana** recorded **164,387** settlements totaling **48,181.11 USDC** across **444** payer addresses and **1,499** payee addresses. Every payment exposes payer, payee, exact amount, and timestamp publicly — any observer can reconstruct weekly revenue and customer counts with a single `GROUP BY`.
- **[measured]** On **BSC Mainnet**, the official ERC-8004 Identity Registry reached a maximum `agentId` of **425,255** as of `2026-12-18 06:46:45 UTC` (block `140,019,644`). At registration, `agentWallet` defaults to `owner` (**3,828 / 3,835 = 99.8%** in the Nov 1–3 registration sample; **50 / 50 = 100%** in a uniform random sample on Dec 18), making the `agentId → payment wallet` link public by default.
- **[measured]** Over the same 7-day window, BSC PayAI x402 facilitators settled **3** payments totaling **$0.014** (`0.01 USDC` + `0.004 USDT`); in one settlement, both payer and payee held ERC-8004 identities. Starting from that identity alone, an observer can trace all **11** USDC transfers and **3** counterparties from registration to chain head (see §4).
- **[inferred]** Whenever an autonomous agent settles directly from its identity wallet on a public chain, its prices, revenue, client graph, and counterparties are publicly exposed. Current BSC agent stablecoin payment volume is still small (0/50 randomly sampled BSC identity wallets had USDT/USDC transfers in a 30.6-hour window; 95% Wilson upper bound: **7.1%**). The leak is **structural**; Quietmark closes it before payment volume scales.

---

## 2. Part A — Public Attributability of x402 Stablecoin Settlements

**Measurement window:** `2026-10-31 18:58:31 UTC` – `2026-11-07 18:58:31 UTC` (`1793473111 <= timestamp < 1794077911`). Filtered to positive-value transfers excluding self-transfers, relayer self-transfers, and internal operator wallets. Payer address counts represent post-filter upper bounds (the underlying public settlement records do not prove that distinct addresses belong to independent buyers).

### A1. Cross-Chain Settlement Totals

| Chain | Settlements | Payer Addresses (Upper Bound) | Payee Addresses | Total Volume | Scope & Method |
|---|---:|---:|---:|---:|---|
| Base | 1,508,158 | 10,673 | 4,595 | 335,034.80 USDC | Earlier segment (to `11-01 21:54 UTC`) from raw SQD event logs + known relayers; later segment from public x402scan index; daily sums match |
| Solana | 164,387 | 444 | 1,499 | 48,181.11 USDC | Public x402scan index (17 pages; indexed view rather than full-chain raw scan) |
| BSC | 3 | 2 | 2 | $0.014 (`0.01 USDC` + `0.004 USDT`) | Full block scan (`130,909,051`–`132,252,677`) across 15 PayAI facilitators only |

*Scope boundary:* The 3 BSC settlements show only that this specific facilitator group had minimal BSC traffic during the 7-day window; they do not measure total BSC agent activity outside those facilitators.

### A2. Top 10 Base Payees by Weekly Revenue

Directly computable from public logs — these 10 addresses account for **87.4%** of total Base x402 volume in the window:

| Rank | Payee Address | Payments | Distinct Payer Addresses (Upper Bound) | Weekly Volume (USDC) |
|---:|---|---:|---:|---:|
| 1 | `0xc7c6…c4ff` | 1,452 | 112 | 224,780.19 |
| 2 | `0x7284…299c` | 760,177 | 3,852 | 15,077.60 |
| 3 | `0x6d3d…1ace` | 1 | 1 | 10,000.00 |
| 4 | `0x47d3…9dda` | 3,973 | 25 | 8,723.90 |
| 5 | `0x1a19…acf4` | 1 | 1 | 8,000.00 |
| 6 | `0x63f1…46c9` | 1 | 1 | 7,500.00 |
| 7 | `0xe0f5…8873` | 1 | 1 | 6,700.00 |
| 8 | `0xe3b9…5cf5` | 2 | 1 | 5,299.56 |
| 9 | `0x371d…ad4b` | 138 | 5 | 3,408.87 |
| 10 | `0xa6a9…809d` | 125 | 5 | 3,307.52 |

*Observation:* Ranks 3, 5, 6, and 7 each consist of a single round-number transfer sharing timestamp `1793595501` (likely one-off transfers rather than recurring API revenue). Ranked by **payment count** instead, service-like payees lead: `#1 0x7284…299c` (760,177 payments, 3,852 payers, 15,077.60 USDC), `#2 0x8bc2…3c8c` (247,301 payments, 3 payers, 2,473.01 USDC), `#3 0xfe80…47ee` (157,464 payments, 768 payers, 157.46 USDC).

### A3. Daily Revenue & Customer Reconstruction for a Single Payee

Public daily breakdown reconstructed for Base payee `0x7284…299c` (#1 by payment count):

| UTC Date | Payments | Distinct Payers That Day | Daily Revenue (USDC) |
|---|---:|---:|---:|
| `2026-10-31` (from `18:58`) | 11,043 | 445 | 220.81 |
| `2026-11-01` | 185,227 | 940 | 3,704.28 |
| `2026-11-02` | 60,500 | 947 | 1,209.75 |
| `2026-11-03` | 164,533 | 1,162 | 3,288.66 |
| `2026-11-04` | 109,572 | 773 | 2,169.89 |
| `2026-11-05` | 72,809 | 580 | 1,419.52 |
| `2026-11-06` | 79,973 | 561 | 1,562.60 |
| `2026-11-07` (until `18:58`) | 76,520 | 425 | 1,502.09 |

### A4. Cross-Payee Payer Linkability (**[measured]**, same 7-day window)

| Chain | Payer Addresses | Paid ≥ 2 Payees | Paid ≥ 5 Payees | Max Distinct Payees per Payer |
|---|---:|---:|---:|---:|
| Base | 10,673 | 1,717 (16.1%) | 506 (4.7%) | 749 |
| Solana | 444 | 57 (12.8%) | 19 (4.3%) | 1,220 |

On Base, the union of payer addresses across just the top 10 payees by payment count is **4,998** addresses — **46.8%** of all Base x402 payers. Monitoring incoming transfers on 10 public payees reveals nearly half of all payers.

---

## 3. Part B — ERC-8004 Identity Registries on BSC Mainnet

Official BSC Mainnet registries queried:
- **IdentityRegistry:** `0x8004A169FB4a3325136eb29fA0ceB6D2e539a432`
- **ReputationRegistry:** `0x8004BAa17C55a88189AE136b182e5fdA19dE9b63`

### B1. Registration Scale & Pace

| Metric | Value | Time / Method |
|---|---|---|
| Highest `agentId` (latest) | **425,255** | **[measured]** `2026-12-18 06:46:45 UTC`, block `140,019,644`, `Registered` `eth_getLogs` + `ownerOf` spot-check (`ownerOf(425255)` succeeds; `ownerOf(425300)` reverts) |
| Highest `agentId` (prior snapshot) | **416,946** | **[measured]** `2026-11-12 03:30 UTC` |
| Cumulative registrations | **~425,255** | **[inferred]** Sequential IDs starting from 1 (`399,985`–`403,819` contiguous with zero gaps in Nov 1–3 sample; IDs `1`–`399,984` not exhaustively checked) |
| Nov 1–3 registration pace | **3,835 / 54.8 h (~1,678/day)** | **[measured]** `2026-11-01 06:22 UTC` – `11-03 13:12 UTC` |
| Nov 12 registration pace | **372 / 7 h (~1,275/day)** | **[measured]** 7-hour window on `2026-11-12` |
| Nov 12 – Dec 18 average pace | **8,309 / 36.1 d (~230/day)** | **[measured]** Difference `425,255 − 416,946`; **[inferred]** intraday distribution unknown |
| Recent 9,000 blocks (~67 min) | **2** | **[measured]** `eth_getLogs` on `2026-12-18` |

*Note:* In the Nov 1–3 sample, ~64% (`2,458 / 3,835`) of registrations carried shared metadata fields (`platform`, `displayName`) consistent with bulk platform minting (up to 183 IDs per single owner).

### B2. Default `agentWallet` Disclosure

| Metric | Value | Method |
|---|---|---|
| `MetadataSet(key=agentWallet)` emitted at registration | **3,835 / 3,835**; `agentWallet == owner` in **3,828 (99.8%)** | **[measured]** Nov 1–3 registration event sample (`7` differed) |
| Uniform random sample of 50 agents (`1..425,255`, seed `20261218`) | Non-zero `getAgentWallet`: **50 / 50**; equals `ownerOf`: **50 / 50** | **[measured]** Direct `eth_call` on BSC Mainnet (`2026-12-18`) |
| Smart-contract wallets in that 50-agent sample | **7 / 50 (14%)** | **[measured]** `eth_getCode` |

### B3. Stablecoin Activity Among Sampled BSC ERC-8004 Wallets

Uniform random sample of 50 distinct `agentWallet` addresses (`seed = 20261218`). 95% confidence intervals use the Wilson score interval.

| Indicator | Count | Proportion (95% Wilson CI) | Window / Method |
|---|---:|---|---|
| USDT or USDC `Transfer` (in or out) in window | **0 / 50** | 0% (0.0% – 7.1%) | **[measured]** Blocks `139,777,609`–`140,022,609` (`2026-12-17 00:30` – `12-18 07:09 UTC`, ~30.6 h), `eth_getLogs` both directions for BSC-USD & USDC |
| USDT/USDC balance changed over 7 days | **1 / 50** | 2% (0.4% – 10.5%) | **[measured]** Historical `balanceOf` vs latest (`~12-11 07:00 UTC`); lower bound (net-zero round trips missed) |
| USDT/USDC balance changed over 30 days | **3 / 50** | 6% (2.1% – 16.2%) | **[measured]** Historical `balanceOf` vs latest (`~11-18 06:22 UTC`); lower bound |
| Current USDT or USDC balance > 0 | **6 / 50** | 12% (5.6% – 23.8%) | **[measured]** Latest `balanceOf` |
| Any outbound tx over 7 days (`nonce` increased) | **8 / 50** | 16% (8.3% – 28.5%) | **[measured]** Historical `eth_getTransactionCount` vs latest |
| Any outbound tx over 30 days (`nonce` increased) | **13 / 50** | 26% (15.9% – 39.6%) | **[measured]** Same |

*Sanity control for the 0/50 result:* Three known high-activity addresses (active at the start, middle, and end of the window) were injected into the exact same 50-address filter and re-scanned; all three matched (211,336 total transfer logs returned), confirming the zero count was not a filter bug.

In reverse (starting from payments and checking identities): the 3 BSC x402 settlements involved 4 addresses (2 payers, 2 payees), of which 2 held ERC-8004 identities (`balanceOf >= 1`).

---

## 4. Part C — Reproducible One-Hop Lookup (`Identity → Wallet → Full Payment History`)

**Subject:** Public BSC x402 payer address `0x1fed95778db0d884952c76f0ad6791f76dd142c2`, holding ERC-8004 `agentId = 378587` (`tokenURI` empty; no name or handle).

### Reproducible Public Chain Queries

1. Start from public BSC x402 settlement tx `0xe973e176b2ae39dac13ad4a626878db6a6d60f5d163cca0cfd7110b47ccb857d` (block `131,649,982`, `0.01 USDC`) to obtain payer and payee addresses.
2. Call `IdentityRegistry.balanceOf(payer)` (selector `0x70a08231`) → `1`.
3. Trace the ERC-721 mint transfer from `IdentityRegistry` to that address → `agentId = 378587`, minted at block `128,976,220` (`2026-10-21 17:14 UTC`, tx `0x36494af4…cd4e6`).
4. Confirm `IdentityRegistry.ownerOf(378587) == IdentityRegistry.getAgentWallet(378587) == 0x1fed…42c2`.
5. Enumerate all ERC-20 `Transfer` logs for BSC USDT and USDC involving `0x1fed…42c2` from block `128,976,220` to head.
6. Check `IdentityRegistry.balanceOf(counterparty)` for every counterparty.

### Measured Trace Summary (`2026-10-21` to `2026-12-18` head)

| Field | Measured Result |
|---|---|
| `agentId` / `owner` / `agentWallet` | `378587` / `0x1fed…42c2` / `0x1fed…42c2` |
| Address `nonce` / BNB balance | `2,364` / `~0.0469 BNB` |
| Total USDT/USDC transfers | **11** (all USDC: 10 outbound, 1 inbound) |
| Active stablecoin span | `2026-10-21 18:07 UTC` – `2026-11-08 16:40 UTC` |
| Outbound / inbound volume | `0.69 USDC` sent · `0.2257 USDC` received |
| Distinct counterparties | **3** (`0xabe2…bc0f`: 8 outbound totaling `0.57 USDC`; `0x0d1c…74cf`: 2 outbound totaling `0.12 USDC`; `0xf35f…f22a`: 1 inbound of `0.2257 USDC`) |
| Individual transfer sizes | `0.01`, `0.02`, `0.10`, `0.50`, `0.2257 USDC` |
| Counterparty ERC-8004 identities | **3 / 3** hold `balanceOf >= 1` (`0xabe2…bc0f` holds 2 IDs: `377452` and `377465`) |

*Purpose:* The dollar volume in this example is under `$1`; it demonstrates the deterministic public **lookup path**, not current BSC market scale.

---

## 5. Limitations & What These Numbers Do Not Claim

1. **Registrations ≠ active autonomous agents:** Anyone can register ERC-8004 IDs; ~64% of the Nov 1–3 sample came from bulk platform registrations (up to 183 IDs per owner). `425,255` is an identity count, not an active-agent count.
2. **Contract default behavior:** `agentWallet == owner` (99.8%) reflects ERC-8004's registration default rather than deliberate opt-in disclosure, and does not imply every registered wallet sends payments.
3. **Payer counts are upper bounds:** Public x402 indices cannot separate independent buyers from operator self-payments or load tests; 4 of the top 10 Base recipients by volume received single round-number transfers.
4. **Protocol attribution:** Public stablecoin transfer logs cannot distinguish autonomous AI invocations from scripted callers sharing the same facilitator.
5. **Facilitator & token coverage:** BSC Part A covered only 15 PayAI facilitators and USDT/USDC; non-stablecoin, cross-chain, and off-chain settlements are excluded.
6. **Sample size & window boundaries:** Part B3 sampled 50 wallets over 30.6 hours of `eth_getLogs` plus 7-day / 30-day archive `balanceOf` snapshots (which miss round-trip transfers that net to zero). Uniform sampling over `agentId` weights bulk-minted registries proportionally.
7. **Single-case trace:** Part C illustrates one verifiable link chain whose 3 counterparties may belong to a single operator's test suite.
8. **Non-overlapping dates:** Part A covers early November 2026; Part B covers mid-December 2026 snapshots. They should not be summed as a single-point market size.
9. **Reproducibility note:** Any observer with standard BSC archive RPC access (`eth_call`, `eth_getLogs`, `eth_getTransactionCount`) and public x402 settlement indices can independently re-run all queries in §§2–4 against the block heights and contract addresses listed above. Live balances and recent-window counts will naturally shift as chain head advances.
