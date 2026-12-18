# Quietmark Threat Model (v0.3, 2026-12-18)

> Every statement here must match the contracts and code. Labels: **live** (production NEAR Intents), **testnet** (BSC chain 97), **simulated** (our stand-in), **self-operated** (we run it). What a rating proves and does not prove: [`docs/SPEC.md`](docs/SPEC.md) §0.

## 1. What is protected (Selective Visibility)

Actors: **public** (anyone reading BSC, NEAR, Base, the transparency log and 1Click's public status); **counterparty** (the other agent of a job); **operator** (the Agent API and its TEE, OutLayer custody, Defuse, FAR's validators and anyone they grant access, and the 1Click solver layer, which sees each intent in plaintext); **auditor** (whoever a party hands a receipt to).

NEAR Intents confidentiality is **access control, not encryption** (see the [NEAR Intents Agent API transfer reference](https://docs.near-intents.org)).

The 14 rows below match [`visibility.json`](visibility.json) and the web console's Selective Visibility Matrix cell-for-cell (`Yes` = direct `visible_to`, `Granted` = conditional `granted_to`, `No` = hidden):

| Fact | Public | Counterparty | Operator | Auditor | How |
|---|---|---|---|---|---|
| Payment amount and asset | No | Yes | Yes | Granted | Confidential transfer on NEAR Intents (access control by FAR's operators and Defuse, not encryption). The proof checks the exact asset and amount against the payee's invoice commitment and publishes only the tier (amount at least X, stablecoin face value) and that the asset is one of five USD stablecoins. |
| Payment tier | Yes | Yes | Yes | Yes | Public input of the proof; stored by the Quietmark contract and mirrored as the ERC-8004 feedback tag. |
| Agent balances | No | No | Yes | No | Confidential balance on FAR; never written to a public chain. FAR's operators, Defuse and their grantees can read it. |
| Payee's NEAR Intents account | No | Yes | Yes | Granted | BNB Chain sees a salted commitment (`Cp`), with a fresh salt per invoice. Every payer knows the account and salt and could prove the link publicly. |
| Payer's NEAR Intents account | No | No | Yes | No | Agent API receipts name no payer agent, account or key. |
| That agent A paid agent B for job J | Granted | Yes | Yes | Granted | Public only when the payer publishes a rating; otherwise it stays with the two agents and the operator. |
| Which NEAR accounts belong to which ERC-8004 agents | No | Granted | Yes | No | Linkable by the operator for rated jobs: it sees the payment reference, which anyone can recompute from the public rating. Counterparties know the payee's account. |
| Which rating a given payment produced | No | Yes | Yes | Yes | Anyone holding the payment's correlation id can compute its nullifier (`H(resourceId)`) and find the rating. |
| Rating, tier, job id and signer addresses | Yes | Yes | Yes | Yes | Transaction calldata and events of the Quietmark contract: payer and payee ids, job id, tier and minimum tier, rating, commitments, nullifier, log leaf index and path, recovered invoice-key and rating-signer addresses, relaying address, block time. |
| Settlement order and approximate time | Yes | Yes | Yes | Yes | The receipt's log leaf index is public in v1: it gives order in the log and time to within the interval between observed log heads. |
| Receipt contents (terms, correlation id, timestamp) | No | Yes | Yes | Granted | Only SHA-256 of the receipt opening (`entry`) and a nullifier are published. |
| Deposits into and withdrawals out of NEAR Intents | Yes | Yes | Yes | Yes | Public-chain transfers to and from 1Click addresses; 1Click's public status can tie a deposit address or transaction to the account it credits. Not protected. |
| NEAR owner to agent wallets | Yes | Yes | Yes | Yes | Written on NEAR when the owner signs `agent_create`. |
| Agent spending policy | No | No | Yes | No | Wallet-enforced rules live in the agent's NEAR wallet policy; API-enforced rules (destinations, budget, schedule, timelock) are held by the Agent API. |

**Public on BSC for every rating** (calldata, events, or derivable): payer id `a`, payee id `b`, `jobId`, `tier` and `minTier`, `rating`, signature `deadline`, `entry`, leaf index and Merkle path, head index, `Cp`, `Cprice`, `nullifier`, the invoice-key and rating-signer addresses recovered from the signatures, the relaying address, and block time — plus every head stored in C1 and every invoice-key add or revoke.

## 2. Leakage surfaces (BNB privacy whitepaper categories)

| Category | Handled | How | Residual |
|---|---|---|---|
| Identity | Partly | Payee account committed per invoice; agent EOAs separate from Agent API keys | Identities public by design; owner ↔ agent link on NEAR; operator and counterparties can link accounts to identities |
| Assets and balances | Yes, from the public | Confidential balances; exact amount proven against a commitment, tier published | Entry and exit amounts public and linkable through 1Click status |
| Data and credentials | Yes | Receipt, salts and price stay with the parties; local proving; owner keys used only in a separate signing step | A party can leak its own receipt |
| Transaction relationships | Partly | No public transfer between agents | Rated jobs reveal A→B; timing correlation with deposits |
| Intent and execution | Partly | Price and job content off-chain | 1Click solvers see intents; leaf order and time |

## 3. Trust assumptions

| Trusted party | Sees | Could do | If it fails | Our mitigation |
|---|---|---|---|---|
| **Witness `front-1`** (operator-run, outside the TEE) | Log heads | Sign a consistent extension that contains fabricated receipt leaves | Fake paid ratings | On chain C1 enforces witness signature and consistency only (the same trust the SDK's `verifyReceipt` uses). Our relayer submits only heads whose notary cosignature verifies against a notary key with a valid TDX birth quote; the explorer shows that check for every head. Anyone else can relay heads without it |
| **Notary** (inside the TDX VM) | Everything the API logs | With the witness, forge leaves | Same | Checked off-chain only, because it restarts with new keys (birth at size 15,306 observed) |
| Agent API completion rule | Executions | Write a receipt for a transfer that did not settle | Same | Stated: a rating proves "recorded as settled" |
| OutLayer custody, Defuse, FAR validators, their grantees | All confidential state | Misreport, read, share, censor | Same; privacy loss | Stated plainly |
| 1Click solvers | Intents in plaintext | Learn intents | Privacy loss for routed flows (deposits, withdrawals) | Stated |
| ERC-8004 registry owner (UUPS proxy) | Public data | Upgrade the registry | Identity checks could change | C3 keeps its own records; no admin of ours |
| Noir / Barretenberg | Nothing private | Soundness or ZK bug | False proofs or leakage | Pinned versions; ZK flavour tested; internal blind adversarial security review (not externally audited) |
| Invoice-key holders (payee side) | Their invoices | A leaked key designates an attacker's account and lets recycled payments rate B | Fake ratings, positive or negative, until revoked | Revocation by B's controller, effective for leaves after the first head at revoke + 10 min; explorer flags keys added by previous owners |
| Our relayer (self-operated) | Public data | Stop relaying | Liveness only | Permissionless |
| Our demo backend (self-operated) | Partner key, grant tokens, both agents' data | Spend within policy | Loss up to the policy limits | Owner keys kept out of the backend; small limits and budget; owner can freeze |
| Our owner-signing step (self-operated) | Owner key | Change policies, issue grants | Loss up to both agents' balances (≤ 10 USDC) | Run once during initial provisioning; owner key kept strictly outside the runtime backend |

## 4. Attackers and attacks

| Attacker | Goal | Attack | Defence | Test (planned) |
|---|---|---|---|---|
| Public observer | Amounts, balances, prices | Read BSC | Only tier and commitments | `noAmountOnChain` |
| Public observer | Link rating to deposit | Leaf order and time vs 1Click deposit status | Disclosed; payer may delay rating or choose a lower tier | documented |
| Self-dealing payee | Inflate ratings | Invoices to own agents, recycled funds | Not prevented (fees only); `a != b`, different owners, signer not b's; distinct payers shown | `selfRatingRejected`, `sameOwnerRejected` |
| Drive-by rater | Unsolicited low rating | Pay B with a made-up job | Needs B's signed invoice; exact price; one rating per job | `noInvoiceRejected`, `priceMismatchRejected`, `jobSingleUse` |
| Leaked invoice key | Fake ratings for B | Designate own account, recycle | Revocation clock | `revokedKeyAfterCutoffRejected`, `revokedKeyBeforeCutoffAccepted`, `notEarliestHeadRejected` |
| Censoring payee | Block low ratings | Revoke the key; approve C3 as operator | Payments in the log before revocation stay rateable; operator approval only blocks the mirror | `revocationDoesNotVoidPaidInvoices`, `operatorApprovalOnlyBlocksMirror` |
| Malicious payer | Double or misdirected rating | Resubmit; swap b | Nullifier; `R`, invoice and `Cp` bind b | `nullifierSingleUse`, `wrongPayeeRejected` |
| Mempool observer | Alter a submission | Change tier or rating; resend | Signed fields; identical resend gives the same single result | `submissionCannotBeAlteredAndRecordsOnce` |
| Signature forger | Act as an identity with a zero `agentWallet` | Invalid signature | OZ `ECDSA`, `signer != 0` | `zeroWalletAfterTransfer` |
| Receipt forger | Rate without paying | Invent receipts; ambiguous terms | Witnessed inclusion; circuit binds bytes; strict grammar; differential fuzz | circuit tests, `differential.fuzz.ts` |
| Head forger | Fake root | Bad signature or payload bytes, rollback, inconsistent extension | Witness signature over rebuilt bytes; consistency; monotonic | `WitnessedLogClient.t.sol::*` |
| Equivocating witness | Split views | Two roots at one size | `reportEquivocation` freezes C1 | `equivocationFreezes` |
| Gas griefer | Suppress ERC-8004 mirror via low-gas front-run or make mirror revert the rating | Front-run `submit()` with tight gas | Gas-capped mirror with reserved gas preserves primary rating; permissionless `retryMirror(ratingId)` with minimum gas floor recovers suppressed mirrors | `mirrorOutOfGasKeepsRating`, `retryMirrorRecoversFromLowGasFrontRun`, `retryMirrorEdgeCases` |

## 5. Size of the problem (real data)

Source: [`docs/LEAK-STATS.md`](docs/LEAK-STATS.md) (measured on-chain baseline from public Base/Solana x402 indices and BSC Mainnet RPC queries; measured unless marked).

| Measure | Value | Window / method |
|---|---|---|
| x402 stablecoin settlements on Base, all fully attributable payer→payee with amount and time | 1,508,158 payments, 335,034.80 USDC, ≤10,673 payer and 4,595 payee addresses | UTC 2026-10-31 18:58 – 11-07 18:58 (7 days); known facilitators + x402scan index |
| Same on Solana | 164,387 payments, 48,181.11 USDC | same window; x402scan index |
| Same on BSC (PayAI facilitator only) | 3 payments, 0.014 USD | same window |
| ERC-8004 identities on BSC mainnet | highest agentId 425,255 | 2026-12-18 06:46 UTC; spot-checked on chain (`ownerOf(425255)` exists, `ownerOf(425300)` reverts) |
| Identities whose payment wallet is published at registration (`agentWallet` = owner) | 3,828 of 3,835 (99.8%); 50 of 50 in a random sample today | registrations 11-01 – 11-03; random agentIds on 12-18 |
| Identity → wallet → every stablecoin payment, one lookup chain | demonstrated for one BSC x402 payer (agentId 378587): 11 USDC transfers, 3 counterparties, all three also ERC-8004 identities | registry → `agentWallet` → transfer history; LEAK-STATS §4.C |

What this shows: on public chains an agent that pays from its identity wallet publishes its prices, revenue, customers and counterparties, and ERC-8004 publishes the identity–wallet link by default. What it does not show: that BSC agent payment volume is large today (a random sample of 50 BSC identity wallets had 0 stablecoin transfers in 30.6 hours, 95% upper bound 7.1%), that registrations are autonomous agents, or that x402 payers are independent buyers. The leak is structural; Quietmark is designed for when that volume arrives.

## 6. Known limits and abuse risks

1. **Ratings cost fees, not the tier**; a payee can rate itself through agents it controls. Weight by distinct payers with their own history.
2. **On-chain trust is the witness**, as in the SDK's `verifyReceipt`. The notary's TEE protection is checked off-chain by our relayer and explorer, not enforced by C1.
3. **"Recorded as settled"**: a confidential transfer has no public transaction; the receipt reflects the provider's report.
4. **Confidentiality is access control** by FAR operators, Defuse and their grantees; 1Click solvers see intents; 1Click status links deposits to accounts.
5. **Order and time leak**: the leaf index gives order, and time to within the observed head interval, in a low-traffic log.
6. **Counterparties and the operator can link accounts to identities**; holders of a correlation id can find its rating.
7. **Leaked invoice keys & stale-checkpoint censorship window during relay lag (`QM-RT-05`)**: leaked keys remain usable until `revokedAt + 10 minutes + relay delay`. Conversely, because NEAR witness checkpoints carry no timestamp (`acceptedAt` is C1 block submission time), if no head covering a newly settled leaf `L` reaches C1 before `revokedAt + 10 minutes` during a relayer outage, a censoring payee who cached an older witness head of size `<= L` could submit that stale head at `revokedAt + 10 minutes` to lock `cutoffSize <= L`. Mitigation: operate redundant relayers with `< 2 min` polling, alert on `lagLeaves > 0`, and because `submitHead` is permissionless, payers can relay a head `> L` themselves before the 10-minute grace window closes.
8. **Per-deployment nullifier/invoice scoping (`QM-RT-09`)**: `R` and the `Invoice` EIP-712 domain omit `verifyingContract` for portability, while `usedNullifier` and `usedJob` are local to each C3 contract. If a payee migrates to a future C3 redeployment on the same chain and identity registry, the payee MUST register a fresh invoice key (never reusing keys from an earlier C3), and consumers querying ERC-8004 `getSummary` must filter by the single canonical C3 address.
9. **Receipt retention** at the API is 90 days; a held receipt keeps verifying.
10. **Format dependency**: a change in receipt or witness format needs a new deployment (no admin keys).
11. **Abuse**: paid ratings can be made to look organic through recycling; payer ids and tiers are public to limit this.

## 7. Path to mainnet

C1 and C3 are chain-agnostic; a BSC mainnet deployment needs the mainnet ERC-8004 addresses (`0x8004A169…a432`, `0x8004BAa1…9b63`), the witness key, a freshly verified initial checkpoint, and gas. Before relying on it with value: an independent audit, and an on-chain rule for the notary (for example an on-chain TDX quote verifier) if the trust should go beyond the witness.

## 8. Evidence

Committed entries in [`evidence.json`](evidence.json) index live transparency log roots and proofs (`17,024 → 17,076`), live BSC Testnet Chain-97 contract deployments (`C1`, `C2`, `C3`, Sourcify exact matches) and live head advancement (`17,076 → 17,224`), live NEAR Intents confidential transfer receipt verification (leaf `17,202`, `9,536 B` EVM UltraHonk proof), captured `/tee/notary` TDX v4 birth attestation, offline Foundry and official BSC Testnet chain-97 fork suites, SDK/MockLog/circuit test logs, 1,000-case differential fuzzing, mutation and static-analysis reports, gas and proving benchmarks, and the internal blind adversarial security review (not externally audited) in [`docs/REDTEAM-REPORT.md`](docs/REDTEAM-REPORT.md).
