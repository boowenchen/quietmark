# Quietmark — Specification v0.3 (2026-12-18)

> Working name; final name is the controller's call. Track: BNB Chain Privacy Hackathon, NEAR Intents (Confidential Intents), nomination **confidential agents**.
> Labels: **live** (production NEAR Intents), **testnet** (BSC chain 97), **simulated** (our stand-in), **self-operated** (we run it), **planned**.
> v0.3 applies two independent gate-1 reviews (53 findings, each fixed or accepted with a reason; records kept in the team workspace).

## 0. What a Quietmark rating proves

A Quietmark rating for payee agent **B** by payer agent **A** for job **J** proves, on BNB Chain:
1. The NEAR Intents Agent API **recorded as settled** a confidential `transfer` (receipt leaf in its transparency log, at a log head signed by the operator's witness).
2. The transfer paid **exactly the asset and amount B invoiced** for J, to the account B designated for J; the public sees only that the amount is at least tier T (stablecoin face value).
3. The invoice was signed by a key that B's ERC-8004 controller had authorized and had not revoked before the payment entered the log.
4. A key authorized for A's ERC-8004 identity signed this rating; each receipt and each job is rated at most once.

It does **not** prove who funded the transfer (receipts name no payer), that A is independent of B (B can issue jobs to agents it controls and recycle funds; cost: fees), that the service was delivered, or settlement on any public chain (confidential transfers have no public transaction).

## 1. Problem, users, and what is new

**Target user (v1).** Providers of paid agent APIs (data, analysis, inference) that sell to other agents and want to keep their prices, revenue and customer list private, while still showing buyers a rating history that only paying customers could write.

**Problem.** Agent payments on public chains publish amount, payer, payee and time: 1,508,158 x402 settlements on Base in one week (2026-10-31 – 11-07), all attributable payer→payee. On BSC, ERC-8004 publishes each identity's payment wallet at registration (`agentWallet` = owner for 99.8% of a 3,835-registration sample; highest agentId 425,255 on 2026-12-18), so identity → wallet → every payment is one lookup. BSC agent payment volume is still small; the leak is structural (`THREAT-MODEL.md` §5, `docs/LEAK-STATS.md`). ERC-8004 lets feedback carry an optional `proofOfPayment` (for example an x402 transaction), which is exactly the public payment.

**What is new.**

| Capability | x402 + ERC-8004 `proofOfPayment` | Agent API receipts alone | Quietmark |
|---|---|---|---|
| Rating linked to a real payment | Yes, by publishing the payment | Off-chain, to whoever holds the receipt | Yes, on BSC |
| Price, balances, accounts hidden from the public | No | Yes | Yes (tier only) |
| Verifiable by a BNB Chain contract | Payment yes, link to feedback no | No | Yes: witnessed-log light client + ZK proof |
| One rating per payment and per job, payee-issued jobs only | No | No | Yes, enforced by contract |

## 2. Components

| # | Component | Where | Target |
|---|---|---|---|
| C1 | **WitnessedLogClient** — BSC light client of `api.agentsonintents.com/log`: witness Ed25519 signature + RFC 6962 consistency; initial checkpoint pinned at deploy after full off-chain verification | Solidity | BSC testnet, tracking the **live** log |
| C2 | **Receipt circuit** — Noir, UltraHonk ZK flavour, keccak transcript | Noir; prover on the payer's machine (CLI) | — |
| C3 | **QuietmarkRatings** — invoice-key registry with log-clock revocation; inclusion; proof; invoice and rating signatures; nullifier and job uniqueness; primary rating record; gas-capped ERC-8004 mirror | Solidity | BSC testnet |
| C4 | **SDK** (`@quietmark/sdk`) — invoice, pay via Agent API `transfer` with `reference`, fetch receipt, payee `verifyPaymentReceipt`, prove, sign, submit | TypeScript | — |
| C5 | **Relayer** — pushes heads to C1 only after checking the notary's cosignature and the notary's TDX attestation off-chain | Self-hosted VM (docker, capped) | **self-operated**; anyone may relay |
| C6 | **Demo** — payee selling a BSC contract risk snapshot behind HTTP 402; payer that picks a provider by Quietmark ratings, pays, and rates | Node | live Agent API in the one mainnet run; provider choice shown with simulated ratings first, then with the real one |
| C7 | **Mock transparency log** — same encoding as the SDK (target: byte-identical) with our keys | TypeScript | **simulated**, labelled |
| C8 | **Explorer** — agent page (ratings, tiers, distinct payers, mirror status) and "check this rating" page (inclusion, head, how far C1 is behind the live witness, notary attestation status) | Static, Cloudflare | — |

## 3. Flow

1. **B registers an invoice key** in C3 (caller: `ownerOf(b)` or `getAgentWallet(b)`).
2. **Quote.** A asks B for the service; B answers HTTP 402 with an invoice: public part `{a, b, jobId, Cp, Cprice, minTier}` signed (EIP-712) with B's invoice key; private part `{asset, amount, recipient, salt, priceSalt}`.
   - `jobId`: random bytes32 chosen by B.
   - `Cp = SHA-256("quietmark/payee/v1" ‖ 0x00 ‖ recipient ‖ 0x00 ‖ salt)`; fresh random `salt` per invoice, so ratings do not share a commitment.
   - `Cprice = SHA-256("quietmark/price/v1" ‖ 0x00 ‖ asset ‖ 0x00 ‖ amount ‖ 0x00 ‖ priceSalt)`.
3. **Pay.** A's backend calls Agent API `transfer(asset, amount, recipient, reference)` with `reference = "sha256:" ‖ hex(R)` and `R = SHA-256(abi.encode(REF_TAG, chainId, identityRegistry, a, b, jobId))`, `REF_TAG = keccak256("quietmark/ref/v1")`. `R` does not depend on the C3 address, so a payment can be rated by any C3 on that chain and registry (each C3 is its own namespace; clients use one canonical C3).
4. **Deliver.** A hands B the receipt; B runs the SDK's `verifyPaymentReceipt` (pinned witness key, no API key) and accepts each correlation id once.
5. **Rate.** A proves the receipt locally, signs `PaidRating`, and anyone relays `C3.submit`.
6. **Relay heads.** C5 pushes witness heads with consistency proofs to C1.

## 4. Formats we depend on

From the SDK 0.9.8 source (MIT) unless noted; `verify/` has the scripts and vectors.
- Receipt `{ version: 1, origin, leaf_index, opening, terms }`.
- `opening`: `"near-intents-agent-api/audit/v1\n"` ‖ `JSON.stringify` of keys `action, createdAt, evidenceHash, resourceId, salt` (sorted); the SDK re-encodes and compares, so the opening is canonical (`index.mjs:2021-2036`, `2636-2643`); `salt` is the standard padded base64 of 32 bytes.
- Entry `SHA-256(opening)`; leaf `SHA-256(0x00 ‖ entry)`; node `SHA-256(0x01 ‖ l ‖ r)`; RFC 6962 with C2SP tlog-tiles (all 17,024 leaves recomputed to the signed root on 2026-12-18).
- `terms`: the SDK only parses and hashes the raw string (`2527-2528`, `2643`); sorted keys without whitespace is **inferred** until we hold a real receipt. Transfer keys: `amount, asset, recipient, confidential, type`, optional `reference`, settlement hashes (`intent_hash, transfer_intent_hash, tx_hash, destination_tx_hash, settlement_tx_hash, receipt_hash`; at least one). The API schema allows amounts of up to 78 digits.
- Witness head: message `"naa-checkpoint-witness/v1/response\n"` ‖ payload `{"nonce":"<hex64>","checkpoint":"<origin>\n<size>\n<base64(root)>\n"}`; Ed25519 key `598165a1…a11101` (pinned in docs and in the attested compose).
- Notary (off-chain only in v1): `GET /tee/notary` (public) returns `log_key`, `notary_key`, `signing_address`, latest signed checkpoint and the `birth` TDX quote with `previous`. On 2026-12-18 the current keys were `51079495` / `00baebde`; the previous birth ended at size 15,306 with keys `f0ff6bd1` / `c51e8683`. **The notary restarts with new keys**, which is why C1 does not pin it.

## 5. C1 — WitnessedLogClient

**Immutable**: `ORIGIN`, `WITNESS_KEY`. **Constructor**: an initial `(size, root)` that we verified off-chain against the witness signature, the log signature, the notary cosignature and the notary's TDX birth quote (dstack-verifier: report data, TCB status, OS image, app id, compose hash); the verification output is published as evidence. **State**: `heads[]` of `{size, root, acceptedAt}`, `frozen`.

**`submitHead(size, root, nonce, witnessSig, consistencyProof[])`**, permissionless:
1. `!frozen`; `size ≥ latest.size`.
2. Rebuild the witness payload from `(nonce, size, root)`: lowercase hex nonce, decimal `uint64` size, padded standard base64 root, JSON-escaped `\n`. Verify Ed25519 (`WITNESS_KEY`). Never parse caller JSON.
3. Equal size: root must match (no-op). Larger: verify the RFC 6962 consistency proof (exact length) with the SHA-256 precompile; append `{size, root, block.timestamp}`.

**`reportEquivocation(size, rootA, nonceA, sigA, rootB, nonceB, sigB)`**: two witness-signed different roots for one size set `frozen` permanently.

**Views**: `verifyInclusion(headIndex, leafIndex, entry, path)` (exact path length, `leafIndex < size`); `head(i)`; `headCount()`.

This is the same trust level as the SDK's `verifyReceipt` (a witness-signed head plus inclusion), plus on-chain consistency. The nonce gives no freshness on chain; the explorer shows how far `latest` is behind the live witness. Ed25519 gas is **to be measured** on a chain-97 fork before the implementation is fixed (library choice, calldata, SHA-512 cost, deployment size).

## 6. C2 — receipt circuit (pinned nargo and bb; UltraHonk ZK flavour; keccak)

**Private**: `opening` (ASCII, ≤ 384 B), `terms` (≤ 768 B), offsets and lengths, `recipient` (≤ 64 B), `salt` (32 B), `asset` index, `priceSalt` (32 B).

**Public inputs (fixed ABI, 11 field elements, each 256-bit value as hi/lo 128-bit limbs, big-endian, hi first)**: `entry[2]`, `R[2]`, `Cp[2]`, `Cprice[2]`, `nullifier[2]`, `minUnits[1]` (tier threshold in 10⁻⁶ face units, < 2^64).

1. `SHA-256(opening) == entry`; every length, offset and hashed byte constrained.
2. `opening` = prefix ‖ `{"action":"execute.receipt","createdAt":"<v1>","evidenceHash":"<64 lowercase hex>","resourceId":"<v2>","salt":"<s>"}`; `v1`, `v2` printable ASCII without `"` or `\`, 1–64 B; `s` is the canonical padded base64 of 32 bytes (43 alphabet characters, the last with its two low bits zero, then `=`).
3. `evidenceHash` = lowercase hex of `SHA-256(terms)`.
4. `terms` = `{` k:v (`,` k:v)* `}`; keys strictly increasing; keys from the transfer allowlist; string values non-empty printable ASCII without `"` or `\`; `confidential` is the literal `true`; `type` is `"transfer"`; at least one settlement-hash key.
5. `amount` matches `[1-9][0-9]{0,37}`; parsed into checked `u128` `n` (amounts above 38 digits are rejected; the API allows up to 78).
6. `asset` equals one of 5 constants (exact ids, decimals 18, 18, 6, 6, 6; §7); `n ≥ minUnits · 10^(decimals − 6)`.
7. `Cp` and `Cprice` recomputed from `terms.recipient`, `terms.asset`, `terms.amount` and the salts.
8. `terms.reference == "sha256:" ‖ lowercase hex(R)`.
9. `nullifier == SHA-256("quietmark/nullifier/v1" ‖ 0x00 ‖ resourceId)`.

The circuit is a strict subset of what the SDK accepts; inputs the SDK accepts but Quietmark rejects are listed in the README (escapes, unsorted or duplicate keys, amounts over 38 digits, non-allowlisted assets, non-transfer types). Cost is **to be measured** on the first day of circuit work (gates, peak RAM, proving time, verifier size and gas) on a maximum-length transfer. A test checks that a non-ZK proof fails.

## 7. C3 — QuietmarkRatings

**Immutable**: `logClient`, `honkVerifier`, `identity`, `reputation`, the 5-asset table (BSC USDC `nep141:bnb-0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d.omdep.near` 18; BSC USDT `nep141:bnb-0x55d398326f99059ff775485246999027b3197955.omdep.near` 18; NEAR USDC `nep141:17208628f84f5d6ad33f0da3bbbeb27ffcb398eac501a31bd6ad2011e36133a1` 6; NEAR USDT `nep141:usdt.tether-token.near` 6; Base USDC `nep141:base-0x833589fcd6edb6e08f4c7c32d4f71b54bda02913.omft.near` 6), tiers `T0 0.01, T1 1, T2 10, T3 100, T4 1,000` face value, `REVOKE_GRACE = 10 minutes`. No owner.

**Invoice keys.** `addInvoiceKey(b, key)` and `revokeInvoiceKey(b, key)`, caller `ownerOf(b)` or `getAgentWallet(b)` at call time. Revocation stores `revokedAt = block.timestamp`. A revoked key's invoices count only for receipts with `leafIndex < cutoff`, where `cutoff` is the size of the earliest C1 head accepted at or after `revokedAt + REVOKE_GRACE` (the submitter passes its index; C3 checks it is the earliest). Payments that entered the log before revocation stay rateable, so B cannot void them; a leaked key works for at most the grace period plus relay delay after revocation. A new owner after an identity transfer must revoke inherited keys; the explorer flags keys added by a previous owner.

**EIP-712.**
- `Invoice(uint256 a,uint256 b,bytes32 jobId,bytes32 Cp,bytes32 Cprice,uint8 minTier,address identityRegistry)`, domain `{name:"Quietmark Invoice", version:"1", chainId}` (no `verifyingContract`, so invoices are portable across C3 deployments on one chain).
- `PaidRating(uint256 a,uint256 b,bytes32 jobId,bytes32 invoiceDigest,bytes32 nullifier,uint8 tier,uint8 rating,uint64 deadline)`, domain `{name:"Quietmark", version:"1", chainId, verifyingContract: C3}`.
- `invoiceDigest` is the full EIP-712 digest of the `Invoice`: `keccak256(0x1901 ‖ domainSeparator(Invoice domain) ‖ structHash(Invoice))` (vectors in `fixtures/vectors.json`).
- Signatures recovered with OpenZeppelin `ECDSA` (reverts on malformed or high-s), `signer != 0`. Cross-language test vectors for both digests.

**`submit(s, proof, invoiceSig, ratingSig)`**:
1. `a != b`; `ownerOf(a) != ownerOf(b)`.
2. Inclusion: `logClient.verifyInclusion(s.headIndex, s.leafIndex, s.entry, s.path)`; `!logClient.frozen()`.
3. `!usedNullifier[s.nullifier]`, `!usedJob[b][s.jobId]`; set both.
4. Invoice signer is an invoice key of `b`, active or revoked with `leafIndex < cutoff`; `s.tier ≥ s.minTier`.
5. `R` recomputed from `(chainid, identity, a, b, jobId)`.
6. `honkVerifier.verify(proof, publicInputs(entry, R, Cp, Cprice, nullifier, minUnits[tier]))` must return true.
7. Rating signer: `identity.isAuthorizedOrOwner(signer, a)` or `signer == getAgentWallet(a)`; and not `isAuthorizedOrOwner(signer, b)` and not `getAgentWallet(b)`; `block.timestamp ≤ deadline`; `rating ≤ 100`.
8. Store the rating (primary record); emit `PaidRating(a, b, jobId, tier, rating, headIndex, leafIndex, nullifier)`.
9. Mirror: `try reputation.giveFeedback{gas: MIRROR_GAS}(b, rating, 0, "quietmark-paid", tierTag, "", "", bytes32(0))`, with enough gas kept to finish; on failure emit `MirrorFailed(b, nullifier)`. The ERC-8004 client is C3, not A; distinct-payer counts come from C3.

A resubmission of an identical signed transaction by someone else gives the same single result; the tests assert "cannot be altered and is recorded once".

## 8. Agents, keys and roles

- One NEAR owner (a fresh implicit account) with two Agent API agents, payer and payee; disclosed as team-operated (the owner ↔ agent link is public on NEAR). Owner keys are used only in a separate owner-signing step (create agents, set policies, issue grants, freeze); the executing backend holds only the partner key and grant tokens.
- Policies: payee first (destinations: treasury withdrawal address), then payer (destinations: payee's NEAR Intents account and the treasury); `actions` only as needed; per-asset `per_transaction` and `daily` limits and a USD budget computed in atomic units for every planned operation, including the final withdrawals.
- ERC-8004 identities on BSC testnet owned by separate EOAs; invoice and rating keys are EOAs. Agent API native EVM keys are not used in v1 (their derivation is undocumented; using them publicly could link identities to Agent API accounts).

## 9. What runs where

| Piece | Development | Evidence |
|---|---|---|
| Agent API, confidential transfer, receipts | **simulated** (C7) | **live** mainnet, one run, all real spend ≤ 10 USDC |
| C1 heads | C7 keys | production C1 tracks the **live** log with NEAR's witness key |
| ERC-8004 | anvil fork of chain 97 | official registries on BSC testnet |
| C1, C3, verifier | anvil | BSC **testnet** |

Public evidence contains proofs, public inputs, transaction hashes, checkpoints, verification outputs and hashes of the real receipt and operation proofs. The real receipt and operation proofs stay private; the public, re-runnable example uses simulated data.

## 10. The mainnet run (≤ 10 USDC including every real cost; executed from an approved script)

0. Before spending: with the partner key, read `deposit` `min_amount` for the funding asset, and dry-quote both final withdrawals; size the payment so all fees, the owner's NEAR and the withdrawals fit in 10 USDC.
1. Fund the owner implicit account with the minimum NEAR its account needs (1Click from BSC).
2. Owner-signing step: create payee then payer agents, policies, grants.
3. Deposit from BSC to the payer agent; pay the payee against a Quietmark invoice; save receipt, status and operation proofs at once.
4. Withdraw both agents' balances to the treasury on BSC; record every fee.

The run is scheduled before 2026-12-28 so the circuit is built against real receipt bytes. Because `R` does not depend on C3, that payment can be rated against the final contracts later.

## 11. Testing (gate 2)

- Differential: C7 vs SDK; circuit vs SDK over fuzzed and adversarial inputs, one-way inclusion; the real receipt as a fixture.
- Solidity: inclusion and consistency vs an independent RFC 9162 implementation and the live vectors (sizes 17,024 and 17,076); Ed25519 with RFC 8032, Wycheproof and live heads; revocation clock (before, at and after the grace cutoff; not-earliest head index rejected); invariants (single-use nullifier and job, monotonic consistent heads, frozen terminal, no rating without every check, mirror failure keeps the rating); fork tests on chain-97 ERC-8004 (operator approval blocks only the mirror, identity transfer with zero `agentWallet`, self-rating refused); mutation testing; Slither and Aderyn.
- Benchmarks recorded as evidence: gas per head and per rating; proving time and memory.

## 12. Planned (only if time allows)

Hide the leaf index with in-circuit inclusion; notary cosignature on chain once a rotation rule exists (for example an on-chain TDX quote verifier); a non-recyclable rating cost.
