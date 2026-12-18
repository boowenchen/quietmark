import evidenceJson from "../../../../evidence.json";
import head17076Json from "../../../../fixtures/sol/live/head-17076.json";
import visibilityJson from "../../../../visibility.json";
import bscTokensJson from "./bsc-tokens.json";
import type { LogClockHead } from "../crypto-browser.ts";

export interface VisibilityFact {
  readonly fact: string;
  readonly visible_to: readonly string[];
  readonly granted_to?: readonly string[];
  readonly how: string;
}

export interface VisibilityData {
  readonly actors: readonly string[];
  readonly facts: readonly VisibilityFact[];
}

export interface EvidenceEntry {
  readonly kind: "tx" | "test" | "audit" | "benchmark" | "proof" | "route";
  readonly chain: string;
  readonly ref: string;
  readonly what: string;
  readonly at: string;
}

export interface BscTokenEntry {
  readonly asset_id: string;
  readonly symbol: string;
  readonly decimals: number;
  readonly blockchain: string;
  readonly price: number | null;
}

export const VISIBILITY_DATA = visibilityJson as VisibilityData;
export const EVIDENCE_DATA = evidenceJson as readonly EvidenceEntry[];
export const LIVE_HEAD_17076 = head17076Json;
export const BSC_TOKENS_DATA = bscTokensJson as {
  readonly total: number;
  readonly bsc_count: number;
  readonly bsc_tokens: readonly BscTokenEntry[];
};

/** Live BSC Testnet (Chain 97) deployed contracts & on-chain head sync (Sourcify exact-match verified). */
export const LIVE_CHAIN97_DEPLOYMENT = {
  chainId: 97,
  network: "BSC Testnet (Chain 97)",
  explorerBase: "https://testnet.bscscan.com",
  sourcifyBase: "https://sourcify.dev/#/lookup",
  contracts: [
    {
      id: "C1",
      name: "WitnessedLogClient",
      role: "Ed25519 + RFC 6962 Transparency Log Light Client",
      address: "0x991f9bb0CD8136f4681cee4f3344D032Af49cDee",
      deployTx: "0x72f347574e7c2e6081536089cae3e219cd0bc31ddfd822357473f20ec024062d",
      blockNumber: 149_224_317,
      gasUsed: 3_028_514,
      sourcifyMatchId: "62525800",
    },
    {
      id: "C2",
      name: "HonkVerifier",
      role: "bb 6.0.0 --optimized UltraHonk ZK Verifier (17,108 B)",
      address: "0x8fEBeAB13E3B26b70cD12CbB59bcD29D6648Be5a",
      deployTx: "0x676bb8e92d3c328acb092274c477deb6a6f2cd3ac0a6858cfe12ef7b82ed257d",
      blockNumber: 149_224_323,
      gasUsed: 3_751_506,
      sourcifyMatchId: "62525802",
    },
    {
      id: "C3",
      name: "QuietmarkRatings",
      role: "Invoice Keys, Log-Clock, ZK Verify & ERC-8004 Mirror",
      address: "0x16d5d261e5A3901f0A58479497eE2380536712dF",
      deployTx: "0x702cf1d2f1140bbad14988d9e59f1cf9f2bb733b03a8ce77cff75f4b6858a6f3",
      blockNumber: 149_224_330,
      gasUsed: 3_012_088,
      sourcifyMatchId: "62525805",
    },
  ],
  officialErc8004: {
    identity: "0x8004A818BFB912233c491871b3d84c89A494BD9e",
    reputation: "0x8004B663056A597Dffe9eCcC1965A193B7388713",
  },
  liveSubmitHead: {
    txHash: "0x9e2d9c82bab55eb6470978f0e36e65c230410efea7d271fa193ca00285871c61",
    blockNumber: 149_224_563,
    gasUsed: 404_136,
    fromSize: 17_076,
    toSize: 17_224,
    headIndex: 1,
    root: "0x19cb8a6a92daa6547f1fc6e1fdb1bebb61649d8971690b5cf03106afdbe0df27",
    consistencyProofHashes: 10,
    verifiedLiveReceiptLeaf: 17_202,
    verifiedLiveReceiptEntry: "0x60fa1ab65644bcdfde49745c9d840a634bc989d563c86ca3c2381fbf389174b0",
  },
} as const;

/** Real verified E2E replay data from reports/D/e2e-local.log (chain-97 anvil fork, 29.6s). */
export const E2E_REPLAY_RUN = {
  runtimeSeconds: 29.6,
  network: "BSC Testnet Fork (Chain 97, Prague)",
  modeLabel: "E2E REPLAY (SIMULATED PAYMENT · REAL PROOF & OFFICIAL ERC-8004)",
  contracts: {
    c1WitnessedLogClient: "0xfa17c6e3b26225fe30d624dff3bbf088f435d065",
    c2HonkVerifier: "0x70e1f1a1f2c170c67af596f5fdf8d1db52298a9b",
    c3QuietmarkRatings: "0x0ab8c2a5343d99d8fbb1a4639fe0861c0d0176d2",
    erc8004Identity: "0x8004A818BFB912233c491871b3d84c89A494BD9e",
    erc8004Reputation: "0x8004B663056A597Dffe9eCcC1965A193B7388713",
  },
  agents: {
    payerA: {
      agentId: "3320",
      owner: "0x6AA10d0AAbFC69101867da97C0315C4E4594F89d",
    },
    payeeB: {
      agentId: "3321",
      owner: "0x0a18A8BFE3D5d3CEcE2ee4bA145eE6f4f4610F40",
      invoiceKey: "0x3cAFE205B4DFa0d02adcC9692e46565732E1669B",
    },
  },
  payment: {
    assetId: "nep141:usdt.tether-token.near",
    assetLabel: "NEAR USDT (6 decimals)",
    amountAtomic: "2500000",
    amountDisplay: "2.50 USDT",
    recipientNearAccount: "payee-demo-b.near",
    minTier: 1,
    tier: 1,
    tierTag: "T1 (≥ $1.00)",
    rating: 94,
  },
  onChainResult: {
    headIndex: 1,
    headSize: 1,
    headRootPrefix: "0x83a0b630c1f1a90d...",
    headGas: 381_231,
    proofBytes: 9_536,
    proveSecondsNative: 4.7,
    circuitGates: 177_292,
    verifierGasOptimized: 745_973,
    verifierGasDefault: 2_589_684,
    submitTxHash: "0x948e05d96090adeaa39b9604e1647816866f4108fb9e5a8fb6317f54078a4ce6",
    submitGasCold: 1_508_072,
    submitGasWarm: 1_398_742,
    jobId: "0x293965dc21fd3cc3ac7751842344fcc51d11a0487b3dce610b90d9bf72c6eb39",
    nullifier: "0xfcde57c2bbc0e23f141e9faf4beef2c26aca590b0eac2f1e946c9b2cd58b3d58",
    leafIndex: 0,
    mirrored: true,
    erc8004Count: 1,
    erc8004SummaryValue: 94,
  },
} as const;

/** Real captured TEE Notary snapshot from /tee/notary + /tee/info (2026-12-18). */
export const CAPTURED_NOTARY_SNAPSHOT = {
  endpoint: "https://api.agentsonintents.com/tee/notary",
  logKey: "api.agentsonintents.com/log+51079495+AUOwqMtzVv1jogjVLhqt6yHOF3zhlPHbF0HbV4aDVts6",
  notaryKey: "api.agentsonintents.com/notary+00baebde+BMaU2gTCwSGeMTGg2AYFk88p10qOIsz0np31D8gYsUDL",
  logKeyHash: "51079495",
  notaryKeyHash: "00baebde",
  appId: "ac848c055df98994764db4cbcfe06fa7c467af91",
  composeHash: "85b7b6272702b457a0d09b19bfa3e272627a2bd0c58b38521289f43b480c12e8",
  osImageHash: "ec43cb8c5e04b6bb6c53b33b16076a01d83d01f7f4b703f2f78a0d947d6247e6",
  tdxVersion: 4,
  tdDebugEnabled: false,
  cosigTimestamp: 1797580691,
  checkpointSize: 17076,
  previousSize: 15306,
  previousLogKeyHash: "f0ff6bd1",
  previousNotaryKeyHash: "c51e8683",
  keyProvider: "kms",
  gatewayEnabled: false,
} as const;

export const LOG_CLOCK_SAMPLE_HEADS: readonly LogClockHead[] = [
  { index: 0, label: "H0 (Initial)", size: 17024, acceptedAtMin: 0 },
  { index: 1, label: "H1", size: 17050, acceptedAtMin: 6 },
  { index: 2, label: "H2", size: 17076, acceptedAtMin: 18 },
  { index: 3, label: "H3", size: 17112, acceptedAtMin: 30 },
  { index: 4, label: "H4", size: 17150, acceptedAtMin: 44 },
];

export const PIPELINE_STAGES = [
  {
    id: 1,
    code: "01 / IDENTITY",
    title: "ERC-8004 Registration & Invoice Key",
    badge: "TESTNET CHAIN 97",
    badgeTone: "teal" as const,
    summary:
      "Payer A (#3320) and Payee B (#3321) hold independent identities on the official chain-97 ERC-8004 IdentityRegistry. B registers a dedicated EOA invoice key on QuietmarkRatings.",
    publicState: [
      "IdentityRegistry: 0x8004A818...BD9e",
      "Payer A agentId = 3320 (separate EOA owner)",
      "Payee B agentId = 3321 (invoiceKey 0x3cAF...669B)",
    ],
    privateState: [
      "B's NEAR Intents account ID (never written to ERC-8004)",
      "A's NEAR Intents funding source & balances",
    ],
  },
  {
    id: 2,
    code: "02 / INVOICE",
    title: "Payee EIP-712 Invoice & Commitments",
    badge: "OFF-CHAIN HTTP 402",
    badgeTone: "ice" as const,
    summary:
      "Payee B quotes the job behind HTTP 402 with an EIP-712 Invoice binding salted SHA-256 commitments Cp (recipient) and Cprice (exact asset + amount) plus minTier = T1. No C3 verifyingContract in domain makes invoices portable across deployments.",
    publicState: [
      "jobId = 0x293965dc...eb39 (one-time per payee)",
      "Cp = SHA-256('quietmark/payee/v1' || 0x00 || recipient || 0x00 || salt)",
      "Cprice = SHA-256('quietmark/price/v1' || 0x00 || asset || 0x00 || amount || 0x00 || priceSalt)",
      "minTier = T1 (≥ $1.00 USD face value)",
    ],
    privateState: [
      "Exact invoice price: 2.50 USDT (2,500,000 atomic)",
      "Exact asset: nep141:usdt.tether-token.near",
      "Recipient account: payee-demo-b.near + 32-byte salts",
    ],
  },
  {
    id: 3,
    code: "03 / SETTLE",
    title: "NEAR Intents Confidential Transfer & Transparency Log",
    badge: "SIMULATED E2E · LIVE LOG VERIFIED",
    badgeTone: "amber" as const,
    summary:
      "Payer A settles via NEAR Intents Confidential Balance with reference = sha256:R. The operator appends a 32-byte commitment entry = SHA-256(opening) to the RFC 6962 transparency log; the relayer verifies witness + TEE notary TDX attestation before relaying head to C1.",
    publicState: [
      "Log leaf commitment: 32-byte SHA-256(opening) only",
      "Live log verified: all 17,024 leaves recomputed to signed root; 17,076 consistency proven",
      "46 BSC assets verified on GET /v1/tokens (5 USD stablecoins in circuit table)",
    ],
    privateState: [
      "Receipt opening JSON (action, createdAt, resourceId, salt)",
      "Receipt terms JSON (amount, asset, recipient, confidential: true)",
      "Payer & payee FAR confidential balances",
    ],
  },
  {
    id: 4,
    code: "04 / PROVE",
    title: "Local Noir UltraHonk ZK Proof",
    badge: "177,292 GATES · 745,973 GAS",
    badgeTone: "teal" as const,
    summary:
      "Payer A proves locally in Noir (nargo 1.0.0 + Barretenberg 6.0.0 UltraHonk ZK, keccak transcript) that the hidden receipt opening/terms match entry, R, Cp, Cprice, nullifier, and asset threshold ≥ minUnits[T1] — without revealing price, asset, or recipient.",
    publicState: [
      "11 public field elements (entry, R, Cp, Cprice, nullifier limbs + minUnits)",
      "Proof size: 9,536 bytes (ZK flavour enforced; non-ZK rejected)",
      "Single-contract --optimized HonkVerifier: 745,973 gas (3.47x vs 2.59M default)",
    ],
    privateState: [
      "Full opening (≤ 384 B) & terms (≤ 768 B) witnesses",
      "32-byte salt, 32-byte priceSalt, resourceId correlation ID",
    ],
  },
  {
    id: 5,
    code: "05 / VERIFY",
    title: "BSC QuietmarkRatings.submit()",
    badge: "1,508,072 GAS (COLD)",
    badgeTone: "teal" as const,
    summary:
      "QuietmarkRatings checks a != b, different owners, !C1.frozen(), RFC 6962 inclusion, single-use nullifier & jobId, log-clock invoice-key revocation cutoff, UltraHonk proof, and Payer A's EIP-712 PaidRating signature (rating 94/100).",
    publicState: [
      "submit tx: 0x948e05d9...ce6 (1,508,072 gas cold / 1,398,742 warm)",
      "Stored: a=3320, b=3321, tier=T1, rating=94, leafIndex=0",
      "Nullifier marked used: 0xfcde57c2...3d58",
    ],
    privateState: [
      "Zero dollar amount on chain (verified by test_noAmountOnChain)",
      "Zero balance or NEAR account identifier on chain",
    ],
  },
  {
    id: 6,
    code: "06 / MIRROR",
    title: "Official ERC-8004 Reputation Mirror",
    badge: "GAS-CAPPED 350K · MIRRORED",
    badgeTone: "teal" as const,
    summary:
      "QuietmarkRatings executes a gas-capped try/catch mirror into official ERC-8004 ReputationRegistry (tag1='quietmark-paid', tag2='T1', value=94). Even if the payee blocks mirroring via operator approval, the primary rating remains permanently stored.",
    publicState: [
      "ReputationRegistry: 0x8004B663...8713 (permissionless retryMirror() prevents low-gas front-run suppression)",
      "getSummary(3321, [C3], 'quietmark-paid', 'T1') => count=1, value=94",
      "Public on BSC for rated jobs: payer A (#3320) → payee B (#3321), jobId, tier ≥ T1, rating 94/100, leafIndex, nullifier, commitments & signers",
    ],
    privateState: [
      "Exact payment amount (2.50 USDT), asset choice, and payee NEAR account stay hidden behind Cp/Cprice",
      "Agent FAR balances and unrated confidential transfers stay off public chains (operator access-controlled per THREAT-MODEL.md)",
    ],
  },
] as const;

export const LEAK_METRICS = [
  {
    label: "Base x402 Public Settlements (7d)",
    value: "1,508,158",
    sub: "$335,034.80 USDC · 10,673 payers · 4,595 payees — 100% attributable",
  },
  {
    label: "BSC ERC-8004 Identities (2026-12-18)",
    value: "425,255",
    sub: "99.8% publish agentWallet == owner at registration (3,828 / 3,835)",
  },
  {
    label: "UltraHonk On-Chain Verify Gas",
    value: "745,973",
    sub: "3.47x savings vs 2,589,684 default · single 17,136 B contract",
  },
  {
    label: "Verification Suite",
    value: "266 + 12/12",
    sub: "84 Foundry + 6 Fork + 150 SDK/Circuit + 18 Relayer + 8 Web · 100% C3 mutations killed",
  },
] as const;
