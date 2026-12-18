import { randomBytes } from "node:crypto";
import {
  createPublicClient,
  createWalletClient,
  http,
  type Hex,
} from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { bscTestnet } from "viem/chains";
import {
  type AttestationVerificationReport,
  type TeeInfoResponse,
  type TeeNotaryResponse,
  verifyNotaryAttestation,
} from "./attestation.ts";
import {
  DEFAULT_HTTP_TIMEOUT_MS,
  DEFAULT_LOG_BASE,
  DEFAULT_ORIGIN,
  DEFAULT_WITNESS_KEY,
  type RelayerConfig,
} from "./config.ts";
import {
  type VerifiedWitnessHead,
  type WitnessResponseEnvelope,
  buildConsistencyProofFromTiles,
  fromHex,
  toHex,
  verifyConsistencyProof,
  verifyWitnessResponse,
  verifyWitnessSignatureFields,
} from "./crypto.ts";
import {
  EquivocationMonitor,
  type EquivocationProof,
  type SignedWitnessEvidence,
} from "./equivocation.ts";

export interface OnChainHead {
  readonly index: number;
  readonly size: number;
  readonly root: Hex;
  readonly acceptedAt: number;
}

export interface IndexedRating {
  readonly ratingId: number;
  readonly a: string;
  readonly b: string;
  readonly jobId: Hex;
  readonly nullifier: Hex;
  readonly headIndex: number;
  readonly leafIndex: number;
  readonly tier: number;
  readonly minTier: number;
  readonly rating: number;
  readonly timestamp: number;
  readonly mirrored: boolean;
  readonly source: "chain" | "e2e-replay";
}

export interface PayeeSummaryRecord {
  readonly payeeId: string;
  readonly count: number;
  readonly distinctPayers: number;
  readonly ratingSum: number;
  readonly averageRating: number;
  readonly tierCounts: readonly [number, number, number, number, number];
}

export interface ChainAdapter {
  isFrozen(): Promise<boolean>;
  getHeads(): Promise<readonly OnChainHead[]>;
  submitHead(params: {
    size: number;
    root: Hex;
    nonce: Hex;
    witnessSig: Hex;
    consistencyProof: readonly Hex[];
  }): Promise<{ txHash: Hex; headIndex: number }>;
  reportEquivocation(proof: EquivocationProof): Promise<{ txHash: Hex }>;
  getRatings(): Promise<readonly IndexedRating[]>;
  getPayeeSummary(payeeId: string): Promise<PayeeSummaryRecord | null>;
}

export interface UpstreamProvider {
  fetchWitnessHead(nonceHex: string): Promise<WitnessResponseEnvelope>;
  fetchNotary(): Promise<TeeNotaryResponse>;
  fetchTeeInfo(): Promise<TeeInfoResponse>;
  fetchConsistencyProof(fromSize: number, toSize: number): Promise<readonly Hex[]>;
}

const C1_ABI = [
  {
    type: "function",
    name: "frozen",
    stateMutability: "view",
    inputs: [],
    outputs: [{ name: "", type: "bool" }],
  },
  {
    type: "function",
    name: "headCount",
    stateMutability: "view",
    inputs: [],
    outputs: [{ name: "", type: "uint256" }],
  },
  {
    type: "function",
    name: "head",
    stateMutability: "view",
    inputs: [{ name: "i", type: "uint256" }],
    outputs: [
      { name: "size", type: "uint64" },
      { name: "root", type: "bytes32" },
      { name: "acceptedAt", type: "uint64" },
    ],
  },
  {
    type: "function",
    name: "submitHead",
    stateMutability: "nonpayable",
    inputs: [
      { name: "size", type: "uint64" },
      { name: "root", type: "bytes32" },
      { name: "nonce", type: "bytes32" },
      { name: "witnessSig", type: "bytes" },
      { name: "consistencyProof", type: "bytes32[]" },
    ],
    outputs: [{ name: "index", type: "uint256" }],
  },
  {
    type: "function",
    name: "reportEquivocation",
    stateMutability: "nonpayable",
    inputs: [
      { name: "size", type: "uint64" },
      { name: "rootA", type: "bytes32" },
      { name: "nonceA", type: "bytes32" },
      { name: "sigA", type: "bytes" },
      { name: "rootB", type: "bytes32" },
      { name: "nonceB", type: "bytes32" },
      { name: "sigB", type: "bytes" },
    ],
    outputs: [],
  },
] as const;

const C3_ABI = [
  {
    type: "function",
    name: "ratingCount",
    stateMutability: "view",
    inputs: [],
    outputs: [{ name: "", type: "uint256" }],
  },
  {
    type: "function",
    name: "ratingAt",
    stateMutability: "view",
    inputs: [{ name: "ratingId", type: "uint256" }],
    outputs: [
      {
        name: "",
        type: "tuple",
        components: [
          { name: "a", type: "uint256" },
          { name: "b", type: "uint256" },
          { name: "jobId", type: "bytes32" },
          { name: "nullifier", type: "bytes32" },
          { name: "headIndex", type: "uint256" },
          { name: "leafIndex", type: "uint256" },
          { name: "tier", type: "uint8" },
          { name: "minTier", type: "uint8" },
          { name: "rating", type: "uint8" },
          { name: "timestamp", type: "uint64" },
          { name: "mirrored", type: "bool" },
        ],
      },
    ],
  },
  {
    type: "function",
    name: "payeeSummary",
    stateMutability: "view",
    inputs: [{ name: "b", type: "uint256" }],
    outputs: [
      {
        name: "",
        type: "tuple",
        components: [
          { name: "count", type: "uint64" },
          { name: "distinctPayers", type: "uint64" },
          { name: "ratingSum", type: "uint256" },
          { name: "tierCounts", type: "uint64[5]" },
        ],
      },
    ],
  },
] as const;

/** Real viem BSC Testnet chain adapter (read-only when no signer key is configured). */
export class ViemBscChainAdapter implements ChainAdapter {
  private readonly pub;
  private readonly wallet;
  private readonly c1Address?: `0x${string}`;
  private readonly c3Address?: `0x${string}`;
  private readonly cachedHeads: OnChainHead[] = [];
  private readonly cachedRatings: IndexedRating[] = [];

  constructor(cfg: RelayerConfig) {
    const transport = http(cfg.bscRpcUrl, { timeout: cfg.httpTimeoutMs });
    this.pub = createPublicClient({ chain: bscTestnet, transport });
    this.c1Address = cfg.c1Address;
    this.c3Address = cfg.c3Address;
    this.wallet = cfg.relayerPrivateKey
      ? createWalletClient({
          account: privateKeyToAccount(cfg.relayerPrivateKey),
          chain: bscTestnet,
          transport,
        })
      : undefined;
  }

  async isFrozen(): Promise<boolean> {
    if (!this.c1Address) return false;
    return this.pub.readContract({
      address: this.c1Address,
      abi: C1_ABI,
      functionName: "frozen",
    });
  }

  /** Incrementally fetches only newly appended C1 heads to avoid unbounded RPC scans. */
  async getHeads(): Promise<readonly OnChainHead[]> {
    if (!this.c1Address) return [];
    const count = Number(
      await this.pub.readContract({
        address: this.c1Address,
        abi: C1_ABI,
        functionName: "headCount",
      }),
    );
    for (let i = this.cachedHeads.length; i < count; i++) {
      const [size, root, acceptedAt] = await this.pub.readContract({
        address: this.c1Address,
        abi: C1_ABI,
        functionName: "head",
        args: [BigInt(i)],
      });
      this.cachedHeads.push({
        index: i,
        size: Number(size),
        root,
        acceptedAt: Number(acceptedAt),
      });
    }
    return [...this.cachedHeads];
  }

  async submitHead(params: {
    size: number;
    root: Hex;
    nonce: Hex;
    witnessSig: Hex;
    consistencyProof: readonly Hex[];
  }): Promise<{ txHash: Hex; headIndex: number }> {
    if (!this.c1Address || !this.wallet) {
      throw new Error("C1 write requires QM_C1_ADDRESS and QM_RELAYER_PRIVATE_KEY");
    }
    const txHash = await this.wallet.writeContract({
      address: this.c1Address,
      abi: C1_ABI,
      functionName: "submitHead",
      args: [
        BigInt(params.size),
        params.root,
        params.nonce,
        params.witnessSig,
        [...params.consistencyProof],
      ],
    });
    const receipt = await this.pub.waitForTransactionReceipt({ hash: txHash });
    if (receipt.status !== "success") {
      throw new Error(`submitHead transaction reverted on chain: ${txHash}`);
    }
    const heads = await this.getHeads();
    return { txHash, headIndex: Math.max(0, heads.length - 1) };
  }

  async reportEquivocation(proof: EquivocationProof): Promise<{ txHash: Hex }> {
    if (!this.c1Address || !this.wallet) {
      throw new Error("reportEquivocation requires QM_C1_ADDRESS and QM_RELAYER_PRIVATE_KEY");
    }
    const txHash = await this.wallet.writeContract({
      address: this.c1Address,
      abi: C1_ABI,
      functionName: "reportEquivocation",
      args: [
        BigInt(proof.size),
        `0x${proof.rootA}`,
        `0x${proof.nonceA}`,
        `0x${proof.sigA}`,
        `0x${proof.rootB}`,
        `0x${proof.nonceB}`,
        `0x${proof.sigB}`,
      ],
    });
    const receipt = await this.pub.waitForTransactionReceipt({ hash: txHash });
    if (receipt.status !== "success") {
      throw new Error(`reportEquivocation transaction reverted on chain: ${txHash}`);
    }
    return { txHash };
  }

  /** Incrementally fetches newly appended C3 ratings (also refreshes unmirrored records). */
  async getRatings(): Promise<readonly IndexedRating[]> {
    if (!this.c3Address) return [];
    const count = Number(
      await this.pub.readContract({
        address: this.c3Address,
        abi: C3_ABI,
        functionName: "ratingCount",
      }),
    );
    // Refresh any previously unmirrored ratings in case retryMirror() succeeded
    for (let i = 0; i < this.cachedRatings.length; i++) {
      if (!this.cachedRatings[i]!.mirrored) {
        const r = await this.pub.readContract({
          address: this.c3Address,
          abi: C3_ABI,
          functionName: "ratingAt",
          args: [BigInt(i)],
        });
        if (r.mirrored) {
          this.cachedRatings[i] = { ...this.cachedRatings[i]!, mirrored: true };
        }
      }
    }
    for (let i = this.cachedRatings.length; i < count; i++) {
      const r = await this.pub.readContract({
        address: this.c3Address,
        abi: C3_ABI,
        functionName: "ratingAt",
        args: [BigInt(i)],
      });
      this.cachedRatings.push({
        ratingId: i,
        a: r.a.toString(),
        b: r.b.toString(),
        jobId: r.jobId,
        nullifier: r.nullifier,
        headIndex: Number(r.headIndex),
        leafIndex: Number(r.leafIndex),
        tier: r.tier,
        minTier: r.minTier,
        rating: r.rating,
        timestamp: Number(r.timestamp),
        mirrored: r.mirrored,
        source: "chain",
      });
    }
    return [...this.cachedRatings];
  }

  async getPayeeSummary(payeeId: string): Promise<PayeeSummaryRecord | null> {
    if (!this.c3Address) return null;
    const s = await this.pub.readContract({
      address: this.c3Address,
      abi: C3_ABI,
      functionName: "payeeSummary",
      args: [BigInt(payeeId)],
    });
    const count = Number(s.count);
    const sum = Number(s.ratingSum);
    return {
      payeeId,
      count,
      distinctPayers: Number(s.distinctPayers),
      ratingSum: sum,
      averageRating: count > 0 ? Number((sum / count).toFixed(2)) : 0,
      tierCounts: [
        Number(s.tierCounts[0]),
        Number(s.tierCounts[1]),
        Number(s.tierCounts[2]),
        Number(s.tierCounts[3]),
        Number(s.tierCounts[4]),
      ],
    };
  }
}

/**
 * Deterministic in-memory chain adapter for offline fixture mode and Vitest suites.
 * Mirrors Solidity `WitnessedLogClient` by enforcing REAL strict Ed25519 witness
 * signature verification on both `submitHead` and `reportEquivocation` (QM-RT-01).
 */
export class InMemoryChainAdapter implements ChainAdapter {
  private frozenFlag = false;
  private readonly heads: OnChainHead[];
  private readonly ratings: IndexedRating[];
  private readonly origin: string;
  private readonly witnessKeyHex: string;
  private txCounter = 1;

  constructor(
    initialHeads: readonly OnChainHead[] = [],
    initialRatings: readonly IndexedRating[] = [],
    options?: { origin?: string; witnessKey?: string },
  ) {
    this.heads = [...initialHeads];
    this.ratings = [...initialRatings];
    this.origin = options?.origin ?? DEFAULT_ORIGIN;
    this.witnessKeyHex = (options?.witnessKey ?? DEFAULT_WITNESS_KEY).toLowerCase();
  }

  async isFrozen(): Promise<boolean> {
    return this.frozenFlag;
  }

  async getHeads(): Promise<readonly OnChainHead[]> {
    return [...this.heads];
  }

  async submitHead(params: {
    size: number;
    root: Hex;
    nonce: Hex;
    witnessSig: Hex;
    consistencyProof: readonly Hex[];
  }): Promise<{ txHash: Hex; headIndex: number }> {
    if (this.frozenFlag) throw new Error("WitnessedLogClient: Frozen");
    const sigOk = verifyWitnessSignatureFields({
      origin: this.origin,
      witnessKeyHex: this.witnessKeyHex,
      size: params.size,
      rootHex: params.root,
      nonceHex: params.nonce,
      witnessSigHex: params.witnessSig,
    });
    if (!sigOk) {
      throw new Error("WitnessedLogClient: InvalidSignature");
    }

    const latest = this.heads.at(-1);
    if (latest) {
      if (params.size < latest.size) {
        throw new Error(`WitnessedLogClient: StaleHead(${params.size}, ${latest.size})`);
      }
      if (params.size === latest.size) {
        if (params.root.toLowerCase() !== latest.root.toLowerCase()) {
          throw new Error("WitnessedLogClient: RootMismatch");
        }
        return {
          txHash: `0x${(this.txCounter++).toString(16).padStart(64, "0")}` as Hex,
          headIndex: latest.index,
        };
      }
      if (latest.size > 0) {
        const ok = verifyConsistencyProof(
          latest.size,
          params.size,
          fromHex(latest.root),
          fromHex(params.root),
          params.consistencyProof.map((h) => fromHex(h)),
        );
        if (!ok) {
          throw new Error("WitnessedLogClient: InvalidConsistencyProof");
        }
      }
    }
    const headIndex = this.heads.length;
    this.heads.push({
      index: headIndex,
      size: params.size,
      root: params.root.toLowerCase() as Hex,
      acceptedAt: Math.floor(Date.now() / 1000),
    });
    return {
      txHash: `0x${(this.txCounter++).toString(16).padStart(64, "0")}` as Hex,
      headIndex,
    };
  }

  async reportEquivocation(proof: EquivocationProof): Promise<{ txHash: Hex }> {
    if (this.frozenFlag) throw new Error("WitnessedLogClient: Frozen");
    if (proof.rootA.toLowerCase() === proof.rootB.toLowerCase()) {
      throw new Error("WitnessedLogClient: SameRoot");
    }
    const okA = verifyWitnessSignatureFields({
      origin: this.origin,
      witnessKeyHex: this.witnessKeyHex,
      size: proof.size,
      rootHex: proof.rootA,
      nonceHex: proof.nonceA,
      witnessSigHex: proof.sigA,
    });
    const okB = verifyWitnessSignatureFields({
      origin: this.origin,
      witnessKeyHex: this.witnessKeyHex,
      size: proof.size,
      rootHex: proof.rootB,
      nonceHex: proof.nonceB,
      witnessSigHex: proof.sigB,
    });
    if (!okA || !okB) {
      throw new Error("WitnessedLogClient: InvalidSignature");
    }
    this.frozenFlag = true;
    return {
      txHash: `0x${(this.txCounter++).toString(16).padStart(64, "0")}` as Hex,
    };
  }

  async getRatings(): Promise<readonly IndexedRating[]> {
    return [...this.ratings];
  }

  async getPayeeSummary(payeeId: string): Promise<PayeeSummaryRecord | null> {
    const matched = this.ratings.filter((r) => r.b === payeeId);
    if (matched.length === 0) return null;
    const payers = new Set(matched.map((r) => r.a));
    const tiers: [number, number, number, number, number] = [0, 0, 0, 0, 0];
    let ratingSum = 0;
    for (const r of matched) {
      ratingSum += r.rating;
      if (r.tier >= 0 && r.tier < 5) tiers[r.tier]! += 1;
    }
    return {
      payeeId,
      count: matched.length,
      distinctPayers: payers.size,
      ratingSum,
      averageRating: Number((ratingSum / matched.length).toFixed(2)),
      tierCounts: tiers,
    };
  }
}

async function fetchWithTimeoutRetry(
  fetchImpl: typeof fetch,
  url: string,
  init: RequestInit,
  timeoutMs: number,
  retries = 1,
): Promise<Response> {
  let lastErr: unknown;
  for (let attempt = 0; attempt <= retries; attempt++) {
    try {
      const res = await fetchImpl(url, {
        ...init,
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (res.status >= 500 && attempt < retries) {
        continue;
      }
      return res;
    } catch (err) {
      lastErr = err;
      if (attempt >= retries) throw err;
    }
  }
  throw lastErr;
}

/**
 * Public HTTP upstream client for NEAR Intents Agent API + C2SP tlog-tiles (zero API keys).
 * Fail-closed on `/tee/info`, bounded by AbortSignal timeout + retry, and implements
 * real live RFC 6962 consistency proof generation from public C2SP hash tiles (QM-RT-02, QM-RT-04).
 */
export class HttpUpstreamProvider implements UpstreamProvider {
  private readonly agentApiBase: string;
  private readonly logBase: string;
  private readonly fetchImpl: typeof fetch;
  private readonly timeoutMs: number;
  private readonly tileCache = new Map<string, Uint8Array>();

  constructor(
    agentApiBase: string,
    logBase = DEFAULT_LOG_BASE,
    fetchImpl: typeof fetch = fetch,
    timeoutMs = DEFAULT_HTTP_TIMEOUT_MS,
  ) {
    this.agentApiBase = agentApiBase.replace(/\/+$/, "");
    this.logBase = logBase.replace(/\/+$/, "");
    this.fetchImpl = fetchImpl;
    this.timeoutMs = timeoutMs;
  }

  async fetchWitnessHead(nonceHex: string): Promise<WitnessResponseEnvelope> {
    const res = await fetchWithTimeoutRetry(
      this.fetchImpl,
      `${this.agentApiBase}/tee/witness?nonce=${encodeURIComponent(nonceHex)}`,
      { headers: { accept: "application/json" } },
      this.timeoutMs,
    );
    if (!res.ok) throw new Error(`GET /tee/witness failed: HTTP ${res.status}`);
    return (await res.json()) as WitnessResponseEnvelope;
  }

  async fetchNotary(): Promise<TeeNotaryResponse> {
    const res = await fetchWithTimeoutRetry(
      this.fetchImpl,
      `${this.agentApiBase}/tee/notary`,
      { headers: { accept: "application/json" } },
      this.timeoutMs,
    );
    if (!res.ok) throw new Error(`GET /tee/notary failed: HTTP ${res.status}`);
    return (await res.json()) as TeeNotaryResponse;
  }

  /** Fail-closed: throws on non-2xx or timeout so compose/KMS checks can never be silently bypassed. */
  async fetchTeeInfo(): Promise<TeeInfoResponse> {
    const res = await fetchWithTimeoutRetry(
      this.fetchImpl,
      `${this.agentApiBase}/tee/info`,
      { headers: { accept: "application/json" } },
      this.timeoutMs,
    );
    if (!res.ok) throw new Error(`GET /tee/info failed (fail-closed): HTTP ${res.status}`);
    return (await res.json()) as TeeInfoResponse;
  }

  async fetchTile(tilePath: string): Promise<Uint8Array | null> {
    // Full tiles (not ending in .p/<width>) are immutable and safe to cache across sync cycles.
    const isPartial = /\.p\/\d+$/.test(tilePath);
    if (!isPartial) {
      const hit = this.tileCache.get(tilePath);
      if (hit) return hit;
    }
    const res = await fetchWithTimeoutRetry(
      this.fetchImpl,
      `${this.logBase}/${tilePath.replace(/^\/+/, "")}`,
      { headers: { accept: "application/octet-stream" } },
      this.timeoutMs,
    );
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`GET /${tilePath} failed: HTTP ${res.status}`);
    const bytes = new Uint8Array(await res.arrayBuffer());
    if (!isPartial) {
      this.tileCache.set(tilePath, bytes);
    }
    return bytes;
  }

  async fetchConsistencyProof(fromSize: number, toSize: number): Promise<readonly Hex[]> {
    if (fromSize === 0 || fromSize === toSize) return [];
    const proof = await buildConsistencyProofFromTiles(
      (tilePath) => this.fetchTile(tilePath),
      fromSize,
      toSize,
    );
    return proof.map((h) => `0x${toHex(h)}` as Hex);
  }
}

export interface SyncCycleResult {
  readonly status:
    | "relayed"
    | "up_to_date"
    | "blocked_attestation"
    | "blocked_notary_mismatch"
    | "equivocation_reported"
    | "equivocation_suspected"
    | "frozen"
    | "error";
  readonly detail: string;
  readonly liveHead: VerifiedWitnessHead | null;
  readonly attestation: AttestationVerificationReport | null;
  readonly txHash?: Hex;
}

export class RelayerEngine {
  readonly config: RelayerConfig;
  readonly chain: ChainAdapter;
  readonly upstream: UpstreamProvider;
  readonly equivocation: EquivocationMonitor;

  private readonly startedAt = Date.now();
  private lastWitnessHead: VerifiedWitnessHead | null = null;
  private lastAttestation: AttestationVerificationReport | null = null;
  private lastSyncAt: string | null = null;
  private lastSyncStatus: SyncCycleResult["status"] | "idle" = "idle";
  private lastSyncDetail = "Not synced yet";
  private cachedFrozen = false;
  private cachedHeads: readonly OnChainHead[] = [];
  private cachedRatings: readonly IndexedRating[] = [];
  private cacheHydrated = false;
  private readonly fetchImpl: typeof fetch;
  private readonly nonceGenerator: () => string;

  constructor(params: {
    config: RelayerConfig;
    chain: ChainAdapter;
    upstream: UpstreamProvider;
    equivocation?: EquivocationMonitor;
    initialSignedHeads?: ReadonlyArray<{ size: number; root: string; evidence: SignedWitnessEvidence }>;
    fetchImpl?: typeof fetch;
    nonceGenerator?: () => string;
  }) {
    this.config = params.config;
    this.chain = params.chain;
    this.upstream = params.upstream;
    this.equivocation = params.equivocation ?? new EquivocationMonitor();
    this.fetchImpl = params.fetchImpl ?? fetch;
    this.nonceGenerator = params.nonceGenerator ?? (() => randomBytes(32).toString("hex"));

    for (const seeded of params.initialSignedHeads ?? []) {
      this.equivocation.seedTrustedHead(seeded.size, seeded.root, seeded.evidence);
    }
  }

  private async refreshChainCache(): Promise<void> {
    const [frozen, heads, ratings] = await Promise.all([
      this.chain.isFrozen(),
      this.chain.getHeads(),
      this.chain.getRatings(),
    ]);
    this.cachedFrozen = frozen;
    this.cachedHeads = heads;
    this.cachedRatings = ratings;
    this.cacheHydrated = true;
  }

  async syncOnce(): Promise<SyncCycleResult> {
    this.lastSyncAt = new Date().toISOString();
    try {
      await this.refreshChainCache();
      for (const h of this.cachedHeads) {
        // Seed root-only baseline (never fabricates zero signatures; preserves any existing signed evidence)
        this.equivocation.seedTrustedHead(h.size, h.root);
      }
      if (this.cachedFrozen) {
        return this.record("frozen", "WitnessedLogClient is permanently frozen", null, this.lastAttestation);
      }

      const nonce = this.nonceGenerator();
      const witnessEnv = await this.upstream.fetchWitnessHead(nonce);
      const witnessHead = verifyWitnessResponse(
        witnessEnv,
        this.config.origin,
        this.config.witnessKey,
        nonce,
      );
      this.lastWitnessHead = witnessHead;

      const eqObs = this.equivocation.observe(witnessHead);
      if (eqObs.kind === "actionable_proof") {
        const { txHash } = await this.chain.reportEquivocation(eqObs.proof);
        await this.refreshChainCache();
        return this.record(
          "equivocation_reported",
          `Witness equivocation proven on chain at size ${eqObs.proof.size}: ${eqObs.proof.rootA.slice(0, 12)} vs ${eqObs.proof.rootB.slice(0, 12)}`,
          witnessHead,
          this.lastAttestation,
          txHash,
        );
      }
      if (eqObs.kind === "root_only_conflict") {
        return this.record(
          "equivocation_suspected",
          eqObs.alert.detail,
          witnessHead,
          this.lastAttestation,
        );
      }

      const [notary, teeInfo] = await Promise.all([
        this.upstream.fetchNotary(),
        this.upstream.fetchTeeInfo(),
      ]);
      const attestation = await verifyNotaryAttestation(notary, {
        source: this.config.mode,
        expectedOrigin: this.config.origin,
        teeInfo,
        expectedAppId: this.config.expectedAppId,
        expectedComposeHash: this.config.expectedComposeHash,
        expectedOsImageHash: this.config.expectedOsImageHash,
        dstackVerifierUrl: this.config.dstackVerifierUrl,
        allowStructuralTdx: this.config.allowStructuralTdx,
        httpTimeoutMs: this.config.httpTimeoutMs,
        fetchImpl: this.fetchImpl,
      });
      this.lastAttestation = attestation;

      if (!attestation.ok) {
        const failed = attestation.checks
          .filter((c) => !c.ok)
          .map((c) => c.name)
          .join(", ");
        return this.record(
          "blocked_attestation",
          `Refused to relay: TEE notary/TDX verification failed (${failed})`,
          witnessHead,
          attestation,
        );
      }

      if (
        !attestation.checkpoint ||
        attestation.checkpoint.size !== witnessHead.size ||
        attestation.checkpoint.root.toLowerCase() !== witnessHead.root.toLowerCase()
      ) {
        return this.record(
          "blocked_notary_mismatch",
          `Refused to relay: notary checkpoint (${attestation.checkpoint?.size ?? "none"}) does not match witness head (${witnessHead.size})`,
          witnessHead,
          attestation,
        );
      }

      const latestOnChain = this.cachedHeads.at(-1);
      if (latestOnChain && witnessHead.size <= latestOnChain.size) {
        if (
          witnessHead.size === latestOnChain.size &&
          `0x${witnessHead.root}` !== latestOnChain.root.toLowerCase()
        ) {
          return this.record(
            "blocked_notary_mismatch",
            `Root mismatch at on-chain size ${latestOnChain.size}`,
            witnessHead,
            attestation,
          );
        }
        return this.record(
          "up_to_date",
          `C1 already at size ${latestOnChain.size} (live=${witnessHead.size})`,
          witnessHead,
          attestation,
        );
      }

      const fromSize = latestOnChain?.size ?? 0;
      const proofHexes = await this.upstream.fetchConsistencyProof(fromSize, witnessHead.size);
      if (latestOnChain && fromSize > 0) {
        const ok = verifyConsistencyProof(
          fromSize,
          witnessHead.size,
          fromHex(latestOnChain.root),
          fromHex(witnessHead.root),
          proofHexes.map((p) => fromHex(p)),
        );
        if (!ok) {
          return this.record(
            "error",
            `Local RFC 6962 consistency check failed for ${fromSize} -> ${witnessHead.size}`,
            witnessHead,
            attestation,
          );
        }
      }

      const { txHash, headIndex } = await this.chain.submitHead({
        size: witnessHead.size,
        root: `0x${witnessHead.root}`,
        nonce: `0x${witnessHead.nonce}`,
        witnessSig: `0x${witnessHead.witnessSig}`,
        consistencyProof: proofHexes,
      });
      await this.refreshChainCache();

      return this.record(
        "relayed",
        `Relayed head #${headIndex} (size ${fromSize} -> ${witnessHead.size})`,
        witnessHead,
        attestation,
        txHash,
      );
    } catch (err) {
      return this.record(
        "error",
        err instanceof Error ? err.message : String(err),
        this.lastWitnessHead,
        this.lastAttestation,
      );
    }
  }

  private record(
    status: SyncCycleResult["status"],
    detail: string,
    liveHead: VerifiedWitnessHead | null,
    attestation: AttestationVerificationReport | null,
    txHash?: Hex,
  ): SyncCycleResult {
    this.lastSyncStatus = status;
    this.lastSyncDetail = detail;
    return { status, detail, liveHead, attestation, txHash };
  }

  async getHealthSnapshot() {
    if (!this.cacheHydrated) await this.refreshChainCache();
    const latestOnChain = this.cachedHeads.at(-1) ?? null;
    const liveSize = this.lastWitnessHead?.size ?? null;
    const lagLeaves =
      liveSize !== null && latestOnChain !== null ? Math.max(0, liveSize - latestOnChain.size) : null;
    const mem = process.memoryUsage();
    const syncHealthy =
      this.lastSyncStatus !== "error" &&
      this.lastSyncStatus !== "blocked_attestation" &&
      this.lastSyncStatus !== "equivocation_suspected" &&
      this.lastSyncStatus !== "equivocation_reported";
    return {
      ok: !this.cachedFrozen && !this.equivocation.hasEquivocation() && syncHealthy,
      service: "quietmark-relayer",
      mode: this.config.mode,
      uptimeSeconds: Math.floor((Date.now() - this.startedAt) / 1000),
      lastSyncAt: this.lastSyncAt,
      lastSyncStatus: this.lastSyncStatus,
      lastSyncDetail: this.lastSyncDetail,
      c1Frozen: this.cachedFrozen,
      onChainHeadCount: this.cachedHeads.length,
      onChainSize: latestOnChain?.size ?? 0,
      liveWitnessSize: liveSize,
      lagLeaves,
      attestationOk: this.lastAttestation?.ok ?? null,
      attestationCryptographicallyVerified:
        this.lastAttestation?.cryptographicallyVerified ?? false,
      equivocationAlerts: this.equivocation.getAlerts().length,
      rootConflictAlerts: this.equivocation.getRootConflicts().length,
      memoryMb: {
        rss: Number((mem.rss / 1_048_576).toFixed(1)),
        heapUsed: Number((mem.heapUsed / 1_048_576).toFixed(1)),
      },
    };
  }

  async getHeadsSnapshot() {
    if (!this.cacheHydrated) await this.refreshChainCache();
    const latestOnChain = this.cachedHeads.at(-1) ?? null;
    const lagLeaves =
      this.lastWitnessHead && latestOnChain
        ? Math.max(0, this.lastWitnessHead.size - latestOnChain.size)
        : null;
    return {
      origin: this.config.origin,
      witnessKey: this.config.witnessKey,
      frozen: this.cachedFrozen,
      onChainHeads: this.cachedHeads,
      liveWitnessHead: this.lastWitnessHead,
      lagLeaves,
      equivocationAlerts: this.equivocation.getAlerts(),
      rootConflictAlerts: this.equivocation.getRootConflicts(),
    };
  }

  getAttestationSnapshot() {
    return this.lastAttestation;
  }

  async getRatingsSnapshot(filter?: { payeeId?: string; nullifier?: string }) {
    if (!this.cacheHydrated) await this.refreshChainCache();
    let ratings = [...this.cachedRatings];
    if (filter?.payeeId) {
      ratings = ratings.filter((r) => r.b === filter.payeeId);
    }
    if (filter?.nullifier) {
      const target = filter.nullifier.toLowerCase();
      ratings = ratings.filter((r) => r.nullifier.toLowerCase() === target);
    }

    const payeeIds = Array.from(new Set(ratings.map((r) => r.b)));
    const summaries: Record<string, PayeeSummaryRecord> = {};
    for (const pid of payeeIds) {
      const matched = this.cachedRatings.filter((r) => r.b === pid);
      const payers = new Set(matched.map((r) => r.a));
      const tiers: [number, number, number, number, number] = [0, 0, 0, 0, 0];
      let ratingSum = 0;
      for (const r of matched) {
        ratingSum += r.rating;
        if (r.tier >= 0 && r.tier < 5) tiers[r.tier]! += 1;
      }
      summaries[pid] = {
        payeeId: pid,
        count: matched.length,
        distinctPayers: payers.size,
        ratingSum,
        averageRating: matched.length > 0 ? Number((ratingSum / matched.length).toFixed(2)) : 0,
        tierCounts: tiers,
      };
    }

    return {
      totalCount: this.cachedRatings.length,
      filteredCount: ratings.length,
      ratings,
      payeeSummaries: summaries,
    };
  }
}
