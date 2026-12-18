// Helpers to build, sign and encode QuietmarkRatings (C3) submissions from receipts, tiles and C1 heads.

import type { TileReader } from "@near-intents-agent-api/sdk";
import { encodeFunctionData, type Hex, type LocalAccount } from "viem";
import { fromHex, toHex } from "./bytes.ts";
import { entryOf, nodeHash, nullifierOf } from "./encodings.ts";
import {
  type InvoiceMessage,
  type PaidRatingMessage,
  invoiceDigest,
  invoiceTypedData,
  paidRatingTypedData,
} from "./eip712.ts";

export const REVOKE_GRACE_SECONDS = 600n;

export interface C1Head {
  size: bigint;
  root: Hex;
  acceptedAt: bigint;
}

export interface Submission {
  a: bigint;
  b: bigint;
  jobId: Hex;
  cp: Hex;
  cprice: Hex;
  minTier: number;
  tier: number;
  rating: number;
  deadline: bigint;
  headIndex: bigint;
  leafIndex: bigint;
  entry: Hex;
  path: Hex[];
  nullifier: Hex;
  cutoffHeadIndex: bigint;
}

export const QUIETMARK_RATINGS_ABI = [
  {
    type: "function",
    name: "addInvoiceKey",
    stateMutability: "nonpayable",
    inputs: [
      { name: "b", type: "uint256" },
      { name: "key", type: "address" },
    ],
    outputs: [],
  },
  {
    type: "function",
    name: "revokeInvoiceKey",
    stateMutability: "nonpayable",
    inputs: [
      { name: "b", type: "uint256" },
      { name: "key", type: "address" },
    ],
    outputs: [],
  },
  {
    type: "function",
    name: "submit",
    stateMutability: "nonpayable",
    inputs: [
      {
        name: "s",
        type: "tuple",
        components: [
          { name: "a", type: "uint256" },
          { name: "b", type: "uint256" },
          { name: "jobId", type: "bytes32" },
          { name: "cp", type: "bytes32" },
          { name: "cprice", type: "bytes32" },
          { name: "minTier", type: "uint8" },
          { name: "tier", type: "uint8" },
          { name: "rating", type: "uint8" },
          { name: "deadline", type: "uint64" },
          { name: "headIndex", type: "uint256" },
          { name: "leafIndex", type: "uint256" },
          { name: "entry", type: "bytes32" },
          { name: "path", type: "bytes32[]" },
          { name: "nullifier", type: "bytes32" },
          { name: "cutoffHeadIndex", type: "uint256" },
        ],
      },
      { name: "proof", type: "bytes" },
      { name: "invoiceSig", type: "bytes" },
      { name: "ratingSig", type: "bytes" },
    ],
    outputs: [{ name: "ratingId", type: "uint256" }],
  },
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
  {
    type: "function",
    name: "invoiceDigest",
    stateMutability: "view",
    inputs: [
      { name: "a", type: "uint256" },
      { name: "b", type: "uint256" },
      { name: "jobId", type: "bytes32" },
      { name: "cp", type: "bytes32" },
      { name: "cprice", type: "bytes32" },
      { name: "minTier", type: "uint8" },
    ],
    outputs: [{ name: "", type: "bytes32" }],
  },
  {
    type: "function",
    name: "paidRatingDigest",
    stateMutability: "view",
    inputs: [
      { name: "a", type: "uint256" },
      { name: "b", type: "uint256" },
      { name: "jobId", type: "bytes32" },
      { name: "invDigest", type: "bytes32" },
      { name: "nullifier", type: "bytes32" },
      { name: "tier", type: "uint8" },
      { name: "rating", type: "uint8" },
      { name: "deadline", type: "uint64" },
    ],
    outputs: [{ name: "", type: "bytes32" }],
  },
  {
    type: "event",
    name: "PaidRating",
    inputs: [
      { name: "a", type: "uint256", indexed: true },
      { name: "b", type: "uint256", indexed: true },
      { name: "jobId", type: "bytes32", indexed: true },
      { name: "tier", type: "uint8", indexed: false },
      { name: "rating", type: "uint8", indexed: false },
      { name: "headIndex", type: "uint256", indexed: false },
      { name: "leafIndex", type: "uint256", indexed: false },
      { name: "nullifier", type: "bytes32", indexed: false },
    ],
  },
  {
    type: "event",
    name: "MirrorFailed",
    inputs: [
      { name: "b", type: "uint256", indexed: true },
      { name: "nullifier", type: "bytes32", indexed: true },
    ],
  },
] as const;

export const WITNESSED_LOG_CLIENT_ABI = [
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
    name: "headCount",
    stateMutability: "view",
    inputs: [],
    outputs: [{ name: "", type: "uint256" }],
  },
  {
    type: "function",
    name: "latestHead",
    stateMutability: "view",
    inputs: [],
    outputs: [
      { name: "index", type: "uint256" },
      { name: "size", type: "uint64" },
      { name: "root", type: "bytes32" },
      { name: "acceptedAt", type: "uint64" },
    ],
  },
  {
    type: "function",
    name: "verifyInclusion",
    stateMutability: "view",
    inputs: [
      { name: "headIndex", type: "uint256" },
      { name: "leafIndex", type: "uint256" },
      { name: "entry", type: "bytes32" },
      { name: "path", type: "bytes32[]" },
    ],
    outputs: [{ name: "", type: "bool" }],
  },
  {
    type: "function",
    name: "frozen",
    stateMutability: "view",
    inputs: [],
    outputs: [{ name: "", type: "bool" }],
  },
] as const;

export const ERC8004_IDENTITY_ABI = [
  { type: "function", name: "register", stateMutability: "nonpayable", inputs: [], outputs: [{ name: "", type: "uint256" }] },
  { type: "function", name: "ownerOf", stateMutability: "view", inputs: [{ name: "agentId", type: "uint256" }], outputs: [{ name: "", type: "address" }] },
  { type: "function", name: "getAgentWallet", stateMutability: "view", inputs: [{ name: "agentId", type: "uint256" }], outputs: [{ name: "", type: "address" }] },
  { type: "function", name: "isAuthorizedOrOwner", stateMutability: "view", inputs: [{ name: "spender", type: "address" }, { name: "agentId", type: "uint256" }], outputs: [{ name: "", type: "bool" }] },
  { type: "function", name: "setApprovalForAll", stateMutability: "nonpayable", inputs: [{ name: "operator", type: "address" }, { name: "approved", type: "bool" }], outputs: [] },
  { type: "function", name: "transferFrom", stateMutability: "nonpayable", inputs: [{ name: "from", type: "address" }, { name: "to", type: "address" }, { name: "tokenId", type: "uint256" }], outputs: [] },
] as const;

export const ERC8004_REPUTATION_ABI = [
  {
    type: "function",
    name: "giveFeedback",
    stateMutability: "nonpayable",
    inputs: [
      { name: "agentId", type: "uint256" },
      { name: "value", type: "int128" },
      { name: "valueDecimals", type: "uint8" },
      { name: "tag1", type: "string" },
      { name: "tag2", type: "string" },
      { name: "endpoint", type: "string" },
      { name: "feedbackURI", type: "string" },
      { name: "feedbackHash", type: "bytes32" },
    ],
    outputs: [],
  },
  {
    type: "function",
    name: "getSummary",
    stateMutability: "view",
    inputs: [
      { name: "agentId", type: "uint256" },
      { name: "clientAddresses", type: "address[]" },
      { name: "tag1", type: "string" },
      { name: "tag2", type: "string" },
    ],
    outputs: [
      { name: "count", type: "uint64" },
      { name: "summaryValue", type: "int128" },
      { name: "summaryValueDecimals", type: "uint8" },
    ],
  },
] as const;

function tileIndexPath(index: number, width: number): string {
  let path = String(index % 1000).padStart(3, "0");
  for (let rest = Math.floor(index / 1000); rest > 0; rest = Math.floor(rest / 1000)) {
    path = `x${String(rest % 1000).padStart(3, "0")}/${path}`;
  }
  return width === 256 ? path : `${path}.p/${width}`;
}

function largestPowerOfTwoBelow(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

/**
 * Reconstructs the RFC 6962 inclusion path (bytes32[]) for `leafIndex` in a tree of `treeSize`
 * leaves by reading C2SP tlog-tiles via `readTile`.
 */
export async function buildInclusionPathFromTiles(
  readTile: TileReader,
  leafIndex: number | bigint,
  treeSize: number | bigint,
): Promise<Hex[]> {
  const idx = Number(leafIndex);
  const size = Number(treeSize);
  if (!Number.isSafeInteger(idx) || !Number.isSafeInteger(size) || idx < 0 || idx >= size) {
    throw new RangeError(`invalid leafIndex ${leafIndex} for treeSize ${treeSize}`);
  }
  const tileCache = new Map<string, Uint8Array>();
  const mthCache = new Map<string, Uint8Array>();

  async function readHashFromTile(level: number, hashIdx: number): Promise<Uint8Array> {
    const span = 256 ** level;
    const row = Math.floor(size / span);
    const tileIdx = Math.floor(hashIdx / 256);
    const offset = hashIdx % 256;
    const fullTiles = Math.floor(row / 256);
    const width = tileIdx < fullTiles ? 256 : row % 256;
    const path = `tile/${level}/${tileIndexPath(tileIdx, width)}`;
    let bytes = tileCache.get(path);
    if (!bytes) {
      const fetched = await readTile(path);
      if (!fetched) throw new Error(`missing tile ${path}`);
      if (fetched.length !== width * 32) {
        throw new Error(`unexpected tile length for ${path}: ${fetched.length}`);
      }
      bytes = fetched;
      tileCache.set(path, bytes);
    }
    return bytes.subarray(offset * 32, offset * 32 + 32);
  }

  async function mth(lo: number, hi: number): Promise<Uint8Array> {
    const len = hi - lo;
    const key = `${lo}:${hi}`;
    const hit = mthCache.get(key);
    if (hit) return hit;

    // Check if [lo, hi) is an exact tile hash at level L (span = 256^L)
    if (len === 1) {
      const h = await readHashFromTile(0, lo);
      mthCache.set(key, h);
      return h;
    }
    for (let level = 1; level < 6; level++) {
      const span = 256 ** level;
      if (len === span && lo % span === 0) {
        const h = await readHashFromTile(level, lo / span);
        mthCache.set(key, h);
        return h;
      }
      if (span > len) break;
    }

    const k = largestPowerOfTwoBelow(len);
    const left = await mth(lo, lo + k);
    const right = await mth(lo + k, hi);
    const h = nodeHash(left, right);
    mthCache.set(key, h);
    return h;
  }

  async function audit(m: number, lo: number, hi: number): Promise<Uint8Array[]> {
    const n = hi - lo;
    if (n === 1) return [];
    const k = largestPowerOfTwoBelow(n);
    if (m < k) {
      const sub = await audit(m, lo, lo + k);
      sub.push(await mth(lo + k, hi));
      return sub;
    }
    const sub = await audit(m - k, lo + k, hi);
    sub.push(await mth(lo, lo + k));
    return sub;
  }

  const raw = await audit(idx, 0, size);
  return raw.map((h) => `0x${toHex(h)}` as Hex);
}

/** Finds a C1 head index whose tree size includes `leafIndex` (`head.size > leafIndex`). */
export function findHeadIndexForLeaf(
  heads: readonly C1Head[],
  leafIndex: bigint | number,
  prefer: "latest" | "earliest" = "latest",
): number {
  const leaf = BigInt(leafIndex);
  if (prefer === "earliest") {
    for (let i = 0; i < heads.length; i++) {
      if (heads[i]!.size > leaf) return i;
    }
    throw new RangeError(`no C1 head covers leafIndex ${leaf}`);
  }
  for (let i = heads.length - 1; i >= 0; i--) {
    if (heads[i]!.size > leaf) return i;
  }
  throw new RangeError(`no C1 head covers leafIndex ${leaf}`);
}

/**
 * Finds the earliest C1 head accepted at or after `revokedAt + REVOKE_GRACE`.
 * Returns `undefined` when no head has reached the grace cutoff yet.
 */
export function findCutoffHeadIndex(
  heads: readonly C1Head[],
  revokedAt: bigint | number,
  revokeGraceSeconds: bigint | number = REVOKE_GRACE_SECONDS,
): number | undefined {
  const graceEnd = BigInt(revokedAt) + BigInt(revokeGraceSeconds);
  for (let i = 0; i < heads.length; i++) {
    if (heads[i]!.acceptedAt >= graceEnd) return i;
  }
  return undefined;
}

function asBytes32Hex(v: string | Uint8Array): Hex {
  if (typeof v === "string") {
    const clean = v.startsWith("0x") ? v.slice(2) : v;
    if (clean.length !== 64) throw new RangeError(`expected 32-byte hex, got ${v}`);
    return `0x${clean.toLowerCase()}` as Hex;
  }
  if (v.length !== 32) throw new RangeError(`expected 32 bytes, got ${v.length}`);
  return `0x${toHex(v)}` as Hex;
}

export interface BuildSubmissionFromTilesInput {
  invoice: InvoiceMessage;
  receipt: { leaf_index: string | number | bigint; opening: string };
  tier: number;
  rating: number;
  deadline: bigint | number;
  heads: readonly C1Head[];
  readTile: TileReader;
  headIndex?: number;
  preferHead?: "latest" | "earliest";
  /** Set when the invoice signing key has been revoked on C3. */
  invoiceKeyRevokedAt?: bigint | number;
  revokeGraceSeconds?: bigint | number;
}

/**
 * Builds a complete C3 `Submission` struct from an invoice, a receipt, C1 heads and a tile reader.
 * Computes `entry` and `nullifier` from `receipt.opening`, selects `headIndex`, computes the RFC 6962
 * inclusion path from tiles, and resolves `cutoffHeadIndex` when `invoiceKeyRevokedAt` is provided.
 */
export async function buildSubmissionFromTiles(input: BuildSubmissionFromTilesInput): Promise<Submission> {
  const leafIndex = BigInt(input.receipt.leaf_index);
  const headIdx =
    input.headIndex ?? findHeadIndexForLeaf(input.heads, leafIndex, input.preferHead ?? "latest");
  const head = input.heads[headIdx];
  if (!head || head.size <= leafIndex) {
    throw new RangeError(`headIndex ${headIdx} does not cover leafIndex ${leafIndex}`);
  }
  const path = await buildInclusionPathFromTiles(input.readTile, leafIndex, head.size);

  const prefix = "near-intents-agent-api/audit/v1\n";
  if (!input.receipt.opening.startsWith(prefix)) {
    throw new Error("receipt.opening missing audit/v1 prefix");
  }
  const parsed = JSON.parse(input.receipt.opening.slice(prefix.length)) as { resourceId?: string };
  if (typeof parsed.resourceId !== "string" || parsed.resourceId.length === 0) {
    throw new Error("receipt.opening missing resourceId");
  }

  let cutoffHeadIndex = 0n;
  if (input.invoiceKeyRevokedAt !== undefined) {
    const found = findCutoffHeadIndex(
      input.heads,
      input.invoiceKeyRevokedAt,
      input.revokeGraceSeconds ?? REVOKE_GRACE_SECONDS,
    );
    if (found !== undefined) {
      cutoffHeadIndex = BigInt(found);
    }
  }

  return {
    a: BigInt(input.invoice.a),
    b: BigInt(input.invoice.b),
    jobId: asBytes32Hex(input.invoice.jobId),
    cp: asBytes32Hex(input.invoice.Cp),
    cprice: asBytes32Hex(input.invoice.Cprice),
    minTier: input.invoice.minTier,
    tier: input.tier,
    rating: input.rating,
    deadline: BigInt(input.deadline),
    headIndex: BigInt(headIdx),
    leafIndex,
    entry: asBytes32Hex(entryOf(input.receipt.opening)),
    path,
    nullifier: asBytes32Hex(nullifierOf(parsed.resourceId)),
    cutoffHeadIndex,
  };
}

/** Signs an EIP-712 `Invoice` with the payee's invoice key account. */
export function signInvoice(
  account: LocalAccount,
  chainId: bigint | number,
  message: InvoiceMessage,
): Promise<Hex> {
  return account.signTypedData(invoiceTypedData(chainId, message));
}

/** Signs an EIP-712 `PaidRating` with an account authorized for payer `a`. */
export function signPaidRating(
  account: LocalAccount,
  chainId: bigint | number,
  verifyingContract: Hex,
  message: PaidRatingMessage,
): Promise<Hex> {
  return account.signTypedData(paidRatingTypedData(chainId, verifyingContract, message));
}

/** Convenience helper: derives `PaidRatingMessage` from an invoice + submission and signs it. */
export function signSubmissionRating(
  account: LocalAccount,
  chainId: bigint | number,
  verifyingContract: Hex,
  invoice: InvoiceMessage,
  submission: Submission,
): Promise<Hex> {
  const invDigest = invoiceDigest(chainId, invoice);
  return signPaidRating(account, chainId, verifyingContract, {
    a: submission.a,
    b: submission.b,
    jobId: submission.jobId,
    invoiceDigest: invDigest,
    nullifier: submission.nullifier,
    tier: submission.tier,
    rating: submission.rating,
    deadline: submission.deadline,
  });
}

/** Encodes `QuietmarkRatings.submit(s, proof, invoiceSig, ratingSig)` calldata. */
export function encodeSubmitCalldata(
  submission: Submission,
  proof: Hex | Uint8Array,
  invoiceSig: Hex,
  ratingSig: Hex,
): Hex {
  const proofHex: Hex =
    typeof proof === "string"
      ? ((proof.startsWith("0x") ? proof : `0x${proof}`) as Hex)
      : (`0x${toHex(proof)}` as Hex);
  // Sanity-check hex decoding for signatures
  fromHex(invoiceSig);
  fromHex(ratingSig);
  return encodeFunctionData({
    abi: QUIETMARK_RATINGS_ABI,
    functionName: "submit",
    args: [submission, proofHex, invoiceSig, ratingSig],
  });
}
