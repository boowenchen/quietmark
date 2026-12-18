const ENCODER = new TextEncoder();

export interface CircuitAsset {
  readonly index: number;
  readonly symbol: string;
  readonly chain: string;
  readonly id: string;
  readonly decimals: number;
}

export const CIRCUIT_ASSETS: readonly CircuitAsset[] = [
  {
    index: 0,
    symbol: "USDC",
    chain: "BSC",
    id: "nep141:bnb-0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d.omdep.near",
    decimals: 18,
  },
  {
    index: 1,
    symbol: "USDT",
    chain: "BSC",
    id: "nep141:bnb-0x55d398326f99059ff775485246999027b3197955.omdep.near",
    decimals: 18,
  },
  {
    index: 2,
    symbol: "USDC",
    chain: "NEAR",
    id: "nep141:17208628f84f5d6ad33f0da3bbbeb27ffcb398eac501a31bd6ad2011e36133a1",
    decimals: 6,
  },
  {
    index: 3,
    symbol: "USDT",
    chain: "NEAR",
    id: "nep141:usdt.tether-token.near",
    decimals: 6,
  },
  {
    index: 4,
    symbol: "USDC",
    chain: "Base",
    id: "nep141:base-0x833589fcd6edb6e08f4c7c32d4f71b54bda02913.omft.near",
    decimals: 6,
  },
];

export interface TierSpec {
  readonly tier: number;
  readonly tag: string;
  readonly minUsd: string;
  readonly minUnits: bigint; // 10^-6 face units
}

export const TIER_SPECS: readonly TierSpec[] = [
  { tier: 0, tag: "T0", minUsd: "$0.01", minUnits: 10_000n },
  { tier: 1, tag: "T1", minUsd: "$1.00", minUnits: 1_000_000n },
  { tier: 2, tag: "T2", minUsd: "$10.00", minUnits: 10_000_000n },
  { tier: 3, tag: "T3", minUsd: "$100.00", minUnits: 100_000_000n },
  { tier: 4, tag: "T4", minUsd: "$1,000.00", minUnits: 1_000_000_000n },
];

export function utf8Bytes(s: string): Uint8Array {
  return ENCODER.encode(s);
}

export function concatBytes(...parts: readonly Uint8Array[]): Uint8Array {
  const len = parts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(len);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

export function toHex(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i++) {
    s += bytes[i]!.toString(16).padStart(2, "0");
  }
  return s;
}

export function fromHex(hex: string): Uint8Array {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error(`Invalid hex string: ${hex}`);
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export async function sha256(bytes: Uint8Array): Promise<Uint8Array> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await globalThis.crypto.subtle.digest("SHA-256", copy);
  return new Uint8Array(digest);
}

/** Parses human USD decimal string (e.g. "2.50") into atomic units for the chosen asset. */
export function parseDecimalToAtomic(decimalInput: string, decimals: number): bigint | null {
  const trimmed = decimalInput.trim();
  if (!/^\d+(\.\d+)?$/.test(trimmed)) return null;
  const [whole, frac = ""] = trimmed.split(".");
  if (frac.length > decimals) return null;
  const padded = frac.padEnd(decimals, "0");
  return BigInt(`${whole}${padded}`);
}

export function classifyTier(assetIndex: number, atomicAmount: bigint): number {
  const asset = CIRCUIT_ASSETS[assetIndex];
  if (!asset) return -1;
  const scale = 10n ** BigInt(asset.decimals - 6);
  let best = -1;
  for (const t of TIER_SPECS) {
    if (atomicAmount >= t.minUnits * scale) {
      best = t.tier;
    }
  }
  return best;
}

/** SPEC §3: Cp = SHA-256("quietmark/payee/v1" || 0x00 || recipient || 0x00 || salt32) */
export async function computePayeeCommitment(recipient: string, saltHex: string): Promise<string> {
  const salt = fromHex(saltHex);
  if (salt.length !== 32) throw new Error("salt must be 32 bytes");
  const digest = await sha256(
    concatBytes(
      utf8Bytes("quietmark/payee/v1"),
      Uint8Array.of(0),
      utf8Bytes(recipient),
      Uint8Array.of(0),
      salt,
    ),
  );
  return `0x${toHex(digest)}`;
}

/** SPEC §3: Cprice = SHA-256("quietmark/price/v1" || 0x00 || asset || 0x00 || amount || 0x00 || priceSalt32) */
export async function computePriceCommitment(
  assetId: string,
  amountAtomic: string,
  priceSaltHex: string,
): Promise<string> {
  const salt = fromHex(priceSaltHex);
  if (salt.length !== 32) throw new Error("priceSalt must be 32 bytes");
  const digest = await sha256(
    concatBytes(
      utf8Bytes("quietmark/price/v1"),
      Uint8Array.of(0),
      utf8Bytes(assetId),
      Uint8Array.of(0),
      utf8Bytes(amountAtomic),
      Uint8Array.of(0),
      salt,
    ),
  );
  return `0x${toHex(digest)}`;
}

/** SPEC §6: nullifier = SHA-256("quietmark/nullifier/v1" || 0x00 || resourceId) */
export async function computeNullifier(resourceId: string): Promise<string> {
  const digest = await sha256(
    concatBytes(utf8Bytes("quietmark/nullifier/v1"), Uint8Array.of(0), utf8Bytes(resourceId)),
  );
  return `0x${toHex(digest)}`;
}

export interface InclusionStepTrace {
  readonly depth: number;
  readonly side: "left-sibling" | "right-sibling";
  readonly siblingHex: string;
  readonly resultHex: string;
}

export interface InclusionVerificationResult {
  readonly valid: boolean;
  readonly leafHashHex: string;
  readonly computedRootHex: string;
  readonly expectedRootHex: string;
  readonly steps: readonly InclusionStepTrace[];
}

/** Live RFC 6962 / RFC 9162 Merkle inclusion verification with full step trace. */
export async function verifyInclusionWithTrace(
  leafIndex: number,
  treeSize: number,
  entryHex: string,
  expectedRootHex: string,
  pathHexes: readonly string[],
): Promise<InclusionVerificationResult> {
  const expectedClean = expectedRootHex.replace(/^0x/, "").toLowerCase();
  const entryBytes = fromHex(entryHex);
  let r = await sha256(concatBytes(Uint8Array.of(0x00), entryBytes));
  const leafHashHex = toHex(r);
  const steps: InclusionStepTrace[] = [];

  if (leafIndex < 0 || treeSize <= 0 || leafIndex >= treeSize) {
    return {
      valid: false,
      leafHashHex,
      computedRootHex: leafHashHex,
      expectedRootHex: expectedClean,
      steps,
    };
  }

  let fn = BigInt(leafIndex);
  let sn = BigInt(treeSize) - 1n;
  let failedEarly = false;

  for (let i = 0; i < pathHexes.length; i++) {
    const sibling = fromHex(pathHexes[i]!);
    if (sn === 0n) {
      failedEarly = true;
      break;
    }
    if ((fn & 1n) === 1n || fn === sn) {
      r = await sha256(concatBytes(Uint8Array.of(0x01), sibling, r));
      steps.push({
        depth: i + 1,
        side: "left-sibling",
        siblingHex: toHex(sibling),
        resultHex: toHex(r),
      });
      while ((fn & 1n) === 0n && fn !== 0n) {
        fn >>= 1n;
        sn >>= 1n;
      }
    } else {
      r = await sha256(concatBytes(Uint8Array.of(0x01), r, sibling));
      steps.push({
        depth: i + 1,
        side: "right-sibling",
        siblingHex: toHex(sibling),
        resultHex: toHex(r),
      });
    }
    fn >>= 1n;
    sn >>= 1n;
  }

  const computedRootHex = toHex(r);
  return {
    valid: !failedEarly && sn === 0n && computedRootHex === expectedClean,
    leafHashHex,
    computedRootHex,
    expectedRootHex: expectedClean,
    steps,
  };
}

/** Live RFC 6962 / RFC 9162 consistency proof verification in browser Web Crypto. */
export async function verifyConsistencyBrowser(
  size1: number,
  size2: number,
  root1Hex: string,
  root2Hex: string,
  proofHexes: readonly string[],
): Promise<boolean> {
  if (size1 <= 0 || size2 < size1) return false;
  const r1Clean = root1Hex.replace(/^0x/, "").toLowerCase();
  const r2Clean = root2Hex.replace(/^0x/, "").toLowerCase();
  if (size1 === size2) return proofHexes.length === 0 && r1Clean === r2Clean;
  if (proofHexes.length === 0) return false;

  let fn = BigInt(size1) - 1n;
  let sn = BigInt(size2) - 1n;
  while ((fn & 1n) === 1n) {
    fn >>= 1n;
    sn >>= 1n;
  }

  let fr = fn === 0n ? fromHex(r1Clean) : fromHex(proofHexes[0]!);
  let sr = fr;
  let idx = fn === 0n ? 0 : 1;

  for (; idx < proofHexes.length; idx++) {
    const c = fromHex(proofHexes[idx]!);
    if (sn === 0n) return false;
    if ((fn & 1n) === 1n || fn === sn) {
      fr = await sha256(concatBytes(Uint8Array.of(0x01), c, fr));
      sr = await sha256(concatBytes(Uint8Array.of(0x01), c, sr));
      while ((fn & 1n) === 0n && fn !== 0n) {
        fn >>= 1n;
        sn >>= 1n;
      }
    } else {
      sr = await sha256(concatBytes(Uint8Array.of(0x01), sr, c));
    }
    fn >>= 1n;
    sn >>= 1n;
  }

  return sn === 0n && toHex(fr) === r1Clean && toHex(sr) === r2Clean;
}

export interface LogClockHead {
  readonly index: number;
  readonly label: string;
  readonly size: number;
  readonly acceptedAtMin: number; // minutes from t=0 for timeline clarity
}

export interface LogClockVerdict {
  readonly graceEndMin: number;
  readonly cutoffHead: LogClockHead | null;
  readonly rateable: boolean;
  readonly verdictCode:
    | "ACTIVE_KEY"
    | "ACCEPTED_PRE_GRACE_HEAD"
    | "ACCEPTED_BEFORE_CUTOFF"
    | "REJECTED_AT_OR_AFTER_CUTOFF";
  readonly explanation: string;
}

/**
 * Mirrors QuietmarkRatings._checkRevocationCutoff (SPEC §7):
 * A revoked invoice key remains valid for receipts with leafIndex < cutoffSize,
 * where cutoff is the earliest C1 head accepted at or after revokedAt + REVOKE_GRACE (10 min).
 */
export function evaluateLogClock(
  heads: readonly LogClockHead[],
  revokedAtMin: number | null,
  leafIndex: number,
  graceMin = 10,
): LogClockVerdict {
  if (revokedAtMin === null) {
    return {
      graceEndMin: 0,
      cutoffHead: null,
      rateable: true,
      verdictCode: "ACTIVE_KEY",
      explanation: "Invoice key is active; any included receipt signed by this key is rateable.",
    };
  }
  const graceEndMin = revokedAtMin + graceMin;
  const cutoffHead = heads.find((h) => h.acceptedAtMin >= graceEndMin) ?? null;

  if (!cutoffHead) {
    return {
      graceEndMin,
      cutoffHead: null,
      rateable: true,
      verdictCode: "ACCEPTED_PRE_GRACE_HEAD",
      explanation: `No C1 head has been accepted at or after T+${graceEndMin}m yet (latest head is T+${heads.at(-1)?.acceptedAtMin ?? 0}m). Payment stays rateable during grace window.`,
    };
  }

  if (leafIndex < cutoffHead.size) {
    return {
      graceEndMin,
      cutoffHead,
      rateable: true,
      verdictCode: "ACCEPTED_BEFORE_CUTOFF",
      explanation: `Leaf #${leafIndex} < cutoff size ${cutoffHead.size} (earliest head ${cutoffHead.label} at T+${cutoffHead.acceptedAtMin}m ≥ T+${graceEndMin}m). Payee cannot void an already-settled payment by revoking the key afterward.`,
    };
  }

  return {
    graceEndMin,
    cutoffHead,
    rateable: false,
    verdictCode: "REJECTED_AT_OR_AFTER_CUTOFF",
    explanation: `Leaf #${leafIndex} ≥ cutoff size ${cutoffHead.size} (${cutoffHead.label} at T+${cutoffHead.acceptedAtMin}m). Contract reverts InvoiceKeyRevokedError — leaked key blast radius is capped at 10 min + relay delay.`,
  };
}
