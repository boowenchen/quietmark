// Constants pinned by INTERFACES.md section 3.

export const ORIGIN = "api.agentsonintents.com/log";
export const WITNESS_KEY = "598165a18b588f504e159c0e2573d73983ae22bf15cf80d36902276d63a11101";
export const ERC8004_CHAIN97 = {
  chainId: 97,
  identityRegistry: "0x8004A818BFB912233c491871b3d84c89A494BD9e",
  reputationRegistry: "0x8004B663056A597Dffe9eCcC1965A193B7388713",
} as const;

export interface AssetInfo {
  readonly index: number;
  readonly id: string;
  readonly decimals: number;
}

/** Index order is part of the circuit and contract ABI. */
export const ASSETS: readonly AssetInfo[] = [
  { index: 0, id: "nep141:bnb-0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d.omdep.near", decimals: 18 },
  { index: 1, id: "nep141:bnb-0x55d398326f99059ff775485246999027b3197955.omdep.near", decimals: 18 },
  { index: 2, id: "nep141:17208628f84f5d6ad33f0da3bbbeb27ffcb398eac501a31bd6ad2011e36133a1", decimals: 6 },
  { index: 3, id: "nep141:usdt.tether-token.near", decimals: 6 },
  { index: 4, id: "nep141:base-0x833589fcd6edb6e08f4c7c32d4f71b54bda02913.omft.near", decimals: 6 },
];

/** Tier thresholds in 10^-6 face units. */
export const MIN_UNITS: readonly bigint[] = [
  10_000n,
  1_000_000n,
  10_000_000n,
  100_000_000n,
  1_000_000_000n,
];

export function assetIndex(id: string): number {
  const found = ASSETS.find((a) => a.id === id);
  return found ? found.index : -1;
}

/** Atomic-unit threshold for a tier on an asset: minUnits * 10^(decimals - 6). */
export function thresholdAtomic(tier: number, asset: string): bigint {
  const info = ASSETS.find((a) => a.id === asset);
  const min = MIN_UNITS[tier];
  if (!info || min === undefined) throw new RangeError("unknown asset or tier");
  return min * 10n ** BigInt(info.decimals - 6);
}

/** Highest tier whose threshold the amount meets, or -1. */
export function tierOf(asset: string, amount: bigint): number {
  let best = -1;
  for (let t = 0; t < MIN_UNITS.length; t++) {
    if (amount >= thresholdAtomic(t, asset)) best = t;
  }
  return best;
}
