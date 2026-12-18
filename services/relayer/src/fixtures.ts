import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { Hex } from "viem";
import type { TeeInfoResponse, TeeNotaryResponse } from "./attestation.ts";
import { DEFAULT_ORIGIN, DEFAULT_WITNESS_KEY } from "./config.ts";
import { type WitnessResponseEnvelope, verifyWitnessResponse } from "./crypto.ts";
import type { SignedWitnessEvidence } from "./equivocation.ts";
import {
  InMemoryChainAdapter,
  type IndexedRating,
  type OnChainHead,
  type UpstreamProvider,
} from "./sync.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
// All fixture files live inside services/relayer/fixtures/ so Docker builds never hit ENOENT (QM-RT-04)
const FIXTURES_DIR = resolve(HERE, "../fixtures");

export interface LiveHeadFixture {
  readonly origin: string;
  readonly size: number;
  readonly root: string;
  readonly nonce: string;
  readonly payload: string;
  readonly witnessSig: string;
  readonly witnessKey: string;
  readonly consistency: {
    readonly size1: number;
    readonly root1: string;
    readonly size2: number;
    readonly root2: string;
    readonly proof: readonly string[];
  };
}

export function loadBundledFixtures(): {
  head17076: LiveHeadFixture;
  witness17024: WitnessResponseEnvelope;
  notary17076: TeeNotaryResponse;
  teeInfo: TeeInfoResponse;
} {
  const head17076 = JSON.parse(
    readFileSync(resolve(FIXTURES_DIR, "head-17076.json"), "utf8"),
  ) as LiveHeadFixture;
  const witness17024 = JSON.parse(
    readFileSync(resolve(FIXTURES_DIR, "witness-17024.json"), "utf8"),
  ) as WitnessResponseEnvelope;
  const notary17076 = JSON.parse(
    readFileSync(resolve(FIXTURES_DIR, "live-tee-notary-17076.json"), "utf8"),
  ) as TeeNotaryResponse;
  const teeInfo = JSON.parse(
    readFileSync(resolve(FIXTURES_DIR, "live-tee-info.json"), "utf8"),
  ) as TeeInfoResponse;
  return { head17076, witness17024, notary17076, teeInfo };
}

/** Real captured E2E replay rating from reports/D/e2e-local.log (chain-97 anvil fork). */
export const E2E_REPLAY_RATINGS: readonly IndexedRating[] = [
  {
    ratingId: 0,
    a: "3320",
    b: "3321",
    jobId: "0x293965dc21fd3cc3ac7751842344fcc51d11a0487b3dce610b90d9bf72c6eb39",
    nullifier: "0xfcde57c2bbc0e23f141e9faf4beef2c26aca590b0eac2f1e946c9b2cd58b3d58",
    headIndex: 1,
    leafIndex: 0,
    tier: 1,
    minTier: 1,
    rating: 94,
    timestamp: 1797589000,
    mirrored: true,
    source: "e2e-replay",
  },
];

/**
 * Offline fixture provider backed by real captured NEAR Intents public probes:
 * initial checkpoint size 17,024 (with authentic witness signature) ->
 * live witness + TEE notary checkpoint size 17,076.
 */
export function createOfflineFixtureEnvironment(): {
  chain: InMemoryChainAdapter;
  upstream: UpstreamProvider;
  fixedNonce: string;
  initialSignedHeads: ReadonlyArray<{ size: number; root: string; evidence: SignedWitnessEvidence }>;
} {
  const { head17076, witness17024, notary17076, teeInfo } = loadBundledFixtures();
  const verified17024 = verifyWitnessResponse(witness17024, DEFAULT_ORIGIN, DEFAULT_WITNESS_KEY);

  const initialHeads: OnChainHead[] = [
    {
      index: 0,
      size: head17076.consistency.size1,
      root: `0x${head17076.consistency.root1}` as Hex,
      acceptedAt: 1797576800,
    },
  ];

  const chain = new InMemoryChainAdapter(initialHeads, E2E_REPLAY_RATINGS, {
    origin: head17076.origin,
    witnessKey: head17076.witnessKey,
  });

  const witnessEnvelope: WitnessResponseEnvelope = {
    payload: head17076.payload,
    signature: Buffer.from(head17076.witnessSig, "hex").toString("base64"),
  };

  const upstream: UpstreamProvider = {
    async fetchWitnessHead() {
      return witnessEnvelope;
    },
    async fetchNotary() {
      return notary17076;
    },
    async fetchTeeInfo() {
      return teeInfo;
    },
    async fetchConsistencyProof(fromSize: number, toSize: number) {
      if (fromSize === head17076.consistency.size1 && toSize === head17076.consistency.size2) {
        return head17076.consistency.proof.map((h) => `0x${h}` as Hex);
      }
      return [];
    },
  };

  return {
    chain,
    upstream,
    fixedNonce: head17076.nonce,
    initialSignedHeads: [
      {
        size: verified17024.size,
        root: verified17024.root,
        evidence: { nonce: verified17024.nonce, witnessSig: verified17024.witnessSig },
      },
    ],
  };
}
