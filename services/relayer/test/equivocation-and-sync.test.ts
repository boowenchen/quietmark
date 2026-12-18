import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { describe, expect, it } from "vitest";
import { loadConfig } from "../src/config.ts";
import {
  buildConsistencyProofFromLeaves,
  buildWitnessPayload,
  fromHex,
  leafHash,
  merkleTreeHash,
  toHex,
  utf8,
  verifyConsistencyProof,
  verifyInclusionProof,
  verifyWitnessResponse,
} from "../src/crypto.ts";
import { createOfflineFixtureEnvironment, loadBundledFixtures } from "../src/fixtures.ts";
import {
  HttpUpstreamProvider,
  InMemoryChainAdapter,
  RelayerEngine,
  type UpstreamProvider,
} from "../src/sync.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO_FIXTURES = resolve(HERE, "../../../fixtures");

function makeSignedWitnessEnvelope(
  privKey: Uint8Array,
  origin: string,
  size: number,
  rootHex: string,
  nonceHex: string,
) {
  const payload = buildWitnessPayload(origin, size, rootHex, nonceHex);
  const sig = ed25519.sign(utf8(`naa-checkpoint-witness/v1/response\n${payload}`), privKey);
  return {
    payload,
    signature: Buffer.from(sig).toString("base64"),
  };
}

describe("Relayer sync, live tile consistency, and hardened equivocation guard (QM-RT-01 & QM-RT-04)", () => {
  it("relays real live head 17,024 -> 17,076 after verifying witness, notary cosig, TDX quote, and consistency", async () => {
    const fx = createOfflineFixtureEnvironment();
    const config = loadConfig({ QM_MODE: "fixture" });
    const engine = new RelayerEngine({
      config,
      chain: fx.chain,
      upstream: fx.upstream,
      initialSignedHeads: fx.initialSignedHeads,
      nonceGenerator: () => fx.fixedNonce,
    });

    const first = await engine.syncOnce();
    expect(first.status).toBe("relayed");
    expect(first.txHash).toBeDefined();

    const heads = await fx.chain.getHeads();
    expect(heads).toHaveLength(2);
    expect(heads[0]?.size).toBe(17024);
    expect(heads[1]?.size).toBe(17076);
    expect(heads[1]?.root).toBe(
      "0xa4a32bf14d1b942806f61248b79de2f2079eede6b286c8d53798eaaca8efd872",
    );

    const second = await engine.syncOnce();
    expect(second.status).toBe("up_to_date");
    expect(await fx.chain.getHeads()).toHaveLength(2);
  });

  it("builds real RFC 6962 consistency proof (17,024 -> 17,076) from live C2SP tiles via HttpUpstreamProvider (QM-RT-04)", async () => {
    const { head17076 } = loadBundledFixtures();
    const dir17024 = resolve(REPO_FIXTURES, "live/log-17024");
    const dir17076 = resolve(REPO_FIXTURES, "sol/live/log-17076");

    // Serve real captured C2SP tile files from disk via mock HTTP fetch
    const tileFetch = (async (urlInput: string | URL) => {
      const u = new URL(String(urlInput));
      const rel = u.pathname.replace(/^\/+/, "");
      const partialDot = rel.replace(/\.p\/(\d+)$/, ".p.$1");
      const candidates = [
        resolve(dir17076, rel),
        resolve(dir17076, partialDot),
        resolve(dir17024, rel),
        resolve(dir17024, partialDot),
      ];
      for (const file of candidates) {
        if (existsSync(file)) {
          return new Response(readFileSync(file), { status: 200 });
        }
      }
      return new Response("not found", { status: 404 });
    }) as unknown as typeof fetch;

    const provider = new HttpUpstreamProvider(
      "https://api.agentsonintents.com",
      "https://log.agentsonintents.com",
      tileFetch,
      5_000,
    );

    const proof = await provider.fetchConsistencyProof(17024, 17076);
    expect(proof.map((h) => h.slice(2))).toEqual(head17076.consistency.proof);
    expect(
      verifyConsistencyProof(
        17024,
        17076,
        fromHex(head17076.consistency.root1),
        fromHex(head17076.consistency.root2),
        proof.map((h) => fromHex(h)),
      ),
    ).toBe(true);
  });

  it("fails closed when /tee/info returns HTTP 500 in HttpUpstreamProvider (QM-RT-02)", async () => {
    const errFetch = (async () => new Response("server error", { status: 500 })) as unknown as typeof fetch;
    const provider = new HttpUpstreamProvider(
      "https://api.agentsonintents.com",
      "https://log.agentsonintents.com",
      errFetch,
      5_000,
    );
    await expect(provider.fetchTeeInfo()).rejects.toThrow(/fail-closed/i);
  });

  it("verifies synthetic consistency/inclusion and 64-bit safe BigInt shifts", () => {
    const entries = Array.from({ length: 19 }, (_, i) => sha256(utf8(`leaf-${i}`)));
    const leaves = entries.map((e) => leafHash(e));
    const root7 = merkleTreeHash(leaves, 0, 7);
    const root19 = merkleTreeHash(leaves, 0, 19);
    const proof = buildConsistencyProofFromLeaves(leaves, 7, 19);
    expect(verifyConsistencyProof(7n, 19n, root7, root19, proof)).toBe(true);
    expect(verifyInclusionProof(0n, 1n, entries[0]!, leaves[0]!, [])).toBe(true);
    expect(verifyInclusionProof(0n, 1n, entries[1]!, leaves[0]!, [])).toBe(false);
  });

  it("rejects zero-signature reportEquivocation in InMemoryChainAdapter (QM-RT-01)", async () => {
    const priv = sha256(utf8("quietmark-test-witness-zero-sig-v1"));
    const pubHex = toHex(ed25519.getPublicKey(priv));
    const origin = "mock.quietmark.test/log";
    const rootA = toHex(sha256(utf8("root-A")));
    const rootB = toHex(sha256(utf8("root-B")));
    const nonceB = "22".repeat(32);
    const envB = makeSignedWitnessEnvelope(priv, origin, 42, rootB, nonceB);
    const verifiedB = verifyWitnessResponse(envB, origin, pubHex, nonceB);

    const chain = new InMemoryChainAdapter([], [], { origin, witnessKey: pubHex });
    await expect(
      chain.reportEquivocation({
        size: 42,
        rootA,
        nonceA: "00".repeat(32),
        sigA: "00".repeat(64),
        rootB: verifiedB.root,
        nonceB: verifiedB.nonce,
        sigB: verifiedB.witnessSig,
        detectedAt: new Date().toISOString(),
      }),
    ).rejects.toThrow(/InvalidSignature/);
    expect(await chain.isFrozen()).toBe(false);
  });

  it("handles conflict against unsigned on-chain baseline without sending zero-sig tx, then freezes on second signed root (QM-RT-01)", async () => {
    const priv = sha256(utf8("quietmark-test-witness-baseline-v1"));
    const pubHex = toHex(ed25519.getPublicKey(priv));
    const origin = "mock.quietmark.test/log";
    const rootOnChain = toHex(sha256(utf8("root-onchain")));
    const rootB = toHex(sha256(utf8("root-B")));
    const rootC = toHex(sha256(utf8("root-C")));
    const nonceB = "22".repeat(32);
    const nonceC = "33".repeat(32);

    const envB = makeSignedWitnessEnvelope(priv, origin, 42, rootB, nonceB);
    const envC = makeSignedWitnessEnvelope(priv, origin, 42, rootC, nonceC);

    let call = 0;
    const { notary17076, teeInfo } = loadBundledFixtures();
    const upstream: UpstreamProvider = {
      async fetchWitnessHead() {
        call += 1;
        return call === 1 ? envB : envC;
      },
      async fetchNotary() {
        return notary17076;
      },
      async fetchTeeInfo() {
        return teeInfo;
      },
      async fetchConsistencyProof() {
        return [];
      },
    };

    // On-chain head 0 seeded WITHOUT witness signature (root-only baseline)
    const chain = new InMemoryChainAdapter(
      [{ index: 0, size: 42, root: `0x${rootOnChain}`, acceptedAt: 1700000000 }],
      [],
      { origin, witnessKey: pubHex },
    );
    const nonces = [nonceB, nonceC];
    let nIdx = 0;
    const engine = new RelayerEngine({
      config: loadConfig({ QM_MODE: "fixture", QM_ORIGIN: origin, QM_WITNESS_KEY: pubHex }),
      chain,
      upstream,
      nonceGenerator: () => nonces[nIdx++]!,
    });

    // Poll 1: detects root conflict against unsigned baseline -> halts cleanly without reverting zero-sig tx
    const r1 = await engine.syncOnce();
    expect(r1.status).toBe("equivocation_suspected");
    expect(await chain.isFrozen()).toBe(false);
    expect(engine.equivocation.getRootConflicts()).toHaveLength(1);
    expect((await engine.getHealthSnapshot()).ok).toBe(false);

    // Poll 2: observes second authentically signed conflicting root -> submits real reportEquivocation and freezes C1!
    const r2 = await engine.syncOnce();
    expect(r2.status).toBe("equivocation_reported");
    expect(r2.txHash).toBeDefined();
    expect(await chain.isFrozen()).toBe(true);
    expect(engine.equivocation.getAlerts()).toHaveLength(1);

    // Poll 3: permanently frozen
    const r3 = await engine.syncOnce();
    expect(r3.status).toBe("frozen");
  });

  it("freezes C1 immediately when an authentic signed initial head conflicts with a witness head (QM-RT-01)", async () => {
    const priv = sha256(utf8("quietmark-test-witness-seeded-v1"));
    const pubHex = toHex(ed25519.getPublicKey(priv));
    const origin = "mock.quietmark.test/log";
    const rootA = toHex(sha256(utf8("root-A")));
    const rootB = toHex(sha256(utf8("root-B")));
    const nonceA = "11".repeat(32);
    const nonceB = "22".repeat(32);

    const verifiedA = verifyWitnessResponse(
      makeSignedWitnessEnvelope(priv, origin, 42, rootA, nonceA),
      origin,
      pubHex,
      nonceA,
    );
    const envB = makeSignedWitnessEnvelope(priv, origin, 42, rootB, nonceB);

    const { notary17076, teeInfo } = loadBundledFixtures();
    const chain = new InMemoryChainAdapter(
      [{ index: 0, size: 42, root: `0x${rootA}`, acceptedAt: 1700000000 }],
      [],
      { origin, witnessKey: pubHex },
    );
    const engine = new RelayerEngine({
      config: loadConfig({ QM_MODE: "fixture", QM_ORIGIN: origin, QM_WITNESS_KEY: pubHex }),
      chain,
      upstream: {
        async fetchWitnessHead() {
          return envB;
        },
        async fetchNotary() {
          return notary17076;
        },
        async fetchTeeInfo() {
          return teeInfo;
        },
        async fetchConsistencyProof() {
          return [];
        },
      },
      initialSignedHeads: [
        {
          size: 42,
          root: rootA,
          evidence: { nonce: verifiedA.nonce, witnessSig: verifiedA.witnessSig },
        },
      ],
      nonceGenerator: () => nonceB,
    });

    const res = await engine.syncOnce();
    expect(res.status).toBe("equivocation_reported");
    expect(await chain.isFrozen()).toBe(true);
  });

  it("refuses to relay when TEE notary attestation fails", async () => {
    const fx = createOfflineFixtureEnvironment();
    const { notary17076, teeInfo } = loadBundledFixtures();
    const badUpstream: UpstreamProvider = {
      ...fx.upstream,
      async fetchNotary() {
        return {
          ...notary17076,
          checkpoint: {
            ...notary17076.checkpoint,
            note: notary17076.checkpoint.note.replace("17076", "17075"),
          },
        };
      },
      async fetchTeeInfo() {
        return teeInfo;
      },
    };

    const engine = new RelayerEngine({
      config: loadConfig({ QM_MODE: "fixture" }),
      chain: fx.chain,
      upstream: badUpstream,
      initialSignedHeads: fx.initialSignedHeads,
      nonceGenerator: () => fx.fixedNonce,
    });

    const result = await engine.syncOnce();
    expect(result.status).toBe("blocked_attestation");
    expect(await fx.chain.getHeads()).toHaveLength(1);
  });
});
