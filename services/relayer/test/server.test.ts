import { afterEach, describe, expect, it } from "vitest";
import { loadConfig } from "../src/config.ts";
import { createOfflineFixtureEnvironment } from "../src/fixtures.ts";
import { createRelayerServer, type RelayerHttpServer } from "../src/server.ts";
import { RelayerEngine } from "../src/sync.ts";

describe("Relayer read-only REST API", () => {
  let activeServer: RelayerHttpServer | null = null;

  afterEach(async () => {
    if (activeServer) {
      await activeServer.close();
      activeServer = null;
    }
  });

  it("serves /health, /heads, /attestation, and /ratings without leaking any private keys", async () => {
    const fakeSecretKey = `0x${"ab".repeat(32)}`;
    const fx = createOfflineFixtureEnvironment();
    const config = loadConfig({
      QM_MODE: "fixture",
      PORT: "0",
      QM_RELAYER_PRIVATE_KEY: fakeSecretKey,
    });
    const engine = new RelayerEngine({
      config,
      chain: fx.chain,
      upstream: fx.upstream,
      initialSignedHeads: fx.initialSignedHeads,
      nonceGenerator: () => fx.fixedNonce,
    });
    await engine.syncOnce();

    activeServer = createRelayerServer(engine);
    const { url } = await activeServer.listen(0, "127.0.0.1");

    // 1. /health
    const healthRes = await fetch(`${url}/health`);
    expect(healthRes.status).toBe(200);
    const healthText = await healthRes.text();
    expect(healthText).not.toContain(fakeSecretKey);
    expect(healthText).not.toContain("relayerPrivateKey");
    const health = JSON.parse(healthText);
    expect(health.ok).toBe(true);
    expect(health.onChainSize).toBe(17076);
    expect(health.lagLeaves).toBe(0);
    expect(health.attestationOk).toBe(true);
    expect(health.attestationCryptographicallyVerified).toBe(false);

    // 2. /heads
    const headsRes = await fetch(`${url}/heads`);
    expect(headsRes.status).toBe(200);
    const heads = await headsRes.json();
    expect(heads.frozen).toBe(false);
    expect(heads.onChainHeads).toHaveLength(2);
    expect(heads.liveWitnessHead.size).toBe(17076);

    // 3. /attestation
    const attRes = await fetch(`${url}/attestation`);
    expect(attRes.status).toBe(200);
    const att = await attRes.json();
    expect(att.ok).toBe(true);
    expect(att.cryptographicallyVerified).toBe(false);
    expect(att.mode).toBe("structural-only");
    expect(att.tdxQuote.quoteVersion).toBe(4);
    expect(att.tdxQuote.debugEnabled).toBe(false);
    expect(att.previousNotary.size).toBe(15306);

    // 4. /ratings + filters
    const ratingsRes = await fetch(`${url}/ratings?payee=3321`);
    expect(ratingsRes.status).toBe(200);
    const ratings = await ratingsRes.json();
    expect(ratings.filteredCount).toBe(1);
    expect(ratings.ratings[0].rating).toBe(94);
    expect(ratings.ratings[0].mirrored).toBe(true);
    expect(ratings.payeeSummaries["3321"].distinctPayers).toBe(1);

    const missRes = await fetch(`${url}/ratings?payee=999999`);
    expect((await missRes.json()).filteredCount).toBe(0);

    // 5. Read-only enforcement & 404
    const postRes = await fetch(`${url}/heads`, { method: "POST" });
    expect(postRes.status).toBe(405);

    const notFoundRes = await fetch(`${url}/unknown`);
    expect(notFoundRes.status).toBe(404);
  });
});
