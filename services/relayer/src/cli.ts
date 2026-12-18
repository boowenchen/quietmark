import { loadConfig } from "./config.ts";
import { createOfflineFixtureEnvironment } from "./fixtures.ts";
import { createRelayerServer } from "./server.ts";
import { HttpUpstreamProvider, RelayerEngine, ViemBscChainAdapter } from "./sync.ts";

async function main() {
  const config = loadConfig();

  let engine: RelayerEngine;
  if (config.mode === "fixture") {
    const fx = createOfflineFixtureEnvironment();
    engine = new RelayerEngine({
      config,
      chain: fx.chain,
      upstream: fx.upstream,
      initialSignedHeads: fx.initialSignedHeads,
      nonceGenerator: () => fx.fixedNonce,
    });
  } else {
    engine = new RelayerEngine({
      config,
      chain: new ViemBscChainAdapter(config),
      upstream: new HttpUpstreamProvider(
        config.agentApiBase,
        config.logBase,
        fetch,
        config.httpTimeoutMs,
      ),
    });
  }

  const initial = await engine.syncOnce();
  console.log(`[quietmark-relayer] initial sync (${config.mode}): ${initial.status} — ${initial.detail}`);

  const httpServer = createRelayerServer(engine);
  const bound = await httpServer.listen();
  console.log(`[quietmark-relayer] listening on ${bound.url}`);

  // Non-overlapping poll loop with in-flight mutex (QM-RT-10)
  let timer: NodeJS.Timeout | undefined;
  let syncInFlight = false;
  if (config.mode === "live") {
    timer = setInterval(async () => {
      if (syncInFlight) return;
      syncInFlight = true;
      try {
        const res = await engine.syncOnce();
        console.log(`[quietmark-relayer] poll: ${res.status} — ${res.detail}`);
      } finally {
        syncInFlight = false;
      }
    }, config.pollIntervalMs);
  }

  const shutdown = async () => {
    if (timer) clearInterval(timer);
    await httpServer.close();
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

await main();
