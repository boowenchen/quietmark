#!/usr/bin/env node
// One-command local end-to-end reproduction on a BSC testnet (chain 97) anvil fork:
//   node scripts/e2e-local.mjs
//
// Starts an anvil fork on port 8631 (stopped by its exact PID on exit), deploys C1 (test witness key),
// HonkVerifier (bb 6.0.0 --optimized), and C3 QuietmarkRatings wired to the official chain-97 ERC-8004
// Identity & Reputation registries, registers two fresh identities, issues an EIP-712 invoice, logs a
// mock confidential transfer receipt, generates a real UltraHonk ZK proof, relays C1 head + C3 rating,
// and reads back the primary rating record and official ERC-8004 getSummary.

import { execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  createPublicClient,
  createWalletClient,
  http,
} from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { bscTestnet } from "viem/chains";
import {
  ASSETS,
  ERC8004_CHAIN97,
  ERC8004_IDENTITY_ABI,
  ERC8004_REPUTATION_ABI,
  MIN_UNITS,
  QUIETMARK_RATINGS_ABI,
  WITNESSED_LOG_CLIENT_ABI,
  buildSubmissionFromTiles,
  encodeSubmitCalldata,
  entryOf,
  nullifierOf,
  payeeCommitment,
  priceCommitment,
  referenceHash,
  referenceString,
  signInvoice,
  signSubmissionRating,
  toHex,
} from "../packages/sdk/src/index.ts";
import { MockLog } from "../packages/mocklog/src/log.ts";
import { proveBundle } from "../packages/prover/src/prove.mjs";

const ROOT = resolve(fileURLToPath(import.meta.url), "../..");
const FORK_URL = process.env.QM_FORK_URL ?? "https://bsc-testnet-rpc.publicnode.com";
const PORT = Number(process.env.QM_PORT ?? 8631);
const LOCAL_RPC = `http://127.0.0.1:${PORT}`;
const EMPTY_ROOT = "0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

// Fresh ephemeral EOAs (never collide with EIP-7702 delegated public dev keys on BSC testnet)
const DEPLOYER = privateKeyToAccount(generatePrivateKey());
const PAYER_A = privateKeyToAccount(generatePrivateKey());
const PAYEE_B = privateKeyToAccount(generatePrivateKey());
const INVOICE_KEY = privateKeyToAccount(generatePrivateKey());
const RELAYER = privateKeyToAccount(generatePrivateKey());

function findFoundryBin(name) {
  const envKey = name === "anvil" ? "ANVIL_BIN" : "FORGE_BIN";
  if (process.env[envKey] && existsSync(process.env[envKey])) return process.env[envKey];
  const ext = process.platform === "win32" ? ".exe" : "";
  const homeBin = join(homedir(), ".foundry", "bin", `${name}${ext}`);
  if (existsSync(homeBin)) return homeBin;
  return `${name}${ext}`;
}

function findNativeBb() {
  if (process.env.QM_BB && existsSync(process.env.QM_BB)) return process.env.QM_BB;
  const plat = process.platform;
  const arch = process.arch;
  const pkg = `bb-${plat}-${arch}`;
  const bin = plat === "win32" ? "bb.exe" : "bb";
  const candidate = join(ROOT, "circuits/receipt/tools/node_modules/@aztec-foundation", pkg, "bin", bin);
  return existsSync(candidate) ? candidate : undefined;
}

function ensureBuiltContracts() {
  const artifact = join(ROOT, "contracts/out/QuietmarkRatings.sol/QuietmarkRatings.json");
  if (existsSync(artifact)) return;
  console.log("[1/8] Building Foundry contracts...");
  const forge = findFoundryBin("forge");
  execFileSync(forge, ["build"], { cwd: join(ROOT, "contracts"), stdio: "inherit" });
}

function loadArtifact(solFile, contractName) {
  const p = join(ROOT, "contracts/out", solFile, `${contractName}.json`);
  const j = JSON.parse(readFileSync(p, "utf8"));
  return { abi: j.abi, bytecode: j.bytecode.object };
}

async function waitForRpc(url, timeoutMs = 30_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] }),
      });
      if (res.ok) {
        const j = await res.json();
        if (j.result === "0x61") return;
      }
    } catch {
      // retry until anvil listens
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`Timed out waiting for anvil fork at ${url}`);
}

function stopPid(proc) {
  if (!proc || proc.pid === undefined || proc.exitCode !== null) return;
  try {
    if (process.platform === "win32") {
      execFileSync("taskkill", ["/PID", String(proc.pid), "/T", "/F"], { stdio: "ignore" });
    } else {
      process.kill(proc.pid, "SIGTERM");
    }
  } catch {
    try {
      proc.kill("SIGKILL");
    } catch {
      // already exited
    }
  }
}

async function main() {
  const tStart = Date.now();
  ensureBuiltContracts();

  const anvilBin = findFoundryBin("anvil");
  console.log(`[1/8] Starting anvil chain-97 fork on port ${PORT} (${FORK_URL})...`);
  const anvil = spawn(
    anvilBin,
    ["--fork-url", FORK_URL, "--chain-id", "97", "--port", String(PORT), "--hardfork", "prague"],
    { stdio: ["ignore", "pipe", "pipe"] },
  );
  let anvilStderr = "";
  anvil.stderr.on("data", (d) => {
    anvilStderr += d.toString();
  });

  try {
    await waitForRpc(LOCAL_RPC);
    console.log(`      anvil ready (PID ${anvil.pid})`);

    const transport = http(LOCAL_RPC, { timeout: 60_000 });
    const pub = createPublicClient({ chain: bscTestnet, transport });
    const walletOf = (account) => createWalletClient({ account, chain: bscTestnet, transport });

    // Fund ephemeral fork accounts on local anvil only (10 tBNB each)
    for (const acc of [DEPLOYER, PAYER_A, PAYEE_B, RELAYER]) {
      await pub.request({
        method: "anvil_setBalance",
        params: [acc.address, "0x8ac7230489e80000"],
      });
    }

    const deployerW = walletOf(DEPLOYER);
    const payerW = walletOf(PAYER_A);
    const payeeW = walletOf(PAYEE_B);
    const relayerW = walletOf(RELAYER);

    // 2. Deploy C1 (test witness key), HonkVerifier (--optimized), C3 QuietmarkRatings
    console.log("[2/8] Deploying C1 WitnessedLogClient, HonkVerifier, and C3 QuietmarkRatings...");
    const mockLog = new MockLog();
    const c1Art = loadArtifact("WitnessedLogClient.sol", "WitnessedLogClient");
    const verArt = loadArtifact("HonkVerifier.sol", "HonkVerifier");
    const c3Art = loadArtifact("QuietmarkRatings.sol", "QuietmarkRatings");

    const c1Hash = await deployerW.deployContract({
      abi: c1Art.abi,
      bytecode: c1Art.bytecode,
      args: [mockLog.origin, `0x${mockLog.witnessKey.publicHex}`, 0n, EMPTY_ROOT],
    });
    const c1Rcpt = await pub.waitForTransactionReceipt({ hash: c1Hash });
    const c1Addr = c1Rcpt.contractAddress;

    const verHash = await deployerW.deployContract({
      abi: verArt.abi,
      bytecode: verArt.bytecode,
      args: [],
    });
    const verRcpt = await pub.waitForTransactionReceipt({ hash: verHash });
    const verAddr = verRcpt.contractAddress;

    const c3Hash = await deployerW.deployContract({
      abi: c3Art.abi,
      bytecode: c3Art.bytecode,
      args: [c1Addr, verAddr, ERC8004_CHAIN97.identityRegistry, ERC8004_CHAIN97.reputationRegistry],
    });
    const c3Rcpt = await pub.waitForTransactionReceipt({ hash: c3Hash });
    const c3Addr = c3Rcpt.contractAddress;

    console.log(`      C1 WitnessedLogClient : ${c1Addr} (deploy gas ${c1Rcpt.gasUsed})`);
    console.log(`      C2 HonkVerifier       : ${verAddr} (deploy gas ${verRcpt.gasUsed})`);
    console.log(`      C3 QuietmarkRatings   : ${c3Addr} (deploy gas ${c3Rcpt.gasUsed})`);

    // 3. Register two fresh ERC-8004 identities on the official chain-97 registry
    console.log("[3/8] Registering two identities on official ERC-8004 IdentityRegistry...");
    const simA = await pub.simulateContract({
      address: ERC8004_CHAIN97.identityRegistry,
      abi: ERC8004_IDENTITY_ABI,
      functionName: "register",
      account: PAYER_A,
    });
    const agentA = simA.result;
    await pub.waitForTransactionReceipt({ hash: await payerW.writeContract(simA.request) });

    const simB = await pub.simulateContract({
      address: ERC8004_CHAIN97.identityRegistry,
      abi: ERC8004_IDENTITY_ABI,
      functionName: "register",
      account: PAYEE_B,
    });
    const agentB = simB.result;
    await pub.waitForTransactionReceipt({ hash: await payeeW.writeContract(simB.request) });

    // Register payee's invoice key on C3
    const addKeyHash = await payeeW.writeContract({
      address: c3Addr,
      abi: QUIETMARK_RATINGS_ABI,
      functionName: "addInvoiceKey",
      args: [agentB, INVOICE_KEY.address],
    });
    await pub.waitForTransactionReceipt({ hash: addKeyHash });
    console.log(`      Payer A agentId=${agentA} (owner ${PAYER_A.address})`);
    console.log(`      Payee B agentId=${agentB} (owner ${PAYEE_B.address}, invoiceKey ${INVOICE_KEY.address})`);

    // 4. Issue invoice (EIP-712) for 2.50 NEAR USDT (tier 1)
    console.log("[4/8] Issuing signed Quietmark invoice (simulated confidential transfer: 2.50 USDT, tier T1)...");
    const jobIdBytes = randomBytes(32);
    const jobId = `0x${toHex(jobIdBytes)}`;
    const salt = new Uint8Array(randomBytes(32));
    const priceSalt = new Uint8Array(randomBytes(32));
    const recipient = "payee-demo-b.near";
    const asset = ASSETS[3].id; // nep141:usdt.tether-token.near (6 decimals)
    const amount = "2500000"; // 2.50 USDT -> qualifies for T1 (1.00 USD)
    const minTier = 1;
    const tier = 1;
    const ratingScore = 94;

    const Cp = payeeCommitment(recipient, salt);
    const Cprice = priceCommitment(asset, amount, priceSalt);
    const invoice = {
      a: agentA,
      b: agentB,
      jobId,
      Cp: `0x${toHex(Cp)}`,
      Cprice: `0x${toHex(Cprice)}`,
      minTier,
      identityRegistry: ERC8004_CHAIN97.identityRegistry,
    };
    const invoiceSig = await signInvoice(INVOICE_KEY, 97, invoice);

    // 5. Simulated confidential payment -> mock transparency log receipt -> relay head to C1
    console.log("[5/8] Recording simulated payment in mock transparency log and relaying head to C1...");
    const refCtx = {
      chainId: 97,
      identityRegistry: ERC8004_CHAIN97.identityRegistry,
      a: agentA,
      b: agentB,
      jobId: toHex(jobIdBytes),
    };
    const resourceId = `op_e2e_${toHex(new Uint8Array(randomBytes(16)))}`;
    const receipt = mockLog.addTransfer(
      {
        amount,
        asset,
        confidential: true,
        hashes: { intent_hash: `IntentE2E_${toHex(new Uint8Array(randomBytes(16)))}` },
        recipient,
        reference: referenceString(refCtx),
      },
      {
        createdAt: new Date().toISOString(),
        resourceId,
        salt: new Uint8Array(randomBytes(32)),
      },
    );

    const headNonce = toHex(new Uint8Array(randomBytes(32)));
    const headFix = mockLog.witness(headNonce, mockLog.size).fixture;
    const headTxHash = await relayerW.writeContract({
      address: c1Addr,
      abi: WITNESSED_LOG_CLIENT_ABI,
      functionName: "submitHead",
      args: [
        BigInt(headFix.size),
        `0x${headFix.root}`,
        `0x${headFix.nonce}`,
        `0x${headFix.witnessSig}`,
        [],
      ],
    });
    const headRcpt = await pub.waitForTransactionReceipt({ hash: headTxHash });
    console.log(`      C1 head #1 accepted (size=${headFix.size}, root=0x${headFix.root.slice(0, 16)}..., gas ${headRcpt.gasUsed})`);

    // 6. Generate real UltraHonk ZK proof locally
    const bbPath = findNativeBb();
    console.log(`[6/8] Generating UltraHonk ZK proof (${bbPath ? "native bb 6.0.0" : "bb.js WASM"})...`);
    const circuitFile = join(ROOT, "packages/prover/circuit/quietmark_receipt.json");
    const circuit = JSON.parse(readFileSync(circuitFile, "utf8"));
    const bundle = {
      receipt,
      private: {
        recipient,
        salt: toHex(salt),
        priceSalt: toHex(priceSalt),
        asset,
        amount,
      },
      context: { ...refCtx, tier },
      public: {
        entry: toHex(entryOf(receipt.opening)),
        R: toHex(referenceHash(refCtx)),
        Cp: toHex(Cp),
        Cprice: toHex(Cprice),
        nullifier: toHex(nullifierOf(resourceId)),
        minUnits: MIN_UNITS[tier].toString(),
      },
    };
    const tProve = Date.now();
    const { proof } = await proveBundle(circuit, bundle, { bbPath, circuitFile });
    console.log(`      proof generated in ${((Date.now() - tProve) / 1000).toFixed(1)}s (${proof.length} bytes)`);

    // 7. Build submission via SDK, sign PaidRating, relay submit() to C3
    console.log("[7/8] Building submission from tiles, signing PaidRating, and submitting to C3...");
    const headCount = await pub.readContract({
      address: c1Addr,
      abi: WITNESSED_LOG_CLIENT_ABI,
      functionName: "headCount",
    });
    const heads = [];
    for (let i = 0n; i < headCount; i++) {
      const [size, root, acceptedAt] = await pub.readContract({
        address: c1Addr,
        abi: WITNESSED_LOG_CLIENT_ABI,
        functionName: "head",
        args: [i],
      });
      heads.push({ size, root, acceptedAt });
    }
    const block = await pub.getBlock();
    const submission = await buildSubmissionFromTiles({
      invoice,
      receipt,
      tier,
      rating: ratingScore,
      deadline: block.timestamp + 3600n,
      heads,
      readTile: mockLog.readTile,
    });
    const ratingSig = await signSubmissionRating(PAYER_A, 97, c3Addr, invoice, submission);
    const calldata = encodeSubmitCalldata(submission, proof, invoiceSig, ratingSig);

    const submitHash = await relayerW.sendTransaction({
      to: c3Addr,
      data: calldata,
      gas: 3_000_000n,
    });
    const submitRcpt = await pub.waitForTransactionReceipt({ hash: submitHash });
    if (submitRcpt.status !== "success") {
      throw new Error(`submit tx reverted: ${submitHash}`);
    }
    console.log(`      C3.submit tx ${submitHash} succeeded (gasUsed ${submitRcpt.gasUsed})`);

    // 8. Read back primary rating record & official ERC-8004 getSummary
    console.log("[8/8] Reading primary rating from C3 and mirrored summary from official ERC-8004...");
    const stored = await pub.readContract({
      address: c3Addr,
      abi: QUIETMARK_RATINGS_ABI,
      functionName: "ratingAt",
      args: [0n],
    });
    const summaryC3 = await pub.readContract({
      address: c3Addr,
      abi: QUIETMARK_RATINGS_ABI,
      functionName: "payeeSummary",
      args: [agentB],
    });
    const [ercCount, ercValue, ercDecimals] = await pub.readContract({
      address: ERC8004_CHAIN97.reputationRegistry,
      abi: ERC8004_REPUTATION_ABI,
      functionName: "getSummary",
      args: [agentB, [c3Addr], "quietmark-paid", "T1"],
    });

    console.log("\n=== E2E Result ===");
    console.log("C3 primary rating[0]:", {
      a: stored.a.toString(),
      b: stored.b.toString(),
      jobId: stored.jobId,
      tier: stored.tier,
      minTier: stored.minTier,
      rating: stored.rating,
      headIndex: stored.headIndex.toString(),
      leafIndex: stored.leafIndex.toString(),
      nullifier: stored.nullifier,
      mirrored: stored.mirrored,
    });
    console.log("C3 payeeSummary(B):", {
      count: summaryC3.count.toString(),
      distinctPayers: summaryC3.distinctPayers.toString(),
      ratingSum: summaryC3.ratingSum.toString(),
      tierCounts: summaryC3.tierCounts.map(String),
    });
    console.log("ERC-8004 getSummary(B, [C3], 'quietmark-paid', 'T1'):", {
      count: ercCount.toString(),
      summaryValue: ercValue.toString(),
      summaryValueDecimals: ercDecimals,
    });

    if (
      stored.a !== agentA ||
      stored.b !== agentB ||
      stored.rating !== ratingScore ||
      stored.tier !== tier ||
      !stored.mirrored ||
      ercCount !== 1n ||
      ercValue !== BigInt(ratingScore)
    ) {
      throw new Error("E2E verification mismatch!");
    }
    console.log(`\nE2E PASSED in ${((Date.now() - tStart) / 1000).toFixed(1)}s`);
  } catch (err) {
    if (anvilStderr) console.error("anvil stderr:", anvilStderr);
    throw err;
  } finally {
    stopPid(anvil);
  }
}

await main();
