export const DEFAULT_ORIGIN = "api.agentsonintents.com/log";
export const DEFAULT_WITNESS_KEY =
  "598165a18b588f504e159c0e2573d73983ae22bf15cf80d36902276d63a11101";
export const DEFAULT_AGENT_API_BASE = "https://api.agentsonintents.com";
export const DEFAULT_LOG_BASE = "https://log.agentsonintents.com";
export const DEFAULT_BSC_RPC = "https://bsc-testnet-rpc.publicnode.com";
export const DEFAULT_HTTP_TIMEOUT_MS = 15_000;

export type RelayerMode = "live" | "fixture";

export interface RelayerConfig {
  readonly mode: RelayerMode;
  readonly host: string;
  readonly port: number;
  readonly origin: string;
  readonly witnessKey: string;
  readonly agentApiBase: string;
  readonly logBase: string;
  readonly bscRpcUrl: string;
  readonly c1Address?: `0x${string}`;
  readonly c3Address?: `0x${string}`;
  readonly dstackVerifierUrl?: string;
  readonly expectedAppId?: string;
  readonly expectedComposeHash?: string;
  readonly expectedOsImageHash?: string;
  /** In live mode, cryptographic PCCS TDX verification is required unless explicitly relaxed. */
  readonly allowStructuralTdx: boolean;
  readonly httpTimeoutMs: number;
  readonly pollIntervalMs: number;
  readonly corsOrigin: string;
  /** Optional server-only signer key for live head submission. Never exposed on HTTP or logs. */
  readonly relayerPrivateKey?: `0x${string}`;
}

export interface PublicRelayerConfig {
  readonly mode: RelayerMode;
  readonly origin: string;
  readonly witnessKey: string;
  readonly agentApiBase: string;
  readonly logBase: string;
  readonly bscRpcUrl: string;
  readonly c1Address: string | null;
  readonly c3Address: string | null;
  readonly dstackVerifierConfigured: boolean;
  readonly allowStructuralTdx: boolean;
  readonly httpTimeoutMs: number;
  readonly pollIntervalMs: number;
}

function asAddress(value: string | undefined): `0x${string}` | undefined {
  if (!value) return undefined;
  const trimmed = value.trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(trimmed)) {
    throw new Error(`Invalid EVM address: ${trimmed}`);
  }
  return trimmed as `0x${string}`;
}

function asPrivateKey(value: string | undefined): `0x${string}` | undefined {
  if (!value) return undefined;
  const trimmed = value.trim();
  if (!/^0x[0-9a-fA-F]{64}$/.test(trimmed)) {
    throw new Error("Invalid QM_RELAYER_PRIVATE_KEY format (expected 0x + 64 hex chars)");
  }
  return trimmed as `0x${string}`;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): RelayerConfig {
  const modeRaw = (env.QM_MODE ?? "fixture").trim().toLowerCase();
  const mode: RelayerMode = modeRaw === "live" ? "live" : "fixture";
  const port = Number(env.PORT ?? 8787);
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error(`Invalid PORT: ${env.PORT}`);
  }
  const pollIntervalMs = Number(env.QM_POLL_INTERVAL_MS ?? 60_000);
  if (!Number.isFinite(pollIntervalMs) || pollIntervalMs < 1_000) {
    throw new Error(`Invalid QM_POLL_INTERVAL_MS: ${env.QM_POLL_INTERVAL_MS}`);
  }
  const httpTimeoutMs = Number(env.QM_HTTP_TIMEOUT_MS ?? DEFAULT_HTTP_TIMEOUT_MS);
  if (!Number.isFinite(httpTimeoutMs) || httpTimeoutMs < 500) {
    throw new Error(`Invalid QM_HTTP_TIMEOUT_MS: ${env.QM_HTTP_TIMEOUT_MS}`);
  }
  const allowStructuralRaw = env.QM_ALLOW_STRUCTURAL_TDX?.trim().toLowerCase();
  const allowStructuralTdx =
    allowStructuralRaw !== undefined
      ? allowStructuralRaw === "true" || allowStructuralRaw === "1"
      : mode === "fixture";

  return {
    mode,
    host: (env.HOST ?? "127.0.0.1").trim(),
    port,
    origin: (env.QM_ORIGIN ?? DEFAULT_ORIGIN).trim(),
    witnessKey: (env.QM_WITNESS_KEY ?? DEFAULT_WITNESS_KEY).trim().toLowerCase(),
    agentApiBase: (env.QM_AGENT_API_BASE ?? DEFAULT_AGENT_API_BASE).replace(/\/+$/, ""),
    logBase: (env.QM_LOG_BASE ?? DEFAULT_LOG_BASE).replace(/\/+$/, ""),
    bscRpcUrl: (env.QM_BSC_RPC ?? DEFAULT_BSC_RPC).trim(),
    c1Address: asAddress(env.QM_C1_ADDRESS),
    c3Address: asAddress(env.QM_C3_ADDRESS),
    dstackVerifierUrl: env.QM_DSTACK_VERIFIER_URL?.trim() || undefined,
    expectedAppId: env.QM_EXPECTED_APP_ID?.trim().toLowerCase() || undefined,
    expectedComposeHash: env.QM_EXPECTED_COMPOSE_HASH?.trim().toLowerCase() || undefined,
    expectedOsImageHash: env.QM_EXPECTED_OS_IMAGE_HASH?.trim().toLowerCase() || undefined,
    allowStructuralTdx,
    httpTimeoutMs,
    pollIntervalMs,
    corsOrigin: (env.QM_CORS_ORIGIN ?? "*").trim(),
    relayerPrivateKey: asPrivateKey(env.QM_RELAYER_PRIVATE_KEY),
  };
}

/** Strips all private keys and secret configuration before returning metadata via REST. */
export function toPublicConfig(cfg: RelayerConfig): PublicRelayerConfig {
  return {
    mode: cfg.mode,
    origin: cfg.origin,
    witnessKey: cfg.witnessKey,
    agentApiBase: cfg.agentApiBase,
    logBase: cfg.logBase,
    bscRpcUrl: cfg.bscRpcUrl,
    c1Address: cfg.c1Address ?? null,
    c3Address: cfg.c3Address ?? null,
    dstackVerifierConfigured: Boolean(cfg.dstackVerifierUrl),
    allowStructuralTdx: cfg.allowStructuralTdx,
    httpTimeoutMs: cfg.httpTimeoutMs,
    pollIntervalMs: cfg.pollIntervalMs,
  };
}
