import { sha256 } from "@noble/hashes/sha2.js";
import { DEFAULT_HTTP_TIMEOUT_MS } from "./config.ts";
import {
  bytesEqual,
  concatBytes,
  fromHex,
  parseC2spVKey,
  toHex,
  utf8,
  verifySignedCheckpointNote,
} from "./crypto.ts";

const BIRTH_DOMAIN = utf8("near-intents-agent-api/notary-birth/v1");
const HEADER_BYTES = 48;
const BODY_HEADER_BYTES = 6;
const TD_REPORT10_BYTES = 584;
const TD_REPORT15_BYTES = 648;
const TEE_TYPE_TDX = 0x81;
const TD_REPORT10 = 2;
const TD_REPORT15 = 3;
const DSTACK_TDX = 0;
const DSTACK_GCP_TDX = 1;

export interface TeeNotaryPrevious {
  readonly note: string;
  readonly log_key: string;
  readonly notary_key: string;
}

export interface TeeNotaryResponse {
  readonly log_key: string;
  readonly notary_key: string;
  readonly signing_address: string;
  readonly compose_hash?: string;
  readonly birth: {
    readonly attestation: string;
    readonly report_data: string;
    readonly previous?: TeeNotaryPrevious;
  };
  readonly checkpoint: {
    readonly note: string;
    readonly log_key: string;
    readonly notary_key: string;
  };
}

export interface TeeInfoResponse {
  readonly app_id: string;
  readonly app_name?: string;
  readonly instance_id?: string;
  readonly compose_hash: string;
  readonly os_image_hash: string;
  readonly mr_aggregated?: string;
  readonly app_compose: string;
}

export interface DstackVerifierResponse {
  readonly is_valid: boolean;
  readonly reason?: string;
  readonly details?: {
    readonly report_data?: string;
    readonly os_image_is_dev?: boolean | null;
    readonly tcb_status?: string;
    readonly advisory_ids?: readonly string[];
    readonly app_info?: {
      readonly app_id?: string;
      readonly compose_hash?: string;
      readonly os_image_hash?: string;
    };
  };
}

export interface ParsedTdxQuote {
  readonly quoteVersion: number;
  readonly teeType: number;
  readonly teeTcbSvnHex: string;
  readonly mrSeamHex: string;
  readonly mrTdHex: string;
  readonly tdAttributesHex: string;
  readonly debugEnabled: boolean;
  readonly reportDataHex: string;
  readonly hasEmbeddedPckChain: boolean;
}

export interface AttestationCheckItem {
  readonly name: string;
  readonly ok: boolean;
  readonly detail: string;
}

export interface AttestationVerificationReport {
  readonly ok: boolean;
  /** True ONLY when an external dstack-verifier verified Intel PCK & TCB collateral. */
  readonly cryptographicallyVerified: boolean;
  readonly mode: "external-dstack-verifier" | "structural-only";
  readonly dstackVerifierMode: "external-dstack-verifier" | "structural-only";
  readonly verifiedAt: string;
  readonly source: "live" | "fixture";
  readonly logKey: string;
  readonly notaryKey: string;
  readonly signingAddress: string;
  readonly composeHash: string | null;
  readonly appId: string | null;
  readonly osImageHash: string | null;
  readonly checkpoint: {
    readonly origin: string;
    readonly size: number;
    readonly root: string;
    readonly cosigTimestamp: number | null;
  } | null;
  readonly previousNotary: {
    readonly size: number;
    readonly root: string;
    readonly logKeyHash: string;
    readonly notaryKeyHash: string;
    readonly verified: boolean;
  } | null;
  readonly tdxQuote: ParsedTdxQuote | null;
  readonly checks: readonly AttestationCheckItem[];
}

function compactScaleLength(bytes: Uint8Array, at: number): { length: number; offset: number } {
  const first = bytes[at];
  if (first === undefined) throw new Error("dstack attestation is truncated");
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  switch (first & 3) {
    case 0:
      return { length: first >> 2, offset: at + 1 };
    case 1:
      return { length: view.getUint16(at, true) >> 2, offset: at + 2 };
    case 2:
      return { length: view.getUint32(at, true) >>> 2, offset: at + 4 };
    default:
      throw new Error("dstack attestation SCALE length out of range");
  }
}

/** Extracts raw Intel TDX quote bytes from a dstack V0 SCALE attestation envelope. */
export function extractTdxQuoteFromAttestation(attestationBytes: Uint8Array): Uint8Array {
  if (attestationBytes.length < 4) {
    throw new Error("Attestation payload too short");
  }
  const version = attestationBytes[0];
  const variant = attestationBytes[1];
  if (version === 0 && (variant === DSTACK_TDX || variant === DSTACK_GCP_TDX)) {
    const { length, offset } = compactScaleLength(attestationBytes, 2);
    if (offset + length > attestationBytes.length) {
      throw new Error("dstack V0 TDX attestation quote is truncated");
    }
    return attestationBytes.subarray(offset, offset + length);
  }
  const view = new DataView(
    attestationBytes.buffer,
    attestationBytes.byteOffset,
    attestationBytes.byteLength,
  );
  const qv = view.getUint16(0, true);
  if ((qv === 4 || qv === 5) && view.getUint32(4, true) === TEE_TYPE_TDX) {
    return attestationBytes;
  }
  throw new Error("Unsupported attestation envelope (expected dstack V0 TDX or raw TDX quote)");
}

/** Parses Intel TDX v4 / v5 Quote header + TD report fields (matching official SDK tdx-quote.ts). */
export function parseTdxQuote(quote: Uint8Array): ParsedTdxQuote {
  if (quote.length < HEADER_BYTES) {
    throw new Error("TDX quote shorter than 48-byte header");
  }
  const view = new DataView(quote.buffer, quote.byteOffset, quote.byteLength);
  const quoteVersion = view.getUint16(0, true);
  const teeType = view.getUint32(4, true);
  if (teeType !== TEE_TYPE_TDX) {
    throw new Error(`Unexpected TEE type 0x${teeType.toString(16)}, expected TDX 0x81`);
  }

  let at = HEADER_BYTES;
  let bodyKind = TD_REPORT10;
  if (quoteVersion === 5) {
    if (quote.length < at + BODY_HEADER_BYTES) {
      throw new Error("TDX v5 quote truncated at body header");
    }
    bodyKind = view.getUint16(at, true);
    at += BODY_HEADER_BYTES;
  } else if (quoteVersion !== 4) {
    throw new Error(`Unsupported TDX quote version ${quoteVersion}`);
  }

  if (bodyKind !== TD_REPORT10 && bodyKind !== TD_REPORT15) {
    throw new Error(`Unsupported TDX quote body type ${bodyKind}`);
  }
  const bodySize = bodyKind === TD_REPORT15 ? TD_REPORT15_BYTES : TD_REPORT10_BYTES;
  if (quote.length < at + bodySize) {
    throw new Error("TDX quote truncated inside TD report body");
  }
  const body = quote.subarray(at, at + bodySize);
  const teeTcbSvn = body.subarray(0, 16);
  const mrSeam = body.subarray(16, 64);
  const tdAttributes = body.subarray(120, 128);
  const mrTd = body.subarray(136, 184);
  const reportData = body.subarray(520, 584);
  const debugEnabled = (tdAttributes[0]! & 0x01) !== 0;

  const asciiTail = Buffer.from(quote.subarray(at + bodySize)).toString("latin1");
  const hasEmbeddedPckChain = asciiTail.includes("-----BEGIN CERTIFICATE-----");

  return {
    quoteVersion,
    teeType,
    teeTcbSvnHex: toHex(teeTcbSvn),
    mrSeamHex: toHex(mrSeam),
    mrTdHex: toHex(mrTd),
    tdAttributesHex: toHex(tdAttributes),
    debugEnabled,
    reportDataHex: toHex(reportData),
    hasEmbeddedPckChain,
  };
}

/**
 * Computes NEAR Intents notary birth report_data (64 bytes):
 *   SHA-256("near-intents-agent-api/notary-birth/v1" || signing_address)
 *   || (previousNote ? SHA-256(previousNote) : 32 zero bytes)
 */
export function computeBirthReportData(
  signingAddressBytes: Uint8Array,
  previousNoteText?: string,
): Uint8Array {
  const first32 = sha256(concatBytes(BIRTH_DOMAIN, signingAddressBytes));
  const second32 =
    previousNoteText !== undefined ? sha256(utf8(previousNoteText)) : new Uint8Array(32);
  return concatBytes(first32, second32);
}

export interface VerifyNotaryAttestationOptions {
  readonly source: "live" | "fixture";
  readonly expectedOrigin: string;
  readonly teeInfo?: TeeInfoResponse;
  readonly expectedAppId?: string;
  readonly expectedComposeHash?: string;
  readonly expectedOsImageHash?: string;
  readonly dstackVerifierUrl?: string;
  /** When false (default in live mode), missing dstackVerifierUrl fails closed. */
  readonly allowStructuralTdx?: boolean;
  readonly httpTimeoutMs?: number;
  readonly fetchImpl?: typeof fetch;
}

/**
 * Full off-chain verification of NEAR Intents TEE Notary cosignature + Intel TDX birth attestation.
 * Enforces fail-closed /tee/info checking, explicit structural-only vs PCCS distinction,
 * and full app_info binding when dstack-verifier is configured (QM-RT-02).
 */
export async function verifyNotaryAttestation(
  notary: TeeNotaryResponse,
  options: VerifyNotaryAttestationOptions,
): Promise<AttestationVerificationReport> {
  const checks: AttestationCheckItem[] = [];
  const verifiedAt = new Date().toISOString();
  const timeoutMs = options.httpTimeoutMs ?? DEFAULT_HTTP_TIMEOUT_MS;
  const allowStructural = options.allowStructuralTdx ?? options.source === "fixture";

  // 1. Parse log_key + notary_key and bind to signing_address
  let signingAddressBytes: Uint8Array | null = null;
  try {
    const logParsed = parseC2spVKey(notary.log_key);
    const notaryParsed = parseC2spVKey(notary.notary_key);
    const expectedAddr = concatBytes(logParsed.publicKey, notaryParsed.publicKey);
    signingAddressBytes = fromHex(notary.signing_address, "signing_address");
    const addrMatches = bytesEqual(expectedAddr, signingAddressBytes);
    checks.push({
      name: "signing_address_binding",
      ok: addrMatches,
      detail: addrMatches
        ? `signing_address equals log_key(${logParsed.keyHashHex}) || notary_key(${notaryParsed.keyHashHex})`
        : "signing_address does not match log_key || notary_key",
    });
  } catch (err) {
    checks.push({
      name: "signing_address_binding",
      ok: false,
      detail: err instanceof Error ? err.message : String(err),
    });
  }

  // 2. Verify checkpoint note (both log Ed25519 signature and notary C2SP cosignature/v1)
  let verifiedCheckpoint: AttestationVerificationReport["checkpoint"] = null;
  try {
    const noteRes = verifySignedCheckpointNote(
      notary.checkpoint.note,
      notary.checkpoint.log_key,
      notary.checkpoint.notary_key,
    );
    const keysMatchTop =
      notary.checkpoint.log_key === notary.log_key &&
      notary.checkpoint.notary_key === notary.notary_key;
    const originOk = noteRes.origin === options.expectedOrigin;
    const ok = keysMatchTop && originOk && noteRes.logSigValid && noteRes.notaryCosigValid;
    verifiedCheckpoint = {
      origin: noteRes.origin,
      size: noteRes.size,
      root: noteRes.root,
      cosigTimestamp: noteRes.cosigTimestamp,
    };
    checks.push({
      name: "notary_cosignature",
      ok,
      detail: ok
        ? `C2SP log Ed25519 + notary cosignature/v1 verified at size ${noteRes.size} (ts=${noteRes.cosigTimestamp})`
        : `Cosignature check failed (keysMatch=${keysMatchTop}, originOk=${originOk}, logSig=${noteRes.logSigValid}, notaryCosig=${noteRes.notaryCosigValid})`,
    });
  } catch (err) {
    checks.push({
      name: "notary_cosignature",
      ok: false,
      detail: err instanceof Error ? err.message : String(err),
    });
  }

  // 3. Verify previous notary generation note (origin + monotonicity + signatures)
  let previousNotary: AttestationVerificationReport["previousNotary"] = null;
  if (notary.birth.previous) {
    try {
      const prevRes = verifySignedCheckpointNote(
        notary.birth.previous.note,
        notary.birth.previous.log_key,
        notary.birth.previous.notary_key,
      );
      const prevLog = parseC2spVKey(notary.birth.previous.log_key);
      const prevNot = parseC2spVKey(notary.birth.previous.notary_key);
      const prevOriginOk = prevRes.origin === options.expectedOrigin;
      const prevMonotonic =
        verifiedCheckpoint !== null ? prevRes.size <= verifiedCheckpoint.size : true;
      const ok = prevOriginOk && prevMonotonic && prevRes.logSigValid && prevRes.notaryCosigValid;
      previousNotary = {
        size: prevRes.size,
        root: prevRes.root,
        logKeyHash: prevLog.keyHashHex,
        notaryKeyHash: prevNot.keyHashHex,
        verified: ok,
      };
      checks.push({
        name: "previous_notary_handoff",
        ok,
        detail: ok
          ? `Previous notary (${prevLog.keyHashHex}/${prevNot.keyHashHex}) verified at size ${prevRes.size} (<= ${verifiedCheckpoint?.size ?? "?"})`
          : `Previous notary check failed (originOk=${prevOriginOk}, monotonic=${prevMonotonic}, logSig=${prevRes.logSigValid}, notaryCosig=${prevRes.notaryCosigValid})`,
      });
    } catch (err) {
      checks.push({
        name: "previous_notary_handoff",
        ok: false,
        detail: err instanceof Error ? err.message : String(err),
      });
    }
  }

  // 4. Parse Intel TDX quote structure & verify birth report_data binding + non-debug TD attributes
  let tdxQuote: ParsedTdxQuote | null = null;
  try {
    const attBytes = fromHex(notary.birth.attestation, "birth.attestation");
    const quoteBytes = extractTdxQuoteFromAttestation(attBytes);
    tdxQuote = parseTdxQuote(quoteBytes);

    checks.push({
      name: "tdx_quote_structure",
      ok: !tdxQuote.debugEnabled && tdxQuote.teeType === TEE_TYPE_TDX && tdxQuote.hasEmbeddedPckChain,
      detail: `TDX v${tdxQuote.quoteVersion} quote parsed (debug=${tdxQuote.debugEnabled}, pckCertsPresent=${tdxQuote.hasEmbeddedPckChain}, mrTd=${tdxQuote.mrTdHex.slice(0, 16)}...)`,
    });

    if (signingAddressBytes) {
      const expectedReportData = toHex(
        computeBirthReportData(signingAddressBytes, notary.birth.previous?.note),
      );
      const apiReportMatches = expectedReportData === notary.birth.report_data.toLowerCase();
      const quoteReportMatches = expectedReportData === tdxQuote.reportDataHex.toLowerCase();
      checks.push({
        name: "tdx_birth_report_data",
        ok: apiReportMatches && quoteReportMatches,
        detail:
          apiReportMatches && quoteReportMatches
            ? `TDX quote report_data matches birthReportData(signing_address, previous.note)`
            : `report_data mismatch (apiMatch=${apiReportMatches}, quoteMatch=${quoteReportMatches})`,
      });
    }
  } catch (err) {
    checks.push({
      name: "tdx_quote_structure",
      ok: false,
      detail: err instanceof Error ? err.message : String(err),
    });
  }

  // 5. Fail-closed /tee/info compose hash + KMS binding verification (QM-RT-02)
  let appId: string | null = null;
  let osImageHash: string | null = null;
  if (!options.teeInfo) {
    checks.push({
      name: "tee_compose_and_kms",
      ok: false,
      detail: "Fail-closed: /tee/info unavailable; compose_hash, os_image_hash, and KMS checks cannot be skipped",
    });
  } else {
    appId = options.teeInfo.app_id;
    osImageHash = options.teeInfo.os_image_hash;
    const computedComposeHash = toHex(sha256(utf8(options.teeInfo.app_compose)));
    const infoMatch = computedComposeHash === options.teeInfo.compose_hash.toLowerCase();
    const notaryMatch =
      !notary.compose_hash ||
      options.teeInfo.compose_hash.toLowerCase() === notary.compose_hash.toLowerCase();
    const pinnedComposeMatch =
      !options.expectedComposeHash ||
      options.teeInfo.compose_hash.toLowerCase() === options.expectedComposeHash.toLowerCase();
    const pinnedOsMatch =
      !options.expectedOsImageHash ||
      options.teeInfo.os_image_hash.toLowerCase() === options.expectedOsImageHash.toLowerCase();
    let kmsOk = false;
    let kmsDetail = "app_compose parse failed";
    try {
      const ac = JSON.parse(options.teeInfo.app_compose) as {
        key_provider?: string;
        gateway_enabled?: boolean;
      };
      kmsOk = ac.key_provider === "kms" && ac.gateway_enabled === false;
      kmsDetail = `key_provider=${ac.key_provider}, gateway_enabled=${ac.gateway_enabled}`;
    } catch {
      kmsOk = false;
    }
    const appIdMatch =
      !options.expectedAppId ||
      options.teeInfo.app_id.toLowerCase() === options.expectedAppId.toLowerCase();
    checks.push({
      name: "tee_compose_and_kms",
      ok: infoMatch && notaryMatch && pinnedComposeMatch && pinnedOsMatch && kmsOk && appIdMatch,
      detail: `compose_hash=${options.teeInfo.compose_hash.slice(0, 16)}... (${kmsDetail}, appMatch=${appIdMatch}, composePinned=${pinnedComposeMatch}, osPinned=${pinnedOsMatch})`,
    });
  }

  // 6. Strict distinction: external dstack-verifier PCCS vs structural-only (QM-RT-02)
  let mode: AttestationVerificationReport["mode"] = "structural-only";
  let cryptographicallyVerified = false;

  if (options.dstackVerifierUrl) {
    mode = "external-dstack-verifier";
    const fetchFn = options.fetchImpl ?? fetch;
    try {
      const resp = await fetchFn(`${options.dstackVerifierUrl.replace(/\/+$/, "")}/verify`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ attestation: notary.birth.attestation }),
        signal: AbortSignal.timeout(timeoutMs),
      });
      if (!resp.ok) {
        throw new Error(`dstack-verifier HTTP ${resp.status}`);
      }
      const verdict = (await resp.json()) as DstackVerifierResponse;
      const rdMatch =
        verdict.details?.report_data?.toLowerCase() === notary.birth.report_data.toLowerCase();
      const tcbOk = verdict.details?.tcb_status === "UpToDate";
      const noAdvisories = (verdict.details?.advisory_ids ?? []).length === 0;
      const notDev = verdict.details?.os_image_is_dev !== true;

      // Bind app_info (app_id, compose_hash, os_image_hash) from the verified TDX event log
      const appInfo = verdict.details?.app_info;
      const expectedApp = options.expectedAppId ?? options.teeInfo?.app_id;
      const expectedCompose =
        options.expectedComposeHash ?? options.teeInfo?.compose_hash ?? notary.compose_hash;
      const expectedOs = options.expectedOsImageHash ?? options.teeInfo?.os_image_hash;

      const appIdBound =
        Boolean(appInfo?.app_id && expectedApp) &&
        appInfo!.app_id!.toLowerCase() === expectedApp!.toLowerCase();
      const composeBound =
        Boolean(appInfo?.compose_hash && expectedCompose) &&
        appInfo!.compose_hash!.toLowerCase() === expectedCompose!.toLowerCase();
      const osBound =
        Boolean(appInfo?.os_image_hash && expectedOs) &&
        appInfo!.os_image_hash!.toLowerCase() === expectedOs!.toLowerCase();

      const ok = Boolean(
        verdict.is_valid &&
          rdMatch &&
          tcbOk &&
          noAdvisories &&
          notDev &&
          appIdBound &&
          composeBound &&
          osBound,
      );
      cryptographicallyVerified = ok;
      checks.push({
        name: "dstack_verifier_pccs",
        ok,
        detail: ok
          ? `dstack-verifier PCCS valid (tcb=${verdict.details?.tcb_status}, app_id/compose_hash/os_image_hash bound)`
          : `dstack-verifier rejected (valid=${verdict.is_valid}, tcb=${verdict.details?.tcb_status}, appIdBound=${appIdBound}, composeBound=${composeBound}, osBound=${osBound}, reason=${verdict.reason ?? "none"})`,
      });
    } catch (err) {
      checks.push({
        name: "dstack_verifier_pccs",
        ok: false,
        detail: err instanceof Error ? err.message : String(err),
      });
    }
  } else {
    // Never claim cryptographic Intel PCK verification when dstack-verifier is unconfigured
    checks.push({
      name: "tdx_pccs_mode",
      ok: allowStructural,
      detail: allowStructural
        ? "structural-only mode (Intel PCK quote signature NOT cryptographically verified; configure QM_DSTACK_VERIFIER_URL for live PCCS)"
        : "Fail-closed: QM_DSTACK_VERIFIER_URL is required in live mode (structural-only parsing does not verify Intel PCK signatures)",
    });
  }

  const ok = checks.length > 0 && checks.every((c) => c.ok);

  return {
    ok,
    cryptographicallyVerified,
    mode,
    dstackVerifierMode: mode,
    verifiedAt,
    source: options.source,
    logKey: notary.log_key,
    notaryKey: notary.notary_key,
    signingAddress: notary.signing_address,
    composeHash: notary.compose_hash ?? options.teeInfo?.compose_hash ?? null,
    appId,
    osImageHash,
    checkpoint: verifiedCheckpoint,
    previousNotary,
    tdxQuote,
    checks,
  };
}
