import { describe, expect, it } from "vitest";
import {
  computeBirthReportData,
  extractTdxQuoteFromAttestation,
  parseTdxQuote,
  verifyNotaryAttestation,
} from "../src/attestation.ts";
import { DEFAULT_ORIGIN } from "../src/config.ts";
import { fromHex, toHex } from "../src/crypto.ts";
import { loadBundledFixtures } from "../src/fixtures.ts";

describe("TEE Notary & Intel TDX attestation verifier (QM-RT-02 hardened)", () => {
  const { notary17076, teeInfo } = loadBundledFixtures();

  it("verifies real captured /tee/notary + /tee/info in fixture mode and labels structural-only honestly", async () => {
    const report = await verifyNotaryAttestation(notary17076, {
      source: "fixture",
      expectedOrigin: DEFAULT_ORIGIN,
      teeInfo,
      expectedAppId: teeInfo.app_id,
    });

    expect(report.ok).toBe(true);
    expect(report.cryptographicallyVerified).toBe(false);
    expect(report.mode).toBe("structural-only");
    expect(report.checkpoint?.size).toBe(17076);
    expect(report.checkpoint?.root).toBe(
      "a4a32bf14d1b942806f61248b79de2f2079eede6b286c8d53798eaaca8efd872",
    );
    expect(report.checkpoint?.cosigTimestamp).toBe(1797580691);
    expect(report.previousNotary?.size).toBe(15306);
    expect(report.previousNotary?.logKeyHash).toBe("f0ff6bd1");
    expect(report.previousNotary?.notaryKeyHash).toBe("c51e8683");
    expect(report.previousNotary?.verified).toBe(true);
    expect(report.tdxQuote?.quoteVersion).toBe(4);
    expect(report.tdxQuote?.debugEnabled).toBe(false);
    expect(report.tdxQuote?.hasEmbeddedPckChain).toBe(true);
    expect(report.checks.every((c) => c.ok)).toBe(true);
  });

  it("fails closed in live mode when dstack-verifier is unconfigured (QM-RT-02)", async () => {
    const report = await verifyNotaryAttestation(notary17076, {
      source: "live",
      expectedOrigin: DEFAULT_ORIGIN,
      teeInfo,
    });

    expect(report.ok).toBe(false);
    expect(report.cryptographicallyVerified).toBe(false);
    expect(report.mode).toBe("structural-only");
    expect(report.checks.find((c) => c.name === "tdx_pccs_mode")?.ok).toBe(false);
  });

  it("fails closed when /tee/info is missing (never silently skips compose/KMS checks)", async () => {
    const report = await verifyNotaryAttestation(notary17076, {
      source: "fixture",
      expectedOrigin: DEFAULT_ORIGIN,
      teeInfo: undefined,
    });

    expect(report.ok).toBe(false);
    expect(report.checks.find((c) => c.name === "tee_compose_and_kms")?.ok).toBe(false);
  });

  it("parses Intel TDX v4 quote and matches birthReportData(signing_address, previous.note)", () => {
    const attBytes = fromHex(notary17076.birth.attestation);
    const quote = extractTdxQuoteFromAttestation(attBytes);
    const parsed = parseTdxQuote(quote);
    const expectedRd = toHex(
      computeBirthReportData(
        fromHex(notary17076.signing_address),
        notary17076.birth.previous?.note,
      ),
    );
    expect(parsed.reportDataHex).toBe(expectedRd);
    expect(parsed.reportDataHex).toBe(notary17076.birth.report_data);
  });

  it("rejects tampered notary cosignature", async () => {
    const badNote = notary17076.checkpoint.note.replace("17076", "17077");
    const report = await verifyNotaryAttestation(
      {
        ...notary17076,
        checkpoint: { ...notary17076.checkpoint, note: badNote },
      },
      { source: "fixture", expectedOrigin: DEFAULT_ORIGIN, teeInfo },
    );

    expect(report.ok).toBe(false);
    expect(report.checks.find((c) => c.name === "notary_cosignature")?.ok).toBe(false);
  });

  it("rejects mismatched signing_address", async () => {
    const tamperedAddr = `ff${notary17076.signing_address.slice(2)}`;
    const report = await verifyNotaryAttestation(
      { ...notary17076, signing_address: tamperedAddr },
      { source: "fixture", expectedOrigin: DEFAULT_ORIGIN, teeInfo },
    );

    expect(report.ok).toBe(false);
    expect(report.checks.find((c) => c.name === "signing_address_binding")?.ok).toBe(false);
    expect(report.checks.find((c) => c.name === "tdx_birth_report_data")?.ok).toBe(false);
  });

  it("rejects TDX quote with debug attribute bit flipped on", async () => {
    const attBytes = fromHex(notary17076.birth.attestation);
    attBytes[4 + 48 + 120] = attBytes[4 + 48 + 120]! | 0x01;
    const report = await verifyNotaryAttestation(
      {
        ...notary17076,
        birth: { ...notary17076.birth, attestation: toHex(attBytes) },
      },
      { source: "fixture", expectedOrigin: DEFAULT_ORIGIN, teeInfo },
    );

    expect(report.ok).toBe(false);
    expect(report.tdxQuote?.debugEnabled).toBe(true);
    expect(report.checks.find((c) => c.name === "tdx_quote_structure")?.ok).toBe(false);
  });

  it("rejects mismatched /tee/info compose_hash", async () => {
    const report = await verifyNotaryAttestation(notary17076, {
      source: "fixture",
      expectedOrigin: DEFAULT_ORIGIN,
      teeInfo: { ...teeInfo, app_compose: `${teeInfo.app_compose} ` },
    });

    expect(report.ok).toBe(false);
    expect(report.checks.find((c) => c.name === "tee_compose_and_kms")?.ok).toBe(false);
  });

  it("binds app_info (app_id, compose_hash, os_image_hash) in external dstack-verifier mode (QM-RT-02)", async () => {
    const makeFetch = (appInfoOverride?: Record<string, string>) =>
      (async () =>
        new Response(
          JSON.stringify({
            is_valid: true,
            details: {
              report_data: notary17076.birth.report_data,
              os_image_is_dev: null,
              tcb_status: "UpToDate",
              advisory_ids: [],
              app_info: {
                app_id: teeInfo.app_id,
                compose_hash: teeInfo.compose_hash,
                os_image_hash: teeInfo.os_image_hash,
                ...appInfoOverride,
              },
            },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        )) as unknown as typeof fetch;

    // All app_info fields bound -> cryptographicallyVerified = true
    const passReport = await verifyNotaryAttestation(notary17076, {
      source: "live",
      expectedOrigin: DEFAULT_ORIGIN,
      teeInfo,
      expectedAppId: teeInfo.app_id,
      dstackVerifierUrl: "http://127.0.0.1:8090",
      fetchImpl: makeFetch(),
    });
    expect(passReport.ok).toBe(true);
    expect(passReport.cryptographicallyVerified).toBe(true);
    expect(passReport.mode).toBe("external-dstack-verifier");

    // Unrelated dstack app_id -> rejected even though Intel TDX signature is valid
    const wrongApp = await verifyNotaryAttestation(notary17076, {
      source: "live",
      expectedOrigin: DEFAULT_ORIGIN,
      teeInfo,
      expectedAppId: teeInfo.app_id,
      dstackVerifierUrl: "http://127.0.0.1:8090",
      fetchImpl: makeFetch({ app_id: "0000000000000000000000000000000000000000" }),
    });
    expect(wrongApp.ok).toBe(false);
    expect(wrongApp.cryptographicallyVerified).toBe(false);
    expect(wrongApp.checks.find((c) => c.name === "dstack_verifier_pccs")?.ok).toBe(false);

    // Mismatched compose_hash -> rejected
    const wrongCompose = await verifyNotaryAttestation(notary17076, {
      source: "live",
      expectedOrigin: DEFAULT_ORIGIN,
      teeInfo,
      dstackVerifierUrl: "http://127.0.0.1:8090",
      fetchImpl: makeFetch({ compose_hash: "ff".repeat(32) }),
    });
    expect(wrongCompose.ok).toBe(false);
    expect(wrongCompose.cryptographicallyVerified).toBe(false);

    // Mismatched os_image_hash -> rejected
    const wrongOs = await verifyNotaryAttestation(notary17076, {
      source: "live",
      expectedOrigin: DEFAULT_ORIGIN,
      teeInfo,
      dstackVerifierUrl: "http://127.0.0.1:8090",
      fetchImpl: makeFetch({ os_image_hash: "aa".repeat(32) }),
    });
    expect(wrongOs.ok).toBe(false);
    expect(wrongOs.cryptographicallyVerified).toBe(false);
  });
});
