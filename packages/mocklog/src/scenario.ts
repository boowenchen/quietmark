// Builds receipt fixture cases: private invoice data + context + public inputs + the log receipt.
import { base64 } from "@scure/base";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  ASSETS,
  ERC8004_CHAIN97,
  entryOf,
  minUnitsForTier,
  nullifierOf,
  payeeCommitment,
  priceCommitment,
  referenceHash,
  referenceString,
  thresholdAtomic,
  toHex,
  utf8,
} from "@quietmark/sdk";
import type { MockLog } from "./log.ts";
import type { Rng } from "./prng.ts";
import {
  HASH_FIELDS,
  type OpeningFields,
  type Receipt,
  type TransferTerms,
  encodeOpening,
  encodeTerms,
  isoAt,
  randomBase58Hash,
  randomResourceId,
} from "./receipt.ts";

export const BASE_TIME_MS = Date.UTC(2026, 11, 18, 10, 0, 0, 0);

export interface Context {
  chainId: number;
  identityRegistry: string;
  a: string;
  b: string;
  jobId: string;
  tier: number;
}

export interface CaseFixture {
  receipt: Receipt;
  private: { recipient: string; salt: string; priceSalt: string; asset: string; amount: string };
  context: Context;
  public: { entry: string; R: string; Cp: string; Cprice: string; nullifier: string; minUnits: string };
  expect: "accept" | "reject";
  reason: string;
  /** Verdict of the official verifyPaymentReceipt from the payee's view (extra field, informational). */
  sdkVerdict?: "accept" | "reject";
  sdkError?: string;
}

export interface CaseSpec {
  assetIndex?: number;
  amount?: string;
  tier?: number;
  recipient?: string;
  hashKeys?: readonly (typeof HASH_FIELDS)[number][];
  createdAt?: string;
  resourceId?: string;
  /** Replace the terms text (receives the honest terms). */
  terms?: (t: TransferTerms) => string;
  /** Change what the opening commits to. */
  opening?: Partial<OpeningFields>;
  /** Raw opening string builder: receives (termsText, honest opening fields) */
  rawOpening?: (terms: string, f: OpeningFields) => string;
  /** reference placed in the terms (default: the honest one for the context). */
  reference?: (honest: string, ctx: Context, rng: Rng) => string;
  /** Alter private values after the public ones are computed. */
  tamperPrivate?: (p: CaseFixture["private"]) => void;
  /** Alter public values (hex) */
  tamperPublic?: (p: CaseFixture["public"]) => void;
  /** Alter the receipt object after it is in the log. */
  tamperReceipt?: (r: Receipt) => void;
}

export function newContext(rng: Rng, tier: number): Context {
  return {
    chainId: ERC8004_CHAIN97.chainId,
    identityRegistry: ERC8004_CHAIN97.identityRegistry,
    a: String(1000 + rng.int(9000)),
    b: String(20000 + rng.int(9000)),
    jobId: toHex(rng.bytes(32)),
    tier,
  };
}

export function randomRecipient(rng: Rng): string {
  return toHex(rng.bytes(32)); // 64 hex chars: an implicit NEAR account id
}

export function buildCase(log: MockLog, rng: Rng, n: number, spec: CaseSpec = {}): CaseFixture {
  const assetIndex = spec.assetIndex ?? rng.int(ASSETS.length);
  const asset = (ASSETS[assetIndex] as { id: string }).id;
  const tier = spec.tier ?? rng.int(5);
  const amount = spec.amount ?? (BigInt(thresholdAtomic(tier, asset)) * BigInt(1 + rng.int(9)) + BigInt(rng.int(1000))).toString();
  const recipient = spec.recipient ?? randomRecipient(rng);
  const ctx = newContext(rng, tier);
  const salt = rng.bytes(32);
  const priceSalt = rng.bytes(32);
  const honestRef = referenceString(ctx);
  const resourceId = spec.resourceId ?? randomResourceId(rng);
  const createdAt = spec.createdAt ?? isoAt(BASE_TIME_MS, n * 4000 + 1 + rng.int(3000));
  const hashKeys = spec.hashKeys ?? [rng.pick(HASH_FIELDS)];
  const hashes: TransferTerms["hashes"] = {};
  for (const k of hashKeys) hashes[k] = randomBase58Hash(rng);
  const honest: TransferTerms = {
    recipient,
    asset,
    amount,
    reference: spec.reference ? spec.reference(honestRef, ctx, rng) : honestRef,
    hashes,
  };
  const termsText = spec.terms ? spec.terms(honest) : encodeTerms(honest);
  const openingFields: OpeningFields = { createdAt, resourceId, salt: rng.bytes(32), ...spec.opening };
  let receipt: Receipt;
  if (spec.rawOpening) {
    const opening = spec.rawOpening(termsText, openingFields);
    const leaf = log.appendOpening(opening);
    receipt = { version: 1, origin: log.origin, leaf_index: String(leaf), opening, terms: termsText };
  } else {
    receipt = log.addRaw(termsText, openingFields);
  }
  spec.tamperReceipt?.(receipt);

  const entry = entryOf(receipt.opening);
  const pub = {
    entry: toHex(entry),
    R: toHex(referenceHash(ctx)),
    Cp: toHex(payeeCommitment(recipient, salt)),
    Cprice: toHex(priceCommitment(asset, amount, priceSalt)),
    nullifier: toHex(nullifierOf(resourceId)),
    minUnits: minUnitsForTier(tier).toString(),
  };
  const priv = { recipient, salt: toHex(salt), priceSalt: toHex(priceSalt), asset, amount };
  spec.tamperPrivate?.(priv);
  spec.tamperPublic?.(pub);
  return { receipt, private: priv, context: ctx, public: pub, expect: "accept", reason: "" };
}

export function sha256Hex(s: string): string {
  return toHex(sha256(utf8(s)));
}

/** Flip the low bits of the last base64 character of a 32-byte salt so the encoding is non-canonical. */
export function nonCanonicalSaltBase64(salt: Uint8Array): string {
  const canon = base64.encode(salt); // 43 chars + "="
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const last = canon[42] as string;
  const idx = alphabet.indexOf(last);
  const bumped = alphabet[idx ^ 1] as string; // low bit set: bits that must be zero are not
  return `${canon.slice(0, 42)}${bumped}=`;
}

export { encodeOpening, encodeTerms };
