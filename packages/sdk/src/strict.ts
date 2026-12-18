// Reference checker for the statement of SPEC section 6 (steps 1-9), written to the strict grammar.
// It is the executable definition of what the circuit must accept; it is not a proof system.
import { sha256 } from "@noble/hashes/sha2.js";
import { ASSETS, MIN_UNITS } from "./constants.ts";
import { fromHex, toHex, utf8 } from "./bytes.ts";
import {
  nullifierOf,
  payeeCommitment,
  priceCommitment,
  referenceFromR,
} from "./encodings.ts";

const PREFIX = "near-intents-agent-api/audit/v1\n";
const KEYS = [
  "amount", "asset", "confidential", "destination_tx_hash", "intent_hash", "receipt_hash",
  "recipient", "reference", "settlement_tx_hash", "transfer_intent_hash", "tx_hash", "type",
] as const;
const HASH_KEYS = new Set(["destination_tx_hash", "intent_hash", "receipt_hash", "settlement_tx_hash", "transfer_intent_hash", "tx_hash"]);
const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

export interface StrictInput {
  opening: string;
  terms: string;
  private: { recipient: string; salt: string; priceSalt: string; asset: string; amount: string };
  public: { entry: string; R: string; Cp: string; Cprice: string; nullifier: string; minUnits: string };
}

export type StrictResult = { ok: true } | { ok: false; rule: string; why: string };
const fail = (rule: string, why: string): StrictResult => ({ ok: false, rule, why });

const printable = (s: string) => /^[\x20-\x7e]*$/.test(s) && !s.includes('"') && !s.includes("\\");

/** Parse `{k:v,...}` with no whitespace; values are `"text"` or `true`. */
function parseTerms(text: string): { pairs: [string, string | true][] } | string {
  if (!text.startsWith("{") || !text.endsWith("}")) return "terms is not an object";
  const body = text.slice(1, -1);
  const pairs: [string, string | true][] = [];
  let i = 0;
  const readString = (): string | undefined => {
    if (body[i] !== '"') return undefined;
    const end = body.indexOf('"', i + 1);
    if (end < 0) return undefined;
    const s = body.slice(i + 1, end);
    i = end + 1;
    return s;
  };
  while (i < body.length) {
    const k = readString();
    if (k === undefined || body[i] !== ":") return "malformed key";
    i++;
    let v: string | true;
    if (body.startsWith("true", i)) {
      v = true;
      i += 4;
    } else {
      const s = readString();
      if (s === undefined) return "malformed value";
      v = s;
    }
    pairs.push([k, v]);
    if (i < body.length) {
      if (body[i] !== ",") return "missing comma";
      i++;
      if (i >= body.length) return "trailing comma";
    }
  }
  if (pairs.length === 0) return "empty object";
  return { pairs };
}

export function strictCheck(x: StrictInput): StrictResult {
  // 6.1
  const openingBytes = utf8(x.opening);
  if (openingBytes.length > 384) return fail("6.2", "opening exceeds 384 bytes");
  const entry = toHex(sha256(openingBytes));
  if (entry !== x.public.entry) return fail("6.1", "SHA-256(opening) != entry");
  // 6.2 opening grammar
  if (!x.opening.startsWith(PREFIX)) return fail("6.2", "wrong prefix");
  const m = /^\{"action":"execute\.receipt","createdAt":"([^"\\]*)","evidenceHash":"([0-9a-f]{64})","resourceId":"([^"\\]*)","salt":"([A-Za-z0-9+/]{43})="\}$/.exec(
    x.opening.slice(PREFIX.length),
  );
  if (!m) return fail("6.2", "opening does not match the strict template");
  const [, v1, evidence, v2, s] = m as unknown as [string, string, string, string, string];
  if (!printable(v1) || v1.length < 1 || v1.length > 64) return fail("6.2", "createdAt");
  if (!printable(v2) || v2.length < 1 || v2.length > 64) return fail("6.2", "resourceId");
  if ((B64.indexOf(s[42] as string) & 3) !== 0) return fail("6.2", "salt not canonical base64");
  // 6.3
  const termsBytes = utf8(x.terms);
  if (termsBytes.length > 768) return fail("6.4", "terms exceeds 768 bytes");
  if (toHex(sha256(termsBytes)) !== evidence) return fail("6.3", "evidenceHash != SHA-256(terms)");
  // 6.4 terms grammar
  const parsed = parseTerms(x.terms);
  if (typeof parsed === "string") return fail("6.4", parsed);
  const t = new Map<string, string | true>();
  let prev = "";
  for (const [k, v] of parsed.pairs) {
    if (!(KEYS as readonly string[]).includes(k)) return fail("6.4", `key ${k} not in allowlist`);
    if (k <= prev) return fail("6.4", `key ${k} not strictly increasing`);
    prev = k;
    if (k === "confidential") {
      if (v !== true) return fail("6.4", "confidential must be the literal true");
    } else {
      if (typeof v !== "string" || v.length === 0 || !printable(v)) return fail("6.4", `value of ${k} invalid`);
    }
    t.set(k, v);
  }
  if (t.get("type") !== "transfer") return fail("6.4", "type must be transfer");
  if (t.get("confidential") !== true) return fail("6.4", "confidential missing");
  if (![...t.keys()].some((k) => HASH_KEYS.has(k))) return fail("6.4", "no settlement hash");
  for (const k of ["amount", "asset", "recipient", "reference"]) if (!t.has(k)) return fail("6.4", `${k} missing`);
  // 6.5
  const amount = t.get("amount") as string;
  if (!/^[1-9][0-9]{0,37}$/.test(amount)) return fail("6.5", "amount grammar");
  const n = BigInt(amount);
  // 6.6
  const asset = ASSETS.find((a) => a.id === t.get("asset"));
  if (!asset) return fail("6.6", "asset not in table");
  const minUnits = BigInt(x.public.minUnits);
  if (minUnits < 0n || minUnits >= 1n << 64n) return fail("6.6", "minUnits out of range");
  if (!MIN_UNITS.includes(minUnits)) return fail("6.6", "minUnits is not a tier threshold");
  if (n < minUnits * 10n ** BigInt(asset.decimals - 6)) return fail("6.6", "amount below tier");
  // 6.7
  const recipient = t.get("recipient") as string;
  if (toHex(payeeCommitment(recipient, fromHex(x.private.salt))) !== x.public.Cp) return fail("6.7", "Cp mismatch");
  if (toHex(priceCommitment(asset.id, amount, fromHex(x.private.priceSalt))) !== x.public.Cprice) return fail("6.7", "Cprice mismatch");
  // 6.8
  if (t.get("reference") !== referenceFromR(fromHex(x.public.R))) return fail("6.8", "reference != sha256:hex(R)");
  // 6.9
  if (toHex(nullifierOf(v2)) !== x.public.nullifier) return fail("6.9", "nullifier mismatch");
  return { ok: true };
}
