// Cross-language test vectors: encodings, public-input packing, EIP-712 digests with signatures.
// Signing keys are the well-known public anvil/hardhat test keys.
import { privateKeyToAccount } from "viem/accounts";
import { sha256 } from "@noble/hashes/sha2.js";
import { toBytes, toHex as viemHex, type Hex } from "viem";
import {
  ASSETS,
  ERC8004_CHAIN97,
  INVOICE_TYPEHASH,
  INVOICE_TYPE_STRING,
  MIN_UNITS,
  PAID_RATING_TYPEHASH,
  PAID_RATING_TYPE_STRING,
  REF_TAG,
  concat,
  entryOf,
  fromHex,
  invoiceDigest,
  invoiceParts,
  invoiceTypedData,
  leafHash,
  limbs,
  nodeHash,
  nullifierOf,
  packPublicInputs,
  paidRatingParts,
  paidRatingTypedData,
  payeeCommitment,
  priceCommitment,
  publicInputsBytes32,
  referenceHash,
  toHex,
  utf8,
} from "@quietmark/sdk";
import type { MockLog } from "./log.ts";
import type { CaseFixture } from "./scenario.ts";

export const ANVIL_KEY_1 = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d" as const; // payee invoice key
export const ANVIL_KEY_2 = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a" as const; // payer rating key
export const C3_PLACEHOLDER = "0x5FbDB2315678afecb367f032d93F642f64180aa3" as const;

const h0x = (s: string) => (s.startsWith("0x") ? s : `0x${s}`) as Hex;
const U256_MAX = 2n ** 256n - 1n;

export async function buildVectors(log: MockLog, fixtures: CaseFixture[]) {
  const ctxs = [
    { chainId: 97, identityRegistry: ERC8004_CHAIN97.identityRegistry, a: "1", b: "2", jobId: "00".repeat(32) },
    { chainId: 97, identityRegistry: ERC8004_CHAIN97.identityRegistry, a: "425255", b: "3319", jobId: "ab".repeat(32) },
    { chainId: 56, identityRegistry: "0x8004A169FB4a3325136EB29fA0ceB6D2e539a432", a: U256_MAX.toString(), b: "0", jobId: "ff".repeat(32) },
    { chainId: 31337, identityRegistry: "0x0000000000000000000000000000000000000001", a: (2n ** 128n).toString(), b: "7", jobId: "0123456789abcdef".repeat(4) },
  ];
  const refs = ctxs.map((c) => {
    
    const abiEncoded = encodeAbiParameters(
      [{ type: "bytes32" }, { type: "uint256" }, { type: "address" }, { type: "uint256" }, { type: "uint256" }, { type: "bytes32" }],
      [REF_TAG as Hex, BigInt(c.chainId), c.identityRegistry as Hex, BigInt(c.a), BigInt(c.b), h0x(c.jobId)],
    );
    const R = referenceHash(c);
    return { ...c, abiEncoded, R: toHex(R), reference: `sha256:${toHex(R)}` };
  });

  const fx0 = fixtures[0] as CaseFixture;
  const payee = [
    { recipient: "ab", salt: "00".repeat(32) },
    { recipient: "a".repeat(64), salt: "ff".repeat(32) },
    { recipient: fx0.private.recipient, salt: fx0.private.salt },
  ].map((v) => ({ ...v, Cp: toHex(payeeCommitment(v.recipient, fromHex(v.salt))) }));
  const price = [
    { asset: ASSETS[3]!.id, amount: "1", priceSalt: "00".repeat(32) },
    { asset: ASSETS[0]!.id, amount: "9".repeat(38), priceSalt: "ff".repeat(32) },
    { asset: fx0.private.asset, amount: fx0.private.amount, priceSalt: fx0.private.priceSalt },
  ].map((v) => ({ ...v, Cprice: toHex(priceCommitment(v.asset, v.amount, fromHex(v.priceSalt))) }));
  const nullifiers = ["op_" + "A".repeat(43), "a", fx0.receipt.opening.length ? JSON.parse(fx0.receipt.opening.slice(32)).resourceId : ""].map((resourceId) => ({
    resourceId, nullifier: toHex(nullifierOf(resourceId)),
  }));

  const sample = fixtures.slice(0, 3);
  const entries = sample.map((f) => {
    const e = entryOf(f.receipt.opening);
    return { opening: f.receipt.opening, entry: toHex(e), leaf: toHex(leafHash(e)) };
  });
  const nodes = [{ left: entries[0]!.leaf, right: entries[1]!.leaf, node: toHex(nodeHash(fromHex(entries[0]!.leaf), fromHex(entries[1]!.leaf))) }];

  const publicInputs = fixtures.filter((_, i) => i % 7 === 0).slice(0, 6).map((f) => {
    const fields = packPublicInputs({
      entry: fromHex(f.public.entry), R: fromHex(f.public.R), Cp: fromHex(f.public.Cp),
      Cprice: fromHex(f.public.Cprice), nullifier: fromHex(f.public.nullifier), minUnits: BigInt(f.public.minUnits),
    });
    return {
      public: f.public,
      order: ["entry_hi", "entry_lo", "R_hi", "R_lo", "Cp_hi", "Cp_lo", "Cprice_hi", "Cprice_lo", "nullifier_hi", "nullifier_lo", "minUnits"],
      fieldsDecimal: fields.map((x) => x.toString()),
      fieldsBytes32: publicInputsBytes32(fields),
    };
  });
  const limbExample = (() => {
    const x = fromHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
    const [hi, lo] = limbs(x);
    return { value: toHex(x), hi: hi.toString(16).padStart(32, "0"), lo: lo.toString(16).padStart(32, "0") };
  })();

  // EIP-712
  const invoiceKey = privateKeyToAccount(ANVIL_KEY_1);
  const ratingKey = privateKeyToAccount(ANVIL_KEY_2);
  const eip712Cases = [] as unknown[];
  const mk = async (label: string, f: CaseFixture, rating: number, deadline: bigint, tier: number, minTier: number, over?: { a?: bigint; b?: bigint }) => {
    const a = over?.a ?? BigInt(f.context.a);
    const b = over?.b ?? BigInt(f.context.b);
    const inv = {
      a, b, jobId: h0x(f.context.jobId), Cp: h0x(f.public.Cp), Cprice: h0x(f.public.Cprice),
      minTier, identityRegistry: f.context.identityRegistry as Hex,
    };
    const chainId = f.context.chainId;
    const ip = invoiceParts(chainId, inv);
    const invSig = await invoiceKey.signTypedData(invoiceTypedData(chainId, inv));
    const rt = { a, b, jobId: inv.jobId, invoiceDigest: ip.digest, nullifier: h0x(f.public.nullifier), tier, rating, deadline };
    const rp = paidRatingParts(chainId, C3_PLACEHOLDER, rt);
    const ratSig = await ratingKey.signTypedData(paidRatingTypedData(chainId, C3_PLACEHOLDER, rt));
    eip712Cases.push({
      label, chainId,
      invoice: { message: { ...inv, a: a.toString(), b: b.toString() }, domainSeparator: ip.domainSeparator, structHash: ip.structHash, digest: ip.digest, digestViaViem: invoiceDigest(chainId, inv), signer: invoiceKey.address, signature: invSig },
      rating: { verifyingContract: C3_PLACEHOLDER, message: { ...rt, a: a.toString(), b: b.toString(), deadline: deadline.toString() }, domainSeparator: rp.domainSeparator, structHash: rp.structHash, digest: rp.digest, signer: ratingKey.address, signature: ratSig },
    });
  };
  await mk("typical", fixtures[3]!, 87, 1_800_000_000n, 2, 1);
  await mk("boundary-max", fixtures[4]!, 100, 2n ** 64n - 1n, 4, 4, { a: U256_MAX, b: U256_MAX - 1n });
  await mk("boundary-min", fixtures[5]!, 0, 0n, 0, 0, { a: 0n, b: 1n });

  return {
    note: "Cross-language vectors for SDK encodings, public-input packing and EIP-712 digests. Test keys are the public anvil keys 1 (invoice) and 2 (rating). `typeStrings` and typehashes are for Solidity cross-checks.",
    tiers: { minUnits: MIN_UNITS.map(String), faceValues: ["0.01", "1", "10", "100", "1000"] },
    assets: ASSETS,
    refTag: REF_TAG,
    reference: refs,
    payee, price, nullifier: nullifiers, entry: entries, node: nodes,
    limbs: limbExample,
    publicInputs,
    eip712: {
      typeStrings: { Invoice: INVOICE_TYPE_STRING, PaidRating: PAID_RATING_TYPE_STRING },
      typehashes: { Invoice: INVOICE_TYPEHASH, PaidRating: PAID_RATING_TYPEHASH },
      domains: {
        invoice: "EIP712Domain(string name,string version,uint256 chainId) with name \"Quietmark Invoice\", version \"1\"",
        rating: "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract) with name \"Quietmark\", version \"1\"",
      },
      invoiceDigestDefinition: "PaidRating.invoiceDigest is the full EIP-712 digest of the Invoice (keccak256(0x1901 || domainSeparator || structHash))",
      invoiceKey: { address: invoiceKey.address, privateKey: ANVIL_KEY_1 },
      ratingKey: { address: ratingKey.address, privateKey: ANVIL_KEY_2 },
      cases: eip712Cases,
    },
    mainLog: { origin: log.origin, size: log.size, root: toHex(log.root()), witnessKey: toHex(log.witnessKey.publicKey) },
  };
}

import { encodeAbiParameters } from "viem";
function requireViem() {
  return { encodeAbiParameters };
}
void concat; void utf8; void sha256; void toBytes; void viemHex;
