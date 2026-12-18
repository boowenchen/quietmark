// EIP-712 digests of SPEC section 7.

import {
  concat as concatHex,
  hashDomain,
  hashStruct,
  hashTypedData,
  keccak256,
  toBytes,
  type Hex,
} from "viem";

export const INVOICE_TYPE_STRING =
  "Invoice(uint256 a,uint256 b,bytes32 jobId,bytes32 Cp,bytes32 Cprice,uint8 minTier,address identityRegistry)";
export const PAID_RATING_TYPE_STRING =
  "PaidRating(uint256 a,uint256 b,bytes32 jobId,bytes32 invoiceDigest,bytes32 nullifier,uint8 tier,uint8 rating,uint64 deadline)";

export const INVOICE_TYPEHASH: Hex = keccak256(toBytes(INVOICE_TYPE_STRING));
export const PAID_RATING_TYPEHASH: Hex = keccak256(toBytes(PAID_RATING_TYPE_STRING));

const invoiceTypes = {
  Invoice: [
    { name: "a", type: "uint256" },
    { name: "b", type: "uint256" },
    { name: "jobId", type: "bytes32" },
    { name: "Cp", type: "bytes32" },
    { name: "Cprice", type: "bytes32" },
    { name: "minTier", type: "uint8" },
    { name: "identityRegistry", type: "address" },
  ],
} as const;

const ratingTypes = {
  PaidRating: [
    { name: "a", type: "uint256" },
    { name: "b", type: "uint256" },
    { name: "jobId", type: "bytes32" },
    { name: "invoiceDigest", type: "bytes32" },
    { name: "nullifier", type: "bytes32" },
    { name: "tier", type: "uint8" },
    { name: "rating", type: "uint8" },
    { name: "deadline", type: "uint64" },
  ],
} as const;

export interface InvoiceMessage {
  a: bigint;
  b: bigint;
  jobId: Hex;
  Cp: Hex;
  Cprice: Hex;
  minTier: number;
  identityRegistry: Hex;
}

export interface PaidRatingMessage {
  a: bigint;
  b: bigint;
  jobId: Hex;
  invoiceDigest: Hex;
  nullifier: Hex;
  tier: number;
  rating: number;
  deadline: bigint;
}

/** Domain `{name:"Quietmark Invoice", version:"1", chainId}`: no verifyingContract, portable across C3 deployments. */
export function invoiceDomain(chainId: bigint | number) {
  return { name: "Quietmark Invoice", version: "1", chainId: BigInt(chainId) } as const;
}

/** Domain `{name:"Quietmark", version:"1", chainId, verifyingContract: C3}`. */
export function ratingDomain(chainId: bigint | number, verifyingContract: Hex) {
  return { name: "Quietmark", version: "1", chainId: BigInt(chainId), verifyingContract } as const;
}

export function invoiceTypedData(chainId: bigint | number, message: InvoiceMessage) {
  return {
    domain: invoiceDomain(chainId),
    types: invoiceTypes,
    primaryType: "Invoice" as const,
    message,
  };
}

export function paidRatingTypedData(
  chainId: bigint | number,
  verifyingContract: Hex,
  message: PaidRatingMessage,
) {
  return {
    domain: ratingDomain(chainId, verifyingContract),
    types: ratingTypes,
    primaryType: "PaidRating" as const,
    message,
  };
}

/** Final EIP-712 digest (`0x1901 || domainSeparator || structHash`, keccak) of an invoice. */
export function invoiceDigest(chainId: bigint | number, message: InvoiceMessage): Hex {
  return hashTypedData(invoiceTypedData(chainId, message));
}

export function paidRatingDigest(
  chainId: bigint | number,
  verifyingContract: Hex,
  message: PaidRatingMessage,
): Hex {
  return hashTypedData(paidRatingTypedData(chainId, verifyingContract, message));
}

export function invoiceParts(chainId: bigint | number, message: InvoiceMessage) {
  const td = invoiceTypedData(chainId, message);
  const domainSeparator = hashDomain({ domain: td.domain, types: { EIP712Domain: [
    { name: "name", type: "string" },
    { name: "version", type: "string" },
    { name: "chainId", type: "uint256" },
  ] } });
  const structHash = hashStruct({ data: message, primaryType: "Invoice", types: invoiceTypes });
  const digest = keccak256(concatHex(["0x1901", domainSeparator, structHash]));
  return { domainSeparator, structHash, digest };
}

export function paidRatingParts(
  chainId: bigint | number,
  verifyingContract: Hex,
  message: PaidRatingMessage,
) {
  const td = paidRatingTypedData(chainId, verifyingContract, message);
  const domainSeparator = hashDomain({ domain: td.domain, types: { EIP712Domain: [
    { name: "name", type: "string" },
    { name: "version", type: "string" },
    { name: "chainId", type: "uint256" },
    { name: "verifyingContract", type: "address" },
  ] } });
  const structHash = hashStruct({ data: message, primaryType: "PaidRating", types: ratingTypes });
  const digest = keccak256(concatHex(["0x1901", domainSeparator, structHash]));
  return { domainSeparator, structHash, digest };
}
