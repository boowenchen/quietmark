// Cross-language check of fixtures/vectors.json: Foundry `cast` (keccak, abi-encode) and Python hashlib (SHA-256).
// Run: node scripts/crosscheck-cast.mjs
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";

const v = JSON.parse(readFileSync(new URL("../fixtures/vectors.json", import.meta.url), "utf8"));
const cast = (...a) => execFileSync("cast", a, { encoding: "utf8" }).trim();
const py = (code, ...args) => execFileSync("python", ["-I", "-c", code, ...args], { encoding: "utf8" }).trim();
const sha256hex = (hex) => py("import sys,hashlib;print(hashlib.sha256(bytes.fromhex(sys.argv[1])).hexdigest())", hex.replace(/^0x/, ""));
const sha256text = (parts) => py("import sys,hashlib;print(hashlib.sha256(b''.join(bytes.fromhex(p) for p in sys.argv[1:])).hexdigest())", ...parts);
const hex = (s) => Buffer.from(s, "utf8").toString("hex");
let ok = 0, bad = 0;
const check = (name, a, b) => { const same = a.toLowerCase().replace(/^0x/, "") === b.toLowerCase().replace(/^0x/, ""); same ? ok++ : bad++; console.log(`${same ? "OK  " : "FAIL"} ${name}`); if (!same) console.log(`  ${a}\n  ${b}`); };

check("REF_TAG = keccak256(quietmark/ref/v1)", cast("keccak", "quietmark/ref/v1"), v.refTag);
for (const [i, r] of v.reference.entries()) {
  const pre = cast("abi-encode", "f(bytes32,uint256,address,uint256,uint256,bytes32)", v.refTag, String(r.chainId), r.identityRegistry, r.a, r.b, `0x${r.jobId}`);
  check(`R[${i}] abi.encode preimage`, pre, r.abiEncoded);
  check(`R[${i}] SHA-256(preimage)`, sha256hex(pre), r.R);
}
for (const [i, p] of v.payee.entries()) check(`Cp[${i}]`, sha256text([hex("quietmark/payee/v1"), "00", hex(p.recipient), "00", p.salt]), p.Cp);
for (const [i, p] of v.price.entries()) check(`Cprice[${i}]`, sha256text([hex("quietmark/price/v1"), "00", hex(p.asset), "00", hex(p.amount), "00", p.priceSalt]), p.Cprice);
for (const [i, p] of v.nullifier.entries()) check(`nullifier[${i}]`, sha256text([hex("quietmark/nullifier/v1"), "00", hex(p.resourceId)]), p.nullifier);
for (const [i, e] of v.entry.entries()) {
  check(`entry[${i}]`, sha256text([hex(e.opening)]), e.entry);
  check(`leaf[${i}]`, sha256text(["00", e.entry]), e.leaf);
}
check("node[0]", sha256text(["01", v.node[0].left, v.node[0].right]), v.node[0].node);
check("Invoice typehash", cast("keccak", v.eip712.typeStrings.Invoice), v.eip712.typehashes.Invoice);
check("PaidRating typehash", cast("keccak", v.eip712.typeStrings.PaidRating), v.eip712.typehashes.PaidRating);
const dh1 = cast("keccak", "EIP712Domain(string name,string version,uint256 chainId)");
const dh2 = cast("keccak", "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
for (const c of v.eip712.cases) {
  const i = c.invoice.message, m = c.rating.message;
  const dsInv = cast("keccak", cast("abi-encode", "f(bytes32,bytes32,bytes32,uint256)", dh1, cast("keccak", "Quietmark Invoice"), cast("keccak", "1"), String(c.chainId)));
  const shInv = cast("keccak", cast("abi-encode", "f(bytes32,uint256,uint256,bytes32,bytes32,bytes32,uint8,address)", v.eip712.typehashes.Invoice, i.a, i.b, i.jobId, i.Cp, i.Cprice, String(i.minTier), i.identityRegistry));
  const dgInv = cast("keccak", `0x1901${dsInv.slice(2)}${shInv.slice(2)}`);
  check(`[${c.label}] invoice domainSeparator`, dsInv, c.invoice.domainSeparator);
  check(`[${c.label}] invoice structHash`, shInv, c.invoice.structHash);
  check(`[${c.label}] invoice digest`, dgInv, c.invoice.digest);
  const dsR = cast("keccak", cast("abi-encode", "f(bytes32,bytes32,bytes32,uint256,address)", dh2, cast("keccak", "Quietmark"), cast("keccak", "1"), String(c.chainId), c.rating.verifyingContract));
  const shR = cast("keccak", cast("abi-encode", "f(bytes32,uint256,uint256,bytes32,bytes32,bytes32,uint8,uint8,uint64)", v.eip712.typehashes.PaidRating, m.a, m.b, m.jobId, m.invoiceDigest, m.nullifier, String(m.tier), String(m.rating), m.deadline));
  const dgR = cast("keccak", `0x1901${dsR.slice(2)}${shR.slice(2)}`);
  check(`[${c.label}] rating domainSeparator`, dsR, c.rating.domainSeparator);
  check(`[${c.label}] rating structHash`, shR, c.rating.structHash);
  check(`[${c.label}] rating digest`, dgR, c.rating.digest);
  check(`[${c.label}] rating.invoiceDigest is the invoice digest`, m.invoiceDigest, c.invoice.digest);
  // signature recovery: cast wallet verify expects EIP-191; recover with ecrecover via cast is unavailable, covered by the viem test.
}
console.log(`\n${ok} matched, ${bad} failed`);
process.exit(bad ? 1 : 0);
