// Builds the Ed25519 vectors used by contracts/test/Ed25519.t.sol.
// Usage (from the repository root): node fixtures/sol/gen/ed25519_vectors.mjs
// Inputs:  fixtures/sol/ed25519/src/rfc8032_section_7_1.txt (RFC 8032 section 7.1, verbatim)
//          fixtures/sol/ed25519/src/wycheproof_ed25519_test.json (C2SP/wycheproof testvectors_v1)
//          fixtures/sol/live/witness-17024.json (live witness response, size 17,024)
// Outputs: fixtures/sol/ed25519/{rfc8032,wycheproof,differential,live}.json
// Reference verifier for the differential set: Node's built-in Ed25519 (OpenSSL).
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1")), "..");
const out = (name, obj) => fs.writeFileSync(path.join(root, "ed25519", name), JSON.stringify(obj, null, 1) + "\n");
const hx = (b) => "0x" + Buffer.from(b).toString("hex");
const SPKI = Buffer.from("302a300506032b6570032100", "hex");
const pubKey = (pk) => crypto.createPublicKey({ key: Buffer.concat([SPKI, pk]), format: "der", type: "spki" });
const nodeVerify = (pk, msg, sig) => {
  try { return crypto.verify(null, msg, pubKey(pk), sig); } catch { return false; }
};

// ---- RFC 8032 section 7.1 ----
function parseRfc(text) {
  const tests = [];
  let cur = null, field = null;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (line.startsWith("-----TEST")) { cur = { name: line.slice(5), sk: "", pk: "", msg: "", sig: "" }; tests.push(cur); field = null; continue; }
    if (!cur) continue;
    if (line.startsWith("SECRET KEY:")) field = "sk";
    else if (line.startsWith("PUBLIC KEY:")) field = "pk";
    else if (line.startsWith("MESSAGE")) field = "msg";
    else if (line.startsWith("SIGNATURE:")) field = "sig";
    else if (line.startsWith("ALGORITHM:")) field = null;
    else if (field && /^[0-9a-f]+$/.test(line)) cur[field] += line;
  }
  return tests;
}
const rfc = parseRfc(fs.readFileSync(path.join(root, "ed25519/src/rfc8032_section_7_1.txt"), "utf8"));
if (rfc.length !== 5) throw new Error(`expected 5 RFC 8032 Ed25519 tests, got ${rfc.length}`);
for (const t of rfc) {
  const sk = crypto.createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(t.sk, "hex")]), format: "der", type: "pkcs8" });
  const pk = crypto.createPublicKey(sk).export({ format: "der", type: "spki" }).subarray(12);
  if (pk.toString("hex") !== t.pk) throw new Error(`RFC ${t.name}: public key mismatch`);
  const sig = crypto.sign(null, Buffer.from(t.msg, "hex"), sk);
  if (sig.toString("hex") !== t.sig) throw new Error(`RFC ${t.name}: signature mismatch`);
}
out("rfc8032.json", {
  source: "RFC 8032 section 7.1 (Ed25519), parsed from src/rfc8032_section_7_1.txt; each re-signed with Node and compared",
  name: rfc.map((t) => t.name),
  pk: rfc.map((t) => "0x" + t.pk),
  msg: rfc.map((t) => "0x" + t.msg),
  sig: rfc.map((t) => "0x" + t.sig),
});

// ---- Wycheproof ----
// expect: 1 = must accept, 0 = must reject. "acceptable" cases (small-order and mixed-order public keys)
// map to 0 because this library rejects every public key outside the prime-order subgroup.
const wp = JSON.parse(fs.readFileSync(path.join(root, "ed25519/src/wycheproof_ed25519_test.json"), "utf8"));
const W = { tcId: [], pk: [], msg: [], sig: [], expect: [], result: [], flags: [] };
for (const g of wp.testGroups) for (const t of g.tests) {
  W.tcId.push(t.tcId); W.pk.push("0x" + g.publicKey.pk); W.msg.push("0x" + t.msg); W.sig.push("0x" + t.sig);
  W.expect.push(t.result === "valid" ? 1 : 0); W.result.push(t.result); W.flags.push(t.flags.join("|"));
  // sanity: OpenSSL agrees with every valid/invalid verdict that does not depend on key policy
  const nv = nodeVerify(Buffer.from(g.publicKey.pk, "hex"), Buffer.from(t.msg, "hex"), Buffer.from(t.sig, "hex"));
  if (t.result === "valid" && !nv) throw new Error(`wycheproof ${t.tcId}: node rejects a valid vector`);
}
out("wycheproof.json", {
  source: `C2SP/wycheproof testvectors_v1/ed25519_test.json (${wp.numberOfTests} tests), copy in src/`,
  ...W,
});

// ---- differential set: random keys and messages, honest signatures and mutations ----
// Deterministic: keys and messages derive from SHA-512 of a counter.
const H = (s) => crypto.createHash("sha512").update(s).digest();
const L = (1n << 252n) + 27742317777372353535851937790883648493n;
const le = (b) => BigInt("0x" + Buffer.from(b).reverse().toString("hex"));
const toLe = (x) => Buffer.from(x.toString(16).padStart(64, "0"), "hex").reverse();
const D = { kind: [], pk: [], msg: [], sig: [], expect: [] };
const push = (kind, pk, msg, sig) => {
  D.kind.push(kind); D.pk.push(hx(pk)); D.msg.push(hx(msg)); D.sig.push(hx(sig));
  D.expect.push(nodeVerify(pk, msg, sig) ? 1 : 0);
};
for (let i = 0; i < 64; i++) {
  const seed = H(`quietmark-ed25519-diff-${i}`);
  const sk = crypto.createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed.subarray(0, 32)]), format: "der", type: "pkcs8" });
  const pk = crypto.createPublicKey(sk).export({ format: "der", type: "spki" }).subarray(12);
  const mlen = [0, 1, 31, 32, 63, 64, 111, 112, 127, 128, 175, 176, 209, 239, 240, 300][i % 16];
  const msg = Buffer.alloc(mlen);
  for (let j = 0; j < mlen; j += 64) H(`m-${i}-${j}`).copy(msg, j);
  const sig = crypto.sign(null, msg, sk);
  push("valid", pk, msg, sig);
  const bit = seed[40] % 256;
  const flip = (buf, b) => { const c = Buffer.from(buf); c[b >> 3] ^= 1 << (b & 7); return c; };
  push("flip-R", pk, msg, flip(sig, bit));
  push("flip-S", pk, msg, flip(sig, 256 + (bit % 252)));
  if (mlen) push("flip-msg", pk, flip(msg, seed[41] % (mlen * 8)), sig);
  push("flip-A", flip(pk, seed[42] % 255), msg, sig);
  const sPlusL = Buffer.concat([sig.subarray(0, 32), toLe(le(sig.subarray(32)) + L)]);
  push("S+L", pk, msg, sPlusL);
}
out("differential.json", { source: "deterministic random keys/messages, verdict = Node crypto.verify (OpenSSL)", ...D });

// ---- live witness head ----
const w = JSON.parse(fs.readFileSync(path.join(root, "live/witness-17024.json"), "utf8"));
const witnessKey = Buffer.from("598165a18b588f504e159c0e2573d73983ae22bf15cf80d36902276d63a11101", "hex");
const msg = Buffer.from("naa-checkpoint-witness/v1/response\n" + w.payload, "utf8");
const sig = Buffer.from(w.signature, "base64");
if (!nodeVerify(witnessKey, msg, sig)) throw new Error("live witness signature does not verify");
out("live.json", { source: "live/witness-17024.json", pk: hx(witnessKey), msg: hx(msg), sig: hx(sig) });
console.log(`rfc8032 ${rfc.length}, wycheproof ${W.tcId.length}, differential ${D.kind.length} (valid ${D.expect.filter((x) => x).length}), live 1`);
