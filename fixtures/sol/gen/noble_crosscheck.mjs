// Compare the verdicts the Solidity tests assert (fixtures/sol/ed25519/*.json "expect") with the verifier the
// official SDK 0.9.8 uses: @noble/curves ed25519.verify(sig, msg, pk, { zip215: false }).
// Usage (from the repository root): node fixtures/sol/gen/noble_crosscheck.mjs <path to @noble/curves/ed25519.js>
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const { ed25519 } = await import(pathToFileURL(path.resolve(process.argv[2])).href);
const root = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1")), "..");
const read = (f) => JSON.parse(fs.readFileSync(path.join(root, "ed25519", f), "utf8"));
const b = (h) => Buffer.from(h.replace(/^0x/, ""), "hex");
const noble = (pk, msg, sig) => {
  try { return ed25519.verify(b(sig), b(msg), b(pk), { zip215: false }); } catch { return false; }
};

let total = 0, agree = 0;
const diffs = [];
const w = read("wycheproof.json");
for (let i = 0; i < w.tcId.length; i++) {
  total++;
  const n = noble(w.pk[i], w.msg[i], w.sig[i]);
  if (n === (w.expect[i] === 1)) agree++;
  else diffs.push(`wycheproof tcId ${w.tcId[i]} (${w.result[i]}, ${w.flags[i]}): noble ${n}, ours ${w.expect[i] === 1}`);
}
const d = read("differential.json");
for (let i = 0; i < d.kind.length; i++) {
  total++;
  const n = noble(d.pk[i], d.msg[i], d.sig[i]);
  if (n === (d.expect[i] === 1)) agree++;
  else diffs.push(`differential ${i} (${d.kind[i]}): noble ${n}, ours ${d.expect[i] === 1}`);
}
const r = read("rfc8032.json");
for (let i = 0; i < r.pk.length; i++) { total++; if (noble(r.pk[i], r.msg[i], r.sig[i])) agree++; else diffs.push(`rfc8032 ${r.name[i]}: noble false`); }
const l = read("live.json");
total++; if (noble(l.pk, l.msg, l.sig)) agree++; else diffs.push("live: noble false");
console.log(`noble ${JSON.parse(fs.readFileSync(path.join(path.dirname(path.resolve(process.argv[2])), "package.json"), "utf8")).version} zip215:false vs our verdicts: ${agree}/${total} agree`);
for (const x of diffs) console.log("  " + x);
