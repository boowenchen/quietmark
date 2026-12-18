// Fetch a current live witness head and the public tiles needed to prove it consistent with size 17,024.
// Usage (from the repository root): node fixtures/sol/gen/live_head.mjs
// Reads:   fixtures/live/log-17024/ (full hash and entry tiles 000..065, already verified)
// Fetches: https://api.agentsonintents.com/tee/witness?nonce=<random>, https://log.agentsonintents.com/checkpoint,
//          and only the hash and entry tiles from index 66 on (C2SP tlog-tiles paths). Public data, no key.
// Writes:  fixtures/sol/live/log-<size>/ (fetched raw files) and fixtures/sol/live/head-<size>.json
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const repo = path.resolve(path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1")), "../../..");
const ORIGIN = "api.agentsonintents.com/log";
const WITNESS_KEY = "598165a18b588f504e159c0e2573d73983ae22bf15cf80d36902276d63a11101";
const BASE = 17024;
let requests = 0;

const sha = (...parts) => crypto.createHash("sha256").update(Buffer.concat(parts)).digest();
const leafHash = (e) => sha(Buffer.from([0]), e);
const nodeHash = (l, r) => sha(Buffer.from([1]), l, r);

async function get(url) {
  requests++;
  if (requests > 40) throw new Error("request budget for this script exceeded");
  const res = await fetch(url, { headers: { "user-agent": "light-client-fixture/1" }, redirect: "error", cache: "no-store" });
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  return Buffer.from(await res.arrayBuffer());
}

function tilePath(level, n, width) {
  // C2SP tlog-tiles: N as 3-digit groups, all but the last prefixed with x
  const s = String(n).padStart(3, "0");
  const groups = [];
  for (let i = s.length; i > 0; i -= 3) groups.unshift(s.slice(Math.max(0, i - 3), i).padStart(3, "0"));
  const p = groups.map((g, i) => (i < groups.length - 1 ? "x" + g : g)).join("/");
  return `tile/${level}/${p}${width < 256 ? `.p/${width}` : ""}`;
}

function readBundle(b) {
  const out = [];
  for (let i = 0; i < b.length; ) {
    const ln = b.readUInt16BE(i);
    out.push(b.subarray(i + 2, i + 2 + ln));
    i += 2 + ln;
  }
  return out;
}

const memo = new Map();
function mth(leaves, lo, hi) {
  const key = `${lo}:${hi}`;
  if (memo.has(key)) return memo.get(key);
  const n = hi - lo;
  let h;
  if (n === 0) h = sha(Buffer.alloc(0));
  else if (n === 1) h = leaves[lo];
  else {
    let k = 1;
    while (k * 2 < n) k *= 2;
    h = nodeHash(mth(leaves, lo, lo + k), mth(leaves, lo + k, hi));
  }
  memo.set(key, h);
  return h;
}
function subproof(leaves, m, lo, hi, b) {
  const n = hi - lo;
  if (m === n) return b ? [] : [mth(leaves, lo, hi)];
  let k = 1;
  while (k * 2 < n) k *= 2;
  return m <= k
    ? [...subproof(leaves, m, lo, lo + k, b), mth(leaves, lo + k, hi)]
    : [...subproof(leaves, m - k, lo + k, hi, false), mth(leaves, lo, lo + k)];
}
function pathOf(leaves, m, lo, hi) {
  const n = hi - lo;
  if (n === 1) return [];
  let k = 1;
  while (k * 2 < n) k *= 2;
  return m < k ? [...pathOf(leaves, m, lo, lo + k), mth(leaves, lo + k, hi)] : [...pathOf(leaves, m - k, lo + k, hi), mth(leaves, lo, lo + k)];
}

// 1. witness head (the SDK's fetchWitnessCheckpoint flow: random nonce, verify, parse)
const nonce = crypto.randomBytes(32).toString("hex");
const fetchedAt = new Date().toISOString();
const env = JSON.parse((await get(`https://api.agentsonintents.com/tee/witness?nonce=${nonce}`)).toString("utf8"));
const message = Buffer.from("naa-checkpoint-witness/v1/response\n" + env.payload, "utf8");
const sig = Buffer.from(env.signature, "base64");
const key = crypto.createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), Buffer.from(WITNESS_KEY, "hex")]), format: "der", type: "spki" });
if (!crypto.verify(null, message, key, sig)) throw new Error("live witness signature invalid");
const payload = JSON.parse(env.payload);
if (payload.nonce !== nonce) throw new Error("witness nonce mismatch");
const [origin, sizeText, rootB64, ...rest] = payload.checkpoint.split("\n");
if (origin !== ORIGIN || rest.length !== 1 || rest[0] !== "") throw new Error("unexpected checkpoint text");
const size = Number(sizeText);
const root = Buffer.from(rootB64, "base64");
if (!(size > BASE)) throw new Error(`live size ${size} is not above ${BASE}; nothing to prove`);
const checkpointText = await get("https://log.agentsonintents.com/checkpoint");

// 2. leaves: local tiles below 66*256, fetched tiles from 66 on
const outDir = path.join(repo, "fixtures/sol/live", `log-${size}`);
fs.mkdirSync(outDir, { recursive: true });
fs.writeFileSync(path.join(outDir, "witness.json"), JSON.stringify({ ...env, requestedNonce: nonce, fetchedAt }) + "\n");
fs.writeFileSync(path.join(outDir, "checkpoint"), checkpointText);
const leaves = [];
const entries = [];
const localDir = path.join(repo, "fixtures/live/log-17024");
const fullLocal = Math.floor(BASE / 256); // 66 full tiles: 000..065
for (let t = 0; t < fullLocal; t++) {
  const name = String(t).padStart(3, "0");
  const h = fs.readFileSync(path.join(localDir, "tile/0", name));
  const e = readBundle(fs.readFileSync(path.join(localDir, "tile/entries", name)));
  for (let i = 0; i < 256; i++) leaves.push(h.subarray(32 * i, 32 * i + 32));
  entries.push(...e);
}
for (let t = fullLocal; t * 256 < size; t++) {
  const width = Math.min(256, size - t * 256);
  const hp = tilePath(0, t, width);
  const ep = tilePath("entries", t, width);
  const h = await get(`https://log.agentsonintents.com/${hp}`);
  const e = await get(`https://log.agentsonintents.com/${ep}`);
  for (const [rel, data] of [[hp, h], [ep, e]]) {
    const file = path.join(outDir, rel.replace(/\.p\/(\d+)$/, ".p.$1"));
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, data);
  }
  const es = readBundle(e);
  if (h.length !== 32 * width || es.length !== width) throw new Error(`tile ${t}: unexpected width`);
  for (let i = 0; i < width; i++) {
    const lh = h.subarray(32 * i, 32 * i + 32);
    if (!leafHash(es[i]).equals(lh)) throw new Error(`leaf ${t * 256 + i}: hash does not match its entry`);
    leaves.push(lh);
  }
  entries.push(...es);
}
if (leaves.length !== size) throw new Error("leaf count mismatch");
const recomputed = mth(leaves, 0, size);
if (!recomputed.equals(root)) throw new Error("recomputed root does not match the witness-signed root");
const root17024 = mth(leaves, 0, BASE);
const expected17024 = Buffer.from("250bec8f33d7e8eded6c754c5f4fb5eadcf585db2c672056f688b2ce3f5e6bc2", "hex");
if (!root17024.equals(expected17024)) throw new Error("prefix 17,024 root mismatch");

// 3. vectors
const hx = (b) => b.toString("hex");
const proof = subproof(leaves, BASE, 0, size, true).map(hx);
const inc = [];
for (const m of [BASE - 1, BASE, size - 1, Math.floor((BASE + size) / 2)]) {
  if (m >= size) continue;
  inc.push({ index: m, entry: hx(entries[m]), leaf: hx(leaves[m]), path: pathOf(leaves, m, 0, size).map(hx) });
}
const head = {
  source: `fixtures/sol/gen/live_head.mjs, fetched ${fetchedAt}; raw files in log-${size}/`,
  origin: ORIGIN, size, root: hx(root), nonce, payload: env.payload, witnessSig: hx(sig), witnessKey: WITNESS_KEY,
  checkpointText: checkpointText.toString("utf8"),
  consistency: { size1: BASE, root1: hx(root17024), size2: size, root2: hx(root), proof },
  inclusion: inc, requests,
};
fs.writeFileSync(path.join(repo, "fixtures/sol/live", `head-${size}.json`), JSON.stringify(head, null, 1) + "\n");
console.log(`live head size ${size}, root ${hx(root)}; consistency proof ${proof.length} hashes; requests ${requests}`);
