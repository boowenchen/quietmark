// Gas table from a forge broadcast file, cross-checked against the node's receipts.
// Usage (from contracts/): node script/fork-gas-table.mjs broadcast/LiveForkRun.s.sol/97/run-latest.json http://127.0.0.1:8611
import fs from "node:fs";

const [file, rpc] = process.argv.slice(2);
const run = JSON.parse(fs.readFileSync(file, "utf8"));
const call = async (method, params) => {
  const r = await fetch(rpc, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
  return (await r.json()).result;
};
const rows = [];
for (const [i, t] of run.transactions.entries()) {
  const rc = await call("eth_getTransactionReceipt", [t.hash]);
  const used = parseInt(rc.gasUsed, 16);
  if (used !== parseInt(run.receipts[i].gasUsed, 16)) throw new Error(`receipt mismatch for ${t.hash}`);
  const input = Buffer.from(t.transaction.input.slice(2), "hex");
  const zeros = input.filter((b) => b === 0).length;
  const calldata = 4 * zeros + 16 * (input.length - zeros);
  const floor = 21000 + 10 * (zeros + 4 * (input.length - zeros)); // EIP-7623
  const create = t.transactionType === "CREATE" ? 32000 + 2 * Math.ceil(input.length / 32) : 0;
  const exec = used - 21000 - calldata - create;
  rows.push({ n: i + 1, what: t.transactionType === "CREATE" ? `deploy ${t.contractName}` : `${t.contractName}.${t.function.split("(")[0]}`, used, calldata, floorBound: used === floor, exec, status: rc.status, hash: t.hash, block: parseInt(rc.blockNumber, 16) });
}
console.log("| # | transaction | gasUsed (receipt) | calldata gas | execution gas | status | tx hash (local fork) |");
console.log("|---|---|---:|---:|---:|---|---|");
for (const r of rows) console.log(`| ${r.n} | ${r.what} | ${r.used.toLocaleString("en-US")} | ${r.calldata.toLocaleString("en-US")} | ${r.exec.toLocaleString("en-US")}${r.floorBound ? " (floor-priced)" : ""} | ${r.status} | \`${r.hash}\` |`);
