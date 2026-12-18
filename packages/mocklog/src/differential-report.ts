import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { renderReport, runDifferential } from "./differential.ts";

const out = resolve(dirname(fileURLToPath(import.meta.url)), "../../../reports/C/differential.md");
const r = await runDifferential();
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, renderReport(r));
console.log(JSON.stringify({ valid: r.valid, tampered: { total: r.tampered.total, rejected: r.tampered.rejected }, failures: r.failures.length }));
process.exit(r.failures.length === 0 ? 0 : 1);
