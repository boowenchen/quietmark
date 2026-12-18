#!/usr/bin/env node
// Writes target/witness.gz for a package and a receipt fixture (noir_js; any OS).
// Usage: node circuits/receipt/tools/witness.mjs <package-dir> <fixture.json>
import { readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { execute } from '../../../packages/prover/src/execute.mjs';
import { circuitInputs } from '../../../packages/prover/src/witness.mjs';

const dir = resolve(process.argv[2]);
const name = /name\s*=\s*"([^"]+)"/.exec(readFileSync(join(dir, 'Nargo.toml'), 'utf8'))[1];
const circuit = JSON.parse(readFileSync(join(dir, 'target', `${name}.json`), 'utf8'));
const fixture = JSON.parse(readFileSync(process.argv[3], 'utf8'));
const t0 = Date.now();
const witness = await execute(circuit, circuitInputs(fixture));
writeFileSync(join(dir, 'target', 'witness.gz'), witness);
console.log(`witness ${witness.length} B in ${Date.now() - t0} ms, peak rss ${(process.resourceUsage().maxRSS / 1024) | 0} MB`);
