#!/usr/bin/env node
// Prints the nargo Prover.toml for a receipt fixture: node scripts/prover-toml.mjs <fixture.json>
import { readFileSync } from 'node:fs';
import { circuitInputs, toProverToml } from '../src/witness.mjs';

const file = process.argv[2];
if (!file) {
  console.error('usage: prover-toml.mjs <fixture.json>');
  process.exit(2);
}
process.stdout.write(toProverToml(circuitInputs(JSON.parse(readFileSync(file, 'utf8')))));
