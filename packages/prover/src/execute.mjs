// Witness generation with noir_js (ACVM in WebAssembly): works on any OS.
import { Noir } from '@noir-lang/noir_js';

export async function execute(circuit, inputs) {
  const noir = new Noir(circuit);
  const { witness } = await noir.execute(inputs);
  return witness; // gzip-compressed witness stack, as bb expects
}
