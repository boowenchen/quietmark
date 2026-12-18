// Accept/reject tests of the compiled receipt circuit against receipt fixtures.
// A reject must fail inside the circuit (witness generation hits a failing constraint),
// and the failing assertion must belong to the rule the fixture breaks.
//
// QM_CIRCUIT   compiled circuit (default circuits/receipt/target/quietmark_receipt.json)
// QM_FIXTURES  extra fixture folders, separated by the OS path delimiter
//              (default: fixtures/receipts if present; circuits/receipt/synthetic always)
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { delimiter, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execute } from '../src/execute.mjs';
import { circuitInputs } from '../src/witness.mjs';
import { OPENING_PREFIX, encodeOpening, sha256, toHex, utf8 } from '../src/encode.mjs';

const ROOT = resolve(fileURLToPath(import.meta.url), '../../../..');
const TARGET_CIRCUIT = join(ROOT, 'circuits/receipt/target/quietmark_receipt.json');
const COMMITTED_CIRCUIT = join(ROOT, 'packages/prover/circuit/quietmark_receipt.json');
const circuitFile = process.env.QM_CIRCUIT ?? (existsSync(TARGET_CIRCUIT) ? TARGET_CIRCUIT : COMMITTED_CIRCUIT);
const circuit = JSON.parse(readFileSync(circuitFile, 'utf8'));

const dirs = [join(ROOT, 'circuits/receipt/synthetic')];
if (process.env.QM_FIXTURES) dirs.push(...process.env.QM_FIXTURES.split(delimiter));
else if (existsSync(join(ROOT, 'fixtures/receipts'))) dirs.push(join(ROOT, 'fixtures/receipts'));

// Assertion-message prefixes that count as "the rule in SPEC §6 step n".
const RULE_MESSAGES = {
  '6.1': ['entry'],
  '6.2': ['opening', 'salt'],
  '6.3': ['evidence'],
  '6.4': ['terms', 'settlement', 'asset'],
  '6.5': ['amount', 'terms'],
  '6.6': ['asset', 'tier'],
  '6.7': ['Cp', 'Cprice'],
  '6.8': ['reference', 'terms'],
  '6.9': ['nullifier'],
};

async function run(fixture) {
  try {
    await execute(circuit, circuitInputs(fixture));
    return { accepted: true };
  } catch (e) {
    const msg = String(e.message ?? e).replace(/^Circuit execution failed: /, '');
    return { accepted: false, msg };
  }
}

for (const dir of dirs) {
  const files = readdirSync(dir).filter((f) => f.endsWith('.json')).sort();
  for (const f of files) {
    const fixture = JSON.parse(readFileSync(join(dir, f), 'utf8'));
    const rule = /SPEC (6\.\d)/.exec(fixture.reason ?? '')?.[1];
    const label = `${dir.split(/[\\/]/).slice(-2).join('/')}/${f}`;
    test(label, async (t) => {
      const r = await run(fixture);
      const sdk = fixture.sdkVerdict ? ` sdk=${fixture.sdkVerdict}` : '';
      if (fixture.expect === 'accept') {
        assert.equal(r.accepted, true, `accept fixture rejected: ${r.msg}`);
        t.diagnostic(`accept${sdk}`);
        return;
      }
      if (fixture.sdkVerdict && !rule && !fixture.expectError) {
        // Envelope rules (origin, version, leaf index): enforced by the SDK, C1 inclusion or C3,
        // not by the circuit, which sees only opening and terms.
        assert.equal(r.accepted, true, `envelope-only reject failed in the circuit: ${r.msg}`);
        t.diagnostic(`envelope rule, outside the circuit (circuit accepts the content)${sdk}`);
        return;
      }
      assert.equal(r.accepted, false, 'reject fixture accepted');
      if (fixture.expectError) {
        assert.ok(r.msg.includes(fixture.expectError), `failed with "${r.msg}", expected "${fixture.expectError}"`);
      } else if (rule) {
        assert.ok(RULE_MESSAGES[rule].some((m) => r.msg.startsWith(m)), `rule ${rule} failed with "${r.msg}"`);
      }
      t.diagnostic(`reject: ${r.msg}${sdk}`);
    });
  }
}

// Hints are prover-chosen: every off-by-one or toggled hint on a valid receipt must fail.
const TAMPER_BASES = ['accept-max-length', 'accept-base-usdc-three-hashes', 'accept-minimal-lengths'];
for (const name of TAMPER_BASES) {
  const fixture = JSON.parse(readFileSync(join(ROOT, 'circuits/receipt/synthetic', `${name}.json`), 'utf8'));
  const honest = circuitInputs(fixture);
  const variants = [];
  for (const k of ['created_len', 'resource_len', 'amount_len', 'asset_index', 'recipient_len']) {
    for (const d of [-1, 1]) if (honest[k] + d >= 0) variants.push([`${k}${d > 0 ? '+1' : '-1'}`, { [k]: honest[k] + d }]);
  }
  for (let i = 0; i < 6; i++) {
    const present = [...honest.hash_present];
    const len = [...honest.hash_len];
    present[i] = !present[i];
    if (!present[i]) len[i] = 0;
    variants.push([`hash_present[${i}] toggled`, { hash_present: present, hash_len: len }]);
    if (honest.hash_present[i]) {
      for (const d of [-1, 1]) {
        const l2 = [...honest.hash_len];
        l2[i] += d;
        variants.push([`hash_len[${i}]${d > 0 ? '+1' : '-1'}`, { hash_len: l2 }]);
      }
    }
  }
  test(`hint tampering on ${name}: ${variants.length} variants all fail`, async (t) => {
    await execute(circuit, honest); // the honest hints work
    for (const [label, change] of variants) {
      let failed = false;
      try {
        await execute(circuit, { ...honest, ...change });
      } catch {
        failed = true;
      }
      assert.ok(failed, `tampered hint accepted: ${label}`);
    }
    t.diagnostic(`${variants.length} tampered hint sets rejected`);
  });
}

// A raw quote inside a value is not JSON the SDK accepts; with hints that cover the quote,
// only the quote count stops it. Same for a value that smuggles a whole extra pair.
function withTerms(fixture, terms) {
  const fields = JSON.parse(fixture.receipt.opening.slice(OPENING_PREFIX.length));
  const salt = Buffer.from(fields.salt, 'base64');
  delete fields.salt;
  fields.evidenceHash = toHex(sha256(utf8(terms)));
  const opening = encodeOpening(fields, salt);
  return {
    ...fixture,
    receipt: { ...fixture.receipt, opening, terms },
    public: { ...fixture.public, entry: toHex(sha256(utf8(opening))) },
  };
}

test('quote inside a value, hints covering it: rejected by the quote count', async () => {
  const base = JSON.parse(readFileSync(join(ROOT, 'circuits/receipt/synthetic/accept-near-usdc-t1-boundary.json'), 'utf8'));
  const value = JSON.parse(base.receipt.terms).intent_hash;
  const forged = `${value.slice(0, 10)}"${value.slice(10)}`;
  const fx = withTerms(base, base.receipt.terms.replace(value, forged));
  const honest = circuitInputs(base); // hints of the unforged receipt: same layout, one byte shorter
  const hashLen = [...honest.hash_len];
  hashLen[1] = utf8(forged).length;
  const { opening, terms, entry_hi, entry_lo } = circuitInputs(fx);
  await assert.rejects(
    execute(circuit, { ...honest, opening, terms, entry_hi, entry_lo, hash_len: hashLen }),
    /terms: quote inside a value/,
  );
});

test('extra pair smuggled inside a settlement-hash value: rejected by the quote count', async () => {
  const base = JSON.parse(readFileSync(join(ROOT, 'circuits/receipt/synthetic/accept-near-usdc-t1-boundary.json'), 'utf8'));
  const value = JSON.parse(base.receipt.terms).intent_hash;
  const forged = `${value}","memo":"x`;
  const fx = withTerms(base, base.receipt.terms.replace(value, forged));
  const inputs = circuitInputs(fx);
  const hashLen = [...inputs.hash_len];
  hashLen[1] = utf8(forged).length;
  await assert.rejects(execute(circuit, { ...inputs, hash_len: hashLen }), /terms: quote inside a value/);
});
