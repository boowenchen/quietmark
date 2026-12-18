// Differential test: the circuit (witness generation with noir_js) against the executable
// reference of SPEC §6, `strictCheck` in packages/sdk, on mutated receipts. Every mutation is
// applied to a valid receipt, then the opening's evidenceHash, the entry and the commitments
// are recomputed from the mutated text, so that the case exercises the grammar rather than
// failing on the first hash. The two must agree on every case.
//
// QM_FUZZ   number of random cases (default 200); QM_SEED  seed label (default "qm-diff")
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
// strictCheck is TypeScript; Node 24 runs it with built-in type stripping.
import { strictCheck } from '../../sdk/src/strict.ts';
import { execute } from '../src/execute.mjs';
import { circuitInputs } from '../src/witness.mjs';
import {
  ASSETS, OPENING_PREFIX, encodeOpening, nullifierOf, payeeCommitment, priceCommitment, sha256, toHex, utf8,
} from '../src/encode.mjs';

const ROOT = resolve(fileURLToPath(import.meta.url), '../../../..');
const TARGET_CIRCUIT = join(ROOT, 'circuits/receipt/target/quietmark_receipt.json');
const COMMITTED_CIRCUIT = join(ROOT, 'packages/prover/circuit/quietmark_receipt.json');
const circuit = JSON.parse(readFileSync(process.env.QM_CIRCUIT ?? (existsSync(TARGET_CIRCUIT) ? TARGET_CIRCUIT : COMMITTED_CIRCUIT), 'utf8'));
const N = Number(process.env.QM_FUZZ ?? 200);
const SEED = process.env.QM_SEED ?? 'qm-diff';

const BASES = ['accept-max-length', 'accept-near-usdc-t1-boundary', 'accept-base-usdc-three-hashes', 'accept-minimal-lengths']
  .map((n) => JSON.parse(readFileSync(join(ROOT, 'circuits/receipt/synthetic', `${n}.json`), 'utf8')));

let counter = 0;
const rnd = () => {
  const b = sha256(utf8(`${SEED}/${counter++}`));
  return (b[0] * 2 ** 24 + b[1] * 2 ** 16 + b[2] * 2 ** 8 + b[3]) / 2 ** 32;
};
const pick = (arr) => arr[Math.floor(rnd() * arr.length)];
const CHARS = ['"', '\\', ' ', ',', ':', '{', '}', '0', '1', '9', 'a', 'Z', '=', '+', '/', '~', 'é', '\u0001', 't', 'u', 'e'];

function mutateString(s) {
  const i = Math.floor(rnd() * s.length);
  switch (Math.floor(rnd() * 3)) {
    case 0: return s.slice(0, i) + pick(CHARS) + s.slice(i + 1); // replace
    case 1: return s.slice(0, i) + s.slice(i + 1); // delete
    default: return s.slice(0, i) + pick(CHARS) + s.slice(i); // insert
  }
}

function mutateTerms(terms) {
  const pairs = terms.slice(1, -1).split(/,(?=")/);
  switch (Math.floor(rnd() * 6)) {
    case 0: { // duplicate a pair
      const k = Math.floor(rnd() * pairs.length);
      pairs.splice(k, 0, pairs[k]);
      return `{${pairs.join(',')}}`;
    }
    case 1: { // swap two pairs
      const a = Math.floor(rnd() * pairs.length);
      const b = Math.floor(rnd() * pairs.length);
      [pairs[a], pairs[b]] = [pairs[b], pairs[a]];
      return `{${pairs.join(',')}}`;
    }
    case 2: { // drop a pair
      pairs.splice(Math.floor(rnd() * pairs.length), 1);
      return `{${pairs.join(',')}}`;
    }
    case 3: { // change the amount
      return terms.replace(/"amount":"(\d+)"/, (m, d) => `"amount":"${pick([`0${d}`, d.slice(1) || '1', `${d}0`, `${d.slice(0, -1)}`, '1'.repeat(39), d.replace(/^./, '9')])}"`);
    }
    case 4: { // change the asset
      return terms.replace(/"asset":"([^"]*)"/, () => `"asset":"${pick([...ASSETS.map((a) => a.id), 'nep141:wrap.near', `${ASSETS[0].id} `])}"`);
    }
    default: return mutateString(terms);
  }
}

function mutateOpeningFields(fields) {
  const f = { ...fields };
  const key = pick(['createdAt', 'resourceId']);
  f[key] = rnd() < 0.3 ? f[key] + 'x'.repeat(Math.floor(rnd() * 70)) : mutateString(f[key]);
  return f;
}

// Rebuild the receipt and its public part around mutated text.
function rebuild(base, terms, openingFields, saltOverride) {
  let parsed = {};
  try { parsed = JSON.parse(terms); } catch { /* keep the base values */ }
  const recipient = typeof parsed.recipient === 'string' ? parsed.recipient : base.private.recipient;
  const asset = typeof parsed.asset === 'string' ? parsed.asset : base.private.asset;
  const amount = typeof parsed.amount === 'string' ? parsed.amount : base.private.amount;
  const fields = { action: 'execute.receipt', ...openingFields, evidenceHash: toHex(sha256(utf8(terms))) };
  let opening = encodeOpening(fields, sha256(utf8(`salt/${counter++}`)));
  if (saltOverride) opening = saltOverride(opening);
  let resourceId = fields.resourceId;
  try { resourceId = JSON.parse(opening.slice(OPENING_PREFIX.length)).resourceId ?? resourceId; } catch { /* keep */ }
  const pub = {
    ...base.public,
    entry: toHex(sha256(utf8(opening))),
    Cp: toHex(payeeCommitment(recipient, base.private.salt)),
    Cprice: toHex(priceCommitment(asset, amount, base.private.priceSalt)),
    nullifier: toHex(nullifierOf(resourceId)),
  };
  return {
    receipt: { ...base.receipt, opening, terms },
    private: { ...base.private, recipient, asset, amount },
    context: base.context,
    public: pub,
  };
}

async function circuitVerdict(bundle) {
  try {
    await execute(circuit, circuitInputs(bundle));
    return { ok: true };
  } catch (e) {
    return { ok: false, why: String(e.message ?? e) };
  }
}

const strictVerdict = (b) => strictCheck({ opening: b.receipt.opening, terms: b.receipt.terms, private: b.private, public: b.public });

test(`circuit agrees with strictCheck on ${N} mutated receipts (seed ${SEED})`, async (t) => {
  const tally = { bothAccept: 0, bothReject: 0, overSpecBound: 0, disagree: 0 };
  const disagreements = [];
  for (let i = 0; i < N; i++) {
    const base = pick(BASES);
    const baseFields = JSON.parse(base.receipt.opening.slice(OPENING_PREFIX.length));
    delete baseFields.salt;
    delete baseFields.evidenceHash;
    delete baseFields.action;
    let terms = base.receipt.terms;
    let fields = baseFields;
    let saltOverride;
    const where = rnd();
    if (where < 0.65) terms = mutateTerms(terms);
    else if (where < 0.9) fields = mutateOpeningFields(fields);
    else saltOverride = (op) => op.replace(/"salt":"(.{42})(.)="/, (m, h) => `"salt":"${h}${pick(['A', 'B', 'C', 'D', 'E', 'w', 'x', '8', '9', '/', '+'])}="`);
    const bundle = rebuild(base, terms, fields, saltOverride);
    let c;
    try {
      c = await circuitVerdict(bundle);
    } catch (e) {
      c = { ok: false, why: `no witness: ${e.message}` };
    }
    let s;
    try { s = strictVerdict(bundle); } catch (e) { s = { ok: false, rule: 'throw', why: e.message }; }
    // SPEC §6 bounds the private inputs (terms <= 768 B, opening <= 384 B); both the circuit and
    // strictCheck must reject over-bound inputs.
    const overBound = utf8(bundle.receipt.terms).length > 768 || utf8(bundle.receipt.opening).length > 384;
    if (overBound && !c.ok && !s.ok) tally.overSpecBound++;
    else if (c.ok && s.ok) tally.bothAccept++;
    else if (!c.ok && !s.ok) tally.bothReject++;
    else {
      tally.disagree++;
      disagreements.push({ i, circuit: c, strict: s, terms: bundle.receipt.terms, opening: bundle.receipt.opening });
    }
  }
  t.diagnostic(JSON.stringify(tally));
  for (const d of disagreements.slice(0, 5)) t.diagnostic(JSON.stringify(d));
  assert.equal(tally.disagree, 0);
  assert.ok(tally.bothAccept > 0 && tally.bothReject > 0, 'fuzz must produce both verdicts');
});
