// Circuit inputs (private hints + public inputs) from a receipt fixture.
// The hints only say where things are; the circuit checks every byte, so wrong
// or adversarial hints make proving fail rather than prove something false.
import {
  ASSETS, HASH_KEYS, OPENING_MAX, OPENING_PREFIX, TERMS_MAX, fromHex, hiLo, utf8,
} from './encode.mjs';

const OPENING_HEAD = `${OPENING_PREFIX}{"action":"execute.receipt","createdAt":"`;

function padTo(bytes, n, what) {
  if (bytes.length > n) throw new Error(`${what} is ${bytes.length} bytes; the circuit takes at most ${n}`);
  const out = new Array(n).fill(0);
  bytes.forEach((b, i) => { out[i] = b; });
  return out;
}

export function openingHints(opening) {
  const head = OPENING_HEAD.length;
  const evid = opening.indexOf('","evidenceHash":"', head);
  const rid = opening.indexOf('","resourceId":"', head);
  const saltAt = rid < 0 ? -1 : opening.indexOf('","salt":"', rid + 16);
  return {
    created_len: evid < 0 ? 0 : evid - head,
    resource_len: rid < 0 || saltAt < 0 ? 0 : saltAt - (rid + 16),
  };
}

// Lenient scan of `{"k":v,...}` (skips JSON whitespace); only used to place hints, so that a
// malformed receipt still reaches the circuit and fails there.
export function scanTerms(terms) {
  const items = [];
  const ws = () => { while (/\s/.test(terms[i] ?? '')) i += 1; };
  let i = 1;
  ws();
  while (i < terms.length && terms[i] === '"') {
    const kEnd = terms.indexOf('"', i + 1);
    if (kEnd < 0) break;
    const key = terms.slice(i + 1, kEnd);
    i = kEnd + 1;
    ws();
    if (terms[i] !== ':') break;
    i += 1;
    ws();
    if (terms[i] === '"') {
      const vEnd = terms.indexOf('"', i + 1);
      if (vEnd < 0) break;
      items.push({ key, value: terms.slice(i + 1, vEnd) });
      i = vEnd + 1;
    } else {
      let j = i;
      while (j < terms.length && terms[j] !== ',' && terms[j] !== '}') j += 1;
      items.push({ key, value: terms.slice(i, j).trim() });
      i = j;
    }
    ws();
    if (terms[i] !== ',') break;
    i += 1;
    ws();
  }
  return items;
}

export function termsHints(terms) {
  const items = scanTerms(terms);
  const first = (k) => items.find((it) => it.key === k);
  const asset = first('asset')?.value;
  const idx = ASSETS.findIndex((a) => a.id === asset);
  return {
    amount_len: first('amount')?.value.length ?? 0,
    asset_index: idx < 0 ? 0 : idx,
    recipient_len: first('recipient')?.value.length ?? 0,
    hash_present: HASH_KEYS.map((k) => first(k) !== undefined),
    hash_len: HASH_KEYS.map((k) => first(k)?.value.length ?? 0),
  };
}

export function circuitInputs(fixture, overrides = {}) {
  const { receipt, private: priv, public: pub } = fixture;
  const openingBytes = utf8(receipt.opening);
  const termsBytes = utf8(receipt.terms);
  const field = (k) => hiLo(fromHex(pub[k]));
  const [entry_hi, entry_lo] = field('entry');
  const [r_hi, r_lo] = field('R');
  const [cp_hi, cp_lo] = field('Cp');
  const [cprice_hi, cprice_lo] = field('Cprice');
  const [nullifier_hi, nullifier_lo] = field('nullifier');
  const inputs = {
    opening: padTo(openingBytes, OPENING_MAX, 'opening'),
    ...openingHints(bytewise(openingBytes)),
    terms: padTo(termsBytes, TERMS_MAX, 'terms'),
    ...termsHints(bytewise(termsBytes)),
    salt: Array.from(fromHex(priv.salt)),
    price_salt: Array.from(fromHex(priv.priceSalt)),
    entry_hi, entry_lo, r_hi, r_lo, cp_hi, cp_lo, cprice_hi, cprice_lo, nullifier_hi, nullifier_lo,
    min_units: `0x${BigInt(pub.minUnits).toString(16)}`,
  };
  return { ...inputs, ...overrides };
}

// One character per byte, so string indexes and lengths are byte offsets.
const bytewise = (bytes) => Buffer.from(bytes).toString('latin1');

const tomlValue = (v) => {
  if (Array.isArray(v)) return `[${v.map(tomlValue).join(', ')}]`;
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  if (typeof v === 'number') return String(v);
  return JSON.stringify(String(v));
};

export function toProverToml(inputs) {
  return `${Object.entries(inputs).map(([k, v]) => `${k} = ${tomlValue(v)}`).join('\n')}\n`;
}
