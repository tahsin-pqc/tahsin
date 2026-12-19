// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Build check: the coverage report may never claim more than a document carries.
//
// Two things are checked against the 32 reference documents in tests/fixtures/cbom-coverage:
//   1. every one parses with zero errors and zero warnings, and
//   2. the coverage it produces equals the hand-written expectation in expected.json, and every
//      question the reader calls answered has a construct for it in the file's own bytes.
// The second half is the one that matters: a future change that starts reporting cipher suites, a
// source or a confidence for a document that has none fails here, before it can reach a reader who
// would believe it. Same shape as the price rules in the store build: a rule that is checked, not a
// promise that is documented.
const fs = require('fs'), path = require('path');
const root = path.join(__dirname, '..');
require(path.join(root, 'src/index.js'));
const M = globalThis.PQCM;
const dir = path.join(root, 'tests', 'fixtures', 'cbom-coverage');
const spec = JSON.parse(fs.readFileSync(path.join(dir, 'expected.json'), 'utf8'));
const E = spec.expected;

// A question the reader calls answered must have something in the file that could carry it. These
// markers are deliberately coarse and independent of the reader's own logic: they look for the
// construct in the raw text, so the check cannot be satisfied by a bug in the detector.
const MARK = {
  identity: /"(name|bom-ref)"\s*:/,
  protocol: /"version"\s*:/,
  kex: /(group|kex|kem|key-agree|key-exchange)/i,
  suites: /(cipherSuites|tlsCipherSuites)/,
  certs: /(certificateProperties|"certificate")/,
  keys: /(parameterSetIdentifier|relatedCryptoMaterial|"size"\s*:)/,
  sigs: /(signature|signatureAlgorithmRef)/i,
  source: /(occurrences|filePath|detectionContext|"location"\s*:)/,
  confidence: /"confidence"\s*:/
};

const failures = [];
const endpointOf = f => path.basename(f, '.json');
const expectFor = (file, id) => id === 'kex' ? (E.kex[endpointOf(file)] || E.kex.default) : E[id];

if (!Array.isArray(spec.files) || spec.files.length !== 32) failures.push('expected.json must list all 32 reference files, found ' + (spec.files || []).length);
for (const file of spec.files) {
  const full = path.join(dir, file);
  if (!fs.existsSync(full)) { failures.push(file + ': missing'); continue; }
  const text = fs.readFileSync(full, 'utf8');
  const parsed = M.parsers.parseSource(text, { name: file });
  if (parsed.errors.length) failures.push(file + ': parse errors ' + parsed.errors.join(','));
  if (parsed.warnings.length) failures.push(file + ': parse warnings ' + parsed.warnings.join(','));
  if (parsed.mode !== 'cbom') failures.push(file + ': read as ' + parsed.mode + ', not cbom');
  const cov = M.coverage.merge([M.coverage.inspectSource({ text, items: parsed.items, mode: parsed.mode })]);
  // Completeness: these files carry no construct the reader fails to model. If a reader change starts
  // skipping one, or starts claiming to understand something it does not, this catches it by name.
  if (!cov.fields || !cov.fields.structured) failures.push(file + ': fields were not counted');
  else {
    if (cov.fields.total !== cov.fields.understood) failures.push(file + ': reader understood ' + cov.fields.understood + ' of ' + cov.fields.total + ' fields, expected all of them: ' + cov.fields.unknown.slice(0, 3).map(u => u.path).join(', '));
    if (cov.fields.unknown.length) failures.push(file + ': unknown fields ' + cov.fields.unknown.map(u => u.path).join(', '));
  }
  // Provenance: every answer must cite where it lives in the file.
  for (const q of cov.questions) if (q.state !== 'silent' && !(cov.at && cov.at[q.id])) failures.push(file + ': ' + q.id + ' is answered with no path into the file');
  // Fingerprint: the digest of the file as received must be the file's own SHA-256.
  const digest = M.coverage.sha256hex(text);
  if (digest !== require('crypto').createHash('sha256').update(text, 'utf8').digest('hex')) failures.push(file + ': the reader\'s SHA-256 disagrees with node crypto');
  if (cov.answered !== E.answeredCount) failures.push(file + ': answers ' + cov.answered + ' of ' + cov.total + ', expected ' + E.answeredCount);
  for (const q of cov.questions) {
    const want = expectFor(file, q.id);
    if (q.state !== want) failures.push(file + ': ' + q.id + ' is ' + q.state + ', expected ' + want);
    if (q.state === 'answered' && !MARK[q.id].test(text)) failures.push(file + ': ' + q.id + ' is reported answered, but the file has no construct that could carry it');
  }
  // A document that answers three questions cannot come out of the analysis looking complete.
  const a = M.analyze.analyze({ sources: [{ label: file, text }] });
  if (a.coverage.verdict !== 'partial') failures.push(file + ': verdict is ' + a.coverage.verdict + ' for a document that answers ' + a.coverage.answered + ' of ' + a.coverage.total);
  const panel = M.coverage.panelHTML(a.coverage, 'en');
  for (const id of a.coverage.silent) if (!panel.includes(M.coverage.LABEL(id, 'en'))) failures.push(file + ': the panel does not name the silent question ' + id);
}

if (failures.length) {
  console.error('coverage check failed (' + failures.length + '):');
  failures.slice(0, 40).forEach(f => console.error('  ' + f));
  if (failures.length > 40) console.error('  ... and ' + (failures.length - 40) + ' more');
  process.exit(1);
}
console.log('coverage check passed: ' + spec.files.length + ' reference documents, ' + E.answeredCount + ' of ' + M.coverage.TOTAL + ' questions answered, nothing claimed that the files do not carry');
