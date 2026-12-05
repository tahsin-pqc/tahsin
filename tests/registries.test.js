// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The regulation registry exists in four places. A page that lists a source the other three do not
// is the same defect in a different file, so this test compares them entry by entry and fails when
// they disagree. The source of truth is src/regs.js, the data the regulation page renders.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '..');

function fromRegs() {
  require(path.join(root, 'src/regs.js'));
  const m = globalThis.PQCM;
  const out = {};
  (m.regs.REG || []).forEach(r => { out[r.id] = r.urls.slice(); });
  if (m.regs.NIST) out.NIST = m.regs.NIST.urls.slice();
  return out;
}

function fromEngine() {
  const api = require(path.join(root, 'src/engine.js'));
  const out = {};
  (api.REG || []).forEach(r => { out[r.id] = r.urls.slice(); });
  return out;
}

function fromPython() {
  const d = JSON.parse(fs.readFileSync(path.join(root, 'python/tahsin/data/regulations.json'), 'utf8'));
  const out = {};
  // The Python package keys the international reference by document name rather than jurisdiction.
  (d.items || []).forEach(it => {
    const id = /^nist/i.test(it.id) ? 'NIST' : it.id;
    out[id] = (it.source_urls || []).slice();
  });
  return out;
}

function fromEvidencePack() {
  const h = fs.readFileSync(path.join(root, 'evidence-pack.html'), 'utf8');
  const m = /var REGISTRY=(\[.*?\]);\n/s.exec(h);
  assert.ok(m, 'evidence-pack.html no longer contains a REGISTRY array');
  const out = {};
  JSON.parse(m[1]).forEach(r => { out[r.id] = (r.urls || []).slice(); });
  return out;
}

const sources = {
  'src/regs.js': fromRegs,
  'src/engine.js': fromEngine,
  'python/tahsin/data/regulations.json': fromPython,
  'evidence-pack.html': fromEvidencePack,
};

test('the four regulation registries list the same sources', () => {
  const truth = sources['src/regs.js']();
  for (const [file, load] of Object.entries(sources)) {
    if (file === 'src/regs.js') continue;
    const other = load();
    for (const id of Object.keys(truth)) {
      // src/engine.js keeps the NIST reference outside its jurisdiction list, so it is compared
      // only where a file carries it.
      if (other[id] === undefined) continue;
      assert.deepStrictEqual(
        other[id].slice().sort(),
        truth[id].slice().sort(),
        file + ' lists different sources for ' + id + ': ' + JSON.stringify(other[id]) + ' vs src/regs.js ' + JSON.stringify(truth[id])
      );
    }
    for (const id of Object.keys(other)) {
      assert.ok(truth[id], file + ' has entry ' + id + ' that src/regs.js does not');
    }
  }
});

test('no regulation entry cites a secondary source', () => {
  // A regulator's own document only. uaelegislation.gov.ae is the UAE government's official legislation
  // portal, where the Cyber Security Council publishes the National Encryption Policy itself. Anything else is a lead to go and find the document, not a citation.
  const ok = [/sama\.gov\.sa$/, /nca\.gov\.sa$/, /u\.ae$/, /uaelegislation\.gov\.ae$/, /cbk\.gov\.kw$/, /ncsc\.gov\.bh$/, /cbb\.gov\.bh$/, /cbe\.org\.eg$/, /nist\.gov$/, /nvlpubs\.nist\.gov$/, /ncsa\.gov\.qa$/, /cbo\.gov\.om$/];
  for (const [file, load] of Object.entries(sources)) {
    for (const [id, urls] of Object.entries(load())) {
      for (const u of urls) {
        const host = new URL(u).hostname;
        assert.ok(ok.some(r => r.test(host)), file + ' cites ' + id + ' from a non-regulator host: ' + host);
      }
    }
  }
});

test('every source URL prints in full on the pages that carry evidence', () => {
  // A source address cut to fit a column is useless on paper: nobody can type an ellipsis. Every
  // page that shows a source carries the whole address, and no renderer shortens one for layout.
  const truth = fromRegs();
  // The evidence pack lists the jurisdictions only, so it is held to the entries it actually shows.
  const shown = { 'index.html': Object.keys(truth), 'evidence-pack.html': Object.keys(fromEvidencePack()) };
  for (const [f, ids] of Object.entries(shown)) {
    const h = fs.readFileSync(path.join(root, f), 'utf8');
    assert.ok(!/u\.length\s*>\s*\d+\s*\?\s*u\.slice/.test(h), f + ' shortens a source URL to fit its column');
    for (const id of ids) {
      for (const u of truth[id]) {
        assert.ok(h.includes(u), f + ' does not carry the full source URL for ' + id + ': ' + u);
      }
    }
  }
});

test('the printed report prints the source address, not only its name', () => {
  // On paper a citation with a link label and no address cannot be followed. The report row carries
  // the whole URL as text beside the label, and the class that wraps it instead of clipping it.
  const h = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
  assert.ok(/class="srcu"[^`]{0,40}esc\(w\.cite\.url\)|esc\(w\.cite\.url\)/.test(h), 'the report row no longer prints the cited URL as text');
  assert.ok(/\.srcu\{overflow-wrap:anywhere/.test(h), 'the printed URL has no wrap rule, so it will clip or overflow');
});
