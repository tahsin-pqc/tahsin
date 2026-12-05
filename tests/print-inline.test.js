// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The pages that must load no external script (commitment, disclosure, evidence-pack, readiness-badge)
// carry their own copy of the print helper. Two implementations can drift, and the one that drifts
// silently is the copy: the shared file gets edited and the pages keep printing an older rule. This
// test runs both against the same fake page and fails if they stop producing the same block, the same
// label, or the same decision about which boxes to skip.
const test = require('node:test'), assert = require('node:assert'), fs = require('fs'), path = require('path');
const ROOT = path.join(__dirname, '..');
const PAGES = ['commitment.html', 'disclosure.html', 'evidence-pack.html', 'readiness-badge.html'];
const BEGIN = '/* print-input-inline:begin */', END = '/* print-input-inline:end */';

function blockOf(text, where) {
  const i = text.indexOf(BEGIN), j = text.indexOf(END);
  assert.ok(i > -1 && j > i, where + ': no inline print helper between the markers');
  return text.slice(i, j + END.length);
}

// A page small enough to reason about: one wrapper per box, and the textareas the helper must judge.
function fakePage(boxes) {
  const listeners = {};
  const make = tag => {
    const n = { tagName: tag.toUpperCase(), className: '', attrs: {}, children: [], parentNode: null, textContent: '', innerHTML: '', value: '' };
    n.getAttribute = k => (k in n.attrs ? n.attrs[k] : null);
    n.setAttribute = (k, v) => { n.attrs[k] = String(v); };
    n.removeAttribute = k => { delete n.attrs[k]; };
    n.hasAttribute = k => k in n.attrs;
    return n;
  };
  const nodes = boxes.map(b => {
    const ta = make('textarea');
    ta.value = b.value;
    if (b.readOnly) ta.readOnly = true;
    if (b.disabled) ta.disabled = true;
    if (b.out) ta.attrs['data-print-out'] = '';
    ta.getClientRects = () => (b.hidden ? [] : [1]);
    ta.getAttribute = k => (k in ta.attrs ? ta.attrs[k] : null);
    ta.setAttribute = (k, v) => { ta.attrs[k] = String(v); };
    ta.removeAttribute = k => { delete ta.attrs[k]; };
    ta.hasAttribute = k => k in ta.attrs;
    const wrap = make('div');
    wrap.insertBefore = (child, ref) => {
      const at = ref ? wrap.children.indexOf(ref) : wrap.children.length;
      child.parentNode = wrap;
      wrap.children.splice(at < 0 ? wrap.children.length : at, 0, child);
      return child;
    };
    wrap.appendChild = child => wrap.insertBefore(child, null);
    wrap.removeChild = child => { const i = wrap.children.indexOf(child); if (i > -1) wrap.children.splice(i, 1); child.parentNode = null; return child; };
    ta.parentNode = wrap;
    wrap.children.push(ta);
    return ta;
  });
  const document = { createElement: make, querySelectorAll: sel => (sel === 'textarea' ? nodes : []) };
  const window = {
    addEventListener: (t, fn) => { listeners[t] = fn; },
    matchMedia: () => ({ matches: false, addEventListener() {} })
  };
  return { document, window, nodes, fire: t => listeners[t] && listeners[t]() };
}

function observe(code, boxes) {
  const page = fakePage(boxes);
  new Function('window', 'document', code)(page.window, page.document);
  page.fire('beforeprint');
  const blocks = [], labels = [];
  page.nodes.forEach(ta => {
    const kids = ta.parentNode.children.filter(k => k !== ta);
    const pre = kids.find(k => k.className === 'print-in');
    const note = kids.find(k => k.className === 'print-in-note');
    blocks.push(pre ? pre.textContent : null);
    labels.push(note ? note.innerHTML : null);
  });
  page.fire('afterprint');
  const leftOver = page.nodes.reduce((n, ta) => n + ta.parentNode.children.filter(k => k !== ta).length, 0);
  return { blocks, labels, leftOver };
}

const CASES = [
  [{ value: 'BEGIN-INPUT\nline two\n  indented\n' }, { value: '' }],
  [{ value: 'result box that must not be labelled as input', readOnly: true }, { value: 'plain input' }],
  [{ value: 'inside a closed panel', hidden: true }, { value: 'visible', disabled: true }],
  [{ value: 'output box', out: true }, { value: 'input' }]
];

test('the shared print helper and the four inline copies behave identically', () => {
  const shared = blockOf(fs.readFileSync(path.join(ROOT, 'print-input.js'), 'utf8'), 'print-input.js');
  for (const page of PAGES) {
    const inline = blockOf(fs.readFileSync(path.join(ROOT, page), 'utf8'), page);
    assert.equal(inline, shared, page + ': the inline copy no longer matches print-input.js');
    for (const boxes of CASES) {
      const a = observe(shared, boxes), b = observe(inline, boxes);
      assert.deepEqual(b, a, page + ': the inline copy behaves differently for ' + JSON.stringify(boxes));
    }
  }
});

test('the helper prints input and output whole, each under its own label', () => {
  const shared = blockOf(fs.readFileSync(path.join(ROOT, 'print-input.js'), 'utf8'), 'print-input.js');
  const r = observe(shared, CASES[0]);
  assert.equal(r.blocks[0], 'BEGIN-INPUT\nline two\n  indented\n', 'the block must carry every character the reader pasted');
  assert.ok(/المدخل كما لصقته أنت/.test(r.labels[0]) && /The input as you pasted it/.test(r.labels[0]), 'the label must say the block is the reader\'s input in both languages');
  assert.equal(r.blocks[1], null, 'an empty box prints nothing at all');
  const ro = observe(shared, CASES[1]);
  assert.equal(ro.blocks[0], 'result box that must not be labelled as input', 'an output box prints whole');
  assert.ok(/المخرجات كما أنتجتها الأداة/.test(ro.labels[0]) && /The output as the tool produced it/.test(ro.labels[0]), 'an output box carries the output label, never the input one');
  assert.ok(!/المدخل كما لصقته/.test(ro.labels[0]), 'an output box must never say it is input the reader pasted');
  assert.equal(ro.blocks[1], 'plain input');
  assert.ok(/المدخل كما لصقته/.test(ro.labels[1]), 'an input box keeps the input label');
  assert.equal(ro.leftOver, 0, 'printing must leave the page exactly as it was');
});
