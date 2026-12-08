// The release carries its provenance as an asset, not only in the attestation API: a provenance check
// reads release assets, and an attestation that never becomes one scores nothing however often the step
// runs (Scorecard Signed-Releases read 0/10 on v1.29.34 for exactly that).
//
// `bundle-path` is an OUTPUT of actions/attest-build-provenance, not an input. Declaring it under
// `with:` looks right, is ignored by the action, and leaves the upload step copying a file nobody
// wrote, which fails the release after the assets are already attested. The first test below is what
// keeps that mistake out.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), path = require('path');
const root = path.join(__dirname, '..');
const read = f => fs.readFileSync(path.join(root, f), 'utf8');

const withBlocks = src => {
  const out = [];
  const lines = src.split('\n');
  for (let i = 0; i < lines.length; i++) {
    if (!/^\s+with:\s*$/.test(lines[i])) continue;
    const indent = lines[i].match(/^\s*/)[0].length;
    const block = [];
    for (let j = i + 1; j < lines.length; j++) {
      const m = lines[j].match(/^(\s*)\S/);
      if (m && m[1].length <= indent) break;
      block.push(lines[j]);
    }
    out.push(block.join('\n'));
  }
  return out;
};

for (const wf of ['.github/workflows/release-supply-chain.yml', '.github/workflows/cli-build.yml']) {
  test(wf + ': the provenance bundle is read from the action output, never passed as an input', () => {
    const src = read(wf);
    assert.match(src, /steps\.attest\.outputs\.bundle-path/, wf + ' does not read the bundle the attest step produced');
    for (const b of withBlocks(src)) {
      assert.ok(!/^\s+bundle-path:/m.test(b), wf + ' passes bundle-path as an input: it is an output of the action, so the file is never written and the upload step fails');
    }
  });
}

test('the release workflow names the bundle for the tag, outside the set it covers', () => {
  const wf = read('.github/workflows/release-supply-chain.yml');
  assert.match(wf, /\$RUNNER_TEMP\/tahsin-\$\{\{ github\.event\.release\.tag_name \|\| inputs\.tag \}\}\.intoto\.jsonl/,
    'the bundle is not written to a per-tag .intoto.jsonl file outside the uploaded set');
  assert.match(wf, /cp "\$RUNNER_TEMP\/tahsin-\$\{TAG\}\.intoto\.jsonl" release-artifacts\//,
    'the bundle is never copied into the set that is uploaded');
  assert.match(wf, /gh release upload "\$TAG" release-artifacts\/\*/, 'the upload no longer covers the bundle');
});

test('the CLI release job carries its own provenance bundle as an asset', () => {
  const wf = read('.github/workflows/cli-build.yml');
  assert.match(wf, /cp "\$\{\{ steps\.attest\.outputs\.bundle-path \}\}" rel\/cli\.intoto\.jsonl/,
    'the CLI assets are attested but no provenance bundle reaches the release');
  assert.match(wf, /files: rel\/\*/, 'the release upload no longer covers rel/, so the bundle is dropped');
});

test('the release job fills a draft before publish, and stops claiming a file it does not copy', () => {
  const sc = read('.github/workflows/release-supply-chain.yml');
  assert.match(sc, /types: \[created\]/, 'the supply-chain job runs after publish, so its assets land on a release the owner already decided');
  assert.ok(!/cp classify\.wasm/.test(sc), 'the supply-chain job still claims to copy classify.wasm, which nothing loads from a release');
  assert.ok(!/\|\| true/.test(sc), 'a copy in the supply-chain job swallows its own failure');
});
