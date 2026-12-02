// Integrity helpers shared by the generators.
// The pages are single HTML files with their code inline, so the only local file they load is
// fonts/fonts.css; it is pinned with a subresource integrity hash computed here at build time,
// which keeps the hash correct whenever the font file changes.
const fs = require('fs'), crypto = require('crypto');
const sha256 = buf => crypto.createHash('sha256').update(buf).digest('hex');
const sri384 = buf => 'sha384-' + crypto.createHash('sha384').update(buf).digest('base64');
function cssLink() {
  const css = fs.readFileSync('fonts/fonts.css');
  return '<link rel="stylesheet" href="fonts/fonts.css" integrity="' + sri384(css) + '">';
}
// data/module-hash.json is written by build-esm.js, which must run before the page builders.
function moduleInfo() {
  try { return JSON.parse(fs.readFileSync('data/module-hash.json', 'utf8')); } catch (e) { return null; }
}
module.exports = { sha256, sri384, cssLink, moduleInfo };
