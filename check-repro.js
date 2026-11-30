// CI check: after running build.js and gen-pages.js, every generated page must equal the committed one
// (ignoring a trailing newline, which the GitHub web editor adds).
const fs = require('fs'), cp = require('child_process');
const pages = ['index', 'quantum', 'docs', 'api', 'privacy', 'terms', 'copyright', '404'].map(x => x + '.html');
let bad = 0;
for (const f of pages) {
  const committed = cp.execFileSync('git', ['show', 'HEAD:' + f], { encoding: 'utf8', maxBuffer: 1 << 26 });
  if (committed.trimEnd() !== fs.readFileSync(f, 'utf8').trimEnd()) { console.error('NOT reproducible from generators: ' + f); bad++; }
}
if (bad) process.exit(1);
console.log('all ' + pages.length + ' pages reproducible');
