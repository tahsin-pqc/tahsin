// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Writes tahsin.cdx.json: the CycloneDX 1.6 software bill of materials for this tree.
//
// What it lists is what the tree ships, not what a package manager would resolve: this project takes
// no runtime npm dependency, and the third-party code it serves is vendored into the repository. Each
// component therefore carries the files it contributes and the SHA-256 of every one of them, computed
// from the files on disk when this runs, so the bill of materials cannot describe bytes the tree does
// not hold. Where the tree does not record a version (sql.js), the component has no version: a version
// typed from memory is exactly the kind of claim this file exists to avoid.
//
// Run: node scripts/make-sbom.mjs        (writes tahsin.cdx.json; SBOM_OUT names another path, which
//                                        the test uses to check the committed file against this script)
// The output is deterministic for a given tree: the serial number is derived from the components and
// their hashes, and the timestamp is a pinned value in this repository, never the wall clock and never
// a reading of git history, so any copy of this tree writes the same bytes whether or not it has .git.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = f => fs.readFileSync(path.join(ROOT, f));
const sha256 = f => crypto.createHash('sha256').update(read(f)).digest('hex');
const bytes = f => read(f).length;
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));

// Every component names the files it contributes. A component's files are listed in its properties so
// a reader can check each hash against the file of that path, one by one.
const filesUnder = dir => fs.readdirSync(path.join(ROOT, dir)).filter(f => fs.statSync(path.join(ROOT, dir, f)).isFile()).sort().map(f => dir + '/' + f);

const NOBLE = JSON.parse(fs.readFileSync(path.join(ROOT, 'vendor/noble/MANIFEST.json'), 'utf8'));
const noblePackage = name => {
  // The vendored tree keeps each package's own LICENSE beside its code, so the licence ships with the
  // code it covers and is listed with it.
  const dir = 'vendor/noble/' + name.replace(/^@[^/]+\//, '');
  const files = NOBLE.files.filter(f => f.upstream.indexOf('npm/' + name + '@') !== -1)
    .map(f => ({ path: 'vendor/noble/' + f.path, upstream: f.upstream }));
  if (fs.existsSync(path.join(ROOT, dir + '/LICENSE'))) files.push({ path: dir + '/LICENSE' });
  return {
    type: 'library',
    name,
    version: NOBLE.packages[name],
    purl: 'pkg:npm/' + name + '@' + NOBLE.packages[name],
    licenses: [{ license: { id: 'MIT' } }],
    files,
  };
};

// The version of a minified bundle is read out of the bundle itself, and the build stops if it is not
// there: a version this script cannot find is a version it will not write.
const echartsVersion = () => {
  const m = /version:"([0-9]+\.[0-9]+\.[0-9]+)"/.exec(read('vendor/echarts/echarts.min.js').toString('utf8'));
  if (!m) throw new Error('echarts.min.js does not state its version; refusing to guess one');
  return m[1];
};

const FONTS = [
  ['IBM Plex Sans Arabic', 'ibm-plex-sans-arabic-'],
  ['Inter', 'inter-'],
  ['Noto Naskh Arabic', 'noto-naskh-arabic-'],
  ['Source Serif 4', 'source-serif-4-'],
];

const components = [
  noblePackage('@noble/post-quantum'),
  noblePackage('@noble/hashes'),
  noblePackage('@noble/curves'),
  {
    type: 'library',
    name: 'echarts',
    group: 'org.apache',
    version: echartsVersion(),
    purl: 'pkg:npm/echarts@' + echartsVersion(),
    licenses: [{ license: { id: 'Apache-2.0' } }],
    files: [{ path: 'vendor/echarts/echarts.min.js', upstream: 'https://www.npmjs.com/package/echarts' }],
  },
  {
    // sql.js: the tree records no version for it, so this component states none.
    type: 'library',
    name: 'sql.js',
    licenses: [{ license: { id: 'MIT' } }],
    files: filesUnder('vendor/sqljs').map(p => ({ path: p, upstream: 'https://github.com/sql-js/sql.js' })),
  },
  ...FONTS.map(([family, prefix]) => ({
    type: 'file',
    name: family,
    licenses: [{ license: { id: 'OFL-1.1' } }],
    files: fs.readdirSync(path.join(ROOT, 'fonts')).filter(f => f.indexOf(prefix) === 0).sort().map(f => ({ path: 'fonts/' + f, upstream: 'https://fonts.google.com' })),
  })),
];

const component = c => {
  const out = { type: c.type, name: c.name };
  if (c.group) out.group = c.group;
  if (c.version) out.version = c.version;
  if (c.purl) out.purl = c.purl;
  out.scope = 'required';
  out.licenses = c.licenses;
  out.hashes = c.files.map(f => ({ alg: 'SHA-256', content: sha256(f.path) }));
  out.properties = c.files.map(f => ({ name: 'tahsin:path', value: f.path }))
    .concat(c.files.filter(f => f.upstream).map(f => ({ name: 'tahsin:upstream', value: f.upstream + ' ' + f.path })))
    .concat([{ name: 'tahsin:bytes', value: String(c.files.reduce((n, f) => n + bytes(f.path), 0)) }]);
  return out;
};

const built = components.map(component);

// The timestamp is a value in this tree, not a reading of the machine and not a reading of git history.
// A date taken from `git log -1` records the commit the tree is checked out from, so a bill of
// materials committed in commit N can only carry N-1's date (the file has to exist before the commit
// that contains it), and every later commit makes the committed file stale: the generator and the
// file it wrote can never agree. A copy with no .git is a third answer again, because the same call
// fails and the field is dropped. So the date is pinned here, and the pinned value is the same epoch
// packaging/build-deb.sh stamps the package with (SOURCE_DATE_EPOCH), so the bill of materials and the
// .deb describe one release date. Bumping it is part of cutting a release: it is a source change, so
// it travels with the bytes it dates and a rebuild reproduces it. A test fails if the two numbers
// disagree.
export const SOURCE_DATE_EPOCH = 1796688000; // 2026-12-08T00:00:00Z
const treeDate = () => new Date(SOURCE_DATE_EPOCH * 1000).toISOString().replace(/\.000Z$/, 'Z');

// The serial number identifies this bill of materials and must change when it changes. Deriving it from
// the components and their hashes keeps the file reproducible: the same tree writes the same serial.
const serial = () => {
  const h = crypto.createHash('sha256').update(JSON.stringify(built)).digest('hex');
  return 'urn:uuid:' + h.slice(0, 8) + '-' + h.slice(8, 12) + '-4' + h.slice(13, 16) + '-a' + h.slice(17, 20) + '-' + h.slice(20, 32);
};

const bom = {
  bomFormat: 'CycloneDX',
  specVersion: '1.6',
  serialNumber: serial(),
  version: 1,
  metadata: {
    timestamp: treeDate(),
    tools: { components: [{ type: 'application', name: 'make-sbom.mjs', group: 'tahsin' }] },
    component: {
      type: 'application',
      name: 'tahsin',
      version: pkg.version,
      licenses: [{ license: { id: 'MIT' } }],
      externalReferences: [
        { type: 'website', url: 'https://tahsin-pqc.github.io/tahsin/' },
        { type: 'vcs', url: 'https://github.com/tahsin-pqc/tahsin' },
      ],
    },
  },
  components: built,
};

const OUT = process.env.SBOM_OUT || path.join(ROOT, 'tahsin.cdx.json');
fs.writeFileSync(OUT, JSON.stringify(bom, null, 2) + '\n');
console.log('wrote tahsin.cdx.json: ' + built.length + ' components, ' + built.reduce((n, c) => n + c.hashes.length, 0) + ' file hashes, ' + fs.statSync(OUT).size + ' bytes');
