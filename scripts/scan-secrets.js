#!/usr/bin/env node
// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// One detector for secret material, used by the command line and by tests/build-secrets.test.js, so the
// thing that guards the tree and the thing a maintainer runs by hand cannot drift apart.
//
// Why a tree scan and not only a build scan: the loopback key of v1.29.31 was never in a build by
// accident. It sat in a source file and every artifact that bundled that file carried it. A scan of the
// build alone would have found it late; a scan of the tree finds the source it comes from.
//
// Why every form: a private key is not only a PEM block. It can be a DER body with no header, a base64
// or hex copy of the PEM, an OpenSSH container, a keystore file, or a token in a dotfile. Each rule below
// names one form, and tests/build-secrets.test.js proves each rule fires on a real sample of that form
// before it trusts the rule to stay quiet on the tree.
//
// Allowlisted hits are printed too, with their reason: a silent allowlist is how a real key gets ignored
// later. The test fails if an allowlisted hit disappears, so the list cannot rot into a blanket exemption.
'use strict';
const fs = require('fs'), path = require('path'), crypto = require('crypto');

// ---- what counts as a private key in DER, with or without a PEM header ----
function looksPrivate(buf) {
  if (buf.length < 48) return false;
  const text = buf.toString('latin1');
  if (text.includes('openssh-key-v1') || /PRIVATE KEY/.test(text) || text.includes('BEGIN PGP')) return true;
  // DER has no self-describing marker, and matching the header bytes by hand gets the length wrong for
  // keys whose parameters vary (an EC PKCS#8 carries a second OID). So ask the platform parser: if any
  // private key type parses, it is a private key. Anything else throws and is not one.
  for (const type of ['pkcs8', 'pkcs1', 'sec1']) {
    try { if (crypto.createPrivateKey({ key: buf, format: 'der', type }).asymmetricKeyType) return true; } catch (e) { /* not this type */ }
  }
  return false;
}

// ---- the rules ----
// kind 'pem' parses the block and decodes it; 'text' is a regex over the file's latin1 text; 'path' looks
// at the file name; 'der' looks for a key body with no header at all.
const RULES = [
  {
    id: 'private-key-pem', kind: 'pem',
    what: 'a private key in a PEM block (PKCS#8, PKCS#1, SEC1, OpenSSH, PGP, or an encrypted container)',
  },
  {
    id: 'private-key-der', kind: 'der',
    what: 'a private key body with no header: base64, hex, or raw DER that decodes to a key structure',
  },
  {
    id: 'private-key-truncated', kind: 'text',
    // A header on its own is a pattern string: this repository's own detector and its tests quote those
    // words. A header followed by a base64 line is a key that was cut off, or one whose END line went
    // missing, and that is the case worth stopping.
    re: /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----\r?\n[A-Za-z0-9+\/=]{60,}/g,
    what: 'a private key header with a base64 body but no END line: a truncated key, one edit away from a whole one',
  },
  {
    id: 'aws-access-key-id', kind: 'text', re: /(?:^|[^A-Z0-9])((?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA|ACCA)[A-Z0-9]{16})(?![A-Z0-9])/g,
    what: 'an AWS access key id',
  },
  {
    id: 'github-token', kind: 'text', re: /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b/g,
    what: 'a GitHub token',
  },
  {
    id: 'slack-token', kind: 'text', re: /\bxox[abposr]-[A-Za-z0-9-]{10,}\b/g,
    what: 'a Slack token',
  },
  {
    id: 'google-api-key', kind: 'text', re: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    what: 'a Google API key',
  },
  {
    id: 'stripe-key', kind: 'text', re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
    what: 'a Stripe secret or restricted key',
  },
  {
    id: 'npm-token', kind: 'text', re: /\bnpm_[A-Za-z0-9]{36}\b|_authToken\s*=\s*\S{8,}/g,
    what: 'an npm token, in a value or in .npmrc form',
  },
  {
    id: 'jwt', kind: 'text', re: /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g,
    what: 'a JSON Web Token, which is a bearer credential',
  },
  {
    id: 'bearer-header', kind: 'text', re: /authorization["']?\s*[:=]\s*["']?bearer\s+[A-Za-z0-9._~+/-]{16,}/gi,
    what: 'a bearer credential in an Authorization header',
  },
  {
    id: 'url-basic-auth', kind: 'text', re: /\b[a-z][a-z0-9+.-]*:\/\/[^\s\/:@'"`]{1,64}:(?!\$\{|<|%s)[^\s\/@'"`]{1,64}@/g,
    what: 'a password in a URL userinfo field',
  },
  {
    id: 'encoded-pem', kind: 'text', re: /(?:LS0tLS1CRUdJTi|2d2d2d2d2d424547494e)[A-Za-z0-9+\/=]{20,}/g,
    what: 'a base64 or hex encoded PEM header: the key is one decode away',
    // The words alone are a pattern string in this repository. A hit counts only if decoding the run
    // yields a header followed by key body.
    accept: v => {
      const body = v.replace(/[^A-Za-z0-9+\/=]/g, '');
      const decoded = /^2d2d2d2d/i.test(v)
        ? Buffer.from(body, 'hex').toString('latin1')
        : Buffer.from(body, 'base64').toString('latin1');
      return /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----\r?\n[A-Za-z0-9+\/=]{60,}/.test(decoded);
    },
  },
  {
    id: 'secret-assignment', kind: 'text',
    re: /(?:^|[^A-Za-z0-9_])([A-Za-z0-9_.]*(?:password|passwd|secret|token|api_?key|apikey|access_?key|private_?key|passphrase|credential)[A-Za-z0-9_.]*)\s*[:=]\s*(['"`])([^'"`\s]{12,})\2/g,
    what: 'a literal secret assigned to a name that says what it is',
    // A value that names itself a placeholder, or that is an environment lookup, is not a secret.
    accept: v => !/^(?:your|example|placeholder|change|xxx|dummy|sample|test|fake|redacted|\$\{|process\.env|<|\.\.\.)/i.test(v)
      && !/^(?:https?|wss?):\/\//i.test(v)
      && (/[0-9]/.test(v) || /[^A-Za-z0-9]/.test(v)) && v.length >= 12,
  },
  {
    id: 'private-key-file', kind: 'path',
    re: /(?:^|\/)(?:id_(?:rsa|dsa|ecdsa|ed25519)|[^\/]*\.(?:key|p12|pfx|jks|keystore|ppk|kdbx|ovpn))$/i,
    what: 'a file whose name is a private key, a keystore, or a VPN profile',
  },
  {
    id: 'dotenv-file', kind: 'path', re: /(?:^|\/)\.env(?:\.[A-Za-z0-9_-]+)?$/,
    what: 'a dotenv file, which holds credentials by design',
    accept: name => !/\.(?:example|sample|template|dist)$/i.test(name),
  },
  {
    id: 'credential-file', kind: 'path', re: /(?:^|\/)(?:\.netrc|_netrc|\.htpasswd|\.pgpass|kubeconfig|\.npmrc|\.pypirc|credentials)$/i,
    what: 'a dotfile that stores credentials',
  },
];

// ---- allowlist ----
// Each entry says what the hit is, why it is not a leak, and who decided. Paths are relative to the tree
// root. tests/build-secrets.test.js fails when an entry stops matching, so this list cannot outlive what
// it excuses.
const ALLOW = [
  {
    path: 'cli/test/fixtures/test-key.pem', rules: ['private-key-pem', 'private-key-der', 'private-key-truncated'],
    reason: 'the same RSA key that shipped in v1.29.31, kept as a test fixture by the owner\'s decision; ' +
      'it is already public in 106 tags, so deleting it here would not reduce exposure, and ' +
      'tests/build-secrets.test.js fails if its bytes reach any build',
  },
  {
    path: 'tests/secrets.test.js', rules: ['slack-token', 'aws-access-key-id'],
    reason: 'fake tokens the parser test feeds the product\'s own secret detector to prove it refuses them',
  },
  {
    path: 'tests/parsers.test.js', rules: ['jwt'],
    reason: 'the public jwt.io example token, used as a parse fixture; it carries no signature that any system accepts',
  },
];

const allowFor = (rel, rule) => ALLOW.find(a => a.path === rel && a.rules.includes(rule));

function scanBuffer(buf, rel) {
  const hits = [];
  const text = buf.toString('latin1');
  for (const rule of RULES) {
    if (rule.kind === 'path') {
      const base = rel.split('/').pop();
      if (rule.re.test(rel) && (!rule.accept || rule.accept(base))) hits.push({ rule: rule.id, path: rel, detail: base });
      continue;
    }
    if (rule.kind === 'pem') {
      const re = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]{0,20000}?)-----END \1-----/g;
      let m;
      while ((m = re.exec(text)) !== null) {
        if (!/PRIVATE KEY/.test(m[1]) && m[1] !== 'OPENSSH PRIVATE KEY') continue;
        const clean = m[2].replace(/\s+/g, '');
        const body = clean.replace(/[^A-Za-z0-9+/=]/g, '');
        let decoded = null;
        try { decoded = Buffer.from(body, 'base64'); } catch (e) { decoded = null; }
        // A header whose body is a placeholder or a template expression is code, not a key: this
        // repository builds PEM blocks in strings and quotes the header in its own detector. Two cases
        // are still key material to a reader: an encrypted container, whose contents cannot be checked
        // here, and a body the size of a real key that does not parse.
        const pure = /^[A-Za-z0-9+/=]*$/.test(clean);
        if (/ENCRYPTED/.test(m[1]) || (decoded && looksPrivate(decoded)) || (pure && body.length >= 400)) hits.push({ rule: rule.id, path: rel, detail: m[1] });
      }
      continue;
    }
    if (rule.kind === 'der') {
      // Join lines first: a PEM body wrapped at 64 columns is one base64 run, not many.
      const flat = text.replace(/\s+/g, '');
      const re = /[A-Za-z0-9+/]{200,}={0,2}/g;
      let m, seen = 0;
      while ((m = re.exec(flat)) !== null && seen < 2000) {
        seen++;
        let decoded;
        try { decoded = Buffer.from(m[0], 'base64'); } catch (e) { continue; }
        if (looksPrivate(decoded)) { hits.push({ rule: rule.id, path: rel, detail: 'base64 ' + m[0].slice(0, 16) + '…' }); break; }
      }
      // Hex copy of a PKCS#8 or PKCS#1 body: 30 82 xx xx 02 01 00, then the algorithm.
      const hex = flat.match(/3082[0-9a-f]{4}020100(?:300d06092a864886f70d010101|300d06092a864886f70d0101|300906072a8648ce3d0201|020182)/i);
      if (hex) hits.push({ rule: rule.id, path: rel, detail: 'hex ' + hex[0].slice(0, 16) + '…' });
      continue;
    }
    const re = new RegExp(rule.re.source, rule.re.flags);
    let m;
    while ((m = re.exec(text)) !== null) {
      const value = m[3] !== undefined ? m[3] : m[1] !== undefined ? m[1] : m[0];
      if (rule.accept && !rule.accept(value)) continue;
      hits.push({ rule: rule.id, path: rel, detail: String(value).slice(0, 48) });
      if (!re.global) break;
    }
  }
  return hits;
}

function walk(root, skip = ['.git', 'node_modules']) {
  const out = [];
  const step = dir => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      if (skip.includes(e.name)) continue;
      const p = path.join(dir, e.name);
      if (e.isDirectory()) step(p); else if (e.isFile()) out.push(p);
    }
  };
  step(root);
  return out.sort();
}

// Scan a whole tree. Returns { scanned, allowed, open } where each hit carries its rule and its reason.
function scanTree(root, opts = {}) {
  const files = opts.files || walk(root);
  const allowed = [], open = [];
  for (const f of files) {
    const rel = path.relative(root, f).split(path.sep).join('/');
    let buf;
    try { buf = fs.readFileSync(f); } catch (e) { continue; }
    // verify-bundle.json is the published files themselves, base64 encoded: the honest scan decodes each
    // entry and reads it as the file it is. Read as text, the container reports the encoded words of every
    // page that talks about keys and says nothing about what the bundle actually ships. The bundle is a
    // build output now (dist/), so match it by name wherever the build writes it, not only at the root.
    if (path.basename(rel) === 'verify-bundle.json') {
      let entries = [];
      try { entries = JSON.parse(buf.toString('utf8')).files || []; } catch (e) { entries = []; }
      for (const entry of entries) {
        for (const hit of scanBuffer(Buffer.from(entry.b64, 'base64'), 'verify-bundle.json!' + entry.path)) open.push(hit);
      }
      continue;
    }
    for (const hit of scanBuffer(buf, rel)) {
      const a = allowFor(rel, hit.rule);
      if (a) allowed.push({ ...hit, reason: a.reason }); else open.push(hit);
    }
  }
  return { scanned: files.length, allowed, open };
}

function format(result) {
  const lines = [];
  lines.push('scanned ' + result.scanned + ' files: ' + result.open.length + ' open, ' + result.allowed.length + ' allowlisted');
  for (const h of result.open) lines.push('OPEN  ' + h.rule + '  ' + h.path + '  ' + h.detail);
  for (const h of result.allowed) lines.push('allow ' + h.rule + '  ' + h.path + '  (' + h.reason + ')');
  return lines.join('\n');
}

module.exports = { RULES, ALLOW, scanBuffer, scanTree, format, looksPrivate, walk };

if (require.main === module) {
  const args = process.argv.slice(2);
  const targets = args.filter(a => !a.startsWith('--'));
  if (!targets.length) targets.push(path.join(__dirname, '..'));
  const result = { scanned: 0, allowed: [], open: [] };
  for (const target of targets) {
    const abs = path.resolve(target);
    if (fs.existsSync(abs) && fs.statSync(abs).isFile()) {
      // One artifact: a build output, an executable, an unpacked package payload.
      result.scanned += 1;
      for (const hit of scanBuffer(fs.readFileSync(abs), path.basename(abs))) {
        const a = allowFor(hit.path, hit.rule);
        if (a) result.allowed.push({ ...hit, reason: a.reason }); else result.open.push(hit);
      }
      continue;
    }
    const r = scanTree(abs);
    result.scanned += r.scanned;
    result.allowed.push(...r.allowed);
    result.open.push(...r.open);
  }
  if (args.includes('--json')) console.log(JSON.stringify(result, null, 2));
  else console.log(format(result));
  process.exit(result.open.length ? 1 : 0);
}
