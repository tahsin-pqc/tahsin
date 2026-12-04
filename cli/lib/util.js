// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
const crypto = require('crypto');
const sha256 = b => crypto.createHash('sha256').update(b).digest('hex');
// Canonical JSON: keys sorted, no whitespace. The signature is over these bytes.
function canon(v) {
  if (v === null || typeof v !== 'object') return JSON.stringify(v === undefined ? null : v);
  if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
  return '{' + Object.keys(v).filter(k => v[k] !== undefined).sort().map(k => JSON.stringify(k) + ':' + canon(v[k])).join(',') + '}';
}
const clean = s => String(s == null ? '' : s).replace(/[\u0000-\u001f\u007f]/g, ' ').slice(0, 300);
module.exports = { sha256, canon, clean };
