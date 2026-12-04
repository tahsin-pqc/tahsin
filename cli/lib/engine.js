// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// The analysis engine is Tahsin's own (src/), the same code the website runs. In the single-file build it is already loaded.
const M = globalThis.PQCM || require('../../src/index.js');
if (!globalThis.TAHSIN_DSA) require('../../vendor/noble/tahsin-dsa.bundle.js');
const PQ = require('../../pqsign.js');
module.exports = { M, PQ, pkg: { version: process.env.PQCHECK_VERSION_OVERRIDE || (globalThis.__PQCHECK_VERSION__ || require('fs').readFileSync(require('path').join(__dirname, '..', 'VERSION'), 'utf8').trim()) } };
