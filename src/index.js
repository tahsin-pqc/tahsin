// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Node entry: loads the modules in dependency order and returns the PQCM namespace.
require('./core.js'); require('./util.js'); require('./parsers.js'); require('./coverage.js'); require('./suites.js'); require('./stream.js'); require('./confscan.js'); require('./x509.js'); require('./discovery.js'); require('./algoinfo.js'); require('./keystore.js'); require('./jscrypto.js'); require('./impact.js'); require('./agility.js'); require('./regs.js'); require('./equations.js'); require('./keycost.js'); require('./analyze.js'); require('./explain.js'); require('./report.js'); require('./solutions.js'); require('./history.js'); require('./compare.js');
try { require('./export.js'); } catch (e) { if (e.code !== 'MODULE_NOT_FOUND') throw e; }
module.exports = globalThis.PQCM;
