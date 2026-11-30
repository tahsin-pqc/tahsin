// Node entry: loads the modules in dependency order and returns the PQCM namespace.
require('./core.js'); require('./util.js'); require('./parsers.js'); require('./regs.js'); require('./analyze.js'); require('./report.js'); require('./solutions.js'); require('./history.js');
try { require('./export.js'); } catch (e) { if (e.code !== 'MODULE_NOT_FOUND') throw e; }
module.exports = globalThis.PQCM;
