// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// The shape of a Migration Lab result, in one place. The validator and the published JSON Schema are both
// built from the description below, so the file other tools validate against cannot drift from the file
// this repository checks with (tests/lab.test.js fails if lab/schema.json is stale).
//
// Unknown fields are refused everywhere except the places marked free: subject, config.*.details,
// observations[].detail and extensions. Additions that the Lab work needs go there, or bump the format.
const FORMAT = 'tahsin-lab-run/1';

const f = (type, desc, extra) => Object.assign({ type, desc }, extra || {});
const obj = (fields, desc, extra) => Object.assign({ type: 'object', fields, desc }, extra || {});
const arr = (items, desc, extra) => Object.assign({ type: 'array', items, desc }, extra || {});
const FREE = desc => obj(null, desc, { free: true });

const HASH = f('string', 'lowercase hex SHA-256', { pattern: '^[0-9a-f]{64}$' });
const TEXT = f('string', 'text', { minLength: 1 });

const SCHEMA = obj({
  format: f('string', 'format identifier; a change of meaning bumps this', { enum: [FORMAT] }),
  run_id: f('string', 'derived from the rest of the file: lab- and the first 12 hex of the hash of everything except hash and run_id', { pattern: '^lab-[0-9a-f]{12}$' }),
  generated_at: f('string', 'when the result was written, ISO 8601 UTC', { format: 'date-time' }),
  tool: obj({
    name: f('string', 'the program that wrote the result', { minLength: 1 }),
    version: f('string', 'its version', { minLength: 1 }),
    commit: f('string', 'the git commit the run used, or null outside a checkout', { nullable: true }),
    dirty: f('boolean', 'the checkout had uncommitted changes when the run started, or null when it could not be read', { nullable: true })
  }, 'the tool that ran the measurement'),
  operation: obj({
    name: f('string', 'the named operation, as the runner knows it', { minLength: 1 }),
    kind: f('string', 'benchmark: the same operation N times with timing. compatibility: N attempts each with an expected and an observed outcome', { enum: ['benchmark', 'compatibility'] }),
    description: f('string', 'what the operation does, in one sentence a reader can check', { minLength: 1 }),
    subject: FREE('what was tested: algorithm, sizes, standards, inputs')
  }, 'what was tested'),
  config: obj({
    source: obj({ label: TEXT, details: FREE('the source configuration in full') }, 'where the migration starts'),
    target: obj({ label: TEXT, details: FREE('the target configuration in full') }, 'where the migration goes')
  }, 'the source and target configuration this run compares'),
  build: obj({
    files: arr(obj({
      path: f('string', 'repository-relative path, or "node" for the interpreter that ran', { minLength: 1 }),
      sha256: HASH,
      bytes: f('integer', 'size of the file in bytes', { min: 1 }),
      note: f('string', 'why this file is the build', { minLength: 1, required: false })
    }, 'one pinned file'), 'every file whose bytes were pinned for this run', { minItems: 1 }),
    versions: arr(obj({ name: TEXT, version: TEXT }, 'one library or tool'), 'library and tool versions the run depended on', { minItems: 1 })
  }, 'the pinned build the operation ran against'),
  environment: obj({
    os: obj({
      platform: f('string', 'node os.platform()', { minLength: 1 }),
      release: f('string', 'node os.release()', { minLength: 1 }),
      arch: f('string', 'node os.arch()', { minLength: 1 })
    }, 'the operating system'),
    cpu: obj({
      model: f('string', 'the CPU model the OS reports', { minLength: 1 }),
      logical_cores: f('integer', 'cores visible to the process', { min: 1 })
    }, 'the processor'),
    memory_bytes: f('integer', 'total memory visible to the process', { min: 1 }),
    runtime: obj({
      node: f('string', 'node version', { minLength: 1 }),
      openssl: f('string', 'the OpenSSL version node linked', { minLength: 1 })
    }, 'the runtime')
  }, 'the hardware and software it ran on'),
  commands: arr(obj({
    argv: arr(f('string', 'one argument', { minLength: 1 }), 'the command, one argument per element', { minItems: 1 }),
    exit_code: f('integer', 'the exit status it reported', { min: 0 }),
    cwd: f('string', 'working directory, repository-relative where possible', { minLength: 1, required: false })
  }, 'one command'), 'the exact commands that produced this result', { minItems: 1 }),
  repeat: obj({
    count: f('integer', 'how many measured iterations the result holds', { min: 1 }),
    warmup: f('integer', 'iterations run before measuring and not recorded', { min: 0 })
  }, 'how many times the operation ran'),
  started_at: f('string', 'when the first measured iteration started, ISO 8601 UTC', { format: 'date-time' }),
  finished_at: f('string', 'when the last one finished, ISO 8601 UTC', { format: 'date-time' }),
  observations: arr(obj({
    iteration: f('integer', '0-based, one per iteration, in order', { min: 0 }),
    ok: f('boolean', 'the iteration completed; for a compatibility attempt, expected === observed'),
    duration_us: f('integer', 'wall-clock microseconds for this iteration (benchmarks)', { min: 0, required: false }),
    expected: f('string', 'the outcome the check expected (compatibility)', { minLength: 1, required: false }),
    observed: f('string', 'the outcome it got (compatibility)', { minLength: 1, required: false }),
    detail: f('string', 'anything a reader needs to judge this attempt', { minLength: 1, required: false })
  }, 'one raw attempt'), 'every iteration, raw', { minItems: 1 }),
  timing: Object.assign(obj({
    unit: f('string', 'the unit of every number here', { enum: ['us'] }),
    count: f('integer', 'how many samples', { min: 1 }),
    samples: arr(f('number', 'one sample'), 'every sample in the order it was measured: the same numbers as observations[].duration_us', { minItems: 1 }),
    min: f('number', 'smallest sample'),
    max: f('number', 'largest sample'),
    mean: f('number', 'arithmetic mean'),
    stdev: f('number', 'sample standard deviation, n-1'),
    p50: f('number', 'nearest-rank 50th percentile'),
    p90: f('number', 'nearest-rank 90th percentile'),
    p95: f('number', 'nearest-rank 95th percentile'),
    p99: f('number', 'nearest-rank 99th percentile')
  }, 'the distribution, not just a mean: nearest-rank percentiles over the samples'),
  { nullable: true }),
  not_tested: arr(TEXT, 'what this run did not cover; a result with nothing here is refused', { minItems: 1 }),
  notes: arr(f('string', 'one note', { minLength: 1 }), 'anything else a reader should know', { required: false }),
  extensions: Object.assign(FREE('adopter-specific data; hashed with the rest of the file'), { required: false }),
  hash: obj({
    alg: f('string', 'the hash', { enum: ['sha256'] }),
    value: HASH
  }, 'SHA-256 over the format line and the canonical JSON of everything except this object')
}, 'One run of one named operation in the Migration Lab: the pinned build, the environment, the exact command, every raw observation, the timing distribution, what was not tested, and a content hash over all of it. Verify with lab/verify.js.');

function walk(node, value, path, problems) {
  const at = path || '(root)';
  const join = k => (path ? path + '.' + k : k);
  if (node.type === 'any') return;
  if (value === null) {
    if (!node.nullable) problems.push({ path: at, message: 'must not be null' });
    return;
  }
  if (node.nullable && value === null) return;
  const t = node.type;
  const isInt = typeof value === 'number' && Number.isInteger(value);
  const typeOk = t === 'string' ? typeof value === 'string'
    : t === 'integer' ? isInt
      : t === 'number' ? typeof value === 'number' && Number.isFinite(value)
        : t === 'boolean' ? typeof value === 'boolean'
          : t === 'array' ? Array.isArray(value)
            : t === 'object' ? (!!value && typeof value === 'object' && !Array.isArray(value))
              : true;
  if (!typeOk) { problems.push({ path: at, message: 'must be ' + (t === 'integer' ? 'an integer' : t === 'object' ? 'an object' : t === 'array' ? 'an array' : 'a ' + t) }); return; }
  if (node.enum && node.enum.indexOf(value) < 0) problems.push({ path: at, message: 'must be one of ' + node.enum.join(', ') });
  if (node.pattern && !new RegExp(node.pattern).test(value)) problems.push({ path: at, message: 'must match ' + node.pattern });
  if (node.minLength && typeof value === 'string' && value.trim().length < node.minLength) problems.push({ path: at, message: 'must not be empty' });
  if (typeof node.min === 'number' && typeof value === 'number' && value < node.min) problems.push({ path: at, message: 'must be at least ' + node.min });
  if (t === 'array') {
    if (node.minItems && value.length < node.minItems) problems.push({ path: at, message: 'needs at least ' + node.minItems + ' item(s)' });
    value.forEach((item, i) => walk(node.items, item, join('') + '[' + i + ']', problems));
  }
  if (t === 'object' && !node.free) {
    Object.keys(node.fields).forEach(k => {
      if (value[k] === undefined) { if (node.fields[k].required !== false) problems.push({ path: join(k), message: 'is required' }); return; }
      walk(node.fields[k], value[k], join(k), problems);
    });
    Object.keys(value).forEach(k => { if (!node.fields[k]) problems.push({ path: join(k), message: 'is not a field of this format (put adopter data in extensions)' }); });
  }
}

function validate(value) {
  const problems = [];
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    problems.push({ path: '(root)', message: 'must be a result object' });
    return { ok: false, problems };
  }
  walk(SCHEMA, value, '', problems);
  return { ok: problems.length === 0, problems };
}

function toJsonSchema(node, path) {
  if (node.type === 'any') return {};
  const out = {};
  const t = node.type;
  if (node.nullable) out.type = [t, 'null']; else out.type = t;
  if (node.desc) out.description = node.desc;
  if (node.enum) out.enum = node.enum;
  if (node.pattern) out.pattern = node.pattern;
  if (node.format) out.format = node.format;
  if (node.minLength) out.minLength = node.minLength;
  if (typeof node.min === 'number') out.minimum = node.min;
  if (node.minItems) out.minItems = node.minItems;
  if (t === 'array') out.items = toJsonSchema(node.items, path + '[]');
  if (t === 'object' && node.free) out.additionalProperties = true;
  else if (t === 'object') {
    out.properties = {}; out.required = []; out.additionalProperties = false;
    Object.keys(node.fields).forEach(k => {
      out.properties[k] = toJsonSchema(node.fields[k], path + '.' + k);
      if (node.fields[k].required !== false) out.required.push(k);
    });
  }
  return out;
}

function jsonSchema() {
  const body = toJsonSchema(SCHEMA, '');
  return Object.assign({
    $schema: 'https://json-schema.org/draft/2020-12/schema',
    $id: 'urn:tahsin:lab-run:1',
    title: 'Tahsin Migration Lab result',
  }, body);
}
const jsonText = () => JSON.stringify(jsonSchema(), null, 2) + '\n';

module.exports = { FORMAT, SCHEMA, validate, jsonSchema, jsonText };

if (require.main === module) {
  const fs = require('fs'), path = require('path');
  const file = path.join(__dirname, 'schema.json'), a = process.argv.slice(2);
  if (a.includes('--write')) { fs.writeFileSync(file, jsonText()); console.log('wrote ' + file); }
  else if (a.includes('--check')) {
    const cur = fs.existsSync(file) ? fs.readFileSync(file, 'utf8') : '';
    if (cur === jsonText()) { console.log('lab/schema.json is current'); process.exit(0); }
    console.error('lab/schema.json is stale: run node lab/schema.js --write'); process.exit(1);
  } else process.stdout.write(jsonText());
}
