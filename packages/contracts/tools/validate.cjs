// Developer conformance utility only. No authentication or dispatch capability.
// Production Rust validation and generated bindings are not supplied by this tool.
const fs = require('node:fs');
const path = require('node:path');
const Ajv = require('ajv/dist/2020');
const formats = require('ajv-formats');
const root = path.resolve(__dirname, '..');
const manifest = JSON.parse(fs.readFileSync(path.join(root, 'manifest.json'), 'utf8'));
const ajv = new Ajv({ strict: false, allErrors: true, validateFormats: true,
  coerceTypes: false, useDefaults: false, removeAdditional: false });
formats(ajv, { mode: 'full' });
for (const entry of manifest.schemas) {
  ajv.addSchema(JSON.parse(fs.readFileSync(path.join(root, entry.path), 'utf8')));
}
for (const entry of manifest.schemas) ajv.getSchema(entry.schema_id);
if (process.argv[2] === '--compile') {
  process.stdout.write(JSON.stringify({ compiled: manifest.schemas.length }) + '\n');
} else {
  const request = JSON.parse(fs.readFileSync(0, 'utf8'));
  const validate = ajv.getSchema('veraxiv://schemas/' + request.schema + '/1.0');
  if (!validate) throw new Error('Unknown schema');
  const valid = validate(request.value);
  // No payload values or signature/key material appear in diagnostics.
  process.stdout.write(JSON.stringify({ valid, errors: (validate.errors || []).map(e => ({ path: e.instancePath, keyword: e.keyword })) }) + '\n');
  if (!valid) process.exitCode = 1;
}
