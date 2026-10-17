// Catalog validator for strict raw input. No authentication or dispatch authority.
import { parse, canonicalize, Invalid, Json } from './canonical';
import { timestampOrders, validatePredicates } from '../../generated/typescript/semantics';
import { schemas } from '../../generated/typescript/catalog';
declare const require: { (name: string): any; main: any };
declare const module: any;
declare const process: any;
type Schema = { [key: string]: any };
function fail(code = 'Schema'): never { throw new Invalid(code); }
const object = (v: any): v is { [key: string]: any } => v !== null && typeof v === 'object' && !Array.isArray(v);
const own = (v: any, k: string) => Object.prototype.hasOwnProperty.call(v, k);
const equal = (a: any, b: any): boolean => {
  if (typeof a !== typeof b || a === null || b === null) return a === b;
  if (Array.isArray(a)) return Array.isArray(b) && a.length === b.length && a.every((v, i) => equal(v, b[i]));
  if (object(a)) return object(b) && Object.keys(a).length === Object.keys(b).length && Object.keys(a).every(k => own(b, k) && equal(a[k], b[k]));
  return a === b;
};
function timestamp(v: any): number {
  if (typeof v !== 'string' || !/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z$/.test(v)) fail();
  const t = Date.parse(v);
  if (!Number.isFinite(t) || new Date(t).toISOString() !== v) fail();
  return t;
}
const keywords = new Set(['$schema', '$id', 'title', '$ref', 'type', 'const', 'enum', 'oneOf', 'allOf', 'if', 'then', 'else', 'required', 'properties', 'additionalProperties', 'maxProperties', 'items', 'minItems', 'maxItems', 'uniqueItems', 'minLength', 'maxLength', 'pattern', 'format', 'minimum', 'maximum']);
function check(s: Schema, v: any): void {
  if (Object.keys(s).some(k => !keywords.has(k))) fail('Unsupported');
  if (own(s, '$ref')) {
    const match = /^veraxiv:\/\/schemas\/([a-z-]+)\/(1\.0|1\.1)$/.exec(s.$ref);
    if (!match) fail('Unsupported');
    const name = match[2] === '1.1' ? `${match[1]}-v1-1` : match[1];
    validateValue(name, v); return;
  }
  if (s.oneOf) {
    let valid = 0;
    for (const branch of s.oneOf) { try { check(branch, v); valid++; } catch (e) { if (!(e instanceof Invalid)) throw e; } }
    if (valid !== 1) fail();
  }
  for (const branch of s.allOf || []) check(branch, v);
  if (s.if) {
    let passed = true;
    try { check(s.if, v); } catch (e) { if (!(e instanceof Invalid)) throw e; passed = false; }
    check(s[passed ? 'then' : 'else'] || {}, v);
  }
  if (own(s, 'const') && !equal(s.const, v)) fail();
  if (s.enum && !s.enum.some((item: any) => equal(item, v))) fail();
  if (s.type) {
    const valid: { [k: string]: boolean } = { object: object(v), array: Array.isArray(v), string: typeof v === 'string', boolean: typeof v === 'boolean', null: v === null, number: typeof v === 'number' && Number.isFinite(v), integer: typeof v === 'number' && Number.isSafeInteger(v) };
    if (!own(valid, s.type)) fail('Unsupported');
    if (!valid[s.type]) fail();
  }
  if (object(v)) {
    if ((s.required || []).some((k: string) => !own(v, k)) || Object.keys(v).length > (s.maxProperties ?? 256)) fail();
    for (const k of Object.keys(v)) {
      if (own(s.properties || {}, k)) check(s.properties[k], v[k]);
      else if (s.additionalProperties === false) fail();
    }
  } else if (Array.isArray(v)) {
    if (v.length < (s.minItems ?? 0) || v.length > (s.maxItems ?? 1024)) fail();
    if (s.uniqueItems && v.some((item, i) => v.slice(0, i).some(earlier => equal(item, earlier)))) fail();
    if (s.items) for (const item of v) check(s.items, item);
  } else if (typeof v === 'string') {
    const n = [...v].length;
    if (n < (s.minLength ?? 0) || n > (s.maxLength ?? 65536)) fail();
    if (s.pattern && !new RegExp(s.pattern, 'u').test(v)) fail();
    if (s.format && s.format !== 'date-time') fail('Unsupported');
    if (s.format === 'date-time') timestamp(v);
  } else if (typeof v === 'number' && (!Number.isFinite(v) || v < (s.minimum ?? -Infinity) || v > (s.maximum ?? Infinity))) fail();
}
function semantics(name: string, v: any): void {
  if (object(v)) {
    const ordered = (a: string, b: string, strict: boolean) => {
      if (own(v, a) && own(v, b)) { const x = timestamp(v[a]), y = timestamp(v[b]); if (x > y || (strict && x === y)) fail('Semantic'); }
    };
    for (const [a,b,strict] of timestampOrders) ordered(a,b,strict);
    validatePredicates(name,v);
    if (name === 'github-release-normalization-request') {
      const native = v.native_request, tag = native.tag;
      if (['expected_merge_commit','expected_pr_head_commit'].some(key => native[key] === '0'.repeat(40)) || tag.includes('..') || tag.endsWith('.') || tag.endsWith('.lock') || native.artifact_digest !== v.artifact_refs[0].digest) fail('Semantic');
    }
    if ((name === 'action-intent' || name === 'action-proposal') && v.action_type === 'code.release') {
      const tag = v.resource.tag;
      if (['expected_merge_commit','expected_pr_head_commit'].some(key => v.parameters[key] === '0'.repeat(40)) || tag.includes('..') || tag.endsWith('.') || tag.endsWith('.lock') || v.parameters.artifact_digest !== v.artifact_refs[0].digest) fail('Semantic');
    }
    if (v.type === 'integer_range' && v.minimum > v.maximum) fail('Semantic');
    if ((name === 'action-intent' || name === 'action-proposal') && ['deploy.promote', 'deploy.rollback'].includes(v.action_type)) {
      const traffic = v.parameters.traffic, revisions = traffic.map((e: any) => e.revision);
      if (new Set(revisions).size !== traffic.length || traffic.reduce((n: number, e: any) => n + e.percent, 0) !== 100 || !revisions.includes(v.parameters.revision)) fail('Semantic');
    }
    if (name === 'key-history') {
      const { Buffer } = require('node:buffer');
      const seen = new Set();
      for (const k of v.keys) {
        const bytes = Buffer.from(k.public_key, 'base64url');
        if (seen.has(k.key_id) || timestamp(k.not_before) >= timestamp(k.not_after) || bytes.toString('base64url') !== k.public_key || (k.algorithm === 'Ed25519' && bytes.length !== 32) || (k.algorithm === 'P256' && (bytes.length !== 65 || bytes[0] !== 4))) fail('Semantic');
        seen.add(k.key_id);
      }
    }
    for (const item of Object.values(v)) semantics('', item);
  } else if (Array.isArray(v)) {
    const refs = new Map();
    for (const item of v) {
      if (object(item) && own(item,'id') && own(item,'digest')) {
        if (refs.has(item.id) && refs.get(item.id) !== item.digest) fail('Semantic');
        refs.set(item.id,item.digest);
      }
      semantics('',item);
    }
  }
}
// Value validation is internal: callers must enter through strict raw parsing.
function validateValue(name: string, v: any): void {
  if (!own(schemas, name)) fail('Unsupported');
  check((schemas as Schema)[name], v); semantics(name, v);
}
export function validate(name: string, raw: Uint8Array): Json {
  const value = parse(raw); validateValue(name, value); return value;
}
if (require.main === module) {
  try { const raw = require('node:fs').readFileSync(0); validate(process.argv[2], raw); process.stdout.write(canonicalize(raw)); }
  catch (error) { process.stderr.write(JSON.stringify({operation:'contracts.validate',code:error instanceof Invalid ? error.message : 'Invalid'})+'\n'); process.exitCode = 1; }
}
