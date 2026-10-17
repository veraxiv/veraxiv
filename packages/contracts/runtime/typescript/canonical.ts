// Strict independent raw parser and RFC8785 canonicalization. No authority.
declare const require: { (name: string): any; main: any };
declare const module: any;
declare const process: any;
const { createHash } = require('node:crypto');
const { readFileSync } = require('node:fs');
const MAX_BYTES = 1048576;
export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
export class Invalid extends Error {}
function fail(code: string): never { throw new Invalid(code); }

export function parse(raw: Uint8Array): Json {
  if (raw.length > MAX_BYTES) fail('Limit');
  let text: string;
  try { text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(raw); }
  catch { fail('Json'); }
  let pos = 0, count = 0;
  const whitespace = () => { while (/[ \r\n\t]/.test(text[pos] || '\x00')) pos++; };
  const take = (char: string) => { whitespace(); if (text[pos++] !== char) fail('Json'); };
  const string = (): string => {
    const start = pos++;
    while (pos < text.length) {
      const char = text[pos++];
      if (char === '\\') { pos++; continue; }
      if (char !== '"') continue;
      let value: string;
      try { value = JSON.parse(text.slice(start, pos)); } catch { fail('Json'); }
      for (let i = 0; i < value.length; i++) {
        const c = value.charCodeAt(i);
        if (c >= 0xd800 && c <= 0xdbff) {
          const next = value.charCodeAt(++i);
          if (!(next >= 0xdc00 && next <= 0xdfff)) fail('Json');
        } else if (c >= 0xdc00 && c <= 0xdfff) fail('Json');
      }
      if (new TextEncoder().encode(value).length > 65536) fail('Limit');
      return value;
    }
    return fail('Json');
  };
  const value = (depth: number): Json => {
    whitespace();
    if (++count > 16384) fail('Limit');
    const c = text[pos];
    if (c === '"') return string();
    if (c === '{' || c === '[') {
      if (depth >= 32) fail('Limit');
      pos++; whitespace();
      const object: { [key: string]: Json } = Object.create(null);
      const array: Json[] = [];
      const close = c === '{' ? '}' : ']';
      if (text[pos] === close) { pos++; return c === '{' ? object : array; }
      while (true) {
        whitespace();
        if (c === '{') {
          if (text[pos] !== '"') fail('Json');
          const key = string();
          if (Object.hasOwn(object, key)) fail('DuplicateKey');
          if (Object.keys(object).length >= 256) fail('Limit');
          take(':'); object[key] = value(depth + 1);
        } else {
          if (array.length >= 1024) fail('Limit');
          array.push(value(depth + 1));
        }
        whitespace();
        if (text[pos] === close) { pos++; break; }
        take(',');
      }
      return c === '{' ? object : array;
    }
    const start = pos;
    while (pos < text.length && !/[ \r\n\t,\]}]/.test(text[pos])) pos++;
    const token = text.slice(start, pos);
    if (token === 'true') return true;
    if (token === 'false') return false;
    if (token === 'null') return null;
    if (!/^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?$/.test(token)) fail('Json');
    const number = Number(token);
    if (!Number.isFinite(number) || (Number.isInteger(number) && !Number.isSafeInteger(number))) fail('Number');
    return number;
  };
  const result = value(0); whitespace();
  if (pos !== text.length) fail('Json');
  return result;
}
function render(value: Json): string {
  if (Array.isArray(value)) return '[' + value.map(render).join(',') + ']';
  if (value !== null && typeof value === 'object') return '{' + Object.keys(value).sort().map(key => JSON.stringify(key) + ':' + render(value[key])).join(',') + '}';
  return JSON.stringify(value);
}
export function canonicalize(raw: Uint8Array): Uint8Array {
  const result = new TextEncoder().encode(render(parse(raw)));
  if (result.length > MAX_BYTES) fail('Limit');
  return result;
}
const kinds = ['action-intent', 'delegation-grant', 'policy-bundle', 'policy-activation', 'policy-decision', 'approval-record', 'execution-authorization', 'execution-admission', 'evidence-record', 'execution-receipt', 'log-checkpoint'];
export function objectDigest(kind: string, raw: Uint8Array): string {
  if (!kinds.includes(kind) && !['delegation-root-authority', 'delegation-agent-ceiling', 'delegation-state'].includes(kind)) fail('Domain');
  return 'sha256:' + createHash('sha256').update(`veraxiv:${kind}:v1\0`).update(canonicalize(raw)).digest('hex');
}
if (require.main === module) {
  try {
    const raw = readFileSync(0);
    process.stdout.write(process.argv[2] ? objectDigest(process.argv[2], raw) : canonicalize(raw));
  } catch (error) {
    process.stderr.write(JSON.stringify({ operation: 'contracts', code: error instanceof Invalid ? error.message : 'Json' }) + '\n');
    process.exitCode = 1;
  }
}
