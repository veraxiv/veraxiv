import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, realpathSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { resolve, join } from 'node:path';
const root = resolve(import.meta.dirname, '../../..');
const binary = join(root, 'services/control/signer/target/debug/veraxiv-kms-scoped-signer');
let directory, publicKey, template;
before(() => {
  directory = realpathSync(mkdtempSync(join(tmpdir(), 'veraxiv-scoped-kms-')));
  const privatePath = join(directory, 'fixture.pem');
  const generated = spawnSync('openssl', ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', privatePath], { encoding:'utf8', timeout:10000 });
  assert.equal(generated.status, 0, 'fixture key generation must succeed');
  const exported = spawnSync('openssl', ['ec', '-in', privatePath, '-pubout', '-conv_form', 'uncompressed', '-outform', 'DER'], { timeout:10000 });
  assert.equal(exported.status, 0, 'fixture public key export must succeed');
  const sec1 = exported.stdout.subarray(-65); assert.equal(sec1[0], 4); publicKey = sec1.toString('base64url');
  const vectors = JSON.parse(readFileSync(join(root, 'packages/contracts/fixtures/signatures/vectors.json'), 'utf8'));
  template = vectors.vectors.find(vector => vector.algorithm === 'P256').envelope.payload;
});
after(() => { if(directory) rmSync(directory, {recursive:true, force:true}); });
function profile() { return { schema_version:'1.0', tenant_id:'fixture-tenant', issuer:'fixture-log', region:'us-east-1', p256_enabled:true, keys:[{
  kind:'log-checkpoint', key_id:'managed-current', key_arn:'arn:aws:kms:us-east-1:123456789012:key/00000000-0000-0000-0000-000000000001', public_key:publicKey,
  not_before:new Date(Date.now()-60000).toISOString(), not_after:new Date(Date.now()+600000).toISOString(), retired_at:null, invalid_from:null, entire_history_invalid:false
}] }; }
function payload() { return {...template, key_id:'managed-current', issued_at:new Date().toISOString()}; }
function invoke(config, input, args=[]) {
  const path=join(directory,'profile.json'); writeFileSync(path,JSON.stringify(config),{mode:0o600});
  const env = Object.fromEntries(Object.entries(process.env).filter(([name])=>!name.startsWith('AWS_') && !name.startsWith('VERAXIV_')));
  // Sentinel endpoint must be rejected, never contacted. Prevents credential discovery on every case.
  env.AWS_ENDPOINT_URL='https://must-not-contact.invalid'; env.VERAXIV_RUNTIME_MODE='HOSTED_MANAGED';
  return spawnSync(binary,[path,...args],{input:input===undefined?undefined:JSON.stringify(input),encoding:'utf8',env,timeout:10000});
}
function refused(result, code) { assert.equal(result.status,1);assert.equal(result.stdout,'');assert.match(result.stderr,new RegExp(code));assert.equal(result.error,undefined); }
test('scoped KMS CLI publishes only independent public history without remote calls',()=>{
 const result=invoke(profile(),undefined,['--public-metadata']);assert.equal(result.status,0);const output=JSON.parse(result.stdout);assert.equal(output.tenant_id,'fixture-tenant');assert.equal(output.keys[0].public_key,publicKey);assert.equal(output.purpose,'log-checkpoint');assert.ok(!result.stdout.includes('key_arn'));assert.ok(!result.stdout.includes('PRIVATE KEY'));
});
test('scoped KMS CLI rejects mismatched tenant issuer and algorithm before custody',()=>{for(const [field,value] of [['tenant_id','other-tenant'],['issuer','other-issuer'],['algorithm','Ed25519']]){refused(invoke(profile(),{...payload(),[field]:value}),'PAYLOAD_TRUST_MISMATCH');}});
test('scoped KMS CLI cannot select unconfigured purpose or key from payload',()=>{for(const field of ['kind','key_id'])refused(invoke(profile(),{...payload(),[field]:'unconfigured'}),'CUSTODY_KEY_NOT_CONFIGURED');});
test('scoped KMS CLI refuses retired invalidated and expired current roots',()=>{for(const field of ['retired_at','invalid_from','not_after','entire_history_invalid']){const config=profile();config.keys[0][field]=field==='entire_history_invalid'?true:new Date(Date.now()-1000).toISOString();refused(invoke(config,payload()),'CUSTODY_KEY_INACTIVE');}});
test('scoped KMS CLI rejects stale future malformed and extra-authority inputs',()=>{for(const offset of [-60000,60000])refused(invoke(profile(),{...payload(),issued_at:new Date(Date.now()+offset).toISOString()}),'SIGN_ISSUANCE');refused(invoke(profile(),{...payload(),permissions:['ALLOW']}),'PAYLOAD_TRUST_MISMATCH');refused(invoke(profile(),{...payload(),issued_at:'invalid'}),'SIGN_ISSUANCE');});
test('valid scoped input still refuses endpoint override without software fallback',()=>{refused(invoke(profile(),payload()),'KMS_ENDPOINT_OVERRIDE_FORBIDDEN');});
