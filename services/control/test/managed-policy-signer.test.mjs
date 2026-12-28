import test, { before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, realpathSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { RustManagedPolicySigner } from '../dist/managed-policy-signer.js';
let directory, executable;
before(()=>{
 directory=realpathSync(mkdtempSync(join(tmpdir(),'veraxiv-managed-child-')));
 executable=join(directory,'veraxiv-kms-policy-signer');
 // Only a process-boundary probe. This does not emulate KMS or claim signature evidence.
 writeFileSync(executable,`#!${process.execPath}
const allowed=['VERAXIV_RUNTIME_MODE','AWS_ROLE_ARN','AWS_WEB_IDENTITY_TOKEN_FILE','AWS_ROLE_SESSION_NAME','AWS_PROFILE','AWS_CONFIG_FILE','AWS_SHARED_CREDENTIALS_FILE'];const output={environment:Object.fromEntries(allowed.filter(key=>process.env[key]!==undefined).map(key=>[key,process.env[key]])),hasApiSecret:process.env.VERAXIV_API_SECRET!==undefined,configuration:process.argv[2]};process.stdin.resume();process.stdin.on('end',()=>process.stdout.write(JSON.stringify(output)));`,{mode:0o700});
});
after(()=>{if(directory)rmSync(directory,{recursive:true,force:true});});
const input={kind:'policy-bundle',tenant_id:'tenant-scoped',algorithm:'P256'};
async function probe(env) {const signer=new RustManagedPolicySigner(executable,directory,env);return JSON.parse(Buffer.from((await signer.sign('policy-bundle',input)).bytes).toString('utf8'));}
test('managed child is explicitly hosted and omits shared profile sentinel variables',async()=>{const output=await probe({});assert.deepEqual(output.environment,{VERAXIV_RUNTIME_MODE:'HOSTED_MANAGED'});assert.equal(output.configuration,join(directory,'tenant-scoped.json'));});
test('managed child forwards only explicitly configured federation and excludes API secrets',async()=>{const output=await probe({AWS_ROLE_ARN:'arn:aws:iam::123456789012:role/custodian',AWS_WEB_IDENTITY_TOKEN_FILE:'/run/workload-identity/token',AWS_ROLE_SESSION_NAME:'sandbox',VERAXIV_API_SECRET:'fixture-must-not-cross',VERAXIV_RUNTIME_MODE:'LOCAL'});assert.equal(output.environment.AWS_ROLE_ARN,'arn:aws:iam::123456789012:role/custodian');assert.equal(output.environment.AWS_WEB_IDENTITY_TOKEN_FILE,'/run/workload-identity/token');assert.equal(output.environment.VERAXIV_RUNTIME_MODE,'HOSTED_MANAGED');assert.equal(output.hasApiSecret,false);});
test('managed child refuses static credential presence including empty values',()=>{for(const name of ['AWS_ACCESS_KEY_ID','AWS_SECRET_ACCESS_KEY','AWS_SESSION_TOKEN'])for(const value of ['', 'synthetic'])assert.throws(()=>new RustManagedPolicySigner(executable,directory,{[name]:value}),/MANAGED_WORKLOAD_CREDENTIALS_REQUIRED/);});
test('managed child refuses developer profile and container identity paths',()=>{for(const name of ['AWS_PROFILE','AWS_DEFAULT_PROFILE','AWS_CONFIG_FILE','AWS_SHARED_CREDENTIALS_FILE','AWS_CONTAINER_CREDENTIALS_RELATIVE_URI','AWS_CONTAINER_CREDENTIALS_FULL_URI','AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE','AWS_CONTAINER_AUTHORIZATION_TOKEN'])assert.throws(()=>new RustManagedPolicySigner(executable,directory,{[name]:''}),/MANAGED_WORKLOAD_CREDENTIALS_REQUIRED/);});
test('managed child refuses every endpoint override prefix',()=>{for(const name of ['AWS_ENDPOINT_URL','AWS_ENDPOINT_URL_KMS','AWS_ENDPOINT_URL_STS'])assert.throws(()=>new RustManagedPolicySigner(executable,directory,{[name]:''}),/MANAGED_WORKLOAD_CREDENTIALS_REQUIRED/);});
test('managed child does not dispatch tenant path traversal or mismatched purpose',async()=>{const signer=new RustManagedPolicySigner(executable,directory,{});await assert.rejects(()=>signer.sign('policy-bundle',{...input,tenant_id:'../foreign'}),/SIGNER_SCOPE_INVALID/);await assert.rejects(()=>signer.sign('policy-activation',input),/SIGNER_SCOPE_INVALID/);});
