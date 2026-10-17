import {spawn,spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import type {TrustedControlContext} from './policy-lifecycle.js';
import {rejectDuplicateJsonKeys} from './strict-json.js';
import {mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {readTenantTrust} from './tenant-trust.js';
import type {BrowserRetirementConfirmation} from './browser-session-store.js';
import {canonicalJson} from './decision-inventory.js';
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
/** Canonical intent only; original MFA/current native role still authorizes. */
export function canonicalOrganizationRetirement(actor:TrustedControlContext,body:unknown){
 if(!id.test(actor.tenantId)||!id.test(actor.principalId)||!actor.roles.has('identity_admin'))throw Error('FORBIDDEN');
 const binary=process.env.VERAXIV_ORGANIZATION_RETIREMENT_REQUEST_BIN,input=Buffer.from(JSON.stringify(body));if(!binary?.startsWith('/')||input.length>4096)throw Error('ORGANIZATION_RETIREMENT_UNAVAILABLE');
 const output=spawnSync(binary,[],{input,encoding:null,timeout:2000,maxBuffer:4096,windowsHide:true,env:{PATH:process.env.PATH??'/usr/bin:/bin',LANG:'C',LC_ALL:'C'}});if(output.error||output.status!==0||!output.stdout.length)throw Error('INVALID_ORGANIZATION_RETIREMENT');
 const draft=new TextDecoder('utf-8',{fatal:true}).decode(output.stdout);rejectDuplicateJsonKeys(draft);if(JSON.parse(draft).tenant_id!==actor.tenantId)throw Error('INVALID_ORGANIZATION_RETIREMENT');
 return Object.freeze({tenantId:actor.tenantId,actorPrincipalId:actor.principalId,operation:'retire-organization' as const,authorization:'NONE' as const,draft,digest:`sha256:${createHash('sha256').update(output.stdout).digest('hex')}`});
}

export async function verifyOrganizationRetirement(tenant:string,organization:string,witness:unknown){
 if(!id.test(tenant)||!id.test(organization))throw Error('ORGANIZATION_RETIREMENT_UNVERIFIED');
 const binary=process.env.VERAXIV_ORGANIZATION_RETIREMENT_CHECK_BIN,trust=readTenantTrust(tenant,'VERAXIV_ORGANIZATION_RETIREMENT_TRUST_CONFIG','VERAXIV_ORGANIZATION_RETIREMENT_TRUST_DIRECTORY');
 if(!binary?.startsWith('/')||!trust||trust.value.tenant_id!==tenant||trust.bytes.length>262144)throw Error('ORGANIZATION_RETIREMENT_UNVERIFIED');
 const input=Buffer.from(JSON.stringify(witness));if(input.length>16384)throw Error('ORGANIZATION_RETIREMENT_UNVERIFIED');
 const directory=mkdtempSync(join(tmpdir(),'vrx-organization-retirement-'));
 try{
  const path=join(directory,'trust.json');writeFileSync(path,trust.bytes,{mode:0o600,flag:'wx'});
  const output=await new Promise<Buffer>((resolve,reject)=>{
   const child=spawn(binary,[path,tenant,organization],{stdio:['pipe','pipe','pipe'],windowsHide:true,env:{PATH:process.env.PATH??'/usr/bin:/bin',LANG:'C',LC_ALL:'C'}});let settled=false,length=0;const chunks:Buffer[]=[];
   const timer=setTimeout(fail,3000);function fail(){if(settled)return;settled=true;clearTimeout(timer);child.kill('SIGKILL');reject(Error('ORGANIZATION_RETIREMENT_UNVERIFIED'));}
   child.once('error',fail);child.stdin.once('error',fail);child.stderr.resume();child.stdout.on('data',(chunk:Buffer)=>{if(settled)return;length+=chunk.length;if(length>16384)return fail();chunks.push(Buffer.from(chunk));});
   child.once('close',code=>{if(settled)return;if(code!==0||length===0)return fail();settled=true;clearTimeout(timer);resolve(Buffer.concat(chunks));});child.stdin.end(input);
  });
  const source=new TextDecoder('utf-8',{fatal:true}).decode(output);rejectDuplicateJsonKeys(source);const value=JSON.parse(source);
  if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).length!==24||value.tenant_id!==tenant||value.organization_id!==organization||value.kind!=='organization-retirement')throw Error('ORGANIZATION_RETIREMENT_UNVERIFIED');
  return Object.freeze(value as Readonly<Record<string,unknown>>);
 }finally{input.fill(0);rmSync(directory,{recursive:true,force:true});}
}
/** Historical exact outcome only; no current role or reactivation is inferred. */
export async function confirmOrganizationRetirement(record:BrowserRetirementConfirmation,issuer:string,subject:string){
 if(!record||Object.keys(record).length!==7||!id.test(record.tenantId)||!id.test(record.organizationId)||!id.test(record.actorPrincipalId)||typeof record.draft!=='string'||Buffer.byteLength(record.draft)>4096
   ||`sha256:${createHash('sha256').update(record.draft).digest('hex')}`!==record.digest)throw Error('ORGANIZATION_RETIREMENT_UNVERIFIED');
 const facts=await verifyOrganizationRetirement(record.tenantId,record.organizationId,record.witness);
 if(facts.actor_principal_id!==record.actorPrincipalId||facts.actor_identity_issuer!==issuer||facts.actor_identity_subject!==subject||facts.request_digest!==record.digest||canonicalJson(facts.request)!==record.draft
   ||`sha256:${createHash('sha256').update(canonicalJson(record.witness)).digest('hex')}`!==record.witnessDigest)throw Error('ORGANIZATION_RETIREMENT_UNVERIFIED');
 return Object.freeze({tenantId:record.tenantId,organizationId:record.organizationId,actorPrincipalId:record.actorPrincipalId,eventId:facts.event_id,version:facts.version,identityGeneration:facts.identity_generation,revokedPrincipals:facts.revoked_principals,witnessDigest:record.witnessDigest,status:'REVOKED',verification:'NATIVE_VERIFIED_HUMAN_RETIREMENT',retention:'EVIDENCE_RETAINED',authority:'NONE'});
}
