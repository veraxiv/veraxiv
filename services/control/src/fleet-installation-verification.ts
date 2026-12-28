import {spawn} from 'node:child_process';
import {mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {readTenantTrust} from './tenant-trust.js';
import {rejectDuplicateJsonKeys} from './strict-json.js';
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
/** Independently pinned public producer subjects, never envelope-selected roots.
 * Historical signature facts do not establish current installation eligibility. */
export async function verifyFleetInstallation(tenant:string,witness:unknown){
 if(!id.test(tenant))throw Error('FLEET_INSTALLATION_UNVERIFIED');
 const binary=process.env.VERAXIV_FLEET_INSTALLATION_CHECK_BIN,trust=readTenantTrust(tenant,'VERAXIV_FLEET_INSTALLATION_TRUST_CONFIG','VERAXIV_FLEET_INSTALLATION_TRUST_DIRECTORY');
 if(!binary?.startsWith('/')||!trust||trust.value.tenant_id!==tenant||trust.bytes.length>262144)throw Error('FLEET_INSTALLATION_UNVERIFIED');
 const input=Buffer.from(JSON.stringify(witness));if(input.length>16384)throw Error('FLEET_INSTALLATION_UNVERIFIED');
 const directory=mkdtempSync(join(tmpdir(),'vrx-fleet-installation-'));
 try{
  const path=join(directory,'trust.json');writeFileSync(path,trust.bytes,{mode:0o600,flag:'wx'});
  const output=await new Promise<Buffer>((resolve,reject)=>{
   const child=spawn(binary,[path,tenant],{stdio:['pipe','pipe','pipe'],windowsHide:true,env:{PATH:process.env.PATH??'/usr/bin:/bin',LANG:'C',LC_ALL:'C'}});let settled=false,length=0;const chunks:Buffer[]=[];
   const timer=setTimeout(fail,3000);function fail(){if(settled)return;settled=true;clearTimeout(timer);child.kill('SIGKILL');reject(Error('FLEET_INSTALLATION_UNVERIFIED'));}
   child.once('error',fail);child.stdin.once('error',fail);child.stderr.resume();child.stdout.on('data',(chunk:Buffer)=>{if(settled)return;length+=chunk.length;if(length>16384)return fail();chunks.push(Buffer.from(chunk));});
   child.once('close',code=>{if(settled)return;if(code!==0||length===0)return fail();settled=true;clearTimeout(timer);resolve(Buffer.concat(chunks));});child.stdin.end(input);
  });
  const source=new TextDecoder('utf-8',{fatal:true}).decode(output);rejectDuplicateJsonKeys(source);const value=JSON.parse(source);
  if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).length!==2||!value.facts||typeof value.facts!=='object'||Array.isArray(value.facts)||Object.keys(value.facts).length!==20||value.facts.tenant_id!==tenant||value.facts.kind!=='fleet-policy-installation'||typeof value.witness_digest!=='string'||!/^sha256:[0-9a-f]{64}$/.test(value.witness_digest))throw Error('FLEET_INSTALLATION_UNVERIFIED');
  return Object.freeze({facts:Object.freeze(value.facts as Record<string,unknown>),digest:value.witness_digest as string});
 }finally{input.fill(0);rmSync(directory,{recursive:true,force:true});}
}
