import {spawn,spawnSync} from "node:child_process";
import {createHash} from "node:crypto";
import {mkdtempSync,rmSync,writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {readTenantTrust} from "./tenant-trust.js";
import {rejectDuplicateJsonKeys} from "./strict-json.js";
import type {TrustedControlContext} from "./policy-lifecycle.js";
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
export type OwnershipOperation="propose-console-ownership"|"accept-console-ownership";
function canonical(operation:OwnershipOperation,body:unknown){
 const binary=process.env.VERAXIV_CONSOLE_OWNERSHIP_REQUEST_BIN;
 if(!binary?.startsWith("/"))throw new Error("CONSOLE_OWNERSHIP_UNAVAILABLE");
 const input=Buffer.from(JSON.stringify(body));if(input.length>8192)throw new Error("INVALID_CONSOLE_OWNERSHIP");
 const result=spawnSync(binary,[operation],{input,encoding:null,timeout:2000,maxBuffer:8192,windowsHide:true,env:{PATH:process.env.PATH??"/usr/bin:/bin",LANG:"C",LC_ALL:"C"}});
 if(result.error||result.status!==0||result.stdout.length===0||result.stdout.length>8192)throw new Error("INVALID_CONSOLE_OWNERSHIP");
 const draft=new TextDecoder("utf-8",{fatal:true}).decode(result.stdout);rejectDuplicateJsonKeys(draft);
 return Object.freeze({draft,digest:`sha256:${createHash("sha256").update(result.stdout).digest("hex")}`});
}
export function canonicalOwnershipProposal(actor:TrustedControlContext,body:unknown){
 if(!id.test(actor.tenantId)||!id.test(actor.principalId)||!actor.roles.has("access_admin")||!actor.roles.has("console_reader"))throw new Error("FORBIDDEN");
 const result=canonical("propose-console-ownership",body);
 if(JSON.parse(result.draft).tenant_id!==actor.tenantId)throw new Error("INVALID_CONSOLE_OWNERSHIP");
 return Object.freeze({tenantId:actor.tenantId,actorPrincipalId:actor.principalId,operation:"propose-console-ownership" as const,authorization:"NONE" as const,...result});
}
/** Internal incoming-party intent; no console role/session is inferred. */
export function canonicalOwnershipAcceptance(tenant:string,transfer:string,key:string){
 if(!id.test(tenant)||!id.test(transfer)||!id.test(key))throw new Error("INVALID_CONSOLE_OWNERSHIP");
 return canonical("accept-console-ownership",{schema_version:"1.0",tenant_id:tenant,transfer_id:transfer,expected_version:1,idempotency_key:key});
}
export async function verifyConsoleOwnership(tenant:string,transfer:string,envelope:unknown){
 if(!id.test(tenant)||!id.test(transfer)||!envelope||typeof envelope!=="object"||Array.isArray(envelope))throw new Error("CONSOLE_OWNERSHIP_UNVERIFIED");
 const binary=process.env.VERAXIV_CONSOLE_OWNERSHIP_CHECK_BIN;
 const trust=readTenantTrust(tenant,"VERAXIV_CONSOLE_OWNERSHIP_TRUST_CONFIG","VERAXIV_CONSOLE_OWNERSHIP_TRUST_DIRECTORY");
 if(!binary?.startsWith("/")||!trust||trust.value.tenant_id!==tenant||trust.bytes.length>262144)throw new Error("CONSOLE_OWNERSHIP_UNVERIFIED");
 const input=Buffer.from(JSON.stringify(envelope));if(input.length>65536)throw new Error("CONSOLE_OWNERSHIP_UNVERIFIED");
 const directory=mkdtempSync(join(tmpdir(),"vrx-ownership-check-"));
 try{
  const path=join(directory,"trust.json");writeFileSync(path,trust.bytes,{mode:0o600,flag:"wx"});
  const output=await new Promise<Buffer>((resolve,reject)=>{
   const child=spawn(binary,[path,tenant,transfer],{stdio:["pipe","pipe","pipe"],windowsHide:true,env:{PATH:process.env.PATH??"/usr/bin:/bin",LANG:"C",LC_ALL:"C"}});
   let settled=false,length=0;const chunks:Buffer[]=[];
   const timer=setTimeout(fail,3000);
   function fail(){if(settled)return;settled=true;clearTimeout(timer);child.kill("SIGKILL");reject(new Error("CONSOLE_OWNERSHIP_UNVERIFIED"));}
   child.once("error",fail);child.stdin.once("error",fail);child.stderr.resume();
   child.stdout.on("data",(chunk:Buffer)=>{if(settled)return;length+=chunk.length;if(length>65536)return fail();chunks.push(Buffer.from(chunk));});
   child.once("close",code=>{if(settled)return;if(code!==0||length===0)return fail();settled=true;clearTimeout(timer);resolve(Buffer.concat(chunks));});child.stdin.end(input);
  });
  const source=new TextDecoder("utf-8",{fatal:true}).decode(output);rejectDuplicateJsonKeys(source);const facts=JSON.parse(source);
  if(!facts||Array.isArray(facts)||Object.keys(facts).length!==26||facts.tenant_id!==tenant||facts.kind!=="console-ownership-transfer"||facts.proposal?.transfer_id!==transfer)throw new Error("CONSOLE_OWNERSHIP_UNVERIFIED");
  return Object.freeze(facts as Readonly<Record<string,unknown>>);
 }finally{input.fill(0);rmSync(directory,{recursive:true,force:true});}
}
