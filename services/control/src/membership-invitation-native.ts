import {spawn,spawnSync} from "node:child_process";
import {createHash} from "node:crypto";
import {mkdtempSync,rmSync,writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {readTenantTrust} from "./tenant-trust.js";
import {rejectDuplicateJsonKeys} from "./strict-json.js";
import type {TrustedControlContext} from "./policy-lifecycle.js";
export type InvitationOperation="create-membership-invitation"|"revoke-membership-invitation";
export function canonicalInvitationAcceptance(tenant:string,invitationId:string,idempotencyKey:string){
 if(!identifier.test(tenant)||!identifier.test(invitationId)||!identifier.test(idempotencyKey))throw new Error("INVALID_MEMBERSHIP_INVITATION");
 const binary=process.env.VERAXIV_MEMBERSHIP_INVITATION_REQUEST_BIN;if(!binary?.startsWith("/"))throw new Error("MEMBERSHIP_INVITATION_UNAVAILABLE");
 const result=spawnSync(binary,["accept-membership-invitation"],{input:Buffer.from(JSON.stringify({schema_version:"1.0",tenant_id:tenant,invitation_id:invitationId,expected_version:1,idempotency_key:idempotencyKey})),encoding:null,timeout:2000,maxBuffer:4096,windowsHide:true,env:{PATH:process.env.PATH??"/usr/bin:/bin",LANG:"C",LC_ALL:"C"}});
 if(result.error||result.status!==0||result.stdout.length===0||result.stdout.length>4096)throw new Error("INVALID_MEMBERSHIP_INVITATION");
 return Object.freeze({draft:new TextDecoder("utf-8",{fatal:true}).decode(result.stdout),digest:`sha256:${createHash("sha256").update(result.stdout).digest("hex")}`});
}
const identifier=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
export function canonicalInvitationDraft(actor:TrustedControlContext,operation:InvitationOperation,draft:unknown){
 if(!identifier.test(actor.tenantId)||!identifier.test(actor.principalId)||!actor.roles.has("access_admin")||!actor.roles.has("console_reader"))throw new Error("FORBIDDEN");
 const binary=process.env.VERAXIV_MEMBERSHIP_INVITATION_REQUEST_BIN;
 if(!binary?.startsWith("/"))throw new Error("MEMBERSHIP_INVITATION_UNAVAILABLE");
 const input=Buffer.from(JSON.stringify(draft));if(input.length>8192)throw new Error("INVALID_MEMBERSHIP_INVITATION");
 const result=spawnSync(binary,[operation],{input,encoding:null,timeout:2000,maxBuffer:8192,windowsHide:true,env:{PATH:process.env.PATH??"/usr/bin:/bin",LANG:"C",LC_ALL:"C"}});
 if(result.error||result.status!==0||result.stdout.length===0||result.stdout.length>8192)throw new Error("INVALID_MEMBERSHIP_INVITATION");
 const source=new TextDecoder("utf-8",{fatal:true}).decode(result.stdout);rejectDuplicateJsonKeys(source);
 if(JSON.parse(source).tenant_id!==actor.tenantId)throw new Error("INVALID_MEMBERSHIP_INVITATION");
 return Object.freeze({tenantId:actor.tenantId,actorPrincipalId:actor.principalId,operation,authorization:"NONE" as const,draft:source,digest:`sha256:${createHash("sha256").update(result.stdout).digest("hex")}`});
}
export async function verifyMembershipInvitation(tenant:string,invitation:string,envelope:unknown){
 if(!identifier.test(tenant)||!identifier.test(invitation)||!envelope||typeof envelope!=="object"||Array.isArray(envelope))throw new Error("MEMBERSHIP_INVITATION_UNVERIFIED");
 const binary=process.env.VERAXIV_MEMBERSHIP_INVITATION_CHECK_BIN;
 const trust=readTenantTrust(tenant,"VERAXIV_MEMBERSHIP_INVITATION_TRUST_CONFIG","VERAXIV_MEMBERSHIP_INVITATION_TRUST_DIRECTORY");
 if(!binary?.startsWith("/")||!trust||trust.value.tenant_id!==tenant||trust.bytes.length>262144)throw new Error("MEMBERSHIP_INVITATION_UNVERIFIED");
 const input=Buffer.from(JSON.stringify(envelope));if(input.length>16384)throw new Error("MEMBERSHIP_INVITATION_UNVERIFIED");
 const directory=mkdtempSync(join(tmpdir(),"vrx-invitation-check-"));
 try{
  const path=join(directory,"trust.json");writeFileSync(path,trust.bytes,{mode:0o600,flag:"wx"});
  const output=await new Promise<Buffer>((resolve,reject)=>{
   const child=spawn(binary,[path,tenant,invitation],{stdio:["pipe","pipe","pipe"],windowsHide:true,env:{PATH:process.env.PATH??"/usr/bin:/bin",LANG:"C",LC_ALL:"C"}});
   let settled=false,length=0;const chunks:Buffer[]=[];
   const timer=setTimeout(fail,3000);
   function fail(){if(settled)return;settled=true;clearTimeout(timer);child.kill("SIGKILL");reject(new Error("MEMBERSHIP_INVITATION_UNVERIFIED"));}
   child.once("error",fail);child.stdin.once("error",fail);child.stderr.resume();
   child.stdout.on("data",(chunk:Buffer)=>{length+=chunk.length;if(length>16384)return fail();chunks.push(Buffer.from(chunk));});
   child.once("close",code=>{if(settled)return;if(code!==0||length===0)return fail();settled=true;clearTimeout(timer);resolve(Buffer.concat(chunks));});child.stdin.end(input);
  });
  const source=new TextDecoder("utf-8",{fatal:true}).decode(output);rejectDuplicateJsonKeys(source);const facts=JSON.parse(source);
  if(!facts||Array.isArray(facts)||Object.keys(facts).length!==23||facts.tenant_id!==tenant||facts.kind!=="console-membership-invitation"||facts.invitation?.invitation_id!==invitation)throw new Error("MEMBERSHIP_INVITATION_UNVERIFIED");
  return Object.freeze(facts as Readonly<Record<string,unknown>>);
 }finally{input.fill(0);rmSync(directory,{recursive:true,force:true});}
}
