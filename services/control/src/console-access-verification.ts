import {spawn} from "node:child_process";
import {mkdtempSync,rmSync,writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {TextDecoder} from "node:util";
import {readTenantTrust} from "./tenant-trust.js";
import {rejectDuplicateJsonKeys} from "./strict-json.js";
import type {Role} from "./policy-lifecycle.js";

const managedRoles=new Set<Role>(["policy_author","policy_reviewer","policy_publisher","policy_operator",
  "console_reader","incident_responder","operational_ingestor","privacy_admin","identity_admin","billing_admin"]);
const identifier=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
export type ConsoleEpochVerifier=(tenant:string,principal:string,epochs:unknown)=>Promise<readonly Role[]>;
export type ConsoleRootVerifier=(tenant:string,principal:string,issuer:string,subject:string,candidate:unknown)=>Promise<readonly Role[]>;

/** No envelope-supplied roots, inferred trust, cached permissions or retries.
 * Returned roles still require a current server-resolved directory association. */
async function nativeCheck(tenant:string,principal:string,payload:unknown,mode:"epochs"|"witnesses"|"root") {
  if (!identifier.test(tenant)||!identifier.test(principal)||(mode!=="root"&&(!Array.isArray(payload)||payload.length>(mode==="epochs"?10:32))))
    throw new Error("CONSOLE_ACCESS_UNVERIFIED");
  const binary=process.env.VERAXIV_CONSOLE_ACCESS_CHECK_BIN;
  if (!binary?.startsWith("/")) throw new Error("CONSOLE_ACCESS_UNVERIFIED");
  const trust=mode==="root"
    ?readTenantTrust(tenant,"VERAXIV_CONSOLE_ROOT_TRUST_CONFIG","VERAXIV_CONSOLE_ROOT_TRUST_DIRECTORY")
    :readTenantTrust(tenant,"VERAXIV_CONSOLE_ACCESS_TRUST_CONFIG","VERAXIV_CONSOLE_ACCESS_TRUST_DIRECTORY");
  if (!trust||trust.value.tenant_id!==tenant||trust.bytes.length>262_144)
    throw new Error("CONSOLE_ACCESS_UNVERIFIED");
  const input=Buffer.from(JSON.stringify(payload));
  if (input.length>(mode==="epochs"?147_456:mode==="root"?278_528:524_288)) throw new Error("CONSOLE_ACCESS_UNVERIFIED");
  const directory=mkdtempSync(join(tmpdir(),"veraxiv-console-access-"));
  try {
    const path=join(directory,"trust.json");
    writeFileSync(path,trust.bytes,{mode:0o600,flag:"wx"});
    const output=await new Promise<Buffer>((resolve,reject)=>{
      const child=spawn(binary,[path,tenant,principal,...(mode!=="epochs"?[mode]:[])],{stdio:["pipe","pipe","pipe"],windowsHide:true,
        env:{PATH:process.env.PATH??"/usr/bin:/bin",LANG:"C",LC_ALL:"C"}});
      let settled=false;let length=0;const chunks:Buffer[]=[];
      const timer=setTimeout(()=>fail(),3_000);
      function fail(){if(settled)return;settled=true;clearTimeout(timer);child.kill("SIGKILL");reject(new Error("CONSOLE_ACCESS_UNVERIFIED"));}
      child.once("error",fail);child.stdin.once("error",fail);child.stderr.resume();
      child.stdout.on("data",(chunk:Buffer)=>{if(settled)return;length+=chunk.length;if(length>131_072)return fail();chunks.push(Buffer.from(chunk));});
      child.once("close",(code)=>{if(settled)return;if(code!==0||length===0)return fail();settled=true;clearTimeout(timer);resolve(Buffer.concat(chunks));});
      child.stdin.end(input);
    });
    const source=new TextDecoder("utf-8",{fatal:true}).decode(output);
    rejectDuplicateJsonKeys(source);
    const result:unknown=JSON.parse(source);
    if(!result||typeof result!=="object"||Array.isArray(result))throw new Error("CONSOLE_ACCESS_UNVERIFIED");
    const value=result as Record<string,unknown>;
    if(Object.keys(value).length!==(mode==="root"?4:3)||value.tenant_id!==tenant||value.principal_id!==principal)
      throw new Error("CONSOLE_ACCESS_UNVERIFIED");
    return value;
  } finally {input.fill(0);rmSync(directory,{recursive:true,force:true});}
}
export async function verifyConsoleRootReference(tenant:string,principal:string,issuer:string,subject:string,candidate:unknown){
  if(!candidate||typeof candidate!=="object"||Array.isArray(candidate))throw new Error("CONSOLE_ACCESS_UNVERIFIED");
  const row=candidate as Record<string,unknown>;
  if(![7,8].includes(Object.keys(row).length)||(Object.keys(row).length===8&&(!Number.isSafeInteger(row.root_ordinal)||Number(row.root_ordinal)<0))||row.tenant_id!==tenant||row.principal_id!==principal
    ||row.identity_issuer!==issuer||row.identity_subject!==subject||typeof row.organization_id!=="string"
    ||!identifier.test(row.organization_id)||!Number.isSafeInteger(row.identity_generation)||Number(row.identity_generation)<1)
    throw new Error("CONSOLE_ACCESS_UNVERIFIED");
  const value=await nativeCheck(tenant,principal,candidate,"root");
  if(!Array.isArray(value.roles)||value.roles.length!==2||value.roles[0]!=="access_admin"||value.roles[1]!=="console_reader")
    throw new Error("CONSOLE_ACCESS_UNVERIFIED");
  if(typeof value.root_digest!=="string"||!/^sha256:[0-9a-f]{64}$/.test(value.root_digest))throw new Error("CONSOLE_ACCESS_UNVERIFIED");
  return Object.freeze({roles:Object.freeze(["access_admin","console_reader"] as Role[]),digest:value.root_digest});
}
export const verifyConsoleRoot:ConsoleRootVerifier=async(tenant,principal,issuer,subject,candidate)=>
  (await verifyConsoleRootReference(tenant,principal,issuer,subject,candidate)).roles;
export const verifyConsoleEpochs:ConsoleEpochVerifier=async(tenant,principal,epochs)=>{
  if(!identifier.test(tenant)||!identifier.test(principal)||!Array.isArray(epochs)||epochs.length>10)throw new Error("CONSOLE_ACCESS_UNVERIFIED");
  if(epochs.length===0)return Object.freeze([]);
  const value=await nativeCheck(tenant,principal,epochs,"epochs");
  if(!Array.isArray(value.roles)||value.roles.length>10||new Set(value.roles).size!==value.roles.length
    ||value.roles.some((role)=>typeof role!=="string"||!managedRoles.has(role as Role)))throw new Error("CONSOLE_ACCESS_UNVERIFIED");
  return Object.freeze(value.roles as Role[]);
};
export async function verifyConsoleAccessWitnesses(tenant:string,principal:string,envelopes:unknown):Promise<readonly Readonly<Record<string,unknown>>[]> {
  if(!Array.isArray(envelopes)||envelopes.length===0||envelopes.length>32)throw new Error("CONSOLE_ACCESS_UNVERIFIED");
  const value=await nativeCheck(tenant,principal,envelopes,"witnesses");
  if(!Array.isArray(value.witnesses)||value.witnesses.length!==envelopes.length
    ||value.witnesses.some(witness=>!witness||typeof witness!=="object"||Array.isArray(witness)||Object.keys(witness).length!==21))throw new Error("CONSOLE_ACCESS_UNVERIFIED");
  return Object.freeze(value.witnesses.map(witness=>Object.freeze(witness as Record<string,unknown>)));
}
