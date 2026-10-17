import {spawn} from "node:child_process";
import {mkdtempSync,rmSync,writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {readTenantTrust} from "./tenant-trust.js";
import {rejectDuplicateJsonKeys} from "./strict-json.js";
const identifier=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

/** Fixed operator-selected binaries and private snapshots. No request-selected
 * executable, credentials, trust roots or endpoint. No retry after failure. */
async function native(variable:string,snapshot:Uint8Array,input:unknown,args:readonly string[],limit:number){
 const binary=process.env[variable];if(!binary?.startsWith("/"))throw new Error("RUNTIME_CONFIGURATION_UNAVAILABLE");
 const directory=mkdtempSync(join(tmpdir(),"veraxiv-runtime-config-"));
 const payload=Buffer.from(input===undefined?"":JSON.stringify(input));
 try{
  if(payload.length>32_768)throw new Error("INVALID_RUNTIME_CONFIGURATION");
  const path=join(directory,"snapshot.json");writeFileSync(path,snapshot,{mode:0o600,flag:"wx"});
  const output=await new Promise<Buffer>((resolve,reject)=>{
   const child=spawn(binary,[path,...args],{stdio:[input===undefined?"ignore":"pipe","pipe","pipe"],windowsHide:true,
    env:{PATH:process.env.PATH??"/usr/bin:/bin",LANG:"C",LC_ALL:"C"}});
   let settled=false;let length=0;const chunks:Buffer[]=[];
   const timer=setTimeout(fail,3000);
   function fail(){if(settled)return;settled=true;clearTimeout(timer);child.kill("SIGKILL");reject(new Error("RUNTIME_CONFIGURATION_UNVERIFIED"));}
   child.once("error",fail);child.stdin?.once("error",fail);child.stderr!.resume();
   child.stdout!.on("data",(chunk:Buffer)=>{if(settled)return;length+=chunk.length;if(length>limit)return fail();chunks.push(Buffer.from(chunk));});
   child.once("close",code=>{if(settled)return;if(code!==0||length===0)return fail();settled=true;clearTimeout(timer);resolve(Buffer.concat(chunks));});
   child.stdin?.end(payload);
  });
  const source=new TextDecoder("utf-8",{fatal:true}).decode(output);rejectDuplicateJsonKeys(source);
  const value:unknown=JSON.parse(source);
  if(!value||typeof value!=="object"||Array.isArray(value))throw new Error("RUNTIME_CONFIGURATION_UNVERIFIED");
  return {source,value:value as Record<string,unknown>};
 }finally{payload.fill(0);rmSync(directory,{recursive:true,force:true});}
}
export async function runtimeProfiles(tenant:string){
 if(!identifier.test(tenant))throw new Error("INVALID_RUNTIME_CONFIGURATION");
 const catalog=readTenantTrust(tenant,"VERAXIV_RUNTIME_PROFILE_CONFIG","VERAXIV_RUNTIME_PROFILE_DIRECTORY");
 const value=catalog?.value;
 if(!value||Object.keys(value).length!==2||value.tenant_id!==tenant||!Array.isArray(value.profiles)
  ||value.profiles.length===0||value.profiles.length>100)throw new Error("RUNTIME_CONFIGURATION_UNAVAILABLE");
 const seen=new Set<string>();const profiles:Readonly<{profile:Record<string,unknown>;profileDigest:string}>[]=[];
 for(const candidate of value.profiles){
  const checked=await native("VERAXIV_RUNTIME_CONFIGURATION_REQUEST_BIN",Buffer.from(JSON.stringify(candidate)),undefined,["profile"],16_384);
  const profile=checked.value.profile as Record<string,unknown>;
  if(Object.keys(checked.value).length!==2||!profile||typeof profile!=="object"||Array.isArray(profile)||profile.tenant_id!==tenant
   ||typeof profile.profile_id!=="string"||!identifier.test(profile.profile_id)||seen.has(profile.profile_id)
   ||typeof checked.value.profile_digest!=="string"||!/^sha256:[0-9a-f]{64}$/.test(checked.value.profile_digest))throw new Error("RUNTIME_CONFIGURATION_UNVERIFIED");
  seen.add(profile.profile_id);profiles.push(Object.freeze({profile:Object.freeze(profile),profileDigest:checked.value.profile_digest}));
 }
 return Object.freeze(profiles);
}
export async function canonicalRuntimeConfiguration(tenant:string,draft:unknown){
 if(!draft||typeof draft!=="object"||Array.isArray(draft))throw new Error("INVALID_RUNTIME_CONFIGURATION");
 const value=draft as Record<string,unknown>;
 const profile=(await runtimeProfiles(tenant)).find(entry=>entry.profile.profile_id===value.profile_id);
 if(!profile||value.tenant_id!==tenant)throw new Error("INVALID_RUNTIME_CONFIGURATION");
 return native("VERAXIV_RUNTIME_CONFIGURATION_REQUEST_BIN",Buffer.from(JSON.stringify(profile.profile)),draft,[],8192);
}
export async function verifyRuntimeConfiguration(tenant:string,profile:string,envelope:unknown):Promise<Readonly<Record<string,unknown> & {witness_digest:string}>>{
 if(!identifier.test(tenant)||!identifier.test(profile))throw new Error("RUNTIME_CONFIGURATION_UNVERIFIED");
 const roots=readTenantTrust(tenant,"VERAXIV_RUNTIME_CONFIGURATION_TRUST_CONFIG","VERAXIV_RUNTIME_CONFIGURATION_TRUST_DIRECTORY");
 if(!roots||roots.value.tenant_id!==tenant||roots.bytes.length>262_144)throw new Error("RUNTIME_CONFIGURATION_UNVERIFIED");
 const checked=await native("VERAXIV_RUNTIME_CONFIGURATION_CHECK_BIN",roots.bytes,envelope,[tenant,profile],32_768);
 const facts=checked.value.facts as Record<string,unknown>;
 if(Object.keys(checked.value).length!==2||!facts||typeof facts!=="object"||Array.isArray(facts)||Object.keys(facts).length!==19||facts.tenant_id!==tenant
  ||(facts.profile as Record<string,unknown>)?.profile_id!==profile||typeof checked.value.witness_digest!=="string"
  ||!/^sha256:[0-9a-f]{64}$/.test(checked.value.witness_digest))throw new Error("RUNTIME_CONFIGURATION_UNVERIFIED");
 return Object.freeze({...facts,witness_digest:checked.value.witness_digest});
}
