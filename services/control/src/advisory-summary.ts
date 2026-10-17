import {createHash} from "node:crypto";
import {spawn} from "node:child_process";
import {TextDecoder} from "node:util";
import type {OperationalConsoleService} from "./operations.js";
import type {TrustedControlContext} from "./policy-lifecycle.js";
import type {RuntimeConfigurationAdministration} from "./runtime-configuration-administration.js";
import {readTenantTrust} from "./tenant-trust.js";
import {rejectDuplicateJsonKeys} from "./strict-json.js";
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
/** Advisory output is ephemeral, explicitly unverified, and never inserted into
 * evidence, policy, approval, authorization or reconciliation tables. */
export class AdvisorySummaryService {
 private pending=0;
 constructor(private readonly operations:OperationalConsoleService,private readonly configuration:RuntimeConfigurationAdministration,
  private readonly transport?: (config:Record<string,unknown>,frame:Buffer)=>Promise<Buffer>){}
 private async current(actor:TrustedControlContext){
   const config=readTenantTrust(actor.tenantId,"VERAXIV_ADVISORY_CONFIG","VERAXIV_ADVISORY_DIRECTORY")?.value;
   if(!config||Object.keys(config).sort().join(",")!=="peer_uid,profile_id,provider_id,provider_model,provider_version,schema_version,socket_gid,socket_path,tenant_id"
    ||config.schema_version!=="1.0"||config.tenant_id!==actor.tenantId
    ||![config.profile_id,config.provider_id,config.provider_version].every(value=>typeof value==="string"&&id.test(value))
    ||typeof config.provider_model!=="string"||config.provider_model.length>128
    ||typeof config.socket_path!=="string"||!config.socket_path.startsWith("/")
    ||!Number.isSafeInteger(config.peer_uid)||Number(config.peer_uid)<1||Number(config.peer_uid)>4294967295
    ||!Number.isSafeInteger(config.socket_gid)||Number(config.socket_gid)<1||Number(config.socket_gid)>4294967295)throw new Error("ADVISORY_UNAVAILABLE");
   const inventory=await this.configuration.inventory(actor);
   const current=inventory.profiles.find(entry=>entry.profile.profile_id===config.profile_id);
   const desired=current?.desired?.facts;
   const configured=desired?.configuration;
   if(!current||current.profileChanged||current.profile.category!=="ADVISORY_SUMMARY"||current.profile.implementation!=="GENERAL_LLM_SUMMARY"
    ||current.profile.provider_id!==config.provider_id||current.profile.provider_model!==config.provider_model||current.profile.provider_version!==config.provider_version
    ||!desired||!configured||typeof configured!=="object"||Array.isArray(configured)||(configured as Record<string,unknown>).enabled!==true)throw new Error("ADVISORY_UNAVAILABLE");
   return {config,current,desired};
 }
 async probeModel(actor:TrustedControlContext,profileId:string,localOnly=false){
  if(!actor.roles.has("console_reader")||!id.test(actor.tenantId)||!id.test(profileId))throw new Error("FORBIDDEN");
  if(this.pending>=2)throw new Error("ADVISORY_UNAVAILABLE");
  this.pending++;
  try{
   const {config}=await this.current(actor);
   if(config.profile_id!==profileId||typeof config.provider_model!=="string"
    ||!(config.provider_model.startsWith("ollama/")||config.provider_model.startsWith("gpt-"))
    ||(localOnly&&!config.provider_model.startsWith("ollama/")))throw new Error("ADVISORY_UNAVAILABLE");
   const raw=await this.query(config,Buffer.from(JSON.stringify({schema_version:"1.0",operation:"probe-model-health"})),true);
   const text=new TextDecoder("utf-8",{fatal:true}).decode(raw);rejectDuplicateJsonKeys(text);
   const value=JSON.parse(text) as Record<string,unknown>;
   if(Object.keys(value).sort().join(",")!=="recorded,status"||!["AVAILABLE","UNAVAILABLE","DEGRADED","UNKNOWN"].includes(String(value.status))
    ||value.recorded!==(value.status!=="UNKNOWN"))throw new Error("ADVISORY_UNAVAILABLE");
   return {tenantId:actor.tenantId,profileId,recorded:value.recorded,status:value.status};
  }finally{this.pending--;}
 }
 async summarize(actor:TrustedControlContext,actionId:string,expectedVersion:unknown,expectedDigest:unknown){
  if(!actor.roles.has("console_reader")||!id.test(actor.tenantId)||!id.test(actionId))throw new Error("FORBIDDEN");
  if(this.pending>=2)throw new Error("ADVISORY_UNAVAILABLE");
  if(!Number.isSafeInteger(expectedVersion)||Number(expectedVersion)<1||typeof expectedDigest!=="string"||!/^sha256:[0-9a-f]{64}$/.test(expectedDigest))throw new Error("INVALID_ADVISORY_SOURCE");
  this.pending++;
  try{
   const {config,current,desired}=await this.current(actor);
   const action=await this.operations.action(actor,actionId);
   if(action.version!==expectedVersion||action.actionDigest!==expectedDigest)throw new Error("ADVISORY_SOURCE_CHANGED");
   const source={action_id:action.actionId,action_digest:action.actionDigest,decision:action.decision,execution:action.execution,reconciliation:action.reconciliation,
    assurance:action.assurance,receipt_status:action.receiptStatus,log_status:action.logStatus,reason_codes:action.reasonCodes};
   const canonical=JSON.stringify(Object.fromEntries(Object.entries(source).sort(([a],[b])=>a<b?-1:a>b?1:0)));
   const digest=`sha256:${createHash("sha256").update(canonical).digest("hex")}`;
   const frame=Buffer.from(JSON.stringify({schema_version:"1.0",tenant_id:actor.tenantId,source,source_digest:digest,deadline_ms:30000}));
   let raw:Buffer;
   try{raw=await (this.transport ? this.transport(config,frame) : this.query(config,frame));}finally{frame.fill(0);}
   const text=new TextDecoder("utf-8",{fatal:true}).decode(raw);rejectDuplicateJsonKeys(text);
   const value=JSON.parse(text) as Record<string,unknown>;
   if(Object.keys(value).length!==11||value.schema_version!=="1.0"||value.kind!=="ADVISORY_UNVERIFIED"||value.tenant_id!==actor.tenantId||value.source_digest!==digest
    ||value.provider_id!==config.provider_id||value.provider_model!==config.provider_model||value.provider_version!==config.provider_version
    ||value.configuration_revision!==current.revision||value.configuration_witness_digest!==desired.witness_digest
    ||typeof value.summary!=="string"||!value.summary||Buffer.byteLength(value.summary)>8192||/[\u0000-\u0008\u000b-\u001f\u007f]/.test(value.summary)
    ||typeof value.created_at!=="string"||!Number.isFinite(Date.parse(value.created_at))||Date.parse(value.created_at)>Date.now()+1000||Date.parse(value.created_at)<Date.now()-35000)throw new Error("ADVISORY_UNAVAILABLE");
   // A model reply can arrive after the displayed action or configured provider
   // has changed. Never attach that old narrative to a current source label.
   const after=await this.current(actor);
   const latest=await this.operations.action(actor,actionId);
   const latestSource={action_id:latest.actionId,action_digest:latest.actionDigest,decision:latest.decision,execution:latest.execution,reconciliation:latest.reconciliation,
    assurance:latest.assurance,receipt_status:latest.receiptStatus,log_status:latest.logStatus,reason_codes:latest.reasonCodes};
   const latestCanonical=JSON.stringify(Object.fromEntries(Object.entries(latestSource).sort(([a],[b])=>a<b?-1:a>b?1:0)));
   if(latest.version!==action.version||latest.actionDigest!==action.actionDigest||latestCanonical!==canonical)throw new Error("ADVISORY_SOURCE_CHANGED");
   if(after.current.revision!==current.revision||after.desired.witness_digest!==desired.witness_digest
    ||Object.keys(config).some(key=>after.config[key]!==config[key]))throw new Error("ADVISORY_UNAVAILABLE");
   return Object.freeze({...value,action_id:actionId,source_action_version:action.version});
  }catch(error){if(error instanceof Error&&["FORBIDDEN","NOT_FOUND","ADVISORY_SOURCE_CHANGED"].includes(error.message))throw error;throw new Error("ADVISORY_UNAVAILABLE");}
  finally{this.pending--;}
 }
 private query(config:Record<string,unknown>,frame:Buffer,health=false):Promise<Buffer>{
  const binary=process.env.VERAXIV_ADVISORY_QUERY_BIN;
  if(!binary?.startsWith("/")){frame.fill(0);return Promise.reject(new Error("ADVISORY_UNAVAILABLE"));}
  return new Promise((resolve,reject)=>{
   let settled=false,size=0;const chunks:Buffer[]=[];
   const args=[String(config.socket_path),String(config.peer_uid),String(config.socket_gid)];if(health)args.push("health");
   const child=spawn(binary,args,{stdio:["pipe","pipe","pipe"],env:{PATH:"/usr/bin:/bin",LANG:"C",LC_ALL:"C"}});
   const finish=()=>{settled=true;clearTimeout(timer);frame.fill(0);};
   const fail=()=>{if(settled)return;finish();child.kill("SIGKILL");chunks.forEach(chunk=>chunk.fill(0));reject(new Error("ADVISORY_UNAVAILABLE"));};
   const timer=setTimeout(fail,37000);
   child.once("error",fail);child.stdin.once("error",fail);child.stderr.resume();
   child.stdout.on("data",(chunk:Buffer)=>{if(settled)return;size+=chunk.length;if(size>16384)return fail();chunks.push(Buffer.from(chunk));});
   child.once("close",code=>{if(settled)return;if(code!==0||size===0)return fail();finish();const output=Buffer.concat(chunks);chunks.forEach(chunk=>chunk.fill(0));resolve(output);});
   child.stdin.end(frame);
  });
 }
}
