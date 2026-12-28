import {createHash,randomUUID} from "node:crypto";
import {spawnSync} from "node:child_process";
import type {Pool} from "pg";
import type {TrustedControlContext} from "./policy-lifecycle.js";
import {verifyConsoleEpochs,verifyConsoleAccessWitnesses} from "./console-access-verification.js";
import {rejectDuplicateJsonKeys} from "./strict-json.js";
import type {ConsoleRootVerifier} from "./console-access-verification.js";

export const assignableConsoleRoles=Object.freeze(["policy_author","policy_reviewer","policy_publisher","policy_operator",
 "console_reader","incident_responder","operational_ingestor","privacy_admin","identity_admin","billing_admin"]);
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
export type ConsoleAccessOperation="grant-role"|"revoke-role";
function authorize(actor:TrustedControlContext){
 if(!id.test(actor.tenantId)||!id.test(actor.principalId)||!actor.roles.has("console_reader")||!actor.roles.has("access_admin"))throw new Error("FORBIDDEN");
}
export function canonicalConsoleAccessDraft(actor:TrustedControlContext,operation:ConsoleAccessOperation,draft:unknown){
 const binary=process.env.VERAXIV_CONSOLE_ACCESS_REQUEST_BIN;
 if(!binary?.startsWith("/"))throw new Error("CONSOLE_ACCESS_UNAVAILABLE");
 const input=Buffer.from(JSON.stringify(draft));
 if(input.length>8192)throw new Error("INVALID_CONSOLE_ACCESS_REQUEST");
 const result=spawnSync(binary,[operation],{input,encoding:null,timeout:2000,maxBuffer:8192,windowsHide:true,
  env:{PATH:process.env.PATH??"/usr/bin:/bin",LANG:"C",LC_ALL:"C"}});
 if(result.error||result.status!==0||result.stdout.length===0||result.stdout.length>8192)throw new Error("CONSOLE_ACCESS_UNAVAILABLE");
 const source=new TextDecoder("utf-8",{fatal:true}).decode(result.stdout);rejectDuplicateJsonKeys(source);
 const body=JSON.parse(source);
 if(body.tenant_id!==actor.tenantId)throw new Error("INVALID_CONSOLE_ACCESS_REQUEST");
 return Object.freeze({tenantId:actor.tenantId,actorPrincipalId:actor.principalId,operation,authorization:"NONE" as const,
  draft:source,digest:`sha256:${createHash("sha256").update(result.stdout).digest("hex")}`});
}
type Slot={role:string;expected_grant:string;expected_ordinal:number;epoch:unknown|null};
type Inventory={tenant_id:string;principal_id:string;eligible:boolean;grants:Slot[];history:unknown[]};
export class ConsoleAccessAdministration {
 constructor(private readonly pool:Pool,private readonly rootVerifier?:ConsoleRootVerifier){}
 async inventory(actor:TrustedControlContext,principal:string){
  authorize(actor);if(!id.test(principal))throw new Error("INVALID_CONSOLE_ACCESS_REQUEST");
  const client=await this.pool.connect();let broken=false;
  try{
   await client.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");
   await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)",[actor.tenantId]);
   const result=await client.query<{inventory:Inventory|null}>("SELECT vrx_control.console_access_role_inventory($1,$2) AS inventory",[actor.tenantId,principal]);
   const source=result.rows[0]?.inventory;
   if(!source)throw new Error("CONSOLE_ACCESS_TARGET_UNAVAILABLE");
   if(source.tenant_id!==actor.tenantId||source.principal_id!==principal||typeof source.eligible!=="boolean"
    ||!Array.isArray(source.grants)||source.grants.length!==assignableConsoleRoles.length||!Array.isArray(source.history)||source.history.length>32
    ||new Set(source.grants.map(slot=>slot.role)).size!==assignableConsoleRoles.length)throw new Error("CONSOLE_ACCESS_UNAVAILABLE");
   const epochs:unknown[]=[];
   for(const slot of source.grants){
    if(!assignableConsoleRoles.includes(slot.role)||!Number.isSafeInteger(slot.expected_ordinal)||slot.expected_ordinal<0
      ||(slot.expected_grant==="LEGACY"&&slot.expected_ordinal!==0)||!(slot.expected_grant==="NONE"||slot.expected_grant==="LEGACY"||uuid.test(slot.expected_grant)))throw new Error("CONSOLE_ACCESS_UNAVAILABLE");
    if(slot.epoch!==null){
     if(!slot.epoch||typeof slot.epoch!=="object"||Array.isArray(slot.epoch))throw new Error("CONSOLE_ACCESS_UNAVAILABLE");
     const epoch=slot.epoch as Record<string,unknown>;
     if(epoch.grant_id!==slot.expected_grant||epoch.ordinal!==slot.expected_ordinal||epoch.role!==slot.role)throw new Error("CONSOLE_ACCESS_UNAVAILABLE");epochs.push(epoch);
    }else if(slot.expected_grant!=="NONE"&&slot.expected_grant!=="LEGACY")throw new Error("CONSOLE_ACCESS_UNAVAILABLE");
   }
   const effective=await verifyConsoleEpochs(actor.tenantId,principal,epochs);
   const history=source.history.length?await verifyConsoleAccessWitnesses(actor.tenantId,principal,source.history):[];
   let rootRoles:readonly string[]=[];
   if(this.rootVerifier){
    const candidate=(await client.query<{root:unknown}>("SELECT vrx_control.console_root_candidate($1,$2) AS root",[actor.tenantId,principal])).rows[0]?.root;
    if(candidate!==null&&candidate!==undefined){
     if(typeof candidate!=="object"||Array.isArray(candidate))throw new Error("CONSOLE_ACCESS_UNAVAILABLE");
     const row=candidate as Record<string,unknown>;
     if(typeof row.identity_issuer!=="string"||typeof row.identity_subject!=="string")throw new Error("CONSOLE_ACCESS_UNAVAILABLE");
     rootRoles=await this.rootVerifier(actor.tenantId,principal,row.identity_issuer,row.identity_subject,row);
     if(rootRoles.length!==2||rootRoles[0]!=="access_admin"||rootRoles[1]!=="console_reader")throw new Error("CONSOLE_ACCESS_UNAVAILABLE");
     if(source.grants.some(slot=>rootRoles.includes(slot.role)&&slot.expected_grant!=="NONE"))throw new Error("CONSOLE_ACCESS_UNAVAILABLE");
    }
   }
   await client.query("COMMIT");
   return Object.freeze({tenantId:actor.tenantId,principalId:principal,eligible:source.eligible,rootRoles,
    grants:source.grants.map(slot=>({role:slot.role,expectedGrant:slot.expected_grant,expectedOrdinal:slot.expected_ordinal,
     rootFixed:rootRoles.includes(slot.role),effective:source.eligible&&(rootRoles.includes(slot.role)||slot.expected_grant==="LEGACY"||effective.some(role=>role===slot.role)),
     expiresAt:slot.epoch?(slot.epoch as {expires_at:string}).expires_at:null})),
    history:history.map((facts,index)=>({facts,envelope:source.history[index]})),historyLimit:32,historySource:"LATEST_SIGNED_ADMINISTRATIVE_CHANGES"});
  }catch(error){try{await client.query("ROLLBACK");}catch{broken=true;}throw error;}
  finally{client.release(broken);}
 }
 async draft(actor:TrustedControlContext,input:Record<string,unknown>){
  authorize(actor);
  if(Object.keys(input).length!==4||typeof input.principal_id!=="string"||!id.test(input.principal_id)
   ||typeof input.role!=="string"||!assignableConsoleRoles.includes(input.role)
   ||!(input.operation==="grant-role"||input.operation==="revoke-role")
   ||(input.operation==="grant-role"? !Number.isSafeInteger(input.lifetime_minutes)||(input.lifetime_minutes as number)<1||(input.lifetime_minutes as number)>129600:input.lifetime_minutes!==null))
   throw new Error("INVALID_CONSOLE_ACCESS_REQUEST");
  const inventory=await this.inventory(actor,input.principal_id);
  if(!inventory.eligible)throw new Error("CONSOLE_ACCESS_TARGET_UNAVAILABLE");
  const slot=inventory.grants.find(slot=>slot.role===input.role)!;
  if(slot.rootFixed)throw new Error("CONSOLE_ACCESS_ROOT_ROLE_FIXED");
  if(input.operation==="grant-role"?slot.effective:slot.expectedGrant==="NONE")throw new Error("CONSOLE_ACCESS_STATE_CHANGED");
  const expires=input.operation==="grant-role"?new Date(Math.floor(Date.now()/1000)*1000+(input.lifetime_minutes as number)*60_000).toISOString():null;
  return canonicalConsoleAccessDraft(actor,input.operation,{schema_version:"1.0",tenant_id:actor.tenantId,principal_id:input.principal_id,
   role:input.role,expected_grant:slot.expectedGrant,expected_ordinal:slot.expectedOrdinal,grant_id:randomUUID(),expires_at:expires,idempotency_key:`role-${randomUUID()}`});
 }
}
