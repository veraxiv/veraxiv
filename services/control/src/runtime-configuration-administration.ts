import {createHash,randomUUID} from "node:crypto";
import type {Pool} from "pg";
import type {TrustedControlContext} from "./policy-lifecycle.js";
import {canonicalRuntimeConfiguration,runtimeProfiles,verifyRuntimeConfiguration} from "./runtime-configuration-native.js";
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
function authorize(actor:TrustedControlContext,write=false){
 if(!id.test(actor.tenantId)||!id.test(actor.principalId)||!actor.roles.has("console_reader")||(write&&!actor.roles.has("policy_operator")))throw new Error("FORBIDDEN");
}
/** A desired revision is an administrative record, not application, readiness,
 * provider qualification, model activation or permission to execute. */
export class RuntimeConfigurationAdministration {
 constructor(private readonly pool:Pool){}
 async inventory(actor:TrustedControlContext){
  authorize(actor);const profiles=await runtimeProfiles(actor.tenantId);
  const client=await this.pool.connect();let broken=false;
  try{
   await client.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");
   await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)",[actor.tenantId]);
   const result=await client.query<{inventory:unknown}>("SELECT vrx_control.runtime_configuration_inventory($1) AS inventory",[actor.tenantId]);
   const rows=result.rows[0]?.inventory;
   if(!Array.isArray(rows)||rows.length>100)throw new Error("RUNTIME_CONFIGURATION_UNAVAILABLE");
   const revisions=new Map<string,{revision:number;facts:Readonly<Record<string,unknown>>;envelope:unknown;acknowledgements:readonly Record<string,unknown>[]} >();
   for(const row of rows){
    if(!row||typeof row!=="object"||Array.isArray(row)||Object.keys(row).length!==4||typeof row.profile_id!=="string"
     ||!id.test(row.profile_id)||!Number.isSafeInteger(row.revision)||row.revision<1||revisions.has(row.profile_id)
     ||!Array.isArray(row.acknowledgements)||row.acknowledgements.length>32)throw new Error("RUNTIME_CONFIGURATION_UNVERIFIED");
    const facts=await verifyRuntimeConfiguration(actor.tenantId,row.profile_id,row.witness);
    if(facts.revision!==row.revision)throw new Error("RUNTIME_CONFIGURATION_UNVERIFIED");
    const runtimeIdentity=(facts.profile as Record<string,unknown>).runtime_identity;
    for(const ack of row.acknowledgements){
     if(!ack||typeof ack!=="object"||Array.isArray(ack)||Object.keys(ack).length!==9||typeof ack.principal_id!=="string"||!id.test(ack.principal_id)
      ||(ack.revision===row.revision&&ack.principal_id!==runtimeIdentity)
      ||typeof ack.instance_id!=="string"||!id.test(ack.instance_id)||!Number.isSafeInteger(ack.revision)||ack.revision<1||ack.revision>row.revision
      ||typeof ack.witness_digest!=="string"||!/^sha256:[0-9a-f]{64}$/.test(ack.witness_digest)
      ||!["APPLIED","REJECTED"].includes(ack.status)||!["NONE","PROFILE_MISMATCH","CREDENTIAL_UNAVAILABLE","IMPLEMENTATION_UNAVAILABLE","CONFIGURATION_REJECTED"].includes(ack.reason_code)
      ||(ack.status==="APPLIED")!==(ack.reason_code==="NONE")||typeof ack.current!=="boolean"
      ||typeof ack.observed_at!=="string"||typeof ack.valid_until!=="string"||!Number.isFinite(Date.parse(ack.observed_at))||!Number.isFinite(Date.parse(ack.valid_until))
      ||Date.parse(ack.valid_until)<=Date.parse(ack.observed_at)||Date.parse(ack.valid_until)-Date.parse(ack.observed_at)>300_000
      ||(ack.revision===row.revision&&ack.witness_digest!==facts.witness_digest))throw new Error("RUNTIME_CONFIGURATION_UNVERIFIED");
    }
    revisions.set(row.profile_id,{revision:row.revision,facts,envelope:row.witness,acknowledgements:row.acknowledgements});
   }
   await client.query("COMMIT");
   return Object.freeze({tenantId:actor.tenantId,canConfigure:actor.roles.has("policy_operator"),
    profiles:profiles.map(entry=>{
     const current=revisions.get(String(entry.profile.profile_id));revisions.delete(String(entry.profile.profile_id));
     return {profile:entry.profile,profileDigest:entry.profileDigest,revision:current?.revision??0,
      desired:current?{facts:current.facts,envelope:current.envelope}:null,
      profileChanged:!!current&&current.facts.profile_digest!==entry.profileDigest,appliedStatus:"NOT_CONFIRMED",
      acknowledgements:current?.acknowledgements.map(ack=>({...ack,current:ack.current&&current.facts.profile_digest===entry.profileDigest}))??[]};
    }),retiredProfiles:[...revisions].map(([profileId,current])=>({profileId,...current,appliedStatus:"NOT_CONFIRMED"})),
    authority:"NONE",healthStatus:"UNKNOWN"});
  }catch(error){try{await client.query("ROLLBACK");}catch{broken=true;}throw error;}finally{client.release(broken);}
 }
 async draft(actor:TrustedControlContext,input:Record<string,unknown>){
  authorize(actor,true);
  if(Object.keys(input).length!==5||typeof input.profile_id!=="string"||!id.test(input.profile_id)||typeof input.enabled!=="boolean"
   ||!(input.credential_reference===null||typeof input.credential_reference==="string")
   ||!(input.model===null||typeof input.model==="object"&&!Array.isArray(input.model))
   ||!(input.target===null||typeof input.target==="object"&&!Array.isArray(input.target)))throw new Error("INVALID_RUNTIME_CONFIGURATION");
  const inventory=await this.inventory(actor);const profile=inventory.profiles.find(entry=>entry.profile.profile_id===input.profile_id);
  if(!profile)throw new Error("INVALID_RUNTIME_CONFIGURATION");
  // A target profile selects the managed destination. Report a caller's
  // changed destination as invalid input before invoking the native compiler;
  // it must not be mistaken for a service outage. Native binding checks remain.
  if(profile.profile.category==="TARGET_ADAPTER"||profile.profile.category==="APPROVAL_CHANNEL"){
   const target=input.target as Record<string,unknown>|null;
   if(!target||Object.keys(target).length!==1||target.managed_target_reference!==profile.profile.managed_target_reference)
    throw new Error("INVALID_RUNTIME_CONFIGURATION");
   if(input.model!==null)throw new Error("INVALID_RUNTIME_CONFIGURATION");
   if(profile.profile.category==="APPROVAL_CHANNEL"&&
    (typeof input.credential_reference!=="string"||!Array.isArray(profile.profile.allowed_credential_references)
     ||!profile.profile.allowed_credential_references.includes(input.credential_reference)))throw new Error("INVALID_RUNTIME_CONFIGURATION");
  }
  const canonical=await canonicalRuntimeConfiguration(actor.tenantId,{schema_version:"1.0",tenant_id:actor.tenantId,
   profile_id:input.profile_id,expected_revision:profile.revision,expected_profile_digest:profile.profileDigest,
   idempotency_key:`config-${randomUUID()}`,enabled:input.enabled,credential_reference:input.credential_reference,model:input.model,target:input.target});
  return Object.freeze({tenantId:actor.tenantId,actorPrincipalId:actor.principalId,operation:"configure-runtime",authorization:"NONE",
   draft:canonical.source,digest:`sha256:${createHash("sha256").update(canonical.source).digest("hex")}`});
 }
 async health(actor:TrustedControlContext){
  authorize(actor);const inventory=await this.inventory(actor);
  const client=await this.pool.connect();let broken=false;
  try{
   await client.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");
   await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)",[actor.tenantId]);
   const result=await client.query<{inventory:unknown}>("SELECT vrx_control.runtime_health_inventory($1) AS inventory",[actor.tenantId]);
   const rows=result.rows[0]?.inventory;
   if(!Array.isArray(rows)||rows.length>100||new Set(rows.map(row=>row?.profile_id)).size!==rows.length)throw new Error("RUNTIME_HEALTH_UNAVAILABLE");
   const observations=new Map<string,Readonly<Record<string,unknown>>[]>();
   for(const row of rows){
    if(!row||typeof row!=="object"||Array.isArray(row)||Object.keys(row).length!==2||typeof row.profile_id!=="string"||!id.test(row.profile_id)
     ||!Array.isArray(row.observations)||row.observations.length>32)throw new Error("RUNTIME_HEALTH_UNAVAILABLE");
    const profile=inventory.profiles.find(entry=>entry.profile.profile_id===row.profile_id);
    const facts=profile?.desired?.facts;
    const typed:Readonly<Record<string,unknown>>[]=[];
    for(const observation of row.observations){
     if(!observation||typeof observation!=="object"||Array.isArray(observation)||Object.keys(observation).length!==11
      ||!["LEGACY_UNSPECIFIED","TARGET_READ","LOCAL_MODEL_INVENTORY","HOSTED_MODEL_METADATA"].includes(observation.probe_scope)
      ||typeof observation.principal_id!=="string"||!id.test(observation.principal_id)||typeof observation.instance_id!=="string"||!id.test(observation.instance_id)
      ||!Number.isSafeInteger(observation.revision)||observation.revision<1||typeof observation.witness_digest!=="string"||!/^sha256:[0-9a-f]{64}$/.test(observation.witness_digest)
      ||!["AVAILABLE","UNAVAILABLE","DEGRADED"].includes(observation.status)||!["NONE","CREDENTIAL_UNAVAILABLE","TARGET_UNAVAILABLE","RATE_LIMITED","TIMEOUT","CONFIGURATION_REJECTED","MODEL_VISIBILITY_UNKNOWN"].includes(observation.reason_code)
      ||(observation.status==="AVAILABLE")!==(observation.reason_code==="NONE")||!Number.isSafeInteger(observation.duration_ms)||observation.duration_ms<0||observation.duration_ms>30_000
      ||typeof observation.current!=="boolean"||typeof observation.observed_at!=="string"||typeof observation.valid_until!=="string"
      ||!Number.isFinite(Date.parse(observation.observed_at))||!Number.isFinite(Date.parse(observation.valid_until))||Date.parse(observation.valid_until)<=Date.parse(observation.observed_at)
      ||Date.parse(observation.valid_until)-Date.parse(observation.observed_at)>300_000)throw new Error("RUNTIME_HEALTH_UNAVAILABLE");
     const current=observation.probe_scope!=="LEGACY_UNSPECIFIED"&&!!profile&&!!facts&&!profile.profileChanged&&observation.current&&observation.revision===profile.revision
      &&observation.witness_digest===facts.witness_digest&&observation.principal_id===profile.profile.runtime_identity;
     typed.push(Object.freeze({...observation,current}));
    }
    observations.set(row.profile_id,typed);
   }
   await client.query("COMMIT");
   return Object.freeze({tenantId:actor.tenantId,source:"AUTHENTICATED_READ_ONLY_PROBES",generatedAt:new Date().toISOString(),
    profiles:inventory.profiles.map(entry=>({profileId:entry.profile.profile_id,implementation:entry.profile.implementation,
     category:entry.profile.category,providerModel:entry.profile.provider_model??null,
     observations:observations.get(String(entry.profile.profile_id))??[]}))});
  }catch(error){try{await client.query("ROLLBACK");}catch{broken=true;}throw error;}finally{client.release(broken);}
 }
}
