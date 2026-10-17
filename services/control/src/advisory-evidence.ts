import {createHash} from 'node:crypto';
import {spawn} from 'node:child_process';
import {TextDecoder} from 'node:util';
import type {OperationalConsoleService} from './operations.js';
import type {RuntimeConfigurationAdministration} from './runtime-configuration-administration.js';
import type {PrivacySettingsService} from './privacy-settings.js';
import type {TrustedControlContext} from './policy-lifecycle.js';
import {readTenantTrust} from './tenant-trust.js';
import {verifyPolicyDecision} from './decision-verification.js';
import {rejectDuplicateJsonKeys} from './strict-json.js';
import {canonicalJson,digestValue} from './decision-inventory.js';
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/,digest=/^sha256:[0-9a-f]{64}$/;
export function evidenceContract(tenantId:string){
 const input_schema={type:'object',additionalProperties:false,required:['claim','evidence'],properties:{claim:{type:'string',minLength:1,maxLength:2048},evidence:{type:'array',minItems:1,maxItems:66,items:{type:'string',maxLength:4096}}}};
 const output_schema={type:'object',additionalProperties:false,required:['value','confidence'],properties:{value:{type:'object',additionalProperties:false,required:['type','value'],properties:{type:{const:'binary'},value:{type:'boolean'}}},confidence:{type:'number',minimum:0,maximum:1}}};
 const contract={schema_version:'1.1',tenant_id:tenantId,contract_id:'advisory_evidence_support',contract_version:1,privacy_mode:'FULL_CLOUD',answer_space:['binary'],semantics:'VERAXIV_ADVISORY_EVIDENCE_SUPPORT_V1',
  dataset_digest:digestValue({kind:'UNQUALIFIED_ADVISORY_NO_EVALUATION'}),minimum_evaluation_samples:100,max_false_allow_rate:0,max_p95_latency_ms:5000,
  input_schema_digest:digestValue(input_schema),output_schema_digest:digestValue(output_schema),
  budgets:{provider_deadline_ms:5000,signal_ttl_ms:30000,evidence_ttl_ms:30000,decision_ttl_ms:30000,approval_ttl_ms:30000,convergence_deadline_ms:30000,allowed_clock_skew_ms:0,max_attempts:1},
  fallbacks:{provider_error:'ERROR_FAIL_CLOSED',schema_error:'ERROR_FAIL_CLOSED',timeout:'ERROR_FAIL_CLOSED',unknown:'ERROR_FAIL_CLOSED'}};
 return {contract,input_schema,output_schema};
}
type Query=(config:Record<string,unknown>,frame:Buffer)=>Promise<Buffer>;
function query(config:Record<string,unknown>,frame:Buffer):Promise<Buffer>{
 const binary=process.env.VERAXIV_ADVISORY_QUERY_BIN;
 if(!binary?.startsWith('/')){frame.fill(0);return Promise.reject(new Error('ADVISORY_UNAVAILABLE'));}
 return new Promise((resolve,reject)=>{
  let settled=false,size=0;const chunks:Buffer[]=[];
  const child=spawn(binary,[String(config.socket_path),String(config.peer_uid),String(config.socket_gid),'review'],{stdio:['pipe','pipe','pipe'],env:{PATH:'/usr/bin:/bin',LANG:'C',LC_ALL:'C'}});
  const finish=()=>{settled=true;clearTimeout(timer);frame.fill(0);};
  const fail=()=>{if(settled)return;finish();child.kill('SIGKILL');chunks.forEach(c=>c.fill(0));reject(new Error('ADVISORY_UNAVAILABLE'));};
  const timer=setTimeout(fail,15000);child.once('error',fail);child.stdin.once('error',fail);child.stderr.resume();
  child.stdout.on('data',(c:Buffer)=>{if(settled)return;size+=c.length;if(size>16384)return fail();chunks.push(Buffer.from(c));});
  child.once('close',code=>{if(settled)return;if(code!==0||size===0)return fail();finish();const output=Buffer.concat(chunks);chunks.forEach(c=>c.fill(0));resolve(output);});child.stdin.end(frame);
 });
}
/** Ephemeral interpretation of authenticated, native-verified records. Never
 * writes evidence, signals, decisions, approvals or authorization state. */
export class AdvisoryEvidenceService {
 private pending=0;
 constructor(private readonly operations:OperationalConsoleService,private readonly configuration:RuntimeConfigurationAdministration,private readonly privacy:PrivacySettingsService,private readonly transport:Query=query){}
 private async current(actor:TrustedControlContext){
  const config=readTenantTrust(actor.tenantId,'VERAXIV_EVIDENCE_REVIEW_CONFIG','VERAXIV_EVIDENCE_REVIEW_DIRECTORY')?.value;
  if(!config||Object.keys(config).sort().join(',')!=='peer_uid,profile_id,provider_id,provider_model,provider_version,schema_version,socket_gid,socket_path,tenant_id'
   ||config.schema_version!=='1.0'||config.tenant_id!==actor.tenantId||![config.profile_id,config.provider_id,config.provider_version].every(v=>typeof v==='string'&&id.test(v))
   ||typeof config.provider_model!=='string'||!config.provider_model||config.provider_model.length>128||typeof config.socket_path!=='string'||!config.socket_path.startsWith('/')
   ||![config.peer_uid,config.socket_gid].every(v=>Number.isSafeInteger(v)&&Number(v)>0&&Number(v)<=4294967295))throw new Error('ADVISORY_UNAVAILABLE');
  const inventory=await this.configuration.inventory(actor), current=inventory.profiles.find(p=>p.profile.profile_id===config.profile_id),desired=current?.desired?.facts;
  const settings=desired?.configuration as {enabled?:boolean;model?:{privacy_mode?:string;contract_id?:string;contract_version?:number}}|undefined;
  const privacy=await this.privacy.get(actor);
  if(!current||current.profileChanged||current.profile.category!=='DECISION_MODEL'||current.profile.provider_id!==config.provider_id||current.profile.provider_model!==config.provider_model||current.profile.provider_version!==config.provider_version
   ||!desired||!settings?.enabled||settings.model?.privacy_mode!=='FULL_CLOUD'||settings.model.contract_id!=='advisory_evidence_support'||settings.model.contract_version!==1||privacy.maximumMode!=='FULL_CLOUD'||!privacy.fullCloudConsentId)throw new Error('ADVISORY_UNAVAILABLE');
  return {config,current,desired,privacy};
 }
 private async source(actor:TrustedControlContext,actionId:string){
  const action=await this.operations.action(actor,actionId);
  if(!action.sourceReceiptId)return {action,context:await this.operations.reviewContext(actor,actionId)};
  // Completed actions use historical receipt verification, not the fresh
  // approval-review path. An expired decision is never renewed or authorized.
  const records=await this.operations.evidence(actor,action.sourceReceiptId,{receiptId:action.sourceReceiptId});
  const record=records.find(r=>r.receiptId===action.sourceReceiptId);
  if(!record||record.actionId!==actionId||record.actionDigest!==action.actionDigest||record.receiptDigest!==action.sourceReceiptDigest||record.status!=='VERIFIED_UNDER_POLICY'
   ||record.checks?.signature!=='PASS'||record.checks.transparency!=='PASS'||!record.bundle)throw new Error('ADVISORY_UNAVAILABLE');
  const receipt=(record.bundle.receipt as {payload?:Record<string,unknown>})?.payload;
  const decision=record.bundle.decision as {payload?:Record<string,unknown>};
  const evidence=record.bundle.evidence;
  if(!receipt||receipt.tenant_id!==actor.tenantId||receipt.action_id!==actionId||receipt.action_digest!==action.actionDigest||typeof receipt.decision_digest!=='string'||!digest.test(receipt.decision_digest)
   ||receipt.execution_status!==action.execution||receipt.reconciliation_status!==action.reconciliation||decision?.payload?.outcome!==action.decision
   ||!Array.isArray(evidence)||evidence.length>64||verifyPolicyDecision(actor.tenantId,decision,receipt.decision_digest).status!=='VERIFIED')throw new Error('ADVISORY_UNAVAILABLE');
  return {action,context:{actionDigest:action.actionDigest,decisionDigest:receipt.decision_digest,verification:'RECEIPT_SIGNATURES_ROOT_BINDINGS_AND_LOG_VERIFIED',activePolicyMatches:null,
   evidence:evidence as unknown[],receiptDigest:record.receiptDigest}};
 }
 async review(actor:TrustedControlContext,actionId:string,claim:unknown,expectedVersion:unknown,expectedDigest:unknown){
  if(!actor.roles.has('console_reader')||!id.test(actor.tenantId)||!id.test(actionId))throw new Error('FORBIDDEN');
  if(typeof claim!=='string'||!claim.trim()||claim.length>2048||/[\u0000-\u001f\u007f]/.test(claim)||!Number.isSafeInteger(expectedVersion)||Number(expectedVersion)<1||typeof expectedDigest!=='string'||!digest.test(expectedDigest))throw new Error('INVALID_ADVISORY_SOURCE');
  if(this.pending>=2)throw new Error('ADVISORY_UNAVAILABLE');this.pending++;
  try{
   const before=await this.current(actor), {action,context}=await this.source(actor,actionId);
   if(action.version!==expectedVersion||action.actionDigest!==expectedDigest||context.actionDigest!==expectedDigest)throw new Error('ADVISORY_SOURCE_CHANGED');
   // Explicit allowlist. Never send arbitrary intent parameters, credentials,
   // signatures, object storage contents, model output or browser-supplied evidence.
   const evidence=[canonicalJson({source:'recorded_action_state',action_id:actionId,action_digest:action.actionDigest,version:action.version,decision:action.decision,execution:action.execution,reconciliation:action.reconciliation,receipt_status:action.receiptStatus,log_status:action.logStatus,reason_codes:action.reasonCodes}),
    canonicalJson({source:'native_verified_decision_binding',decision_digest:context.decisionDigest,verification:context.verification,active_policy_matches:context.activePolicyMatches,limitation:'Signature and binding verification does not establish safe behavior. Evidence content is not included.'})];
   for(const envelope of context.evidence){
    const raw=envelope as Record<string,unknown>,payload=(raw.payload??raw) as Record<string,unknown>;
    const fields:Record<string,unknown>={source:'signed_evidence_metadata'};
    for(const key of ['evidence_id','evidence_type','source_type','content_digest','collected_at','expires_at','collector_identity'])if(typeof payload[key]==='string')fields[key]=payload[key];
    const encoded=canonicalJson(fields);if(Buffer.byteLength(encoded)>4096)throw new Error('ADVISORY_UNAVAILABLE');evidence.push(encoded);
   }
   const input={claim,evidence},sourceDigest=digestValue(input),packageValue=evidenceContract(actor.tenantId);
   if(Buffer.byteLength(canonicalJson(input))>32768)throw new Error('ADVISORY_UNAVAILABLE');
   const frame=Buffer.from(JSON.stringify({schema_version:'1.1',tenant_id:actor.tenantId,provider:{provider_id:before.config.provider_id,model:before.config.provider_model,version:before.config.provider_version},
    contract:{id:'advisory_evidence_support',version:1,package_digest:digestValue(packageValue),definition:packageValue.contract,input_schema:packageValue.input_schema,output_schema:packageValue.output_schema},input,input_digest:sourceDigest,deadline_ms:5000}));
   let raw:Buffer;try{raw=await this.transport(before.config,frame);}finally{frame.fill(0);}
   let value:Record<string,unknown>;try{const text=new TextDecoder('utf-8',{fatal:true}).decode(raw);rejectDuplicateJsonKeys(text);value=JSON.parse(text);}finally{raw.fill(0);}
   const p=value.probabilities as Record<string,unknown>|undefined;
   if(Object.keys(value).length!==12||value.schema_version!=='1.0'||value.kind!=='ADVISORY_EVIDENCE_UNVERIFIED'||value.authorization!=='NONE'||value.tenant_id!==actor.tenantId||value.source_digest!==sourceDigest
    ||value.provider_id!==before.config.provider_id||value.provider_model!==before.config.provider_model||value.provider_version!==before.config.provider_version||value.configuration_revision!==before.current.revision||value.configuration_witness_digest!==before.desired.witness_digest
    ||!p||typeof p!=='object'||Array.isArray(p)||Object.keys(p).sort().join(',')!=='contradicted,sufficient,supported'||Object.values(p).some(v=>typeof v!=='number'||!Number.isFinite(v)||v<0||v>1)
    ||typeof value.created_at!=='string'||!Number.isFinite(Date.parse(value.created_at))||Date.parse(value.created_at)>Date.now()+1000||Date.parse(value.created_at)<Date.now()-15000)throw new Error('ADVISORY_UNAVAILABLE');
   const after=await this.current(actor),{action:newAction,context:newContext}=await this.source(actor,actionId);
   if(newAction.version!==action.version||newAction.actionDigest!==action.actionDigest||digestValue(newContext)!==digestValue(context))throw new Error('ADVISORY_SOURCE_CHANGED');
   if(after.desired.witness_digest!==before.desired.witness_digest||after.privacy.policyDigest!==before.privacy.policyDigest)throw new Error('ADVISORY_UNAVAILABLE');
   const outcome=Number(p.supported)>=.9&&Number(p.contradicted)>=.9?'NEEDS_REVIEW':Number(p.contradicted)>=.9&&Number(p.supported)<=.1?'CONTRADICTION_LIKELY':Number(p.supported)>=.9&&Number(p.contradicted)<=.1&&Number(p.sufficient)>=.9?'SUPPORT_LIKELY':'NEEDS_REVIEW';
   return Object.freeze({...value,outcome,claim,action_id:actionId,source_action_version:action.version,decision_digest:context.decisionDigest,source_evidence:evidence,privacy_mode:'FULL_CLOUD',qualification:'UNQUALIFIED_ADVISORY'});
  }catch(error){if(error instanceof Error&&['FORBIDDEN','NOT_FOUND','ADVISORY_SOURCE_CHANGED'].includes(error.message))throw error;throw new Error('ADVISORY_UNAVAILABLE');}
  finally{this.pending--;}
 }
}
