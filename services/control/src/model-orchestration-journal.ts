import {createHash} from "node:crypto";
export type OrchestrationRecord=Readonly<{run_id:string;stage:"PREPARED"|"COMPLETED"|"DECISION_BOUND";action_id:string;action_digest:string;metadata:unknown;metadata_digest:string;recorded_at:string}>;
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/,digest=/^sha256:[0-9a-f]{64}$/;
function object(value:unknown):Record<string,unknown>{if(!value||typeof value!=="object"||Array.isArray(value))throw new Error("MODEL_ORCHESTRATION_UNAVAILABLE");return value as Record<string,unknown>;}
function canonical(value:unknown,depth=0):string{
 if(depth>16)throw new Error("MODEL_ORCHESTRATION_UNAVAILABLE");
 if(value===null||typeof value==="string"||typeof value==="boolean")return JSON.stringify(value);
 if(typeof value==="number"&&Number.isSafeInteger(value)&&value>=0)return JSON.stringify(value);
 if(Array.isArray(value))return `[${value.map(item=>canonical(item,depth+1)).join(",")}]`;
 const record=object(value);return `{${Object.keys(record).sort().map(key=>`${JSON.stringify(key)}:${canonical(record[key],depth+1)}`).join(",")}}`;
}
function keys(value:Record<string,unknown>,expected:string){if(Object.keys(value).sort().join(",")!==expected)throw new Error("MODEL_ORCHESTRATION_UNAVAILABLE");}
/** Canonical hashes detect changed metadata; they do not independently establish
 * origin, provider exchange, comparison correctness or signed receipt evidence. */
export function projectOrchestration(rows:readonly OrchestrationRecord[]){
 if(rows.length>100)throw new Error("MODEL_ORCHESTRATION_UNAVAILABLE");
 for(const row of rows){
  if(!id.test(row.run_id)||!id.test(row.action_id)||!digest.test(row.action_digest)||!digest.test(row.metadata_digest)
   ||!['PREPARED','COMPLETED','DECISION_BOUND'].includes(row.stage)||!Number.isFinite(Date.parse(row.recorded_at)))throw new Error("MODEL_ORCHESTRATION_UNAVAILABLE");
  const metadata=object(row.metadata),encoded=canonical(metadata);
  if(Buffer.byteLength(encoded)>32768||`sha256:${createHash("sha256").update(encoded).digest("hex")}`!==row.metadata_digest)throw new Error("MODEL_ORCHESTRATION_UNAVAILABLE");
  if(row.stage==='DECISION_BOUND'){
   keys(metadata,'decision_digest');if(typeof metadata.decision_digest!=="string"||!digest.test(metadata.decision_digest))throw new Error("MODEL_ORCHESTRATION_UNAVAILABLE");continue;
  }
  keys(metadata,row.stage==='PREPARED'?'contract_digest,contract_id,minimum_agreement,plan_digest,strategy':'contract_digest,contract_id,minimum_agreement,observations,outcome,plan_digest,received,strategy');
  if(typeof metadata.contract_id!=="string"||!id.test(metadata.contract_id)||typeof metadata.contract_digest!=="string"||!digest.test(metadata.contract_digest)
   ||typeof metadata.plan_digest!=="string"||!digest.test(metadata.plan_digest)||!['first_qualified','consensus','primary_with_shadow'].includes(String(metadata.strategy))
   ||!Number.isSafeInteger(metadata.minimum_agreement)||Number(metadata.minimum_agreement)<1||Number(metadata.minimum_agreement)>8)throw new Error("MODEL_ORCHESTRATION_UNAVAILABLE");
  if(row.stage==='COMPLETED'){
   if(!['AGREED','DISAGREEMENT','UNAVAILABLE'].includes(String(metadata.outcome))||!Number.isSafeInteger(metadata.received)||Number(metadata.received)<0||Number(metadata.received)>8
    ||!Array.isArray(metadata.observations)||metadata.observations.length>8)throw new Error("MODEL_ORCHESTRATION_UNAVAILABLE");
   let received=0;const seen=new Set<string>();
   for(const raw of metadata.observations){const observation=object(raw);
    if(typeof observation.provider_id!=="string"||!id.test(observation.provider_id)||seen.has(observation.provider_id)||typeof observation.model!=="string"||!observation.model||observation.model.length>256
     ||typeof observation.version!=="string"||!observation.version||observation.version.length>128)throw new Error("MODEL_ORCHESTRATION_UNAVAILABLE");
    seen.add(observation.provider_id);
    if(observation.status==='BINDING_VERIFIED'){
     keys(observation,'binary_value,input_digest,lifecycle,lifecycle_evidence_digest,model,provider_id,signal_digest,signal_id,status,version');
     if(typeof observation.binary_value!=="boolean"||!['ACTIVE','SHADOW'].includes(String(observation.lifecycle))||typeof observation.signal_id!=="string"||!id.test(observation.signal_id)
      ||![observation.signal_digest,observation.input_digest,observation.lifecycle_evidence_digest].every(value=>typeof value==='string'&&digest.test(value)))throw new Error("MODEL_ORCHESTRATION_UNAVAILABLE");received++;
    }else{keys(observation,'model,provider_id,status,version');if(!['NOT_ACTIVE','QUALIFICATION_UNAVAILABLE'].includes(String(observation.status)))throw new Error("MODEL_ORCHESTRATION_UNAVAILABLE");}
   }
   if(received!==metadata.received)throw new Error("MODEL_ORCHESTRATION_UNAVAILABLE");
  }
 }
 return rows;
}
