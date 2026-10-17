import type {Pool} from 'pg';
import type {TrustedControlContext} from './policy-lifecycle.js';
import {verifyFleetInstallation} from './fleet-installation-verification.js';
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
type Candidate={instance_id:string;organization_id:string;principal_id:string;agent_id:string;status:string;expires_at:string;identity_generation:string;instance_current:boolean;event_id:string|null;witness:unknown;witness_digest:string|null;received_at:Date|null;metadata:Record<string,unknown>;directory_current:boolean;policy_current:boolean};
/** Bounded directory population including absent reports; no policy mutation. */
export class FleetRolloutInventory{
 constructor(private readonly pool:Pool){}
 async inventory(actor:TrustedControlContext,after?:string){
  if(!id.test(actor.tenantId)||!id.test(actor.principalId)||!actor.roles.has('console_reader'))throw Error('FORBIDDEN');
  if(after!==undefined&&!id.test(after))throw Error('INVALID_FLEET_ROLLOUT_CURSOR');
  const client=await this.pool.connect();let broken=false;
  try{
   await client.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)",[actor.tenantId]);
   const rows=(await client.query<Candidate>('SELECT * FROM vrx_control.fleet_rollout_candidates($1,$2)',[actor.tenantId,after??null])).rows;
   if(rows.length>26)throw Error('FLEET_ROLLOUT_UNVERIFIED');let previous=after??'';const records=[],observedAt=Date.now();
   const counts={installed:0,rejected:0,unreported:0,staleOrChanged:0,directoryIneligible:0};
   for(const row of rows.slice(0,25)){
    const expiry=Number(row.expires_at),generation=Number(row.identity_generation);
    if(![row.instance_id,row.organization_id,row.principal_id,row.agent_id].every(value=>typeof value==='string'&&id.test(value))||row.instance_id<=previous||!['active','suspended','revoked','expired'].includes(row.status)||typeof row.instance_current!=='boolean'||!Number.isSafeInteger(expiry)||expiry<1||!Number.isSafeInteger(generation)||generation<1||typeof row.directory_current!=='boolean'||typeof row.policy_current!=='boolean')throw Error('FLEET_ROLLOUT_UNVERIFIED');previous=row.instance_id;
    let observation=null;
    if(row.event_id!==null){
     if(!id.test(row.event_id)||!(row.received_at instanceof Date)||!Number.isFinite(row.received_at.getTime()))throw Error('FLEET_ROLLOUT_UNVERIFIED');
     const verified=await verifyFleetInstallation(actor.tenantId,row.witness),facts=verified.facts;
     if(verified.digest!==row.witness_digest||facts.instance_id!==row.instance_id||facts.event_id!==row.event_id||facts.organization_id!==row.organization_id||facts.principal_id!==row.principal_id||facts.agent_id!==row.agent_id||!row.metadata||Object.keys(row.metadata).length!==8||['organization_id','principal_id','agent_id','credential_id','identity_generation','policy_digest','policy_generation','activation_digest'].some(field=>row.metadata[field]!==facts[field]))throw Error('FLEET_ROLLOUT_UNVERIFIED');
     const current=row.instance_current&&row.directory_current&&row.policy_current&&facts.identity_generation===generation&&Date.parse(String(facts.issued_at))<=observedAt&&Date.parse(String(facts.valid_until))>observedAt;
     observation=Object.freeze({facts,witnessDigest:verified.digest,eventId:row.event_id,receivedAt:row.received_at.toISOString(),directoryCurrent:row.directory_current,policyCurrent:row.policy_current,current,verification:'NATIVE_VERIFIED_PRODUCER_OBSERVATION'});
    }else if(row.witness!==null||row.witness_digest!==null||row.received_at!==null||row.directory_current||row.policy_current)throw Error('FLEET_ROLLOUT_UNVERIFIED');
    const state=!row.instance_current?'DIRECTORY_INELIGIBLE':!observation?'INSTALLATION_NOT_REPORTED':!observation.current?'STALE_OR_CHANGED':observation.facts.status==='INSTALLED'?'INSTALLED':'REJECTED';
    counts[state==='INSTALLED'?'installed':state==='REJECTED'?'rejected':state==='INSTALLATION_NOT_REPORTED'?'unreported':state==='STALE_OR_CHANGED'?'staleOrChanged':'directoryIneligible']++;
    records.push(Object.freeze({instanceId:row.instance_id,organizationId:row.organization_id,principalId:row.principal_id,agentId:row.agent_id,directoryStatus:row.status,directoryCurrent:row.instance_current,expiresAt:new Date(expiry*1000).toISOString(),identityGeneration:generation,state,observation,authority:'NONE'}));
   }
   await client.query('COMMIT');return Object.freeze({tenantId:actor.tenantId,observedAt:new Date(observedAt).toISOString(),population:'CURRENT_DIRECTORY_PAGE',limit:25,records,counts:Object.freeze(counts),nextAfter:rows.length>25?records.at(-1)!.instanceId:null,authority:'NONE'});
  }catch(error){try{await client.query('ROLLBACK');}catch{broken=true;}throw error;}finally{client.release(broken);}
 }
}
