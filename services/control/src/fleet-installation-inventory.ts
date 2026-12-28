import type {Pool} from 'pg';
import type {TrustedControlContext} from './policy-lifecycle.js';
import {verifyFleetInstallation} from './fleet-installation-verification.js';
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
type Candidate={instance_id:string;event_id:string;witness:unknown;witness_digest:string;received_at:Date;metadata:Record<string,unknown>;directory_current:boolean;policy_current:boolean};
export class FleetInstallationInventory{
 constructor(private readonly pool:Pool){}
 async inventory(actor:TrustedControlContext,after?:string){
  if(!id.test(actor.tenantId)||!id.test(actor.principalId)||!actor.roles.has('console_reader'))throw Error('FORBIDDEN');
  if(after!==undefined&&!id.test(after))throw Error('INVALID_FLEET_INSTALLATION_CURSOR');
  const client=await this.pool.connect();let broken=false;
  try{
   await client.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)",[actor.tenantId]);
   const rows=(await client.query<Candidate>("SELECT * FROM vrx_control.fleet_installation_candidates($1,$2)",[actor.tenantId,after??null])).rows;
   if(rows.length>26)throw Error('FLEET_INSTALLATION_UNVERIFIED');let previous=after??'';const records=[];
   for(const row of rows.slice(0,25)){
    if(!id.test(row.instance_id)||row.instance_id<=previous||!id.test(row.event_id)||typeof row.directory_current!=='boolean'||typeof row.policy_current!=='boolean'||!(row.received_at instanceof Date)||!Number.isFinite(row.received_at.getTime()))throw Error('FLEET_INSTALLATION_UNVERIFIED');previous=row.instance_id;
    const verified=await verifyFleetInstallation(actor.tenantId,row.witness),facts=verified.facts;
    if(verified.digest!==row.witness_digest||facts.instance_id!==row.instance_id||facts.event_id!==row.event_id||!row.metadata||typeof row.metadata!=='object'||Array.isArray(row.metadata)||Object.keys(row.metadata).length!==8
      ||['organization_id','principal_id','agent_id','credential_id','identity_generation','policy_digest','policy_generation','activation_digest'].some(field=>row.metadata[field]!==facts[field]))throw Error('FLEET_INSTALLATION_UNVERIFIED');
    const current=row.directory_current&&row.policy_current&&Date.parse(String(facts.issued_at))<=Date.now()&&Date.parse(String(facts.valid_until))>Date.now();
    records.push(Object.freeze({instanceId:row.instance_id,eventId:row.event_id,facts,witness:row.witness,witnessDigest:verified.digest,receivedAt:row.received_at.toISOString(),directoryCurrent:row.directory_current,policyCurrent:row.policy_current,current,observationStatus:current?facts.status:'STALE_OR_CHANGED',verification:'NATIVE_VERIFIED_PRODUCER_OBSERVATION',authority:'NONE'}));
   }
   await client.query('COMMIT');return Object.freeze({tenantId:actor.tenantId,source:'CURRENT_PAGE',population:'LATEST_REPORTED_INSTANCES_ONLY',limit:25,records,nextAfter:rows.length>25?records.at(-1)!.instanceId:null,authority:'NONE'});
  }catch(error){try{await client.query('ROLLBACK');}catch{broken=true;}throw error;}finally{client.release(broken);}
 }
}
