import {randomUUID} from 'node:crypto';
import type {Pool} from 'pg';
import type {TrustedControlContext} from './policy-lifecycle.js';
import {canonicalOrganizationRetirement} from './organization-retirement-native.js';
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
export class OrganizationRetirementAdministration{
 constructor(private readonly pool:Pool){}
 async draft(actor:TrustedControlContext,input:Record<string,unknown>){
  if(!id.test(actor.tenantId)||!id.test(actor.principalId)||!actor.roles.has('identity_admin'))throw Error('FORBIDDEN');
  if(Object.keys(input).length!==1||typeof input.organization_id!=='string'||!id.test(input.organization_id))throw Error('INVALID_ORGANIZATION_RETIREMENT');
  const client=await this.pool.connect();let broken=false;
  try{
   await client.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)",[actor.tenantId]);
   const row=(await client.query<{target:Record<string,unknown>|null}>('SELECT vrx_control.organization_retirement_target($1,$2,$3) AS target',[actor.tenantId,input.organization_id,actor.principalId])).rows[0]?.target;
   if(!row||row.tenant_id!==actor.tenantId||row.organization_id!==input.organization_id||!['active','suspended'].includes(String(row.status))||!Number.isSafeInteger(row.version)||Number(row.version)<1||!Number.isSafeInteger(row.identity_generation)||Number(row.identity_generation)<1||!Number.isSafeInteger(row.active_principals)||Number(row.active_principals)<0||typeof row.actor_organization!=='string'||!id.test(row.actor_organization))throw Error('ORGANIZATION_RETIREMENT_UNAVAILABLE');
   const canonical=canonicalOrganizationRetirement(actor,{schema_version:'1.0',tenant_id:actor.tenantId,organization_id:input.organization_id,expected_version:row.version,idempotency_key:`retire-${randomUUID()}`});
   await client.query('COMMIT');return Object.freeze({...canonical,organizationId:input.organization_id,expectedOrganizationVersion:row.version,currentIdentityGeneration:row.identity_generation,activePrincipalCount:row.active_principals,removesOwnOrganization:row.actor_organization===input.organization_id,retention:'EVIDENCE_RETAINED',reactivation:'NOT_SUPPORTED'});
  }catch(error){try{await client.query('ROLLBACK');}catch{broken=true;}throw error;}finally{client.release(broken);}
 }
}
