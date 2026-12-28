import {randomUUID} from 'node:crypto';
import type {Pool} from 'pg';
import type {TrustedControlContext} from './policy-lifecycle.js';
import {canonicalChannelReviewerChange,verifyChannelReviewerChange} from './channel-reviewer-native.js';
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const external=/^[A-Za-z0-9._:@-]{1,256}$/;
const providers=new Set(['slack','teams','github']);
function authorize(actor:TrustedControlContext){if(!id.test(actor.tenantId)||!id.test(actor.principalId)||!actor.roles.has('console_reader')||!actor.roles.has('identity_admin'))throw Error('FORBIDDEN');}
function record(value:unknown):value is Record<string,unknown>{return !!value&&typeof value==='object'&&!Array.isArray(value);}
const unavailable=()=>Error('CHANNEL_REVIEWER_UNVERIFIED');

/** Read-only signed administrative candidates and inert body-bound drafts.
 * Native original MFA/current directory authority performs every mutation. */
export class ChannelReviewerAdministration {
 constructor(private readonly pool:Pool){}
 async inventory(actor:TrustedControlContext,provider:string,installation:string){
  authorize(actor);if(!providers.has(provider)||!external.test(installation))throw Error('INVALID_CHANNEL_REVIEWER_CHANGE');
  const client=await this.pool.connect();let broken=false;
  try{
   await client.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');
   await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)",[actor.tenantId]);
   const result=await client.query<{inventory:unknown}>('SELECT vrx_control.channel_reviewer_inventory($1,$2,$3) AS inventory',[actor.tenantId,provider,installation]);
   const value=result.rows[0]?.inventory;
   if(result.rows.length!==1||!record(value)||Object.keys(value).length!==3||typeof value.legacy_present!=='boolean'||!Array.isArray(value.mappings)||value.mappings.length>51)throw unavailable();
   let revision=0;
   if(value.head!==null){
    if(value.mappings.length===0)throw unavailable();
    if(!record(value.head)||Object.keys(value.head).length!==5)throw unavailable();
    const head=value.head,facts=await verifyChannelReviewerChange(actor.tenantId,head.origin_witness);
    if(head.tenant_id!==actor.tenantId||head.provider!==provider||head.installation_id!==installation||head.revision!==facts.revision||facts.change.provider!==provider||facts.change.installation_id!==installation||!Number.isSafeInteger(head.revision)||Number(head.revision)<1)throw unavailable();
    revision=Number(head.revision);
   }else if(value.mappings.length)throw unavailable();
   const seen=new Set<string>(),mappings:Readonly<{externalUserId:string;principalId:string;status:'active'|'revoked';revision:number;eventId:string}>[]=[];
   let previous='';
   for(const candidate of value.mappings.slice(0,50)){
    if(!record(candidate)||Object.keys(candidate).length!==8||candidate.tenant_id!==actor.tenantId||candidate.provider!==provider||candidate.installation_id!==installation
     ||typeof candidate.external_user_id!=='string'||!external.test(candidate.external_user_id)||seen.has(candidate.external_user_id)||candidate.external_user_id<=previous
     ||typeof candidate.principal_id!=='string'||!id.test(candidate.principal_id)||!Number.isSafeInteger(candidate.revision)||Number(candidate.revision)<1||Number(candidate.revision)>revision)throw unavailable();
    const facts=await verifyChannelReviewerChange(actor.tenantId,candidate.origin_witness),change=facts.change;
    const status=change.operation==='BIND'?'active':change.operation==='REVOKE'?'revoked':undefined;
    if(!status||candidate.status!==status||facts.revision!==candidate.revision||change.provider!==provider||change.installation_id!==installation||change.external_user_id!==candidate.external_user_id||change.principal_id!==candidate.principal_id||typeof facts.event_id!=='string')throw unavailable();
    seen.add(candidate.external_user_id);previous=candidate.external_user_id;
    mappings.push(Object.freeze({externalUserId:candidate.external_user_id,principalId:candidate.principal_id,status,revision:Number(candidate.revision),eventId:facts.event_id}));
   }
   await client.query('COMMIT');
   return Object.freeze({tenantId:actor.tenantId,provider,installationId:installation,revision,mappings:Object.freeze(mappings),hasMore:value.mappings.length>50,legacyPresent:value.legacy_present,approvalAuthority:'NONE' as const});
  }catch(error){try{await client.query('ROLLBACK');}catch{broken=true;}throw error;}finally{client.release(broken);}
 }
 async draft(actor:TrustedControlContext,input:Record<string,unknown>){
  authorize(actor);
  if(Object.keys(input).sort().join(',')!=='external_user_id,installation_id,operation,principal_id,provider'
   ||typeof input.provider!=='string'||!providers.has(input.provider)||typeof input.installation_id!=='string'||!external.test(input.installation_id)
   ||typeof input.external_user_id!=='string'||!external.test(input.external_user_id)||typeof input.principal_id!=='string'||!id.test(input.principal_id)||!['BIND','REVOKE'].includes(String(input.operation)))throw Error('INVALID_CHANNEL_REVIEWER_CHANGE');
  const inventory=await this.inventory(actor,input.provider,input.installation_id);
  if(input.operation==='REVOKE'&&!inventory.mappings.some(mapping=>mapping.externalUserId===input.external_user_id&&mapping.principalId===input.principal_id&&mapping.status==='active'))throw Error('INVALID_CHANNEL_REVIEWER_CHANGE');
  const canonical=await canonicalChannelReviewerChange(actor.tenantId,{schema_version:'1.0',tenant_id:actor.tenantId,provider:input.provider,installation_id:input.installation_id,external_user_id:input.external_user_id,principal_id:input.principal_id,expected_revision:inventory.revision,operation:input.operation,idempotency_key:'reviewer-'+randomUUID()});
  return Object.freeze({tenantId:actor.tenantId,actorPrincipalId:actor.principalId,operation:'change-channel-reviewer' as const,authorization:'NONE' as const,draft:canonical.source,digest:canonical.digest});
 }
}
