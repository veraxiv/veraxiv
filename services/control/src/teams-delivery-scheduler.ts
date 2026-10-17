import {randomBytes} from 'node:crypto';
import {NativeTeamsDesiredSettings,type PrivateTeamsSettingsProfile} from './teams-delivery-settings.js';
import {originalDeliveryAssertion,type OriginalDeliveryAssertionSource} from './approval-delivery-preparation.js';
import {readNativeDeliveryContext} from './approval-delivery-native.js';
import type {ManagedTeamsActionClaims} from './approval-integrations.js';
import type {TeamsDeliveryInstallation} from './teams-delivery-store.js';
type Repository={installationForScheduling(tenant:string,installation:string):Promise<TeamsDeliveryInstallation|null>;
 reviewerGeneration(tenant:string,reference:string,reviewer:string):Promise<number>;enqueue(installation:string,generation:number,claims:ManagedTeamsActionClaims):Promise<string>};
const unavailable=()=>Error('TEAMS_DELIVERY_SCHEDULING_UNAVAILABLE');
/** Internal discovery only. Every job derives from original native current
 * policy/reviewer context, signed desired settings and a signed mapping head. */
export class NativeTeamsReviewScheduler {
 #repository:Repository;#settings:NativeTeamsDesiredSettings;
 #profile:Readonly<Pick<PrivateTeamsSettingsProfile,'tenantId'|'installationId'|'reviewerPrincipalId'>>;
 #proof:OriginalDeliveryAssertionSource;#gateway:string;#clock:()=>number;
 constructor(repository:Repository,profile:PrivateTeamsSettingsProfile,proof:OriginalDeliveryAssertionSource,identity:OriginalDeliveryAssertionSource,gateway:string,clock=()=>Date.now()){
  this.#settings=new NativeTeamsDesiredSettings([profile],proof,identity);
  if(typeof gateway!=='string'||!gateway.startsWith('/')||Buffer.byteLength(gateway)>100||/[\0\r\n]/.test(gateway)||typeof clock!=='function')throw unavailable();
  this.#repository=repository;this.#profile=Object.freeze({tenantId:profile.tenantId,installationId:profile.installationId,reviewerPrincipalId:profile.reviewerPrincipalId});this.#proof=Object.freeze({...proof});this.#gateway=gateway;this.#clock=clock;
 }
 async enqueue(actionId:string):Promise<string>{
  try{
   if(typeof actionId!=='string'||!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(actionId))throw unavailable();
   const p=this.#profile,candidate=await this.#repository.installationForScheduling(p.tenantId,p.installationId);
   if(!candidate)throw unavailable();const installation=Object.freeze({...candidate,destination:Object.freeze({...candidate.destination})});
   if(installation.tenantId!==p.tenantId||installation.installationId!==p.installationId)throw unavailable();
   await this.#settings.resolve(installation);
   const context=await readNativeDeliveryContext(this.#gateway,await originalDeliveryAssertion(this.#proof),p.tenantId,actionId,p.reviewerPrincipalId,this.#clock);
   const generation=await this.#repository.reviewerGeneration(p.tenantId,installation.managedTargetReference,context.reviewer_principal_id),now=this.#clock(),expires=Math.floor(Date.parse(context.valid_until)/1000);
   if(!Number.isSafeInteger(generation)||generation<1||!Number.isSafeInteger(now)||!Number.isSafeInteger(expires)||expires*1000-now<2000)throw unavailable();
   const d=installation.destination,claims:ManagedTeamsActionClaims=Object.freeze({schema_version:'1.3',provider:'teams',installation_id:installation.managedTargetReference,tenant_id:context.tenant_id,
    action_id:context.action_id,action_digest:context.action_digest,decision_context_digest:context.decision_context_digest,disposition:'APPROVED',expires_at:expires,nonce:randomBytes(32).toString('base64url'),
    reviewer_principal_id:context.reviewer_principal_id,binding_generation:generation,teams_tenant_id:d.teamsTenantId,teams_app_id:d.appId,conversation_id:d.conversationId,service_url:d.serviceURL});
   return await this.#repository.enqueue(installation.installationId,installation.generation,claims);
  }catch{throw unavailable();}
 }
}
