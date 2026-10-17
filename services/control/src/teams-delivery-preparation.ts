import {canonicalJson} from './decision-inventory.js';
import {validActionClaims} from './approval-integrations.js';
import {originalDeliveryAssertion,type OriginalDeliveryAssertionSource} from './approval-delivery-preparation.js';
import {readNativeDeliveryContext} from './approval-delivery-native.js';
import {acknowledgeRuntimeConfiguration} from './approval-delivery-settings.js';
import {NativeTeamsDesiredSettings,type PrivateTeamsSettingsProfile} from './teams-delivery-settings.js';
import {loadTeamsReviewDelivery} from './teams-review-configuration.js';
import {teamsReviewReference} from './teams-review-reference.js';
import type {TeamsDeliveryLease,TeamsDeliveryInstallation} from './teams-delivery-store.js';
import type {VerifiedTeamsDeliveryPreparation} from './teams-delivery-worker.js';
type Repository={currentInstallation(lease:TeamsDeliveryLease):Promise<TeamsDeliveryInstallation|null>;
 reviewerGeneration(tenant:string,reference:string,reviewer:string):Promise<number>};
const unavailable=()=>Error('TEAMS_DELIVERY_PREPARATION_UNAVAILABLE');
/** The original native settings acknowledgement is mandatory. No private
 * credential read precedes current policy, context and reviewer checks. */
export class NativeTeamsDeliveryPreparation implements VerifiedTeamsDeliveryPreparation {
 #repository:Repository;#settings:NativeTeamsDesiredSettings;
 #profiles:ReadonlyMap<string,Readonly<Pick<PrivateTeamsSettingsProfile,'reviewerPrincipalId'>>>;
 #proof:OriginalDeliveryAssertionSource;#identity:OriginalDeliveryAssertionSource;
 #gateway:string;#transport:typeof fetch;#clock:()=>number;
 constructor(repository:Repository,profiles:readonly PrivateTeamsSettingsProfile[],proof:OriginalDeliveryAssertionSource,identity:OriginalDeliveryAssertionSource,
  gateway:string,transport:typeof fetch=fetch,clock=()=>Date.now()){
  this.#settings=new NativeTeamsDesiredSettings(profiles,proof,identity);
  if(typeof gateway!=='string'||!gateway.startsWith('/')||Buffer.byteLength(gateway)>100||/[\0\r\n]/.test(gateway)||typeof transport!=='function'||typeof clock!=='function')throw unavailable();
  this.#profiles=new Map(profiles.map(p=>[p.tenantId+'\0'+p.installationId,Object.freeze({reviewerPrincipalId:p.reviewerPrincipalId})]));
  this.#repository=repository;this.#proof=Object.freeze({...proof});this.#identity=Object.freeze({...identity});
  this.#gateway=gateway;this.#transport=transport;this.#clock=clock;
 }
 async prepare(input:TeamsDeliveryLease){
  const claims=Object.freeze({...input.claims}),lease=Object.freeze({...input,claims}),p=this.#profiles.get(lease.tenantId+'\0'+lease.installationId),now=this.#clock();
  if(!validActionClaims(claims,'teams')||claims.schema_version!=='1.3'||!p||claims.tenant_id!==lease.tenantId||claims.reviewer_principal_id!==p.reviewerPrincipalId
   ||claims.disposition!=='APPROVED'||!Number.isSafeInteger(now)||claims.expires_at*1000<=now)throw unavailable();
  const candidate=await this.#repository.currentInstallation(lease);
  if(!candidate)throw unavailable();
  const installation=Object.freeze({...candidate,destination:Object.freeze({...candidate.destination})}),d=installation.destination;
  if(installation.provider!=='teams'||installation.tenantId!==lease.tenantId||installation.installationId!==lease.installationId||installation.generation!==lease.installationGeneration
   ||teamsReviewReference(d)!==installation.managedTargetReference||installation.managedTargetReference!==claims.installation_id||d.tenantId!==claims.tenant_id
   ||d.teamsTenantId!==claims.teams_tenant_id||d.appId!==claims.teams_app_id||d.conversationId!==claims.conversation_id||d.serviceURL!==claims.service_url)throw unavailable();
  const profile=await this.#settings.resolve(installation);
  if(await this.#repository.reviewerGeneration(lease.tenantId,installation.managedTargetReference,p.reviewerPrincipalId)!==claims.binding_generation)throw unavailable();
  const native=await readNativeDeliveryContext(this.#gateway,await originalDeliveryAssertion(this.#proof),lease.tenantId,claims.action_id,p.reviewerPrincipalId,this.#clock);
  if(native.action_digest!==claims.action_digest||native.decision_context_digest!==claims.decision_context_digest||claims.expires_at*1000>Date.parse(native.valid_until))throw unavailable();
  const observe=(status:'APPLIED'|'REJECTED',reasonCode:'NONE'|'CREDENTIAL_UNAVAILABLE')=>acknowledgeRuntimeConfiguration({tenantId:profile.tenantId,profileId:profile.profileId,
   runtimeIdentity:profile.runtimeIdentity,revision:profile.revision,witnessDigest:profile.witnessDigest,status,reasonCode},this.#proof,this.#identity,this.#clock);
  let sender:ReturnType<typeof loadTeamsReviewDelivery>;
  try{sender=loadTeamsReviewDelivery(profile.profilePath,d,this.#transport,()=>Math.floor(this.#clock()/1000));}
  catch{await observe('REJECTED','CREDENTIAL_UNAVAILABLE');throw unavailable();}
  try{await observe('APPLIED','NONE');}catch{sender.dispose();throw unavailable();}
  const expected=canonicalJson(claims);let used=false,disposed=false;
  return Object.freeze({
   send:async(current:TeamsDeliveryLease['claims'])=>{
    if(used||disposed)throw unavailable();
    used=true;
    if(canonicalJson(current)!==expected)throw unavailable();
    const at=this.#clock();
    if(!Number.isSafeInteger(at)||at>=Math.min(Date.parse(native.valid_until),claims.expires_at*1000))return Object.freeze({status:'REJECTED' as const,approvalAuthority:'NONE' as const});
    return sender.send(claims);
   },
   dispose:()=>{disposed=true;sender.dispose();}
  });
 }
}
