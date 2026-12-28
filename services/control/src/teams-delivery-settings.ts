import {isAbsolute} from 'node:path';
import {canonicalJson} from './decision-inventory.js';
import {verifyRuntimeConfiguration} from './runtime-configuration-native.js';
import {originalDeliveryAssertion,type OriginalDeliveryAssertionSource} from './approval-delivery-preparation.js';
import {readDeliveryRuntimeConfiguration} from './approval-delivery-settings.js';
import {teamsReviewReference} from './teams-review-reference.js';
import type {TeamsDeliveryInstallation} from './teams-delivery-store.js';
export type PrivateTeamsSettingsProfile=Readonly<{
  tenantId:string;installationId:string;profileId:string;profileDigest:string;runtimeIdentity:string;
  reviewerPrincipalId:string;credentialProfiles:Readonly<Record<string,string>>;
}>;
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/,digest=/^sha256:[0-9a-f]{64}$/;
const unavailable=()=>Error('TEAMS_DELIVERY_SETTINGS_UNAVAILABLE');
const object=(v:unknown):v is Record<string,unknown>=>!!v&&typeof v==='object'&&!Array.isArray(v);
export function validTeamsProofSource(source:OriginalDeliveryAssertionSource):boolean{
 return !!source&&typeof source==='object'&&typeof source.binary==='string'&&isAbsolute(source.binary)&&source.binary.length<=4096&&!/[\0\r\n]/.test(source.binary)
  &&typeof source.socketPath==='string'&&isAbsolute(source.socketPath)&&Buffer.byteLength(source.socketPath)<=100&&!/[\0\r\n]/.test(source.socketPath)
  &&Number.isSafeInteger(source.peerUid)&&source.peerUid>0&&source.peerUid<=4294967295&&Number.isSafeInteger(source.socketGid)&&source.socketGid>0&&source.socketGid<=4294967295;
}
/** Signed desired settings and current native reader only. Metadata availability
 * does not prove provider installation, credential availability or authority. */
export class NativeTeamsDesiredSettings {
 #profiles:ReadonlyMap<string,PrivateTeamsSettingsProfile>;
 #proof:OriginalDeliveryAssertionSource;
 #identity:OriginalDeliveryAssertionSource;
 constructor(profiles:readonly PrivateTeamsSettingsProfile[],proof:OriginalDeliveryAssertionSource,identity:OriginalDeliveryAssertionSource){
  if(!Array.isArray(profiles)||profiles.length<1||profiles.length>100||!validTeamsProofSource(proof)||!validTeamsProofSource(identity))throw unavailable();
  const map=new Map<string,PrivateTeamsSettingsProfile>();
  for(const p of profiles){
   if(!p||typeof p!=='object'||Array.isArray(p)||Object.keys(p).sort().join(',')!=='credentialProfiles,installationId,profileDigest,profileId,reviewerPrincipalId,runtimeIdentity,tenantId'
    ||[p.tenantId,p.installationId,p.profileId,p.runtimeIdentity,p.reviewerPrincipalId].some(v=>typeof v!=='string'||!id.test(v))
    ||typeof p.profileDigest!=='string'||!digest.test(p.profileDigest)||!object(p.credentialProfiles))throw unavailable();
   const references=Object.entries(p.credentialProfiles);
   if(references.length<1||references.length>32||references.some(([ref,path])=>!id.test(ref)||typeof path!=='string'||!isAbsolute(path)||path.length>4096||/[\0\r\n]/.test(path)))throw unavailable();
   const key=p.tenantId+'\0'+p.installationId;if(map.has(key))throw unavailable();
   map.set(key,Object.freeze({...p,credentialProfiles:Object.freeze(Object.fromEntries(references))}));
  }
  this.#profiles=map;this.#proof=Object.freeze({...proof});this.#identity=Object.freeze({...identity});
 }
 async resolve(input:TeamsDeliveryInstallation){
  try{
   const installation=Object.freeze({...input,destination:Object.freeze({...input.destination})}),p=this.#profiles.get(installation.tenantId+'\0'+installation.installationId);
   if(!p||installation.provider!=='teams'||installation.destination.tenantId!==p.tenantId||!Number.isSafeInteger(installation.generation)||installation.generation<2
    ||teamsReviewReference(installation.destination)!==installation.managedTargetReference)throw unavailable();
   const data=await readDeliveryRuntimeConfiguration(this.#identity,await originalDeliveryAssertion(this.#proof),p.profileId);
   if(Object.keys(data).sort().join(',')!=='desired_witness,instance_id,principal_id,profile_id,revision,schema_version,tenant_id,witness_digest'
    ||data.schema_version!=='1.0'||data.tenant_id!==p.tenantId||data.profile_id!==p.profileId||data.principal_id!==p.runtimeIdentity
    ||typeof data.instance_id!=='string'||!id.test(data.instance_id)||!Number.isSafeInteger(data.revision)||Number(data.revision)<1||Number(data.revision)>=Number.MAX_SAFE_INTEGER
    ||Number(data.revision)+1!==installation.generation||typeof data.witness_digest!=='string'||!digest.test(data.witness_digest))throw unavailable();
   const facts=await verifyRuntimeConfiguration(p.tenantId,p.profileId,data.desired_witness),profile=facts.profile,configuration=facts.configuration;
   if(facts.witness_digest!==data.witness_digest||facts.profile_digest!==p.profileDigest||facts.revision!==data.revision||!object(profile)||!object(configuration)
    ||profile.tenant_id!==p.tenantId||profile.profile_id!==p.profileId||profile.runtime_identity!==p.runtimeIdentity||profile.category!=='APPROVAL_CHANNEL'||profile.implementation!=='TEAMS_APPROVAL_DELIVERY'
    ||profile.managed_target_reference!==installation.managedTargetReference||configuration.enabled!==true||configuration.model!==null
    ||canonicalJson(configuration.target)!==canonicalJson({managed_target_reference:installation.managedTargetReference})||typeof configuration.credential_reference!=='string'
    ||!Object.hasOwn(p.credentialProfiles,configuration.credential_reference))throw unavailable();
   return Object.freeze({tenantId:p.tenantId,installationId:p.installationId,profileId:p.profileId,runtimeIdentity:p.runtimeIdentity,reviewerPrincipalId:p.reviewerPrincipalId,
    revision:Number(data.revision),witnessDigest:data.witness_digest,profilePath:p.credentialProfiles[configuration.credential_reference]!});
  }catch{throw unavailable();}
 }
}
