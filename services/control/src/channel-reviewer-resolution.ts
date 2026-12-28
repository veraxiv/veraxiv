import {verifyChannelReviewerChange} from './channel-reviewer-native.js';
import type {ExternalReviewer} from './approval-integrations.js';
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const external=/^[A-Za-z0-9._:@-]{1,256}$/;
const object=(value:unknown):value is Record<string,unknown>=>!!value&&typeof value==='object'&&!Array.isArray(value);
const invalid=()=>Error('CHANNEL_REVIEWER_UNVERIFIED');

export async function verifyChannelReviewerHead(tenant:string,provider:string,installation:string,head:unknown):Promise<number>{
 if(!id.test(tenant)||!['slack','teams','github'].includes(provider)||!external.test(installation)||!object(head)||Object.keys(head).length!==5
  ||head.tenant_id!==tenant||head.provider!==provider||head.installation_id!==installation||!Number.isSafeInteger(head.revision)||Number(head.revision)<1)throw invalid();
 const facts=await verifyChannelReviewerChange(tenant,head.origin_witness);
 if(facts.revision!==head.revision||facts.change.provider!==provider||facts.change.installation_id!==installation)throw invalid();
 return Number(head.revision);
}

/** Resolve signed routing metadata only; current policy/original MFA still own
 * approval. Failure to verify a managed candidate must never fall back. */
export async function managedChannelReviewer(tenant:string,provider:string,installation:string,user:string,candidate:unknown):Promise<ExternalReviewer>{
 if(!external.test(user)||!object(candidate)||Object.keys(candidate).length!==4||!object(candidate.mapping)
  ||typeof candidate.active!=='boolean'||!Array.isArray(candidate.roles)||candidate.roles.length>128||candidate.roles.some(role=>typeof role!=='string'||!id.test(role)))throw invalid();
 const generation=await verifyChannelReviewerHead(tenant,provider,installation,candidate.head),mapping=candidate.mapping;
 if(Object.keys(mapping).length!==8||mapping.tenant_id!==tenant||mapping.provider!==provider||mapping.installation_id!==installation||mapping.external_user_id!==user
  ||typeof mapping.principal_id!=='string'||!id.test(mapping.principal_id)||!Number.isSafeInteger(mapping.revision)||Number(mapping.revision)<1||Number(mapping.revision)>generation)throw invalid();
 const facts=await verifyChannelReviewerChange(tenant,mapping.origin_witness),change=facts.change;
 const status=change.operation==='BIND'?'active':change.operation==='REVOKE'?'revoked':undefined;
 if(!status||mapping.status!==status||facts.revision!==mapping.revision||change.provider!==provider||change.installation_id!==installation||change.external_user_id!==user||change.principal_id!==mapping.principal_id)throw invalid();
 return Object.freeze({tenantId:tenant,principalId:mapping.principal_id,roles:Object.freeze([...candidate.roles]),active:candidate.active&&status==='active',bindingGeneration:generation,externalUserId:user});
}
