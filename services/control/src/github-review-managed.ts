import {createHmac,timingSafeEqual} from 'node:crypto';
import type {IncomingHttpHeaders} from 'node:http';
import type {Pool} from 'pg';
import {rejectDuplicateJsonKeys} from './strict-json.js';
import {githubReviewReference,type GitHubReviewDestination} from './github-review-reference.js';
import type {ExternalReviewerResolver,ReviewHandoff,ReviewHandoffStore} from './approval-integrations.js';

export type ManagedGitHubReviewBinding=Readonly<{
 schema_version:'1.4';tenant_id:string;installation_id:string;action_id:string;
 action_digest:string;decision_context_digest:string;expires_at:number;nonce:string;
 expected_head_sha:string;reviewer_principal_id:string;binding_generation:number;issued_at:string;
 app_id:string;github_installation_id:string;repository_id:string;repository:string;pull_number:number;
}>;
export interface ManagedGitHubReviewBindingResolver {
 /** Protected lookup only. Missing/stale managed state must never use legacy bindings. */
 resolve(targetReference:string,pullNumber:number,headSha:string):Promise<unknown>;
}
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const digest=/^sha256:[0-9a-f]{64}$/;
const object=(v:unknown):v is Record<string,unknown>=>!!v&&typeof v==='object'&&!Array.isArray(v);
const positive=(v:unknown):v is number=>Number.isSafeInteger(v)&&Number(v)>=1;
const invalid=()=>Error('MANAGED_GITHUB_REVIEW_UNAVAILABLE');

/** Structural input check only; neither signed reviewer provenance nor native
 * current-action verification is established by this predicate. */
export function validManagedGitHubBinding(v:unknown):v is ManagedGitHubReviewBinding {
 if(!object(v)||Object.keys(v).sort().join(',')!=='action_digest,action_id,app_id,binding_generation,decision_context_digest,expected_head_sha,expires_at,github_installation_id,installation_id,issued_at,nonce,pull_number,repository,repository_id,reviewer_principal_id,schema_version,tenant_id'
  ||v.schema_version!=='1.4'||['tenant_id','action_id','reviewer_principal_id'].some(k=>typeof v[k]!=='string'||!id.test(v[k] as string))
  ||['action_digest','decision_context_digest'].some(k=>typeof v[k]!=='string'||!digest.test(v[k] as string))
  ||typeof v.installation_id!=='string'||!/^github-review-[0-9a-f]{64}$/.test(v.installation_id)
  ||typeof v.expected_head_sha!=='string'||!/^[0-9a-f]{40}$/.test(v.expected_head_sha)
  ||['app_id','github_installation_id','repository_id'].some(k=>typeof v[k]!=='string'||! /^[1-9][0-9]{0,15}$/.test(v[k] as string)||BigInt(v[k] as string)>9007199254740991n)
  ||!positive(v.pull_number)||!positive(v.binding_generation)||!positive(v.expires_at)
  ||typeof v.repository!=='string'||! /^[a-z0-9][a-z0-9-]{0,38}\/[a-z0-9_.-]{1,100}$/.test(v.repository)||['.','..'].includes(v.repository.split('/')[1]!)
  ||typeof v.nonce!=='string'||! /^[A-Za-z0-9_-]{32,128}$/.test(v.nonce)||typeof v.issued_at!=='string')return false;
 const at=Date.parse(v.issued_at);
 return Number.isFinite(at)&&(new Date(at).toISOString()===v.issued_at||new Date(at).toISOString().replace('.000Z','Z')===v.issued_at)
  &&at<Number(v.expires_at)*1000&&Number(v.expires_at)*1000<=at+86400000;
}

/** The tenant and destination come from the operator's fixed private callback
 * configuration, never webhook text. The transaction is a read-only lookup;
 * signed native reviewer resolution and the handoff fence remain mandatory. */
export class PostgresManagedGitHubReviewBindingResolver implements ManagedGitHubReviewBindingResolver {
 readonly #pin:GitHubReviewDestination;
 readonly #target:string;
 constructor(private readonly pool:Pool,pin:GitHubReviewDestination){
  this.#target=githubReviewReference(pin);this.#pin=Object.freeze({...pin});
 }
 async resolve(targetReference:string,pullNumber:number,headSha:string):Promise<ManagedGitHubReviewBinding|undefined>{
  if(targetReference!==this.#target||!positive(pullNumber)||!/^[0-9a-f]{40}$/.test(headSha))throw invalid();
  const client=await this.pool.connect();let broken=false;
  try{
   await client.query('BEGIN READ ONLY');
   await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)",[this.#pin.tenantId]);
   const result=await client.query<{binding:unknown}>('SELECT vrx_control.resolve_managed_github_review_binding($1,$2,$3,$4) AS binding',[this.#pin.tenantId,this.#target,pullNumber,headSha]);
   if(result.rows.length!==1||!Object.hasOwn(result.rows[0]!,'binding'))throw invalid();
   const binding=result.rows[0]!.binding;
   if(binding!==null&&(!validManagedGitHubBinding(binding)||binding.tenant_id!==this.#pin.tenantId||binding.installation_id!==this.#target
    ||binding.app_id!==this.#pin.appId||binding.github_installation_id!==this.#pin.installationId||binding.repository_id!==this.#pin.repositoryId
    ||binding.repository!==this.#pin.owner+'/'+this.#pin.repository||binding.pull_number!==pullNumber||binding.expected_head_sha!==headSha))throw invalid();
   const snapshot=binding===null?undefined:Object.freeze({...binding as ManagedGitHubReviewBinding});
   await client.query('COMMIT');return snapshot;
  }catch{
   try{await client.query('ROLLBACK');}catch{broken=true;}
   throw invalid();
  }finally{client.release(broken);}
 }
}

/** This is an inert handoff parser, not a public route or native authorization.
 * The configured webhook secret belongs to the exact installed App. App identity
 * is not inferred from attacker-controlled text or an arbitrary webhook field. */
export async function acceptManagedGitHubReview(
 raw:Uint8Array,headers:IncomingHttpHeaders,secret:Uint8Array,destination:GitHubReviewDestination,
 bindings:ManagedGitHubReviewBindingResolver,reviewers:ExternalReviewerResolver,store:ReviewHandoffStore,now=Date.now(),
):Promise<ReviewHandoff>{
 const pin=Object.freeze({...destination}),target=githubReviewReference(pin);
 if(!Number.isSafeInteger(now)||raw.byteLength<1||raw.byteLength>2*1024*1024||secret.byteLength<32||secret.byteLength>4096)throw invalid();
 const signature=headers['x-hub-signature-256'],delivery=headers['x-github-delivery'];
 if(typeof signature!=='string'||!/^sha256=[0-9a-f]{64}$/.test(signature)||headers['x-github-event']!=='pull_request_review'
  ||typeof delivery!=='string'||! /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(delivery))throw invalid();
 const expected=Buffer.from('sha256='+createHmac('sha256',secret).update(raw).digest('hex'));
 if(!timingSafeEqual(expected,Buffer.from(signature)))throw invalid();
 const text=new TextDecoder('utf-8',{fatal:true}).decode(raw);rejectDuplicateJsonKeys(text);
 const payload:unknown=JSON.parse(text);if(!object(payload))throw invalid();
 const {installation,repository,sender,pull_request:pull,review}=payload;
 if(payload.action!=='submitted'||!object(installation)||!object(repository)||!object(sender)||!object(pull)||!object(review)
  ||!positive(installation.id)||String(installation.id)!==pin.installationId||!positive(repository.id)||String(repository.id)!==pin.repositoryId
  ||typeof repository.full_name!=='string'||repository.full_name.toLowerCase()!==pin.owner+'/'+pin.repository
  ||!positive(pull.number)||!positive(sender.id)||!object(review.user)||review.user.id!==sender.id
  ||typeof review.commit_id!=='string'||!/^[0-9a-f]{40}$/.test(review.commit_id)||!object(pull.head)||pull.head.sha!==review.commit_id
  ||!object(pull.head.repo)||!positive(pull.head.repo.id)||String(pull.head.repo.id)!==pin.repositoryId
  ||!object(pull.base)||!object(pull.base.repo)||!positive(pull.base.repo.id)||String(pull.base.repo.id)!==pin.repositoryId
  ||pull.state!=='open'||pull.draft!==false||pull.merged!==false)throw invalid();
 const binding=await bindings.resolve(target,pull.number,review.commit_id);
 if(!validManagedGitHubBinding(binding)||Object.keys(binding).sort().join(',')!=='action_digest,action_id,app_id,binding_generation,decision_context_digest,expected_head_sha,expires_at,github_installation_id,installation_id,issued_at,nonce,pull_number,repository,repository_id,reviewer_principal_id,schema_version,tenant_id'
  ||binding.schema_version!=='1.4'||binding.tenant_id!==pin.tenantId||binding.installation_id!==target
  ||binding.app_id!==pin.appId||binding.github_installation_id!==pin.installationId||binding.repository_id!==pin.repositoryId
  ||binding.repository!==pin.owner+'/'+pin.repository||binding.pull_number!==pull.number||binding.expected_head_sha!==review.commit_id
  ||typeof binding.action_id!=='string'||!id.test(binding.action_id)||typeof binding.reviewer_principal_id!=='string'||!id.test(binding.reviewer_principal_id)
  ||typeof binding.action_digest!=='string'||!digest.test(binding.action_digest)||typeof binding.decision_context_digest!=='string'||!digest.test(binding.decision_context_digest)
  ||!positive(binding.binding_generation)||!Number.isSafeInteger(binding.expires_at)||Number(binding.expires_at)*1000<=now||Number(binding.expires_at)*1000>now+24*60*60*1000
  ||typeof binding.nonce!=='string'||! /^[A-Za-z0-9_-]{32,128}$/.test(binding.nonce))throw invalid();
 if(typeof binding.issued_at!=='string'||typeof review.submitted_at!=='string')throw invalid();
 const issued=Date.parse(binding.issued_at),submitted=Date.parse(review.submitted_at);
 const canonicalTime=(v:string,n:number)=>Number.isFinite(n)&&(new Date(n).toISOString()===v||new Date(n).toISOString().replace('.000Z','Z')===v);
 if(!canonicalTime(binding.issued_at,issued)||!canonicalTime(review.submitted_at,submitted)||issued>now||issued<now-24*60*60*1000
  ||submitted<issued||submitted>now||submitted>=Number(binding.expires_at)*1000||issued>=Number(binding.expires_at)*1000)throw invalid();
 const claims=Object.freeze({...binding}) as ManagedGitHubReviewBinding;
 const disposition=review.state==='approved'?'APPROVED':review.state==='changes_requested'?'DENIED':undefined;
 if(!disposition)throw invalid();
 const user=String(sender.id),selected=await reviewers.resolve('github',target,user,pin.tenantId);
 if(!selected||!selected.active||selected.tenantId!==pin.tenantId||selected.principalId!==claims.reviewer_principal_id
  ||selected.bindingGeneration!==claims.binding_generation||selected.externalUserId!==user
  ||!Array.isArray(selected.roles)||selected.roles.length>128||selected.roles.some(role=>typeof role!=='string'||!id.test(role)))throw invalid();
 const handoff:ReviewHandoff=Object.freeze({provider:'github',installationId:target,providerEventId:delivery,tenantId:pin.tenantId,
  reviewerPrincipalId:claims.reviewer_principal_id,actionId:claims.action_id,actionDigest:claims.action_digest,decisionContextDigest:claims.decision_context_digest,
  disposition,expiresAt:new Date(claims.expires_at*1000).toISOString(),requiresBrowserStepUp:true,approvalAuthority:'NONE'});
 if(!await store.record(handoff,claims.nonce,{externalUserId:user,bindingGeneration:claims.binding_generation}))throw Error('REPLAYED_GITHUB_REVIEW');
 return handoff;
}
