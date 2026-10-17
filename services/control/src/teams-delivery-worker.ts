import type {TeamsDeliveryLease} from './teams-delivery-store.js';
import type {TeamsDeliveryResult} from './teams-review-delivery.js';

export interface TeamsDeliveryRepository {
 claim(tenantId:string,jobId:string):Promise<TeamsDeliveryLease|null>;
 begin(lease:TeamsDeliveryLease):Promise<boolean>;
 finish(lease:TeamsDeliveryLease,result:TeamsDeliveryResult):Promise<void>;
}
export interface VerifiedTeamsDeliveryPreparation {
 prepare(lease:TeamsDeliveryLease):Promise<{
  send(claims:TeamsDeliveryLease['claims']):Promise<TeamsDeliveryResult>;
  dispose():void;
 }>;
}
/** The committed dispatch transition precedes the sole outbound attempt.
 * An uncertain outcome is terminal; this worker never retries a send. */
export class TeamsDeliveryWorker {
 #store:TeamsDeliveryRepository;
 #preparation:VerifiedTeamsDeliveryPreparation;
 constructor(store:TeamsDeliveryRepository,preparation:VerifiedTeamsDeliveryPreparation){this.#store=store;this.#preparation=preparation;}
 async deliver(tenantId:string,jobId:string):Promise<'IDLE'|'DEFERRED'|'SENT'|'REJECTED'|'OUTCOME_UNKNOWN'>{
  const candidate=await this.#store.claim(tenantId,jobId);
  if(!candidate)return 'IDLE';
  // Retain the exact claimed bytes across asynchronous preparation/commit.
  const lease=Object.freeze({...candidate,claims:Object.freeze({...candidate.claims})});
  let sender:Awaited<ReturnType<VerifiedTeamsDeliveryPreparation['prepare']>>;
  try{sender=await this.#preparation.prepare(lease);}catch{return 'DEFERRED';}
  try{
   try{if(!await this.#store.begin(lease))return 'DEFERRED';}catch{return 'DEFERRED';}
   let result:TeamsDeliveryResult;
   try{result=await sender.send(lease.claims);}catch{result=Object.freeze({status:'OUTCOME_UNKNOWN',approvalAuthority:'NONE'});}
   try{await this.#store.finish(lease,result);}catch{return 'OUTCOME_UNKNOWN';}
   return result.status;
  }finally{sender.dispose();}
 }
}
