/** The native-backed proposal service converts confirmed native200 to202.
 * Preserve stale/expired context as rereview; no status triggers a retry. */
export function requireRecordedApproval(status:number):void{
  if(status===202)return;
  if(status===409||status===412)throw new Error('APPROVAL_CONTEXT_CHANGED');
  throw new Error('APPROVAL_REJECTED');
}
