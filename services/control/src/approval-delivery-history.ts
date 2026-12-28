/** Recorded transport metadata only. Never approval or execution authority. */
export type ApprovalDeliveryAttempt = Readonly<{
  tenantId: string; actionId: string; jobId: string; installationId: string;
  installationGeneration: number; actionDigest: string; decisionContextDigest: string;
  state: 'PENDING'|'CLAIMED'|'DISPATCHING'|'SENT'|'REJECTED'|'OUTCOME_UNKNOWN'|'EXPIRED';
  createdAt: string; updatedAt: string; expiresAt: string;
}>;
const keys='actionDigest,actionId,createdAt,decisionContextDigest,expiresAt,installationGeneration,installationId,jobId,state,tenantId,updatedAt';
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/, hash=/^sha256:[0-9a-f]{64}$/, uuid=/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const invalid=()=>new Error('APPROVAL_DELIVERY_HISTORY_UNAVAILABLE');
// Preserve PostgreSQL microseconds so ordering does not collapse within one ms.
function time(v:unknown):v is string{return typeof v==='string'&&/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z$/.test(v)&&Number.isFinite(Date.parse(v))&&new Date(v).toISOString()===v.slice(0,23)+'Z';}
export function projectApprovalDeliveryHistory(tenantId:string,actionId:string,rows:readonly ApprovalDeliveryAttempt[]){
  if(!id.test(tenantId)||!id.test(actionId)||!Array.isArray(rows)||rows.length>26)throw invalid();
  let previous:ApprovalDeliveryAttempt|undefined;const seen=new Set<string>(),records:ApprovalDeliveryAttempt[]=[];
  for(const row of rows){
    if(!row||typeof row!=='object'||Array.isArray(row)||Object.keys(row).sort().join(',')!==keys
      ||row.tenantId!==tenantId||row.actionId!==actionId||typeof row.jobId!=='string'||!uuid.test(row.jobId)||seen.has(row.jobId)
      ||typeof row.installationId!=='string'||!id.test(row.installationId)||!Number.isSafeInteger(row.installationGeneration)||row.installationGeneration<1
      ||typeof row.actionDigest!=='string'||!hash.test(row.actionDigest)||typeof row.decisionContextDigest!=='string'||!hash.test(row.decisionContextDigest)
      ||!['PENDING','CLAIMED','DISPATCHING','SENT','REJECTED','OUTCOME_UNKNOWN','EXPIRED'].includes(row.state)
      ||!time(row.createdAt)||!time(row.updatedAt)||!time(row.expiresAt)||row.updatedAt<row.createdAt
      ||previous&&(row.createdAt>previous.createdAt||row.createdAt===previous.createdAt&&row.jobId>=previous.jobId))throw invalid();
    seen.add(row.jobId);previous=row;records.push(Object.freeze({...row}));
  }
  return Object.freeze({tenantId,actionId,records:Object.freeze(records.slice(0,25)),limit:25 as const,hasMore:rows.length>25,
    source:'RECORDED_NOTIFICATION_ATTEMPTS' as const,authorization:'NONE' as const});
}

export type ChannelDeliveryAttempt=ApprovalDeliveryAttempt&Readonly<{provider:'slack'|'teams'}>;
/** Explicit new contract; the legacy Slack-only projection remains unchanged. */
export function projectChannelDeliveryHistory(tenantId:string,actionId:string,rows:readonly ChannelDeliveryAttempt[]){
  if(!id.test(tenantId)||!id.test(actionId)||!Array.isArray(rows)||rows.length>26)throw invalid();
  let previous:string|undefined;const seen=new Set<string>(),records:ChannelDeliveryAttempt[]=[];
  for(const row of rows){
    if(!row||typeof row!=='object'||Array.isArray(row)||!['slack','teams'].includes(row.provider))throw invalid();
    const {provider,...attempt}=row;
    const checked=projectApprovalDeliveryHistory(tenantId,actionId,[attempt]).records[0]!;
    const key=provider+'\0'+checked.jobId,order=checked.createdAt+'\0'+checked.jobId+'\0'+provider;
    if(seen.has(key)||previous!==undefined&&order>=previous)throw invalid();
    seen.add(key);previous=order;records.push(Object.freeze({...checked,provider}));
  }
  return Object.freeze({schemaVersion:'1.1' as const,tenantId,actionId,records:Object.freeze(records.slice(0,25)),limit:25 as const,hasMore:rows.length>25,
    source:'RECORDED_NOTIFICATION_ATTEMPTS' as const,authorization:'NONE' as const});
}

export type AllChannelDeliveryAttempt=ApprovalDeliveryAttempt&Readonly<{provider:'slack'|'teams'|'github'}>;
/** Explicit new contract; the legacy Slack-only projection remains unchanged. */
export function projectAllChannelDeliveryHistory(tenantId:string,actionId:string,rows:readonly AllChannelDeliveryAttempt[]){
  if(!id.test(tenantId)||!id.test(actionId)||!Array.isArray(rows)||rows.length>26)throw invalid();
  let previous:string|undefined;const seen=new Set<string>(),records:AllChannelDeliveryAttempt[]=[];
  for(const row of rows){
    if(!row||typeof row!=='object'||Array.isArray(row)||!['slack','teams','github'].includes(row.provider))throw invalid();
    const {provider,...attempt}=row;
    const checked=projectApprovalDeliveryHistory(tenantId,actionId,[attempt]).records[0]!;
    const key=provider+'\0'+checked.jobId,order=checked.createdAt+'\0'+checked.jobId+'\0'+provider;
    if(seen.has(key)||previous!==undefined&&order>=previous)throw invalid();
    seen.add(key);previous=order;records.push(Object.freeze({...checked,provider}));
  }
  return Object.freeze({schemaVersion:'1.2' as const,tenantId,actionId,records:Object.freeze(records.slice(0,25)),limit:25 as const,hasMore:rows.length>25,
    source:'RECORDED_NOTIFICATION_ATTEMPTS' as const,authorization:'NONE' as const});
}
