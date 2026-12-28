import {randomUUID} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import type {IncomingMessage} from 'node:http';
import {queryGateway} from './identity-transport.js';
import {ActionProposalError} from './action-proposals.js';
import {canonicalJson} from './decision-inventory.js';

const fields=['idempotency_key','native_request','delegation_chain','task_refs','artifact_refs','context_refs'] as const;
export function postgresNormalizationInput(value: unknown): Record<string,unknown> {
  if (!value || typeof value!=='object' || Array.isArray(value)) throw new ActionProposalError('INVALID_NORMALIZATION_REQUEST',400);
  const input=value as Record<string,unknown>;
  const native=input.native_request as Record<string,unknown>|undefined;
  if(Object.keys(input).length!==fields.length || fields.some(key=>!Object.hasOwn(input,key))
    ||typeof input.idempotency_key!=='string'||!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(input.idempotency_key)
    ||!native||typeof native!=='object'||Array.isArray(native)||Object.keys(native).length!==1
    ||typeof native.sql!=='string'||Buffer.byteLength(native.sql)>16384||!native.sql.trim()
    ||['delegation_chain','task_refs','artifact_refs','context_refs'].some(key=>!Array.isArray(input[key])||(input[key] as unknown[]).length>1024)) {
    throw new ActionProposalError('INVALID_NORMALIZATION_REQUEST',400);
  }
  return input;
}

/** No execution or permission. Rust authenticates and observes the configured
 * target; only the returned schema-valid proposal can enter the ordinary flow. */
export async function normalizePostgres(request:IncomingMessage,socket:string|undefined,validator:string) {
  if(!socket)throw new ActionProposalError('NORMALIZER_UNAVAILABLE',503);
  const authorizations:string[]=[];
  for(let i=0;i<request.rawHeaders.length;i+=2)if(request.rawHeaders[i]?.toLowerCase()==='authorization')authorizations.push(request.rawHeaders[i+1]??'');
  if(authorizations.length!==1||!/^Bearer [A-Za-z0-9._~-]{1,16384}$/.test(authorizations[0]!))throw new ActionProposalError('AUTHENTICATION_FAILED',401);
  const chunks:Buffer[]=[];let size=0;
  for await(const chunk of request){const bytes=Buffer.from(chunk);size+=bytes.length;if(size>32768)throw new ActionProposalError('BODY_TOO_LARGE',413);chunks.push(bytes);}
  let input:Record<string,unknown>;
  try{input=postgresNormalizationInput(JSON.parse(Buffer.concat(chunks).toString('utf8')));}catch(error){if(error instanceof ActionProposalError)throw error;throw new ActionProposalError('INVALID_NORMALIZATION_REQUEST',400);}
  const actionId=randomUUID();
  const body=JSON.stringify({...input,action_id:actionId});
  const frame=Buffer.from(`POST /v1/actions/normalize/postgres-destructive-sql HTTP/1.1\r\nHost: veraxiv-rust\r\nAuthorization: ${authorizations[0]}\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`);
  const response=await queryGateway(socket,frame,30).catch(()=>{throw new ActionProposalError('NORMALIZER_UNAVAILABLE',503);});
  const boundary=response.indexOf('\r\n\r\n');
  if(boundary<0)throw new ActionProposalError('NORMALIZER_BAD_RESPONSE',503);
  const headers=response.subarray(0,boundary).toString('latin1').split('\r\n');
  const status=Number(/^HTTP\/1\.[01] ([1-5][0-9]{2})(?: |$)/.exec(headers[0]??'')?.[1]);
  if(status!==200)throw new ActionProposalError('NORMALIZATION_REFUSED',[400,401,403].includes(status)?status:503);
  const lengths=headers.filter(line=>/^content-length:/i.test(line));
  const payload=response.subarray(boundary+4);
  if(lengths.length!==1||!/^content-length:\s*(0|[1-9][0-9]*)\s*$/i.test(lengths[0]!)
    ||Number(lengths[0]!.split(':')[1])!==payload.length||headers.some(line=>/^transfer-encoding:/i.test(line)))throw new ActionProposalError('NORMALIZER_BAD_RESPONSE',503);
  let intent:Record<string,unknown>;
  try{const result=JSON.parse(payload.toString('utf8'));if(Object.keys(result).length!==1)throw new Error();intent=result.action_intent;
    if(!intent||intent.action_id!==actionId||intent.normalizer_id!=='postgres-destructive-sql'||intent.normalizer_version!=='1.0'
      ||intent.idempotency_key!==input.idempotency_key||!['database.write','database.delete'].includes(String(intent.action_type)))throw new Error();
    for(const field of ['delegation_chain','task_refs','artifact_refs','context_refs'])if(canonicalJson(intent[field])!==canonicalJson(input[field]))throw new Error();
  }catch{throw new ActionProposalError('NORMALIZER_BAD_RESPONSE',503);}
  const valid=spawnSync(validator,['action-intent'],{input:JSON.stringify(intent),timeout:5000,maxBuffer:1_048_576});
  if(valid.error||valid.status!==0)throw new ActionProposalError('NORMALIZER_BAD_RESPONSE',503);
  const proposal:Record<string,unknown>={schema_version:'1.0'};
  for(const field of ['action_type','resource','parameters','normalizer_id','normalizer_version','idempotency_key','delegation_chain','task_refs','artifact_refs','context_refs'])proposal[field]=intent[field];
  const checked=spawnSync(validator,['action-proposal'],{input:JSON.stringify(proposal),timeout:5000,maxBuffer:1_048_576});
  if(checked.error||checked.status!==0)throw new ActionProposalError('NORMALIZER_BAD_RESPONSE',503);
  return {status:200 as const,body:{schema_version:'1.0',proposal}};
}
