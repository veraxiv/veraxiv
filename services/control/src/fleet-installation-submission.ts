import type {IncomingMessage} from 'node:http';
import {queryFleetInstallation,IdentityTransportError} from './identity-transport.js';
import {verifyFleetInstallation} from './fleet-installation-verification.js';
import {ActionProposalError} from './action-proposals.js';
import {rejectDuplicateJsonKeys} from './strict-json.js';
/** The proposed tenant selects public signature validation only. Native original
 * workload authentication independently derives tenant/instance before writes. */
export class FleetInstallationSubmission{
 constructor(private readonly socket:string){if(!socket.startsWith('/'))throw Error('FLEET_INSTALLATION_CONFIGURATION_INVALID');}
 async submit(request:IncomingMessage,body:Record<string,unknown>){
  const authorization:string[]=[];for(let index=0;index<request.rawHeaders.length;index+=2)if(request.rawHeaders[index]?.toLowerCase()==='authorization')authorization.push(request.rawHeaders[index+1]??'');
  if(authorization.length!==1||!/^Bearer [A-Za-z0-9._-]{1,16384}$/.test(authorization[0]!))throw new ActionProposalError('AUTHENTICATION_FAILED',401);
  const encoded=Buffer.from(JSON.stringify(body));if(encoded.length>16384||Object.keys(body).length!==2||!body.payload||typeof body.payload!=='object'||Array.isArray(body.payload))throw new ActionProposalError('INVALID_FLEET_INSTALLATION',400);
  const tenant=(body.payload as Record<string,unknown>).tenant_id;if(typeof tenant!=='string'||!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(tenant))throw new ActionProposalError('INVALID_FLEET_INSTALLATION',400);
  let verified;try{verified=await verifyFleetInstallation(tenant,body);}catch{throw new ActionProposalError('FLEET_INSTALLATION_UNVERIFIED',503);}
  const frame=Buffer.from(`Authorization: ${authorization[0]}\n${JSON.stringify({schema_version:'1.0',operation:'record-policy-installation',body})}`);
  let raw:Buffer;try{raw=await queryFleetInstallation(this.socket,frame);}catch(error){throw new ActionProposalError(error instanceof IdentityTransportError&&error.status===401?'IDENTITY_UNVERIFIED':'FLEET_INSTALLATION_OUTCOME_UNCONFIRMED',error instanceof IdentityTransportError&&error.status===401?401:503);}finally{frame.fill(0);}
  const text=new TextDecoder('utf-8',{fatal:true}).decode(raw);rejectDuplicateJsonKeys(text);const result=JSON.parse(text),data=result?.data;
  if(result?.status!==200||!data||typeof data!=='object'||Array.isArray(data)||Object.keys(data).length!==6||data.schema_version!=='1.0'||data.tenant_id!==tenant||data.event_id!==verified.facts.event_id||data.witness_digest!==verified.digest||data.status!=='OBSERVATION_RECORDED'||data.authority!=='NONE')throw new ActionProposalError('FLEET_INSTALLATION_OUTCOME_UNCONFIRMED',503);
  return Object.freeze(data as Record<string,unknown>);
 }
}
