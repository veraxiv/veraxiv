import {spawn,spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import type {IncomingMessage} from 'node:http';
import {ActionProposalError} from './action-proposals.js';

/** Dedicated byte response only. Never use the ordinary JSON query/result
 * transport, model inputs, console session authentication or automatic retry. */
export async function readApplicationSecret(request:IncomingMessage,actionId:string,socket:string|undefined,validator:string,signal:AbortSignal):Promise<Buffer>{
  const fail=(code:string,status:401|400|403|404|409|413|503=503)=>new ActionProposalError(code,status);
  if(process.env.VERAXIV_APPLICATION_SECRET_READ_ENABLED!=='1'||process.env.VERAXIV_RUNTIME_MODE!=='LOCAL_SANDBOX'||process.platform!=='linux'||!socket?.startsWith('/'))throw fail('SECRET_READ_UNAVAILABLE');
  // The proxy also handles the authorized plaintext. Enforce its own OS core
  // limit, not just the child's. An optional Docker profile must set both zero.
  let limits:string;try{limits=readFileSync('/proc/self/limits','utf8');}catch{throw fail('SECRET_READ_UNAVAILABLE');}
  if(!/^Max core file size\s+0\s+0\s+bytes\s*$/m.test(limits))throw fail('SECRET_READ_UNAVAILABLE');
  const binary=process.env.VERAXIV_SECRET_QUERY_BIN,owner=process.env.VERAXIV_GATEWAY_PEER_UID,group=process.env.VERAXIV_GATEWAY_SOCKET_GID;
  if(!binary?.startsWith('/')||!owner||!group||!/^[1-9][0-9]{0,9}$/.test(owner)||!/^[1-9][0-9]{0,9}$/.test(group))throw fail('SECRET_READ_UNAVAILABLE');
  if(!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(actionId))throw fail('INVALID_ACTION_ID',400);
  const authorization:string[]=[];
  for(let i=0;i<request.rawHeaders.length;i+=2)if(request.rawHeaders[i]?.toLowerCase()==='authorization')authorization.push(request.rawHeaders[i+1]??'');
  if(authorization.length!==1||!/^Bearer [A-Za-z0-9._~-]{1,16384}$/.test(authorization[0]!))throw fail('AUTHENTICATION_FAILED',401);
  if(request.headers['content-type']?.split(';')[0]!=='application/json')throw fail('INVALID_CONTENT_TYPE',400);
  const chunks:Buffer[]=[];let size=0;
  for await(const chunk of request){const bytes=Buffer.from(chunk);size+=bytes.length;if(size>16384)throw fail('BODY_TOO_LARGE',413);chunks.push(bytes);}
  const raw=Buffer.concat(chunks),checked=spawnSync(validator,['execute-request'],{input:raw,timeout:5000,maxBuffer:32768});
  if(checked.error||checked.status===null)throw fail('SECRET_READ_UNAVAILABLE');
  if(checked.status!==0)throw fail('INVALID_EXECUTION_REQUEST',400);
  let executeRequest:unknown;try{executeRequest=JSON.parse(checked.stdout.toString('utf8'));}catch{throw fail('SECRET_READ_UNAVAILABLE');}
  const input=Buffer.from(JSON.stringify({action_id:actionId,authorization:authorization[0],execute_request:executeRequest}));
  return new Promise((resolve,reject)=>{
    if(signal.aborted){input.fill(0);reject(fail('SECRET_READ_UNAVAILABLE'));return;}
    const child=spawn(binary,[socket,owner,group],{stdio:['pipe','pipe','pipe'],windowsHide:true});
    let settled=false,total=0;const output:Buffer[]=[];
    const dispose=()=>{input.fill(0);clearTimeout(timer);signal.removeEventListener('abort',abort);};
    const refuse=(status:401|403|404|409|503=503)=>{if(settled)return;settled=true;dispose();for(const bytes of output)bytes.fill(0);child.kill('SIGKILL');reject(fail(status===401?'AUTHENTICATION_FAILED':status===403?'SECRET_READ_FORBIDDEN':status===404?'SECRET_READ_NOT_FOUND':status===409?'SECRET_READ_CONFLICT':'SECRET_READ_UNAVAILABLE',status));};
    const abort=()=>refuse();const timer=setTimeout(()=>refuse(),32000);signal.addEventListener('abort',abort,{once:true});
    child.once('error',()=>refuse());child.stdin.once('error',()=>refuse());child.stderr.resume();
    child.stdout.on('data',(chunk:Buffer)=>{if(settled){chunk.fill(0);return;}total+=chunk.length;if(total>16384){chunk.fill(0);refuse();return;}output.push(chunk);});
    child.once('close',code=>{if(settled)return;if(code!==0||total===0){refuse(code===2?401:code===4?403:code===5?409:code===6?404:503);return;}const value=Buffer.concat(output);for(const bytes of output)bytes.fill(0);settled=true;dispose();resolve(value);});
    child.stdin.end(input);
  });
}
