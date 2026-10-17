import {spawn} from 'node:child_process';
import {mkdtempSync,realpathSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,isAbsolute} from 'node:path';
import {createHash} from 'node:crypto';
import {readOwnerPrivateBytes} from './owner-private-configuration.js';
import {rejectDuplicateJsonKeys} from './strict-json.js';
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const hash=/^sha256:[0-9a-f]{64}$/;
const purpose='approval-channel-reviewer-change';
type Command='VERAXIV_CHANNEL_REVIEWER_REQUEST_BIN'|'VERAXIV_CHANNEL_REVIEWER_CHECK_BIN';

/** Fixed operator-selected native capabilities, bounded private stdin/stdout,
 * no request-selected binary/root/URL and no retry or signing fallback. */
async function native(command:Command,input:unknown,tenant?:string,roots?:Buffer){
 const binary=process.env[command];
 if(!binary||!isAbsolute(binary))throw Error('CHANNEL_REVIEWER_UNAVAILABLE');
 const bytes=Buffer.from(JSON.stringify(input));
 let directory:string|undefined;
 try{
  if(bytes.length>(roots?16384:8192))throw Error('INVALID_CHANNEL_REVIEWER_CHANGE');
  const args:string[]=[];
  if(roots){
   directory=realpathSync(mkdtempSync(join(tmpdir(),'veraxiv-channel-reviewer-')));
   const path=join(directory,'roots.json');writeFileSync(path,roots,{mode:0o600,flag:'wx'});args.push(path,tenant!);
  }
  const output=await new Promise<Buffer>((resolve,reject)=>{
   const child=spawn(binary,args,{stdio:['pipe','pipe','pipe'],windowsHide:true,env:{PATH:process.env.PATH??'/usr/bin:/bin',LANG:'C',LC_ALL:'C'}});
   const chunks:Buffer[]=[];let size=0,settled=false;
   const timer=setTimeout(fail,3000);
   function fail(){if(settled)return;settled=true;clearTimeout(timer);child.kill('SIGKILL');reject(Error('CHANNEL_REVIEWER_UNVERIFIED'));}
   child.once('error',fail);child.stdin.once('error',fail);child.stderr.resume();
   child.stdout.on('data',(chunk:Buffer)=>{if(settled)return;size+=chunk.length;if(size>32768)return fail();chunks.push(Buffer.from(chunk));});
   child.once('close',code=>{if(settled)return;if(code!==0||size===0)return fail();settled=true;clearTimeout(timer);resolve(Buffer.concat(chunks));});
   child.stdin.end(bytes);
  });
  const source=new TextDecoder('utf-8',{fatal:true}).decode(output);rejectDuplicateJsonKeys(source);
  const value:unknown=JSON.parse(source);
  if(!value||typeof value!=='object'||Array.isArray(value))throw Error('CHANNEL_REVIEWER_UNVERIFIED');
  return {source,value:value as Record<string,unknown>};
 }finally{bytes.fill(0);if(directory)rmSync(directory,{recursive:true});}
}

export async function canonicalChannelReviewerChange(tenant:string,draft:unknown){
 if(!id.test(tenant)||!draft||typeof draft!=='object'||Array.isArray(draft)
  ||(draft as Record<string,unknown>).tenant_id!==tenant)throw Error('INVALID_CHANNEL_REVIEWER_CHANGE');
 const result=await native('VERAXIV_CHANNEL_REVIEWER_REQUEST_BIN',draft);
 if(Object.keys(result.value).length!==9||result.value.tenant_id!==tenant)throw Error('CHANNEL_REVIEWER_UNVERIFIED');
 return Object.freeze({source:result.source,value:Object.freeze(result.value),digest:'sha256:'+createHash('sha256').update(result.source).digest('hex')});
}

export async function verifyChannelReviewerChange(tenant:string,envelope:unknown):Promise<Readonly<Record<string,unknown>&{change:Readonly<Record<string,unknown>>;witness_digest:string}>>{
 if(!id.test(tenant))throw Error('CHANNEL_REVIEWER_UNVERIFIED');
 const file=process.env.VERAXIV_CHANNEL_REVIEWER_TRUST_CONFIG,directory=process.env.VERAXIV_CHANNEL_REVIEWER_TRUST_DIRECTORY;
 if((!file&&!directory)||(file&&directory))throw Error('CHANNEL_REVIEWER_UNAVAILABLE');
 let roots:Buffer|undefined;
 try{
  roots=readOwnerPrivateBytes(file??join(directory!,tenant+'.json'),262144);
  const checked=await native('VERAXIV_CHANNEL_REVIEWER_CHECK_BIN',envelope,tenant,roots);
  const facts=checked.value.facts;
  if(Object.keys(checked.value).length!==2||!facts||typeof facts!=='object'||Array.isArray(facts))throw Error('CHANNEL_REVIEWER_UNVERIFIED');
  const value=facts as Record<string,unknown>;
  if(Object.keys(value).length!==17||value.kind!==purpose||value.tenant_id!==tenant
   ||typeof checked.value.witness_digest!=='string'||!hash.test(checked.value.witness_digest)
   ||typeof value.request_digest!=='string'||!hash.test(value.request_digest)
   ||!value.change||typeof value.change!=='object'||Array.isArray(value.change))throw Error('CHANNEL_REVIEWER_UNVERIFIED');
  return Object.freeze({...value,change:Object.freeze({...value.change as Record<string,unknown>}),witness_digest:checked.value.witness_digest});
 }catch{throw Error('CHANNEL_REVIEWER_UNVERIFIED');}finally{roots?.fill(0);}
}
