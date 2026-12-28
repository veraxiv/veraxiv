import {spawn} from 'node:child_process';
export type OriginalCredentialSource=Readonly<{socketPath:string;ownerUid:number;socketGid:number;queryBinary:string}>;
/** Returns unmodified issuer bytes. Native Veraxiv identity still verifies
 * signature/enrollment/expiry/replay. No fallback, caching or tool selector. */
export function originalCredential(source:OriginalCredentialSource):()=>Promise<string>{
 return ()=>new Promise((resolve,reject)=>{
  let settled=false,size=0;const chunks:Buffer[]=[];
  const child=spawn(source.queryBinary,[source.socketPath,String(source.ownerUid),String(source.socketGid)],{stdio:['ignore','pipe','pipe'],env:{PATH:'/usr/bin:/bin',LANG:'C',LC_ALL:'C'}});
  const clean=()=>{clearTimeout(timer);chunks.forEach(chunk=>chunk.fill(0));};
  const fail=()=>{if(settled)return;settled=true;child.kill('SIGKILL');clean();reject(new Error('A fresh original workload assertion is unavailable'));};
  const timer=setTimeout(fail,18000);child.once('error',fail);child.stderr.resume();
  child.stdout.on('data',(chunk:Buffer)=>{if(settled)return;size+=chunk.length;if(size>16384)return fail();chunks.push(Buffer.from(chunk));});
  child.once('close',code=>{
   if(settled)return;
   if(code!==0||size===0)return fail();
   const bytes=Buffer.concat(chunks);
   try{const token=bytes.toString('utf8');if(!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token))return fail();settled=true;clean();resolve(token);}
   finally{bytes.fill(0);}
  });
 });
}
