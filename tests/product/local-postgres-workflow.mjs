// One disposable database journey, never a full regression runner.
import {spawn,execFileSync} from 'node:child_process';
import {mkdtempSync,rmSync,readFileSync} from 'node:fs';
import {createServer} from 'node:net';
import assert from 'node:assert/strict';
const root=new URL('../../',import.meta.url);
const directory=mkdtempSync('/private/tmp/veraxiv-postgres-task-');
const stateDirectory=`${directory}/state`;
const envFile=`${stateDirectory}/local.env`;
const privateCompose=`${stateDirectory}/private.compose.json`;
const caFile=`${stateDirectory}/identity.local.crt`;
// Keep all three reservations until selected, then release just before Compose.
// Another process may still claim a port afterward; startup fails explicitly.
const reservations=[];
try{
 for(let i=0;i<3;i++){
  const server=createServer();await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});reservations.push(server);
 }
 const [webPort,idpPort,dbPort]=reservations.map(server=>server.address().port);
 const cleanEnv=Object.fromEntries(Object.entries(process.env).filter(([key])=>!key.startsWith('VERAXIV_')&&!key.startsWith('COMPOSE_')&&key!=='POSTGRES_PASSWORD'));
 execFileSync(process.execPath,[new URL('tools/distribution/veraxiv.mjs',root).pathname,'init','--state',stateDirectory,'--web-port',String(webPort),'--idp-port',String(idpPort),'--db-port',String(dbPort)],{cwd:root,env:cleanEnv,stdio:'inherit'});
}catch(error){rmSync(directory,{recursive:true,force:true});throw error;}
finally{await Promise.all(reservations.map(server=>new Promise(resolve=>server.close(resolve))));}
const descriptor=JSON.parse(readFileSync(`${stateDirectory}/installation.json`,'utf8'));
const project=descriptor.project;
const compose=['compose','-p',project,'--env-file',envFile,'-f','deploy/local/compose.yaml','-f','deploy/local/postgres-target.compose.yaml','-f',privateCompose];
const taskEnv=Object.fromEntries(Object.entries(process.env).filter(([key])=>!key.startsWith('VERAXIV_')&&!key.startsWith('COMPOSE_')&&key!=='POSTGRES_PASSWORD'));
Object.assign(taskEnv,{VERAXIV_LOCAL_TEST_ENV_FILE:envFile,VERAXIV_LOCAL_TEST_CA_FILE:caFile});
for(const key of ['VERAXIV_LOCAL_TEST_BROWSER_HOLD','VERAXIV_LOCAL_TEST_DEBUG'])if(process.env[key]!==undefined)taskEnv[key]=process.env[key];
let failure;
let child,interrupted;
for(const signal of ['SIGINT','SIGTERM'])process.on(signal,()=>{interrupted=signal;child?.kill('SIGTERM');});
async function run(command,args,options={},cleanup=false){
 if(interrupted&&!cleanup)throw new Error(`Task interrupted: ${interrupted}`);
 return await new Promise((resolve,reject)=>{
  child=spawn(command,args,{cwd:root,stdio:'inherit',env:taskEnv,...options});const current=child;
  const timer=setTimeout(()=>current.kill('SIGTERM'),options.timeout??300000);
  current.once('error',error=>{clearTimeout(timer);if(child===current)child=undefined;reject(error);});
  current.once('close',status=>{clearTimeout(timer);if(child===current)child=undefined;resolve(status);});
 });
}
try{
 const build=await run('docker',[...compose,'build'],{timeout:1800000});
 assert.equal(build,0,'Current-source task images could not be built');
 const start=await run('docker',[...compose,'up','-d','--wait','--wait-timeout','240']);
 assert.equal(start,0,'Disposable database project startup failed');
 const result=await run(process.execPath,['tests/product/local-docker-workflow.mjs'],{timeout:process.env.VERAXIV_LOCAL_TEST_BROWSER_HOLD==='1'?900000:300000,env:{...taskEnv,VERAXIV_LOCAL_TEST_LOGIN_ONLY:'0',VERAXIV_LOCAL_TEST_RECEIPT_ACTION:'',VERAXIV_LOCAL_TEST_PROJECT:project,VERAXIV_LOCAL_TEST_PRIVATE_COMPOSE:privateCompose,VERAXIV_LOCAL_TEST_POSTGRES:'1',VERAXIV_LOCAL_TEST_EVIDENCE_DIR:`${directory}/evidence`,VERAXIV_LOCAL_TEST_OTP_FILE:`${directory}/otp.json`}});
 assert.equal(result,0,'Deterministic PostgreSQL journey failed');
}catch(error){failure=error;
 // Show service state without publishing provider payloads or login credentials.
 await run('docker',[...compose,'ps','--all'],{timeout:15000},true);
}
finally{
 try{const stop=await run('docker',[...compose,'down','--volumes','--remove-orphans','--timeout','5'],{timeout:180000},true);if(stop!==0&&!failure)failure=new Error('Owned task services could not be stopped');}
 catch{if(!failure)failure=new Error('Owned task services could not be stopped');}
 rmSync(directory,{recursive:true,force:true});
}
if(failure)throw failure;
