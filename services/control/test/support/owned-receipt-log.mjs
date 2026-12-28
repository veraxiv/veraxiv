import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { spawn, spawnSync } from 'node:child_process';
import { request } from 'node:http';
import { mkdtempSync, realpathSync, mkdirSync, readFileSync, writeFileSync, existsSync, rmSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { generateKeyPairSync, createPrivateKey, createPublicKey, randomBytes, randomUUID, sign, verify, createHash } from 'node:crypto';
import { Pool } from 'pg';
const require=createRequire(import.meta.url), fixture=require('../../../../tests/fixtures/billing-usage-signed-receipt.cjs');
const repository=resolve(import.meta.dirname,'../../../..'),pg='/opt/homebrew/bin';
export let folder,admin;let databaseName="postgres";const children=new Set();
const delay=ms=>new Promise(resolve=>setTimeout(resolve,ms));
function command(name,args){const result=spawnSync(join(pg,name),args,{encoding:'utf8',timeout:30000});assert.equal(result.status,0,'owned PostgreSQL setup must succeed');}
export async function stop(child){if(!children.has(child))return;if(child.exitCode===null&&child.signalCode===null){child.kill('SIGTERM');await Promise.race([new Promise(resolve=>child.once('exit',resolve)),delay(3000)]);if(child.exitCode===null&&child.signalCode===null){child.kill('SIGKILL');await new Promise(resolve=>child.once('exit',resolve));}}children.delete(child);}
export async function cleanup(run=spawnSync){await Promise.all([...children].map(stop));await admin?.end();admin=undefined;if(folder){
 const database=join(folder,'db');
 if(existsSync(database)){
  const status=run(join(pg,'pg_ctl'),['-D',database,'status'],{stdio:'ignore',timeout:10000});
  if(status.status===0){const stopped=run(join(pg,'pg_ctl'),['-D',database,'-m','immediate','-w','stop'],{stdio:'ignore',timeout:10000});
   if(stopped.status!==0)throw Error('OWNED_POSTGRES_STOP_FAILED');
  }else if(status.status!==3)throw Error('OWNED_POSTGRES_STATUS_UNKNOWN');
 }
 rmSync(folder,{recursive:true,force:true});folder=undefined;
}}
export async function closeAdmin(){await admin?.end();admin=undefined;}
export async function setup(database="postgres"){databaseName=database;if(!["postgres","veraxiv_restore_s52"].includes(databaseName))throw new Error("owned fixture database only");folder=realpathSync(mkdtempSync('/tmp/vrx-s51-log-'));mkdirSync(join(folder,'socket'),{mode:0o700});try{command('initdb',['-D',join(folder,'db'),'--auth-local=trust','--auth-host=reject','--no-locale','-U','custody_task_migrator']);command('pg_ctl',['-D',join(folder,'db'),'-l',join(folder,'postgres.log'),'-o','-F -h "" -k '+join(folder,'socket')+' -p 5432','-w','start']);admin=new Pool({host:join(folder,'socket'),port:5432,database:'postgres',user:'custody_task_migrator'});if(databaseName!=='postgres'){await admin.query('CREATE DATABASE veraxiv_restore_s52');await admin.end();admin=new Pool({host:join(folder,'socket'),port:5432,database:databaseName,user:'custody_task_migrator'});}for(const file of ['enforcement/identity/migrations/001_identity.sql','enforcement/transparency-log/migrations/001_transparency_log.sql','enforcement/transparency-log/migrations/002_recovery_reader.sql'])await admin.query(readFileSync(join(repository,file),'utf8'));await admin.query("INSERT INTO vrx_identity.tenants(tenant_id) VALUES('tenant-a'),('tenant-b')");}catch(error){await cleanup();throw error;}}
export function canonical(value){if(Array.isArray(value))return '['+value.map(canonical).join(',')+']';if(value!==null&&typeof value==='object')return '{'+Object.keys(value).sort().map(key=>JSON.stringify(key)+':'+canonical(value[key])).join(',')+'}';return JSON.stringify(value);}
export const sha=bytes=>'sha256:'+createHash('sha256').update(bytes).digest('hex');
export function signedReceipt(key,changes={}){const payload={...fixture('tenant-a').bundle.receipt.payload,algorithm:'P256',key_id:'receipt-managed',issuer:'receipt-custodian',receipt_id:'receipt-'+randomUUID(),issued_at:new Date().toISOString(),...changes};const message=Buffer.concat([Buffer.from('veraxiv:execution-receipt:v1\0'),Buffer.from(canonical(payload))]);const raw=sign('sha256',message,{key,dsaEncoding:'ieee-p1363'});const order=BigInt('0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551'),s=BigInt('0x'+raw.subarray(32).toString('hex'));if(s>order/2n)Buffer.from((order-s).toString(16).padStart(64,'0'),'hex').copy(raw,32);return {payload,signature:raw.toString('base64url')};}
export async function startLog(options={}){
 const id=randomUUID().slice(0,8),keys=generateKeyPairSync('ec',{namedCurve:'prime256v1'}),jwk=createPublicKey(keys.privateKey).export({format:'jwk'}),publicBytes=Buffer.concat([Buffer.from([4]),Buffer.from(jwk.x,'base64url'),Buffer.from(jwk.y,'base64url')]);
 const seed=randomBytes(32),seedPath=join(folder,id+'.seed');writeFileSync(seedPath,seed,{mode:0o600});const checkpointPrivate=createPrivateKey({format:'der',type:'pkcs8',key:Buffer.concat([Buffer.from('302e020100300506032b657004220420','hex'),seed])});seed.fill(0);
 const config={socket_path:join(folder,id+'.sock'),allowed_uids:[process.geteuid()],runtime_dsn:'host='+join(folder,'socket')+' port=5432 dbname='+databaseName+' user=vrx_identity_runtime',tenant_id:'tenant-a',log_id:'log-'+id,issuer:'checkpoint-custodian',checkpoint_key_id:'checkpoint-current',checkpoint_seed_file:seedPath,not_before:new Date(Date.now()-60000).toISOString(),not_after:new Date(Date.now()+600000).toISOString(),receipt_p256_enabled:options.enabled??true,receipt_keys:[{issuer:'receipt-custodian',key_id:'receipt-managed',algorithm:'P256',public_key_hex:publicBytes.toString('hex'),not_before:new Date(Date.now()-60000).toISOString(),not_after:new Date(Date.now()+600000).toISOString(),...options.history}]};
 const path=join(folder,id+'.json');writeFileSync(path,JSON.stringify(config),{mode:0o600});const child=spawn(join(repository,'enforcement/transparency-log/target/debug/veraxiv-logd'),[path],{stdio:['ignore','ignore','pipe']});children.add(child);let diagnostic='';child.stderr.on('data',chunk=>{if(diagnostic.length<1000)diagnostic+=chunk.toString();});child.on('error',()=>{});
 for(let attempt=0;attempt<120&&!existsSync(config.socket_path)&&child.exitCode===null&&child.signalCode===null;attempt++)await delay(25);
 if(options.startupRefuses){assert.ok(child.exitCode!==null||child.signalCode!==null,'invalid profile must exit');assert.equal(existsSync(config.socket_path),false);return {child,config};}
 assert.equal(existsSync(config.socket_path),true,'native log socket must become ready: '+diagnostic);return {child,config,privateKey:keys.privateKey,checkpointPublic:createPublicKey(checkpointPrivate)};
}
export function append(log,envelope){return new Promise((resolve,reject)=>{const body=Buffer.from(JSON.stringify({receipt:envelope}));const call=request({socketPath:log.config.socket_path,path:'/v1/receipts/append',method:'POST',agent:false,headers:{Host:'local','Content-Type':'application/json','Content-Length':body.length,Connection:'close'}},response=>{const chunks=[];let size=0;response.on('data',chunk=>{size+=chunk.length;if(size>2*1024*1024)call.destroy(new Error('response limit'));else chunks.push(chunk);});response.on('end',()=>{try{resolve({status:response.statusCode,body:JSON.parse(Buffer.concat(chunks).toString())});}catch(error){reject(error);}});});call.setTimeout(10000,()=>call.destroy(new Error('owned native log timeout')));call.on('error',reject);call.end(body);});}
export async function count(log){return Number((await admin.query('SELECT count(*) FROM vrx_log.entries WHERE tenant_id=$1 AND log_id=$2',['tenant-a',log.config.log_id])).rows[0].count);}
