import {createCipheriv,createDecipheriv,createHash,randomBytes,timingSafeEqual} from 'node:crypto';
import type {Pool} from 'pg';
import type {CacheItem,CacheProvider} from '@node-saml/node-saml';
export type SamlRelay=Readonly<{bindingHash:string;requestId:string;expiresAt:number}>;
export type SamlLogoutTransaction=Readonly<{bindingHash:string;requestId:string;sessionKey:string;expiresAt:number}>;
export interface SamlProtocolStore{
 putRelay(state:string,relay:SamlRelay):Promise<void>;
 consumeRelay(state:string,bindingHash:string):Promise<SamlRelay|undefined>;
 putLogout(state:string,transaction:SamlLogoutTransaction):Promise<void>;
 consumeLogout(state:string,bindingHash:string):Promise<SamlLogoutTransaction|undefined>;
 requestCache:CacheProvider;
}
type Purpose='relay'|'request'|'logout';
type RequestRecord=Readonly<{value:string;createdAt:number;expiresAt:number}>;
type RecordValue=SamlRelay|RequestRecord|SamlLogoutTransaction;
const hash=(value:string)=>createHash('sha256').update(value).digest('hex');
const failure=()=>Error('SAML_PROTOCOL_STATE_UNAVAILABLE');
/** Private capability storage; no IdP assertion, credentials or tenant authority. */
export class PostgresSamlProtocolStore implements SamlProtocolStore{
 private readonly scope:string;
 private readonly key:Buffer;
 readonly requestCache:CacheProvider;
 constructor(private readonly pool:Pool,scope:string,encryptionKey:Uint8Array){
  if(!scope||scope.length>8192||encryptionKey.length!==32)throw failure();
  this.scope=hash(scope);this.key=Buffer.from(encryptionKey);
  this.requestCache={saveAsync:(key,value)=>this.saveRequest(key,value),getAsync:key=>this.readRequest(key,false),removeAsync:key=>key===null?Promise.resolve(null):this.readRequest(key,true)};
 }
 async ready(requireLogout=false){
  try{const role=await this.pool.query<{current_user:string;rolsuper:boolean;rolbypassrls:boolean}>("SELECT current_user,rolsuper,rolbypassrls FROM pg_catalog.pg_roles WHERE rolname=current_user");const value=role.rows[0];if(!value||value.current_user!=='vrx_control_session_runtime'||value.rolsuper||value.rolbypassrls)throw failure();await this.pool.query('SELECT scope_id FROM vrx_sessions.saml_state LIMIT 0');if(requireLogout){const constraints=await this.pool.query<{definition:string}>("SELECT pg_get_constraintdef(oid) AS definition FROM pg_catalog.pg_constraint WHERE conrelid='vrx_sessions.saml_state'::regclass AND conname='saml_state_purpose_check'");if(constraints.rows.length!==1||!constraints.rows[0]!.definition.includes("'logout'::text"))throw failure();}}catch{throw failure();}
 }
 private input(value:string){if(typeof value!=='string'||value.length<1||value.length>256||!/^[A-Za-z0-9_-]+$/.test(value))throw failure();return hash(value);}
 private encrypt(purpose:Purpose,keyHash:string,value:RecordValue){
  const nonce=randomBytes(12),cipher=createCipheriv('aes-256-gcm',this.key,nonce);cipher.setAAD(Buffer.from(`veraxiv:saml-state:v1:${this.scope}:${purpose}:${keyHash}`));const bytes=Buffer.concat([cipher.update(JSON.stringify(value),'utf8'),cipher.final()]);return Buffer.concat([nonce,cipher.getAuthTag(),bytes]);
 }
 private decrypt(purpose:Purpose,keyHash:string,bytes:Buffer,expiry:Date):RecordValue{
  if(bytes.length<30||bytes.length>4096)throw failure();
  try{const decipher=createDecipheriv('aes-256-gcm',this.key,bytes.subarray(0,12));decipher.setAuthTag(bytes.subarray(12,28));decipher.setAAD(Buffer.from(`veraxiv:saml-state:v1:${this.scope}:${purpose}:${keyHash}`));const text=new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat([decipher.update(bytes.subarray(28)),decipher.final()])),value=JSON.parse(text);if(!value||typeof value!=='object'||Array.isArray(value)||!Number.isSafeInteger(value.expiresAt)||value.expiresAt!==expiry.getTime())throw failure();if(purpose==='relay'||purpose==='logout'){if(Object.keys(value).length!==(purpose==='logout'?4:3)||purpose==='logout'&&(typeof value.sessionKey!=='string'||!/^[a-f0-9]{64}$/.test(value.sessionKey))||typeof value.requestId!=='string'||!/^[A-Za-z0-9_-]{1,256}$/.test(value.requestId)||typeof value.bindingHash!=='string'||!/^[a-f0-9]{64}$/.test(value.bindingHash))throw failure();}else if(Object.keys(value).length!==3||typeof value.value!=='string'||value.value.length<1||value.value.length>256||!Number.isSafeInteger(value.createdAt)||value.expiresAt!==value.createdAt+300000)throw failure();return Object.freeze(value);}catch{throw failure();}
 }
 private async put(purpose:Purpose,input:string,value:RecordValue){
  const keyHash=this.input(input),now=Date.now();if(!Number.isSafeInteger(value.expiresAt)||value.expiresAt<=now||value.expiresAt>now+300000)throw failure();const bytes=this.encrypt(purpose,keyHash,value);if(bytes.length>4096)throw failure();
  const client=await this.pool.connect().catch(()=>{throw failure();});try{await client.query('BEGIN');await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))',[`saml-state:${this.scope}:${purpose}`]);await client.query('DELETE FROM vrx_sessions.saml_state WHERE scope_id=$1 AND purpose=$2 AND expires_at<=clock_timestamp()',[this.scope,purpose]);const count=await client.query<{count:string}>('SELECT count(*)::text AS count FROM vrx_sessions.saml_state WHERE scope_id=$1 AND purpose=$2',[this.scope,purpose]);if(Number(count.rows[0]?.count)>=2048)throw failure();await client.query('INSERT INTO vrx_sessions.saml_state(scope_id,purpose,key_hash,ciphertext,expires_at) VALUES($1,$2,$3,$4,$5)',[this.scope,purpose,keyHash,bytes,new Date(value.expiresAt)]);await client.query('COMMIT');}catch{await client.query('ROLLBACK').catch(()=>{});throw failure();}finally{client.release();}
 }
 async putRelay(state:string,relay:SamlRelay){if(!relay||Object.keys(relay).length!==3||typeof relay.requestId!=='string'||!/^[A-Za-z0-9_-]{1,256}$/.test(relay.requestId)||typeof relay.bindingHash!=='string'||!/^[a-f0-9]{64}$/.test(relay.bindingHash))throw failure();await this.put('relay',state,relay);}
 async consumeRelay(state:string,bindingHash:string):Promise<SamlRelay|undefined>{return this.consumeBound('relay',state,bindingHash) as Promise<SamlRelay|undefined>;}
 async putLogout(state:string,value:SamlLogoutTransaction){if(!value||Object.keys(value).length!==4||typeof value.bindingHash!=='string'||!/^[a-f0-9]{64}$/.test(value.bindingHash)||typeof value.requestId!=='string'||!/^[A-Za-z0-9_-]{1,256}$/.test(value.requestId)||typeof value.sessionKey!=='string'||!/^[a-f0-9]{64}$/.test(value.sessionKey))throw failure();await this.put('logout',state,value);}
 async consumeLogout(state:string,bindingHash:string):Promise<SamlLogoutTransaction|undefined>{return this.consumeBound('logout',state,bindingHash) as Promise<SamlLogoutTransaction|undefined>;}
 private async consumeBound(purpose:'relay'|'logout',state:string,bindingHash:string):Promise<SamlRelay|SamlLogoutTransaction|undefined>{
  const keyHash=this.input(state);if(!/^[a-f0-9]{64}$/.test(bindingHash))throw failure();const client=await this.pool.connect().catch(()=>{throw failure();});
  try{await client.query('BEGIN');await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))',[`saml-bound:${this.scope}:${purpose}:${keyHash}`]);const rows=await client.query<{ciphertext:Buffer;expires_at:Date;valid:boolean}>("SELECT ciphertext,expires_at,expires_at>clock_timestamp() AS valid FROM vrx_sessions.saml_state WHERE scope_id=$1 AND purpose=$3 AND key_hash=$2",[this.scope,keyHash,purpose]);const row=rows.rows[0];if(!row?.valid){await client.query('COMMIT');return undefined;}const value=this.decrypt(purpose,keyHash,row.ciphertext,row.expires_at) as SamlRelay|SamlLogoutTransaction;if(!timingSafeEqual(Buffer.from(bindingHash,'hex'),Buffer.from(value.bindingHash,'hex'))){await client.query('COMMIT');return undefined;}const removed=await client.query("DELETE FROM vrx_sessions.saml_state WHERE scope_id=$1 AND purpose=$3 AND key_hash=$2",[this.scope,keyHash,purpose]);await client.query('COMMIT');return removed.rowCount===1?value:undefined;}catch{await client.query('ROLLBACK').catch(()=>{});throw failure();}finally{client.release();}
 }
 private async saveRequest(input:string,value:string):Promise<CacheItem|null>{if(typeof value!=='string'||value.length<1||value.length>256)throw failure();const createdAt=Date.now();await this.put('request',input,{value,createdAt,expiresAt:createdAt+300000});return {value,createdAt};}
 private async readRequest(input:string,remove:boolean):Promise<string|null>{
  const keyHash=this.input(input);try{const query=remove?"DELETE FROM vrx_sessions.saml_state WHERE scope_id=$1 AND purpose='request' AND key_hash=$2 RETURNING ciphertext,expires_at,expires_at>clock_timestamp() AS valid":"SELECT ciphertext,expires_at,true AS valid FROM vrx_sessions.saml_state WHERE scope_id=$1 AND purpose='request' AND key_hash=$2 AND expires_at>clock_timestamp()",rows=await this.pool.query<{ciphertext:Buffer;expires_at:Date;valid:boolean}>(query,[this.scope,keyHash]),row=rows.rows[0];return row?.valid?(this.decrypt('request',keyHash,row.ciphertext,row.expires_at) as RequestRecord).value:null;}catch{throw failure();}
 }
}
