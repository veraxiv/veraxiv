// Actual native broker/query/signature-verifier clients and synthetic signed
// settings. Controlled identity replies are not original enrollment/MFA evidence.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:net';
import {mkdtempSync,mkdirSync,chmodSync,chownSync,writeFileSync,rmSync,realpathSync} from 'node:fs';
import {resolve,join} from 'node:path';
import {createHash,generateKeyPairSync,randomUUID,sign} from 'node:crypto';
import {NativeTeamsDesiredSettings} from '../dist/teams-delivery-settings.js';
import {teamsReviewReference} from '../dist/teams-review-reference.js';
import {canonicalJson} from '../dist/decision-inventory.js';
const tools={proof:resolve(process.env.VERAXIV_TEST_ASSERTION_QUERY_BIN??'enforcement/crypto/target/debug/veraxiv-assertion-query'),query:resolve(process.env.VERAXIV_TEST_SETTINGS_QUERY_BIN??'enforcement/crypto/target/debug/veraxiv-runtime-configuration-query'),check:resolve(process.env.VERAXIV_TEST_SETTINGS_CHECK_BIN??'enforcement/crypto/target/debug/veraxiv-runtime-configuration-check')};
const consoleURL='https://console.example.invalid/console';
const destination={tenantId:'tenant',teamsTenantId:'11111111-2222-3333-4444-555555555555',appId:'55555555-4444-3333-2222-111111111111',botId:'28:55555555-4444-3333-2222-111111111111',conversationId:'19:owned@thread.v2',serviceURL:'https://smba.trafficmanager.net/teams/',consoleURL};
const installed={tenantId:'tenant',installationId:'installed',generation:2,provider:'teams',destination,managedTargetReference:teamsReviewReference(destination)};
const hash=v=>'sha256:'+createHash('sha256').update(typeof v==='string'?v:canonicalJson(v)).digest('hex');
const timestamp=seconds=>new Date(seconds*1000).toISOString();
async function fixture(options,work){
 const directory=realpathSync(mkdtempSync('/private/tmp/vrx-settings-'));chmodSync(directory,0o700);
 const uid=process.getuid(),gid=process.getgid(),servers=[],connections=new Set(),requests={proof:[],query:[]};
 const previous=Object.fromEntries(['VERAXIV_RUNTIME_CONFIGURATION_TRUST_CONFIG','VERAXIV_RUNTIME_CONFIGURATION_TRUST_DIRECTORY','VERAXIV_RUNTIME_CONFIGURATION_CHECK_BIN'].map(k=>[k,process.env[k]]));
 const {privateKey,publicKey}=generateKeyPairSync('ed25519'),now=Math.floor(Date.now()/1000);
 const target=teamsReviewReference(destination);
 let profile={schema_version:'1.0',tenant_id:'tenant',profile_id:'channel-profile',category:'APPROVAL_CHANNEL',implementation:'TEAMS_APPROVAL_DELIVERY',runtime_identity:'channel-worker',managed_target_reference:target,provider_id:null,provider_model:null,provider_version:null,allowed_credential_references:['credential-a','credential-b'],allow_no_credential:false,...options.profile};
 const profileDigest=hash(profile),map={tenantId:'tenant',installationId:'installed',profileId:'channel-profile',profileDigest,runtimeIdentity:'channel-worker',reviewerPrincipalId:'reviewer',credentialProfiles:{'credential-a':directory+'/a.json','credential-b':directory+'/b.json'},...options.map};
 const trust={tenant_id:'tenant',p256_enabled:false,keys:[{tenant_id:'tenant',issuer:'synthetic-settings',kind:'runtime-configuration-change',key_id:'test-key',algorithm:'Ed25519',public_key:publicKey.export({format:'der',type:'spki'}).subarray(-32).toString('base64url'),not_before:timestamp(now-3600),not_after:timestamp(now+3600),retired_at:null,invalid_from:null,entire_history_invalid:false}]};
 writeFileSync(directory+'/trust.json',JSON.stringify(trust),{mode:0o600});process.env.VERAXIV_RUNTIME_CONFIGURATION_TRUST_CONFIG=directory+'/trust.json';delete process.env.VERAXIV_RUNTIME_CONFIGURATION_TRUST_DIRECTORY;process.env.VERAXIV_RUNTIME_CONFIGURATION_CHECK_BIN=tools.check;
 function reply(credential='credential-a',enabled=true,revision=1){
  const configuration={schema_version:'1.0',tenant_id:'tenant',profile_id:'channel-profile',expected_revision:revision-1,expected_profile_digest:profileDigest,idempotency_key:'configuration-'+randomUUID(),enabled,credential_reference:credential,model:null,target:{managed_target_reference:profile.managed_target_reference}};
  const payload={schema_version:'1.0',kind:'runtime-configuration-change',tenant_id:'tenant',issuer:'synthetic-settings',key_id:'test-key',algorithm:'Ed25519',issued_at:timestamp(now),event_id:randomUUID(),actor_principal_id:'synthetic-actor',profile,profile_digest:profileDigest,revision,previous_revision:revision-1,request_digest:hash(configuration),configuration,authentication_issuer:'https://synthetic-idp.invalid/',authentication_time:timestamp(now-1),authentication_valid_until:timestamp(now+60),authentication_tag:'sha256:'+'a'.repeat(64)};
  const desired_witness={payload,signature:sign(null,Buffer.concat([Buffer.from('veraxiv:runtime-configuration-change:v1\0'),Buffer.from(canonicalJson(payload))]),privateKey).toString('base64url')};
  return {status:200,data:{schema_version:'1.0',tenant_id:'tenant',profile_id:'channel-profile',principal_id:'channel-worker',instance_id:'worker-instance',revision,witness_digest:hash(desired_witness),desired_witness}};
 }
 let response=reply(options.credential??'credential-a',options.enabled??true,options.revision??1);options.change?.(response);
 try{
  for(const kind of ['proof','query']){
   const parent=join(directory,kind);mkdirSync(parent,{mode:0o710});chownSync(parent,uid,gid);const path=parent+'/socket';
   const server=createServer({allowHalfOpen:true},socket=>{connections.add(socket);socket.on('error',()=>{});socket.once('close',()=>connections.delete(socket));let input=Buffer.alloc(0),sent=false;
    socket.on('data',part=>{input=Buffer.concat([input,part]);if(kind==='proof'&&!sent&&input.length>=4&&input.length>=4+input.readUInt32BE(0)){sent=true;requests.proof.push(input);const b=Buffer.from(JSON.stringify({schema_version:'1.0',assertion:'synthetic.original.proof'})),n=Buffer.alloc(4);n.writeUInt32BE(b.length);socket.end(Buffer.concat([n,b]));}});
    socket.on('end',()=>{if(kind==='query'){requests.query.push(input.toString());let output=response;const request=JSON.parse(input.toString().split('\n')[1]);if(request.operation==='acknowledge-runtime-configuration'){
 const b=request.body;output={status:200,data:{schema_version:'1.0',tenant_id:'tenant',profile_id:'channel-profile',principal_id:'channel-worker',instance_id:'worker-instance',revision:b.revision,witness_digest:b.witness_digest,status:b.status,reason_code:b.reason_code,observed_at:timestamp(now),valid_until:timestamp(now+120)}};options.ackChange?.(output);
 }socket.end(typeof output==='string'?output:JSON.stringify(output));}});
   });servers.push(server);await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(path,resolve);});chmodSync(path,0o660);chownSync(path,uid,gid);
  }
  const proof={binary:tools.proof,socketPath:directory+'/proof/socket',peerUid:uid,socketGid:gid},identity={binary:tools.query,socketPath:directory+'/query/socket',peerUid:uid,socketGid:gid,...options.identity};
  const settings=new NativeTeamsDesiredSettings([map],proof,identity);
  await work({settings,map,directory,requests,resolve:(row={...installed,generation:(options.revision??1)+1})=>settings.resolve(row),setResponse:v=>response=v,reply,proof,identity});
 }finally{for(const socket of connections)socket.destroy();await Promise.all(servers.map(server=>new Promise(resolve=>server.close(resolve))));for(const [key,value]of Object.entries(previous))if(value===undefined)delete process.env[key];else process.env[key]=value;rmSync(directory,{recursive:true});}
}

export {fixture,installed,destination,consoleURL,tools};
async function withReviewGateway(f,change,work){
 const now=Date.now(),d='sha256:'+'d'.repeat(64),path=f.directory+'/schedule.sock',native={schema_version:'1.0',tenant_id:'tenant',action_id:'action',reviewer_principal_id:'reviewer',reviewer_version:1,action_digest:d,decision_context_digest:d,basis_decision_digest:d,policy_bundle_digest:d,activation_generation:1,prepared_at:new Date(now).toISOString(),valid_until:new Date(now+20000).toISOString(),verification:'NATIVE_CURRENT_REVIEW_CONTEXT_VERIFIED',authorization:'NONE',...change};
 const sockets=new Set(),server=createServer({allowHalfOpen:true},socket=>{sockets.add(socket);socket.once('close',()=>sockets.delete(socket));socket.on('error',()=>{});let raw='';socket.on('data',b=>{raw+=b.toString();const end=raw.indexOf('\r\n\r\n'),length=Number(/Content-Length: (\d+)/.exec(raw)?.[1]);if(end>0&&raw.length>=end+4+length){const body=Buffer.from(JSON.stringify(native));socket.end(Buffer.concat([Buffer.from('HTTP/1.1 200 OK\r\nContent-Length: '+body.length+'\r\nConnection: close\r\n\r\n'),body]));}});});
 const previous=Object.fromEntries(['VERAXIV_GATEWAY_QUERY_BIN','VERAXIV_GATEWAY_PEER_UID','VERAXIV_GATEWAY_SOCKET_GID'].map(k=>[k,process.env[k]]));
 try{await new Promise(resolve=>server.listen(path,resolve));chmodSync(path,0o600);process.env.VERAXIV_GATEWAY_QUERY_BIN=resolve(process.env.VERAXIV_TEST_GATEWAY_QUERY_BIN??'enforcement/crypto/target/debug/veraxiv-gateway-query');process.env.VERAXIV_GATEWAY_PEER_UID=String(process.getuid());process.env.VERAXIV_GATEWAY_SOCKET_GID='private';await work({path,native,clock:()=>now});}
 finally{for(const socket of sockets)socket.destroy();await new Promise(resolve=>server.close(resolve));for(const [k,v]of Object.entries(previous))if(v===undefined)delete process.env[k];else process.env[k]=v;}
}

export {withReviewGateway};
