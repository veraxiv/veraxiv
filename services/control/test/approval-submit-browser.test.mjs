import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {Readable} from 'node:stream';
import {SignJWT,createLocalJWKSet} from 'jose';
import {OidcBrowserAuthenticator} from '../dist/oidc-browser-auth.js';
import {requireRecordedApproval} from '../dist/approval-submit-result.js';
import {MemoryBrowserSessionStore} from '../dist/browser-session-store.js';
const issuer='https://identity.example.test/tenant',audience='veraxiv-console';
const {privateKey,publicKey}=generateKeyPairSync('rsa',{modulusLength:2048});
const jwk={...publicKey.export({format:'jwk'}),kid:'sql-test',alg:'RS256',use:'sig'};
const config={issuer,audience,jwksUri:'https://identity.example.test/keys',authorizationEndpoint:'https://identity.example.test/authorize',tokenEndpoint:'https://identity.example.test/token',clientId:'browser',clientSecret:'synthetic-private',redirectUri:'https://control.example.test/auth/oidc/callback',publicOrigin:'https://control.example.test',webOrigin:'https://control.example.test:3000',maxTokenAgeSeconds:300,sessionTtlSeconds:600};
const input={disposition:'APPROVED',action_id:'action-a',idempotency_key:'read-a',action_digest:'sha256:'+'a'.repeat(64),decision_digest:'sha256:'+'b'.repeat(64)};
function response(){return {status:0,headers:{},body:'',writeHead(status,headers){this.status=status;Object.assign(this.headers,headers)},setHeader(key,value){this.headers[key]=value},end(value=''){this.body=value}};}
function request(url,{method='GET',cookie,origin,body,authorization}={}){const r=Readable.from(body===undefined?[]:[typeof body==='string'?body:JSON.stringify(body)]);r.method=method;r.url=url;r.headers={host:'control.example.test',...(cookie?{cookie}:{}),...(origin?{origin}:{}),...(authorization?{authorization}:{})};return r;}
async function setup(status=202){
 const store=new MemoryBrowserSessionStore(),saved=[];const put=store.putTransaction.bind(store);store.putTransaction=async(key,value)=>{saved.push(value);return put(key,value)};
 let nonce,subject='reader-sub',calls=0,approvals=0,roles=new Set(['console_reader']),principal='reviewer-a',issuedToken;
 const membership={available:async()=>[{tenantId:'tenant-a',principalId:'reviewer-a'}],resolve:async()=>({tenantId:'tenant-a',principalId:principal,roles})};
 const fetcher=async()=>{const now=Math.floor(Date.now()/1000);issuedToken=await new SignJWT({nonce,acr:'urn:veraxiv:mfa',amr:['otp'],auth_time:now}).setProtectedHeader({alg:'RS256',kid:'sql-test'}).setIssuer(issuer).setAudience(audience).setSubject(subject).setIssuedAt(now).setExpirationTime(now+120).sign(privateKey);return new Response(JSON.stringify({id_token:issuedToken}),{status:200,headers:{'content-type':'application/json'}})};
 const submit=async(token,intent)=>{calls++;assert.equal(token,issuedToken);assert.equal(intent.tenantId,'tenant-a');assert.equal(intent.principalId,'reviewer-a');assert.equal(intent.actionDigest,input.action_digest);assert.equal(intent.decisionDigest,input.decision_digest);requireRecordedApproval(status);approvals++;};
 const auth=new OidcBrowserAuthenticator(config,membership,createLocalJWKSet({keys:[jwk]}),fetcher,store,submit);
 const start=response();await auth.handlePublic(request('/auth/oidc/start'),start);const login=new URL(start.headers.location);nonce=login.searchParams.get('nonce');
 const done=response();await auth.handlePublic(request(`/auth/oidc/callback?code=login&state=${login.searchParams.get('state')}`,{cookie:start.headers['set-cookie'].split(';')[0]}),done);assert.equal(done.status,303);
 const session=done.headers['set-cookie'].find(value=>value.startsWith('vrx_console_session=')).split(';')[0];
 const begin=async(body=input,options={})=>{const result=response();await auth.handlePublic(request('/auth/approval/start',{method:'POST',cookie:session,origin:config.webOrigin,body,...options}),result);if(result.status===200){const url=new URL(JSON.parse(result.body).authorization_url);nonce=url.searchParams.get('nonce');return {result,url,cookie:result.headers['set-cookie'].split(';')[0]};}return {result};};
 const finish=async(flow,path='/auth/approval/callback',cookie=flow.cookie+'; '+session)=>{const result=response();await auth.handlePublic(request(`${path}?code=fresh-code&state=${flow.url.searchParams.get('state')}`,{cookie}),result);return result;};
 return {auth,session,begin,finish,saved,get calls(){return calls},get approvals(){return approvals},get token(){return issuedToken},changeSubject:value=>{subject=value},changeRoles:value=>{roles=value},changePrincipal:value=>{principal=value}};
}

test('confirmed native202 records approval once and redirects only to exact original action/workspace',async()=>{const f=await setup(),flow=await f.begin();assert.equal(flow.result.status,200);const done=await f.finish(flow);assert.equal(done.status,303);const url=new URL(done.headers.location);assert.equal(url.origin,config.webOrigin);assert.equal(url.searchParams.get('action'),'action-a');assert.equal(url.searchParams.get('workspace'),'tenant-a');assert.equal(f.approvals,1);assert.equal(f.calls,1);assert(!JSON.stringify(f.saved).includes(f.token));});
test('native409 and412 become explicit changed-context409 with no approval or retry',async()=>{for(const status of [409,412]){const f=await setup(status),flow=await f.begin(),done=await f.finish(flow);assert.equal(done.status,409);assert.match(done.body,/review.*before submitting again/);assert.equal(done.headers.location,undefined);assert.equal(f.approvals,0);assert.equal(f.calls,1);assert(!done.body.includes(f.token));}});
test('native authentication refusal outages and unknown results never confirm approval',async()=>{for(const status of [401,403,500,503,200,204]){const f=await setup(status),flow=await f.begin(),done=await f.finish(flow);assert.equal(done.status,503);assert.equal(f.approvals,0);assert.equal(f.calls,1);assert.equal(done.headers.location,undefined);}});
test('failed stale browser transaction is consumed and replay does not resubmit original human token',async()=>{const f=await setup(412),flow=await f.begin();assert.equal((await f.finish(flow)).status,409);assert.equal((await f.finish(flow)).status,401);assert.equal(f.calls,1);assert.equal(f.approvals,0);});
test('stale approval retains original IdP subject and parent session continuity checks',async()=>{for(const mode of ['subject','session']){const f=await setup(412),flow=await f.begin();if(mode==='subject')f.changeSubject('other');const result=await f.finish(flow,'/auth/approval/callback',mode==='session'?flow.cookie:undefined);assert.equal(result.status,401);assert.equal(f.calls,0);assert.equal(f.approvals,0);}});
