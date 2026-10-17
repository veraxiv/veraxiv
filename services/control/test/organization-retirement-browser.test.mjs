// Synthetic original-IdP state-machine tests, not hosted/browser qualification.
import {test} from "node:test";
import assert from "node:assert/strict";
import {generateKeyPairSync} from "node:crypto";
import {Readable} from "node:stream";
import {resolve} from "node:path";
import {createLocalJWKSet,SignJWT} from "jose";
import {OidcBrowserAuthenticator} from "../dist/oidc-browser-auth.js";
import {MemoryBrowserSessionStore} from "../dist/browser-session-store.js";
import {canonicalOrganizationRetirement} from "../dist/organization-retirement-native.js";
const issuer="https://identity.task.invalid/realm",origin="https://control.task.invalid";
const config={issuer,audience:"task-console",jwksUri:"https://identity.task.invalid/keys",authorizationEndpoint:"https://identity.task.invalid/authorize",tokenEndpoint:"https://identity.task.invalid/token",clientId:"task-client",clientSecret:"synthetic-private-client",redirectUri:origin+"/auth/oidc/callback",publicOrigin:origin,webOrigin:origin,sessionTtlSeconds:600};
const {privateKey,publicKey}=generateKeyPairSync("rsa",{modulusLength:2048}),jwk={...publicKey.export({format:"jwk"}),alg:"RS256",use:"sig",kid:"task-key"};
process.env.VERAXIV_ORGANIZATION_RETIREMENT_REQUEST_BIN=resolve(new URL("../../../enforcement/crypto/target/debug/veraxiv-organization-retirement-request",import.meta.url).pathname);
function response(){return {status:0,headers:{},writeHead(status,headers){this.status=status;Object.assign(this.headers,headers);},setHeader(key,value){this.headers[key]=value;},end(body){this.body=body;}};}
function request(url,{method="GET",cookie,body,requestOrigin=origin}={}){const source=Readable.from(body?[Buffer.from(JSON.stringify(body))]:[]);Object.assign(source,{url,method,headers:{host:"control.task.invalid",origin:requestOrigin,...(cookie?{cookie}:{}),...(body?{"content-type":"application/json"}:{})}});return source;}
function fixture(enabled=true){
 const roles=new Set(["identity_admin","console_reader"]),actor={tenantId:"tenant-browser",principalId:"human-owner",roles},captured=[];
 const state={nonce:"",subject:"original-owner",token:"",fetches:0};
 const membership={resolve:async(verifiedIssuer,subject,tenant)=>{assert.equal(verifiedIssuer,issuer);if(tenant!==undefined)assert.equal(tenant,actor.tenantId);return actor;},available:async()=>[actor]};
 const fetcher=async()=>{state.fetches++;const now=Math.floor(Date.now()/1000);state.token=await new SignJWT({nonce:state.nonce,azp:config.clientId,auth_time:now,acr:"urn:veraxiv:mfa",amr:["otp"],roles:["access_admin"]}).setProtectedHeader({alg:"RS256",kid:"task-key"}).setIssuer(issuer).setAudience(config.audience).setSubject(state.subject).setIssuedAt(now).setExpirationTime(now+120).sign(privateKey);return new Response(JSON.stringify({id_token:state.token}),{status:200,headers:{"content-type":"application/json"}});};
 const auth=new OidcBrowserAuthenticator(config,membership,createLocalJWKSet({keys:[jwk]}),fetcher,new MemoryBrowserSessionStore(),undefined,async(token,intent)=>{captured.push({token,intent});},false,false,false,undefined,false,undefined,undefined,enabled);
 const body={schema_version:"1.0",tenant_id:actor.tenantId,organization_id:"org-a",expected_version:1,idempotency_key:"retire-browser"};
 const draft=canonicalOrganizationRetirement(actor,body);
 return {auth,actor,roles,state,captured,draft};
}
async function login(task){
 const start=response();await task.auth.handlePublic(request("/auth/oidc/start"),start);const authorization=new URL(start.headers.location);task.state.nonce=authorization.searchParams.get("nonce");
 const callback=response();await task.auth.handlePublic(request(`/auth/oidc/callback?code=task&state=${authorization.searchParams.get("state")}`,{cookie:start.headers["set-cookie"].split(";")[0]}),callback);assert.equal(callback.status,303);
 return callback.headers["set-cookie"].find(cookie=>cookie.startsWith("vrx_console_session=")).split(";")[0];
}
async function prepare(task,cookie,overrides={}){
 const result=response();await task.auth.handlePublic(request("/auth/registry/start",{method:"POST",cookie,body:{operation:task.draft.operation,draft:task.draft.draft,digest:task.draft.digest,...overrides}}),result);assert.equal(result.status,200);
 const authorize=new URL(JSON.parse(result.body).authorization_url);task.state.nonce=authorize.searchParams.get("nonce");
 return {authorize,cookie:cookie+"; "+result.headers["set-cookie"].split(";")[0]};
}
async function callback(task,prepared){const result=response();await task.auth.handlePublic(request(`/auth/registry/callback?code=fresh&state=${prepared.authorize.searchParams.get("state")}`,{cookie:prepared.cookie}),result);return result;}

test('retirement step-up uses original PKCE nonce and refuses unconfirmed native outcome',async()=>{const task=fixture(),cookie=await login(task),prepared=await prepare(task,cookie);assert.match(task.state.nonce,new RegExp('^vrx-admin:retire-organization:'+task.draft.digest+':'));assert.equal(prepared.authorize.searchParams.get('max_age'),'0');assert.equal((await callback(task,prepared)).status,401);assert.equal(task.captured.length,1);assert.equal(task.captured[0].token,task.state.token);const count=task.state.fetches;assert.equal((await callback(task,prepared)).status,401);assert.equal(task.state.fetches,count);});
test('disabled retirement refuses preparation despite current role',async()=>{const task=fixture(false),cookie=await login(task);await assert.rejects(prepare(task,cookie),/ORGANIZATION_RETIREMENT_UNAVAILABLE/);assert.equal(task.captured.length,0);});
test('role removal after preparation cannot be restored by IdP role claims',async()=>{const task=fixture(),cookie=await login(task),prepared=await prepare(task,cookie);task.roles.delete('identity_admin');assert.equal((await callback(task,prepared)).status,401);assert.equal(task.captured.length,0);});
test('changed original MFA subject cannot consume another actor retirement',async()=>{const task=fixture(),cookie=await login(task),prepared=await prepare(task,cookie);task.state.subject='another-subject';assert.equal((await callback(task,prepared)).status,401);assert.equal(task.captured.length,0);});
test('altered retirement digest bytes fields tenant and unsupported operation refuse before submission',async()=>{const task=fixture(),cookie=await login(task);for(const overrides of [{digest:'sha256:'+'0'.repeat(64)},{draft:task.draft.draft+' '},{operation:'delete-organization'},{draft:task.draft.draft.replace('tenant-browser','other-tenant')},{draft:JSON.stringify({...JSON.parse(task.draft.draft),actor:'human-owner'})}])await assert.rejects(prepare(task,cookie,overrides),/INVALID_BODY|INVALID_ORGANIZATION_RETIREMENT/);assert.equal(task.captured.length,0);});
test('cross origin and missing original browser cookie cannot submit retirement',async()=>{const task=fixture(),cookie=await login(task);await assert.rejects(task.auth.handlePublic(request('/auth/registry/start',{method:'POST',cookie,requestOrigin:'https://attacker.invalid',body:{operation:task.draft.operation,draft:task.draft.draft,digest:task.draft.digest}}),response()),/CSRF_ORIGIN_INVALID/);const prepared=await prepare(task,cookie);prepared.cookie=prepared.cookie.split('; ').find(value=>value.startsWith('vrx_registry_tx='));assert.equal((await callback(task,prepared)).status,401);assert.equal(task.captured.length,0);});
