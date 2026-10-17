// Synthetic original-IdP state-machine tests, not hosted/browser qualification.
import {test} from "node:test";
import assert from "node:assert/strict";
import {generateKeyPairSync} from "node:crypto";
import {Readable} from "node:stream";
import {resolve} from "node:path";
import {createLocalJWKSet,SignJWT} from "jose";
import {OidcBrowserAuthenticator} from "../dist/oidc-browser-auth.js";
import {MemoryBrowserSessionStore} from "../dist/browser-session-store.js";
import {canonicalInvitationDraft} from "../dist/membership-invitation-native.js";
const issuer="https://identity.task.invalid/realm",origin="https://control.task.invalid";
const config={issuer,audience:"task-console",jwksUri:"https://identity.task.invalid/keys",authorizationEndpoint:"https://identity.task.invalid/authorize",tokenEndpoint:"https://identity.task.invalid/token",clientId:"task-client",clientSecret:"synthetic-private-client",redirectUri:origin+"/auth/oidc/callback",publicOrigin:origin,webOrigin:origin,sessionTtlSeconds:600};
const {privateKey,publicKey}=generateKeyPairSync("rsa",{modulusLength:2048}),jwk={...publicKey.export({format:"jwk"}),alg:"RS256",use:"sig",kid:"task-key"};
process.env.VERAXIV_MEMBERSHIP_INVITATION_REQUEST_BIN=resolve(new URL("../../../enforcement/crypto/target/debug/veraxiv-membership-invitation-request",import.meta.url).pathname);
function response(){return {status:0,headers:{},writeHead(status,headers){this.status=status;Object.assign(this.headers,headers);},setHeader(key,value){this.headers[key]=value;},end(body){this.body=body;}};}
function request(url,{method="GET",cookie,body,requestOrigin=origin}={}){const source=Readable.from(body?[Buffer.from(JSON.stringify(body))]:[]);Object.assign(source,{url,method,headers:{host:"control.task.invalid",origin:requestOrigin,...(cookie?{cookie}:{}),...(body?{"content-type":"application/json"}:{})}});return source;}
function fixture(enabled=true,recipientFlow=false){
 const roles=new Set(["access_admin","console_reader"]),actor={tenantId:"tenant-browser",principalId:"human-owner",roles},captured=[];
 const state={nonce:"",subject:"original-owner",token:"",fetches:0};
 const membership={resolve:async(verifiedIssuer,subject,tenant)=>{assert.equal(verifiedIssuer,issuer);if(tenant!==undefined)assert.equal(tenant,actor.tenantId);return actor;},available:async()=>[actor]};
 const fetcher=async()=>{state.fetches++;const now=Math.floor(Date.now()/1000);state.token=await new SignJWT({nonce:state.nonce,azp:config.clientId,auth_time:now,acr:"urn:veraxiv:mfa",amr:["otp"],roles:["access_admin"]}).setProtectedHeader({alg:"RS256",kid:"task-key"}).setIssuer(issuer).setAudience(config.audience).setSubject(state.subject).setIssuedAt(now).setExpirationTime(now+120).sign(privateKey);return new Response(JSON.stringify({id_token:state.token}),{status:200,headers:{"content-type":"application/json"}});};
 const context={tenantId:actor.tenantId,invitationId:"invite-browser",organizationId:"org-a",principalId:"human-recipient",recipientIssuer:issuer,recipientSubject:"original-recipient",status:"PENDING",expiresAt:new Date((Math.floor(Date.now()/1000)+600)*1000).toISOString(),ownerCurrent:true,membershipCurrent:false,expired:false,origin:{synthetic:true},transition:null,consoleAccess:"NOT_GRANTED_BY_INVITATION",workloadAuthority:"NOT_GRANTED_BY_INVITATION"};
 const flow=recipientFlow?{context:async(tenant,invitation)=>{if(tenant!==context.tenantId||invitation!==context.invitationId)throw new Error("MEMBERSHIP_INVITATION_UNAVAILABLE");return context;},submit:async(token,intent)=>{captured.push({token,intent});context.status="ACCEPTED";context.membershipCurrent=true;}}:undefined;
 const auth=new OidcBrowserAuthenticator(config,membership,createLocalJWKSet({keys:[jwk]}),fetcher,new MemoryBrowserSessionStore(),undefined,async(token,intent)=>{captured.push({token,intent});},true,false,enabled,flow);
 const body={schema_version:"1.0",tenant_id:actor.tenantId,organization_id:"org-a",principal_id:"human-recipient",invitation_id:"invite-browser",recipient_issuer:issuer,recipient_subject:"original-recipient",expected_generation:3,expires_at:new Date((Math.floor(Date.now()/1000)+600)*1000).toISOString(),idempotency_key:"invite-browser"};
 const draft=canonicalInvitationDraft(actor,"create-membership-invitation",body);
 return {auth,actor,roles,state,captured,draft,context};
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
test("owner invitation step-up binds exact digest and forwards only the original token once",async()=>{
 const task=fixture(),cookie=await login(task),prepared=await prepare(task,cookie);
 assert.match(task.state.nonce,new RegExp(`^vrx-admin:create-membership-invitation:${task.draft.digest}:`));assert.equal(prepared.authorize.searchParams.get("prompt"),"login");assert.equal(prepared.authorize.searchParams.get("max_age"),"0");
 const result=await callback(task,prepared);assert.equal(result.status,303);assert.equal(task.captured.length,1);assert.equal(task.captured[0].token,task.state.token);assert.equal(task.captured[0].intent.draft,task.draft.draft);assert.equal(task.captured[0].intent.principalId,"human-owner");
 const count=task.state.fetches;assert.equal((await callback(task,prepared)).status,401);assert.equal(task.state.fetches,count);assert.equal(task.captured.length,1);
});
test("disabling invitation step-up refuses otherwise valid owner requests",async()=>{
 const task=fixture(false),cookie=await login(task);
 await assert.rejects(prepare(task,cookie),/FORBIDDEN/);assert.equal(task.captured.length,0);
});
test("current owner role removal cannot be replaced by signed IdP role claims",async()=>{
 const task=fixture(),cookie=await login(task),prepared=await prepare(task,cookie);task.roles.delete("access_admin");
 assert.equal((await callback(task,prepared)).status,401);assert.equal(task.captured.length,0);
});
test("a different authenticated subject cannot take over the owner's prepared invitation",async()=>{
 const task=fixture(),cookie=await login(task),prepared=await prepare(task,cookie);task.state.subject="another-original-subject";
 assert.equal((await callback(task,prepared)).status,401);assert.equal(task.captured.length,0);
});
test("altered canonical bytes operation digest and tenant are refused before MFA transaction",async()=>{
 const task=fixture(),cookie=await login(task);
 for(const overrides of [{digest:`sha256:${"a".repeat(64)}`},{operation:"accept-membership-invitation"},{draft:task.draft.draft+" "},
  {draft:task.draft.draft.replace('"tenant-browser"','"other-tenant"')}])
  await assert.rejects(prepare(task,cookie,overrides),/INVALID_BODY|INVALID_MEMBERSHIP_INVITATION/);
 assert.equal(task.captured.length,0);
});
test("cross-origin requests and missing browser-session bindings cannot submit invitations",async()=>{
 const task=fixture(),cookie=await login(task);
 await assert.rejects(task.auth.handlePublic(request("/auth/registry/start",{method:"POST",cookie,requestOrigin:"https://attacker.task.invalid",body:{operation:task.draft.operation,draft:task.draft.draft,digest:task.draft.digest}}),response()),/CSRF_ORIGIN_INVALID/);
 const prepared=await prepare(task,cookie);prepared.cookie=prepared.cookie.split("; ").find(value=>value.startsWith("vrx_registry_tx="));
 assert.equal((await callback(task,prepared)).status,401);assert.equal(task.captured.length,0);
});
async function recipientReview(task){
 task.state.subject="original-recipient";
 const start=response();await task.auth.handlePublic(request("/auth/invitations/start",{method:"POST",body:{tenantId:task.actor.tenantId,invitationId:"invite-browser"}}),start);assert.equal(start.status,200);
 const authorization=new URL(JSON.parse(start.body).authorization_url);task.state.nonce=authorization.searchParams.get("nonce");
 const callback=response();await task.auth.handlePublic(request(`/auth/invitations/review-callback?code=review&state=${authorization.searchParams.get("state")}`,{cookie:start.headers["set-cookie"].split(";")[0]}),callback);
 return {authorization,callback,cookie:callback.headers["set-cookie"]?.find(value=>value.startsWith("vrx_invitation_recipient="))?.split(";")[0]};
}
async function recipientAcceptStart(task,cookie){
 const start=response();await task.auth.handlePublic(request("/auth/invitations/accept",{method:"POST",cookie,body:{tenantId:task.actor.tenantId,invitationId:"invite-browser"}}),start);assert.equal(start.status,200);
 const authorization=new URL(JSON.parse(start.body).authorization_url);task.state.nonce=authorization.searchParams.get("nonce");
 return {authorization,cookie:cookie+"; "+start.headers["set-cookie"].split(";")[0]};
}
async function recipientAcceptCallback(task,prepared){const result=response();await task.auth.handlePublic(request(`/auth/invitations/accept-callback?code=accept&state=${prepared.authorization.searchParams.get("state")}`,{cookie:prepared.cookie}),result);return result;}
test("original recipient review makes only a separate read-only session which cannot authenticate console APIs",async()=>{
 const task=fixture(true,true),review=await recipientReview(task);assert.equal(review.callback.status,303);assert.ok(review.cookie);
 assert.equal(review.callback.headers["set-cookie"].some(value=>value.startsWith("vrx_console_session=")),false);assert.equal(task.captured.length,0);
 await assert.rejects(task.auth.authenticate(request("/v1/actions",{cookie:review.cookie})),/AUTHENTICATION_FAILED/);
 await assert.rejects(task.auth.authenticate(request("/v1/actions",{cookie:review.cookie.replace("vrx_invitation_recipient=","vrx_console_session=")})),/AUTHENTICATION_FAILED/);
 const view=response();await task.auth.handlePublic(request("/auth/invitations/view?tenantId=tenant-browser&invitationId=invite-browser",{cookie:review.cookie}),view);assert.equal(view.status,200);
 const data=JSON.parse(view.body);assert.equal(data.principalId,"human-recipient");assert.equal(data.consoleAccess,"NOT_GRANTED_BY_INVITATION");assert.equal(Object.hasOwn(data,"recipientSubject"),false);
});
test("explicit recipient consent requests separate body-bound MFA and returns only recorded identity status",async()=>{
 const task=fixture(true,true),review=await recipientReview(task),prepared=await recipientAcceptStart(task,review.cookie);
 assert.match(task.state.nonce,/^vrx-admin:accept-membership-invitation:sha256:[a-f0-9]{64}:/);assert.equal(prepared.authorization.searchParams.get("max_age"),"0");
 const accepted=await recipientAcceptCallback(task,prepared);assert.equal(accepted.status,303);assert.equal(task.captured.length,1);assert.equal(task.captured[0].token,task.state.token);assert.equal(task.captured[0].intent.stage,"ACCEPT");
 assert.equal(accepted.headers["set-cookie"].some(value=>value.startsWith("vrx_console_session=")),false);assert.equal(new URL(accepted.headers.location).searchParams.has("status"),false);
 const view=response();await task.auth.handlePublic(request("/auth/invitations/view?tenantId=tenant-browser&invitationId=invite-browser",{cookie:review.cookie}),view);assert.equal(JSON.parse(view.body).status,"ACCEPTED");
 const fetches=task.state.fetches;assert.equal((await recipientAcceptCallback(task,prepared)).status,401);assert.equal(task.state.fetches,fetches);assert.equal(task.captured.length,1);
});
test("link possession and claimed recipient fields cannot create a read-only recipient session",async()=>{
 const task=fixture(true,true);task.state.subject="wrong-recipient";
 const start=response();await task.auth.handlePublic(request("/auth/invitations/start",{method:"POST",body:{tenantId:task.actor.tenantId,invitationId:"invite-browser"}}),start);
 const authorization=new URL(JSON.parse(start.body).authorization_url);task.state.nonce=authorization.searchParams.get("nonce");
 const callback=response();await task.auth.handlePublic(request(`/auth/invitations/review-callback?code=review&state=${authorization.searchParams.get("state")}`,{cookie:start.headers["set-cookie"].split(";")[0]}),callback);assert.equal(callback.status,401);assert.equal(task.captured.length,0);
 await assert.rejects(task.auth.handlePublic(request("/auth/invitations/start",{method:"POST",body:{tenantId:task.actor.tenantId,invitationId:"invite-browser",recipientSubject:"original-recipient"}}),response()),/INVALID_BODY/);
});
test("recipient acceptance rechecks expiry revocation and current owner after original MFA",async()=>{
 for(const change of [{expired:true},{ownerCurrent:false},{status:"REVOKED"}]){
  const task=fixture(true,true),review=await recipientReview(task),prepared=await recipientAcceptStart(task,review.cookie);Object.assign(task.context,change);
  assert.equal((await recipientAcceptCallback(task,prepared)).status,401);assert.equal(task.captured.length,0);
 }
});
test("recipient consent requires original session subject and cannot cross another callback purpose",async()=>{
 const task=fixture(true,true),review=await recipientReview(task),prepared=await recipientAcceptStart(task,review.cookie);task.state.subject="other-recipient";
 assert.equal((await recipientAcceptCallback(task,prepared)).status,401);assert.equal(task.captured.length,0);
 const second=fixture(true,true),secondReview=await recipientReview(second),pending=await recipientAcceptStart(second,secondReview.cookie);
 const wrong=response();await second.auth.handlePublic(request(`/auth/oidc/callback?code=wrong&state=${pending.authorization.searchParams.get("state")}`,{cookie:pending.cookie}),wrong);assert.equal(wrong.status,401);assert.equal(second.captured.length,0);
});
test("recipient view and acceptance reject missing review cookies origins and altered selectors",async()=>{
 const task=fixture(true,true);
 await assert.rejects(task.auth.handlePublic(request("/auth/invitations/view?tenantId=tenant-browser&invitationId=invite-browser"),response()),/AUTHENTICATION_FAILED/);
 await assert.rejects(task.auth.handlePublic(request("/auth/invitations/accept",{method:"POST",body:{tenantId:task.actor.tenantId,invitationId:"invite-browser"}}),response()),/AUTHENTICATION_FAILED/);
 await assert.rejects(task.auth.handlePublic(request("/auth/invitations/start",{method:"POST",requestOrigin:"https://attacker.task.invalid",body:{tenantId:task.actor.tenantId,invitationId:"invite-browser"}}),response()),/CSRF_ORIGIN_INVALID/);
 const review=await recipientReview(task);
 await assert.rejects(task.auth.handlePublic(request("/auth/invitations/view?tenantId=tenant-browser&tenantId=other&invitationId=invite-browser",{cookie:review.cookie}),response()),/INVALID_BODY/);
 assert.equal(task.captured.length,0);
});
