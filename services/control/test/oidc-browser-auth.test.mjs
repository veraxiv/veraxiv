import {MemoryBrowserSessionStore} from '../dist/browser-session-store.js';
import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { createLocalJWKSet, SignJWT } from "jose";
import { OidcBrowserAuthenticator, oidcBrowserConfigFromEnvironment } from "../dist/oidc-browser-auth.js";

const issuer = "https://identity.example.test/tenant";
const audience = "veraxiv-console";
const clientId = "veraxiv-browser";
const { privateKey, publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const jwk = publicKey.export({ format: "jwk" });
jwk.kid = "browser-key";
jwk.alg = "RS256";
jwk.use = "sig";
const keySet = createLocalJWKSet({ keys: [jwk] });
const config = {
  issuer,
  audience,
  jwksUri: "https://identity.example.test/keys",
  authorizationEndpoint: "https://identity.example.test/authorize",
  tokenEndpoint: "https://identity.example.test/token",
  clientId,
  clientSecret: "test-client-secret",
  redirectUri: "https://control.example.test/auth/oidc/callback",
  publicOrigin: "https://control.example.test",
  webOrigin: "https://control.example.test:3000",
  maxTokenAgeSeconds: 300,
  sessionTtlSeconds: 600,
};

function responseRecorder() {
  return {
    status: 0,
    headers: {},
    body: undefined,
    writeHead(status, headers) { this.status = status; this.headers = { ...this.headers, ...headers }; },
    setHeader(name, value) { this.headers[name] = value; },
    end(body) { this.body = body; },
  };
}

function request(url, { method = "GET", cookie, origin } = {}) {
  return {
    method,
    url,
    headers: {
      host: "control.example.test",
      ...(cookie ? { cookie } : {}),
      ...(origin ? { origin } : {}),
    },
  };
}

function membershipResolver() {
  const calls = [];
  return {
    calls,
    available: async () => [Object.freeze({tenantId:"tenant-db",principalId:"person-db",roles:new Set(["console_reader"])})],
    resolve: async (...args) => {
      calls.push(args);
      return Object.freeze({ tenantId: "tenant-db", principalId: "person-db", roles: new Set(["console_reader"]) });
    },
  };
}

async function signedIdToken(nonce, claims = {}) {
  const now = Math.floor(Date.now() / 1000);
  return new SignJWT({ nonce, ...claims })
    .setProtectedHeader({ alg: "RS256", kid: "browser-key" })
    .setIssuer(issuer).setAudience(audience).setSubject("oidc-subject")
    .setIssuedAt(now).setExpirationTime(now + 120).sign(privateKey);
}

test("login start uses state, nonce, PKCE S256, a fixed callback and a browser binding cookie", async () => {
  const auth = new OidcBrowserAuthenticator(config, membershipResolver(), keySet, async () => { throw new Error("not called"); });
  const response = responseRecorder();
  assert.equal(await auth.handlePublic(request("/auth/oidc/start"), response), true);
  assert.equal(response.status, 302);
  const redirect = new URL(response.headers.location);
  assert.equal(redirect.origin, "https://identity.example.test");
  assert.equal(redirect.searchParams.get("redirect_uri"), config.redirectUri);
  assert.equal(redirect.searchParams.get("response_type"), "code");
  assert.equal(redirect.searchParams.get("scope"), "openid");
  assert.equal(redirect.searchParams.get("code_challenge_method"), "S256");
  assert.match(redirect.searchParams.get("state"), /^[A-Za-z0-9_-]{40,}$/);
  assert.match(redirect.searchParams.get("nonce"), /^[A-Za-z0-9_-]{40,}$/);
  assert.match(redirect.searchParams.get("code_challenge"), /^[A-Za-z0-9_-]{43}$/);
  assert.match(response.headers["set-cookie"], /HttpOnly; Secure; SameSite=Lax/);
  assert.match(response.headers["set-cookie"], /Path=\/auth\/oidc\/callback/);
});

test("callback exchanges a one-use PKCE code, verifies the ID token and issues an opaque session", async () => {
  const membership = membershipResolver();
  let exchanged;
  let expectedNonce;
  const auth = new OidcBrowserAuthenticator(config, membership, keySet, async (_url, init) => {
    exchanged = init;
    const verifier = new URLSearchParams(init.body).get("code_verifier");
    assert.ok(verifier);
    assert.match(init.headers.authorization, /^Basic /);
    assert.equal(init.redirect, "error");
    const idToken = await signedIdToken(expectedNonce);
    return new Response(JSON.stringify({ id_token: idToken, access_token: "discarded-access-token" }), {
      status: 200, headers: { "content-type": "application/json" },
    });
  });
  const start = responseRecorder();
  await auth.handlePublic(request("/auth/oidc/start"), start);
  const authorization = new URL(start.headers.location);
  expectedNonce = authorization.searchParams.get("nonce");
  const state = authorization.searchParams.get("state");
  const transactionCookie = start.headers["set-cookie"].split(";")[0];
  const callback = responseRecorder();
  await auth.handlePublic(request(`/auth/oidc/callback?code=single-use-code&state=${state}`, { cookie: transactionCookie }), callback);
  assert.equal(callback.status, 303);
  assert.equal(callback.headers.location, `${config.webOrigin}/console`);
  assert.equal(exchanged.method, "POST");
  assert.equal(new URLSearchParams(exchanged.body).get("code"), "single-use-code");
  const cookies = callback.headers["set-cookie"];
  const sessionCookie = cookies.find((cookie) => cookie.startsWith("vrx_console_session="));
  assert.ok(sessionCookie);
  assert.match(sessionCookie, /HttpOnly; Secure; SameSite=Lax/);
  const rawSession = sessionCookie.split(";")[0];
  const context = await auth.authenticate(request("/v1/actions", { cookie: rawSession }));
  assert.equal(context.tenantId, "tenant-db");
  const mutationContext = await auth.authenticate(request("/v1/incidents/incident-a/acknowledge", { method: "POST", cookie: rawSession, origin: config.webOrigin }));
  assert.equal(mutationContext.tenantId, "tenant-db");
  assert.deepEqual(membership.calls, [[issuer, "oidc-subject", undefined], [issuer, "oidc-subject", undefined]]);
  assert.doesNotMatch(sessionCookie, /access-token|id_token|oidc-subject/);

  const replay = responseRecorder();
  await auth.handlePublic(request(`/auth/oidc/callback?code=single-use-code&state=${state}`, { cookie: transactionCookie }), replay);
  assert.equal(replay.status, 401);
  assert.equal(membership.calls.length, 2);
});

test("callback rejects mismatched browser binding before exchanging the code", async () => {
  let requests = 0;
  const auth = new OidcBrowserAuthenticator(config, membershipResolver(), keySet, async () => { requests++; throw new Error("unexpected"); });
  const start = responseRecorder();
  await auth.handlePublic(request("/auth/oidc/start"), start);
  const state = new URL(start.headers.location).searchParams.get("state");
  const response = responseRecorder();
  await auth.handlePublic(request(`/auth/oidc/callback?code=single-use-code&state=${state}`), response);
  assert.equal(response.status, 401);
  assert.equal(requests, 0);
});

test("cookie mutation requests require the configured origin and membership is refreshed per request", async () => {
  const membership = membershipResolver();
  const auth = new OidcBrowserAuthenticator(config, membership, keySet);
  await assert.rejects(auth.authenticate(request("/v1/incidents/incident-a/resolve", { method: "POST", cookie: `vrx_console_session=${"x".repeat(43)}`, origin: "https://attacker.example" })), { message: "CSRF_ORIGIN_INVALID" });
  assert.equal(membership.calls.length, 0);
  await assert.rejects(auth.authenticate(request("/v1/actions")), { message: "AUTHENTICATION_FAILED" });
});

test("credentialed CORS preflight is limited to the configured web origin and headers", async () => {
  const auth = new OidcBrowserAuthenticator(config, membershipResolver(), keySet);
  const allowed = responseRecorder();
  await auth.handlePublic({
    method: "OPTIONS", url: "/v1/incidents/incident-a/acknowledge",
    headers: {
      host: "control.example.test", origin: config.webOrigin,
      "access-control-request-method": "POST",
      "access-control-request-headers": "content-type, x-veraxiv-tenant",
    },
  }, allowed);
  assert.equal(allowed.status, 204);
  assert.equal(allowed.headers["access-control-allow-origin"], config.webOrigin);
  assert.equal(allowed.headers["access-control-allow-credentials"], "true");

  const denied = responseRecorder();
  await auth.handlePublic({
    method: "OPTIONS", url: "/v1/actions", headers: {
      host: "control.example.test", origin: "https://attacker.example",
      "access-control-request-method": "POST", "access-control-request-headers": "content-type",
    },
  }, denied);
  assert.equal(denied.status, 403);
});

test("public login-method discovery is exact-origin and reports only configured SAML availability", async () => {
  const auth = new OidcBrowserAuthenticator({ ...config, samlEnabled: true }, membershipResolver(), keySet);
  const response = responseRecorder();
  assert.equal(await auth.handlePublic(request("/auth/login-methods", { origin: config.webOrigin }), response), true);
  assert.equal(response.status, 200);
  assert.equal(response.headers["access-control-allow-origin"], config.webOrigin);
  assert.deepEqual(JSON.parse(response.body), {sql_review_step_up:false,oidc:true,saml:true,saml_providers:[],approval_step_up:false,registry_step_up:false,organization_retirement_step_up:false,access_role_step_up:false,runtime_configuration_step_up:false,membership_invitation_step_up:false,console_ownership_step_up:false,billing_account_step_up:false,billing_portal_step_up:false,billing_checkout_binding_step_up:false,billing_checkout_step_up:false,billing_checkout_inspection_step_up:false,billing_checkout_resolution_step_up:false,workspace_provisioning:false});
  const disabled = new OidcBrowserAuthenticator(config, membershipResolver(), keySet);
  const disabledResponse = responseRecorder();
  await disabled.handlePublic(request("/auth/login-methods"), disabledResponse);
  assert.deepEqual(JSON.parse(disabledResponse.body), {sql_review_step_up:false,oidc:true,saml:false,saml_providers:[],approval_step_up:false,registry_step_up:false,organization_retirement_step_up:false,access_role_step_up:false,runtime_configuration_step_up:false,membership_invitation_step_up:false,console_ownership_step_up:false,billing_account_step_up:false,billing_portal_step_up:false,billing_checkout_binding_step_up:false,billing_checkout_step_up:false,billing_checkout_inspection_step_up:false,billing_checkout_resolution_step_up:false,workspace_provisioning:false});
});

test("logout is same-origin, expires the HttpOnly cookie and invalidates the server session", async () => {
  let expectedNonce;
  const login = new OidcBrowserAuthenticator(config, membershipResolver(), keySet, async () => new Response(JSON.stringify({ id_token: await signedIdToken(expectedNonce) }), { status: 200, headers: { "content-type": "application/json" } }));
  const loginStart = responseRecorder();
  await login.handlePublic(request("/auth/oidc/start"), loginStart);
  const loginAuthorization = new URL(loginStart.headers.location);
  expectedNonce = loginAuthorization.searchParams.get("nonce");
  const loginResponse = responseRecorder();
  await login.handlePublic(request(`/auth/oidc/callback?code=ok&state=${loginAuthorization.searchParams.get("state")}`, { cookie: loginStart.headers["set-cookie"].split(";")[0] }), loginResponse);
  const sessionCookie = loginResponse.headers["set-cookie"].find((cookie) => cookie.startsWith("vrx_console_session=")).split(";")[0];
  const logout = responseRecorder();
  await login.handlePublic(request("/auth/logout", { method: "POST", cookie: sessionCookie, origin: config.publicOrigin }), logout);
  assert.equal(logout.status, 204);
  assert.match(logout.headers["set-cookie"], /Max-Age=0/);
  await assert.rejects(login.authenticate(request("/v1/actions", { cookie: sessionCookie })), { message: "AUTHENTICATION_FAILED" });
});

test("browser OIDC configuration rejects insecure endpoints and missing client credentials", () => {
  const resolver = membershipResolver();
  assert.throws(() => new OidcBrowserAuthenticator({ ...config, tokenEndpoint: "http://identity.example.test/token" }, resolver, keySet), { message: "OIDC_BROWSER_CONFIGURATION_INVALID" });
  assert.throws(() => new OidcBrowserAuthenticator({ ...config, redirectUri: "https://other.example.test/callback" }, resolver, keySet), { message: "OIDC_BROWSER_CONFIGURATION_INVALID" });
  assert.throws(() => new OidcBrowserAuthenticator({ ...config, webOrigin: "https://unrelated.example.test" }, resolver, keySet), { message: "OIDC_BROWSER_CONFIGURATION_INVALID" });
  assert.throws(() => oidcBrowserConfigFromEnvironment({}), { message: "OIDC_BROWSER_CONFIGURATION_REQUIRED" });
});

test('SAML provider discovery returns only immutable configured labels and fixed paths',async()=>{const providers=[{id:'enterprise',label:'Enterprise SSO',startPath:'/auth/saml/enterprise/start'}],auth=new OidcBrowserAuthenticator({...config,samlEnabled:true,samlProviders:providers},membershipResolver(),keySet);providers[0].startPath='https://attacker.test';const response=responseRecorder();await auth.handlePublic(request('/auth/login-methods',{origin:config.webOrigin}),response);assert.equal(response.status,200);assert.deepEqual(JSON.parse(response.body).saml_providers,[{id:'enterprise',label:'Enterprise SSO',startPath:'/auth/saml/enterprise/start'}]);assert.equal(response.headers['cache-control'],'no-store');});
test('SAML provider discovery rejects foreign URLs duplicate ids disabled catalog and credential fields',()=>{const row={id:'enterprise',label:'Enterprise SSO',startPath:'/auth/saml/enterprise/start'};for(const providers of [[{...row,startPath:'https://attacker.test'}],[row,row],[{...row,privateKey:'sentinel'}],[null]])assert.throws(()=>new OidcBrowserAuthenticator({...config,samlEnabled:true,samlProviders:providers},membershipResolver(),keySet),/SAML_CONFIGURATION_INVALID/);assert.throws(()=>new OidcBrowserAuthenticator({...config,samlProviders:[row]},membershipResolver(),keySet),/SAML_CONFIGURATION_INVALID/);});

const bindingDigest='sha256:'+'a'.repeat(64),sessionBinding=()=>({providerDigest:bindingDigest,nameIdFormat:'urn:opaque',sessionIndex:'private-index-sentinel'});
function samlMembership(){return {...membershipResolver(),available:async()=>[{tenantId:'tenant-db',principalId:'person-db'}]};}
async function establishSaml(auth,binding=sessionBinding()){const response=responseRecorder();await auth.establishFederatedSession(response,'https://saml.example.test/entity','saml-subject',binding);return response.headers['set-cookie'].find(value=>value.startsWith('vrx_console_session=')).split(';')[0];}
test('SAML current provider session resolves only current server membership roles',async()=>{const membership=samlMembership(),auth=new OidcBrowserAuthenticator({...config,samlEnabled:true,samlProviderDigests:[bindingDigest]},membership,keySet);const cookie=await establishSaml(auth),actor=await auth.authenticate(request('/v1/actions',{cookie}));assert.equal(actor.principalId,'person-db');assert.deepEqual([...actor.roles],['console_reader']);assert.deepEqual(membership.calls[0].slice(0,2),['https://saml.example.test/entity','saml-subject']);});
test('SAML current provider root replacement invalidates prior opaque session without fallback',async()=>{const store=new MemoryBrowserSessionStore(),auth=new OidcBrowserAuthenticator({...config,samlProviderDigests:[bindingDigest]},samlMembership(),keySet,undefined,store),cookie=await establishSaml(auth),changed=new OidcBrowserAuthenticator({...config,samlProviderDigests:['sha256:'+'b'.repeat(64)]},samlMembership(),keySet,undefined,store);await assert.rejects(changed.authenticate(request('/v1/actions',{cookie})),/AUTHENTICATION_FAILED/);});
test('SAML current provider policy refuses unbound legacy external session or unconfigured proof',async()=>{const store=new MemoryBrowserSessionStore(),legacy=new OidcBrowserAuthenticator(config,samlMembership(),keySet,undefined,store),cookie=await (async()=>{const response=responseRecorder();await legacy.establishFederatedSession(response,'https://saml.example.test/entity','saml-subject');return response.headers['set-cookie'].find(value=>value.startsWith('vrx_console_session=')).split(';')[0];})();const current=new OidcBrowserAuthenticator({...config,samlProviderDigests:[bindingDigest]},samlMembership(),keySet,undefined,store);await assert.rejects(current.authenticate(request('/v1/actions',{cookie})),/AUTHENTICATION_FAILED/);await assert.rejects(current.establishFederatedSession(responseRecorder(),'https://saml.example.test/entity','subject'),/AUTHENTICATION_FAILED/);await assert.rejects(establishSaml(current,{...sessionBinding(),providerDigest:'sha256:'+'c'.repeat(64)}),/AUTHENTICATION_FAILED/);});
test('SAML current provider binding cannot introduce roles tenant private key or malformed roots',async()=>{const auth=new OidcBrowserAuthenticator({...config,samlProviderDigests:[bindingDigest]},samlMembership(),keySet);for(const value of [{...sessionBinding(),role:'admin'},{...sessionBinding(),tenantId:'other'},{...sessionBinding(),privateKey:'private-sentinel'}])await assert.rejects(establishSaml(auth,value),/SAML_SESSION_BINDING_INVALID/);for(const roots of [[bindingDigest,bindingDigest],['bad']])assert.throws(()=>new OidcBrowserAuthenticator({...config,samlProviderDigests:roots},samlMembership(),keySet),/SAML_CONFIGURATION_INVALID/);});
test('SAML current provider private binding roots and session index do not appear in public discovery',async()=>{const auth=new OidcBrowserAuthenticator({...config,samlEnabled:true,samlProviderDigests:[bindingDigest]},samlMembership(),keySet),response=responseRecorder();await auth.handlePublic(request('/auth/login-methods'),response);assert(!response.body.includes(bindingDigest));assert(!response.body.includes('private-index-sentinel'));});
