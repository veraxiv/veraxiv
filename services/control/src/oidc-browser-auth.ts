import type {SamlLogoutEvidence} from './browser-session-store.js';
import {validateSamlSessionBinding,type SamlSessionBinding} from './saml-session-binding.js';
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { createRemoteJWKSet, jwtVerify, type JWTVerifyGetKey } from "jose";
import type {ControlAuthenticator} from "./server.js";
import {rejectDuplicateJsonKeys} from "./strict-json.js";
import { OidcControlAuthenticator, PostgresConsoleMembershipResolver, type OidcControlConfig } from "./oidc-authenticator.js";
import type { TrustedControlContext } from "./policy-lifecycle.js";
import { MemoryBrowserSessionStore, type BrowserSessionStore, type BrowserApprovalIntent, type BrowserSqlReviewIntent, type BrowserRegistryIntent,type BrowserInvitationIntent,type BrowserOwnershipIntent } from "./browser-session-store.js";
import {canonicalRegistryDraft} from "./operations.js";
import {canonicalChannelReviewerChange} from './channel-reviewer-native.js';
import {canonicalConsoleAccessDraft,type ConsoleAccessOperation} from "./console-access-administration.js";
import {canonicalInvitationDraft,type InvitationOperation} from "./membership-invitation-native.js";
import {canonicalRuntimeConfiguration} from "./runtime-configuration-native.js";
import {canonicalOwnershipProposal,canonicalOwnershipAcceptance} from "./console-ownership-native.js";
import {canonicalInvitationAcceptance} from "./membership-invitation-native.js";
import type {ConsoleOwnershipAdministration} from "./console-ownership-administration.js";
import type {MembershipInvitationAdministration} from "./membership-invitation-administration.js";
import type {WorkspaceProvisioning} from "./workspace-provisioning.js";
import type {BrowserRetirementConfirmation} from './browser-session-store.js';
import {canonicalOrganizationRetirement,confirmOrganizationRetirement} from './organization-retirement-native.js';

const TX_COOKIE = "vrx_oidc_tx";
const SESSION_COOKIE = "vrx_console_session";
const APPROVAL_TX_COOKIE = "vrx_approval_tx";
const SQL_REVIEW_TX_COOKIE="vrx_sql_review_tx";
const REGISTRY_TX_COOKIE = "vrx_registry_tx";
const OWNERSHIP_TX_COOKIE="vrx_ownership_tx";
const OWNERSHIP_SESSION_COOKIE="vrx_ownership_recipient";
const INVITATION_TX_COOKIE="vrx_invitation_tx";
const INVITATION_SESSION_COOKIE="vrx_invitation_recipient";
const ONBOARDING_TX_COOKIE="vrx_onboarding_tx";
const ONBOARDING_SESSION_COOKIE="vrx_workspace_creator";
const TX_TTL_MS = 5 * 60_000;
const MAX_TOKEN_RESPONSE_BYTES = 16_384;

export type OidcBrowserConfig = OidcControlConfig & Readonly<{
  authorizationEndpoint: string;
  tokenEndpoint: string;
  clientId: string;
  clientSecret: string;
  redirectUri: string;
  publicOrigin: string;
  webOrigin: string;
  samlEnabled?: boolean;
  samlProviders?:readonly Readonly<{id:string;label:string;startPath:string}>[];
  samlProviderDigests?:readonly string[];
  samlLogoutProviders?:readonly Readonly<{providerDigest:string;issuer:string;path:string}>[];
  sessionTtlSeconds?: number;
}>;

type Fetcher = (input: URL | RequestInfo, init?: RequestInit) => Promise<Response>;

/** Browser OIDC code flow. IdP tokens are verified then discarded; opaque
 * sessions use configured storage. Tenant/roles are re-resolved from PostgreSQL
 * on every request, so role removal takes effect immediately.
 */
export class OidcBrowserAuthenticator implements ControlAuthenticator {
  private readonly issuer: string;
  private readonly audience: string;
  private readonly clientId: string;
  private readonly clientSecret: string;
  private readonly authorizationEndpoint: URL;
  private readonly tokenEndpoint: URL;
  private readonly redirectUri: URL;
  private readonly publicOrigin: string;
  private readonly webOrigin: string;
  private readonly publicHost: string;
  private readonly sessionTtlSeconds: number;
  private readonly samlEnabled: boolean;
  private readonly samlProviders:readonly Readonly<{id:string;label:string;startPath:string}>[];
  private readonly samlProviderDigests:ReadonlySet<string>|undefined;
  private readonly samlLogoutProviders:readonly Readonly<{providerDigest:string;issuer:string;path:string}>[];
  private readonly maxTokenAgeSeconds: number;
  private readonly keySet: JWTVerifyGetKey;
  private readonly fetcher: Fetcher;
  private readonly bearer: OidcControlAuthenticator;

  constructor(
    config: OidcBrowserConfig,
    private readonly membership: PostgresConsoleMembershipResolver,
    keySet?: JWTVerifyGetKey,
    fetcher: Fetcher = fetch,
    private readonly sessionStore: BrowserSessionStore = new MemoryBrowserSessionStore(),
    private readonly submitApproval?: (token: string, intent: BrowserApprovalIntent) => Promise<void>,
    private readonly submitRegistry?: (token: string, intent: BrowserRegistryIntent,actor:TrustedControlContext) => Promise<void|BrowserRetirementConfirmation>,
    private readonly consoleAccessEnabled=false,
    private readonly runtimeConfigurationEnabled=false,
    private readonly membershipInvitationsEnabled=false,
    private readonly invitationFlow?:Readonly<{context:(tenant:string,invitation:string)=>ReturnType<MembershipInvitationAdministration["recipientContext"]>;submit:(token:string,intent:BrowserInvitationIntent)=>Promise<void>}>,
    private readonly consoleOwnershipEnabled=false,
    private readonly ownershipFlow?:Readonly<{context:(tenant:string,transfer:string)=>ReturnType<ConsoleOwnershipAdministration["recipientContext"]>;submit:(token:string,intent:BrowserOwnershipIntent)=>Promise<void>}>,
    private readonly onboardingFlow?:WorkspaceProvisioning,
    private readonly organizationRetirementEnabled=false,
    private readonly retrieveSqlReview?: (token:string,intent:BrowserSqlReviewIntent)=>Promise<Readonly<Record<string,unknown>>>,
    private readonly channelReviewersEnabled=false,
  ) {
    const issuer = new URL(config.issuer);
    const jwks = new URL(config.jwksUri);
    const authorizationEndpoint = new URL(config.authorizationEndpoint);
    const tokenEndpoint = new URL(config.tokenEndpoint);
    const redirectUri = new URL(config.redirectUri);
    const publicOrigin = new URL(config.publicOrigin);
    const webOrigin = new URL(config.webOrigin);
    if (issuer.protocol !== "https:" || issuer.search || issuer.hash
      || jwks.protocol !== "https:"
      || authorizationEndpoint.protocol !== "https:"
      || tokenEndpoint.protocol !== "https:"
      || !(redirectUri.protocol === "https:" || (redirectUri.protocol === "http:" && ["localhost", "127.0.0.1", "::1"].includes(redirectUri.hostname)))
      || !(publicOrigin.protocol === "https:" || (publicOrigin.protocol === "http:" && ["localhost", "127.0.0.1", "::1"].includes(publicOrigin.hostname)))
      || redirectUri.origin !== publicOrigin.origin
      || webOrigin.hostname !== publicOrigin.hostname
      || webOrigin.pathname !== "/" || webOrigin.search || webOrigin.hash
      || !(webOrigin.protocol === "https:" || (webOrigin.protocol === "http:" && ["localhost", "127.0.0.1", "::1"].includes(webOrigin.hostname)))
      || !/^\/[A-Za-z0-9/_-]{1,256}$/.test(redirectUri.pathname)
      || publicOrigin.pathname !== "/" || publicOrigin.search || publicOrigin.hash
      || !config.audience.trim() || !config.clientId.trim() || !config.clientSecret
      || authorizationEndpoint.username || authorizationEndpoint.password
      || authorizationEndpoint.search || authorizationEndpoint.hash
      || tokenEndpoint.username || tokenEndpoint.password || tokenEndpoint.search || tokenEndpoint.hash) {
      throw new Error("OIDC_BROWSER_CONFIGURATION_INVALID");
    }
    this.issuer = config.issuer;
    this.audience = config.audience;
    this.clientId = config.clientId;
    this.clientSecret = config.clientSecret;
    this.authorizationEndpoint = authorizationEndpoint;
    this.tokenEndpoint = tokenEndpoint;
    this.redirectUri = redirectUri;
    this.publicOrigin = publicOrigin.origin;
    this.webOrigin = webOrigin.origin;
    this.publicHost = publicOrigin.host;
    this.samlEnabled = config.samlEnabled ?? false;
    const providers=config.samlProviders??[];
    if(!Array.isArray(providers)||providers.length>10||providers.length>0&&!this.samlEnabled||providers.some(value=>!value||Object.keys(value).length!==3||typeof value.id!=='string'||!/^[a-z][a-z0-9-]{0,31}$/.test(value.id)||typeof value.label!=='string'||value.label.length<1||value.label.length>80||/[\u0000-\u001f\u007f]/.test(value.label)||value.startPath!==`/auth/saml/${value.id}/start`)||new Set(providers.map(value=>value.id)).size!==providers.length)throw Error('SAML_CONFIGURATION_INVALID');
    this.samlProviders=Object.freeze(providers.map(value=>Object.freeze({...value})));
    const digests=config.samlProviderDigests;if(digests!==undefined&&(!Array.isArray(digests)||digests.length>10||digests.some(value=>typeof value!=='string'||!/^sha256:[a-f0-9]{64}$/.test(value))||new Set(digests).size!==digests.length))throw Error('SAML_CONFIGURATION_INVALID');this.samlProviderDigests=digests===undefined?undefined:new Set(digests);
    const logoutProviders=config.samlLogoutProviders??[];
    if(!Array.isArray(logoutProviders)||logoutProviders.length>10||logoutProviders.some(value=>!value||Object.keys(value).length!==3||typeof value.providerDigest!=='string'||!this.samlProviderDigests?.has(value.providerDigest)||typeof value.issuer!=='string'||value.issuer.length>2048||typeof value.path!=='string'||!/^\/auth\/saml\/(?:[a-z][a-z0-9-]{0,31}\/)?logout$/.test(value.path))||new Set(logoutProviders.map(value=>value.providerDigest)).size!==logoutProviders.length)throw Error('SAML_CONFIGURATION_INVALID');
    this.samlLogoutProviders=Object.freeze(logoutProviders.map(value=>Object.freeze({...value})));

    this.sessionTtlSeconds = config.sessionTtlSeconds ?? 900;
    this.maxTokenAgeSeconds = config.maxTokenAgeSeconds ?? 900;
    if (!Number.isSafeInteger(this.sessionTtlSeconds) || this.sessionTtlSeconds < 300 || this.sessionTtlSeconds > 3600
      || !Number.isSafeInteger(this.maxTokenAgeSeconds) || this.maxTokenAgeSeconds < 60 || this.maxTokenAgeSeconds > 3600) {
      throw new Error("OIDC_BROWSER_CONFIGURATION_INVALID");
    }
    this.keySet = keySet ?? createRemoteJWKSet(jwks, { timeoutDuration: 3_000, cooldownDuration: 30_000, cacheMaxAge: 300_000 });
    this.fetcher = fetcher;
    this.bearer = new OidcControlAuthenticator(config, membership, this.keySet);
  }

  async handlePublic(request: IncomingMessage, response: ServerResponse): Promise<boolean> {
    if (request.headers.host !== this.publicHost) return this.loginFailure(response);
    const origin = request.headers.origin;
    if (origin === this.webOrigin || origin === this.publicOrigin) {
      response.setHeader("access-control-allow-origin", origin);
      response.setHeader("access-control-allow-credentials", "true");
      response.setHeader("vary", "Origin");
    }
    if (request.method === "OPTIONS") {
      const requestedMethod = request.headers["access-control-request-method"];
      const requestedHeaders = (request.headers["access-control-request-headers"] ?? "")
        .split(",").map((value) => value.trim().toLowerCase()).filter(Boolean);
      if (origin !== this.webOrigin || !["GET", "POST", "PUT"].includes(requestedMethod ?? "")
        || requestedHeaders.some((header) => !["authorization", "content-type", "x-veraxiv-tenant", "x-veraxiv-reviewed-action", "x-veraxiv-reviewed-decision"].includes(header))) {
        response.writeHead(403, { "cache-control": "no-store" });
        response.end();
        return true;
      }
      response.writeHead(204, {
        "access-control-allow-origin": this.webOrigin,
        "access-control-allow-credentials": "true",
        "access-control-allow-methods": "GET, POST, PUT, OPTIONS",
        "access-control-allow-headers": "authorization, content-type, x-veraxiv-tenant, x-veraxiv-reviewed-action, x-veraxiv-reviewed-decision",
        "access-control-max-age": "300",
        vary: "Origin",
        "cache-control": "no-store",
      });
      response.end();
      return true;
    }
    const requestUrl = new URL(request.url ?? "/", this.publicOrigin);
    if (requestUrl.pathname === "/auth/workspaces") {
      if (request.method !== "GET") return this.methodNotAllowed(response);
      if (requestUrl.search || request.headers.authorization !== undefined || (origin !== undefined && origin !== this.webOrigin && origin !== this.publicOrigin)
        || request.headers["content-length"] && request.headers["content-length"] !== "0" || request.headers["transfer-encoding"]) {
        response.writeHead(400, {"cache-control":"no-store", "content-type":"application/json; charset=utf-8"});
        response.end(JSON.stringify({error:"INVALID_WORKSPACE_REQUEST"})); return true;
      }
      try {
        const token = this.sessionToken(request);
        if (!token) throw new Error("AUTHENTICATION_FAILED");
        const session = await this.currentSession(this.sessionKey(token));
        if (!session || session.expiresAt <= Date.now()) throw new Error("AUTHENTICATION_FAILED");
        const memberships = await this.membership.available(session.issuer, session.subject);
        response.writeHead(200, {"cache-control":"no-store", "content-type":"application/json; charset=utf-8", "x-content-type-options":"nosniff"});
        response.end(JSON.stringify({workspaces:memberships.map((actor) => ({tenantId:actor.tenantId, roles:[...actor.roles].sort()})), limit:100}));
      } catch (failure) {
        const message = failure instanceof Error ? failure.message : "";
        const code = message === "WORKSPACE_LIST_CAPACITY" ? message : message === "AUTHENTICATION_FAILED" ? message : "WORKSPACE_LIST_UNAVAILABLE";
        response.writeHead(code === "AUTHENTICATION_FAILED" ? 401 : 503, {"cache-control":"no-store", "content-type":"application/json; charset=utf-8", "x-content-type-options":"nosniff"});
        response.end(JSON.stringify({error:code}));
      }
      return true;
    }
    if(requestUrl.pathname==='/auth/logout-preparation'){
      if(request.method!=='GET')return this.methodNotAllowed(response);
      if(requestUrl.search||request.headers.authorization!==undefined||request.headers['transfer-encoding']||request.headers['content-length']&&request.headers['content-length']!=='0'){response.writeHead(400,{'cache-control':'no-store'});response.end();return true;}
      try{const token=this.sessionToken(request),session=token?await this.currentSession(this.sessionKey(token)):undefined,provider=session&&session.expiresAt>Date.now()&&session.samlBinding?this.samlLogoutProviders.find(value=>value.providerDigest===session.samlBinding!.providerDigest&&value.issuer===session.issuer):undefined;
      response.writeHead(200,{'content-type':'application/json','cache-control':'no-store'});response.end(JSON.stringify({path:provider?.path??'/auth/logout',federated:provider!==undefined}));return true;}catch{response.writeHead(503,{'cache-control':'no-store'});response.end(JSON.stringify({error:'LOGOUT_PREPARATION_UNAVAILABLE'}));return true;}
    }
    if (requestUrl.pathname === "/auth/login-methods") {
      if (request.method !== "GET") return this.methodNotAllowed(response);
      let approvalStepUp=false,sqlReviewStepUp=false;
      if(this.submitApproval || this.retrieveSqlReview) {
        const token=this.sessionToken(request);
        if(token) {
          try {const session=await this.currentSession(this.sessionKey(token));const current=Boolean(session && session.expiresAt>Date.now() && session.issuer===this.issuer);approvalStepUp=Boolean(this.submitApproval)&&current;sqlReviewStepUp=Boolean(this.retrieveSqlReview)&&current;}
          catch {approvalStepUp=false;}
        }
      }
      response.writeHead(200, { "cache-control": "no-store", "content-type": "application/json; charset=utf-8", "x-content-type-options": "nosniff" });
      let registryStepUp=false,accessRoleStepUp=false,runtimeConfigurationStepUp=false,membershipInvitationStepUp=false,consoleOwnershipStepUp=false;
      if(this.submitRegistry) {
        try {const raw=this.sessionToken(request);const session=raw?await this.currentSession(this.sessionKey(raw)):undefined;
          if(session && session.expiresAt>Date.now() && session.issuer===this.issuer) {
            const actor=await this.authenticate(request);registryStepUp=actor.roles.has("identity_admin");
            accessRoleStepUp=this.consoleAccessEnabled&&actor.roles.has("access_admin")&&actor.roles.has("console_reader");
            membershipInvitationStepUp=this.membershipInvitationsEnabled&&actor.roles.has("access_admin")&&actor.roles.has("console_reader");
            consoleOwnershipStepUp=this.consoleOwnershipEnabled&&actor.roles.has("access_admin")&&actor.roles.has("console_reader");
            runtimeConfigurationStepUp=this.runtimeConfigurationEnabled&&actor.roles.has("policy_operator")&&actor.roles.has("console_reader");
          }
        } catch {registryStepUp=false;}
      }
      response.end(JSON.stringify({ sql_review_step_up:sqlReviewStepUp, oidc: true, saml: this.samlEnabled,saml_providers:this.samlProviders, approval_step_up: approvalStepUp, registry_step_up:registryStepUp,organization_retirement_step_up:this.organizationRetirementEnabled&&registryStepUp,access_role_step_up:accessRoleStepUp,runtime_configuration_step_up:runtimeConfigurationStepUp,membership_invitation_step_up:membershipInvitationStepUp,console_ownership_step_up:consoleOwnershipStepUp,workspace_provisioning:Boolean(this.onboardingFlow) }));
      return true;
    }
    if (requestUrl.pathname === "/auth/oidc/start") {
      if (request.method !== "GET") return this.methodNotAllowed(response);
      return this.startLogin(response);
    }
    if (requestUrl.pathname === this.redirectUri.pathname) {
      if (request.method !== "GET") return this.methodNotAllowed(response);
      return this.finishLogin(request, response, requestUrl);
    }
    if(requestUrl.pathname==="/auth/sql-review/start"){
      if(request.method!=="POST")return this.methodNotAllowed(response);
      return this.startSqlReview(request,response);
    }
    if(requestUrl.pathname==="/auth/sql-review/callback"){
      if(request.method!=="GET" || !this.retrieveSqlReview)return this.loginFailure(response);
      return this.finishLogin(request,response,requestUrl);
    }
    if (requestUrl.pathname === "/auth/approval/start") {
      if (request.method !== "POST") return this.methodNotAllowed(response);
      return this.startApproval(request,response);
    }
    if(requestUrl.pathname==="/auth/onboarding/start"){
      if(request.method!=="POST")return this.methodNotAllowed(response);
      return this.startOnboarding(request,response);
    }
    if(requestUrl.pathname==='/auth/retirement/view'){
      if(request.method!=='GET')return this.methodNotAllowed(response);
      if(!this.organizationRetirementEnabled||requestUrl.search||request.headers.authorization!==undefined)throw Error('ORGANIZATION_RETIREMENT_UNAVAILABLE');
      const raw=cookieValue(request,'vrx_retirement_outcome');
      const session=raw?await this.currentSession(this.retirementSessionKey(raw)):undefined;
      if(!session||session.issuer!==this.issuer||session.expiresAt<=Date.now()||!session.retirement)throw Error('AUTHENTICATION_FAILED');
      const outcome=await confirmOrganizationRetirement(session.retirement,session.issuer,session.subject);
      response.writeHead(200,{'content-type':'application/json; charset=utf-8','cache-control':'no-store','referrer-policy':'no-referrer'});response.end(JSON.stringify(outcome));return true;
    }
    if(requestUrl.pathname==="/auth/onboarding/view"){
      if(request.method!=="GET")return this.methodNotAllowed(response);
      return this.viewOnboarding(request,response,requestUrl);
    }
    if(requestUrl.pathname==="/auth/onboarding/callback"){
      if(request.method!=="GET"||!this.onboardingFlow)return this.loginFailure(response);
      return this.finishLogin(request,response,requestUrl);
    }
    if(requestUrl.pathname==="/auth/ownership/start"||requestUrl.pathname==="/auth/ownership/accept"){
      if(request.method!=="POST")return this.methodNotAllowed(response);
      return this.startOwnership(request,response,requestUrl.pathname.endsWith("/accept"));
    }
    if(requestUrl.pathname==="/auth/ownership/view"){
      if(request.method!=="GET")return this.methodNotAllowed(response);
      return this.viewOwnership(request,response,requestUrl);
    }
    if(requestUrl.pathname==="/auth/ownership/review-callback"||requestUrl.pathname==="/auth/ownership/accept-callback"){
      if(request.method!=="GET"||!this.ownershipFlow||!this.consoleOwnershipEnabled)return this.loginFailure(response);
      return this.finishLogin(request,response,requestUrl);
    }
    if(requestUrl.pathname==="/auth/invitations/start"||requestUrl.pathname==="/auth/invitations/accept"){
      if(request.method!=="POST")return this.methodNotAllowed(response);
      return this.startInvitation(request,response,requestUrl.pathname.endsWith("/accept"));
    }
    if(requestUrl.pathname==="/auth/invitations/view"){
      if(request.method!=="GET")return this.methodNotAllowed(response);
      return this.viewInvitation(request,response,requestUrl);
    }
    if(requestUrl.pathname==="/auth/invitations/review-callback"||requestUrl.pathname==="/auth/invitations/accept-callback"){
      if(request.method!=="GET"||!this.invitationFlow||!this.membershipInvitationsEnabled)return this.loginFailure(response);
      return this.finishLogin(request,response,requestUrl);
    }
    if(requestUrl.pathname==="/auth/registry/start") {
      if(request.method!=="POST")return this.methodNotAllowed(response);
      return this.startRegistry(request,response);
    }
    if(requestUrl.pathname==="/auth/registry/callback") {
      if(request.method!=="GET" || !this.submitRegistry)return this.loginFailure(response);
      return this.finishLogin(request,response,requestUrl);
    }
    if (requestUrl.pathname === "/auth/approval/callback") {
      if (request.method !== "GET" || !this.submitApproval) return this.loginFailure(response);
      return this.finishLogin(request,response,requestUrl);
    }
    if (requestUrl.pathname === "/auth/logout") {
      if (request.method !== "POST") return this.methodNotAllowed(response);
      this.requireSameOrigin(request);
      const session = this.sessionToken(request);
      if (session) await this.sessionStore.removeSession(this.sessionKey(session));
      response.writeHead(204, { "set-cookie": this.expiredSessionCookie(), "cache-control": "no-store" });
      response.end();
      return true;
    }
    return false;
  }

  async authenticate(request: IncomingMessage): Promise<TrustedControlContext> {
    if (request.headers.authorization !== undefined) return this.bearer.authenticate(request);
    const rawSession = this.sessionToken(request);
    if (!rawSession) throw new Error("AUTHENTICATION_FAILED");
    if (request.method && !["GET", "HEAD", "OPTIONS"].includes(request.method)) this.requireSameOrigin(request);
    const key = this.sessionKey(rawSession);
    const session = await this.currentSession(key);
    if (!session || session.onboarding || session.retirement || session.expiresAt <= Date.now()) {
      await this.sessionStore.removeSession(key);
      throw new Error("AUTHENTICATION_FAILED");
    }
    const selectedTenant = request.headers["x-veraxiv-tenant"];
    if (selectedTenant !== undefined && typeof selectedTenant !== "string") throw new Error("AUTHENTICATION_FAILED");
    return this.membership.resolve(session.issuer, session.subject, selectedTenant);
  }

  /** Creates the same opaque browser session used by OIDC, after server-owned membership exists. */
  private async currentSession(key:string){
    const session=await this.sessionStore.getSession(key);
    if(!session)return undefined;
    if(this.samlProviderDigests!==undefined&&(session.samlBinding?!this.samlProviderDigests.has(session.samlBinding.providerDigest):session.issuer!==this.issuer))return undefined;
    return session;
  }
  async revokeSamlIdentity(providerDigest:string,issuer:string,subject:string,indices:readonly string[],evidence:SamlLogoutEvidence){
    if(!this.samlProviderDigests?.has(providerDigest)||!this.sessionStore.revokeSamlIdentityWithEvidence)throw Error('SAML_IDP_LOGOUT_UNAVAILABLE');
    return this.sessionStore.revokeSamlIdentityWithEvidence(providerDigest,issuer,subject,indices,evidence);
  }
  async samlLogoutContext(request:IncomingMessage,providerDigest:string,expectedIssuer:string){
    this.requireSameOrigin(request);const token=this.sessionToken(request);if(!token)throw Error('AUTHENTICATION_FAILED');const sessionKey=this.sessionKey(token),session=await this.currentSession(sessionKey);
    if(!session||session.expiresAt<=Date.now()||session.issuer!==expectedIssuer||!session.samlBinding||session.samlBinding.providerDigest!==providerDigest)throw Error('AUTHENTICATION_FAILED');
    validateSamlSessionBinding(session.samlBinding);return Object.freeze({issuer:session.issuer,subject:session.subject,sessionKey,expiresAt:session.expiresAt,samlBinding:session.samlBinding});
  }
  async revokeSamlSession(sessionKey:string){if(!/^[a-f0-9]{64}$/.test(sessionKey))throw Error('AUTHENTICATION_FAILED');await this.sessionStore.removeSession(sessionKey);return this.expiredSessionCookie();}
  async establishFederatedSession(response: ServerResponse, issuer: string, subject: string,samlBinding?:SamlSessionBinding): Promise<void> {
    if (issuer.length < 1 || issuer.length > 2048 || subject.length < 1 || subject.length > 512) throw new Error("AUTHENTICATION_FAILED");
    if(samlBinding!==undefined){validateSamlSessionBinding(samlBinding);if(this.samlProviderDigests!==undefined&&!this.samlProviderDigests.has(samlBinding.providerDigest))throw Error("AUTHENTICATION_FAILED");}
    else if(this.samlProviderDigests!==undefined&&issuer!==this.issuer)throw Error("AUTHENTICATION_FAILED");
    await this.membership.available(issuer, subject);
    const sessionId = randomToken(32);
    const expiresAt = Date.now() + this.sessionTtlSeconds * 1000;
    await this.sessionStore.putSession(this.sessionKey(sessionId), { issuer, subject, expiresAt,...(samlBinding?{samlBinding}:{}) });
    response.writeHead(303, {
      location: new URL("/console", this.webOrigin).href,
      "set-cookie": [this.expiredTransactionCookie(), this.sessionCookie(sessionId)],
      "cache-control": "no-store",
      "referrer-policy": "no-referrer",
    });
    response.end();
  }

  private async startLogin(response: ServerResponse): Promise<true> {
    const state = randomToken();
    const binding = randomToken();
    const nonce = randomToken();
    const verifier = randomToken(48);
    const challenge = createHash("sha256").update(verifier).digest("base64url");
    await this.sessionStore.putTransaction(state, { binding, nonce, verifier, expiresAt: Date.now() + TX_TTL_MS });
    const authorize = new URL(this.authorizationEndpoint);
    authorize.searchParams.set("client_id", this.clientId);
    authorize.searchParams.set("redirect_uri", this.redirectUri.href);
    authorize.searchParams.set("response_type", "code");
    authorize.searchParams.set("scope", "openid");
    authorize.searchParams.set("state", state);
    authorize.searchParams.set("nonce", nonce);
    authorize.searchParams.set("code_challenge", challenge);
    authorize.searchParams.set("code_challenge_method", "S256");
    response.writeHead(302, {
      location: authorize.href,
      "set-cookie": `${TX_COOKIE}=${binding}; HttpOnly; ${this.secureCookie()}SameSite=Lax; Path=${this.redirectUri.pathname}; Max-Age=300`,
      "cache-control": "no-store",
      "referrer-policy": "no-referrer",
    });
    response.end();
    return true;
  }

  private async finishLogin(request: IncomingMessage, response: ServerResponse, url: URL): Promise<true> {
    const approvalFlow = url.pathname === "/auth/approval/callback";
    const sqlReviewFlow=url.pathname==="/auth/sql-review/callback";
    const registryFlow = url.pathname === "/auth/registry/callback";
    const invitationReview=url.pathname==="/auth/invitations/review-callback",invitationAccept=url.pathname==="/auth/invitations/accept-callback",invitationFlow=invitationReview||invitationAccept;
    const ownershipReview=url.pathname==="/auth/ownership/review-callback",ownershipAccept=url.pathname==="/auth/ownership/accept-callback",ownershipFlow=ownershipReview||ownershipAccept;
    const onboardingFlow=url.pathname==="/auth/onboarding/callback";
    const callback = sqlReviewFlow || approvalFlow || registryFlow || invitationFlow || ownershipFlow || onboardingFlow ? new URL(url.pathname,this.publicOrigin) : this.redirectUri;
    const stateValues = url.searchParams.getAll("state");
    const codeValues = url.searchParams.getAll("code");
    if (stateValues.length !== 1 || codeValues.length !== 1 || !/^[A-Za-z0-9._~-]{1,4096}$/.test(codeValues[0]!)) {
      return this.loginFailure(response);
    }
    const state = stateValues[0]!;
    if (!/^[A-Za-z0-9_-]{43}$/.test(state)) return this.loginFailure(response);
    const transaction = await this.sessionStore.consumeTransaction(state);
    const binding = cookieValue(request,sqlReviewFlow?SQL_REVIEW_TX_COOKIE:onboardingFlow?ONBOARDING_TX_COOKIE:ownershipFlow?OWNERSHIP_TX_COOKIE:invitationFlow?INVITATION_TX_COOKIE:registryFlow?REGISTRY_TX_COOKIE:approvalFlow ? APPROVAL_TX_COOKIE : TX_COOKIE);
    if (!transaction || Boolean(transaction.sqlReview)!==sqlReviewFlow || Boolean(transaction.approval) !== approvalFlow || Boolean(transaction.registry)!==registryFlow || Boolean(transaction.invitation)!==invitationFlow || Boolean(transaction.ownership)!==ownershipFlow || Boolean(transaction.onboarding)!==onboardingFlow || transaction.expiresAt <= Date.now() || !binding || !sameSecret(binding, transaction.binding)) {
      return this.loginFailure(response);
    }
    try {
      const body = new URLSearchParams({
        grant_type: "authorization_code",
        code: codeValues[0]!,
        redirect_uri: callback.href,
        code_verifier: transaction.verifier,
      });
      const clientPair = `${formEncode(this.clientId)}:${formEncode(this.clientSecret)}`;
      const tokenResponse = await this.fetcher(this.tokenEndpoint, {
        method: "POST",
        headers: {
          authorization: `Basic ${Buffer.from(clientPair).toString("base64")}`,
          "content-type": "application/x-www-form-urlencoded",
          accept: "application/json",
        },
        body,
        redirect: "error",
        signal: AbortSignal.timeout(3_000),
      });
      const tokens = await boundedTokenResponse(tokenResponse);
      if (typeof tokens.id_token !== "string" || tokens.id_token.length > 12_000) return this.loginFailure(response);
      const verified = await jwtVerify(tokens.id_token, this.keySet, {
        issuer: this.issuer,
        audience: this.audience,
        algorithms: ["RS256", "ES256"],
        requiredClaims: ["iss", "sub", "iat", "exp", "nonce"],
        maxTokenAge: `${this.maxTokenAgeSeconds}s`,
        clockTolerance: 5,
      });
      const subject = verified.payload.sub;
      const nonce = verified.payload.nonce;
      const audiences = Array.isArray(verified.payload.aud) ? verified.payload.aud : [verified.payload.aud];
      if (typeof subject !== "string" || subject.length < 1 || subject.length > 512
        || typeof nonce !== "string" || !sameSecret(nonce, transaction.nonce)
        || audiences.some((value) => typeof value !== "string")
        || (audiences.length > 1 && verified.payload.azp !== this.clientId)
        || (verified.payload.azp !== undefined && verified.payload.azp !== this.clientId)) {
        return this.loginFailure(response);
      }
      if(onboardingFlow){
        if(!this.onboardingFlow||!transaction.onboarding)return this.loginFailure(response);
        await this.onboardingFlow.submit(tokens.id_token,transaction.onboarding,this.issuer,subject);
        const raw=randomToken();await this.sessionStore.putSession(this.onboardingSessionKey(raw),{issuer:this.issuer,subject,expiresAt:Date.now()+600000,onboarding:transaction.onboarding});
        response.writeHead(303,{location:new URL("/setup/workspace",this.webOrigin).href,"cache-control":"no-store","referrer-policy":"no-referrer","set-cookie":[
          `${ONBOARDING_TX_COOKIE}=; HttpOnly; ${this.secureCookie()}SameSite=Lax; Path=/auth/onboarding; Max-Age=0`,
          `${ONBOARDING_SESSION_COOKIE}=${raw}; HttpOnly; ${this.secureCookie()}SameSite=Lax; Path=/auth/onboarding; Max-Age=600`]});response.end();return true;
      }
      if(ownershipFlow){
        const intent=transaction.ownership;
        if(!intent||!this.ownershipFlow||!this.consoleOwnershipEnabled||intent.stage!==(ownershipReview?"REVIEW":"ACCEPT")||subject!==intent.recipientSubject)return this.loginFailure(response);
        const context=await this.ownershipFlow.context(intent.tenantId,intent.transferId);
        if((ownershipAccept&&(context.status!=="PENDING"||context.expired||!context.ownerCurrent||!context.generationCurrent||!context.targetCurrent||context.readerOverlap))||context.recipientIssuer!==this.issuer||context.recipientSubject!==subject||context.targetPrincipalId!==intent.principalId)return this.loginFailure(response);
        const cookies=[`${OWNERSHIP_TX_COOKIE}=; HttpOnly; ${this.secureCookie()}SameSite=Lax; Path=/auth/ownership; Max-Age=0`];
        if(ownershipReview){
          const raw=randomToken();await this.sessionStore.putSession(this.ownershipSessionKey(raw),{issuer:this.issuer,subject,expiresAt:Date.now()+600000});
          cookies.push(`${OWNERSHIP_SESSION_COOKIE}=${raw}; HttpOnly; ${this.secureCookie()}SameSite=Lax; Path=/auth/ownership; Max-Age=600`);
        }else{
          const raw=cookieValue(request,OWNERSHIP_SESSION_COOKIE);
          if(!raw||!sameSecret(this.ownershipSessionKey(raw),intent.sessionKey))return this.loginFailure(response);
          const session=await this.currentSession(intent.sessionKey);
          if(!session||session.expiresAt<=Date.now()||session.issuer!==this.issuer||session.subject!==subject)return this.loginFailure(response);
          await this.ownershipFlow.submit(tokens.id_token,intent);
        }
        const location=new URL("/setup/ownership",this.webOrigin);location.searchParams.set("workspace",intent.tenantId);location.searchParams.set("transfer",intent.transferId);
        response.writeHead(303,{location:location.href,"set-cookie":cookies,"cache-control":"no-store","referrer-policy":"no-referrer"});response.end();return true;
      }
      if(invitationFlow){
        const intent=transaction.invitation;
        if(!intent||!this.invitationFlow||!this.membershipInvitationsEnabled||intent.stage!==(invitationReview?"REVIEW":"ACCEPT")||subject!==intent.recipientSubject)return this.loginFailure(response);
        const context=await this.invitationFlow.context(intent.tenantId,intent.invitationId);
        if((invitationAccept&&(context.status!=="PENDING"||context.expired||!context.ownerCurrent))||context.recipientIssuer!==this.issuer||context.recipientSubject!==subject||context.principalId!==intent.principalId)return this.loginFailure(response);
        const cookies=[`${INVITATION_TX_COOKIE}=; HttpOnly; ${this.secureCookie()}SameSite=Lax; Path=/auth/invitations; Max-Age=0`];
        if(invitationReview){
          const raw=randomToken();await this.sessionStore.putSession(this.invitationSessionKey(raw),{issuer:this.issuer,subject,expiresAt:Date.now()+600000});
          cookies.push(`${INVITATION_SESSION_COOKIE}=${raw}; HttpOnly; ${this.secureCookie()}SameSite=Lax; Path=/auth/invitations; Max-Age=600`);
        }else{
          const raw=cookieValue(request,INVITATION_SESSION_COOKIE);
          if(!raw||!sameSecret(this.invitationSessionKey(raw),intent.sessionKey))return this.loginFailure(response);
          const session=await this.currentSession(intent.sessionKey);
          if(!session||session.expiresAt<=Date.now()||session.issuer!==this.issuer||session.subject!==subject)return this.loginFailure(response);
          await this.invitationFlow.submit(tokens.id_token,intent);
        }
        const location=new URL("/setup/invitation",this.webOrigin);location.searchParams.set("workspace",intent.tenantId);location.searchParams.set("invitation",intent.invitationId);
        response.writeHead(303,{location:location.href,"set-cookie":cookies,"cache-control":"no-store","referrer-policy":"no-referrer"});response.end();return true;
      }
      if(registryFlow) {
        const intent=transaction.registry;
        const raw=this.sessionToken(request);
        if(!intent || !raw || !this.submitRegistry || this.sessionKey(raw)!==intent.sessionKey)return this.loginFailure(response);
        const session=await this.currentSession(intent.sessionKey);
        if(!session || session.expiresAt<=Date.now() || session.issuer!==this.issuer || session.subject!==subject)return this.loginFailure(response);
        const actor=await this.membership.resolve(session.issuer,session.subject,intent.tenantId);
        const invitationOperation=intent.operation==="create-membership-invitation"||intent.operation==="revoke-membership-invitation";
        const ownershipOperation=intent.operation==="propose-console-ownership";
        const roleOperation=intent.operation==="grant-role"||intent.operation==="revoke-role";
        const configOperation=intent.operation==="configure-runtime";
        if(actor.tenantId!==intent.tenantId||actor.principalId!==intent.principalId || (configOperation
          ?!this.runtimeConfigurationEnabled||!actor.roles.has("policy_operator")||!actor.roles.has("console_reader")
          :ownershipOperation
          ?!this.consoleOwnershipEnabled||!actor.roles.has("access_admin")||!actor.roles.has("console_reader")
          :invitationOperation
          ?!this.membershipInvitationsEnabled||!actor.roles.has("access_admin")||!actor.roles.has("console_reader")
          :roleOperation
          ?!this.consoleAccessEnabled||!actor.roles.has("access_admin")||!actor.roles.has("console_reader")
          :!actor.roles.has("identity_admin")))return this.loginFailure(response);
        if(intent.operation==='change-channel-reviewer'&&(!this.channelReviewersEnabled||!actor.roles.has('console_reader')))return this.loginFailure(response);
        if(intent.operation==='retire-organization'&&!this.organizationRetirementEnabled)return this.loginFailure(response);
        let result:void|BrowserRetirementConfirmation;
        try{result=await this.submitRegistry(tokens.id_token,intent,actor);}
        catch(error){
          throw error;
        }
        if(intent.operation==='retire-organization'){
          if(!result||result.tenantId!==intent.tenantId||result.actorPrincipalId!==intent.principalId||result.draft!==intent.draft||result.digest!==intent.digest)return this.loginFailure(response);
          await confirmOrganizationRetirement(result,this.issuer,subject);
          const confirmation=randomToken();await this.sessionStore.putSession(this.retirementSessionKey(confirmation),{issuer:this.issuer,subject,expiresAt:Date.now()+600000,retirement:result});
          response.writeHead(303,{location:new URL('/setup/retirement',this.webOrigin).href,'cache-control':'no-store','referrer-policy':'no-referrer','set-cookie':[this.expiredRegistryCookie(),`vrx_retirement_outcome=${confirmation}; HttpOnly; ${this.secureCookie()}SameSite=Lax; Path=/auth/retirement; Max-Age=600`]});response.end();return true;
        }
        const location=new URL("/console",this.webOrigin);location.searchParams.set("workspace",intent.tenantId);
        if(intent.operation==='change-channel-reviewer'){const change=JSON.parse(intent.draft);location.searchParams.set('section','Settings');location.searchParams.set('settings_section','people');location.searchParams.set('review_provider',change.provider);location.searchParams.set('review_installation',change.installation_id);}
        response.writeHead(303,{location:location.href,"set-cookie":this.expiredRegistryCookie(),"cache-control":"no-store","referrer-policy":"no-referrer"});response.end();return true;
      }
      if(sqlReviewFlow){
        const intent=transaction.sqlReview,rawSession=this.sessionToken(request);
        if(!intent || !rawSession || !this.retrieveSqlReview || this.sessionKey(rawSession)!==intent.sessionKey)return this.loginFailure(response);
        const session=await this.currentSession(intent.sessionKey);
        if(!session || session.expiresAt<=Date.now() || session.issuer!==this.issuer || session.subject!==subject)return this.loginFailure(response);
        const actor=await this.membership.resolve(session.issuer,session.subject,intent.tenantId);
        if(actor.tenantId!==intent.tenantId || actor.principalId!==intent.principalId || !actor.roles.has("console_reader"))return this.loginFailure(response);
        // Original token is forwarded once to native authority, then discarded.
        // SQL is not written to transaction/session storage, redirect URLs or logs.
        const value=await this.retrieveSqlReview(tokens.id_token,intent);
        const message=JSON.stringify({type:"veraxiv.sql-review",requestId:intent.idempotencyKey,value}).replace(/[<>&\u2028\u2029]/g,char=>"\\u"+char.charCodeAt(0).toString(16).padStart(4,"0"));
        if(Buffer.byteLength(message)>65536)throw Error("SQL_REVIEW_UNAVAILABLE");
        const nonce=randomToken();
        response.writeHead(200,{"content-type":"text/html; charset=utf-8","cache-control":"no-store","referrer-policy":"no-referrer","x-content-type-options":"nosniff",
          "content-security-policy":`default-src 'none'; script-src 'nonce-${nonce}'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
          "set-cookie":this.expiredSqlReviewCookie()});
        response.end(`<!doctype html><title>Veraxiv SQL review</title><p>Read-only SQL review completed. Return to the console. This did not approve or execute the action.</p><script nonce="${nonce}">if(window.opener){window.opener.postMessage(${message},${JSON.stringify(this.webOrigin)});window.close();}</script>`);
        return true;
      }
      if (approvalFlow) {
        const intent = transaction.approval;
        const rawSession = this.sessionToken(request);
        if (!intent || !rawSession || !this.submitApproval || this.sessionKey(rawSession) !== intent.sessionKey) return this.loginFailure(response);
        const session = await this.currentSession(intent.sessionKey);
        if (!session || session.expiresAt <= Date.now() || session.issuer !== this.issuer || session.subject !== subject) return this.loginFailure(response);
        const actor = await this.membership.resolve(session.issuer,session.subject,intent.tenantId);
        if (actor.tenantId !== intent.tenantId || actor.principalId !== intent.principalId) return this.loginFailure(response);
        // The freshly issued token is never persisted or returned to the browser.
        // Rust independently checks MFA, reviewer registry, action/context and expiry.
        await this.submitApproval(tokens.id_token,intent);
        const location = new URL("/console",this.webOrigin);
        location.searchParams.set("action",intent.actionId);
        location.searchParams.set("workspace",intent.tenantId);
        response.writeHead(303,{location:location.href,"set-cookie":this.expiredApprovalCookie(),"cache-control":"no-store","referrer-policy":"no-referrer"});
        response.end();
        return true;
      }
      await this.establishFederatedSession(response, this.issuer, subject);
      return true;
    } catch (failure) {
      if(sqlReviewFlow){response.writeHead(503,{"content-type":"text/plain; charset=utf-8","cache-control":"no-store","referrer-policy":"no-referrer","x-content-type-options":"nosniff","set-cookie":this.expiredSqlReviewCookie()});response.end("Stored SQL could not be retrieved. Refresh the action and use the manual source check if needed. No approval or execution was requested.");return true;}
      if(registryFlow) {
        response.writeHead(503,{"set-cookie":this.expiredRegistryCookie(),"cache-control":"no-store","content-type":"text/plain; charset=utf-8","x-content-type-options":"nosniff"});
        response.end("The administrative change could not be confirmed. Refresh Settings configuration records or role history, or Agents and Fleet identity history for enrollment/revocation, before preparing another request. Do not assume that the change failed, and do not blindly resubmit.");return true;
      }
      if(approvalFlow && failure instanceof Error && ["APPROVAL_CONTEXT_CHANGED","APPROVAL_REJECTED"].includes(failure.message)) {
        response.writeHead(failure.message==="APPROVAL_CONTEXT_CHANGED"?409:503,{"set-cookie":this.expiredApprovalCookie(),"cache-control":"no-store",
          "content-type":"text/plain; charset=utf-8","referrer-policy":"no-referrer","x-content-type-options":"nosniff"});
        response.end("Approval could not be confirmed. The reviewed context may have changed, or the recorded outcome may be unavailable. Return to the console, refresh the action and approval records, and review them before submitting again. This flow does not dispatch execution.");
        return true;
      }
      return this.loginFailure(response);
    }
  }

  private loginFailure(response: ServerResponse): true {
    response.writeHead(401, {
      "set-cookie": [this.expiredTransactionCookie(),this.expiredSqlReviewCookie(),this.expiredApprovalCookie(),this.expiredRegistryCookie(),`${ONBOARDING_TX_COOKIE}=; HttpOnly; ${this.secureCookie()}SameSite=Lax; Path=/auth/onboarding; Max-Age=0`],
      "cache-control": "no-store",
      "content-type": "text/plain; charset=utf-8",
      "referrer-policy": "no-referrer",
      "x-content-type-options": "nosniff",
    });
    response.end("Authentication could not be completed.");
    return true;
  }

  private async startSqlReview(request: IncomingMessage,response: ServerResponse): Promise<true> {
    if (!this.retrieveSqlReview || request.headers.authorization !== undefined) throw new Error("SQL_REVIEW_STEP_UP_UNAVAILABLE");
    this.requireSameOrigin(request);
    const rawSession = this.sessionToken(request);
    if (!rawSession) throw new Error("AUTHENTICATION_FAILED");
    const actor = await this.authenticate(request);
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of request) {
      const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      size += bytes.length;
      if (size > 4096) throw new Error("BODY_TOO_LARGE");
      chunks.push(bytes);
    }
    const source = Buffer.concat(chunks).toString("utf8");
    rejectDuplicateJsonKeys(source);
    const input: unknown = JSON.parse(source);
    if (!input || typeof input !== "object" || Array.isArray(input)) throw new Error("INVALID_BODY");
    const body = input as Record<string,unknown>;
    if (Object.keys(body).length !== 4 || typeof body.action_id !== "string" || typeof body.idempotency_key !== "string"
      || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(body.action_id) || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(body.idempotency_key)
      || ["action_digest","decision_digest"].some((field)=>typeof body[field]!=="string" || !/^sha256:[0-9a-f]{64}$/.test(body[field] as string))
) throw new Error("INVALID_BODY");
    if(!actor.roles.has("console_reader"))throw Error("FORBIDDEN");
    const intent: BrowserSqlReviewIntent = {actionId:body.action_id,idempotencyKey:body.idempotency_key,
      tenantId:actor.tenantId,principalId:actor.principalId,sessionKey:this.sessionKey(rawSession),actionDigest:body.action_digest as string,decisionDigest:body.decision_digest as string};
    const state = randomToken();
    const binding = randomToken();
    const nonce = randomToken();
    const verifier = randomToken(48);
    await this.sessionStore.putTransaction(state,{binding,nonce,verifier,expiresAt:Date.now()+TX_TTL_MS,sqlReview:intent});
    const authorize = new URL(this.authorizationEndpoint);
    authorize.searchParams.set("client_id",this.clientId);
    authorize.searchParams.set("redirect_uri",new URL("/auth/sql-review/callback",this.publicOrigin).href);
    authorize.searchParams.set("response_type","code");
    authorize.searchParams.set("scope","openid");
    authorize.searchParams.set("state",state);
    authorize.searchParams.set("nonce",nonce);
    authorize.searchParams.set("code_challenge",createHash("sha256").update(verifier).digest("base64url"));
    authorize.searchParams.set("code_challenge_method","S256");
    authorize.searchParams.set("max_age","0");
    authorize.searchParams.set("prompt","login");
    response.writeHead(200,{"content-type":"application/json; charset=utf-8","cache-control":"no-store","referrer-policy":"no-referrer",
      "set-cookie":`${SQL_REVIEW_TX_COOKIE}=${binding}; HttpOnly; ${this.secureCookie()}SameSite=Lax; Path=/auth/sql-review/callback; Max-Age=300`});
    response.end(JSON.stringify({authorization_url:authorize.href,callback_origin:this.publicOrigin}));
    return true;
  }

  private expiredSqlReviewCookie():string{return `${SQL_REVIEW_TX_COOKIE}=; HttpOnly; ${this.secureCookie()}SameSite=Lax; Path=/auth/sql-review/callback; Max-Age=0`;}

  private async startApproval(request: IncomingMessage,response: ServerResponse): Promise<true> {
    if (!this.submitApproval || request.headers.authorization !== undefined) throw new Error("APPROVAL_STEP_UP_UNAVAILABLE");
    this.requireSameOrigin(request);
    const rawSession = this.sessionToken(request);
    if (!rawSession) throw new Error("AUTHENTICATION_FAILED");
    const actor = await this.authenticate(request);
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of request) {
      const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      size += bytes.length;
      if (size > 4096) throw new Error("BODY_TOO_LARGE");
      chunks.push(bytes);
    }
    const source = Buffer.concat(chunks).toString("utf8");
    rejectDuplicateJsonKeys(source);
    const input: unknown = JSON.parse(source);
    if (!input || typeof input !== "object" || Array.isArray(input)) throw new Error("INVALID_BODY");
    const body = input as Record<string,unknown>;
    if (Object.keys(body).length !== 5 || typeof body.action_id !== "string" || typeof body.idempotency_key !== "string"
      || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(body.action_id) || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(body.idempotency_key)
      || ["action_digest","decision_digest"].some((field)=>typeof body[field]!=="string" || !/^sha256:[0-9a-f]{64}$/.test(body[field] as string))
      || (body.disposition !== "APPROVED" && body.disposition !== "DENIED")) throw new Error("INVALID_BODY");
    const intent: BrowserApprovalIntent = {actionId:body.action_id,disposition:body.disposition,idempotencyKey:body.idempotency_key,
      tenantId:actor.tenantId,principalId:actor.principalId,sessionKey:this.sessionKey(rawSession),actionDigest:body.action_digest as string,decisionDigest:body.decision_digest as string};
    const state = randomToken();
    const binding = randomToken();
    const nonce = randomToken();
    const verifier = randomToken(48);
    await this.sessionStore.putTransaction(state,{binding,nonce,verifier,expiresAt:Date.now()+TX_TTL_MS,approval:intent});
    const authorize = new URL(this.authorizationEndpoint);
    authorize.searchParams.set("client_id",this.clientId);
    authorize.searchParams.set("redirect_uri",new URL("/auth/approval/callback",this.publicOrigin).href);
    authorize.searchParams.set("response_type","code");
    authorize.searchParams.set("scope","openid");
    authorize.searchParams.set("state",state);
    authorize.searchParams.set("nonce",nonce);
    authorize.searchParams.set("code_challenge",createHash("sha256").update(verifier).digest("base64url"));
    authorize.searchParams.set("code_challenge_method","S256");
    authorize.searchParams.set("max_age","0");
    authorize.searchParams.set("prompt","login");
    response.writeHead(200,{"content-type":"application/json; charset=utf-8","cache-control":"no-store","referrer-policy":"no-referrer",
      "set-cookie":`${APPROVAL_TX_COOKIE}=${binding}; HttpOnly; ${this.secureCookie()}SameSite=Lax; Path=/auth/approval/callback; Max-Age=300`});
    response.end(JSON.stringify({authorization_url:authorize.href}));
    return true;
  }

  private expiredApprovalCookie(): string {
    return `${APPROVAL_TX_COOKIE}=; HttpOnly; ${this.secureCookie()}SameSite=Lax; Path=/auth/approval/callback; Max-Age=0`;
  }
  private expiredRegistryCookie(): string {
    return `${REGISTRY_TX_COOKIE}=; HttpOnly; ${this.secureCookie()}SameSite=Lax; Path=/auth/registry/callback; Max-Age=0`;
  }
  private onboardingSessionKey(raw:string){return createHash("sha256").update(`workspace-creator:${raw}`).digest("hex");}
  private retirementSessionKey(raw:string){return createHash('sha256').update(`organization-retirement:${raw}`).digest('hex');}
  private async startOnboarding(request:IncomingMessage,response:ServerResponse):Promise<true>{
    if(!this.onboardingFlow)throw new Error("WORKSPACE_PROVISIONING_UNAVAILABLE");
    if(request.headers.origin!==this.publicOrigin&&request.headers.origin!==this.webOrigin)throw new Error("CSRF_ORIGIN_INVALID");
    if(new URL(request.url??"/",this.publicOrigin).search)throw new Error("INVALID_BODY");
    let length=0;const chunks:Buffer[]=[];for await(const chunk of request){const bytes=Buffer.from(chunk);length+=bytes.length;if(length>128)throw new Error("BODY_TOO_LARGE");chunks.push(bytes);}
    const source=new TextDecoder("utf-8",{fatal:true}).decode(Buffer.concat(chunks));rejectDuplicateJsonKeys(source);const body=JSON.parse(source);
    if(!body||typeof body!=="object"||Array.isArray(body)||Object.keys(body).length!==0)throw new Error("INVALID_BODY");
    const intent=await this.onboardingFlow.creationDraft(),state=randomToken(),binding=randomToken(),verifier=randomToken(48),nonce=`vrx-admin:bootstrap-console-root:${intent.digest}:${randomToken()}`;
    await this.sessionStore.putTransaction(state,{binding,nonce,verifier,expiresAt:Date.now()+TX_TTL_MS,onboarding:intent});
    const authorization=new URL(this.authorizationEndpoint),callback=new URL("/auth/onboarding/callback",this.publicOrigin);
    for(const [key,value] of Object.entries({client_id:this.clientId,redirect_uri:callback.href,response_type:"code",scope:"openid",state,nonce,code_challenge:createHash("sha256").update(verifier).digest("base64url"),code_challenge_method:"S256",prompt:"login",max_age:"0",acr_values:process.env.VERAXIV_REGISTRY_ACR_VALUES??"urn:veraxiv:aal2"}))authorization.searchParams.set(key,value);
    response.writeHead(200,{"content-type":"application/json; charset=utf-8","cache-control":"no-store","referrer-policy":"no-referrer","set-cookie":`${ONBOARDING_TX_COOKIE}=${binding}; HttpOnly; ${this.secureCookie()}SameSite=Lax; Path=/auth/onboarding; Max-Age=300`});response.end(JSON.stringify({authorization_url:authorization.href}));return true;
  }
  private async viewOnboarding(request:IncomingMessage,response:ServerResponse,url:URL):Promise<true>{
    if(!this.onboardingFlow||url.search)throw new Error("WORKSPACE_PROVISIONING_UNAVAILABLE");
    const raw=cookieValue(request,ONBOARDING_SESSION_COOKIE);if(!raw||!/^[A-Za-z0-9_-]{43}$/.test(raw))throw new Error("AUTHENTICATION_FAILED");
    const session=await this.currentSession(this.onboardingSessionKey(raw));
    if(!session||session.expiresAt<=Date.now()||session.issuer!==this.issuer||!session.onboarding)throw new Error("AUTHENTICATION_FAILED");
    const confirmed=await this.onboardingFlow.confirmation(session.onboarding,session.issuer,session.subject);
    response.writeHead(200,{"content-type":"application/json; charset=utf-8","cache-control":"no-store","referrer-policy":"no-referrer","x-content-type-options":"nosniff"});response.end(JSON.stringify(confirmed));return true;
  }
  private ownershipSessionKey(raw:string){return createHash("sha256").update(`ownership-recipient:${raw}`).digest("hex");}
  private async ownershipSession(request:IncomingMessage){
    const raw=cookieValue(request,OWNERSHIP_SESSION_COOKIE);
    if(!raw||!/^[A-Za-z0-9_-]{43}$/.test(raw))throw new Error("AUTHENTICATION_FAILED");
    const key=this.ownershipSessionKey(raw),session=await this.currentSession(key);
    if(!session||session.expiresAt<=Date.now()||session.issuer!==this.issuer)throw new Error("AUTHENTICATION_FAILED");
    return {key,session};
  }
  private async startOwnership(request:IncomingMessage,response:ServerResponse,accept:boolean):Promise<true>{
    if(!this.consoleOwnershipEnabled||!this.ownershipFlow)throw new Error("CONSOLE_OWNERSHIP_UNAVAILABLE");
    if(request.headers.origin!==this.publicOrigin&&request.headers.origin!==this.webOrigin)throw new Error("CSRF_ORIGIN_INVALID");
    if(new URL(request.url??"/",this.publicOrigin).search)throw new Error("INVALID_BODY");
    let length=0;const chunks:Buffer[]=[];for await(const chunk of request){const bytes=Buffer.from(chunk);length+=bytes.length;if(length>4096)throw new Error("BODY_TOO_LARGE");chunks.push(bytes);}
    const source=new TextDecoder("utf-8",{fatal:true}).decode(Buffer.concat(chunks));rejectDuplicateJsonKeys(source);const body=JSON.parse(source);
    if(!body||Array.isArray(body)||Object.keys(body).length!==2||typeof body.tenantId!=="string"||typeof body.transferId!=="string"
      ||![body.tenantId,body.transferId].every(value=>/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value)))throw new Error("INVALID_BODY");
    const context=await this.ownershipFlow.context(body.tenantId,body.transferId);
    if((accept&&(context.status!=="PENDING"||context.expired||!context.ownerCurrent||!context.generationCurrent||!context.targetCurrent||context.readerOverlap))||context.recipientIssuer!==this.issuer)throw new Error("CONSOLE_OWNERSHIP_UNAVAILABLE");
    let sessionKey="";
    if(accept){const current=await this.ownershipSession(request);if(current.session.subject!==context.recipientSubject)throw new Error("AUTHENTICATION_FAILED");sessionKey=current.key;}
    const canonical=canonicalOwnershipAcceptance(body.tenantId,body.transferId,`accept-owner-${randomToken()}`);
    const intent:BrowserOwnershipIntent={stage:accept?"ACCEPT":"REVIEW",tenantId:body.tenantId,transferId:body.transferId,principalId:context.targetPrincipalId,
      recipientSubject:context.recipientSubject,draft:canonical.draft,digest:canonical.digest,sessionKey};
    const state=randomToken(),binding=randomToken(),verifier=randomToken(48),nonce=accept?`vrx-admin:accept-console-ownership:${canonical.digest}:${randomToken()}`:randomToken();
    await this.sessionStore.putTransaction(state,{binding,nonce,verifier,expiresAt:Date.now()+TX_TTL_MS,ownership:intent});
    const authorization=new URL(this.authorizationEndpoint),callback=new URL(accept?"/auth/ownership/accept-callback":"/auth/ownership/review-callback",this.publicOrigin);
    for(const [key,value] of Object.entries({client_id:this.clientId,redirect_uri:callback.href,response_type:"code",scope:"openid",state,nonce,
      code_challenge:createHash("sha256").update(verifier).digest("base64url"),code_challenge_method:"S256",prompt:"login",max_age:"0",
      ...(accept?{acr_values:process.env.VERAXIV_REGISTRY_ACR_VALUES??"urn:veraxiv:aal2"}:{})}))authorization.searchParams.set(key,value);
    response.writeHead(200,{"content-type":"application/json; charset=utf-8","cache-control":"no-store","referrer-policy":"no-referrer",
      "set-cookie":`${OWNERSHIP_TX_COOKIE}=${binding}; HttpOnly; ${this.secureCookie()}SameSite=Lax; Path=/auth/ownership; Max-Age=300`});
    response.end(JSON.stringify({authorization_url:authorization.href}));return true;
  }
  private async viewOwnership(request:IncomingMessage,response:ServerResponse,url:URL):Promise<true>{
    if(!this.consoleOwnershipEnabled||!this.ownershipFlow)throw new Error("CONSOLE_OWNERSHIP_UNAVAILABLE");
    if([...url.searchParams.keys()].some(key=>!['tenantId','transferId'].includes(key))||url.searchParams.getAll('tenantId').length!==1||url.searchParams.getAll('transferId').length!==1
      ||request.headers['transfer-encoding']||(request.headers['content-length']&&request.headers['content-length']!=='0'))throw new Error("INVALID_BODY");
    const {session}=await this.ownershipSession(request),context=await this.ownershipFlow.context(url.searchParams.get('tenantId')!,url.searchParams.get('transferId')!);
    if(context.recipientIssuer!==session.issuer||context.recipientSubject!==session.subject)throw new Error("AUTHENTICATION_FAILED");
    response.writeHead(200,{"content-type":"application/json; charset=utf-8","cache-control":"no-store","referrer-policy":"no-referrer"});
    response.end(JSON.stringify({tenantId:context.tenantId,transferId:context.transferId,organizationId:context.targetOrganizationId,principalId:context.targetPrincipalId,
      status:context.status,approvalValidUntil:context.approvalValidUntil,ownerCurrent:context.ownerCurrent,generationCurrent:context.generationCurrent,
      expired:context.expired,targetCurrent:context.targetCurrent,readerOverlap:context.readerOverlap,targetIsCurrentOwner:context.targetIsCurrentOwner,
      workloadAuthority:context.workloadAuthority,verification:context.verification}));return true;
  }
  private invitationSessionKey(raw:string){return createHash("sha256").update(`invitation-recipient:${raw}`).digest("hex");}
  private async invitationSession(request:IncomingMessage){
    const raw=cookieValue(request,INVITATION_SESSION_COOKIE);
    if(!raw||!/^[A-Za-z0-9_-]{43}$/.test(raw))throw new Error("AUTHENTICATION_FAILED");
    const key=this.invitationSessionKey(raw),session=await this.currentSession(key);
    if(!session||session.expiresAt<=Date.now()||session.issuer!==this.issuer)throw new Error("AUTHENTICATION_FAILED");
    return {key,session};
  }
  private async startInvitation(request:IncomingMessage,response:ServerResponse,accept:boolean):Promise<true>{
    if(!this.membershipInvitationsEnabled||!this.invitationFlow)throw new Error("MEMBERSHIP_INVITATION_UNAVAILABLE");
    if(request.headers.origin!==this.publicOrigin&&request.headers.origin!==this.webOrigin)throw new Error("CSRF_ORIGIN_INVALID");
    if(new URL(request.url??"/",this.publicOrigin).search)throw new Error("INVALID_BODY");
    let length=0;const chunks:Buffer[]=[];for await(const chunk of request){const bytes=Buffer.from(chunk);length+=bytes.length;if(length>4096)throw new Error("BODY_TOO_LARGE");chunks.push(bytes);}
    const source=new TextDecoder("utf-8",{fatal:true}).decode(Buffer.concat(chunks));rejectDuplicateJsonKeys(source);const body=JSON.parse(source);
    if(!body||Array.isArray(body)||Object.keys(body).length!==2||typeof body.tenantId!=="string"||typeof body.invitationId!=="string"
      ||![body.tenantId,body.invitationId].every(value=>/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(value)))throw new Error("INVALID_BODY");
    const context=await this.invitationFlow.context(body.tenantId,body.invitationId);
    if((accept&&(context.status!=="PENDING"||context.expired||!context.ownerCurrent))||context.recipientIssuer!==this.issuer)throw new Error("MEMBERSHIP_INVITATION_UNAVAILABLE");
    let sessionKey="";
    if(accept){const current=await this.invitationSession(request);if(current.session.subject!==context.recipientSubject)throw new Error("AUTHENTICATION_FAILED");sessionKey=current.key;}
    const canonical=canonicalInvitationAcceptance(body.tenantId,body.invitationId,`accept-invite-${randomToken()}`);
    const intent:BrowserInvitationIntent={stage:accept?"ACCEPT":"REVIEW",tenantId:body.tenantId,invitationId:body.invitationId,principalId:context.principalId,
      recipientSubject:context.recipientSubject,draft:canonical.draft,digest:canonical.digest,sessionKey};
    const state=randomToken(),binding=randomToken(),verifier=randomToken(48),nonce=accept?`vrx-admin:accept-membership-invitation:${canonical.digest}:${randomToken()}`:randomToken();
    await this.sessionStore.putTransaction(state,{binding,nonce,verifier,expiresAt:Date.now()+TX_TTL_MS,invitation:intent});
    const authorization=new URL(this.authorizationEndpoint),callback=new URL(accept?"/auth/invitations/accept-callback":"/auth/invitations/review-callback",this.publicOrigin);
    for(const [key,value] of Object.entries({client_id:this.clientId,redirect_uri:callback.href,response_type:"code",scope:"openid",state,nonce,
      code_challenge:createHash("sha256").update(verifier).digest("base64url"),code_challenge_method:"S256",prompt:"login",max_age:"0",
      ...(accept?{acr_values:process.env.VERAXIV_REGISTRY_ACR_VALUES??"urn:veraxiv:aal2"}:{})}))authorization.searchParams.set(key,value);
    response.writeHead(200,{"content-type":"application/json; charset=utf-8","cache-control":"no-store","referrer-policy":"no-referrer",
      "set-cookie":`${INVITATION_TX_COOKIE}=${binding}; HttpOnly; ${this.secureCookie()}SameSite=Lax; Path=/auth/invitations; Max-Age=300`});
    response.end(JSON.stringify({authorization_url:authorization.href}));return true;
  }
  private async viewInvitation(request:IncomingMessage,response:ServerResponse,url:URL):Promise<true>{
    if(!this.membershipInvitationsEnabled||!this.invitationFlow)throw new Error("MEMBERSHIP_INVITATION_UNAVAILABLE");
    if([...url.searchParams.keys()].some(key=>!['tenantId','invitationId'].includes(key))||url.searchParams.getAll('tenantId').length!==1||url.searchParams.getAll('invitationId').length!==1
      ||request.headers['transfer-encoding']||(request.headers['content-length']&&request.headers['content-length']!=='0'))throw new Error("INVALID_BODY");
    const {session}=await this.invitationSession(request),context=await this.invitationFlow.context(url.searchParams.get('tenantId')!,url.searchParams.get('invitationId')!);
    if(context.recipientIssuer!==session.issuer||context.recipientSubject!==session.subject)throw new Error("AUTHENTICATION_FAILED");
    response.writeHead(200,{"content-type":"application/json; charset=utf-8","cache-control":"no-store","referrer-policy":"no-referrer"});
    response.end(JSON.stringify({tenantId:context.tenantId,invitationId:context.invitationId,organizationId:context.organizationId,principalId:context.principalId,
      status:context.status,expiresAt:context.expiresAt,ownerCurrent:context.ownerCurrent,expired:context.expired,membershipCurrent:context.membershipCurrent,
      consoleAccess:context.consoleAccess,workloadAuthority:context.workloadAuthority,verification:"NATIVE_VERIFIED_ADMINISTRATIVE_FACT"}));return true;
  }
  private async startRegistry(request:IncomingMessage,response:ServerResponse):Promise<true> {
    if(!this.submitRegistry || request.headers.authorization!==undefined)throw new Error("REGISTRY_STEP_UP_UNAVAILABLE");
    this.requireSameOrigin(request);
    const raw=this.sessionToken(request);if(!raw)throw new Error("AUTHENTICATION_FAILED");
    const actor=await this.authenticate(request);
    const session=await this.currentSession(this.sessionKey(raw));if(!session || session.issuer!==this.issuer)throw new Error("REGISTRY_STEP_UP_UNAVAILABLE");
    const chunks:Buffer[]=[];let size=0;
    for await(const chunk of request) {const bytes=Buffer.isBuffer(chunk)?chunk:Buffer.from(chunk);size+=bytes.length;if(size>12288)throw new Error("BODY_TOO_LARGE");chunks.push(bytes);}
    const source=new TextDecoder("utf-8",{fatal:true}).decode(Buffer.concat(chunks));rejectDuplicateJsonKeys(source);
    const body=JSON.parse(source) as Record<string,unknown>;
    if(!body || Array.isArray(body) || Object.keys(body).length!==3 || !["enroll","revoke","grant-role","revoke-role","configure-runtime","change-channel-reviewer","create-membership-invitation","revoke-membership-invitation","propose-console-ownership","retire-organization"].includes(String(body.operation))
      || typeof body.draft!=="string" || Buffer.byteLength(body.draft)>8192 || typeof body.digest!=="string")throw new Error("INVALID_BODY");
    rejectDuplicateJsonKeys(body.draft);const parsed=JSON.parse(body.draft);
    const invitationOperation=body.operation==="create-membership-invitation"||body.operation==="revoke-membership-invitation";
    const ownershipOperation=body.operation==="propose-console-ownership";
    const roleOperation=body.operation==="grant-role"||body.operation==="revoke-role";
    const configOperation=body.operation==="configure-runtime";
    if(body.operation==='change-channel-reviewer'&&(!this.channelReviewersEnabled||!actor.roles.has('console_reader')))throw Error('CHANNEL_REVIEWER_UNAVAILABLE');
    if(body.operation==='retire-organization'&&!this.organizationRetirementEnabled)throw Error('ORGANIZATION_RETIREMENT_UNAVAILABLE');
    if(configOperation?!this.runtimeConfigurationEnabled||!actor.roles.has("policy_operator")||!actor.roles.has("console_reader")
      :ownershipOperation?!this.consoleOwnershipEnabled||!actor.roles.has("access_admin")||!actor.roles.has("console_reader")
      :invitationOperation?!this.membershipInvitationsEnabled||!actor.roles.has("access_admin")||!actor.roles.has("console_reader")
      :roleOperation?!this.consoleAccessEnabled||!actor.roles.has("access_admin")||!actor.roles.has("console_reader"):!actor.roles.has("identity_admin"))throw new Error("FORBIDDEN");
    const runtime=configOperation?await canonicalRuntimeConfiguration(actor.tenantId,parsed):undefined;
    const channel=body.operation==='change-channel-reviewer'?await canonicalChannelReviewerChange(actor.tenantId,parsed):undefined;
    const canonical=channel?{draft:channel.source,digest:channel.digest}:runtime?{draft:runtime.source,digest:`sha256:${createHash("sha256").update(runtime.source).digest("hex")}`}
      :body.operation==='retire-organization'?canonicalOrganizationRetirement(actor,parsed)
      :ownershipOperation?canonicalOwnershipProposal(actor,parsed)
      :invitationOperation?canonicalInvitationDraft(actor,body.operation as InvitationOperation,parsed)
      :roleOperation?canonicalConsoleAccessDraft(actor,body.operation as ConsoleAccessOperation,parsed)
      :canonicalRegistryDraft(actor,body.operation==="enroll"?"identity-enrollment":"identity-revocation-request",parsed);
    if(canonical.draft!==body.draft || canonical.digest!==body.digest || parsed.tenant_id!==actor.tenantId
      || (body.operation==="enroll" && parsed.owner?.principal_id!==actor.principalId))throw new Error("INVALID_BODY");
    const intent:BrowserRegistryIntent={operation:body.operation as BrowserRegistryIntent["operation"],draft:canonical.draft,digest:canonical.digest,tenantId:actor.tenantId,principalId:actor.principalId,sessionKey:this.sessionKey(raw)};
    const state=randomToken(),binding=randomToken(),verifier=randomToken(48);
    const nonce=`vrx-admin:${intent.operation}:${intent.digest}:${randomToken()}`;
    await this.sessionStore.putTransaction(state,{binding,nonce,verifier,expiresAt:Date.now()+TX_TTL_MS,registry:intent});
    const authorize=new URL(this.authorizationEndpoint);
    for(const [key,value] of Object.entries({client_id:this.clientId,redirect_uri:new URL("/auth/registry/callback",this.publicOrigin).href,response_type:"code",scope:"openid",state,nonce,
      code_challenge:createHash("sha256").update(verifier).digest("base64url"),code_challenge_method:"S256",max_age:"0",prompt:"login"}))authorize.searchParams.set(key,value);
    response.writeHead(200,{"content-type":"application/json; charset=utf-8","cache-control":"no-store","referrer-policy":"no-referrer","set-cookie":`${REGISTRY_TX_COOKIE}=${binding}; HttpOnly; ${this.secureCookie()}SameSite=Lax; Path=/auth/registry/callback; Max-Age=300`});
    response.end(JSON.stringify({authorization_url:authorize.href}));return true;
  }

  private methodNotAllowed(response: ServerResponse): true {
    response.writeHead(405, { allow: "GET, POST", "cache-control": "no-store" });
    response.end();
    return true;
  }

  private requireSameOrigin(request: IncomingMessage): void {
    const origin = request.headers.origin;
    if (origin !== this.publicOrigin && origin !== this.webOrigin) throw new Error("CSRF_ORIGIN_INVALID");
  }

  private sessionToken(request: IncomingMessage): string | undefined {
    return cookieValue(request, SESSION_COOKIE);
  }

  private sessionKey(raw: string): string {
    return createHash("sha256").update(raw).digest("hex");
  }

  private sessionCookie(value: string): string {
    return `${SESSION_COOKIE}=${value}; HttpOnly; ${this.secureCookie()}SameSite=Lax; Path=/; Max-Age=${this.sessionTtlSeconds}`;
  }

  private expiredSessionCookie(): string {
    return `${SESSION_COOKIE}=; HttpOnly; ${this.secureCookie()}SameSite=Lax; Path=/; Max-Age=0`;
  }

  private expiredTransactionCookie(): string {
    return `${TX_COOKIE}=; HttpOnly; ${this.secureCookie()}SameSite=Lax; Path=${this.redirectUri.pathname}; Max-Age=0`;
  }

  private secureCookie(): string { return this.publicOrigin.startsWith("https:") ? "Secure; " : ""; }
}

function randomToken(bytes = 32): string { return randomBytes(bytes).toString("base64url"); }

function formEncode(value: string): string {
  return new URLSearchParams({ value }).toString().slice("value=".length);
}

function sameSecret(left: string, right: string): boolean {
  const leftBytes = Buffer.from(left);
  const rightBytes = Buffer.from(right);
  return leftBytes.length === rightBytes.length && timingSafeEqual(leftBytes, rightBytes);
}

function cookieValue(request: IncomingMessage, name: string): string | undefined {
  const header = request.headers.cookie;
  if (typeof header !== "string" || header.length > 8192) return undefined;
  const found: string[] = [];
  for (const part of header.split(";")) {
    const separator = part.indexOf("=");
    if (separator < 0) continue;
    if (part.slice(0, separator).trim() === name) found.push(part.slice(separator + 1).trim());
  }
  if (found.length !== 1 || !/^[A-Za-z0-9_-]{32,128}$/.test(found[0]!)) return undefined;
  return found[0];
}

async function boundedTokenResponse(response: Response): Promise<Record<string, unknown>> {
  if (!response.ok || !response.headers.get("content-type")?.toLowerCase().startsWith("application/json")) throw new Error("OIDC_TOKEN_RESPONSE_INVALID");
  const declaredLength = Number(response.headers.get("content-length") ?? 0);
  if (declaredLength > MAX_TOKEN_RESPONSE_BYTES) throw new Error("OIDC_TOKEN_RESPONSE_INVALID");
  const reader = response.body?.getReader();
  if (!reader) throw new Error("OIDC_TOKEN_RESPONSE_INVALID");
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > MAX_TOKEN_RESPONSE_BYTES) {
      await reader.cancel();
      throw new Error("OIDC_TOKEN_RESPONSE_INVALID");
    }
    chunks.push(value);
  }
  const parsed: unknown = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("OIDC_TOKEN_RESPONSE_INVALID");
  return parsed as Record<string, unknown>;
}

export function oidcBrowserConfigFromEnvironment(env: NodeJS.ProcessEnv = process.env): OidcBrowserConfig {
  const values = {
    issuer: env.VERAXIV_OIDC_ISSUER,
    audience: env.VERAXIV_OIDC_AUDIENCE,
    jwksUri: env.VERAXIV_OIDC_JWKS_URI,
    authorizationEndpoint: env.VERAXIV_OIDC_AUTHORIZATION_ENDPOINT,
    tokenEndpoint: env.VERAXIV_OIDC_TOKEN_ENDPOINT,
    clientId: env.VERAXIV_OIDC_CLIENT_ID,
    clientSecret: env.VERAXIV_OIDC_CLIENT_SECRET,
    redirectUri: env.VERAXIV_OIDC_REDIRECT_URI,
    publicOrigin: env.VERAXIV_CONTROL_PUBLIC_ORIGIN,
    webOrigin: env.VERAXIV_CONTROL_WEB_ORIGIN,
  };
  if (Object.values(values).some((value) => !value)) throw new Error("OIDC_BROWSER_CONFIGURATION_REQUIRED");
  return {
    issuer: values.issuer!, audience: values.audience!, jwksUri: values.jwksUri!,
    authorizationEndpoint: values.authorizationEndpoint!, tokenEndpoint: values.tokenEndpoint!,
    clientId: values.clientId!, clientSecret: values.clientSecret!, redirectUri: values.redirectUri!,
    publicOrigin: values.publicOrigin!, webOrigin: values.webOrigin!,
    maxTokenAgeSeconds: env.VERAXIV_OIDC_MAX_TOKEN_AGE_SECONDS === undefined ? 900 : Number(env.VERAXIV_OIDC_MAX_TOKEN_AGE_SECONDS),
    sessionTtlSeconds: env.VERAXIV_OIDC_SESSION_TTL_SECONDS === undefined ? 900 : Number(env.VERAXIV_OIDC_SESSION_TTL_SECONDS),
  };
}
