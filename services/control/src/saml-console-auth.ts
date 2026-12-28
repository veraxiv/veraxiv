import {samlSessionBinding,samlProviderDigest,type SamlSessionBinding} from './saml-session-binding.js';
import {inflateRawSync} from 'node:zlib';
import {DOMParser} from '@xmldom/xmldom';
import {validSamlRevocationGeneration,type SamlProtocolStore} from './saml-protocol-store.js';
import type {SamlLogoutEvidence} from './browser-session-store.js';
import {rejectDuplicateJsonKeys} from './strict-json.js';
import {samlSpSigningFromEnvironment,validateSamlSpSigning,type SamlSpSigning} from './saml-sp-signing.js';
import { lstatSync, readFileSync } from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import { randomBytes, createHash, timingSafeEqual } from "node:crypto";
import { SAML, ValidateInResponseTo, generateServiceProviderMetadata, type Profile,type CacheProvider } from "@node-saml/node-saml";
import type { OidcBrowserAuthenticator } from "./oidc-browser-auth.js";

const START_PATH = "/auth/saml/start";
const ACS_PATH = "/auth/saml/acs";
const METADATA_PATH = "/auth/saml/metadata";
const TX_COOKIE = "vrx_saml_tx";
const TRANSACTION_TTL_MS = 5 * 60_000;
const MAX_TRANSACTIONS = 2_048;
const MAX_RESPONSE_BYTES = 1_048_576;

export type SamlConsoleConfig = Readonly<{
  idpIssuer: string;
  entryPoint: string;
  idpCertificate: string;
  spIssuer: string;
  callbackUrl: string;
  publicOrigin: string;
  webOrigin: string;
  signing?: SamlSpSigning;
  id?:string;
  label?:string;
  idpLogoutUrl?:string;
  idpInitiatedLogout?:boolean;
}>;

type Transaction = Readonly<{ bindingHash: string; expiresAt: number;requestId?:string;revocationGeneration?:string }>;
type SamlProtocol = Pick<SAML, "getAuthorizeUrlAsync" | "validatePostResponseAsync">;

/** Trusted deployment adapter. Admission must check the fence and persist the
 * session in one transaction, and logout must bind revocation to its evidence. */
export interface SamlFencedSessions {
  loginGeneration(providerDigest:string):Promise<string>;
  establish(response:ServerResponse,issuer:string,subject:string,binding:SamlSessionBinding,generation:string):Promise<void>;
  revoke(providerDigest:string,issuer:string,subject:string,indices:readonly string[],evidence:SamlLogoutEvidence):Promise<void>;
}

/** One statically configured IdP. SAML attributes never supply tenant or role authority. */
export class SamlConsoleAuthenticator {
  private readonly transactions = new Map<string, Transaction>();
  private readonly protocol: SamlProtocol;
  private readonly publicHost: string;
  private readonly startPath:string;
  private readonly acsPath:string;
  private readonly metadataPath:string;
  private readonly transactionCookie:string;
  private readonly logoutPath:string;
  private readonly logoutAcsPath:string;
  private readonly logoutCookie:string;

  constructor(
    private readonly config: SamlConsoleConfig,
    private readonly sessions: OidcBrowserAuthenticator,
    protocol?: SamlProtocol,
    private readonly protocolStore?:SamlProtocolStore,
    private readonly fencedSessions?:SamlFencedSessions,
  ) {
    validateConfig(config);
    if(fencedSessions&&!protocolStore)throw Error("SAML_FENCED_SESSIONS_REQUIRE_DURABLE_RELAY");
    if(config.idpLogoutUrl&&(!config.signing||!protocolStore))throw Error("SAML_LOGOUT_PROTECTED_CONFIGURATION_REQUIRED");
    this.publicHost = new URL(config.publicOrigin).host;
    this.startPath=config.id?`/auth/saml/${config.id}/start`:START_PATH;
    this.acsPath=config.id?`/auth/saml/${config.id}/acs`:ACS_PATH;
    this.metadataPath=config.id?`/auth/saml/${config.id}/metadata`:METADATA_PATH;
    this.transactionCookie=config.id?`${TX_COOKIE}_${config.id}`:TX_COOKIE;
    this.logoutPath=config.id?`/auth/saml/${config.id}/logout`:"/auth/saml/logout";
    this.logoutAcsPath=this.logoutPath+"/acs";
    this.logoutCookie=this.transactionCookie+"_logout";
    this.protocol = protocol ?? createSamlProtocol(config,protocolStore?.requestCache);
  }

  async handlePublic(request: IncomingMessage, response: ServerResponse): Promise<boolean> {
    const url = new URL(request.url ?? "/", this.config.publicOrigin);
    if (![this.startPath,this.acsPath,this.metadataPath,...(this.config.idpLogoutUrl?[this.logoutPath,this.logoutAcsPath]:[])].includes(url.pathname)) return false;
    if (request.headers.host !== this.publicHost) return this.fail(response);
    if(this.config.signing){try{validateSamlSpSigning(this.config.signing);}catch{return this.fail(response);}}
    if(this.config.idpLogoutUrl&&(url.pathname===this.logoutPath||url.pathname===this.logoutAcsPath)){
      if(request.method!=='POST'){response.writeHead(405,{allow:'POST','cache-control':'no-store'});response.end();return true;}
      if(url.search)return this.fail(response);
      return url.pathname===this.logoutPath?this.startLogout(request,response):this.dispatchLogoutCallback(request,response);
    }
    if (url.pathname === this.metadataPath) {
      if (request.method !== "GET") return this.methodNotAllowed(response);
      const xml = generateServiceProviderMetadata({ issuer: this.config.spIssuer, callbackUrl: this.config.callbackUrl, wantAssertionsSigned: true,...(this.config.idpLogoutUrl?{logoutCallbackUrl:new URL(this.logoutAcsPath,this.config.publicOrigin).href}:{}), ...(this.config.signing?{privateKey:this.config.signing.privateKey,publicCerts:this.config.signing.certificate,signMetadata:true,signatureAlgorithm:"sha256" as const,digestAlgorithm:"sha256" as const}:{}) });
      response.writeHead(200, { "content-type": "application/samlmetadata+xml; charset=utf-8", "cache-control": "no-store", "x-content-type-options": "nosniff" });
      response.end(xml);
      return true;
    }
    if (url.pathname === this.startPath) {
      if (request.method !== "GET") return this.methodNotAllowed(response);
      return this.start(response);
    }
    if (request.method !== "POST") return this.methodNotAllowed(response);
    return this.finish(request, response);
  }

  private async start(response: ServerResponse): Promise<true> {
    this.prune();
    if (this.transactions.size >= MAX_TRANSACTIONS) return this.fail(response);
    const relayState = randomToken(32);
    const binding = randomToken(32);
    const transaction={bindingHash:digest(binding),expiresAt:Date.now()+TRANSACTION_TTL_MS};
    try {
      const generation=this.fencedSessions?await this.fencedSessions.loginGeneration(samlProviderDigest(this.config)):undefined;
      if(this.fencedSessions&&!validSamlRevocationGeneration(generation))throw Error('SAML_RELAY_GENERATION_INVALID');
      const location = await this.protocol.getAuthorizeUrlAsync(relayState, undefined, {});
      const destination = new URL(location);
      const endpoint=new URL(this.config.entryPoint);
      if (destination.protocol !== "https:" || destination.username || destination.password || destination.hash || destination.origin!==endpoint.origin || destination.pathname!==endpoint.pathname) throw new Error("SAML_DESTINATION_INVALID");
      if(this.protocolStore){
        const encoded=destination.searchParams.get('SAMLRequest');if(!encoded||encoded.length>65536||destination.searchParams.getAll('SAMLRequest').length!==1)throw Error('SAML_REQUEST_INVALID');
        const bytes=Buffer.from(encoded,'base64');if(bytes.toString('base64')!==encoded)throw Error('SAML_REQUEST_INVALID');
        const xml=inflateRawSync(bytes,{maxOutputLength:32768}).toString('utf8'),document=new DOMParser().parseFromString(xml,'text/xml'),element=document.documentElement;
        const requestId=element?.getAttribute('ID');if(element?.localName!=='AuthnRequest'||element.namespaceURI!=='urn:oasis:names:tc:SAML:2.0:protocol'||!requestId||!/^[A-Za-z0-9_-]{1,256}$/.test(requestId))throw Error('SAML_REQUEST_INVALID');
        await this.protocolStore.putRelay(relayState,{...transaction,requestId,...(generation===undefined?{}:{revocationGeneration:generation})});
      }else this.transactions.set(relayState,transaction);
      response.writeHead(302, {
        location: destination.href,
        "set-cookie": `${this.transactionCookie}=${binding}; HttpOnly; Secure; SameSite=None; Path=${this.acsPath}; Max-Age=300`,
        "cache-control": "no-store",
        "referrer-policy": "no-referrer",
      });
      response.end();
      return true;
    } catch {
      if(this.protocolStore)await this.protocolStore.consumeRelay(relayState,digest(binding)).catch(()=>undefined);else this.transactions.delete(relayState);
      return this.fail(response);
    }
  }

  private async finish(request: IncomingMessage, response: ServerResponse): Promise<true> {
    try {
      const contentType = request.headers["content-type"]?.split(";", 1)[0]?.trim().toLowerCase();
      if (contentType !== "application/x-www-form-urlencoded") return this.fail(response);
      const fields = parseForm(await readBounded(request));
      const relayState = fields.get("RelayState");
      const samlResponse = fields.get("SAMLResponse");
      if (!relayState || !samlResponse || relayState.length > 128 || samlResponse.length > MAX_RESPONSE_BYTES) return this.fail(response);
      const binding = cookieValue(request, this.transactionCookie);
      if(!binding)return this.fail(response);
      const transaction=this.protocolStore?await this.protocolStore.consumeRelay(relayState,digest(binding)):this.transactions.get(relayState);
      if (!transaction || transaction.expiresAt <= Date.now() || !constantTimeEqual(transaction.bindingHash, digest(binding))) return this.fail(response);
      const generation=transaction.revocationGeneration;
      if(this.fencedSessions?!validSamlRevocationGeneration(generation):generation!==undefined)return this.fail(response);
      if(!this.protocolStore)this.transactions.delete(relayState);
      let protocol=this.protocol;
      if(this.protocolStore){
        if(!transaction.requestId)throw Error('SAML_REQUEST_INVALID');const expected=transaction.requestId,cache=this.protocolStore.requestCache;
        protocol=createSamlProtocol(this.config,{saveAsync:()=>Promise.reject(Error('SAML_REQUEST_INVALID')),getAsync:key=>key===expected?cache.getAsync(key):Promise.resolve(null),removeAsync:key=>key===expected?cache.removeAsync(key):Promise.resolve(null)});
      }
      const validated = await protocol.validatePostResponseAsync({ SAMLResponse: samlResponse, RelayState: relayState });
      const profile: Profile | null = validated.profile;
      if (validated.loggedOut || !profile || profile.issuer !== this.config.idpIssuer
        || typeof profile.nameID !== "string" || profile.nameID.length < 1 || profile.nameID.length > 512) return this.fail(response);
      const sessionBinding=samlSessionBinding(this.config,profile);
      if(this.fencedSessions){
        if(generation===undefined)return this.fail(response);
        await this.fencedSessions.establish(response,profile.issuer,profile.nameID,sessionBinding,generation);
      }else{
        await this.sessions.establishFederatedSession(response,profile.issuer,profile.nameID,sessionBinding);
      }
      return true;
    } catch {
      return this.fail(response);
    }
  }

  private async startLogout(request:IncomingMessage,response:ServerResponse):Promise<true>{
    if(!this.protocolStore||!this.config.idpLogoutUrl||request.headers['transfer-encoding']||request.headers['content-length']&&request.headers['content-length']!=='0')return this.fail(response);
    const state=randomToken(32),binding=randomToken(32);
    try{
      const context=await this.sessions.samlLogoutContext(request,samlProviderDigest(this.config),this.config.idpIssuer),profile={issuer:context.issuer,nameID:context.subject,...(context.samlBinding.nameIdFormat?{nameIDFormat:context.samlBinding.nameIdFormat}:{}),...(context.samlBinding.sessionIndex?{sessionIndex:context.samlBinding.sessionIndex}:{})};
      const location=await createSamlProtocol(this.config,this.protocolStore.requestCache).getLogoutUrlAsync(profile as Profile,state,{}),destination=new URL(location),endpoint=new URL(this.config.idpLogoutUrl);
      if(destination.origin!==endpoint.origin||destination.pathname!==endpoint.pathname||destination.username||destination.password||destination.hash)throw Error('SAML_LOGOUT_INVALID');
      const requestId=outgoingSamlRequestId(destination,'LogoutRequest');
      await this.protocolStore.putLogout(state,{bindingHash:digest(binding),requestId,sessionKey:context.sessionKey,expiresAt:Date.now()+TRANSACTION_TTL_MS});
      const expiredSession=await this.sessions.revokeSamlSession(context.sessionKey);
      response.writeHead(303,{location:destination.href,'set-cookie':[expiredSession,`${this.logoutCookie}=${binding}; HttpOnly; Secure; SameSite=None; Path=${this.logoutAcsPath}; Max-Age=300`],'cache-control':'no-store','referrer-policy':'no-referrer'});response.end();return true;
    }catch{return this.fail(response);}
  }
  private async dispatchLogoutCallback(request:IncomingMessage,response:ServerResponse):Promise<true>{
    try{if(request.headers['content-type']?.split(';',1)[0]?.trim().toLowerCase()!=='application/x-www-form-urlencoded')throw Error('SAML_LOGOUT_INVALID');const fields=new Map<string,string>();for(const [name,value] of new URLSearchParams(await readBounded(request))){if(!['SAMLRequest','SAMLResponse','RelayState'].includes(name)||fields.has(name))throw Error('SAML_LOGOUT_INVALID');fields.set(name,value);}if(fields.has('SAMLRequest')===fields.has('SAMLResponse'))throw Error('SAML_LOGOUT_INVALID');return fields.has('SAMLRequest')?this.finishIdpLogout(fields,response):this.finishLogout(request,response,fields);}catch{return this.fail(response);}
  }
  private async finishIdpLogout(fields:Map<string,string>,response:ServerResponse):Promise<true>{
    try{
      if(!this.config.idpInitiatedLogout||!this.protocolStore||!this.config.idpLogoutUrl)throw Error('SAML_IDP_LOGOUT_UNAVAILABLE');
      const encoded=fields.get('SAMLRequest'),relay=fields.get('RelayState')??'';if(!encoded||encoded.length>45000||relay.length>128)throw Error('SAML_LOGOUT_INVALID');const xml=Buffer.from(encoded,'base64');if(xml.toString('base64')!==encoded||xml.length>32768)throw Error('SAML_LOGOUT_INVALID');
      const protocol=createSamlProtocol(this.config,this.protocolStore.requestCache,'logout'),validated=await protocol.validatePostRequestAsync({SAMLRequest:encoded});if(!validated.loggedOut)throw Error('SAML_LOGOUT_INVALID');
      const facts=validateIdpLogoutFields(xml.toString('utf8'),this.config);if(validated.profile.issuer!==this.config.idpIssuer||validated.profile.nameID!==facts.subject||validated.profile.ID!==facts.requestId)throw Error('SAML_LOGOUT_INVALID');
      const providerDigest=samlProviderDigest(this.config);
      const evidence={requestId:facts.requestId,requestDigest:'sha256:'+createHash('sha256').update(xml).digest('hex'),xmlBase64:encoded,issuedAt:facts.issuedAt};
      if(this.fencedSessions)await this.fencedSessions.revoke(providerDigest,this.config.idpIssuer,facts.subject,facts.indices,evidence);
      else await this.sessions.revokeSamlIdentity(providerDigest,this.config.idpIssuer,facts.subject,facts.indices,evidence);
      const location=await protocol.getLogoutResponseUrlAsync(validated.profile,relay,{},true),destination=new URL(location),endpoint=new URL(this.config.idpLogoutUrl);if(destination.origin!==endpoint.origin||destination.pathname!==endpoint.pathname||destination.username||destination.password||destination.hash)throw Error('SAML_LOGOUT_INVALID');
      response.writeHead(303,{location:destination.href,'cache-control':'no-store','referrer-policy':'no-referrer'});response.end();return true;
    }catch{return this.fail(response);}
  }
  private async finishLogout(request:IncomingMessage,response:ServerResponse,preparedFields?:Map<string,string>):Promise<true>{
    try{
      if(!this.protocolStore||request.headers['content-type']?.split(';',1)[0]?.trim().toLowerCase()!=='application/x-www-form-urlencoded')throw Error('SAML_LOGOUT_INVALID');
      const fields=preparedFields??parseForm(await readBounded(request)),state=fields.get('RelayState'),encoded=fields.get('SAMLResponse'),binding=cookieValue(request,this.logoutCookie);
      if(!state||state.length>128||!encoded||!binding)throw Error('SAML_LOGOUT_INVALID');
      const transaction=await this.protocolStore.consumeLogout(state,digest(binding));if(!transaction||transaction.expiresAt<=Date.now())throw Error('SAML_LOGOUT_INVALID');
      const cache=this.protocolStore.requestCache,expected=transaction.requestId;if(await cache.getAsync(expected)===null)throw Error('SAML_LOGOUT_INVALID');
      const protocol=createSamlProtocol(this.config,{saveAsync:()=>Promise.reject(Error('SAML_LOGOUT_INVALID')),getAsync:key=>key===expected?cache.getAsync(key):Promise.resolve(null),removeAsync:key=>key===expected?cache.removeAsync(key):Promise.resolve(null)},'logout');
      // node-saml 5.1's POST correlation XPath addresses only Response,
      // so this LogoutResponse path enforces the exact durable request itself.
      const result=await protocol.validatePostResponseAsync({SAMLResponse:encoded,RelayState:state});if(!result.loggedOut||result.profile!==null)throw Error('SAML_LOGOUT_INVALID');
      validateLogoutResponseFields(encoded,this.config,transaction.requestId,transaction.expiresAt);
      await cache.removeAsync(expected);const expiredSession=await this.sessions.revokeSamlSession(transaction.sessionKey);
      response.writeHead(303,{location:new URL('/console?saml_logout=confirmed',this.config.webOrigin).href,'set-cookie':[expiredSession,`${this.logoutCookie}=; HttpOnly; Secure; SameSite=None; Path=${this.logoutAcsPath}; Max-Age=0`],'cache-control':'no-store','referrer-policy':'no-referrer'});response.end();return true;
    }catch{return this.fail(response);}
  }

  private fail(response: ServerResponse): true {
    response.writeHead(401, {
      "set-cookie": `${this.transactionCookie}=; HttpOnly; Secure; SameSite=None; Path=${this.acsPath}; Max-Age=0`,
      "cache-control": "no-store",
      "content-type": "text/plain; charset=utf-8",
      "referrer-policy": "no-referrer",
      "x-content-type-options": "nosniff",
    });
    response.end("Authentication could not be completed.");
    return true;
  }

  private methodNotAllowed(response: ServerResponse): true {
    response.writeHead(405, { allow: "GET, POST", "cache-control": "no-store" });
    response.end();
    return true;
  }

  private prune(): void {
    const now = Date.now();
    for (const [relayState, transaction] of this.transactions) if (transaction.expiresAt <= now) this.transactions.delete(relayState);
  }
}

export function samlConsoleConfigFromEnvironment(env: NodeJS.ProcessEnv = process.env): SamlConsoleConfig | undefined {
  const signing=samlSpSigningFromEnvironment(env);
  const idpLogout=env.VERAXIV_SAML_IDP_LOGOUT_ENABLED;if(idpLogout!==undefined&&idpLogout!=='true'&&idpLogout!=='false')throw Error('SAML_CONFIGURATION_INVALID');
  const names = ["VERAXIV_SAML_IDP_ISSUER", "VERAXIV_SAML_ENTRY_POINT", "VERAXIV_SAML_IDP_CERT_FILE", "VERAXIV_SAML_SP_ISSUER"] as const;
  const configured = names.map((name) => env[name]);
  if (configured.every((value) => value === undefined || value === "")){if(signing||env.VERAXIV_SAML_SP_SIGNING_REQUIRED==='true'||env.VERAXIV_SAML_LOGOUT_URL||idpLogout==='true')throw Error("SAML_CONFIGURATION_REQUIRED");return undefined;}
  if (configured.some((value) => !value)) throw new Error("SAML_CONFIGURATION_REQUIRED");
  const publicOrigin = env.VERAXIV_CONTROL_PUBLIC_ORIGIN;
  const webOrigin = env.VERAXIV_CONTROL_WEB_ORIGIN;
  if (!publicOrigin || !webOrigin) throw new Error("SAML_CONFIGURATION_REQUIRED");
  const certificatePath = configured[2]!;
  if (!certificatePath.startsWith("/")) throw new Error("SAML_CERTIFICATE_PATH_INVALID");
  let certificate: string;
  try {
    const stat = lstatSync(certificatePath);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.size < 128 || stat.size > 16_384) throw new Error("SAML_CERTIFICATE_INVALID");
    certificate = readFileSync(certificatePath, "utf8");
  } catch {
    throw new Error("SAML_CERTIFICATE_UNAVAILABLE");
  }
  if (!certificate.includes("-----BEGIN CERTIFICATE-----") || !certificate.includes("-----END CERTIFICATE-----")) throw new Error("SAML_CERTIFICATE_INVALID");
  return Object.freeze({
    idpIssuer: configured[0]!, entryPoint: configured[1]!, idpCertificate: certificate,
    spIssuer: configured[3]!, callbackUrl: `${new URL(publicOrigin).origin}${ACS_PATH}`,
    publicOrigin, webOrigin,...(signing?{signing}:{}),...(env.VERAXIV_SAML_LOGOUT_URL?{idpLogoutUrl:env.VERAXIV_SAML_LOGOUT_URL}:{}),...(idpLogout!==undefined?{idpInitiatedLogout:idpLogout==='true'}:{}),
  });
}

function validateConfig(config: SamlConsoleConfig): void {
  if(config.signing)validateSamlSpSigning(config.signing);
  if(config.idpInitiatedLogout!==undefined&&typeof config.idpInitiatedLogout!=="boolean"||config.idpInitiatedLogout&&!config.idpLogoutUrl)throw Error("SAML_CONFIGURATION_INVALID");
  if(config.id!==undefined&&!/^[a-z][a-z0-9-]{0,31}$/.test(config.id)||config.label!==undefined&&(typeof config.label!=="string"||config.label.length<1||config.label.length>80||/[\u0000-\u001f\u007f]/.test(config.label)))throw Error("SAML_CONFIGURATION_INVALID");
  const httpsUrl = (value: string) => {
    if(typeof value!=="string"||value.length>2048)return false;
    const url = new URL(value);
    return url.protocol === "https:" && !url.username && !url.password && !url.search && !url.hash;
  };
  let callback: URL, publicOrigin: URL, webOrigin: URL;
  try {
    callback = new URL(config.callbackUrl);
    publicOrigin = new URL(config.publicOrigin);
    webOrigin = new URL(config.webOrigin);
    if(config.idpLogoutUrl&&(!httpsUrl(config.idpLogoutUrl)||!config.signing))throw Error();
    if (!httpsUrl(config.idpIssuer) || !httpsUrl(config.entryPoint) || !httpsUrl(config.spIssuer)
      || !httpsUrl(config.callbackUrl) || !httpsUrl(config.publicOrigin) || !httpsUrl(config.webOrigin)
      || publicOrigin.pathname !== "/" || webOrigin.pathname !== "/" || callback.origin !== publicOrigin.origin
      || callback.pathname !== (config.id?`/auth/saml/${config.id}/acs`:ACS_PATH) || publicOrigin.search || publicOrigin.hash || webOrigin.search || webOrigin.hash
      || !config.idpCertificate.includes("-----BEGIN CERTIFICATE-----")
      || !config.idpCertificate.includes("-----END CERTIFICATE-----")) throw new Error();
  } catch {
    throw new Error("SAML_CONFIGURATION_INVALID");
  }
}

function randomToken(bytes: number): string { return randomBytes(bytes).toString("base64url"); }
function digest(value: string): string { return createHash("sha256").update(value).digest("hex"); }
function constantTimeEqual(left: string, right: string): boolean {
  const a = Buffer.from(left); const b = Buffer.from(right);
  return a.length === b.length && timingSafeEqual(a, b);
}
function cookieValue(request: IncomingMessage, name: string): string | undefined {
  const header = request.headers.cookie;
  if (typeof header !== "string" || header.length > 8192) return undefined;
  const values = header.split(";").map((part) => part.trim()).filter((part) => part.startsWith(`${name}=`)).map((part) => part.slice(name.length + 1));
  return values.length === 1 && /^[A-Za-z0-9_-]{32,128}$/.test(values[0]!) ? values[0] : undefined;
}
function parseForm(body: string): Map<string, string> {
  const params = new URLSearchParams(body);
  const fields = new Map<string, string>();
  for (const [key, value] of params) {
    if (key !== "SAMLResponse" && key !== "RelayState" || fields.has(key)) throw new Error("INVALID_SAML_FORM");
    fields.set(key, value);
  }
  return fields;
}
async function readBounded(request: IncomingMessage): Promise<string> {
  const declared = Number(request.headers["content-length"] ?? 0);
  if (declared > MAX_RESPONSE_BYTES) throw new Error("SAML_RESPONSE_TOO_LARGE");
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const value of request) {
    const chunk = Buffer.isBuffer(value) ? value : Buffer.from(value);
    size += chunk.length;
    if (size > MAX_RESPONSE_BYTES) throw new Error("SAML_RESPONSE_TOO_LARGE");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

/** Fixed operator catalog. Public selectors never provide signing roots or authority. */
export function samlConsoleConfigsFromEnvironment(env:NodeJS.ProcessEnv=process.env):readonly SamlConsoleConfig[]{
 const raw=env.VERAXIV_SAML_IDPS;if(raw===undefined){const legacy=samlConsoleConfigFromEnvironment(env);return Object.freeze(legacy?[legacy]:[]);}
 if(Object.entries(env).some(([name,value])=>name.startsWith('VERAXIV_SAML_')&&name!=='VERAXIV_SAML_IDPS'&&value!==undefined&&value!==''))throw Error('SAML_CONFIGURATION_AMBIGUOUS');
 try{
  if(Buffer.byteLength(raw)>1048576)throw Error();rejectDuplicateJsonKeys(raw);const values=JSON.parse(raw);if(!Array.isArray(values)||values.length<1||values.length>10)throw Error();
  const ids=new Set<string>(),issuers=new Set<string>(),spIssuers=new Set<string>(),configs:SamlConsoleConfig[]=[];
  for(const value of values){
   if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).some(key=>!['id','label','idp_issuer','entry_point','idp_cert_file','sp_issuer','sp_key_file','sp_cert_file','sp_signing_required','logout_url','idp_logout_enabled'].includes(key))||typeof value.id!=='string'||!/^[a-z][a-z0-9-]{0,31}$/.test(value.id)||ids.has(value.id)||typeof value.label!=='string'||!value.label||value.label.length>80||/[\u0000-\u001f\u007f]/.test(value.label)||['idp_issuer','entry_point','idp_cert_file','sp_issuer'].some(key=>typeof value[key]!=='string'||!value[key])||issuers.has(value.idp_issuer)||spIssuers.has(value.sp_issuer)||value.sp_signing_required!==undefined&&typeof value.sp_signing_required!=='boolean'||value.idp_logout_enabled!==undefined&&typeof value.idp_logout_enabled!=='boolean'||['sp_key_file','sp_cert_file','logout_url'].some(key=>value[key]!==undefined&&typeof value[key]!=='string'))throw Error();
   const legacy=samlConsoleConfigFromEnvironment({VERAXIV_CONTROL_PUBLIC_ORIGIN:env.VERAXIV_CONTROL_PUBLIC_ORIGIN,VERAXIV_CONTROL_WEB_ORIGIN:env.VERAXIV_CONTROL_WEB_ORIGIN,VERAXIV_SAML_IDP_ISSUER:value.idp_issuer,VERAXIV_SAML_ENTRY_POINT:value.entry_point,VERAXIV_SAML_IDP_CERT_FILE:value.idp_cert_file,VERAXIV_SAML_SP_ISSUER:value.sp_issuer,...(value.sp_key_file!==undefined?{VERAXIV_SAML_SP_KEY_FILE:value.sp_key_file}:{}),...(value.sp_cert_file!==undefined?{VERAXIV_SAML_SP_CERT_FILE:value.sp_cert_file}:{}),...(value.sp_signing_required!==undefined?{VERAXIV_SAML_SP_SIGNING_REQUIRED:String(value.sp_signing_required)}:{}),...(value.logout_url!==undefined?{VERAXIV_SAML_LOGOUT_URL:value.logout_url}:{}),...(value.idp_logout_enabled!==undefined?{VERAXIV_SAML_IDP_LOGOUT_ENABLED:String(value.idp_logout_enabled)}:{})});if(!legacy)throw Error();
   const config=Object.freeze({...legacy,id:value.id,label:value.label,callbackUrl:new URL(`/auth/saml/${value.id}/acs`,legacy.publicOrigin).href});validateConfig(config);configs.push(config);ids.add(value.id);issuers.add(value.idp_issuer);spIssuers.add(value.sp_issuer);
  }
  return Object.freeze(configs);
 }catch{throw Error('SAML_CONFIGURATION_INVALID');}
}

function createSamlProtocol(config:SamlConsoleConfig,cacheProvider?:CacheProvider,purpose:'login'|'logout'='login'){return new SAML({
 callbackUrl:config.callbackUrl,issuer:config.spIssuer,idpCert:config.idpCertificate,entryPoint:config.entryPoint,idpIssuer:config.idpIssuer,audience:config.spIssuer,
 wantAssertionsSigned:true,wantAuthnResponseSigned:true,validateInResponseTo:purpose==='login'?ValidateInResponseTo.always:ValidateInResponseTo.never,maxAssertionAgeMs:300000,acceptedClockSkewMs:0,signatureAlgorithm:'sha256',digestAlgorithm:'sha256',
 ...(cacheProvider?{cacheProvider,requestIdExpirationPeriodMs:TRANSACTION_TTL_MS}:{}),...(config.idpLogoutUrl?{logoutUrl:config.idpLogoutUrl,logoutCallbackUrl:new URL((config.id?`/auth/saml/${config.id}/logout`:'/auth/saml/logout')+'/acs',config.publicOrigin).href}:{}),...(config.signing?{privateKey:config.signing.privateKey,publicCert:config.signing.certificate,signMetadata:true}:{})
});}

function outgoingSamlRequestId(url:URL,kind:'AuthnRequest'|'LogoutRequest'){
 const encoded=url.searchParams.get('SAMLRequest');if(!encoded||encoded.length>65536||url.searchParams.getAll('SAMLRequest').length!==1)throw Error('SAML_REQUEST_INVALID');const bytes=Buffer.from(encoded,'base64');if(bytes.toString('base64')!==encoded)throw Error('SAML_REQUEST_INVALID');const document=new DOMParser().parseFromString(inflateRawSync(bytes,{maxOutputLength:32768}).toString('utf8'),'text/xml'),element=document.documentElement,id=element?.getAttribute('ID');if(element?.localName!==kind||element.namespaceURI!=='urn:oasis:names:tc:SAML:2.0:protocol'||!id||!/^[A-Za-z0-9_-]{1,256}$/.test(id))throw Error('SAML_REQUEST_INVALID');return id;
}
function validateLogoutResponseFields(encoded:string,config:SamlConsoleConfig,requestId:string,expiresAt:number){
 const bytes=Buffer.from(encoded,'base64');if(bytes.length>MAX_RESPONSE_BYTES||bytes.toString('base64')!==encoded)throw Error('SAML_LOGOUT_INVALID');const document=new DOMParser().parseFromString(bytes.toString('utf8'),'text/xml'),root=document.documentElement,protocol='urn:oasis:names:tc:SAML:2.0:protocol',assertion='urn:oasis:names:tc:SAML:2.0:assertion';
 const children=(element:typeof root,namespace:string,name:string)=>Array.from(element.childNodes).filter(node=>node.nodeType===1&&(node as typeof root).namespaceURI===namespace&&(node as typeof root).localName===name) as (typeof root)[];
 if(root.localName!=='LogoutResponse'||root.namespaceURI!==protocol||root.getAttribute('InResponseTo')!==requestId||root.getAttribute('Destination')!==new URL((config.id?`/auth/saml/${config.id}/logout`:'/auth/saml/logout')+'/acs',config.publicOrigin).href)throw Error('SAML_LOGOUT_INVALID');
 const issuers=children(root,assertion,'Issuer'),statuses=children(root,protocol,'Status'),codes=statuses.length===1?children(statuses[0]!,protocol,'StatusCode'):[];
 if(issuers.length!==1||issuers[0]!.textContent!==config.idpIssuer||codes.length!==1||codes[0]!.getAttribute('Value')!=='urn:oasis:names:tc:SAML:2.0:status:Success')throw Error('SAML_LOGOUT_INVALID');
 const issued=Date.parse(root.getAttribute('IssueInstant')??'');if(!Number.isFinite(issued)||issued<expiresAt-TRANSACTION_TTL_MS||issued>Date.now())throw Error('SAML_LOGOUT_INVALID');
}

function validateIdpLogoutFields(xml:string,config:SamlConsoleConfig){
 const root=new DOMParser().parseFromString(xml,'text/xml').documentElement,protocol='urn:oasis:names:tc:SAML:2.0:protocol',assertion='urn:oasis:names:tc:SAML:2.0:assertion';const children=(namespace:string,name:string)=>Array.from(root.childNodes).filter(node=>node.nodeType===1&&(node as typeof root).namespaceURI===namespace&&(node as typeof root).localName===name) as (typeof root)[];
 const requestId=root.getAttribute('ID'),issuedAt=Date.parse(root.getAttribute('IssueInstant')??''),destination=new URL((config.id?`/auth/saml/${config.id}/logout`:'/auth/saml/logout')+'/acs',config.publicOrigin).href,issuers=children(assertion,'Issuer'),names=children(assertion,'NameID'),indices=children(protocol,'SessionIndex').map(node=>node.textContent??'');
 if(root.localName!=='LogoutRequest'||root.namespaceURI!==protocol||root.getAttribute('Destination')!==destination||!requestId||!/^[A-Za-z0-9_-]{1,256}$/.test(requestId)||!Number.isFinite(issuedAt)||issuedAt>Date.now()||issuedAt<Date.now()-TRANSACTION_TTL_MS||issuers.length!==1||issuers[0]!.textContent!==config.idpIssuer||names.length!==1||!names[0]!.textContent||names[0]!.textContent!.length>512||indices.length>32||new Set(indices).size!==indices.length||indices.some(value=>!value||value.length>256||/[\u0000-\u001f\u007f]/.test(value)))throw Error('SAML_LOGOUT_INVALID');
 return Object.freeze({requestId,issuedAt,subject:names[0]!.textContent!,indices:Object.freeze(indices)});
}
