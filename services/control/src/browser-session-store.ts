import {validateSamlSessionBinding,type SamlSessionBinding} from './saml-session-binding.js';
import {PostgresSamlProtocolStore} from './saml-protocol-store.js';
import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes } from "node:crypto";
import type { Pool } from "pg";
import type {WorkspaceCreationIntent} from "./workspace-provisioning.js";

export type BrowserApprovalIntent = Readonly<{ actionId: string; disposition: "APPROVED" | "DENIED"; idempotencyKey: string; tenantId: string; principalId: string; sessionKey: string; actionDigest:string; decisionDigest:string }>;
export type BrowserSqlReviewIntent=Readonly<{actionId:string;idempotencyKey:string;tenantId:string;principalId:string;sessionKey:string;actionDigest:string;decisionDigest:string}>;
export type BrowserRegistryIntent = Readonly<{operation:"enroll"|"revoke"|"grant-role"|"revoke-role"|"configure-runtime"|"change-channel-reviewer"|"create-membership-invitation"|"revoke-membership-invitation"|"propose-console-ownership"|"retire-organization";draft:string;digest:string;tenantId:string;principalId:string;sessionKey:string}>;
export type BrowserRetirementConfirmation=Readonly<{tenantId:string;organizationId:string;actorPrincipalId:string;draft:string;digest:string;witnessDigest:string;witness:Readonly<Record<string,unknown>>}>;
export type BrowserInvitationIntent=Readonly<{stage:"REVIEW"|"ACCEPT";tenantId:string;invitationId:string;principalId:string;recipientSubject:string;draft:string;digest:string;sessionKey:string}>;
export type BrowserOwnershipIntent=Readonly<{stage:"REVIEW"|"ACCEPT";tenantId:string;transferId:string;principalId:string;recipientSubject:string;draft:string;digest:string;sessionKey:string}>;
export type OidcTransaction = Readonly<{ binding: string; nonce: string; verifier: string; expiresAt: number; approval?: BrowserApprovalIntent; sqlReview?:BrowserSqlReviewIntent; registry?:BrowserRegistryIntent;invitation?:BrowserInvitationIntent;ownership?:BrowserOwnershipIntent;onboarding?:WorkspaceCreationIntent }>;
export type ConsoleSession = Readonly<{ issuer: string; subject: string; expiresAt: number;samlBinding?:SamlSessionBinding;onboarding?:WorkspaceCreationIntent;retirement?:BrowserRetirementConfirmation }>;
export type SamlLogoutEvidence=Readonly<{requestId:string;requestDigest:string;xmlBase64:string;issuedAt:number}>;
export interface BrowserSessionStore {
  putTransaction(state: string, transaction: OidcTransaction): Promise<void>;
  consumeTransaction(state: string): Promise<OidcTransaction | undefined>;
  putSession(key: string, session: ConsoleSession): Promise<void>;
  getSession(key: string): Promise<ConsoleSession | undefined>;
  removeSession(key: string): Promise<void>;
  revokeSamlIdentityWithEvidence?(providerDigest:string,issuer:string,subject:string,sessionIndices:readonly string[],evidence:SamlLogoutEvidence):Promise<Readonly<{revoked:number;replayed:boolean}>>;
}

/** Compatibility store for isolated runtimes. Production composition must select durable storage. */
export class MemoryBrowserSessionStore implements BrowserSessionStore {
  private readonly transactions = new Map<string, OidcTransaction>();
  private readonly sessions = new Map<string, ConsoleSession>();
  private prune() {
    const now = Date.now();
    for (const [key, value] of this.transactions) if (value.expiresAt <= now) this.transactions.delete(key);
    for (const [key, value] of this.sessions) if (value.expiresAt <= now) this.sessions.delete(key);
  }
  async putTransaction(state: string, transaction: OidcTransaction) {
    this.prune();
    if (this.transactions.size >= 2048 || this.transactions.has(state)) throw new Error("OIDC_LOGIN_CAPACITY");
    this.transactions.set(state, transaction);
  }
  async consumeTransaction(state: string) {
    const value = this.transactions.get(state);
    this.transactions.delete(state);
    return value && value.expiresAt > Date.now() ? value : undefined;
  }
  async putSession(key: string, session: ConsoleSession) {
    this.prune();
    if (this.sessions.size >= 10000 || this.sessions.has(key)) throw new Error("OIDC_SESSION_CAPACITY");
    this.sessions.set(key, session);
  }
  async getSession(key: string) { this.prune(); return this.sessions.get(key); }
  async removeSession(key: string) { this.sessions.delete(key); }
}

type Kind = "transaction" | "session";
type Stored = OidcTransaction | ConsoleSession;
const digest = (value: string) => createHash("sha256").update(value).digest("hex");

/** Opaque hashes index encrypted records. PostgreSQL consumes a login transaction
 * atomically across replicas. No IdP token or raw session cookie is persisted. */
export class PostgresBrowserSessionStore implements BrowserSessionStore {
  private readonly scope: string;
  private readonly encryptionKey: Buffer;
  constructor(private readonly pool: Pool, scope: string, encryptionKey: Uint8Array) {
    if (!scope || scope.length > 8192 || encryptionKey.length !== 32) throw new Error("SESSION_STORE_CONFIGURATION_INVALID");
    this.scope = digest(scope);
    this.encryptionKey = Buffer.from(encryptionKey);
  }
  async readySamlSessions(){try{await this.pool.query('SELECT scope_id FROM vrx_sessions.saml_session_index LIMIT 0');}catch{throw Error('SAML_SESSION_INDEX_UNAVAILABLE');}}
  samlProtocolStore(scope:string){return new PostgresSamlProtocolStore(this.pool,`veraxiv:saml-protocol:v1:${this.scope}:${scope}`,this.encryptionKey);}
  async ready() {
    const result = await this.pool.query<{ current_user: string; rolsuper: boolean; rolbypassrls: boolean }>(
      "SELECT current_user,rolsuper,rolbypassrls FROM pg_catalog.pg_roles WHERE rolname=current_user");
    const role = result.rows[0];
    if (!role || role.current_user !== "vrx_control_session_runtime" || role.rolsuper || role.rolbypassrls) throw new Error("SESSION_DATABASE_ROLE_INVALID");
    await this.pool.query("SELECT 1 FROM vrx_sessions.browser_state LIMIT 0");
  }
  private encrypt(kind: Kind, key: string, value: Stored) {
    const nonce = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", this.encryptionKey, nonce);
    cipher.setAAD(Buffer.from(`${this.scope}:${kind}:${key}`, "utf8"));
    const ciphertext = Buffer.concat([cipher.update(JSON.stringify(value), "utf8"), cipher.final()]);
    return Buffer.concat([nonce, cipher.getAuthTag(), ciphertext]);
  }
  private decrypt(kind: Kind, key: string, encrypted: Buffer, expiresAt: Date): Stored {
    if (encrypted.length < 30 || encrypted.length > 16384) throw new Error("SESSION_RECORD_INVALID");
    const decipher = createDecipheriv("aes-256-gcm", this.encryptionKey, encrypted.subarray(0,12));
    decipher.setAuthTag(encrypted.subarray(12,28));
    decipher.setAAD(Buffer.from(`${this.scope}:${kind}:${key}`, "utf8"));
    const value = JSON.parse(Buffer.concat([decipher.update(encrypted.subarray(28)), decipher.final()]).toString("utf8")) as Record<string, unknown>;
    if (!value || typeof value !== "object" || Array.isArray(value) || value.expiresAt !== expiresAt.getTime()) throw new Error("SESSION_RECORD_INVALID");
    const fields = kind === "transaction" ? ["binding", "nonce", "verifier"] : ["issuer", "subject"];
    const approval = value.approval;
    const sqlReview=value.sqlReview;
    const registry = value.registry;
    const ownership=value.ownership;
    const invitation=value.invitation;
    const onboarding=value.onboarding;
    const retirement=value.retirement;
    const samlBinding=value.samlBinding;
    if(samlBinding!==undefined){if(kind!=='session'||onboarding!==undefined||retirement!==undefined)throw Error('SESSION_RECORD_INVALID');try{validateSamlSessionBinding(samlBinding as SamlSessionBinding);}catch{throw Error('SESSION_RECORD_INVALID');}}
    if(retirement!==undefined){
      if(kind!=="session"||onboarding!==undefined||approval!==undefined||registry!==undefined||invitation!==undefined||ownership!==undefined||!retirement||typeof retirement!=="object"||Array.isArray(retirement))throw new Error("SESSION_RECORD_INVALID");
      const record=retirement as Record<string,unknown>;
      if(Object.keys(record).length!==7||["tenantId","organizationId","actorPrincipalId"].some(field=>typeof record[field]!=="string"||!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(record[field] as string))
        ||["digest","witnessDigest"].some(field=>typeof record[field]!=="string"||!/^sha256:[0-9a-f]{64}$/.test(record[field] as string))||typeof record.draft!=="string"||Buffer.byteLength(record.draft)>4096||!record.witness||typeof record.witness!=="object"||Array.isArray(record.witness)||Buffer.byteLength(JSON.stringify(record.witness))>8192)throw new Error("SESSION_RECORD_INVALID");
    }
    if(onboarding!==undefined){
      if(approval!==undefined||registry!==undefined||invitation!==undefined||ownership!==undefined||!onboarding||typeof onboarding!=="object"||Array.isArray(onboarding))throw new Error("SESSION_RECORD_INVALID");
      const intent=onboarding as Record<string,unknown>;
      if(Object.keys(intent).length!==6||["tenantId","principalId","organizationId"].some(field=>typeof intent[field]!=="string"||!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(intent[field] as string))
        ||["digest","catalogDigest"].some(field=>typeof intent[field]!=="string"||!/^sha256:[0-9a-f]{64}$/.test(intent[field] as string))||typeof intent.draft!=="string"||Buffer.byteLength(intent.draft)>4096)throw new Error("SESSION_RECORD_INVALID");
    }
    if(ownership!==undefined){
      if(kind!=="transaction"||registry!==undefined||approval!==undefined||invitation!==undefined||!ownership||typeof ownership!=="object"||Array.isArray(ownership))throw new Error("SESSION_RECORD_INVALID");
      const intent=ownership as Record<string,unknown>;
      if(Object.keys(intent).length!==8||!["REVIEW","ACCEPT"].includes(String(intent.stage))
        ||["tenantId","transferId","principalId"].some(field=>typeof intent[field]!=="string"||!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(intent[field] as string))
        ||typeof intent.recipientSubject!=="string"||!intent.recipientSubject||intent.recipientSubject.length>512
        ||typeof intent.draft!=="string"||Buffer.byteLength(intent.draft)>4096||typeof intent.digest!=="string"||!/^sha256:[0-9a-f]{64}$/.test(intent.digest)
        ||typeof intent.sessionKey!=="string"||(intent.stage==="REVIEW"?intent.sessionKey!=="":!/^[a-f0-9]{64}$/.test(intent.sessionKey)))throw new Error("SESSION_RECORD_INVALID");
    }
    if(invitation!==undefined){
      if(kind!=="transaction"||registry!==undefined||approval!==undefined||!invitation||typeof invitation!=="object"||Array.isArray(invitation))throw new Error("SESSION_RECORD_INVALID");
      const intent=invitation as Record<string,unknown>;
      if(Object.keys(intent).length!==8||!["REVIEW","ACCEPT"].includes(String(intent.stage))
        ||["tenantId","invitationId","principalId"].some(field=>typeof intent[field]!=="string"||!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(intent[field] as string))
        ||typeof intent.recipientSubject!=="string"||!intent.recipientSubject||intent.recipientSubject.length>512
        ||typeof intent.draft!=="string"||Buffer.byteLength(intent.draft)>4096||typeof intent.digest!=="string"||!/^sha256:[0-9a-f]{64}$/.test(intent.digest)
        ||typeof intent.sessionKey!=="string"||(intent.stage==="REVIEW"?intent.sessionKey!=="":!/^[a-f0-9]{64}$/.test(intent.sessionKey)))throw new Error("SESSION_RECORD_INVALID");
    }
    if (registry !== undefined) {
      if(kind!=="transaction" || approval!==undefined || !registry || typeof registry!=="object" || Array.isArray(registry)) throw new Error("SESSION_RECORD_INVALID");
      const intent=registry as Record<string,unknown>;
      if(Object.keys(intent).length!==6 || !["enroll","revoke","grant-role","revoke-role","configure-runtime","change-channel-reviewer","create-membership-invitation","revoke-membership-invitation","propose-console-ownership","retire-organization"].includes(String(intent.operation))
        || typeof intent.draft!=="string" || Buffer.byteLength(intent.draft)>8192
        || typeof intent.digest!=="string" || !/^sha256:[0-9a-f]{64}$/.test(intent.digest)
        || ["tenantId","principalId"].some(field=>typeof intent[field]!=="string" || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(intent[field] as string))
        || typeof intent.sessionKey!=="string" || !/^[a-f0-9]{64}$/.test(intent.sessionKey)) throw new Error("SESSION_RECORD_INVALID");
    }
    if(sqlReview!==undefined){
      if(kind!=="transaction" || approval!==undefined || registry!==undefined || invitation!==undefined || ownership!==undefined || onboarding!==undefined || !sqlReview || typeof sqlReview!=="object" || Array.isArray(sqlReview))throw Error("SESSION_RECORD_INVALID");
      const intent=sqlReview as Record<string,unknown>;
      if(Object.keys(intent).length!==7 || ["actionId","idempotencyKey","tenantId","principalId"].some(field=>typeof intent[field]!=="string" || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(intent[field] as string))
        || ["actionDigest","decisionDigest"].some(field=>typeof intent[field]!=="string" || !/^sha256:[0-9a-f]{64}$/.test(intent[field] as string))
        || typeof intent.sessionKey!=="string" || !/^[a-f0-9]{64}$/.test(intent.sessionKey))throw Error("SESSION_RECORD_INVALID");
    }
    if (approval !== undefined) {
      if (kind !== "transaction" || !approval || typeof approval !== "object" || Array.isArray(approval)) throw new Error("SESSION_RECORD_INVALID");
      const intent = approval as Record<string,unknown>;
      if (Object.keys(intent).length !== 8 || !["APPROVED","DENIED"].includes(String(intent.disposition))
        || ["actionId","idempotencyKey","tenantId","principalId"].some((field) => typeof intent[field] !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(intent[field] as string))
        || ["actionDigest","decisionDigest"].some((field)=>typeof intent[field]!=="string" || !/^sha256:[0-9a-f]{64}$/.test(intent[field] as string))
        || typeof intent.sessionKey !== "string" || !/^[a-f0-9]{64}$/.test(intent.sessionKey)) throw new Error("SESSION_RECORD_INVALID");
    }
    if (Object.keys(value).length !== fields.length+1+(approval === undefined ? 0 : 1)+(registry===undefined?0:1)+(invitation===undefined?0:1)+(ownership===undefined?0:1)+(onboarding===undefined?0:1)+(retirement===undefined?0:1)+(samlBinding===undefined?0:1)+(sqlReview===undefined?0:1) || fields.some((field) => typeof value[field] !== "string" || !(value[field] as string).length || (value[field] as string).length > 2048)) throw new Error("SESSION_RECORD_INVALID");
    return value as unknown as Stored;
  }
  private async put(kind: Kind, key: string, value: Stored) {
    const now = Date.now();
    const lifetime = kind === "transaction" ? 300000 : 3600000;
    if (!/^[a-f0-9]{64}$/.test(key) || !Number.isSafeInteger(value.expiresAt) || value.expiresAt <= now || value.expiresAt > now+lifetime) throw new Error("SESSION_RECORD_INVALID");
    const encrypted = this.encrypt(kind,key,value);
    if (encrypted.length > 16384) throw new Error("SESSION_RECORD_INVALID");
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))", [`browser-session:${this.scope}:${kind}`]);
      await client.query("DELETE FROM vrx_sessions.browser_state WHERE scope_id=$1 AND kind=$2 AND expires_at<=clock_timestamp()", [this.scope,kind]);
      const rows = await client.query<{ count: string }>("SELECT count(*)::text AS count FROM vrx_sessions.browser_state WHERE scope_id=$1 AND kind=$2",[this.scope,kind]);
      if (Number(rows.rows[0]?.count) >= (kind === "transaction" ? 2048 : 10000)) throw new Error(kind === "transaction" ? "OIDC_LOGIN_CAPACITY" : "OIDC_SESSION_CAPACITY");
      await client.query("INSERT INTO vrx_sessions.browser_state(scope_id,kind,key_hash,ciphertext,expires_at) VALUES($1,$2,$3,$4,$5)", [this.scope,kind,key,encrypted,new Date(value.expiresAt)]);
      if(kind==='session'&&(value as ConsoleSession).samlBinding){
        const session=value as ConsoleSession,binding=session.samlBinding!;validateSamlSessionBinding(binding);
        await client.query('INSERT INTO vrx_sessions.saml_session_index(scope_id,session_key,provider_digest,identity_hash,session_index_hash) VALUES($1,$2,$3,$4,$5)',[this.scope,key,binding.providerDigest,this.samlIdentityHash(binding.providerDigest,session.issuer,session.subject),binding.sessionIndex===null?null:this.samlIndexHash(binding.providerDigest,binding.sessionIndex)]);
      }
      await client.query("COMMIT");
    } catch (error) { await client.query("ROLLBACK"); throw error; }
    finally { client.release(); }
  }
  async putTransaction(state: string, transaction: OidcTransaction) { await this.put("transaction",digest(state),transaction); }
  async consumeTransaction(state: string): Promise<OidcTransaction | undefined> {
    const key = digest(state);
    const rows = await this.pool.query<{ ciphertext: Buffer; expires_at: Date; valid: boolean }>(
      "DELETE FROM vrx_sessions.browser_state WHERE scope_id=$1 AND kind='transaction' AND key_hash=$2 RETURNING ciphertext,expires_at,expires_at>clock_timestamp() AS valid", [this.scope,key]);
    const row = rows.rows[0];
    return row?.valid ? this.decrypt("transaction",key,row.ciphertext,row.expires_at) as OidcTransaction : undefined;
  }
  private samlIdentityHash(providerDigest:string,issuer:string,subject:string){return createHmac('sha256',this.encryptionKey).update(JSON.stringify(['veraxiv:saml-identity:v1',providerDigest,issuer,subject])).digest('hex');}
  private samlIndexHash(providerDigest:string,index:string){return createHmac('sha256',this.encryptionKey).update(JSON.stringify(['veraxiv:saml-index:v1',providerDigest,index])).digest('hex');}
  async revokeSamlIdentity(providerDigest:string,issuer:string,subject:string,sessionIndices:readonly string[]){
    if(!/^sha256:[a-f0-9]{64}$/.test(providerDigest)||typeof issuer!=='string'||issuer.length<1||issuer.length>2048||typeof subject!=='string'||subject.length<1||subject.length>512||!Array.isArray(sessionIndices)||sessionIndices.length>32||new Set(sessionIndices).size!==sessionIndices.length||sessionIndices.some(value=>typeof value!=='string'||value.length<1||value.length>256||/[\u0000-\u001f\u007f]/.test(value)))throw Error('SAML_SESSION_REVOCATION_INVALID');
    const client=await this.pool.connect();try{await client.query('BEGIN');
      const rows=await client.query<{session_key:string}>('SELECT session_key FROM vrx_sessions.saml_session_index WHERE scope_id=$1 AND provider_digest=$2 AND identity_hash=$3 AND ($4::text[] IS NULL OR session_index_hash=ANY($4)) ORDER BY session_key LIMIT 10001',[this.scope,providerDigest,this.samlIdentityHash(providerDigest,issuer,subject),sessionIndices.length?sessionIndices.map(index=>this.samlIndexHash(providerDigest,index)):null]);
      if(rows.rows.length>10000)throw Error('SAML_SESSION_REVOCATION_INVALID');
      const removed=await client.query("DELETE FROM vrx_sessions.browser_state WHERE scope_id=$1 AND kind='session' AND key_hash=ANY($2::text[])",[this.scope,rows.rows.map(row=>row.session_key)]);await client.query('COMMIT');return removed.rowCount??0;
    }catch{await client.query('ROLLBACK').catch(()=>{});throw Error('SAML_SESSION_REVOCATION_UNAVAILABLE');}finally{client.release();}
  }
  private samlLogoutNonceDigest(providerDigest:string,requestId:string){
    return createHash('sha256').update(JSON.stringify(['veraxiv:saml-logout-replay:v1',this.scope,providerDigest,requestId])).digest('hex');
  }
  /** Append replay indexes from authenticated legacy ciphertext before rotating its key.
   * Original signed evidence is immutable. Missing old keys refuse readiness/admission. */
  async readySamlLogoutEvidence(){
    const client=await this.pool.connect().catch(()=>{throw Error('SAML_LOGOUT_EVIDENCE_UNAVAILABLE');});
    try{
      await client.query('SELECT scope_id FROM vrx_sessions.saml_logout_replay LIMIT 0');
      for(let batch=0;batch<32;batch++){
        await client.query('BEGIN');
        const rows=await client.query<{provider_digest:string;request_id_hash:string;request_digest:string;ciphertext:Buffer}>(
          'SELECT e.provider_digest,e.request_id_hash,e.request_digest,e.ciphertext FROM vrx_sessions.saml_logout_evidence e LEFT JOIN vrx_sessions.saml_logout_replay r ON r.scope_id=e.scope_id AND r.provider_digest=e.provider_digest AND r.evidence_request_hash=e.request_id_hash WHERE e.scope_id=$1 AND r.evidence_request_hash IS NULL ORDER BY e.provider_digest,e.request_id_hash LIMIT 128',[this.scope]);
        if(!rows.rows.length){await client.query('COMMIT');return;}
        for(const row of rows.rows){
          const encrypted=row.ciphertext;
          if(encrypted.length<30||encrypted.length>65536)throw Error('LEGACY_SAML_LOGOUT_EVIDENCE_INVALID');
          const decipher=createDecipheriv('aes-256-gcm',this.encryptionKey,encrypted.subarray(0,12));
          decipher.setAAD(Buffer.from(`veraxiv:saml-logout-evidence:v1:${this.scope}:${row.provider_digest}:${row.request_id_hash}`));
          decipher.setAuthTag(encrypted.subarray(12,28));
          const plaintext=Buffer.concat([decipher.update(encrypted.subarray(28)),decipher.final()]);
          let evidence:SamlLogoutEvidence;
          try{evidence=JSON.parse(plaintext.toString('utf8')) as SamlLogoutEvidence;}finally{plaintext.fill(0);}
          if(!evidence||Object.keys(evidence).length!==4||typeof evidence.requestId!=='string'||!/^[A-Za-z0-9_-]{1,256}$/.test(evidence.requestId)||typeof evidence.xmlBase64!=='string'||evidence.xmlBase64.length>45000||!Number.isSafeInteger(evidence.issuedAt))throw Error('LEGACY_SAML_LOGOUT_EVIDENCE_INVALID');
          const xml=Buffer.from(evidence.xmlBase64,'base64');
          const hash=createHmac('sha256',this.encryptionKey).update(JSON.stringify(['veraxiv:saml-logout-id:v1',row.provider_digest,evidence.requestId])).digest('hex');
          if(xml.toString('base64')!==evidence.xmlBase64||xml.length>32768||evidence.requestDigest!==row.request_digest||evidence.requestDigest!=='sha256:'+createHash('sha256').update(xml).digest('hex')||hash!==row.request_id_hash)throw Error('LEGACY_SAML_LOGOUT_EVIDENCE_INVALID');
          const stable=this.samlLogoutNonceDigest(row.provider_digest,evidence.requestId);
          await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))',[`saml-idp-logout:${this.scope}:${row.provider_digest}:${stable}`]);
          await client.query('INSERT INTO vrx_sessions.saml_logout_replay(scope_id,provider_digest,nonce_digest,evidence_request_hash) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING',[this.scope,row.provider_digest,stable,row.request_id_hash]);
          const indexed=await client.query<{evidence_request_hash:string}>('SELECT evidence_request_hash FROM vrx_sessions.saml_logout_replay WHERE scope_id=$1 AND provider_digest=$2 AND nonce_digest=$3',[this.scope,row.provider_digest,stable]);
          if(indexed.rows[0]?.evidence_request_hash!==row.request_id_hash)throw Error('LEGACY_SAML_LOGOUT_REPLAY_CONFLICT');
        }
        await client.query('COMMIT');
      }
      const remaining=await client.query('SELECT 1 FROM vrx_sessions.saml_logout_evidence e WHERE e.scope_id=$1 AND NOT EXISTS(SELECT 1 FROM vrx_sessions.saml_logout_replay r WHERE r.scope_id=e.scope_id AND r.provider_digest=e.provider_digest AND r.evidence_request_hash=e.request_id_hash) LIMIT 1',[this.scope]);
      if(remaining.rows.length)throw Error('LEGACY_SAML_LOGOUT_BACKFILL_REQUIRED');
    }catch{await client.query('ROLLBACK').catch(()=>{});throw Error('SAML_LOGOUT_EVIDENCE_UNAVAILABLE');}finally{client.release();}
  }
  async revokeSamlIdentityWithEvidence(providerDigest:string,issuer:string,subject:string,sessionIndices:readonly string[],evidence:SamlLogoutEvidence){
    if(!/^sha256:[a-f0-9]{64}$/.test(providerDigest)||typeof issuer!=='string'||issuer.length<1||issuer.length>2048||typeof subject!=='string'||subject.length<1||subject.length>512||!Array.isArray(sessionIndices)||sessionIndices.length>32||new Set(sessionIndices).size!==sessionIndices.length||sessionIndices.some(value=>typeof value!=='string'||value.length<1||value.length>256||/[\u0000-\u001f\u007f]/.test(value))||!evidence||Object.keys(evidence).length!==4||typeof evidence.requestId!=='string'||!/^[A-Za-z0-9_-]{1,256}$/.test(evidence.requestId)||typeof evidence.xmlBase64!=='string'||evidence.xmlBase64.length>45000||!Number.isSafeInteger(evidence.issuedAt)||evidence.issuedAt>Date.now()||evidence.issuedAt<Date.now()-300000)throw Error('SAML_SESSION_REVOCATION_INVALID');
    const xml=Buffer.from(evidence.xmlBase64,'base64');if(xml.toString('base64')!==evidence.xmlBase64||xml.length>32768||evidence.requestDigest!=='sha256:'+createHash('sha256').update(xml).digest('hex'))throw Error('SAML_SESSION_REVOCATION_INVALID');
    const stableHash=this.samlLogoutNonceDigest(providerDigest,evidence.requestId);
    const requestHash=createHmac('sha256',this.encryptionKey).update(JSON.stringify(['veraxiv:saml-logout-id:v1',providerDigest,evidence.requestId])).digest('hex');
    const nonce=randomBytes(12),cipher=createCipheriv('aes-256-gcm',this.encryptionKey,nonce);cipher.setAAD(Buffer.from(`veraxiv:saml-logout-evidence:v1:${this.scope}:${providerDigest}:${requestHash}`));const encrypted=Buffer.concat([cipher.update(JSON.stringify(evidence),'utf8'),cipher.final()]),ciphertext=Buffer.concat([nonce,cipher.getAuthTag(),encrypted]);if(ciphertext.length>65536)throw Error('SAML_SESSION_REVOCATION_INVALID');
    const client=await this.pool.connect().catch(()=>{throw Error('SAML_SESSION_REVOCATION_UNAVAILABLE');});try{await client.query('BEGIN');await client.query('SELECT pg_advisory_xact_lock(hashtextextended($1,0))',[`saml-idp-logout:${this.scope}:${providerDigest}:${stableHash}`]);
      const prior=await client.query<{request_digest:string;revoked_count:number}>(
        'SELECT e.request_digest,e.revoked_count FROM vrx_sessions.saml_logout_replay r JOIN vrx_sessions.saml_logout_evidence e ON e.scope_id=r.scope_id AND e.provider_digest=r.provider_digest AND e.request_id_hash=r.evidence_request_hash WHERE r.scope_id=$1 AND r.provider_digest=$2 AND r.nonce_digest=$3',[this.scope,providerDigest,stableHash]);
      if(prior.rows[0]){if(prior.rows[0].request_digest!==evidence.requestDigest)throw Error('SAML_SESSION_REVOCATION_INVALID');await client.query('COMMIT');return Object.freeze({revoked:prior.rows[0].revoked_count,replayed:true});}
      const pending=await client.query('SELECT 1 FROM vrx_sessions.saml_logout_evidence e WHERE e.scope_id=$1 AND e.provider_digest=$2 AND NOT EXISTS(SELECT 1 FROM vrx_sessions.saml_logout_replay r WHERE r.scope_id=e.scope_id AND r.provider_digest=e.provider_digest AND r.evidence_request_hash=e.request_id_hash) LIMIT 1',[this.scope,providerDigest]);
      if(pending.rows.length)throw Error('LEGACY_SAML_LOGOUT_BACKFILL_REQUIRED');
      const rows=await client.query<{session_key:string}>('SELECT session_key FROM vrx_sessions.saml_session_index WHERE scope_id=$1 AND provider_digest=$2 AND identity_hash=$3 AND ($4::text[] IS NULL OR session_index_hash=ANY($4)) ORDER BY session_key LIMIT 10001',[this.scope,providerDigest,this.samlIdentityHash(providerDigest,issuer,subject),sessionIndices.length?sessionIndices.map(index=>this.samlIndexHash(providerDigest,index)):null]);if(rows.rows.length>10000)throw Error('SAML_SESSION_REVOCATION_INVALID');
      const removed=await client.query("DELETE FROM vrx_sessions.browser_state WHERE scope_id=$1 AND kind='session' AND key_hash=ANY($2::text[])",[this.scope,rows.rows.map(row=>row.session_key)]),revoked=removed.rowCount??0;
      await client.query('INSERT INTO vrx_sessions.saml_logout_evidence(scope_id,provider_digest,request_id_hash,request_digest,ciphertext,revoked_count) VALUES($1,$2,$3,$4,$5,$6)',[this.scope,providerDigest,requestHash,evidence.requestDigest,ciphertext,revoked]);
      await client.query('INSERT INTO vrx_sessions.saml_logout_replay(scope_id,provider_digest,nonce_digest,evidence_request_hash) VALUES($1,$2,$3,$4)',[this.scope,providerDigest,stableHash,requestHash]);await client.query('COMMIT');return Object.freeze({revoked,replayed:false});
    }catch{await client.query('ROLLBACK').catch(()=>{});throw Error('SAML_SESSION_REVOCATION_UNAVAILABLE');}finally{client.release();}
  }
  async putSession(key: string, session: ConsoleSession) { await this.put("session",key,session); }
  async getSession(key: string): Promise<ConsoleSession | undefined> {
    if (!/^[a-f0-9]{64}$/.test(key)) return undefined;
    const rows = await this.pool.query<{ ciphertext: Buffer; expires_at: Date }>(
      "SELECT ciphertext,expires_at FROM vrx_sessions.browser_state WHERE scope_id=$1 AND kind='session' AND key_hash=$2 AND expires_at>clock_timestamp()",[this.scope,key]);
    const row = rows.rows[0];
    return row ? this.decrypt("session",key,row.ciphertext,row.expires_at) as ConsoleSession : undefined;
  }
  async removeSession(key: string) { await this.pool.query("DELETE FROM vrx_sessions.browser_state WHERE scope_id=$1 AND kind='session' AND key_hash=$2",[this.scope,key]); }
}
