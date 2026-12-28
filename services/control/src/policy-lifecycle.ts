import { createHash, randomUUID } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { isAbsolute, join } from "node:path";
import { spawnSync } from "node:child_process";
import {GenericPolicyAuthoring} from './generic-policy-authoring.js';

export type Role = "policy_author" | "policy_reviewer" | "policy_publisher" | "policy_operator" | "console_reader" | "incident_responder" | "operational_ingestor" | "privacy_admin" | "identity_admin" | "access_admin" | "billing_admin";
/** Must be constructed by the host's verified authentication middleware, not from request JSON. */
export type TrustedControlContext = Readonly<{
  tenantId: string;
  principalId: string;
  roles: ReadonlySet<Role>;
}>;

export type PolicyFile = Readonly<{ path: string; source: string }>;
export type HistoricalCase = Readonly<{ id: string; input: unknown; previousOutcome: string;
  sourceKind?: "OPERATOR_REFERENCE" | "LEGACY_UNSPECIFIED"; inputDigest?: string; registeredBy?: string; registeredAt?: string }>;
export type TestEvidence = Readonly<{ digest: string; passed: boolean; findings: readonly string[] }>;
export type SimulationChange = Readonly<{ caseId: string; previousOutcome: string; nextOutcome: string }>;
export type SimulationEvidence = Readonly<{ digest: string; changes: readonly SimulationChange[]; caseCount: number; sourceKind?:"AGENT_AUTHORED"; draftDigest?:string }>;
export type AuthoredScenario = Readonly<{id:string;input:Readonly<Record<string,unknown>>;expected:string}>;
export type ConfigurationDraft = Readonly<{credentialId:string;idempotencyKey:string;requestDigest:string;targetRef:string;scenarios:readonly AuthoredScenario[]}>;
export type SignedEnvelope = Readonly<{ bytes: Uint8Array; digest: string; envelopeDigest?: string }>;
export type PolicyRequirements = Readonly<{ required_facts: readonly string[]; required_signals: readonly Readonly<{ id: string; digest: string }>[]; required_approvals: readonly string[] }>;
export function policyRequirements(input: unknown = {required_facts:[],required_signals:[],required_approvals:[]}): PolicyRequirements {
  if (!input || typeof input !== "object" || Array.isArray(input)) throw err("INVALID_POLICY_REQUIREMENTS");
  const value = input as Record<string,unknown>;
  if (Object.keys(value).sort().join(",") !== "required_approvals,required_facts,required_signals") throw err("INVALID_POLICY_REQUIREMENTS");
  const strings = (items: unknown): readonly string[] => {
    if (!Array.isArray(items) || items.length>1024 || items.some((item) => typeof item!=="string" || !safeId.test(item)) || new Set(items).size!==items.length) throw err("INVALID_POLICY_REQUIREMENTS");
    return Object.freeze([...items] as string[]);
  };
  if (!Array.isArray(value.required_signals) || value.required_signals.length>1024) throw err("INVALID_POLICY_REQUIREMENTS");
  const ids = new Set<string>();
  const signals = value.required_signals.map((item: unknown) => {
    if (!item || typeof item!=="object" || Array.isArray(item)) throw err("INVALID_POLICY_REQUIREMENTS");
    const reference = item as Record<string,unknown>;
    if (Object.keys(reference).sort().join(",")!=="digest,id" || typeof reference.id!=="string" || !safeId.test(reference.id)
      || ids.has(reference.id) || typeof reference.digest!=="string" || !/^sha256:[0-9a-f]{64}$/.test(reference.digest)) throw err("INVALID_POLICY_REQUIREMENTS");
    ids.add(reference.id);
    return Object.freeze({id:reference.id,digest:reference.digest});
  });
  return Object.freeze({required_facts:strings(value.required_facts),required_signals:Object.freeze(signals),required_approvals:strings(value.required_approvals)});
}

export interface PolicyCompiler {
  compileAndTest(files: readonly PolicyFile[]): Promise<TestEvidence>;
  evaluate(files: readonly PolicyFile[], input: unknown): Promise<string>;
}
/** Injected signer adapter; production must use a managed KMS/HSM key provider. */
export interface PolicySigner {
  sign(kind: "policy-bundle" | "policy-activation", payload: Readonly<Record<string, unknown>>): Promise<SignedEnvelope>;
  publicMetadata?(tenantId?: string): Promise<Readonly<{ tenant_id: string; issuer: string; bundle_key_id: string; activation_key_id: string; algorithm: "Ed25519" | "P256" }>>;
}
export type PolicyAuditMutation = Readonly<{
  actorPrincipalId: string;
  operation: "CREATE_DRAFT" | "TEST_POLICY" | "SIMULATE_POLICY" | "REVIEW_POLICY" | "PUBLISH_POLICY" | "SET_CANARY" | "SET_ACTIVE";
  previousStage: PolicyStage | null;
  occurredAt: string;
}>;

/** Local/sandbox adapter. Production key custody belongs to the S17 KMS/HSM integration. */
export class RustLocalPolicySigner implements PolicySigner {
  constructor(private readonly executable: string, private readonly configurationPath: string) {
    if (!isAbsolute(executable) || !isAbsolute(configurationPath)) throw err("SIGNER_CONFIGURATION_INVALID");
  }

  async publicMetadata() {
    const result = spawnSync(this.executable, [this.configurationPath, "--public-metadata"], {
      input: Buffer.alloc(0), encoding: "buffer", timeout: 5_000, maxBuffer: 16_384,
      env: { PATH: process.env.PATH ?? "/usr/bin:/bin", LANG: "C", LC_ALL: "C" },
    });
    if (result.error || result.status !== 0 || !result.stdout.length) throw err("SIGNER_UNAVAILABLE");
    let value: Record<string, unknown>;
    try { value = JSON.parse(result.stdout.toString("utf8")) as Record<string, unknown>; }
    catch { throw err("SIGNER_METADATA_INVALID"); }
    if (!value || value.algorithm !== "Ed25519" || ["tenant_id","issuer","bundle_key_id","activation_key_id"].some((key) => typeof value[key] !== "string" || !safeId.test(value[key] as string))) throw err("SIGNER_METADATA_INVALID");
    return Object.freeze({ tenant_id: value.tenant_id as string, issuer: value.issuer as string,
      bundle_key_id: value.bundle_key_id as string, activation_key_id: value.activation_key_id as string, algorithm: "Ed25519" as const });
  }

  async sign(kind: "policy-bundle" | "policy-activation", payload: Readonly<Record<string, unknown>>) {
    if (payload.kind !== kind) throw err("SIGNER_KIND_MISMATCH");
    const result = spawnSync(this.executable, [this.configurationPath], {
      input: Buffer.from(JSON.stringify(payload)),
      encoding: "buffer",
      timeout: 10_000,
      maxBuffer: 1_048_576,
      env: { PATH: process.env.PATH ?? "/usr/bin:/bin", LANG: "C", LC_ALL: "C" },
    });
    if (result.error || result.status !== 0 || !result.stdout.length) {
      let code = "UNKNOWN";
      try {
        const diagnostic = JSON.parse(Buffer.from(result.stderr ?? []).toString("utf8")) as { code?: unknown };
        if (typeof diagnostic.code === "string" && /^[A-Z_]+$/.test(diagnostic.code)) code = diagnostic.code;
      } catch { /* The failure path stays bounded and never emits raw signer output. */ }
      throw err(`SIGNING_REJECTED:${code}`);
    }
    const bytes = Uint8Array.from(result.stdout);
    return Object.freeze({ bytes, digest: digestBytes(bytes) });
  }
}
export interface PolicyStore {
  createConfigurationDraft?(record:PolicyRecord,audit:PolicyAuditMutation,configuration:ConfigurationDraft):Promise<PolicyRecord>;
  get(tenantId: string, id: string): Promise<PolicyRecord | undefined>;
  list(tenantId: string, limit?: number): Promise<readonly PolicyRecord[]>;
  active(tenantId: string): Promise<PolicyRecord | undefined>;
  put(record: PolicyRecord, audit: PolicyAuditMutation): Promise<void>;
  cases(tenantId: string): Promise<readonly HistoricalCase[]>;
  addCase(tenantId: string, sample: HistoricalCase, registeredBy?: string): Promise<void>;
  generation(tenantId: string): Promise<number>;
  publish(record: PolicyRecord, expectedGeneration: number, audit: PolicyAuditMutation): Promise<void>;
  envelope(tenantId: string, digest: string): Promise<SignedEnvelope | undefined>;
}

export type PolicyStage = "DRAFT" | "TESTED" | "SIMULATED" | "REVIEWED" | "PUBLISHED" | "CANARY" | "ACTIVE";
export type PolicyRecord = {
  readonly genericPolicy?: Readonly<Record<string,unknown>>;
  readonly requirements?: PolicyRequirements;
  readonly id: string;
  readonly tenantId: string;
  readonly ownerId: string;
  readonly version: number;
  readonly files: readonly PolicyFile[];
  readonly bundleId: string;
  readonly engineVersion: string;
  readonly stage: PolicyStage;
  readonly testEvidence?: TestEvidence;
  readonly simulation?: SimulationEvidence;
  readonly reviewerId?: string;
  readonly reviewDigest?: string;
  readonly bundle?: SignedEnvelope;
  readonly bundlePayload?: Readonly<Record<string, unknown>>;
  readonly activation?: SignedEnvelope;
  readonly activationGeneration?: number;
};

const err = (name: string): Error => new Error(name);
const digestBytes = (bytes: Uint8Array): string => `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
export function referenceCaseBytes(value: unknown): Buffer {
  const encode = (item: unknown, depth: number): string => {
    if (depth > 64) throw err("INVALID_REFERENCE_CASE");
    if (item === null || typeof item === "string" || typeof item === "boolean") return JSON.stringify(item);
    if (typeof item === "number" && Number.isFinite(item)) return JSON.stringify(item);
    if (Array.isArray(item)) return `[${item.map((entry) => encode(entry,depth+1)).join(",")}]`;
    if (item && typeof item === "object") return `{${Object.entries(item).sort(([a],[b]) => a < b ? -1 : a > b ? 1 : 0).map(([key,entry]) => `${JSON.stringify(key)}:${encode(entry,depth+1)}`).join(",")}}`;
    throw err("INVALID_REFERENCE_CASE");
  };
  const bytes = Buffer.from(encode(value,0),"utf8");
  if (bytes.length > 98_304) throw err("INVALID_REFERENCE_CASE");
  return bytes;
}
const digestObject = (value: unknown): string => digestBytes(Buffer.from(JSON.stringify(value)));
function canonicalJson(value: unknown): string {
  if (value === null || typeof value === "boolean" || typeof value === "string") return JSON.stringify(value);
  if (typeof value === "number" && Number.isSafeInteger(value)) return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (value && typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>).sort(([left], [right]) => left < right ? -1 : left > right ? 1 : 0);
    return `{${entries.map(([key, item]) => `${JSON.stringify(key)}:${canonicalJson(item)}`).join(",")}}`;
  }
  throw err("POLICY_DIGEST_INPUT_INVALID");
}
const policyBundleDigest = (payload: Readonly<Record<string, unknown>>) =>
  digestBytes(Buffer.concat([Buffer.from(payload.schema_version==='2.0'?"veraxiv:policy-bundle:v2\0":"veraxiv:policy-bundle:v1\0"), Buffer.from(canonicalJson(payload), "utf8")]));
function policyPayloadFromEnvelope(bytes: Uint8Array): Readonly<Record<string, unknown>> | undefined {
  try {
    const envelope = JSON.parse(Buffer.from(bytes).toString("utf8")) as Record<string, unknown>;
    const payload = envelope?.payload;
    if (!payload || typeof payload !== "object" || Array.isArray(payload) || (payload as Record<string, unknown>).kind !== "policy-bundle") return undefined;
    return payload as Readonly<Record<string, unknown>>;
  } catch { return undefined; }
}
const safeId = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

export class InMemoryPolicyStore implements PolicyStore {
  #records = new Map<string, PolicyRecord>();
  #samples = new Map<string, HistoricalCase[]>();
  #generations = new Map<string, number>();
  #envelopes = new Map<string, SignedEnvelope>();
  #audits: Array<PolicyAuditMutation & Readonly<{ tenantId: string; objectId: string; objectVersion: number; nextStage: PolicyStage }>> = [];

  async get(tenantId: string, id: string) { const value = this.#records.get(id); return value?.tenantId === tenantId ? value : undefined; }
  async list(tenantId: string, limit?: number) { const records = [...this.#records.values()].filter((record) => record.tenantId === tenantId); return Object.freeze(limit === undefined ? records : records.slice(0, Math.max(1, Math.min(100, limit)))); }
  async active(tenantId: string) {
    return [...this.#records.values()].filter((record) => record.tenantId === tenantId && record.stage === "ACTIVE")
      .sort((left, right) => (right.activationGeneration ?? 0) - (left.activationGeneration ?? 0))[0];
  }
  async put(record: PolicyRecord, audit: PolicyAuditMutation) {
    if ((this.#records.get(record.id)?.stage ?? null) !== audit.previousStage) throw err("POLICY_AUDIT_STAGE_MISMATCH");
    this.#validateAudit(record, audit);
    this.#put(record);
    this.#appendAudit(record, audit);
  }
  #validateAudit(record: PolicyRecord, audit: PolicyAuditMutation) {
    if (!safeId.test(audit.actorPrincipalId)) throw err("INVALID_AUDIT_ACTOR");
    if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(audit.occurredAt)) throw err("INVALID_AUDIT_TIME");
    const validTransition = audit.operation === "CREATE_DRAFT" ? audit.previousStage === null && record.stage === "DRAFT"
      : audit.operation === "TEST_POLICY" ? ["DRAFT", "TESTED"].includes(audit.previousStage ?? "") && record.stage === "TESTED"
      : audit.operation === "SIMULATE_POLICY" ? ["TESTED", "SIMULATED"].includes(audit.previousStage ?? "") && record.stage === "SIMULATED"
      : audit.operation === "REVIEW_POLICY" ? audit.previousStage === "SIMULATED" && record.stage === "REVIEWED"
      : audit.operation === "PUBLISH_POLICY" ? audit.previousStage === "REVIEWED" && record.stage === "PUBLISHED"
      : audit.operation === "SET_CANARY" ? audit.previousStage === "PUBLISHED" && record.stage === "CANARY"
      : audit.operation === "SET_ACTIVE" && audit.previousStage === "CANARY" && record.stage === "ACTIVE";
    if (!validTransition) throw err("POLICY_AUDIT_STAGE_MISMATCH");
  }
  #appendAudit(record: PolicyRecord, audit: PolicyAuditMutation) {
    this.#audits.push(Object.freeze({ ...audit, tenantId: record.tenantId, objectId: record.id, objectVersion: record.version, nextStage: record.stage }));
  }
  #put(record: PolicyRecord) {
    const prior = this.#records.get(record.id);
    if(prior&&JSON.stringify(prior.genericPolicy)!==JSON.stringify(record.genericPolicy))throw err('GENERIC_POLICY_IMMUTABLE');
    if (prior && JSON.stringify(policyRequirements(prior.requirements)) !== JSON.stringify(policyRequirements(record.requirements))) throw err("POLICY_REQUIREMENTS_IMMUTABLE");
    if (prior?.bundle) {
      const immutable = ["tenantId", "ownerId", "version", "files", "bundleId", "engineVersion", "testEvidence", "simulation", "reviewerId", "reviewDigest", "bundlePayload", "activationGeneration"] as const;
      if (immutable.some((key) => JSON.stringify(prior[key]) !== JSON.stringify(record[key]))
        || prior.bundle.digest !== record.bundle?.digest || !equalBytes(prior.bundle.bytes, record.bundle.bytes)
        || prior.activation?.digest !== record.activation?.digest || !equalBytes(prior.activation?.bytes, record.activation?.bytes)) throw err("PUBLISHED_BUNDLE_IMMUTABLE");
      if (!((prior.stage === "PUBLISHED" && record.stage === "CANARY") || (prior.stage === "CANARY" && record.stage === "ACTIVE"))) throw err("INVALID_POLICY_STATE_MUTATION");
    }
    const frozen: PolicyRecord = Object.freeze({
      ...record,
      files: Object.freeze(record.files.map((f) => Object.freeze({ ...f }))),
      requirements: policyRequirements(record.requirements),
      ...(record.bundle ? { bundle: cloneEnvelope(record.bundle) } : {}),
      ...(record.activation ? { activation: cloneEnvelope(record.activation) } : {}),
    });
    this.#records.set(record.id, frozen);
    if (frozen.bundle) this.#envelopes.set(`${record.tenantId}\0${frozen.bundle.digest}`, cloneEnvelope(frozen.bundle));
  }
  async cases(tenantId: string) { return Object.freeze([...(this.#samples.get(tenantId) ?? [])]); }
  async addCase(tenantId: string, sample: HistoricalCase, registeredBy?: string) {
    const records = this.#samples.get(tenantId) ?? [];
    const previous = records.find((item) => item.id === sample.id);
    if (previous) {
      if (!registeredBy) throw err("HISTORICAL_CASE_IMMUTABLE");
      if (!referenceCaseBytes(previous.input).equals(referenceCaseBytes(sample.input)) || previous.previousOutcome !== sample.previousOutcome
        || previous.sourceKind !== "OPERATOR_REFERENCE") throw err("REFERENCE_CASE_CONFLICT");
      return;
    }
    records.push(Object.freeze({ ...sample, ...(registeredBy ? { sourceKind: "OPERATOR_REFERENCE" as const,
      inputDigest: digestBytes(referenceCaseBytes(sample.input)), registeredBy, registeredAt: new Date().toISOString() } : {}) }));
    this.#samples.set(tenantId, records);
  }
  async generation(tenantId: string) { return this.#generations.get(tenantId) ?? 0; }
  async publish(record: PolicyRecord, expectedGeneration: number, audit: PolicyAuditMutation) {
    const current = this.#generations.get(record.tenantId) ?? 0;
    if (expectedGeneration !== current || record.activationGeneration !== current + 1) throw err("ACTIVATION_GENERATION_CONFLICT");
    if ((this.#records.get(record.id)?.stage ?? null) !== audit.previousStage) throw err("POLICY_AUDIT_STAGE_MISMATCH");
    this.#validateAudit(record, audit);
    this.#put(record);
    this.#generations.set(record.tenantId, current + 1);
    this.#appendAudit(record, audit);
  }
  async envelope(tenantId: string, digest: string) { const value = this.#envelopes.get(`${tenantId}\0${digest}`); return value && cloneEnvelope(value); }
  auditEvents(tenantId: string) { return Object.freeze(this.#audits.filter((event) => event.tenantId === tenantId)); }
}

function equalBytes(left: Uint8Array | undefined, right: Uint8Array | undefined) {
  return left === undefined ? right === undefined : right !== undefined && Buffer.from(left).equals(Buffer.from(right));
}
function cloneEnvelope(value: SignedEnvelope): SignedEnvelope {
  return Object.freeze({ bytes: Uint8Array.from(value.bytes), digest: value.digest, ...(value.envelopeDigest ? { envelopeDigest: value.envelopeDigest } : {}) });
}

function requireRole(actor: TrustedControlContext, role: Role) {
  if (!actor || !safeId.test(actor.tenantId) || !safeId.test(actor.principalId) || !actor.roles.has(role)) throw err("FORBIDDEN");
}
async function requireRecord(store: PolicyStore, id: string, actor: TrustedControlContext): Promise<PolicyRecord> {
  const record = await store.get(actor.tenantId, id);
  if (!record || record.tenantId !== actor.tenantId) throw err("NOT_FOUND");
  return record;
}
function transition(record: PolicyRecord, stage: PolicyStage, patch: Partial<PolicyRecord> = {}): PolicyRecord {
  return Object.freeze({ ...record, ...patch, stage });
}
function freezeFiles(files: readonly PolicyFile[]): readonly PolicyFile[] {
  if (!Array.isArray(files) || !files.length || files.length > 1024) throw err("INVALID_POLICY_FILES");
  const seen = new Set<string>();
  return Object.freeze(files.map((file) => {
    if (!file || typeof file.path !== "string" || !/^[A-Za-z0-9._/-]{1,1024}\.rego$/.test(file.path)
      || file.path.startsWith("/") || file.path.split("/").includes("..") || typeof file.source !== "string"
      || Buffer.byteLength(file.source, "utf8") > 1_048_576 || seen.has(file.path)) throw err("INVALID_POLICY_FILES");
    seen.add(file.path);
    return Object.freeze({ path: file.path, source: file.source });
  }));
}

export class PolicyLifecycle {
  constructor(private readonly store: PolicyStore, private readonly compiler: PolicyCompiler, private readonly signer?: PolicySigner,
    private readonly genericAuthoring?:GenericPolicyAuthoring) {}

  async createGenericDraft(actor:TrustedControlContext,policy:unknown,bundleId:string,cases:unknown,configuration?:ConfigurationDraft){
    requireRole(actor,'policy_author');if(!this.genericAuthoring||!safeId.test(bundleId))throw err('GENERIC_POLICY_UNAVAILABLE');
    const compiled=this.genericAuthoring.compile(policy),scenarios=this.genericAuthoring.scenarios(compiled.policy,cases);
    const previous=(await this.store.list(actor.tenantId)).filter(r=>r.bundleId===bundleId);
    const record:PolicyRecord=Object.freeze({id:randomUUID(),tenantId:actor.tenantId,ownerId:actor.principalId,
      version:previous.reduce((n,r)=>Math.max(n,r.version),0)+1,files:freezeFiles(compiled.files),bundleId,engineVersion:'1.12.2',stage:'DRAFT',
      requirements:policyRequirements(compiled.requirements),genericPolicy:Object.freeze(structuredClone(compiled.policy))});
    if(configuration){if(!this.store.createConfigurationDraft)throw err('CONFIGURATION_DRAFT_UNAVAILABLE');
      return this.store.createConfigurationDraft(record,this.audit(actor,'CREATE_DRAFT',null),{...configuration,scenarios});}
    await this.store.put(record,this.audit(actor,'CREATE_DRAFT',null));return record;
  }

  async list(actor: TrustedControlContext) {
    requireRole(actor, "console_reader");
    return this.store.list(actor.tenantId, 100);
  }
  async source(actor: TrustedControlContext, id: string) {
    if (!["policy_author", "policy_reviewer", "policy_publisher"].some((role) => actor.roles.has(role as Role))) throw err("FORBIDDEN");
    const record = await requireRecord(this.store, id, actor);
    return Object.freeze({ id: record.id, version: record.version, owner_principal_id: record.ownerId,
      reviewer_principal_id: record.reviewerId ?? null, files: record.files, requirements: policyRequirements(record.requirements),
      ...(record.genericPolicy?{schema_version:'2.0',policy:record.genericPolicy}:{}) });
  }

  private audit(actor: TrustedControlContext, operation: PolicyAuditMutation["operation"], previousStage: PolicyStage | null): PolicyAuditMutation {
    return Object.freeze({ actorPrincipalId: actor.principalId, operation, previousStage, occurredAt: new Date().toISOString() });
  }

  async createDraft(actor: TrustedControlContext, files: readonly PolicyFile[], bundleId: string, engineVersion: string, requirements?: unknown) {
    requireRole(actor, "policy_author");
    if (!safeId.test(bundleId) || !safeId.test(engineVersion)) throw err("INVALID_BUNDLE_METADATA");
    const existing = (await this.store.list(actor.tenantId)).filter((record) => record.bundleId === bundleId);
    const id = randomUUID();
    const record: PolicyRecord = Object.freeze({
      id, tenantId: actor.tenantId, ownerId: actor.principalId, version: existing.reduce((n, r) => Math.max(n, r.version), 0) + 1,
      files: freezeFiles(files), bundleId, engineVersion, stage: "DRAFT", requirements: policyRequirements(requirements),
    });
    await this.store.put(record, this.audit(actor, "CREATE_DRAFT", null));
    return record;
  }

  /** Author-only intake; the store commits the immutable request and draft atomically. */
  async createConfigurationDraft(actor:TrustedControlContext,files:readonly PolicyFile[],bundleId:string,requirements:unknown,configuration:ConfigurationDraft){
    requireRole(actor,"policy_author");
    if(!safeId.test(bundleId)||!this.store.createConfigurationDraft)throw err("CONFIGURATION_DRAFT_UNAVAILABLE");
    const record:PolicyRecord=Object.freeze({id:randomUUID(),tenantId:actor.tenantId,ownerId:actor.principalId,
      version:1,files:freezeFiles(files),bundleId,engineVersion:"1.12.2",stage:"DRAFT",requirements:policyRequirements(requirements)});
    return this.store.createConfigurationDraft(record,this.audit(actor,"CREATE_DRAFT",null),configuration);
  }

  /** Scenarios come from immutable authenticated configuration storage, never an HTTP result claim. */
  async exerciseConfiguration(actor:TrustedControlContext,id:string,cases:readonly AuthoredScenario[],draftDigest:string,assertCurrent?:()=>Promise<void>){
    requireRole(actor,"policy_author");
    const record=await requireRecord(this.store,id,actor);
    if(record.ownerId!==actor.principalId)throw err("FORBIDDEN");
    if(record.stage==="SIMULATED"&&record.simulation?.draftDigest===draftDigest)return record;
    if(!["DRAFT","TESTED"].includes(record.stage))throw err("INVALID_TRANSITION");
    const changes:SimulationChange[]=[];
    for(const sample of cases){const next=await this.compiler.evaluate(record.files,sample.input);
      if(next!==sample.expected)throw err("CONFIGURATION_SCENARIO_FAILED");
      changes.push(Object.freeze({caseId:sample.id,previousOutcome:sample.expected,nextOutcome:next}));}
    await assertCurrent?.();const tested=await this.test(actor,id);
    const simulation:SimulationEvidence=Object.freeze({digest:digestObject({draftDigest,caseCount:cases.length,changes}),
      caseCount:cases.length,changes:Object.freeze(changes),sourceKind:"AGENT_AUTHORED",draftDigest});
    const next=transition(tested,"SIMULATED",{simulation});
    await assertCurrent?.();await this.store.put(next,this.audit(actor,"SIMULATE_POLICY","TESTED"));return next;
  }
  async configurationRecord(actor:TrustedControlContext,id:string){
    requireRole(actor,'policy_author');const record=await requireRecord(this.store,id,actor);
    if(record.ownerId!==actor.principalId)throw err('FORBIDDEN');return record;
  }

  async referenceCases(actor: TrustedControlContext) {
    requireRole(actor, "console_reader");
    return this.store.cases(actor.tenantId);
  }
  async signingMetadata(actor: TrustedControlContext) {
    requireRole(actor, "policy_publisher");
    if (!this.signer?.publicMetadata) throw err("SIGNER_UNAVAILABLE");
    const metadata = await this.signer.publicMetadata(actor.tenantId);
    if (metadata.tenant_id !== actor.tenantId) throw err("SIGNER_SCOPE_MISMATCH");
    return metadata;
  }

  async registerReferenceCase(actor: TrustedControlContext, input: Readonly<Record<string, unknown>>) {
    requireRole(actor, "policy_author");
    if (Object.keys(input).sort().join(",") !== "case_id,input,previous_outcome"
      || typeof input.case_id !== "string" || !safeId.test(input.case_id)
      || !input.input || typeof input.input !== "object" || Array.isArray(input.input)
      || typeof input.previous_outcome !== "string"
      || !/^(ALLOW|DENY|REQUIRE_APPROVAL|REQUIRE_VERIFICATION|DEFER|ERROR_FAIL_CLOSED)$/.test(input.previous_outcome)) throw err("INVALID_REFERENCE_CASE");
    const bytes = referenceCaseBytes(input.input);
    await this.store.addCase(actor.tenantId, { id: input.case_id, input: input.input, previousOutcome: input.previous_outcome }, actor.principalId);
    return Object.freeze({ case_id: input.case_id, input_digest: digestBytes(bytes), source_kind: "OPERATOR_REFERENCE" });
  }

  async test(actor: TrustedControlContext, id: string) {
    requireRole(actor, "policy_author");
    const record = await requireRecord(this.store, id, actor);
    if (record.stage !== "DRAFT" && record.stage !== "TESTED") throw err("INVALID_TRANSITION");
    const evidence = await this.compiler.compileAndTest(record.files);
    if (!evidence.passed || !/^sha256:[0-9a-f]{64}$/.test(evidence.digest)) throw err("POLICY_TEST_FAILED");
    const next = transition(record, "TESTED", { testEvidence: Object.freeze({ ...evidence, findings: Object.freeze([...evidence.findings]) }) });
    await this.store.put(next, this.audit(actor, "TEST_POLICY", record.stage));
    return next;
  }

  async simulate(actor: TrustedControlContext, id: string) {
    requireRole(actor, "policy_author");
    const record = await requireRecord(this.store, id, actor);
    if (record.stage !== "TESTED" && record.stage !== "SIMULATED") throw err("INVALID_TRANSITION");
    const cases = await this.store.cases(actor.tenantId);
    if (!cases.length) throw err("HISTORICAL_CASES_REQUIRED");
    const changes: SimulationChange[] = [];
    for (const sample of cases) {
      const nextOutcome = await this.compiler.evaluate(record.files, sample.input);
      if (!/^(ALLOW|DENY|REQUIRE_APPROVAL|REQUIRE_VERIFICATION|DEFER|ERROR_FAIL_CLOSED)$/.test(nextOutcome)) throw err("INVALID_POLICY_OUTCOME");
      if (nextOutcome !== sample.previousOutcome) changes.push(Object.freeze({ caseId: sample.id, previousOutcome: sample.previousOutcome, nextOutcome }));
    }
    const body = { policyId: record.id, version: record.version, caseCount: cases.length, changes };
    const simulation: SimulationEvidence = Object.freeze({ digest: digestObject(body), changes: Object.freeze(changes), caseCount: cases.length });
    const next = transition(record, "SIMULATED", { simulation });
    await this.store.put(next, this.audit(actor, "SIMULATE_POLICY", record.stage));
    return next;
  }

  async review(actor: TrustedControlContext, id: string, disposition: "APPROVE" | "REJECT") {
    requireRole(actor, "policy_reviewer");
    const record = await requireRecord(this.store, id, actor);
    if (record.stage !== "SIMULATED" || actor.principalId === record.ownerId) throw err("INDEPENDENT_REVIEW_REQUIRED");
    if (disposition !== "APPROVE") throw err("POLICY_REJECTED");
    const reviewDigest = digestObject({ policyId: record.id, version: record.version, test: record.testEvidence?.digest, simulation: record.simulation?.digest, requirements: policyRequirements(record.requirements), ...(record.genericPolicy?{genericPolicy:record.genericPolicy}:{}), reviewer: actor.principalId });
    const next = transition(record, "REVIEWED", { reviewerId: actor.principalId, reviewDigest });
    await this.store.put(next, this.audit(actor, "REVIEW_POLICY", record.stage));
    return next;
  }

  async publish(actor: TrustedControlContext, id: string, metadata: Readonly<{ issuer: string; bundleKeyId: string; activationKeyId: string; algorithm: "Ed25519" | "P256"; now: string; budgets: Readonly<Record<string, number>> }>) {
    requireRole(actor, "policy_publisher");
    const record = await requireRecord(this.store, id, actor);
    if (record.stage !== "REVIEWED" || actor.principalId === record.reviewerId || actor.principalId === record.ownerId) throw err("INDEPENDENT_PUBLISHER_REQUIRED");
    if (!this.signer) throw err("SIGNER_UNAVAILABLE");
    if (!/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(metadata.now) || !safeId.test(metadata.issuer)
      || !safeId.test(metadata.bundleKeyId) || !safeId.test(metadata.activationKeyId) || metadata.bundleKeyId === metadata.activationKeyId) throw err("INVALID_SIGNING_METADATA");
    const budgetNames = ["allowed_clock_skew_ms", "approval_ttl_ms", "convergence_deadline_ms", "decision_ttl_ms", "evidence_ttl_ms", "max_attempts", "provider_deadline_ms", "signal_ttl_ms"];
    if (Object.keys(metadata.budgets).length !== budgetNames.length || budgetNames.some((name) => !Number.isSafeInteger(metadata.budgets[name]) || metadata.budgets[name]! < (name === "allowed_clock_skew_ms" ? 0 : 1))) throw err("INVALID_POLICY_BUDGETS");
    const previousGeneration = await this.store.generation(actor.tenantId);
    const generation = previousGeneration + 1;
    if(record.genericPolicy){
      if(!this.genericAuthoring)throw err('GENERIC_POLICY_UNAVAILABLE');
      const compiled=this.genericAuthoring.compile(record.genericPolicy);
      if(!referenceCaseBytes(compiled.files).equals(referenceCaseBytes(record.files))||!referenceCaseBytes(compiled.requirements).equals(referenceCaseBytes(record.requirements)))throw err('GENERIC_POLICY_CHANGED');
    }
    const files = record.files.map((file) => ({ path: file.path, content_digest: digestBytes(Buffer.from(file.source, "utf8")) }));
    const payload = Object.freeze({
      schema_version: record.genericPolicy?"2.0":"1.0", tenant_id: record.tenantId, kind: "policy-bundle", issuer: metadata.issuer,
      algorithm: metadata.algorithm, key_id: metadata.bundleKeyId, issued_at: metadata.now,
      bundle_id: record.bundleId, bundle_version: record.version, engine: "OPA", engine_version: record.engineVersion,
      language_version: "v1", schema_versions: [record.genericPolicy?"2.0":"1.0"], rules: files, ...policyRequirements(record.requirements), budgets: metadata.budgets,
      ...(record.genericPolicy?{policy:record.genericPolicy}:{}),
    });
    const signedBundle = await this.signer.sign("policy-bundle", payload);
    if (digestBytes(signedBundle.bytes) !== signedBundle.digest) throw err("SIGNER_DIGEST_MISMATCH");
    const bundle = Object.freeze({ bytes: Uint8Array.from(signedBundle.bytes), digest: policyBundleDigest(payload), envelopeDigest: signedBundle.digest });
    const activationPayload = Object.freeze({
      schema_version: "1.0", tenant_id: record.tenantId, kind: "policy-activation", issuer: metadata.issuer,
      algorithm: metadata.algorithm, key_id: metadata.activationKeyId, issued_at: metadata.now,
      activation_id: `act-${randomUUID()}`, bundle_digest: bundle.digest, generation, actor_principal_id: actor.principalId,
      review_evidence: [{ id: `review-${record.id}`, digest: record.reviewDigest! }],
    });
    const activation = await this.signer.sign("policy-activation", activationPayload);
    if (digestBytes(activation.bytes) !== activation.digest) throw err("SIGNER_DIGEST_MISMATCH");
    const next = transition(record, "PUBLISHED", { bundle, bundlePayload: payload, activation, activationGeneration: generation });
    await this.store.publish(next, previousGeneration, this.audit(actor, "PUBLISH_POLICY", record.stage));
    return next;
  }

  async activate(actor: TrustedControlContext, id: string, cohort: "CANARY" | "ACTIVE") {
    requireRole(actor, "policy_operator");
    const record = await requireRecord(this.store, id, actor);
    if (record.stage === "PUBLISHED" && cohort === "CANARY") {
      const next = transition(record, "CANARY"); await this.store.put(next, this.audit(actor, "SET_CANARY", record.stage)); return next;
    }
    if (record.stage === "CANARY" && cohort === "ACTIVE") {
      const next = transition(record, "ACTIVE"); await this.store.put(next, this.audit(actor, "SET_ACTIVE", record.stage)); return next;
    }
    throw err("INVALID_TRANSITION");
  }

  async distribute(actor: TrustedControlContext, id: string, expectedDigest: string, expectedGeneration: number) {
    requireRole(actor, "policy_operator");
    const record = await requireRecord(this.store, id, actor);
    if (record.stage !== "CANARY" && record.stage !== "ACTIVE") throw err("POLICY_NOT_DISTRIBUTABLE");
    if (record.bundle?.digest !== expectedDigest || record.activationGeneration !== expectedGeneration) throw err("PIN_MISMATCH");
    const stored = await this.store.envelope(actor.tenantId, expectedDigest);
    const storedPayload = stored && policyPayloadFromEnvelope(stored.bytes);
    if (!stored || !record.bundlePayload || !stored.envelopeDigest || digestBytes(stored.bytes) !== stored.envelopeDigest
      || !storedPayload || policyBundleDigest(storedPayload) !== stored.digest || policyBundleDigest(record.bundlePayload) !== stored.digest
      || record.bundle?.digest !== stored.digest || record.bundle.envelopeDigest !== stored.envelopeDigest) throw err("DISTRIBUTION_CORRUPT");
    return Object.freeze({ bundle: stored.bytes.slice(), digest: stored.digest, activation: record.activation!.bytes.slice(), generation: record.activationGeneration });
  }

  /** Workload pull returns only the tenant's currently ACTIVE immutable bundle; callers cannot select an id, cohort, or generation. */
  async distributeActiveForWorkload(tenantId: string,includeRuleArtifacts=false) {
    const record = await this.store.active(tenantId);
    if (!record || !record.activation || !record.bundle || !record.bundlePayload || !record.activationGeneration) throw err("POLICY_NOT_ACTIVE");
    const stored = await this.store.envelope(tenantId, record.bundle.digest);
    const storedPayload = stored && policyPayloadFromEnvelope(stored.bytes);
    if (!stored || !stored.envelopeDigest || digestBytes(stored.bytes) !== stored.envelopeDigest
      || !storedPayload || policyBundleDigest(storedPayload) !== stored.digest
      || policyBundleDigest(record.bundlePayload) !== stored.digest || record.bundle.digest !== stored.digest
      || record.bundle.envelopeDigest !== stored.envelopeDigest) throw err("DISTRIBUTION_CORRUPT");
    let ruleArtifacts:readonly Readonly<{path:string;source_base64url:string;content_digest:string}>[]|undefined;
    if(includeRuleArtifacts){
      const rules=storedPayload.rules;
      if(!Array.isArray(rules)||rules.length!==record.files.length||rules.length<1||rules.length>1024)throw err("DISTRIBUTION_CORRUPT");
      const expected=new Map<string,string>();
      for(const rule of rules){if(!rule||typeof rule!=="object"||Array.isArray(rule)||Object.keys(rule).length!==2||typeof rule.path!=="string"||typeof rule.content_digest!=="string"||expected.has(rule.path))throw err("DISTRIBUTION_CORRUPT");expected.set(rule.path,rule.content_digest);}
      let total=0;
      ruleArtifacts=Object.freeze(record.files.map(file=>{const bytes=Buffer.from(file.source,"utf8"),digest=digestBytes(bytes);total+=bytes.length;
        if(bytes.length>1_048_576||total>2_097_152||expected.get(file.path)!==digest)throw err("DISTRIBUTION_CORRUPT");expected.delete(file.path);
        return Object.freeze({path:file.path,source_base64url:bytes.toString("base64url"),content_digest:digest});}));
      if(expected.size!==0)throw err("DISTRIBUTION_CORRUPT");
    }
    return Object.freeze({ bundle: stored.bytes.slice(), digest: stored.digest, activation: record.activation.bytes.slice(), generation: record.activationGeneration,...(ruleArtifacts?{ruleArtifacts}:{}) });
  }

}

/** Uses the locally pinned OPA binary for actual Rego compilation and historical evaluation. */
export class OpaCompiler implements PolicyCompiler {
  constructor(private readonly executable: string, private readonly expectedVersion: string) {
    if (!executable || !/^\d+\.\d+\.\d+$/.test(expectedVersion)) throw err("OPA_CONFIGURATION_INVALID");
    const version = spawnSync(executable, ["version"], { encoding: "utf8", timeout: 5000 });
    if (version.status !== 0 || !version.stdout.split(/\r?\n/).some((line) => line === `Version: ${expectedVersion}`)) throw err("OPA_VERSION_MISMATCH");
  }

  async compileAndTest(files: readonly PolicyFile[]): Promise<TestEvidence> {
    const directory = mkdtempSync(join(tmpdir(), "veraxiv-policy-test-"));
    try {
      const paths = writePolicyFiles(directory, files);
      if (files.some((file) => !file.source.includes("default decision") || !file.source.includes("ERROR_FAIL_CLOSED"))) {
        return Object.freeze({ digest: digestObject({ files, opa: this.expectedVersion, passed: false }), passed: false, findings: Object.freeze(["MISSING_FAIL_CLOSED_DEFAULT"]) });
      }
      const result = spawnSync(this.executable, ["check", "--strict", ...paths], { cwd: directory, encoding: "utf8", timeout: 10_000 });
      const passed = result.status === 0;
      const findings = passed ? [] : ["OPA_CHECK_FAILED"];
      const digest = digestObject({ files: files.map(({ path, source }) => ({ path, source })), opa: this.expectedVersion, passed, findings });
      return Object.freeze({ digest, passed, findings: Object.freeze(findings) });
    } finally { rmSync(directory, { recursive: true, force: true }); }
  }

  async evaluate(files: readonly PolicyFile[], input: unknown): Promise<string> {
    const directory = mkdtempSync(join(tmpdir(), "veraxiv-policy-sim-"));
    const inputPath = join(directory, "input.json");
    try {
      const paths = writePolicyFiles(directory, files);
      writeFileSync(inputPath, JSON.stringify(input), { mode: 0o600, flag: "wx" });
      const result = spawnSync(this.executable, ["eval", "--format", "json", "--input", inputPath, ...paths.flatMap((p) => ["--data", p]), "data.veraxiv.decision"], {
        cwd: directory, encoding: "utf8", timeout: 5000,
      });
      if (result.status !== 0) return "ERROR_FAIL_CLOSED";
      const parsed = JSON.parse(result.stdout) as { result?: Array<{ expressions?: Array<{ value?: { outcome?: unknown } }> }> };
      const outcome = parsed.result?.[0]?.expressions?.[0]?.value?.outcome;
      return typeof outcome === "string" && /^(ALLOW|DENY|REQUIRE_APPROVAL|REQUIRE_VERIFICATION|DEFER|ERROR_FAIL_CLOSED)$/.test(outcome) ? outcome : "ERROR_FAIL_CLOSED";
    } catch { return "ERROR_FAIL_CLOSED"; }
    finally { rmSync(directory, { recursive: true, force: true }); }
  }
}

function writePolicyFiles(directory: string, files: readonly PolicyFile[]) {
  const paths: string[] = [];
  for (const file of files) {
    const destination = join(directory, file.path);
    const parent = destination.slice(0, destination.lastIndexOf("/"));
    if (parent !== directory) mkdirSync(parent, { recursive: true, mode: 0o700 });
    writeFileSync(destination, file.source, { mode: 0o600, flag: "wx" });
    paths.push(file.path);
  }
  return paths;
}

/** Deterministic test fixture compiler; never configured by the service entrypoint. */
export class DeterministicCompiler implements PolicyCompiler {
  async compileAndTest(files: readonly PolicyFile[]): Promise<TestEvidence> {
    const failures = files.filter((f) => !f.source.includes("package ") || !f.source.includes("default allow := false"));
    const digest = digestObject(files.map(({ path, source }) => ({ path, source })));
    return Object.freeze({ digest, passed: failures.length === 0, findings: Object.freeze(failures.map((f) => f.path)) });
  }
  async evaluate(files: readonly PolicyFile[], input: unknown): Promise<string> {
    const text = files.map((f) => f.source).join("\n");
    if (!text.includes("default allow := false")) return "ERROR_FAIL_CLOSED";
    const value = input as { action?: { actionType?: string }; delegation?: { valid?: boolean } };
    return value?.action?.actionType === "deploy.production" && value?.delegation?.valid === true && text.includes("allow if") ? "ALLOW" : "DENY";
  }
}
