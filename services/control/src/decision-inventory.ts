import {canonicalJson} from './canonical-json.js';
import {initialDecisionContracts,initialDecisionContractDraft,initialToolChoiceDraft,initialProductionImpactScoreDraft} from './initial-decision-contracts.js';
import type { Pool, PoolClient } from "pg";
import { createHash } from "node:crypto";
import type { TrustedControlContext } from "./policy-lifecycle.js";
import type { DecisionEvaluationVerifier } from "./decision-evaluation-verifier.js";

export type DecisionContractInventory = Readonly<{
  contractId: string;
  version: number;
  digest: string;
  schemaVersion: string;
  privacyMode: "LOCAL_ONLY" | "REDACTED_CLOUD" | "FULL_CLOUD";
  answerSpace: readonly string[];
  semantics: string;
  inputSchemaDigest: string;
  outputSchemaDigest: string;
  semanticDigest: string;
  datasetDigest: string;
  minimumEvaluationSamples: number;
  maxFalseAllowRate: number;
  maxP95LatencyMs: number;
  registeredBy: string;
  registeredAt: string;
}>;
export type ProviderEvaluationSummary = Readonly<{
  qualificationPass?: boolean;
  qualificationReasons?: readonly string[];
  sampleCount?: number;
  falseAllowRate?: number | null;
  maxFalseAllowRate?: number;
  p95LatencyMs?: number | null;
  maxP95LatencyMs?: number;
}>;
export type DecisionProviderInventory = Readonly<{
  providerId: string;
  model: string;
  version: string;
  lifecycle: "UNQUALIFIED" | "OFFLINE_EVALUATION" | "ADVISORY_ONLY" | "SHADOW" | "CANARY" | "ACTIVE" | "DEPRECATED";
  deployment: "LOCAL" | "HOSTED" | "LOCAL_AND_HOSTED";
  supportedOutputTypes: readonly string[];
  maxContextBytes: number;
  redactionProfile?: string;
  evaluationDigest?: string;
  evaluation?: ProviderEvaluationSummary;
  contractRefs: readonly Readonly<{ contractId: string; version: number }> [];
  registeredBy: string;
  registeredAt: string;
}>;

export interface DecisionInventoryStore {
  listContracts(tenantId: string, limit: number): Promise<readonly DecisionContractInventory[]>;
  listProviders(tenantId: string, limit: number): Promise<readonly DecisionProviderInventory[]>;
  registerContract(input: { tenantId: string; principalId: string; contract: Record<string, unknown>; inputSchema: Record<string, unknown>; outputSchema: Record<string, unknown>; digest: string }): Promise<void>;
  registerProvider(input: { tenantId: string; principalId: string; provider: Record<string, unknown>; contractRefs: readonly { contractId: string; version: number }[] }): Promise<void>;
  recordProviderEvaluation(input: { tenantId: string; principalId: string; providerId: string; model: string; version: string; fromLifecycle: string; toLifecycle: string; evaluationKind: string; envelope: Record<string, unknown>; report: Record<string, unknown>; reportDigest: string }): Promise<void>;
}

const idPattern = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const digestPattern = /^sha256:[0-9a-f]{64}$/;
const lifecycles = new Set(["UNQUALIFIED", "OFFLINE_EVALUATION", "ADVISORY_ONLY", "SHADOW", "CANARY", "ACTIVE", "DEPRECATED"]);
const answerTypes = new Set(["binary", "choice", "score", "record"]);
const invalid = () => new Error("DECISION_INVENTORY_INVALID");
const iso = (value: Date | string) => new Date(value).toISOString();

export {canonicalJson} from './canonical-json.js';

export function digestValue(value: unknown): string {
  const encoded = canonicalJson(value);
  if (Buffer.byteLength(encoded, "utf8") > 1_048_576) throw invalid();
  return `sha256:${createHash("sha256").update(encoded, "utf8").digest("hex")}`;
}

function evaluationSummary(value: unknown): ProviderEvaluationSummary | undefined {
  if (value == null) return undefined;
  if (!value || typeof value !== "object" || Array.isArray(value)) throw invalid();
  const row = value as Record<string, unknown>;
  const rate = (field: string) => {
    const number = row[field];
    if (number !== undefined && number !== null && (typeof number !== "number" || !Number.isFinite(number) || number < 0 || number > 1)) throw invalid();
    return number as number | null | undefined;
  };
  const count = row.sample_count;
  const reasons = row.qualification_reasons;
  if (row.qualification_pass !== undefined && typeof row.qualification_pass !== "boolean") throw invalid();
  if (count !== undefined && (!Number.isSafeInteger(count) || (count as number) < 0 || (count as number) > 1_000_000)) throw invalid();
  if (reasons !== undefined && (!Array.isArray(reasons) || reasons.length > 64 || reasons.some((item) => typeof item !== "string" || !/^[A-Z0-9_]{1,96}$/.test(item)))) throw invalid();
  const p95 = row.p95_latency_ms;
  const maxP95 = row.max_p95_latency_ms;
  if (p95 !== undefined && p95 !== null && (typeof p95 !== "number" || !Number.isFinite(p95) || p95 < 0)) throw invalid();
  if (maxP95 !== undefined && (!Number.isFinite(maxP95) || (maxP95 as number) < 0)) throw invalid();
  const maxFalse = row.max_false_allow_rate;
  if (maxFalse !== undefined && (typeof maxFalse !== "number" || !Number.isFinite(maxFalse) || maxFalse < 0 || maxFalse > 1)) throw invalid();
  const falseAllow = rate("false_allow_rate");
  return Object.freeze({
    ...(row.qualification_pass !== undefined ? { qualificationPass: row.qualification_pass as boolean } : {}),
    ...(reasons !== undefined ? { qualificationReasons: Object.freeze([...(reasons as string[])]) } : {}),
    ...(count !== undefined ? { sampleCount: count as number } : {}),
    ...(falseAllow !== undefined ? { falseAllowRate: falseAllow } : {}),
    ...(maxFalse !== undefined ? { maxFalseAllowRate: maxFalse as number } : {}),
    ...(p95 !== undefined ? { p95LatencyMs: p95 as number | null } : {}),
    ...(maxP95 !== undefined ? { maxP95LatencyMs: maxP95 as number } : {}),
  });
}

export class DecisionInventoryService {
  constructor(private readonly store: DecisionInventoryStore, private readonly evaluationVerifier?: DecisionEvaluationVerifier) {}

  initialCatalog(actor:TrustedControlContext){return initialDecisionContracts(actor);}
  initialDraft(actor:TrustedControlContext,input:unknown){
    if(!input||typeof input!=='object'||Array.isArray(input)||!['contract_id,policy','contract_id,output_type,policy'].includes(Object.keys(input).sort().join(',')))throw Error('INVALID_INITIAL_CONTRACT_POLICY');
    const row=input as Record<string,unknown>;if(typeof row.contract_id!=='string')throw Error('INVALID_INITIAL_CONTRACT_POLICY');
    if(row.output_type==='choice'){if(row.contract_id!=='unknown_tool_action')throw Error('INVALID_INITIAL_CONTRACT_POLICY');return initialToolChoiceDraft(actor,row.policy as Parameters<typeof initialToolChoiceDraft>[1]);}
    if(row.output_type==='score'){if(row.contract_id!=='production_impact')throw Error('INVALID_INITIAL_CONTRACT_POLICY');return initialProductionImpactScoreDraft(actor,row.policy as Parameters<typeof initialProductionImpactScoreDraft>[1]);}
    if(row.output_type!==undefined&&row.output_type!=='binary')throw Error('INVALID_INITIAL_CONTRACT_POLICY');
    return initialDecisionContractDraft(actor,row.contract_id,row.policy as Parameters<typeof initialDecisionContractDraft>[2]);
  }
  listContracts(actor: TrustedControlContext) {
    this.authorize(actor);
    return this.store.listContracts(actor.tenantId, 100);
  }

  listProviders(actor: TrustedControlContext) {
    this.authorize(actor);
    return this.store.listProviders(actor.tenantId, 100);
  }

  registerContract(actor: TrustedControlContext, input: unknown) {
    this.authorizeOperator(actor);
    if (!input || typeof input !== "object" || Array.isArray(input)) throw invalid();
    const row = input as Record<string, unknown>;
    if (Object.keys(row).sort().join(",") !== "contract,input_schema,output_schema") throw invalid();
    const contract = row.contract;
    const inputSchema = row.input_schema;
    const outputSchema = row.output_schema;
    if (!contract || typeof contract !== "object" || Array.isArray(contract) || !inputSchema || typeof inputSchema !== "object" || Array.isArray(inputSchema)
      || !outputSchema || typeof outputSchema !== "object" || Array.isArray(outputSchema)) throw invalid();
    const source = contract as Record<string, unknown>;
    if (Object.hasOwn(source, "tenant_id") || Object.hasOwn(source, "registered_by") || Object.hasOwn(source, "registered_at")
      || source.schema_version !== "1.1" || !idPattern.test(String(source.contract_id))
      || !Number.isSafeInteger(source.contract_version) || Number(source.contract_version) < 1
      || !["LOCAL_ONLY", "REDACTED_CLOUD", "FULL_CLOUD"].includes(String(source.privacy_mode))
      || !Array.isArray(source.answer_space) || source.answer_space.length < 1 || source.answer_space.length > 4
      || source.answer_space.some((item) => typeof item !== "string" || !answerTypes.has(item))
      || typeof source.semantics !== "string" || source.semantics.length < 1 || source.semantics.length > 4096
      || !digestPattern.test(String(source.dataset_digest))
      || !Number.isSafeInteger(source.minimum_evaluation_samples) || Number(source.minimum_evaluation_samples) < 1
      || typeof source.max_false_allow_rate !== "number" || !Number.isFinite(source.max_false_allow_rate)
      || source.max_false_allow_rate < 0 || source.max_false_allow_rate > 1
      || typeof source.max_p95_latency_ms !== "number" || !Number.isFinite(source.max_p95_latency_ms)
      || source.max_p95_latency_ms <= 0) throw invalid();
    const boundContract = { ...source, tenant_id: actor.tenantId };
    const inputDigest = digestValue(inputSchema);
    const outputDigest = digestValue(outputSchema);
    const completeContract = { ...boundContract, input_schema_digest: inputDigest, output_schema_digest: outputDigest };
    return this.store.registerContract({ tenantId: actor.tenantId, principalId: actor.principalId, contract: completeContract,
      inputSchema: inputSchema as Record<string, unknown>, outputSchema: outputSchema as Record<string, unknown>,
      digest: digestValue({ contract: completeContract, input_schema: inputSchema, output_schema: outputSchema }) });
  }

  registerProvider(actor: TrustedControlContext, input: unknown) {
    this.authorizeOperator(actor);
    if (!input || typeof input !== "object" || Array.isArray(input)) throw invalid();
    const row = input as Record<string, unknown>;
    const keys = Object.keys(row).sort().join(",");
    if (keys !== "contract_refs,deployment,max_context_bytes,model,provider_id,supported_output_types,version"
      && keys !== "contract_refs,deployment,max_context_bytes,model,provider_id,redaction_profile,supported_output_types,version") throw invalid();
    const { contract_refs: refs, deployment, max_context_bytes: maxContext, model, provider_id: providerId, redaction_profile: redactionProfile, supported_output_types: outputs, version } = row;
    if (!idPattern.test(String(providerId)) || typeof model !== "string" || model.length < 1 || model.length > 256
      || typeof version !== "string" || version.length < 1 || version.length > 256
      || !Number.isSafeInteger(maxContext) || Number(maxContext) < 1 || Number(maxContext) > 1_048_576
      || !["LOCAL", "HOSTED", "LOCAL_AND_HOSTED"].includes(String(deployment))
      || !Array.isArray(outputs) || outputs.length < 1 || outputs.length > 4 || outputs.some((item) => typeof item !== "string" || !answerTypes.has(item))
      || !Array.isArray(refs) || refs.length > 64 || refs.some((ref) => !ref || typeof ref !== "object" || Array.isArray(ref)
        || Object.keys(ref).sort().join(",") !== "contract_id,version" || !idPattern.test(String((ref as Record<string, unknown>).contract_id))
        || !Number.isSafeInteger((ref as Record<string, unknown>).version) || Number((ref as Record<string, unknown>).version) < 1)
      || (redactionProfile !== undefined && (typeof redactionProfile !== "string" || !/^[a-z0-9][a-z0-9._:-]{0,63}$/.test(redactionProfile)))) throw invalid();
    const normalizedRefs = refs as { contract_id: string; version: number }[];
    const provider = { provider_id: providerId, model, version, lifecycle: "UNQUALIFIED", supported_output_types: outputs,
      local_deployment: deployment !== "HOSTED", hosted_deployment: deployment !== "LOCAL", max_context_bytes: maxContext,
      redaction_profile: redactionProfile ?? null };
    return this.store.registerProvider({ tenantId: actor.tenantId, principalId: actor.principalId, provider,
      contractRefs: normalizedRefs.map((ref) => ({ contractId: ref.contract_id, version: ref.version })) });
  }

  async recordProviderEvaluation(actor: TrustedControlContext, providerId: string, input: unknown) {
    this.authorizeOperator(actor);
    if (!this.evaluationVerifier) throw new Error("DECISION_EVALUATION_UNAVAILABLE");
    if (!idPattern.test(providerId) || !input || typeof input !== "object" || Array.isArray(input)) throw invalid();
    const row = input as Record<string, unknown>;
    if (Object.keys(row).sort().join(",") !== "envelope,evaluation_kind,report,requested_lifecycle"
      || !["OFFLINE_EVALUATION", "SHADOW", "CANARY"].includes(String(row.evaluation_kind))
      || !["OFFLINE_EVALUATION", "ADVISORY_ONLY", "SHADOW", "CANARY", "ACTIVE"].includes(String(row.requested_lifecycle))
      || !row.report || typeof row.report !== "object" || Array.isArray(row.report)
      || !row.envelope || typeof row.envelope !== "object" || Array.isArray(row.envelope)) throw invalid();
    const report = row.report as Record<string, unknown>;
    const reportProvider = report.provider && typeof report.provider === "object" && !Array.isArray(report.provider)
      ? report.provider as Record<string, unknown> : undefined;
    const envelope = row.envelope as Record<string, unknown>;
    const verified = await this.evaluationVerifier.verify(actor.tenantId, envelope);
    const payload = verified.payload;
    if (payload.tenant_id !== actor.tenantId || payload.kind !== "decision-evaluation"
      || payload.evaluation_kind !== row.evaluation_kind || payload.provider_id !== providerId || !reportProvider
      || payload.provider_id !== reportProvider.provider_id || payload.provider_model !== reportProvider.model
      || payload.provider_version !== reportProvider.version || reportProvider.lifecycle !== row.evaluation_kind
      || payload.report_digest !== digestValue({ report, contract_package_digest: payload.contract_digest })
      || payload.contract_semantic_digest !== report.contract_digest
      || payload.contract_id !== report.contract_id || payload.contract_version !== report.contract_version
      || payload.dataset_id !== report.dataset_id || payload.dataset_version !== report.dataset_version
      || payload.dataset_manifest_digest !== report.dataset_manifest_digest || payload.dataset_digest !== report.dataset_digest
      || payload.sample_count !== report.sample_count || payload.qualification_pass !== report.qualification_pass) {
      throw new Error("DECISION_EVALUATION_BINDING_INVALID");
    }
    const [providers, contracts] = await Promise.all([this.store.listProviders(actor.tenantId, 100), this.store.listContracts(actor.tenantId, 100)]);
    const provider = providers.find((item) => item.providerId === providerId && item.model === payload.provider_model && item.version === payload.provider_version);
    if (!provider) throw new Error("NOT_FOUND");
    const contract = contracts.find((item) => item.contractId === payload.contract_id && item.version === payload.contract_version);
    if (!contract || contract.digest !== payload.contract_digest || contract.semanticDigest !== payload.contract_semantic_digest
      || contract.datasetDigest !== payload.dataset_manifest_digest
      || !provider.contractRefs.some((ref) => ref.contractId === contract.contractId && ref.version === contract.version)) {
      throw new Error("DECISION_EVALUATION_BINDING_INVALID");
    }
    const next = String(row.requested_lifecycle);
    const kind = String(row.evaluation_kind);
    const allowed = (provider.lifecycle === "UNQUALIFIED" && next === "OFFLINE_EVALUATION" && kind === "OFFLINE_EVALUATION")
      || (provider.lifecycle === "OFFLINE_EVALUATION" && next === "ADVISORY_ONLY" && kind === "OFFLINE_EVALUATION")
      || (provider.lifecycle === "ADVISORY_ONLY" && next === "SHADOW" && kind === "SHADOW")
      || (provider.lifecycle === "SHADOW" && next === "CANARY" && kind === "SHADOW")
      || (provider.lifecycle === "CANARY" && next === "ACTIVE" && kind === "CANARY");
    if (!allowed) throw new Error("LIFECYCLE_TRANSITION_INVALID");
    if (next !== "OFFLINE_EVALUATION") this.requireQualifiedReport(payload, report, contract);
    const reportDigest = digestValue({ report, contract_package_digest: contract.digest });
    await this.store.recordProviderEvaluation({ tenantId: actor.tenantId, principalId: actor.principalId, providerId,
      model: provider.model, version: provider.version, fromLifecycle: provider.lifecycle, toLifecycle: next,
      evaluationKind: kind, envelope, report, reportDigest });
    return Object.freeze({ provider_id: providerId, lifecycle: next, event_status: "RECORDED", report_digest: reportDigest });
  }

  private requireQualifiedReport(payload: Record<string, unknown>, report: Record<string, unknown>, contract: DecisionContractInventory) {
    const latency = report.latency_ms && typeof report.latency_ms === "object" ? report.latency_ms as Record<string, unknown> : {};
    const falseAllow = report.false_allow_rate;
    const disagreement = report.provider_disagreement_rate;
    const errorRate = report.provider_error_rate;
    if (payload.qualification_pass !== true || report.qualification_pass !== true || report.metric_thresholds_pass !== true
      || !Array.isArray(report.qualification_reasons) || report.qualification_reasons.length !== 0
      || !Number.isSafeInteger(report.sample_count) || Number(report.sample_count) < contract.minimumEvaluationSamples
      || typeof falseAllow !== "number" || !Number.isFinite(falseAllow) || falseAllow < 0 || falseAllow > contract.maxFalseAllowRate
      || typeof latency.p95 !== "number" || !Number.isFinite(latency.p95) || latency.p95 < 0 || latency.p95 > contract.maxP95LatencyMs
      // No contract-specific tolerance exists for these two risks yet. Until an
      // explicit tenant policy is added, absent or non-zero values fail closed.
      || typeof disagreement !== "number" || !Number.isFinite(disagreement) || disagreement !== 0
      || typeof errorRate !== "number" || !Number.isFinite(errorRate) || errorRate !== 0) {
      throw new Error("ROLLOUT_THRESHOLDS_FAILED");
    }
  }

  private authorize(actor: TrustedControlContext) {
    if (!actor || !idPattern.test(actor.tenantId) || !idPattern.test(actor.principalId) || !actor.roles.has("console_reader")) throw new Error("FORBIDDEN");
  }

  private authorizeOperator(actor: TrustedControlContext) {
    if (!actor || !idPattern.test(actor.tenantId) || !idPattern.test(actor.principalId) || !actor.roles.has("policy_operator")) throw new Error("FORBIDDEN");
  }
}

/** Tenant-RLS read model. It exposes only contracts and evaluation aggregates, never provider credentials or prompts. */
export class PostgresDecisionInventoryStore implements DecisionInventoryStore {
  constructor(private readonly pool: Pool) {}

  async registerContract(input: Parameters<DecisionInventoryStore["registerContract"]>[0]) {
    await this.withTenant(input.tenantId, async (client) => {
      await client.query("SELECT vrx_control.register_decision_contract($1,$2,$3,$4,$5,$6)",
        [input.tenantId, input.principalId, input.contract.contract_id, input.contract.contract_version,
          input.digest, JSON.stringify({ contract: input.contract, input_schema: input.inputSchema, output_schema: input.outputSchema })]);
    });
  }

  async registerProvider(input: Parameters<DecisionInventoryStore["registerProvider"]>[0]) {
    await this.withTenant(input.tenantId, async (client) => {
      await client.query("SELECT vrx_control.register_decision_provider($1,$2,$3,$4)",
        [input.tenantId, input.principalId, JSON.stringify(input.provider), JSON.stringify(input.contractRefs)]);
    });
  }

  async recordProviderEvaluation(input: Parameters<DecisionInventoryStore["recordProviderEvaluation"]>[0]) {
    await this.withTenant(input.tenantId, async (client) => {
      await client.query("SELECT vrx_control.record_decision_provider_evaluation($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
        [input.tenantId, input.principalId, input.providerId, input.model, input.version, input.fromLifecycle,
          input.toLifecycle, input.evaluationKind, JSON.stringify(input.envelope), JSON.stringify(input.report), input.reportDigest]);
    });
  }

  async listContracts(tenantId: string, limit = 100) {
    return this.withTenant(tenantId, async (client) => {
      const result = await client.query<{
        contract_id: string; contract_version: string; content_digest: string; contract_payload: Record<string, unknown>;
        input_schema: Record<string, unknown>; output_schema: Record<string, unknown>;
        registered_by: string; registered_at: Date | string;
      }>(`SELECT contract_id,contract_version,content_digest,contract_payload,input_schema,output_schema,registered_by,registered_at
            FROM vrx_control.decision_contract_inventory WHERE tenant_id=$1
            ORDER BY contract_id,contract_version DESC LIMIT $2`, [tenantId, Math.max(1, Math.min(100, limit))]);
      return Object.freeze(result.rows.map((row): DecisionContractInventory => {
        const contract = row.contract_payload;
        const answers = contract.answer_space;
        if (contract.tenant_id !== tenantId || contract.contract_id !== row.contract_id || contract.schema_version !== "1.1"
          || !Number.isSafeInteger(Number(row.contract_version)) || Number(contract.contract_version) !== Number(row.contract_version)
          || !digestPattern.test(row.content_digest) || !["LOCAL_ONLY", "REDACTED_CLOUD", "FULL_CLOUD"].includes(String(contract.privacy_mode))
          || !digestPattern.test(String(contract.dataset_digest))
          || !Number.isSafeInteger(contract.minimum_evaluation_samples) || Number(contract.minimum_evaluation_samples) < 1
          || typeof contract.max_false_allow_rate !== "number" || !Number.isFinite(contract.max_false_allow_rate)
          || contract.max_false_allow_rate < 0 || contract.max_false_allow_rate > 1
          || typeof contract.max_p95_latency_ms !== "number" || !Number.isFinite(contract.max_p95_latency_ms)
          || contract.max_p95_latency_ms <= 0
          || !Array.isArray(answers) || answers.length < 1 || answers.length > 4 || answers.some((item) => typeof item !== "string" || !answerTypes.has(item))
          || typeof contract.semantics !== "string" || contract.semantics.length > 4096
          || !digestPattern.test(String(contract.input_schema_digest)) || !digestPattern.test(String(contract.output_schema_digest))
          || digestValue(row.input_schema) !== contract.input_schema_digest
          || digestValue(row.output_schema) !== contract.output_schema_digest
          || digestValue({ contract, input_schema: row.input_schema, output_schema: row.output_schema }) !== row.content_digest) throw invalid();
        return Object.freeze({
          contractId: row.contract_id, version: Number(row.contract_version), digest: row.content_digest,
          schemaVersion: String(contract.schema_version), privacyMode: contract.privacy_mode as DecisionContractInventory["privacyMode"],
          answerSpace: Object.freeze([...answers] as string[]), semantics: contract.semantics,
          inputSchemaDigest: String(contract.input_schema_digest), outputSchemaDigest: String(contract.output_schema_digest),
          semanticDigest: digestValue(contract), datasetDigest: String(contract.dataset_digest),
          minimumEvaluationSamples: Number(contract.minimum_evaluation_samples), maxFalseAllowRate: contract.max_false_allow_rate,
          maxP95LatencyMs: contract.max_p95_latency_ms,
          registeredBy: row.registered_by, registeredAt: iso(row.registered_at),
        });
      }));
    });
  }

  async listProviders(tenantId: string, limit = 100) {
    return this.withTenant(tenantId, async (client) => {
      const result = await client.query<{
        provider_id: string; model: string; version: string; lifecycle: DecisionProviderInventory["lifecycle"];
        supported_output_types: string[]; local_deployment: boolean; hosted_deployment: boolean; max_context_bytes: number;
        redaction_profile: string | null; evaluation_digest: string | null; evaluation_report: unknown;
        evaluation_contract_package_digest: string | null;
        registered_by: string; registered_at: Date | string; contract_id: string | null; contract_version: string | null;
      }>(`SELECT p.provider_id,p.model,p.version,COALESCE(e.to_lifecycle,p.lifecycle) AS lifecycle,p.supported_output_types,p.local_deployment,p.hosted_deployment,
                p.max_context_bytes,p.redaction_profile,COALESCE(e.report_digest,p.evaluation_digest) AS evaluation_digest,
                COALESCE(e.report,p.evaluation_report) AS evaluation_report,
                e.envelope->'payload'->>'contract_digest' AS evaluation_contract_package_digest,p.registered_by,p.registered_at,
                c.contract_id,c.contract_version
           FROM vrx_control.decision_provider_inventory p
           LEFT JOIN vrx_control.decision_provider_contracts c USING(tenant_id,provider_id,model,version)
           LEFT JOIN LATERAL (SELECT to_lifecycle,report_digest,report,envelope FROM vrx_control.decision_provider_evaluation_events event
             WHERE event.tenant_id=p.tenant_id AND event.provider_id=p.provider_id AND event.model=p.model AND event.version=p.version
             ORDER BY event.event_id DESC LIMIT 1) e ON true
          WHERE p.tenant_id=$1 ORDER BY p.provider_id,p.model,p.version,c.contract_id LIMIT $2`,
        [tenantId, Math.max(1, Math.min(500, limit))]);
      const records = new Map<string, DecisionProviderInventory>();
      for (const row of result.rows) {
        const key = JSON.stringify([row.provider_id, row.model, row.version]);
        let record = records.get(key);
        if (!record) {
          if (!idPattern.test(row.provider_id) || !lifecycles.has(row.lifecycle) || row.model.length < 1 || row.model.length > 256
            || row.version.length < 1 || row.version.length > 256 || !Array.isArray(row.supported_output_types)
            || row.supported_output_types.length < 1 || row.supported_output_types.length > 4
            || row.supported_output_types.some((item) => !answerTypes.has(item)) || !Number.isSafeInteger(row.max_context_bytes)
            || row.max_context_bytes < 1 || row.max_context_bytes > 1_048_576
            || (!row.local_deployment && !row.hosted_deployment)
            || (row.evaluation_digest !== null && !digestPattern.test(row.evaluation_digest))) throw invalid();
          const evaluation = evaluationSummary(row.evaluation_report);
          if ((row.evaluation_digest === null) !== (row.evaluation_report === null)
            || (row.evaluation_report !== null && (row.evaluation_contract_package_digest
              ? digestValue({ report: row.evaluation_report, contract_package_digest: row.evaluation_contract_package_digest })
              : digestValue(row.evaluation_report)) !== row.evaluation_digest)
            || (["ADVISORY_ONLY", "SHADOW", "CANARY", "ACTIVE"].includes(row.lifecycle) && evaluation?.qualificationPass !== true)) throw invalid();
          record = {
            providerId: row.provider_id, model: row.model, version: row.version, lifecycle: row.lifecycle,
            deployment: row.local_deployment && row.hosted_deployment ? "LOCAL_AND_HOSTED" : row.local_deployment ? "LOCAL" : "HOSTED",
            supportedOutputTypes: Object.freeze([...row.supported_output_types]), maxContextBytes: row.max_context_bytes,
            ...(row.redaction_profile ? { redactionProfile: row.redaction_profile } : {}),
            ...(row.evaluation_digest ? { evaluationDigest: row.evaluation_digest } : {}),
            ...(evaluation ? { evaluation } : {}), contractRefs: [], registeredBy: row.registered_by,
            registeredAt: iso(row.registered_at),
          };
        }
        if (row.contract_id && row.contract_version) {
          const refs = [...record.contractRefs, Object.freeze({ contractId: row.contract_id, version: Number(row.contract_version) })];
          record = { ...record, contractRefs: Object.freeze(refs) };
        }
        records.set(key, Object.freeze(record));
      }
      return Object.freeze([...records.values()].slice(0, Math.max(1, Math.min(100, limit))));
    });
  }

  private async withTenant<T>(tenantId: string, operation: (client: PoolClient) => Promise<T>): Promise<T> {
    if (!idPattern.test(tenantId)) throw new Error("INVALID_TENANT_CONTEXT");
    const client = await this.pool.connect();
    let broken = false;
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)", [tenantId]);
      const result = await operation(client);
      await client.query("COMMIT");
      return result;
    } catch (error) {
      try { await client.query("ROLLBACK"); } catch { broken = true; }
      throw error;
    } finally { client.release(broken); }
  }
}
