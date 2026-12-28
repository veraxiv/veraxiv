import test from "node:test";
import assert from "node:assert/strict";
import { Pool } from "pg";
import { DecisionInventoryService, PostgresDecisionInventoryStore } from "../dist/decision-inventory.js";
import { createHash } from "node:crypto";

const canonical = (value) => {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}`;
};
const digest = (value) => `sha256:${createHash("sha256").update(canonical(value)).digest("hex")}`;

const pool = () => new Pool({ connectionString: process.env.T18_DATABASE_URL, max: 2, connectionTimeoutMillis: 3000 });
const operator = { tenantId: "tenant-a", principalId: "operator-a", roles: new Set(["policy_operator", "console_reader"]) };

test("PostgreSQL persists a tenant-scoped evaluation event and projects its lifecycle", async (t) => {
  const db = pool();
  t.after(() => db.end());
  const store = new PostgresDecisionInventoryStore(db);
  const service = new DecisionInventoryService(store);
  const datasetDigest = `sha256:${"2".repeat(64)}`;
  const contract = { schema_version: "1.1", contract_id: "t18-contract", contract_version: 1,
    answer_space: ["binary"], semantics: "Signal only; no permission.", privacy_mode: "LOCAL_ONLY",
    dataset_digest: datasetDigest, minimum_evaluation_samples: 10, max_false_allow_rate: 0.05, max_p95_latency_ms: 250 };
  await service.registerContract(operator, { contract, input_schema: { type: "object" }, output_schema: { type: "boolean" } });
  const [contractMetadata] = (await service.listContracts(operator)).filter((item) => item.contractId === "t18-contract");
  await service.registerProvider(operator, { provider_id: "t18-provider", model: "model-v1", version: "v1", deployment: "LOCAL",
    supported_output_types: ["binary"], max_context_bytes: 4096, contract_refs: [{ contract_id: "t18-contract", version: 1 }] });
  const report = { qualification_pass: false, sample_count: 20, qualification_reasons: ["SYNTHETIC_DATASET_NOT_QUALIFICATION"] };
  const reportDigest = digest({ report, contract_package_digest: contractMetadata.digest });
  const input = { tenantId: "tenant-a", principalId: "operator-a", providerId: "t18-provider", model: "model-v1", version: "v1",
    fromLifecycle: "UNQUALIFIED", toLifecycle: "OFFLINE_EVALUATION", evaluationKind: "OFFLINE_EVALUATION",
    envelope: { payload: { kind: "decision-evaluation", report_digest: reportDigest, contract_digest: contractMetadata.digest }, signature: "test-only-envelope" }, report,
    reportDigest };
  await store.recordProviderEvaluation(input);
  await store.recordProviderEvaluation(input); // same report retry is idempotent
  const [provider] = (await service.listProviders(operator)).filter((item) => item.providerId === "t18-provider");
  assert.equal(provider.lifecycle, "OFFLINE_EVALUATION");
  assert.equal(provider.evaluation.qualificationPass, false);
  assert.equal(provider.evaluation.sampleCount, 20);
  assert.equal(provider.evaluationDigest, reportDigest);
  const client = await db.connect();
  await client.query("BEGIN");
  await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)", ["tenant-a"]);
  const events = await client.query("SELECT count(*)::int AS count FROM vrx_control.decision_provider_evaluation_events WHERE tenant_id='tenant-a' AND provider_id='t18-provider'");
  await client.query("COMMIT");
  client.release();
  assert.equal(events.rows[0].count, 1);
});

test("PostgreSQL serializes lifecycle CAS, enforces role and tenant, and denies direct mutation", async (t) => {
  const db = pool();
  t.after(() => db.end());
  const store = new PostgresDecisionInventoryStore(db);
  const [contractMetadata] = (await store.listContracts("tenant-a")).filter((item) => item.contractId === "t18-contract");
  const report = { qualification_pass: false };
  const reportDigest = digest({ report, contract_package_digest: contractMetadata.digest });
  const base = { tenantId: "tenant-a", principalId: "operator-a", providerId: "t18-provider", model: "model-v1", version: "v1",
    fromLifecycle: "UNQUALIFIED", toLifecycle: "OFFLINE_EVALUATION", evaluationKind: "OFFLINE_EVALUATION",
    envelope: { payload: { kind: "decision-evaluation", report_digest: reportDigest, contract_digest: contractMetadata.digest }, signature: "test-only-envelope" },
    report, reportDigest };
  const stale = { ...base, reportDigest: `sha256:${"a".repeat(64)}` };
  stale.envelope = { ...base.envelope, payload: { ...base.envelope.payload, report_digest: stale.reportDigest } };
  await assert.rejects(store.recordProviderEvaluation(stale), /LIFECYCLE_CONFLICT/);
  const unauthorized = { ...base, principalId: "reader-a", reportDigest: `sha256:${"b".repeat(64)}` };
  unauthorized.envelope = { ...base.envelope, payload: { ...base.envelope.payload, report_digest: unauthorized.reportDigest } };
  await assert.rejects(store.recordProviderEvaluation(unauthorized), /FORBIDDEN/);
  await assert.rejects(store.recordProviderEvaluation({ ...base, tenantId: "tenant-b" }), /FORBIDDEN/);
  await assert.rejects(db.query("INSERT INTO vrx_control.decision_provider_evaluation_events(tenant_id,provider_id,model,version,from_lifecycle,to_lifecycle,evaluation_kind,envelope,report,report_digest,recorded_by) VALUES('tenant-a','t18-provider','model-v1','v1','OFFLINE_EVALUATION','ADVISORY_ONLY','OFFLINE_EVALUATION','{}','{}',$1,'operator-a')", [`sha256:${"d".repeat(64)}`]), /permission denied/);
  const unscoped = await db.query("SELECT * FROM vrx_control.decision_provider_evaluation_events");
  assert.equal(unscoped.rowCount, 0);
});
