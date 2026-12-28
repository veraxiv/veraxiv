import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createControlServer } from "../dist/server.js";
import { DecisionInventoryService } from "../dist/decision-inventory.js";

const digest = (value) => `sha256:${createHash("sha256").update(canonical(value)).digest("hex")}`;
function canonical(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}`;
}
const packageDigest = `sha256:${"1".repeat(64)}`;
const datasetManifestDigest = `sha256:${"2".repeat(64)}`;
const semanticDigest = `sha256:${"3".repeat(64)}`;
const contract = {
  contractId: "scope-contract", version: 1, digest: packageDigest, semanticDigest,
  datasetDigest: datasetManifestDigest, minimumEvaluationSamples: 10,
  maxFalseAllowRate: 0.05, maxP95LatencyMs: 250,
};
const makeReport = (overrides = {}) => ({
  evaluation_kind: "OFFLINE_EVALUATION", contract_id: contract.contractId, contract_version: 1,
  contract_digest: semanticDigest, dataset_id: "tenant-data", dataset_version: 3,
  dataset_manifest_digest: datasetManifestDigest, dataset_digest: `sha256:${"4".repeat(64)}`,
  sample_count: 100, qualification_pass: true, metric_thresholds_pass: true,
  qualification_reasons: [], false_allow_rate: 0.01,
  latency_ms: { p95: 120 }, provider_disagreement_rate: 0, provider_error_rate: 0,
  provider: { provider_id: "provider-a", model: "model-a", version: "v1", lifecycle: "OFFLINE_EVALUATION" },
  ...overrides,
});
function setup({ lifecycle = "OFFLINE_EVALUATION", roles = ["policy_operator"], tenantId = "tenant-a" } = {}) {
  const actor = { tenantId, principalId: "operator-a", roles: new Set(roles) };
  const writes = [];
  const provider = { providerId: "provider-a", model: "model-a", version: "v1", lifecycle,
    contractRefs: [{ contractId: contract.contractId, version: 1 }] };
  const store = {
    listProviders: async () => [provider], listContracts: async () => [contract],
    recordProviderEvaluation: async (value) => { writes.push(value); Object.assign(provider, { lifecycle: value.toLifecycle }); },
  };
  const verifier = { verify: async (_tenant, envelope) => ({ payload: { ...envelope.payload }, facts: { kind: "decision-evaluation" } }) };
  return { actor, writes, provider, service: new DecisionInventoryService(store, verifier) };
}
function request(report, kind = "OFFLINE_EVALUATION", requested = "ADVISORY_ONLY", packageDigestValue = packageDigest) {
  return { evaluation_kind: kind, requested_lifecycle: requested, report,
    envelope: { payload: { tenant_id: "tenant-a", kind: "decision-evaluation", evaluation_kind: kind,
      contract_id: contract.contractId, contract_version: 1, contract_digest: packageDigestValue,
      contract_semantic_digest: report.contract_digest, dataset_id: report.dataset_id,
      dataset_version: report.dataset_version, dataset_manifest_digest: report.dataset_manifest_digest,
      dataset_digest: report.dataset_digest, provider_id: report.provider.provider_id,
      provider_model: report.provider.model, provider_version: report.provider.version,
      report_digest: digest({ report, contract_package_digest: packageDigestValue }),
      sample_count: report.sample_count, qualification_pass: report.qualification_pass }, signature: "signed" } };
}

test("operator records Rust-verified tenant-bound evaluation as append-only lifecycle event", async () => {
  const { actor, writes, service } = setup();
  const report = makeReport();
  const result = await service.recordProviderEvaluation(actor, "provider-a", request(report));
  assert.equal(result.lifecycle, "ADVISORY_ONLY");
  assert.equal(writes.length, 1);
  assert.equal(writes[0].fromLifecycle, "OFFLINE_EVALUATION");
  assert.equal(writes[0].toLifecycle, "ADVISORY_ONLY");
  assert.equal(writes[0].tenantId, "tenant-a");
  assert.equal(writes[0].reportDigest, digest({ report, contract_package_digest: packageDigest }));
});

test("request tenant claims cannot override the authenticated tenant", async () => {
  const { actor, writes, service } = setup();
  const input = request(makeReport());
  input.envelope.payload.tenant_id = "tenant-b";
  await assert.rejects(service.recordProviderEvaluation(actor, "provider-a", input), /BINDING_INVALID/);
  assert.equal(writes.length, 0);
});

test("invalid signature and report-digest substitution never reach storage", async () => {
  const { actor, writes } = setup();
  const service = new DecisionInventoryService({ listProviders: async () => [], listContracts: async () => [], recordProviderEvaluation: async (value) => writes.push(value) },
    { verify: async () => { throw new Error("EVALUATION_SIGNATURE_INVALID"); } });
  await assert.rejects(service.recordProviderEvaluation(actor, "provider-a", request(makeReport())), /SIGNATURE_INVALID/);
  const configured = setup();
  const bad = request(makeReport());
  bad.envelope.payload.report_digest = `sha256:${"f".repeat(64)}`;
  await assert.rejects(configured.service.recordProviderEvaluation(configured.actor, "provider-a", bad), /BINDING_INVALID/);
  assert.equal(writes.length, 0);
  assert.equal(configured.writes.length, 0);
});

test("only a policy operator can append provider evaluation evidence", async () => {
  const { service, writes } = setup({ roles: ["console_reader"] });
  await assert.rejects(service.recordProviderEvaluation({ tenantId: "tenant-a", principalId: "reader-a", roles: new Set(["console_reader"]) },
    "provider-a", request(makeReport())), /FORBIDDEN/);
  assert.equal(writes.length, 0);
});

test("rollout fails closed for false qualification, threshold excess, and absent disagreement/error metrics", async () => {
  const cases = [
    makeReport({ qualification_pass: false }),
    makeReport({ false_allow_rate: 0.06 }),
    (() => { const report = makeReport(); delete report.provider_disagreement_rate; return report; })(),
    makeReport({ provider_error_rate: 0.001 }),
  ];
  for (const report of cases) {
    const { actor, writes, service } = setup();
    await assert.rejects(service.recordProviderEvaluation(actor, "provider-a", request(report)), /ROLLOUT_THRESHOLDS_FAILED/);
    assert.equal(writes.length, 0);
  }
});

test("provider, contract, model version, and dataset must match registered inventory", async () => {
  const { actor, writes, service } = setup();
  const wrongProvider = makeReport({ provider: { provider_id: "provider-b", model: "model-a", version: "v1", lifecycle: "OFFLINE_EVALUATION" } });
  await assert.rejects(service.recordProviderEvaluation(actor, "provider-a", request(wrongProvider)), /BINDING_INVALID/);
  const wrongDataset = makeReport({ dataset_manifest_digest: `sha256:${"9".repeat(64)}` });
  await assert.rejects(service.recordProviderEvaluation(actor, "provider-a", request(wrongDataset)), /BINDING_INVALID/);
  assert.equal(writes.length, 0);
});

test("only the adjacent signed lifecycle transition is accepted", async () => {
  const { actor, writes, service } = setup();
  await assert.rejects(service.recordProviderEvaluation(actor, "provider-a", request(makeReport(), "OFFLINE_EVALUATION", "ACTIVE")), /LIFECYCLE_TRANSITION_INVALID/);
  assert.equal(writes.length, 0);
});

test("HTTP evaluation route requires authenticated policy-operator context and exact selectors", async (t) => {
  const calls = [];
  const models = { recordProviderEvaluation: async (actor, providerId, input) => {
    calls.push({ actor, providerId, input });
    return { provider_id: providerId, lifecycle: input.requested_lifecycle, event_status: "RECORDED" };
  } };
  const app = createControlServer({}, { authenticate: async (request) => {
    if (request.headers.authorization !== "Bearer operator") throw new Error("AUTHENTICATION_FAILED");
    return { tenantId: "tenant-a", principalId: "operator-a", roles: new Set(["policy_operator"]) };
  } }, undefined, models);
  await new Promise((resolve) => app.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve, reject) => app.close((error) => error ? reject(error) : resolve())));
  const url = `http://127.0.0.1:${app.address().port}`;
  const body = request(makeReport());
  const accepted = await fetch(`${url}/v1/models/providers/provider-a/evaluations`, {
    method: "POST", headers: { authorization: "Bearer operator", "content-type": "application/json" }, body: JSON.stringify(body),
  });
  assert.equal(accepted.status, 201);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].actor.tenantId, "tenant-a");
  assert.equal(calls[0].providerId, "provider-a");
  const selector = await fetch(`${url}/v1/models/providers/provider-a/evaluations?tenant_id=tenant-b`, {
    method: "POST", headers: { authorization: "Bearer operator", "content-type": "application/json" }, body: JSON.stringify(body),
  });
  assert.equal(selector.status, 400);
  const denied = await fetch(`${url}/v1/models/providers/provider-a/evaluations`, {
    method: "POST", headers: { authorization: "Bearer reader", "content-type": "application/json" }, body: JSON.stringify(body),
  });
  assert.equal(denied.status, 401);
  assert.equal(calls.length, 1);
});
