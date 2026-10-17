import test from "node:test";
import assert from "node:assert/strict";
import { DecisionInventoryService } from "../dist/decision-inventory.js";

const contract = {
  contractId: "scope-match", version: 1, digest: `sha256:${"a".repeat(64)}`, schemaVersion: "1.1",
  privacyMode: "REDACTED_CLOUD", answerSpace: ["binary"], semantics: "Signal only; no authorization.",
  inputSchemaDigest: `sha256:${"b".repeat(64)}`, outputSchemaDigest: `sha256:${"c".repeat(64)}`,
  registeredBy: "operator-a", registeredAt: "2026-10-07T00:00:00.000Z",
};
const provider = {
  providerId: "offline-fixture", model: "scope-fixture", version: "fixture-v1", lifecycle: "OFFLINE_EVALUATION",
  deployment: "LOCAL", supportedOutputTypes: ["binary"], maxContextBytes: 4096,
  evaluation: { qualificationPass: false, qualificationReasons: ["SYNTHETIC_DATASET_NOT_QUALIFICATION"], sampleCount: 20, falseAllowRate: 0.2, maxFalseAllowRate: 0.1 },
  contractRefs: [{ contractId: "scope-match", version: 1 }], registeredBy: "operator-a", registeredAt: "2026-10-07T00:00:00.000Z",
};
const actor = (roles) => ({ tenantId: "tenant-a", principalId: "operator-a", roles: new Set(roles) });

test("decision inventory reads immutable contract metadata for console readers", async () => {
  const service = new DecisionInventoryService({ listContracts: async (tenantId, limit) => { assert.equal(tenantId, "tenant-a"); assert.equal(limit, 100); return [contract]; }, listProviders: async () => [] });
  assert.deepEqual(await service.listContracts(actor(["console_reader"])), [contract]);
});

test("provider view includes evaluation aggregates but remains descriptive inventory", async () => {
  const service = new DecisionInventoryService({ listContracts: async () => [], listProviders: async (tenantId, limit) => { assert.equal(tenantId, "tenant-a"); assert.equal(limit, 100); return [provider]; } });
  const [row] = await service.listProviders(actor(["console_reader"]));
  assert.equal(row.lifecycle, "OFFLINE_EVALUATION");
  assert.equal(row.evaluation.qualificationPass, false);
  assert.equal(row.evaluation.falseAllowRate, 0.2);
  assert.equal(row.contractRefs[0].contractId, "scope-match");
  assert.equal("credentials" in row, false);
});

test("operators without the console-reader permission cannot read contract inventory", async () => {
  const service = new DecisionInventoryService({ listContracts: async () => [], listProviders: async () => [] });
  assert.throws(() => service.listContracts(actor(["policy_operator"])), { message: "FORBIDDEN" });
});

test("missing actor and malformed tenant identity fail before store access", async () => {
  let calls = 0;
  const service = new DecisionInventoryService({ listContracts: async () => { calls++; return []; }, listProviders: async () => [] });
  assert.throws(() => service.listContracts(null), { message: "FORBIDDEN" });
  assert.throws(() => service.listProviders({ tenantId: "../tenant", principalId: "operator-a", roles: new Set(["console_reader"]) }), { message: "FORBIDDEN" });
  assert.equal(calls, 0);
});

test("empty inventory is returned as empty and never replaced with sample provider records", async () => {
  const service = new DecisionInventoryService({ listContracts: async () => [], listProviders: async () => [] });
  assert.deepEqual(await service.listContracts(actor(["console_reader"])), []);
  assert.deepEqual(await service.listProviders(actor(["console_reader"])), []);
});

test("operator registers tenant-bound immutable contract metadata with computed schema digests", async () => {
  let captured;
  const service = new DecisionInventoryService({ listContracts: async () => [], listProviders: async () => [],
    registerContract: async (value) => { captured = value; }, registerProvider: async () => {} });
  const contract = { schema_version: "1.1", contract_id: "scope-v1", contract_version: 1, answer_space: ["binary"],
    semantics: "Signal only", privacy_mode: "LOCAL_ONLY", dataset_digest: `sha256:${"d".repeat(64)}`,
    minimum_evaluation_samples: 10, max_false_allow_rate: 0.1, max_p95_latency_ms: 250 };
  await service.registerContract(actor(["policy_operator"]), { contract, input_schema: { type: "object" }, output_schema: { type: "boolean" } });
  assert.equal(captured.tenantId, "tenant-a");
  assert.equal(captured.principalId, "operator-a");
  assert.equal(captured.contract.tenant_id, "tenant-a");
  assert.match(captured.contract.input_schema_digest, /^sha256:[0-9a-f]{64}$/);
  assert.match(captured.digest, /^sha256:[0-9a-f]{64}$/);
});

test("registration rejects tenant or actor spoofing, forged qualification, and non-operator roles before storage", async () => {
  let writes = 0;
  const service = new DecisionInventoryService({ listContracts: async () => [], listProviders: async () => [],
    registerContract: async () => { writes++; }, registerProvider: async () => { writes++; } });
  const principal = actor(["policy_operator"]);
  assert.throws(() => service.registerContract(actor(["console_reader"]), {}), { message: "FORBIDDEN" });
  assert.throws(() => service.registerContract(principal, { tenant_id: "tenant-b", contract: {}, input_schema: {}, output_schema: {} }), /DECISION_INVENTORY_INVALID/);
  assert.throws(() => service.registerProvider(principal, { provider_id: "vendor", model: "x", version: "1", lifecycle: "ACTIVE", evaluation: { qualificationPass: true } }), /DECISION_INVENTORY_INVALID/);
  assert.equal(writes, 0);
});

test("provider registration has no caller-controlled lifecycle or evaluation evidence", async () => {
  let captured;
  const service = new DecisionInventoryService({ listContracts: async () => [], listProviders: async () => [],
    registerContract: async () => {}, registerProvider: async (value) => { captured = value; } });
  await service.registerProvider(actor(["policy_operator"]), { provider_id: "local-model", model: "fixture", version: "v1",
    deployment: "LOCAL", supported_output_types: ["binary"], max_context_bytes: 1024, contract_refs: [] });
  assert.equal(captured.provider.lifecycle, "UNQUALIFIED");
  assert.equal("evaluation_report" in captured.provider, false);
  assert.deepEqual(captured.contractRefs, []);
});
