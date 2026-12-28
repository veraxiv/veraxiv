import test from "node:test";
import assert from "node:assert/strict";
import { Pool } from "pg";
import { DecisionInventoryService, PostgresDecisionInventoryStore } from "../dist/decision-inventory.js";

const pool = () => new Pool({ host: process.env.PGHOST, port: Number(process.env.PGPORT), user: process.env.PGUSER, database: process.env.PGDATABASE, max: 2, connectionTimeoutMillis: 3000 });
const actor = (tenantId, principalId, ...roles) => ({ tenantId, principalId, roles: new Set(roles) });

test("decision inventory is tenant-scoped, append-only, credential-free, and clearly non-authoritative", async (t) => {
  const db = pool();
  t.after(() => db.end());
  const store = new PostgresDecisionInventoryStore(db);
  const service = new DecisionInventoryService(store);
  const contracts = await service.listContracts(actor("tenant-a", "operator-a", "console_reader"));
  assert.equal(contracts.length, 1);
  assert.deepEqual([contracts[0].contractId, contracts[0].version, contracts[0].schemaVersion, contracts[0].privacyMode], ["proposed_action_scope_match", 1, "1.1", "REDACTED_CLOUD"]);
  assert.match(contracts[0].digest, /^sha256:[0-9a-f]{64}$/);
  assert.match(contracts[0].inputSchemaDigest, /^sha256:[0-9a-f]{64}$/);
  assert.deepEqual(await service.listContracts(actor("tenant-b", "operator-b", "console_reader")), []);
  const providers = await service.listProviders(actor("tenant-a", "operator-a", "console_reader"));
  assert.equal(providers.length, 1);
  assert.equal(providers[0].lifecycle, "OFFLINE_EVALUATION");
  assert.deepEqual(providers[0].contractRefs, [{ contractId: "proposed_action_scope_match", version: 1 }]);
  assert.equal(providers[0].evaluation.qualificationPass, false);
  assert.ok(providers[0].evaluation.qualificationReasons.includes("SYNTHETIC_DATASET_NOT_QUALIFICATION"));
  assert.equal("credentials" in providers[0], false);
  await assert.rejects(db.query("UPDATE vrx_control.decision_provider_inventory SET lifecycle='ACTIVE' WHERE tenant_id='tenant-a'"), /permission denied/);
  const unscoped = await db.query("SELECT * FROM vrx_control.decision_contract_inventory");
  assert.deepEqual(unscoped.rows, []);
});

test("operator registration uses function-only PostgreSQL writes and always creates unqualified provider records", async (t) => {
  const db = pool();
  t.after(() => db.end());
  const service = new DecisionInventoryService(new PostgresDecisionInventoryStore(db));
  const operator = actor("tenant-a", "inventory-operator-a", "policy_operator", "console_reader");
  const contract = { schema_version: "1.1", contract_id: "registration-contract", contract_version: 1,
    dataset_digest: `sha256:${"1".repeat(64)}`, answer_space: ["binary"], semantics: "Signal only, never permission.", privacy_mode: "LOCAL_ONLY",
    minimum_evaluation_samples: 10, max_false_allow_rate: 0.1, max_p95_latency_ms: 250 };
  await service.registerContract(operator, { contract, input_schema: { type: "object", additionalProperties: false }, output_schema: { type: "boolean" } });
  await service.registerProvider(operator, { provider_id: "registration-provider", model: "local-fixture", version: "v1",
    deployment: "LOCAL", supported_output_types: ["binary"], max_context_bytes: 4096,
    contract_refs: [{ contract_id: "registration-contract", version: 1 }] });
  const contracts = await service.listContracts(actor("tenant-a", "operator-a", "console_reader"));
  assert.equal(contracts.find((row) => row.contractId === "registration-contract").registeredBy, "inventory-operator-a");
  const provider = (await service.listProviders(actor("tenant-a", "operator-a", "console_reader"))).find((row) => row.providerId === "registration-provider");
  assert.equal(provider.lifecycle, "UNQUALIFIED");
  assert.deepEqual(provider.contractRefs, [{ contractId: "registration-contract", version: 1 }]);
  await assert.rejects(service.registerProvider(actor("tenant-b", "operator-b", "policy_operator"), { provider_id: "cross-tenant", model: "fixture", version: "v1",
    deployment: "LOCAL", supported_output_types: ["binary"], max_context_bytes: 4096,
    contract_refs: [{ contract_id: "registration-contract", version: 1 }] }));
  await assert.rejects(service.registerProvider(operator, { provider_id: "rollback-provider", model: "fixture", version: "v1",
    deployment: "LOCAL", supported_output_types: ["binary"], max_context_bytes: 4096,
    contract_refs: [{ contract_id: "missing-contract", version: 1 }] }));
  assert.equal((await db.query("SELECT 1 FROM vrx_control.decision_provider_inventory WHERE tenant_id='tenant-a' AND provider_id='rollback-provider'")).rowCount, 0);
  await assert.rejects(service.registerProvider(actor("tenant-a", "operator-a", "policy_operator"), { provider_id: "no-role", model: "fixture", version: "v1",
    deployment: "LOCAL", supported_output_types: ["binary"], max_context_bytes: 4096, contract_refs: [] }), /FORBIDDEN/);
  await assert.rejects(db.query("INSERT INTO vrx_control.decision_provider_inventory(tenant_id,provider_id,model,version,lifecycle,supported_output_types,local_deployment,hosted_deployment,max_context_bytes,registered_by) VALUES('tenant-a','direct-write','m','v1','UNQUALIFIED',ARRAY['binary'],true,false,10,'operator-a')"), /permission denied/);
});
