import assert from "node:assert/strict";
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { Pool } from "pg";
import { test } from "node:test";
import { OpaCompiler, PolicyLifecycle, RustLocalPolicySigner } from "../dist/policy-lifecycle.js";
import { OperationalConsoleService } from "../dist/operations.js";
import { PostgresOperationalStore } from "../dist/operational-postgres-store.js";
import { PostgresPolicyStore } from "../dist/postgres-store.js";

const root = new URL("../../../", import.meta.url).pathname;
const source = readFileSync(`${root}enforcement/policy/policy/veraxiv.rego`, "utf8");
const file = [{ path: "policy/veraxiv.rego", source }];
const digest = (bytes) => `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
const canonical = (value) => Array.isArray(value) ? `[${value.map(canonical).join(",")}]`
  : value && typeof value === "object" ? `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}` : JSON.stringify(value);
const objectDigest = (kind, value) => digest(Buffer.concat([Buffer.from(`veraxiv:${kind}:v1\0`), Buffer.from(canonical(value))]));
function cryptoKey(seedByte) {
  const seed = Buffer.from([...Array(32)].map((_, index) => seedByte + index));
  const privateKey = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(privateKey).export({ format: "der", type: "spki" }).subarray(-32);
  return { privateKey, publicKey: publicKey.toString("base64url") };
}
const signEnvelope = (kind, payload, privateKey) => ({ payload, signature: sign(null, Buffer.concat([Buffer.from(`veraxiv:${kind}:v1\0`), Buffer.from(canonical(payload))]), privateKey).toString("base64url") });
const actor = (tenantId, principalId, role) => ({ tenantId, principalId, roles: new Set([role]) });
const actorsFor = (tenant) => {
  const suffix = tenant.slice(-1);
  return {
    author: actor(tenant, `author-${suffix}`, "policy_author"),
    reviewer: actor(tenant, `reviewer-${suffix}`, "policy_reviewer"),
    publisher: actor(tenant, `publisher-${suffix}`, "policy_publisher"),
    operator: actor(tenant, `operator-${suffix}`, "policy_operator"),
  };
};
const input = { valid: true, scope: { allowed: true }, signals: { mandatory_available: true }, evidence: { ready: true }, approval: { required: false }, pending: false };
const budgets = { allowed_clock_skew_ms: 1000, approval_ttl_ms: 60000, convergence_deadline_ms: 10000, decision_ttl_ms: 5000, evidence_ttl_ms: 60000, max_attempts: 3, provider_deadline_ms: 1000, signal_ttl_ms: 60000 };
class TestOnlySigner {
  async sign(kind, payload) {
    const bytes = Buffer.from(JSON.stringify({ test_only: true, kind, payload }));
    return { bytes, digest: digest(bytes) };
  }
}
function pool() {
  return new Pool({ host: process.env.PGHOST, port: Number(process.env.PGPORT), user: process.env.PGUSER, database: process.env.PGDATABASE, max: 4, connectionTimeoutMillis: 3000 });
}
function service(store, signer = new TestOnlySigner()) {
  const lifecycle = new PolicyLifecycle(store, new OpaCompiler(`${root}.tools/opa/opa`, "1.12.2"), signer);
  return lifecycle;
}
function realSigner(t) {
  const directory = mkdtempSync(join(tmpdir(), "veraxiv-s15-db-signer-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const key = (seed) => {
    const privateDer = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
    const privateKey = createPrivateKey({ key: privateDer, format: "der", type: "pkcs8" });
    const publicDer = createPublicKey(privateKey).export({ format: "der", type: "spki" });
    return { seed: seed.toString("base64url"), publicKey: Buffer.from(publicDer).subarray(-32).toString("base64url") };
  };
  const bundle = key(Buffer.from([...Array(32)].map((_, i) => 11 + i)));
  const activation = key(Buffer.from([...Array(32)].map((_, i) => 61 + i)));
  const config = join(directory, "signer.json");
  writeFileSync(config, JSON.stringify({ tenant_id: "tenant-a", issuer: "issuer-a", bundle_key_id: "bundle-key", bundle_seed: bundle.seed, activation_key_id: "activation-key", activation_seed: activation.seed, not_before: "2026-10-06T00:00:00.000Z", not_after: "2027-10-07T00:00:00.000Z" }), { mode: 0o600, flag: "wx" });
  const verifierConfig = (kind) => {
    const isActivation = kind === "policy-activation";
    const publicKey = isActivation ? activation.publicKey : bundle.publicKey;
    const path = join(directory, `verify-${kind}.json`);
    writeFileSync(path, JSON.stringify({ expected_kind: kind, trusted_tenant: "tenant-a", p256_enabled: false, keys: [{ tenant_id: "tenant-a", issuer: "issuer-a", kind, key_id: isActivation ? "activation-key" : "bundle-key", algorithm: "Ed25519", public_key: publicKey, not_before: "2026-10-06T00:00:00.000Z", not_after: "2027-10-07T00:00:00.000Z", retired_at: null, invalid_from: null, entire_history_invalid: false }] }), { mode: 0o600, flag: "wx" });
    return path;
  };
  const verify = (kind, bytes) => spawnSync(process.env.VERAXIV_CRYPTO_VERIFY_BIN, [verifierConfig(kind)], { input: Buffer.from(bytes), encoding: "buffer", timeout: 5000, maxBuffer: 1_048_576, env: { PATH: process.env.PATH ?? "/usr/bin:/bin", LANG: "C", LC_ALL: "C" } });
  return { signer: new RustLocalPolicySigner(process.env.VERAXIV_CONTROL_SIGNER_BIN, config), verify, bundlePublicKey: bundle.publicKey };
}
async function reviewed(lifecycle, bundleId, users) {
  let record = await lifecycle.createDraft(users.author, file, bundleId, "1.12.2");
  record = await lifecycle.test(users.author, record.id);
  record = await lifecycle.simulate(users.author, record.id);
  return lifecycle.review(users.reviewer, record.id, "APPROVE");
}
async function context(client, tenant) {
  await client.query("BEGIN");
  await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)", [tenant]);
}

test("Postgres persistence survives store restart and RLS hides another tenant", async (t) => {
  const users = actorsFor("tenant-a");
  const db = pool();
  t.after(() => db.end());
  const store = new PostgresPolicyStore(db);
  const signing = realSigner(t);
  await store.addCase("tenant-a", { id: "history-a", input, previousOutcome: "DENY" });
  const lifecycle = service(store, signing.signer);
  const policyInventory = await lifecycle.list(actor("tenant-a", "operator-a", "console_reader"));
  assert.equal(policyInventory.length, 0);
  const record = await reviewed(lifecycle, "persistent", users);
  const published = await lifecycle.publish(users.publisher, record.id, { issuer: "issuer-a", bundleKeyId: "bundle-key", activationKeyId: "activation-key", algorithm: "Ed25519", now: "2026-10-07T00:00:00.000Z", budgets });
  await lifecycle.activate(users.operator, published.id, "CANARY");
  await lifecycle.activate(users.operator, published.id, "ACTIVE");
  const distribution = await lifecycle.distribute(users.operator, published.id, published.bundle.digest, 1);
  assert.equal((await lifecycle.list(actor("tenant-a", "operator-a", "console_reader"))).length, 1);
  assert.equal(objectDigest("policy-bundle", JSON.parse(Buffer.from(distribution.bundle).toString("utf8")).payload), published.bundle.digest);
  assert.equal(digest(distribution.bundle), published.bundle.envelopeDigest);
  assert.equal(signing.verify("policy-bundle", distribution.bundle).status, 0);
  assert.equal(signing.verify("policy-activation", distribution.activation).status, 0);
  const readAsOther = await store.get("tenant-e", published.id);
  assert.equal(readAsOther, undefined);
  const client = await db.connect();
  try {
    await context(client, "tenant-e");
    const hidden = await client.query("SELECT count(*)::int AS count FROM vrx_control.policy_records");
    assert.equal(hidden.rows[0].count, 0);
    await client.query("ROLLBACK");
    await context(client, "tenant-a");
    const policyAudit = await client.query("SELECT actor_principal_id,object_id,object_version,operation,next_stage FROM vrx_control.policy_audit WHERE object_id=$1 ORDER BY occurred_at", [published.id]);
    assert.deepEqual(policyAudit.rows.map((row) => [row.actor_principal_id, row.object_id, Number(row.object_version), row.operation, row.next_stage]), [
      ["author-a", published.id, 1, "CREATE_DRAFT", "DRAFT"], ["author-a", published.id, 1, "TEST_POLICY", "TESTED"],
      ["author-a", published.id, 1, "SIMULATE_POLICY", "SIMULATED"], ["reviewer-a", published.id, 1, "REVIEW_POLICY", "REVIEWED"],
      ["publisher-a", published.id, 1, "PUBLISH_POLICY", "PUBLISHED"], ["operator-a", published.id, 1, "SET_CANARY", "CANARY"],
      ["operator-a", published.id, 1, "SET_ACTIVE", "ACTIVE"],
    ]);
    const executionPolicy = await client.query("SELECT bundle_digest,generation,status FROM vrx_execution.policy_activation WHERE tenant_id='tenant-a'");
    assert.deepEqual(executionPolicy.rows, [{ bundle_digest: published.bundle.digest, generation: "1", status: "active" }]);
    await assert.rejects(client.query("UPDATE vrx_control.policy_audit SET operation='SET_ACTIVE' WHERE object_id=$1", [published.id]));
    await client.query("ROLLBACK");
  } finally { client.release(); }
  const restarted = new PostgresPolicyStore(db);
  const persisted = await restarted.get("tenant-a", published.id);
  assert.equal(persisted.stage, "ACTIVE");
  assert.equal(persisted.bundle.digest, published.bundle.digest);
  assert.equal(await restarted.generation("tenant-a"), 1);
});

test("concurrent publishers serialize activation generation and never fork generation one", async (t) => {
  const users = actorsFor("tenant-b");
  const db = pool();
  t.after(() => db.end());
  const store = new PostgresPolicyStore(db);
  await store.addCase("tenant-b", { id: "history-race", input, previousOutcome: "DENY" });
  const lifecycle = service(store);
  const [first, second] = await Promise.all([reviewed(lifecycle, "race-a", users), reviewed(lifecycle, "race-b", users)]);
  const results = await Promise.allSettled([
    lifecycle.publish(users.publisher, first.id, { issuer: "issuer-a", bundleKeyId: "bundle-key", activationKeyId: "activation-key", algorithm: "Ed25519", now: "2026-10-07T00:00:00.000Z", budgets }),
    lifecycle.publish(users.publisher, second.id, { issuer: "issuer-a", bundleKeyId: "bundle-key", activationKeyId: "activation-key", algorithm: "Ed25519", now: "2026-10-07T00:00:00.000Z", budgets }),
  ]);
  assert.equal(results.filter((result) => result.status === "fulfilled").length, 1);
  assert.equal(results.filter((result) => result.status === "rejected").length, 1);
  assert.equal(await store.generation("tenant-b"), 1);
});

test("older policy activation cannot roll Rust execution authority back from a newer generation", async (t) => {
  const users = actorsFor("tenant-c");
  const db = pool();
  t.after(() => db.end());
  const store = new PostgresPolicyStore(db);
  const lifecycle = service(store);
  await store.addCase("tenant-c", { id: "history-policy-rollback", input, previousOutcome: "DENY" });
  const firstDraft = await reviewed(lifecycle, "generation-one", users);
  const first = await lifecycle.publish(users.publisher, firstDraft.id, { issuer: "issuer-a", bundleKeyId: "bundle-key", activationKeyId: "activation-key", algorithm: "Ed25519", now: "2026-10-07T00:00:00.000Z", budgets });
  await lifecycle.activate(users.operator, first.id, "CANARY");
  const secondDraft = await reviewed(lifecycle, "generation-two", users);
  const second = await lifecycle.publish(users.publisher, secondDraft.id, { issuer: "issuer-a", bundleKeyId: "bundle-key", activationKeyId: "activation-key", algorithm: "Ed25519", now: "2026-10-07T00:00:00.000Z", budgets });
  await lifecycle.activate(users.operator, second.id, "CANARY");
  await lifecycle.activate(users.operator, second.id, "ACTIVE");

  await assert.rejects(lifecycle.activate(users.operator, first.id, "ACTIVE"), /EXECUTION_POLICY_ACTIVATION_CONFLICT/);
  assert.equal((await store.get("tenant-c", first.id)).stage, "CANARY", "failed execution authority update rolls back the control stage");
  assert.equal((await store.get("tenant-c", second.id)).stage, "ACTIVE");
  const client = await db.connect();
  try {
    await context(client, "tenant-c");
    const head = await client.query("SELECT bundle_digest,generation FROM vrx_execution.policy_activation WHERE tenant_id='tenant-c'");
    assert.deepEqual(head.rows, [{ bundle_digest: second.bundle.digest, generation: "2" }]);
    await client.query("ROLLBACK");
  } finally { client.release(); }
});

test("database triggers reject rewrite/delete of published bundles and history", async (t) => {
  const users = actorsFor("tenant-c");
  const db = pool();
  t.after(() => db.end());
  const store = new PostgresPolicyStore(db);
  await store.addCase("tenant-c", { id: "history-immutable", input, previousOutcome: "DENY" });
  const lifecycle = service(store);
  const reviewedRecord = await reviewed(lifecycle, "immutable", users);
  const published = await lifecycle.publish(users.publisher, reviewedRecord.id, { issuer: "issuer-a", bundleKeyId: "bundle-key", activationKeyId: "activation-key", algorithm: "Ed25519", now: "2026-10-07T00:00:00.000Z", budgets });
  const client = await db.connect();
  try {
    await context(client, "tenant-c");
    await assert.rejects(client.query("UPDATE vrx_control.policy_records SET bundle_digest=$1 WHERE policy_id=$2", [`sha256:${"a".repeat(64)}`, published.id]));
    await client.query("ROLLBACK");
    await context(client, "tenant-c");
    await assert.rejects(client.query("DELETE FROM vrx_control.policy_records WHERE policy_id=$1", [published.id]));
    await client.query("ROLLBACK");
    await context(client, "tenant-c");
    await assert.rejects(client.query("UPDATE vrx_control.historical_cases SET previous_outcome='ALLOW' WHERE case_id='history-immutable'"));
    await client.query("ROLLBACK");
  } finally { client.release(); }
});

test("activation generation compare-and-swap rolls back if published record write fails", async (t) => {
  const users = actorsFor("tenant-d");
  const db = pool();
  t.after(() => db.end());
  const store = new PostgresPolicyStore(db);
  await store.addCase("tenant-d", { id: "history-atomic", input, previousOutcome: "DENY" });
  const lifecycle = service(store);
  const reviewedRecord = await reviewed(lifecycle, "atomic", users);
  const published = await lifecycle.publish(users.publisher, reviewedRecord.id, { issuer: "issuer-a", bundleKeyId: "bundle-key", activationKeyId: "activation-key", algorithm: "Ed25519", now: "2026-10-07T00:00:00.000Z", budgets });
  await assert.rejects(store.publish({ ...published, activationGeneration: 2 }, 1, { actorPrincipalId: users.publisher.principalId, operation: "PUBLISH_POLICY", previousStage: "REVIEWED", occurredAt: "2026-10-07T00:00:00.000Z" }));
  assert.equal(await store.generation("tenant-d"), 1);
});

test("operational projections are tenant isolated and incident transitions audit exact versions atomically", async (t) => {
  const db = pool();
  t.after(() => db.end());
  const store = new PostgresOperationalStore(db);
  const service = new OperationalConsoleService(store, () => "2026-10-07T00:10:00.000Z");
  const ingestion = actor("tenant-a", "publisher-a", "operational_ingestor");
  const responder = actor("tenant-a", "reviewer-a", "incident_responder");
  const reader = actor("tenant-a", "operator-a", "console_reader");
  const snapshot = {
    tenantId: "tenant-a", actionId: "db-action-1", version: 1, principalId: "agent-a", agentInstanceId: "run-1",
    actionDigest: `sha256:${"c".repeat(64)}`, riskTier: "R4", decision: "ALLOW", reasonCodes: ["POLICY_MATCH"],
    execution: "EXECUTED", reconciliation: "DRIFT_DETECTED", assurance: "MANAGED_EXECUTION",
    receiptStatus: "ISSUED", logStatus: "COMMITTED", expectedState: { revision: "rev-42" }, observedState: { revision: "rev-41" },
    observedAt: "2026-10-07T00:09:00.000Z",
  };
  const incident = await service.ingestVerifiedAction(ingestion, snapshot);
  assert.equal(incident.status, "OPEN");
  assert.equal((await service.actions(reader))[0].agentInstanceId, "run-1");
  const agents = await service.agents(reader);
  assert.equal(agents.length, 1);
  assert.deepEqual([agents[0].agentId, agents[0].agentPrincipalId, agents[0].instanceId, agents[0].ownerPrincipalId], ["agent-a", "agent-a", "instance-a", "author-a"]);
  assert.deepEqual((await service.delegations(reader)).map((node) => node.kind), ["ceiling", "grant", "root"]);
  const approvals = await service.approvals(reader);
  assert.equal(approvals.length, 1);
  assert.deepEqual([approvals[0].approvalId, approvals[0].reviewerPrincipalId, approvals[0].disposition, approvals[0].signatureStatus], ["approval-a", "reviewer-a", "APPROVED", "NOT_CONFIGURED"]);
  assert.deepEqual(await service.approvals(actor("tenant-e", "operator-e", "console_reader")), []);
  const priorEvidenceVerifier = process.env.VERAXIV_RECEIPT_VERIFY_BIN;
  const priorEvidenceTrust = process.env.VERAXIV_RECEIPT_TRUST_CONFIG;
  delete process.env.VERAXIV_RECEIPT_VERIFY_BIN;
  delete process.env.VERAXIV_RECEIPT_TRUST_CONFIG;
  try {
    const evidence = await service.evidence(reader, "receipt-a");
    assert.equal(evidence.length, 1);
    assert.deepEqual([evidence[0].receiptId, evidence[0].actionId, evidence[0].treeSize, evidence[0].status], ["receipt-a", "deploy-a", 1, "NOT_CONFIGURED"]);
    assert.deepEqual(await service.evidence(actor("tenant-e", "operator-e", "console_reader"), "receipt-a"), []);
  } finally {
    if (priorEvidenceVerifier !== undefined) process.env.VERAXIV_RECEIPT_VERIFY_BIN = priorEvidenceVerifier;
    if (priorEvidenceTrust !== undefined) process.env.VERAXIV_RECEIPT_TRUST_CONFIG = priorEvidenceTrust;
  }
  assert.deepEqual(await service.agents(actor("tenant-e", "operator-e", "console_reader")), []);
  assert.deepEqual(await service.delegations(actor("tenant-e", "operator-e", "console_reader")), []);
  await assert.rejects(service.incident(actor("tenant-e", "author-e", "console_reader"), incident.id), /NOT_FOUND/);
  const acknowledged = await service.acknowledge(responder, incident.id, 1);
  assert.equal(acknowledged.version, 2);
  await assert.rejects(service.acknowledge(responder, incident.id, 1));
  const resolved = await service.resolve(responder, incident.id, 2, "TARGET_RESTORED");
  assert.equal(resolved.version, 3);
  const client = await db.connect();
  try {
    await context(client, "tenant-a");
    const audit = await client.query("SELECT object_id,object_version,operation FROM vrx_control.operational_audit ORDER BY object_version");
    assert.deepEqual(audit.rows.map((row) => [row.object_id, Number(row.object_version), row.operation]), [[incident.id, 1, "OPEN"], [incident.id, 2, "ACKNOWLEDGE"], [incident.id, 3, "RESOLVE"]]);
    await assert.rejects(client.query("UPDATE vrx_control.action_snapshots SET snapshot='{}'::jsonb WHERE action_id='db-action-1'"));
    await client.query("ROLLBACK");
    await context(client, "tenant-a");
    await assert.rejects(client.query("UPDATE vrx_control.operational_audit SET operation='RESOLVE' WHERE object_id=$1", [incident.id]));
    await client.query("ROLLBACK");
    await context(client, "tenant-a");
    await assert.rejects(client.query("UPDATE vrx_approval.approvals SET disposition='DENIED' WHERE approval_id='approval-a'"));
    await client.query("ROLLBACK");
  } finally { client.release(); }
  assert.deepEqual(await store.listActions("tenant-e"), []);
});

test("exact receipt disclosure retrieves tenant action and policy artifacts", async (t) => {
  const db = pool();
  const seedDb = new Pool({ host: process.env.PGHOST, port: Number(process.env.PGPORT), user: process.env.PGMIGRATOR ?? "s15_migrator", database: process.env.PGDATABASE, max: 1 });
  t.after(() => Promise.all([db.end(), seedDb.end()]));
  const policyStore = new PostgresPolicyStore(db);
  const lifecycle = service(policyStore);
  const users = actorsFor("tenant-a");
  const draft = await reviewed(lifecycle, "receipt-artifact-policy", users);
  const published = await lifecycle.publish(users.publisher, draft.id, {
    issuer: "issuer-a", bundleKeyId: "bundle-key", activationKeyId: "activation-key", algorithm: "Ed25519",
    now: "2026-10-07T00:00:00.000Z", budgets,
  });
  const actionId = "receipt-action";
  const actionDigest = `sha256:${"e".repeat(64)}`;
  const intent = { schema_version: "1.0", kind: "action-intent", tenant_id: "tenant-a", action_id: actionId };
  const decision = { payload: { schema_version: "1.0", kind: "policy-decision", tenant_id: "tenant-a", issuer: "issuer-a", key_id: "decision-key", algorithm: "Ed25519", issued_at: "2026-10-07T00:00:00.000Z", decision_id: "decision-detail", action_id: actionId, action_digest: actionDigest, outcome: "ALLOW", risk_tier: "R2", reason_codes: [] }, signature: "unverified-fixture" };
  const decisionDigest = digest(Buffer.from(canonical(decision)));
  await seedDb.query(
    `INSERT INTO vrx_execution.actions
      (tenant_id,action_id,principal_id,intent,action_digest,decision_envelope,decision_digest,policy_bundle_digest,activation_generation,
       adapter_id,adapter_version,audience,target_digest,precondition_digest,required_task_ids,created_at,expires_at)
     VALUES('tenant-a',$1,'author-a',$2::jsonb,$3,$8::jsonb,$4,$5,1,'adapter.local','1.0.0','veraxiv-runner',$6,$7,ARRAY['task-a'],
       '2026-10-07T00:00:00Z','2026-10-07T00:05:00Z')`,
    [actionId, JSON.stringify(intent), actionDigest, decisionDigest, published.bundle.digest, `sha256:${"1".repeat(64)}`, `sha256:${"2".repeat(64)}`, JSON.stringify(decision)],
  );
  const evidenceEnvelope = { payload: { schema_version: "1.0", kind: "evidence-record", tenant_id: "tenant-a", evidence_id: "evidence-detail", related_actions: [actionId] }, signature: "unverified-fixture" };
  await seedDb.query(
    "INSERT INTO vrx_evidence.records(tenant_id,evidence_id,content_digest,record_digest,envelope,availability,created_at) VALUES('tenant-a','evidence-detail',$1,$2,$3,'AVAILABLE',1791360000000)",
    [`sha256:${"3".repeat(64)}`, `sha256:${"4".repeat(64)}`, JSON.stringify(evidenceEnvelope)],
  );
  const evidenceRoot = `sha256:${"9".repeat(64)}`;
  const receipt = { payload: { tenant_id: "tenant-a", receipt_id: "receipt-detail", action_id: actionId, action_digest: actionDigest, decision_digest: decisionDigest, policy_bundle_digest: published.bundle.digest, evidence_root: evidenceRoot }, signature: "unverified-fixture" };
  const receiptBytes = Buffer.from(JSON.stringify(receipt));
  const leafHash = createHash("sha256").update(Buffer.concat([Buffer.from([0]), receiptBytes])).digest("hex");
  const checkpoint = { payload: { tenant_id: "tenant-a", kind: "log-checkpoint", log_id: "log-detail", tree_size: 1, root_hash: `sha256:${leafHash}` }, signature: "unverified-fixture" };
  await seedDb.query("INSERT INTO vrx_log.logs(tenant_id,log_id) VALUES('tenant-a','log-detail')");
  await seedDb.query(
    "INSERT INTO vrx_log.entries(tenant_id,log_id,tree_size,receipt_id,receipt_digest,envelope,leaf_hash) VALUES('tenant-a','log-detail',1,'receipt-detail',$1,$2,$3)",
    [`sha256:${createHash("sha256").update(receiptBytes).digest("hex")}`, receiptBytes, `sha256:${leafHash}`],
  );
  await seedDb.query(
    "INSERT INTO vrx_log.checkpoints(tenant_id,log_id,tree_size,root_hash,envelope) VALUES('tenant-a','log-detail',1,$1,$2)",
    [`sha256:${leafHash}`, Buffer.from(JSON.stringify(checkpoint))],
  );

  const operational = new OperationalConsoleService(new PostgresOperationalStore(db));
  const reader = actor("tenant-a", "operator-a", "console_reader");
  const disclosed = await operational.evidence(reader, "receipt-detail");
  assert.equal(disclosed.length, 1);
  assert.deepEqual(disclosed[0].bundle.action, intent);
  assert.deepEqual(disclosed[0].bundle.decision, decision);
  assert.deepEqual(disclosed[0].bundle.policy, JSON.parse(Buffer.from(published.bundle.bytes).toString("utf8")));
  assert.deepEqual(disclosed[0].bundle.evidence, [evidenceEnvelope]);
  assert.equal("bundle" in (await operational.evidence(reader))[0], false);
  assert.deepEqual(await operational.evidence(actor("tenant-b", "operator-b", "console_reader"), "receipt-detail"), []);
});

test("verified receipt import derives an audited tenant action and opens drift once", async (t) => {
  const db = pool();
  const seedDb = new Pool({ host: process.env.PGHOST, port: Number(process.env.PGPORT), user: process.env.PGMIGRATOR ?? "s15_migrator", database: process.env.PGDATABASE, max: 1 });
  const priorEnv = Object.fromEntries(["VERAXIV_RECEIPT_VERIFY_BIN", "VERAXIV_RECEIPT_TRUST_CONFIG", "VERAXIV_DECISION_VERIFY_BIN", "VERAXIV_DECISION_TRUST_CONFIG"].map((key) => [key, process.env[key]]));
  const directory = mkdtempSync(join(tmpdir(), "veraxiv-receipt-import-"));
  t.after(() => Promise.all([db.end(), seedDb.end()]));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  t.after(() => { for (const [key, value] of Object.entries(priorEnv)) { if (value === undefined) delete process.env[key]; else process.env[key] = value; } });

  const policySigner = realSigner(t);
  const policyStore = new PostgresPolicyStore(db);
  const lifecycle = service(policyStore, policySigner.signer);
  const users = actorsFor("tenant-a");
  const draft = await reviewed(lifecycle, "verified-receipt-import", users);
  const published = await lifecycle.publish(users.publisher, draft.id, {
    issuer: "issuer-a", bundleKeyId: "bundle-key", activationKeyId: "activation-key", algorithm: "Ed25519",
    now: "2026-10-07T00:00:00.000Z", budgets,
  });

  const actorPrincipalId = "collector-a";
  await seedDb.query("INSERT INTO vrx_identity.principals(tenant_id,organization_id,principal_id,principal_type) VALUES('tenant-a','org-a',$1,'human')", [actorPrincipalId]);
  const actionId = "receipt-import-action";
  const intent = {
    schema_version: "1.0", kind: "action-intent", tenant_id: "tenant-a", organization_id: "org-a", principal_id: "agent-a",
    action_id: actionId, action_type: "local.conformance", normalizer_id: "local-conformance", normalizer_version: "1.0",
    resource: { provider: "local", type: "conformance", id: "target-a", environment: "sandbox" },
    parameters: { content_digest: `sha256:${"7".repeat(64)}` }, task_refs: [], artifact_refs: [], context_refs: [],
    delegation_chain: [{ id: "grant-a", digest: `sha256:${"8".repeat(64)}` }], idempotency_key: "receipt-import-key",
    created_at: "2026-10-07T00:00:00.000Z", expires_at: "2026-10-08T00:00:00.000Z",
  };
  const actionDigest = objectDigest("action-intent", intent);
  const decisionKey = cryptoKey(101);
  const receiptKey = cryptoKey(151);
  const logKey = cryptoKey(201);
  const issuedAt = "2026-10-07T00:00:00.000Z";
  const emptyEvidenceRoot = digest(Buffer.alloc(0));
  const decisionPayload = {
    schema_version: "1.0", kind: "policy-decision", tenant_id: "tenant-a", issuer: "decision-issuer", key_id: "decision-key", algorithm: "Ed25519", issued_at: issuedAt,
    decision_id: "decision-import", action_id: actionId, action_digest: actionDigest, activation_generation: 1, delegation_generation: 0,
    delegation_state_digest: `sha256:${"9".repeat(64)}`, evidence_root: emptyEvidenceRoot, expires_at: "2026-10-07T00:05:00.000Z",
    matched_rules: [], nonce: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", outcome: "ALLOW", policy_bundle_digest: published.bundle.digest,
    principal_id: "agent-a", reason_codes: [], required_obligations: [], risk_tier: "R3", signal_refs: [],
  };
  const decision = signEnvelope("policy-decision", decisionPayload, decisionKey.privateKey);
  const decisionDigest = digest(Buffer.from(canonical(decision)));
  await seedDb.query(
    `INSERT INTO vrx_execution.actions
      (tenant_id,action_id,principal_id,intent,action_digest,decision_envelope,decision_digest,policy_bundle_digest,activation_generation,
       adapter_id,adapter_version,audience,target_digest,precondition_digest,required_task_ids,created_at,expires_at)
     VALUES('tenant-a',$1,'agent-a',$2::jsonb,$3,$4::jsonb,$5,$6,1,'adapter.local','1.0.0','veraxiv-runner',$7,$8,ARRAY['task-import'],
       '2026-10-07T00:00:00Z','2026-10-07T00:05:00Z')`,
    [actionId, JSON.stringify(intent), actionDigest, JSON.stringify(decision), decisionDigest, published.bundle.digest, `sha256:${"1".repeat(64)}`, `sha256:${"2".repeat(64)}`],
  );

  const receiptId = "receipt-import-1";
  const receipt = signEnvelope("execution-receipt", {
    schema_version: "1.0", kind: "execution-receipt", tenant_id: "tenant-a", issuer: "receipt-issuer", key_id: "receipt-key", algorithm: "Ed25519", issued_at: issuedAt,
    receipt_id: receiptId, action_id: actionId, action_digest: actionDigest, decision_id: decisionPayload.decision_id, decision_digest: decisionDigest,
    principal_id: "agent-a", delegation_digest: `sha256:${"6".repeat(64)}`, policy_bundle_digest: published.bundle.digest,
    evidence_root: emptyEvidenceRoot, adapter_id: "adapter.local", adapter_version: "1.0.0", actual_capability: "L4",
    assurance: "MANAGED_EXECUTION_WITH_RECONCILIATION", execution_status: "EXECUTED", reconciliation_status: "DRIFT_DETECTED",
    approval_refs: [], delegation_refs: [], reason_codes: [],
    pre_state: { id: "state-before", digest: `sha256:${"4".repeat(64)}` }, post_state: { id: "state-after", digest: `sha256:${"5".repeat(64)}` },
  }, receiptKey.privateKey);
  const receiptBytes = Buffer.from(canonical(receipt));
  const leafHash = createHash("sha256").update(Buffer.concat([Buffer.from([0]), receiptBytes])).digest("hex");
  const checkpoint = signEnvelope("log-checkpoint", {
    schema_version: "1.0", kind: "log-checkpoint", tenant_id: "tenant-a", issuer: "log-issuer", key_id: "log-key", algorithm: "Ed25519", issued_at: issuedAt,
    timestamp: issuedAt, log_id: "log-import", tree_size: 1, root_hash: `sha256:${leafHash}`,
  }, logKey.privateKey);
  await seedDb.query("INSERT INTO vrx_log.logs(tenant_id,log_id) VALUES('tenant-a','log-import')");
  await seedDb.query(
    "INSERT INTO vrx_log.entries(tenant_id,log_id,tree_size,receipt_id,receipt_digest,envelope,leaf_hash) VALUES('tenant-a','log-import',1,$1,$2,$3,$4)",
    [receiptId, digest(receiptBytes), receiptBytes, `sha256:${leafHash}`],
  );
  await seedDb.query(
    "INSERT INTO vrx_log.checkpoints(tenant_id,log_id,tree_size,root_hash,envelope) VALUES('tenant-a','log-import',1,$1,$2)",
    [`sha256:${leafHash}`, Buffer.from(canonical(checkpoint))],
  );

  const trustKey = (kind, keyId, issuer, publicKey) => ({ tenant_id: "tenant-a", issuer, kind, key_id: keyId, algorithm: "Ed25519", public_key: publicKey,
    not_before: "2026-10-06T00:00:00.000Z", not_after: "2027-10-08T00:00:00.000Z", retired_at: null, invalid_from: null, entire_history_invalid: false });
  const receiptTrust = join(directory, "receipt-trust.json");
  const decisionTrust = join(directory, "decision-trust.json");
  writeFileSync(receiptTrust, JSON.stringify({ tenant_id: "tenant-a", p256_enabled: false, require_transparency: true, keys: [
    trustKey("execution-receipt", "receipt-key", "receipt-issuer", receiptKey.publicKey),
    trustKey("log-checkpoint", "log-key", "log-issuer", logKey.publicKey),
    trustKey("policy-bundle", "bundle-key", "issuer-a", policySigner.bundlePublicKey),
  ] }), { mode: 0o600, flag: "wx" });
  writeFileSync(decisionTrust, JSON.stringify({ expected_kind: "policy-decision", trusted_tenant: "tenant-a", p256_enabled: false,
    keys: [trustKey("policy-decision", "decision-key", "decision-issuer", decisionKey.publicKey)] }), { mode: 0o600, flag: "wx" });
  process.env.VERAXIV_RECEIPT_VERIFY_BIN = `${root}enforcement/receipt-verifier/target/debug/veraxiv-receipt-verify`;
  process.env.VERAXIV_RECEIPT_TRUST_CONFIG = receiptTrust;
  process.env.VERAXIV_DECISION_VERIFY_BIN = process.env.VERAXIV_CRYPTO_VERIFY_BIN;
  process.env.VERAXIV_DECISION_TRUST_CONFIG = decisionTrust;

  const store = new PostgresOperationalStore(db);
  const operational = new OperationalConsoleService(store);
  const importer = actor("tenant-a", actorPrincipalId, "operational_ingestor");
  const verifiedRecord = (await store.listEvidence("tenant-a", receiptId, 1))[0];
  assert.equal(verifiedRecord?.status, "VERIFIED_UNDER_POLICY", JSON.stringify({ checks: verifiedRecord?.checks, diagnostics: verifiedRecord?.diagnostics }));
  const outcomes = await Promise.all([operational.importReceipt(importer, receiptId), operational.importReceipt(importer, receiptId)]);
  assert.deepEqual(outcomes.map((item) => item.status).sort(), ["ALREADY_IMPORTED", "IMPORTED"]);
  const actions = await store.listActions("tenant-a");
  const importedAction = actions.find((item) => item.actionId === actionId);
  assert.ok(importedAction);
  assert.deepEqual([importedAction.actionId, importedAction.principalId, importedAction.riskTier, importedAction.decision, importedAction.reconciliation],
    [actionId, "agent-a", "R3", "ALLOW", "DRIFT_DETECTED"]);
  assert.deepEqual([importedAction.sourceReceiptId, importedAction.sourceReceiptDigest, importedAction.expectedState, importedAction.observedState],
    [receiptId, digest(receiptBytes), receipt.payload.pre_state, receipt.payload.post_state]);
  const incidents = await store.listIncidents("tenant-a");
  const importedIncident = incidents.find((item) => item.actionId === actionId);
  assert.ok(importedIncident);
  assert.deepEqual([importedIncident.actionId, importedIncident.status, importedIncident.expectedState, importedIncident.observedState],
    [actionId, "OPEN", receipt.payload.pre_state, receipt.payload.post_state]);
  assert.equal((await store.listActions("tenant-b")).some((item) => item.actionId === actionId), false);
  assert.equal((await seedDb.query("SELECT count(*) FROM vrx_control.receipt_imports WHERE tenant_id='tenant-a'")).rows[0].count, "1");
  await assert.rejects(operational.importReceipt(actor("tenant-a", "reader-a", "console_reader"), receiptId), /FORBIDDEN/);
});

test("concurrent policy stage changes cannot write a stale audit transition", async (t) => {
  const users = actorsFor("tenant-e");
  const db = pool();
  t.after(() => db.end());
  const store = new PostgresPolicyStore(db);
  const lifecycle = service(store);
  const draft = await lifecycle.createDraft(users.author, file, "policy-audit-race", "1.12.2");
  const outcomes = await Promise.allSettled([lifecycle.test(users.author, draft.id), lifecycle.test(users.author, draft.id)]);
  const fulfilled = outcomes.filter((item) => item.status === "fulfilled").length;
  assert.ok(fulfilled === 1 || fulfilled === 2, JSON.stringify(outcomes));
  assert.equal(outcomes.filter((item) => item.status === "rejected").length, 2 - fulfilled);
  const client = await db.connect();
  try {
    await context(client, "tenant-e");
    const events = await client.query("SELECT operation,previous_stage,next_stage FROM vrx_control.policy_audit WHERE object_id=$1 ORDER BY occurred_at", [draft.id]);
    const transitions = events.rows.map((row) => [row.operation, row.previous_stage, row.next_stage]);
    assert.deepEqual(transitions[0], ["CREATE_DRAFT", null, "DRAFT"]);
    const testTransitions = transitions.slice(1);
    assert.equal(testTransitions.length, fulfilled);
    assert.equal(testTransitions.filter((row) => row[1] === "DRAFT" && row[2] === "TESTED").length, 1);
    assert.ok(testTransitions.every((row) => row[0] === "TEST_POLICY" && (row[1] === "DRAFT" && row[2] === "TESTED" || row[1] === "TESTED" && row[2] === "TESTED")), JSON.stringify(testTransitions));
    await client.query("ROLLBACK");
  } finally { client.release(); }
});
