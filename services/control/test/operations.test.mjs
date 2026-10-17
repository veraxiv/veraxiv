import assert from "node:assert/strict";
import { createServer } from "node:http";
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { once } from "node:events";
import { test } from "node:test";
import { InMemoryOperationalStore, OperationalConsoleService } from "../dist/operations.js";
import { InMemoryPolicyStore, PolicyLifecycle } from "../dist/policy-lifecycle.js";
import { createControlServer } from "../dist/server.js";
import { PostgresOperationalStore } from "../dist/operational-postgres-store.js";
import { DecisionInventoryService } from "../dist/decision-inventory.js";
import { buildInclusionProof, verifyReceiptBundle } from "../dist/evidence.js";

const actor = (tenantId, principalId, ...roles) => ({ tenantId, principalId, roles: new Set(roles) });
const ingest = actor("tenant-a", "collector-a", "operational_ingestor");
const reader = actor("tenant-a", "reader-a", "console_reader");
const responder = actor("tenant-a", "responder-a", "console_reader", "incident_responder");
const snapshot = (overrides = {}) => ({
  tenantId: "tenant-a", actionId: "action-001", version: 1, principalId: "agent-a", agentInstanceId: "run-a",
  actionDigest: `sha256:${"a".repeat(64)}`, riskTier: "R3", decision: "ALLOW", reasonCodes: ["POLICY_MATCH"],
  execution: "EXECUTED", reconciliation: "DRIFT_DETECTED", assurance: "MANAGED_EXECUTION",
  receiptStatus: "ISSUED", logStatus: "COMMITTED", expectedState: { revision: "rev-42", traffic: 100 },
  observedState: { revision: "rev-41", traffic: 100 }, observedAt: "2026-10-07T08:00:00.000Z", ...overrides,
});
function setup(clock = () => "2026-10-07T08:01:00.000Z") {
  const store = new InMemoryOperationalStore();
  return { store, service: new OperationalConsoleService(store, clock) };
}

test("exact action lookup finds an action outside the recent hundred", async () => {
  const { service } = setup();
  await service.ingestVerifiedAction(ingest, snapshot({ actionId: "old-action", reconciliation: "VERIFIED", observedAt: "2026-10-06T08:00:00.000Z" }));
  for (let index = 0; index < 101; index++) await service.ingestVerifiedAction(ingest, snapshot({ actionId: `recent-${index}`, reconciliation: "VERIFIED" }));
  assert.equal((await service.actions(reader)).some(row => row.actionId === "old-action"), false);
  assert.equal((await service.action(reader, "old-action")).actionId, "old-action");
});

test("exact action lookup requires current reader authority", async () => {
  const { service } = setup();
  await service.ingestVerifiedAction(ingest, snapshot());
  await assert.rejects(service.action(actor("tenant-a", "unauthorized"), "action-001"), /FORBIDDEN/);
});

test("exact action lookup isolates tenants sharing an action identifier", async () => {
  const { service } = setup();
  await service.ingestVerifiedAction(ingest, snapshot());
  await assert.rejects(service.action(actor("tenant-b", "reader-b", "console_reader"), "action-001"), /NOT_FOUND/);
});

test("exact action lookup rejects malformed identifiers before storage", async () => {
  const service = new OperationalConsoleService({ latestAction() { throw new Error("STORAGE_CALLED"); } });
  await assert.rejects(service.action(reader, "../other"), /INVALID_ACTION_ID/);
});

test("exact action lookup rejects substituted tenant and action storage projections", async () => {
  for (const overrides of [{ tenantId: "tenant-b" }, { actionId: "other-action" }]) {
    const service = new OperationalConsoleService({ latestAction: async () => snapshot(overrides) });
    await assert.rejects(service.action(reader, "action-001"), /ACTION_SNAPSHOT_UNAVAILABLE/);
  }
});

test("exact action lookup refuses absent storage capability and invalid snapshots", async () => {
  await assert.rejects(new OperationalConsoleService({}).action(reader, "action-001"), /ACTION_SNAPSHOT_UNAVAILABLE/);
  await assert.rejects(new OperationalConsoleService({ latestAction: async () => snapshot({ version: 0 }) }).action(reader, "action-001"), /INVALID_ACTION_SNAPSHOT/);
});

test("drift ingestion opens an incident preserving exact expected and observed states", async () => {
  const { store, service } = setup();
  const incident = await service.ingestVerifiedAction(ingest, snapshot());
  assert.equal(incident.status, "OPEN");
  assert.deepEqual(incident.expectedState, { revision: "rev-42", traffic: 100 });
  assert.deepEqual(incident.observedState, { revision: "rev-41", traffic: 100 });
  const action = (await service.actions(reader))[0];
  assert.equal(action.actionDigest, snapshot().actionDigest);
  assert.equal(action.agentInstanceId, "run-a");
  assert.equal((await service.incidents(reader)).length, 1);
  assert.deepEqual(store.auditEvents().map((event) => [event.objectId, event.objectVersion, event.operation]), [[incident.id, 1, "OPEN"]]);
});

test("ingestion is server-only, tenant-bound, and rejects drift without two distinct states", async () => {
  const { service } = setup();
  await assert.rejects(service.ingestVerifiedAction(reader, snapshot()), /FORBIDDEN/);
  await assert.rejects(service.ingestVerifiedAction(ingest, snapshot({ tenantId: "tenant-b" })), /TENANT_MISMATCH/);
  await assert.rejects(service.ingestVerifiedAction(ingest, snapshot({ observedState: { revision: "rev-42", traffic: 100 } })), /DRIFT_STATES_REQUIRED/);
  await assert.rejects(service.ingestVerifiedAction(ingest, snapshot({ actionDigest: "sha256:bad" })), /INVALID_ACTION_SNAPSHOT/);
});

test("read projection is role- and tenant-scoped", async () => {
  const { service } = setup();
  await service.ingestVerifiedAction(ingest, snapshot());
  await assert.rejects(service.actions(actor("tenant-a", "writer-a", "policy_author")), /FORBIDDEN/);
  assert.deepEqual(await service.actions(actor("tenant-b", "reader-b", "console_reader")), []);
  assert.deepEqual(await service.incidents(actor("tenant-b", "reader-b", "console_reader")), []);
  await assert.rejects(service.approvals(actor("tenant-a", "writer-a", "policy_author")), /FORBIDDEN/);
  assert.deepEqual(await service.approvals(actor("tenant-b", "reader-b", "console_reader")), []);
});

test("approval inventory is a bounded read-only projection and never implies execution authority", async () => {
  const { service } = setup();
  const records = await service.approvals(reader);
  assert.deepEqual(records, []);
});

test("configured Rust verifier validates approval signature and exact tenant projection", async (t) => {
  const directory = mkdtempSync(join(tmpdir(), "veraxiv-approval-verify-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const fakeRow = { approval_id: "approval-a", action_id: "deploy-a", action_digest: `sha256:${"d".repeat(64)}`, decision_context_digest: `sha256:${"e".repeat(64)}`, reviewer_principal_id: "reviewer-a", disposition: "APPROVED", issued_at: new Date("2026-10-07T00:00:00.000Z"), expires_at: new Date("2026-10-07T01:00:00.000Z"), envelope: {} };
  const fakeClient = { query: async (sql) => sql.startsWith("SELECT approval_id") ? { rows: [fakeRow] } : { rows: [] }, release() {} };
  const store = new PostgresOperationalStore({ connect: async () => fakeClient });
  if (!process.env.VERAXIV_TEST_CRYPTO_VERIFY_BIN) {
    const priorVerifier = process.env.VERAXIV_CRYPTO_VERIFY_BIN;
    const priorTrust = process.env.VERAXIV_APPROVAL_TRUST_CONFIG;
    delete process.env.VERAXIV_CRYPTO_VERIFY_BIN;
    delete process.env.VERAXIV_APPROVAL_TRUST_CONFIG;
    try { assert.equal((await store.listApprovals("tenant-a"))[0].signatureStatus, "NOT_CONFIGURED"); }
    finally { if (priorVerifier !== undefined) process.env.VERAXIV_CRYPTO_VERIFY_BIN = priorVerifier; if (priorTrust !== undefined) process.env.VERAXIV_APPROVAL_TRUST_CONFIG = priorTrust; }
    return;
  }
  const privateKey = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from([...Array(32)].map((_, i) => i + 3))]), format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(privateKey).export({ format: "der", type: "spki" }).subarray(-32);
  const trustPath = join(directory, "approval-trust.json");
  writeFileSync(trustPath, JSON.stringify({ expected_kind: "approval-record", trusted_tenant: "tenant-a", p256_enabled: false, keys: [{ tenant_id: "tenant-a", issuer: "issuer-a", kind: "approval-record", key_id: "approval-key", algorithm: "Ed25519", public_key: publicKey.toString("base64url"), not_before: "2026-10-06T00:00:00.000Z", not_after: "2027-10-08T00:00:00.000Z", retired_at: null, invalid_from: null, entire_history_invalid: false }] }));
  const priorVerifier = process.env.VERAXIV_CRYPTO_VERIFY_BIN;
  const priorTrust = process.env.VERAXIV_APPROVAL_TRUST_CONFIG;
  process.env.VERAXIV_CRYPTO_VERIFY_BIN = process.env.VERAXIV_TEST_CRYPTO_VERIFY_BIN;
  process.env.VERAXIV_APPROVAL_TRUST_CONFIG = trustPath;
  t.after(() => { if (priorVerifier === undefined) delete process.env.VERAXIV_CRYPTO_VERIFY_BIN; else process.env.VERAXIV_CRYPTO_VERIFY_BIN = priorVerifier; if (priorTrust === undefined) delete process.env.VERAXIV_APPROVAL_TRUST_CONFIG; else process.env.VERAXIV_APPROVAL_TRUST_CONFIG = priorTrust; });
  const canonical = (value) => Array.isArray(value) ? `[${value.map(canonical).join(",")}]` : value && typeof value === "object" ? `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}` : JSON.stringify(value);
  const issuedAt = "2026-10-07T00:00:00.000Z";
  const expiresAt = "2026-10-07T01:00:00.000Z";
  const payload = { schema_version: "1.0", tenant_id: "tenant-a", kind: "approval-record", issuer: "issuer-a", algorithm: "Ed25519", key_id: "approval-key", issued_at: issuedAt, approval_id: "approval-verified", reviewer_principal_id: "reviewer-a", action_id: "deploy-a", action_digest: `sha256:${"d".repeat(64)}`, decision_context_digest: `sha256:${"e".repeat(64)}`, basis_decision_digest: `sha256:${"f".repeat(64)}`, disposition: "APPROVED", approved_at: issuedAt, expires_at: expiresAt, nonce: `${"A".repeat(42)}A`, roles: ["release-manager"], scope: { actions: ["deploy.promote"], constraints: [], environments: ["prod"], resources: ["service-a"], tasks: ["task-a"] }, step_up_evidence: [] };
  const message = Buffer.concat([Buffer.from("veraxiv:approval-record:v1\0"), Buffer.from(canonical(payload))]);
  const envelope = { payload, signature: sign(null, message, privateKey).toString("base64url") };
  const row = { approval_id: payload.approval_id, action_id: payload.action_id, action_digest: payload.action_digest, decision_context_digest: payload.decision_context_digest, reviewer_principal_id: payload.reviewer_principal_id, disposition: payload.disposition, issued_at: new Date(issuedAt), expires_at: new Date(expiresAt), envelope };
  fakeClient.query = async (sql) => sql.startsWith("SELECT approval_id") ? { rows: [row] } : { rows: [] };
  assert.equal((await store.listApprovals("tenant-a"))[0].signatureStatus, "VERIFIED");
  const mismatched = { ...row, envelope: { ...envelope, payload: { ...payload, action_id: "other-action" } } };
  fakeClient.query = async (sql) => sql.startsWith("SELECT approval_id") ? { rows: [mismatched] } : { rows: [] };
  assert.equal((await store.listApprovals("tenant-a"))[0].signatureStatus, "INVALID");
});

test("transparency inclusion proof construction matches RFC6962-shaped append log vectors", () => {
  const envelopes = Array.from({ length: 19 }, (_, index) => Buffer.from(`receipt-${index}`));
  const leaf = (bytes) => createHash("sha256").update(Buffer.concat([Buffer.from([0]), bytes])).digest();
  const node = (left, right) => createHash("sha256").update(Buffer.concat([Buffer.from([1]), left, right])).digest();
  const split = (count) => { let power = 1; while (power * 2 < count) power *= 2; return power; };
  const root = (items) => items.length === 1 ? items[0] : node(root(items.slice(0, split(items.length))), root(items.slice(split(items.length))));
  const inclusion = (items, index) => items.length === 1 ? [] : index < split(items.length) ? [...inclusion(items.slice(0, split(items.length)), index), root(items.slice(split(items.length)))] : [root(items.slice(0, split(items.length))), ...inclusion(items.slice(split(items.length)), index - split(items.length))];
  const leaves = envelopes.map(leaf);
  for (let treeSize = 1; treeSize <= envelopes.length; treeSize += 1) {
    for (let index = 0; index < treeSize; index += 1) {
      const proof = buildInclusionProof(envelopes.slice(0, treeSize), index, "log-test");
      assert.equal(proof.tree_size, treeSize);
      assert.deepEqual(proof.siblings, inclusion(leaves.slice(0, treeSize), index).map((item) => `sha256:${item.toString("hex")}`));
      assert.equal(proof.root_hash, `sha256:${root(leaves.slice(0, treeSize)).toString("hex")}`);
    }
  }
});

test("receipt evidence uses Rust verifier for signature and inclusion while exposing missing artifacts as incomplete", async (t) => {
  const verifier = process.env.VERAXIV_TEST_RECEIPT_VERIFY_BIN;
  if (!verifier) {
    const priorVerifier = process.env.VERAXIV_RECEIPT_VERIFY_BIN;
    const priorTrust = process.env.VERAXIV_RECEIPT_TRUST_CONFIG;
    delete process.env.VERAXIV_RECEIPT_VERIFY_BIN;
    delete process.env.VERAXIV_RECEIPT_TRUST_CONFIG;
    try { assert.equal(verifyReceiptBundle("tenant-a", {}).status, "NOT_CONFIGURED"); }
    finally { if (priorVerifier !== undefined) process.env.VERAXIV_RECEIPT_VERIFY_BIN = priorVerifier; if (priorTrust !== undefined) process.env.VERAXIV_RECEIPT_TRUST_CONFIG = priorTrust; }
    return;
  }
  const directory = mkdtempSync(join(tmpdir(), "veraxiv-receipt-verify-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const privateKey = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from([...Array(32)].map((_, i) => i + 71))]), format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(privateKey).export({ format: "der", type: "spki" }).subarray(-32);
  const publicText = publicKey.toString("base64url");
  const trustPath = join(directory, "receipt-trust.json");
  const key = (kind, keyId) => ({ tenant_id: "tenant-a", issuer: "issuer-a", kind, key_id: keyId, algorithm: "Ed25519", public_key: publicText, not_before: "2026-10-06T00:00:00.000Z", not_after: "2027-10-08T00:00:00.000Z", retired_at: null, invalid_from: null, entire_history_invalid: false });
  writeFileSync(trustPath, JSON.stringify({ tenant_id: "tenant-a", p256_enabled: false, require_transparency: true, keys: [key("execution-receipt", "receipt-key"), key("log-checkpoint", "log-key")] }), { mode: 0o600, flag: "wx" });
  const priorVerifier = process.env.VERAXIV_RECEIPT_VERIFY_BIN;
  const priorTrust = process.env.VERAXIV_RECEIPT_TRUST_CONFIG;
  process.env.VERAXIV_RECEIPT_VERIFY_BIN = verifier;
  process.env.VERAXIV_RECEIPT_TRUST_CONFIG = trustPath;
  t.after(() => { if (priorVerifier === undefined) delete process.env.VERAXIV_RECEIPT_VERIFY_BIN; else process.env.VERAXIV_RECEIPT_VERIFY_BIN = priorVerifier; if (priorTrust === undefined) delete process.env.VERAXIV_RECEIPT_TRUST_CONFIG; else process.env.VERAXIV_RECEIPT_TRUST_CONFIG = priorTrust; });
  const canonical = (value) => Array.isArray(value) ? `[${value.map(canonical).join(",")}]` : value && typeof value === "object" ? `{${Object.keys(value).sort().map((property) => `${JSON.stringify(property)}:${canonical(value[property])}`).join(",")}}` : JSON.stringify(value);
  const now = "2026-10-07T00:00:00.000Z";
  const emptyEvidenceRoot = `sha256:${createHash("sha256").update(Buffer.alloc(0)).digest("hex")}`;
  const payload = { schema_version: "1.0", kind: "execution-receipt", tenant_id: "tenant-a", issuer: "issuer-a", key_id: "receipt-key", algorithm: "Ed25519", issued_at: now, receipt_id: "receipt-1", action_id: "action-1", action_digest: `sha256:${"a".repeat(64)}`, decision_id: "decision-1", decision_digest: `sha256:${"b".repeat(64)}`, principal_id: "principal-1", delegation_digest: `sha256:${"c".repeat(64)}`, policy_bundle_digest: `sha256:${"d".repeat(64)}`, evidence_root: emptyEvidenceRoot, adapter_id: "adapter.local", adapter_version: "1.0.0", actual_capability: "L4", assurance: "MANAGED_EXECUTION_WITH_RECONCILIATION", execution_status: "EXECUTED", reconciliation_status: "VERIFIED", approval_refs: [], delegation_refs: [], reason_codes: [], post_state: { id: "state-1", digest: `sha256:${"e".repeat(64)}` } };
  const signEnvelope = (kind, value) => ({ payload: value, signature: sign(null, Buffer.concat([Buffer.from(`veraxiv:${kind}:v1\0`), Buffer.from(canonical(value))]), privateKey).toString("base64url") });
  const receipt = signEnvelope("execution-receipt", payload);
  const receiptBytes = Buffer.from(canonical(receipt));
  const rootHash = `sha256:${createHash("sha256").update(Buffer.concat([Buffer.from([0]), receiptBytes])).digest("hex")}`;
  const checkpoint = signEnvelope("log-checkpoint", { schema_version: "1.0", kind: "log-checkpoint", tenant_id: "tenant-a", issuer: "issuer-a", key_id: "log-key", algorithm: "Ed25519", issued_at: now, timestamp: now, log_id: "log-a", tree_size: 1, root_hash: rootHash });
  const bundle = { schema_version: "1.0", receipt, evidence: [], inclusion: { log_id: "log-a", leaf_index: 0, tree_size: 1, siblings: [] }, checkpoint };
  const verified = verifyReceiptBundle("tenant-a", bundle);
  assert.equal(verified.status, "INCOMPLETE");
  assert.equal(verified.checks.signature, "PASS");
  assert.equal(verified.checks.transparency, "PASS");
  assert.equal(verified.checks.evidence_root, "PASS");
  assert.equal(verified.checks.action_digest, "UNAVAILABLE");
  assert.equal(verified.checks.policy_digest, "UNAVAILABLE");
  const altered = { ...bundle, inclusion: { ...bundle.inclusion, siblings: [`sha256:${"f".repeat(64)}`] } };
  assert.equal(verifyReceiptBundle("tenant-a", altered).status, "INVALID");
  // Exercise the native recursive sibling ordering on nontrivial, uneven trees.
  const receipts = Array.from({length:19},(_,index)=>signEnvelope("execution-receipt",{...payload,receipt_id:`receipt-${index+1}`}));
  const envelopes=receipts.map(value=>Buffer.from(canonical(value)));
  for(const index of [0,8,16,18]) {
    const proof=buildInclusionProof(envelopes,index,"log-a");
    const signedCheckpoint=signEnvelope("log-checkpoint",{...checkpoint.payload,tree_size:19,root_hash:proof.root_hash});
    const checked=verifyReceiptBundle("tenant-a",{...bundle,receipt:receipts[index],checkpoint:signedCheckpoint,inclusion:{log_id:"log-a",leaf_index:index,tree_size:19,siblings:proof.siblings}});
    assert.equal(checked.status,"INCOMPLETE");assert.equal(checked.checks.signature,"PASS");assert.equal(checked.checks.transparency,"PASS");
  }
});

test("incident acknowledgement and resolution use version CAS and audit exact versions", async () => {
  const { store, service } = setup();
  const opened = await service.ingestVerifiedAction(ingest, snapshot());
  await assert.rejects(service.acknowledge(reader, opened.id, 1), /FORBIDDEN/);
  const acknowledged = await service.acknowledge(responder, opened.id, 1);
  assert.equal(acknowledged.status, "ACKNOWLEDGED");
  assert.equal(acknowledged.version, 2);
  await assert.rejects(service.acknowledge(responder, opened.id, 1), /INCIDENT_VERSION_CONFLICT/);
  await assert.rejects(service.resolve(responder, opened.id, 2, "ok"), /INVALID_DISPOSITION/);
  const resolved = await service.resolve(responder, opened.id, 2, "TARGET_RESTORED");
  assert.equal(resolved.status, "RESOLVED");
  assert.equal(resolved.version, 3);
  assert.equal(resolved.disposition, "TARGET_RESTORED");
  assert.deepEqual(store.auditEvents().map((event) => [event.objectId, event.objectVersion, event.operation]), [
    [opened.id, 1, "OPEN"], [opened.id, 2, "ACKNOWLEDGE"], [opened.id, 3, "RESOLVE"],
  ]);
});

test("HTTP routes authenticate every view and do not accept caller-supplied tenant or role", async (t) => {
  const { service } = setup();
  const lifecycle = new PolicyLifecycle(new InMemoryPolicyStore(), { compileAndTest: async () => ({ passed: true, digest: "sha256:x", findings: [] }), evaluate: async () => "DENY" });
  const registrations = [];
  const models = new DecisionInventoryService({ listContracts: async (tenantId) => tenantId === "tenant-a" ? [{ contractId: "contract-a" }] : [], listProviders: async (tenantId) => tenantId === "tenant-a" ? [{ providerId: "provider-a" }] : [],
    registerContract: async (input) => { registrations.push(["contract", input]); }, registerProvider: async (input) => { registrations.push(["provider", input]); } });
  const proposalStatus = { listConsoleStatus: async (principal) => {
    assert.equal(principal.tenantId, "tenant-a");
    return [{ source: "ACTION_PROPOSAL", actionId: "proposal-001", version: 2, principalId: "agent-a", proposalDigest: `sha256:${"f".repeat(64)}`,
      decision: "REQUIRE_VERIFICATION", execution: "NOT_STARTED", reconciliation: "NOT_STARTED", receiptStatus: "NOT_ISSUED", logStatus: "NOT_COMMITTED", observedAt: "2026-10-08T00:00:00.000Z" }];
  } };
  const server = createControlServer(lifecycle, { authenticate: async (request) => request.headers.authorization === "reader" ? reader : request.headers.authorization === "author" ? actor("tenant-a", "author-a", "policy_author") : request.headers.authorization === "operator" ? actor("tenant-a", "operator-a", "policy_operator") : actor("tenant-a", "unknown") }, service, models, undefined, proposalStatus);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  const url = `http://127.0.0.1:${server.address().port}`;
  const denied = await fetch(`${url}/v1/actions`);
  assert.equal(denied.status, 403);
  const listed = await fetch(`${url}/v1/actions`, { headers: { authorization: "reader" } });
  assert.equal(listed.status, 200);
  const actionRows = await listed.json();
  assert.equal(actionRows.length, 1);
  assert.deepEqual(actionRows[0], { source: "ACTION_PROPOSAL", actionId: "proposal-001", version: 2, principalId: "agent-a",
    proposalDigest: `sha256:${"f".repeat(64)}`, decision: "REQUIRE_VERIFICATION", execution: "NOT_STARTED", reconciliation: "NOT_STARTED",
    receiptStatus: "NOT_ISSUED", logStatus: "NOT_COMMITTED", observedAt: "2026-10-08T00:00:00.000Z" });
  assert.equal("intent" in actionRows[0], false);
  assert.equal("decision_envelope" in actionRows[0], false);
  const agents = await fetch(`${url}/v1/agents`, { headers: { authorization: "reader" } });
  assert.equal(agents.status, 200);
  assert.deepEqual(await agents.json(), []);
  const delegations = await fetch(`${url}/v1/delegations`, { headers: { authorization: "reader" } });
  assert.equal(delegations.status, 200);
  assert.deepEqual(await delegations.json(), []);
  const approvals = await fetch(`${url}/v1/approvals`, { headers: { authorization: "reader" } });
  assert.equal(approvals.status, 200);
  assert.deepEqual(await approvals.json(), []);
  const evidence = await fetch(`${url}/v1/evidence?q=receipt-1`, { headers: { authorization: "reader" } });
  assert.equal(evidence.status, 200);
  assert.deepEqual(await evidence.json(), []);
  const contracts = await fetch(`${url}/v1/models/contracts`, { headers: { authorization: "reader" } });
  assert.equal(contracts.status, 200);
  assert.deepEqual(await contracts.json(), [{ contractId: "contract-a" }]);
  const providers = await fetch(`${url}/v1/models/providers`, { headers: { authorization: "reader" } });
  assert.equal(providers.status, 200);
  assert.deepEqual(await providers.json(), [{ providerId: "provider-a" }]);
  const deniedRegistration = await fetch(`${url}/v1/models/contracts`, { method: "POST", headers: { authorization: "reader", "content-type": "application/json" },
    body: JSON.stringify({ contract: {}, input_schema: {}, output_schema: {} }) });
  assert.equal(deniedRegistration.status, 403);
  const registeredContract = await fetch(`${url}/v1/models/contracts`, { method: "POST", headers: { authorization: "operator", "content-type": "application/json" },
    body: JSON.stringify({ contract: { schema_version: "1.1", contract_id: "api-contract", contract_version: 1, answer_space: ["binary"], semantics: "signal only", privacy_mode: "LOCAL_ONLY",
      dataset_digest: `sha256:${"a".repeat(64)}`, minimum_evaluation_samples: 10, max_false_allow_rate: 0.1, max_p95_latency_ms: 250 }, input_schema: { type: "object" }, output_schema: { type: "boolean" } }) });
  assert.equal(registeredContract.status, 201);
  assert.deepEqual(await registeredContract.json(), { status: "REGISTERED" });
  const registeredProvider = await fetch(`${url}/v1/models/providers`, { method: "POST", headers: { authorization: "operator", "content-type": "application/json" },
    body: JSON.stringify({ provider_id: "api-provider", model: "local", version: "v1", deployment: "LOCAL", supported_output_types: ["binary"], max_context_bytes: 1024, contract_refs: [] }) });
  assert.equal(registeredProvider.status, 201);
  assert.deepEqual(await registeredProvider.json(), { status: "REGISTERED", lifecycle: "UNQUALIFIED" });
  assert.deepEqual(registrations.map(([kind]) => kind), ["contract", "provider"]);
  const unauthenticatedRole = await fetch(`${url}/v1/incidents/incident-1/acknowledge`, {
    method: "POST", headers: { authorization: "reader", "content-type": "application/json" },
    body: JSON.stringify({ tenant_id: "tenant-b", principal_id: "admin", roles: ["incident_responder"], expected_version: 1 }),
  });
  assert.equal(unauthenticatedRole.status, 403);
  const duplicateBody = await fetch(`${url}/v1/policies`, {
    method: "POST", headers: { authorization: "author", "content-type": "application/json" },
    body: `{"files":[],"bundle_id":"policy-one","bundle_id":"policy-two","engine_version":"1.12.2"}`,
  });
  assert.equal(duplicateBody.status, 400);
  assert.deepEqual(await duplicateBody.json(), { error: "INVALID_BODY" });
  const escapedDuplicateBody = await fetch(`${url}/v1/policies`, {
    method: "POST", headers: { authorization: "author", "content-type": "application/json" },
    body: `{"files":[],"bundle_id":"policy-one","bundle_\\u0069d":"policy-two","engine_version":"1.12.2"}`,
  });
  assert.equal(escapedDuplicateBody.status, 400);
  assert.deepEqual(await escapedDuplicateBody.json(), { error: "INVALID_BODY" });
});

test("receipt import HTTP route is authenticated, exact-ID, and bodyless", async (t) => {
  const importer = actor("tenant-a", "collector-a", "operational_ingestor");
  const calls = [];
  const lifecycle = new PolicyLifecycle(new InMemoryPolicyStore(), { compileAndTest: async () => ({ passed: true, digest: "sha256:x", findings: [] }), evaluate: async () => "DENY" });
  const operations = { importReceipt: async (principal, receiptId) => { calls.push([principal, receiptId]); return { status: "IMPORTED", receiptId, actionId: "action-a", actionVersion: 1 }; } };
  const server = createControlServer(lifecycle, { authenticate: async () => importer }, operations);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  const url = `http://127.0.0.1:${server.address().port}/v1/actions/receipts/receipt-a/import`;
  const accepted = await fetch(url, { method: "POST" });
  assert.equal(accepted.status, 200);
  assert.deepEqual(await accepted.json(), { status: "IMPORTED", receiptId: "receipt-a", actionId: "action-a", actionVersion: 1 });
  assert.deepEqual(calls, [[importer, "receipt-a"]]);
  const rejected = await fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ tenant_id: "tenant-b", risk: "R0" }) });
  assert.equal(rejected.status, 400);
  assert.deepEqual(await rejected.json(), { error: "INVALID_BODY" });
  assert.equal(calls.length, 1);
});

test("authenticated policy inventory is tenant-scoped and omits source bytes", async (t) => {
  const store = new InMemoryPolicyStore();
  const lifecycle = new PolicyLifecycle(store, { compileAndTest: async () => ({ passed: true, digest: `sha256:${"d".repeat(64)}`, findings: [] }), evaluate: async () => "DENY" });
  const author = actor("tenant-a", "author-a", "policy_author");
  const reviewer = actor("tenant-a", "reviewer-a", "policy_reviewer");
  await store.addCase("tenant-a", { id: "case-a", input: {}, previousOutcome: "DENY" });
  let draft = await lifecycle.createDraft(author, [{ path: "policy/published.rego", source: "package veraxiv\n" }], "policy-a", "1.12.2");
  draft = await lifecycle.test(author, draft.id);
  draft = await lifecycle.simulate(author, draft.id);
  await lifecycle.review(reviewer, draft.id, "APPROVE");
  const listed = await lifecycle.list(actor("tenant-a", "reader-a", "console_reader"));
  assert.equal(listed.length, 1);
  assert.equal(listed[0].tenantId, "tenant-a");
  assert.deepEqual(store.auditEvents("tenant-a").map((event) => [event.actorPrincipalId, event.objectId, event.objectVersion, event.operation, event.nextStage]), [
    ["author-a", draft.id, 1, "CREATE_DRAFT", "DRAFT"],
    ["author-a", draft.id, 1, "TEST_POLICY", "TESTED"],
    ["author-a", draft.id, 1, "SIMULATE_POLICY", "SIMULATED"],
    ["reviewer-a", draft.id, 1, "REVIEW_POLICY", "REVIEWED"],
  ]);
  assert.deepEqual(await lifecycle.list(actor("tenant-b", "reader-b", "console_reader")), []);
  await assert.rejects(lifecycle.list(actor("tenant-a", "author-a", "policy_author")), /FORBIDDEN/);
  const server = createControlServer(lifecycle, { authenticate: async () => actor("tenant-a", "reader-a", "console_reader") });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => server.close());
  const response = await fetch(`http://127.0.0.1:${server.address().port}/v1/policies`);
  assert.equal(response.status, 200);
  const projection = await response.json();
  assert.equal(projection.length, 1);
  assert.equal(projection[0].id, listed[0].id);
  assert.equal("files" in projection[0], false);
});
