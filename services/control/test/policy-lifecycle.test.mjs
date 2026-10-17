import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { createControlServer } from "../dist/server.js";
import {
  InMemoryPolicyStore, OpaCompiler, PolicyLifecycle,
} from "../dist/policy-lifecycle.js";

const root = new URL("../../../", import.meta.url).pathname;
const source = readFileSync(`${root}enforcement/policy/policy/veraxiv.rego`, "utf8");
const file = [{ path: "policy/veraxiv.rego", source }];
const digest = (bytes) => `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
const canonical = (value) => Array.isArray(value) ? `[${value.map(canonical).join(",")}]`
  : value && typeof value === "object" ? `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}` : JSON.stringify(value);
const policyDigest = (payload) => digest(Buffer.concat([Buffer.from("veraxiv:policy-bundle:v1\0"), Buffer.from(canonical(payload))]));
const actor = (tenantId, principalId, ...roles) => ({ tenantId, principalId, roles: new Set(roles) });
const author = actor("tenant-a", "author-1", "policy_author");
const reviewer = actor("tenant-a", "reviewer-1", "policy_reviewer");
const publisher = actor("tenant-a", "publisher-1", "policy_publisher");
const operator = actor("tenant-a", "operator-1", "policy_operator");
const input = {
  valid: true,
  scope: { allowed: true },
  signals: { mandatory_available: true },
  evidence: { ready: true },
  // Historical policy simulations use the complete current approval shape.
  // Omitting denial state is intentionally fail-closed in the evaluator.
  approval: { required: false, satisfied: false, denied: false },
  pending: false,
};
const budgets = {
  allowed_clock_skew_ms: 1000, approval_ttl_ms: 60000, convergence_deadline_ms: 10000,
  decision_ttl_ms: 5000, evidence_ttl_ms: 60000, max_attempts: 3,
  provider_deadline_ms: 1000, signal_ttl_ms: 60000,
};
class TestOnlySigner {
  calls = [];
  async sign(kind, payload) {
    this.calls.push({ kind, payload });
    const bytes = Buffer.from(JSON.stringify({ test_only: true, kind, payload }));
    return Object.freeze({ bytes, digest: digest(bytes) });
  }
}
async function fixture({ signer = new TestOnlySigner(), opa = `${root}.tools/opa/opa`, version = "1.12.2" } = {}) {
  const store = new InMemoryPolicyStore();
  const compiler = new OpaCompiler(opa, version);
  const lifecycle = new PolicyLifecycle(store, compiler, signer ?? undefined);
  await store.addCase("tenant-a", { id: "hist-allow-1", input, previousOutcome: "DENY" });
  await store.addCase("tenant-a", { id: "hist-invalid-1", input: { valid: false }, previousOutcome: "ERROR_FAIL_CLOSED" });
  return { store, lifecycle, signer };
}
async function reviewed(lifecycle, bundleId = "foundation") {
  let record = await lifecycle.createDraft(author, file, bundleId, "1.12.2");
  record = await lifecycle.test(author, record.id);
  record = await lifecycle.simulate(author, record.id);
  return lifecycle.review(reviewer, record.id, "APPROVE");
}

test("pinned OPA compiles policy and simulation records actual changed historical outcomes", async () => {
  const { lifecycle } = await fixture();
  let record = await lifecycle.createDraft(author, file, "foundation", "1.12.2");
  record = await lifecycle.test(author, record.id);
  assert.equal(record.stage, "TESTED");
  record = await lifecycle.simulate(author, record.id);
  assert.equal(record.stage, "SIMULATED");
  assert.equal(record.simulation.caseCount, 2);
  assert.deepEqual(record.simulation.changes, [{ caseId: "hist-allow-1", previousOutcome: "DENY", nextOutcome: "ALLOW" }]);
});

test("request data cannot supply history, cross-tenant identity, or reviewer authority", async () => {
  const { store, lifecycle } = await fixture();
  const record = await lifecycle.createDraft(author, file, "foundation", "1.12.2");
  await assert.rejects(lifecycle.createDraft(actor("tenant-a", "agent-1"), file, "bad", "1.12.2"), /FORBIDDEN/);
  await assert.rejects(lifecycle.test(actor("tenant-b", "author-2", "policy_author"), record.id), /NOT_FOUND/);
  await assert.rejects(lifecycle.simulate(author, record.id), /INVALID_TRANSITION/);
  await store.addCase("tenant-b", { id: "attacker-history", input, previousOutcome: "DENY" });
  await lifecycle.test(author, record.id);
  const noCases = new PolicyLifecycle(new InMemoryPolicyStore(), new OpaCompiler(`${root}.tools/opa/opa`, "1.12.2"));
  const empty = await noCases.createDraft(author, file, "empty", "1.12.2");
  await noCases.test(author, empty.id);
  await assert.rejects(noCases.simulate(author, empty.id), /HISTORICAL_CASES_REQUIRED/);
});

test("author cannot review own change and reviewer cannot publish it", async () => {
  const { lifecycle } = await fixture();
  const record = await reviewed(lifecycle);
  await assert.rejects(lifecycle.review(author, record.id, "APPROVE"), /FORBIDDEN/);
  await assert.rejects(lifecycle.publish(reviewer, record.id, { issuer: "issuer-a", bundleKeyId: "bundle-key", activationKeyId: "activation-key", algorithm: "Ed25519", now: "2026-10-07T00:00:00.000Z", budgets }), /FORBIDDEN/);
});

test("missing signer fails closed and publisher must be distinct from author/reviewer", async () => {
  const { lifecycle } = await fixture({ signer: null });
  const record = await reviewed(lifecycle);
  await assert.rejects(lifecycle.publish(publisher, record.id, { issuer: "issuer-a", bundleKeyId: "bundle-key", activationKeyId: "activation-key", algorithm: "Ed25519", now: "2026-10-07T00:00:00.000Z", budgets }), /SIGNER_UNAVAILABLE/);
  const multi = actor("tenant-a", "author-1", "policy_author", "policy_publisher");
  await assert.rejects(lifecycle.publish(multi, record.id, { issuer: "issuer-a", bundleKeyId: "bundle-key", activationKeyId: "activation-key", algorithm: "Ed25519", now: "2026-10-07T00:00:00.000Z", budgets }), /INDEPENDENT_PUBLISHER_REQUIRED/);
});

test("publication pins the domain-separated policy digest and monotonic generation", async () => {
  const { store, lifecycle, signer } = await fixture();
  const record = await reviewed(lifecycle);
  const published = await lifecycle.publish(publisher, record.id, { issuer: "issuer-a", bundleKeyId: "bundle-key", activationKeyId: "activation-key", algorithm: "Ed25519", now: "2026-10-07T00:00:00.000Z", budgets });
  assert.equal(published.stage, "PUBLISHED");
  assert.equal(published.activationGeneration, 1);
  assert.equal(signer.calls[0].kind, "policy-bundle");
  assert.equal(signer.calls[0].payload.rules[0].content_digest, digest(Buffer.from(source)));
  assert.equal(signer.calls[1].kind, "policy-activation");
  assert.equal(signer.calls[1].payload.bundle_digest, published.bundle.digest);
  assert.equal(signer.calls[1].payload.generation, 1);
  await assert.rejects(store.put({ ...published, stage: "CANARY", bundle: { ...published.bundle, digest: `sha256:${"0".repeat(64)}` } }, { actorPrincipalId: operator.principalId, operation: "SET_CANARY", previousStage: "PUBLISHED", occurredAt: "2026-10-07T00:00:00.000Z" }), /PUBLISHED_BUNDLE_IMMUTABLE/);
  await assert.rejects(lifecycle.distribute(operator, published.id, published.bundle.digest, 1), /POLICY_NOT_DISTRIBUTABLE/);
  await lifecycle.activate(operator, published.id, "CANARY");
  const dist = await lifecycle.distribute(operator, published.id, published.bundle.digest, 1);
  assert.equal(policyDigest(JSON.parse(Buffer.from(dist.bundle).toString("utf8")).payload), published.bundle.digest);
  assert.equal(digest(dist.bundle), published.bundle.envelopeDigest);
  assert.equal(dist.generation, 1);
  const originalEnvelope = store.envelope.bind(store);
  store.envelope = async (tenantId, requestedDigest) => {
    const stored = await originalEnvelope(tenantId, requestedDigest);
    if (!stored) return undefined;
    const corrupted = stored.bytes.slice();
    corrupted[corrupted.length - 2] ^= 1;
    return { ...stored, bytes: corrupted };
  };
  await assert.rejects(lifecycle.distribute(operator, published.id, published.bundle.digest, 1), /DISTRIBUTION_CORRUPT/);
  store.envelope = originalEnvelope;
  const restored = await store.envelope("tenant-a", published.bundle.digest);
  assert.equal(digest(restored.bytes), restored.envelopeDigest);
  await assert.rejects(lifecycle.distribute(operator, published.id, published.bundle.digest, 2), /PIN_MISMATCH/);
  await lifecycle.activate(operator, published.id, "ACTIVE");
  assert.equal((await lifecycle.distribute(operator, published.id, published.bundle.digest, 1)).digest, published.bundle.digest);
});

test("bad OPA version and bad policy source are rejected", async () => {
  assert.throws(() => new OpaCompiler(`${root}.tools/opa/opa`, "1.0.0"), /OPA_VERSION_MISMATCH/);
  const { lifecycle } = await fixture();
  const record = await lifecycle.createDraft(author, [{ path: "policy/bad.rego", source: "package bad\nallow := true" }], "bad", "1.12.2");
  await assert.rejects(lifecycle.test(author, record.id), /POLICY_TEST_FAILED/);
});

test("active bundle remains immutable when later policy revisions are created", async () => {
  const { lifecycle } = await fixture();
  const first = await reviewed(lifecycle);
  const published = await lifecycle.publish(publisher, first.id, { issuer: "issuer-a", bundleKeyId: "bundle-key", activationKeyId: "activation-key", algorithm: "Ed25519", now: "2026-10-07T00:00:00.000Z", budgets });
  await lifecycle.activate(operator, published.id, "CANARY");
  await lifecycle.activate(operator, published.id, "ACTIVE");
  const next = await lifecycle.createDraft(author, [{ ...file[0], source: `${source}\n# revised` }], "foundation", "1.12.2");
  assert.equal(next.version, 2);
  assert.equal((await lifecycle.distribute(operator, published.id, published.bundle.digest, 1)).digest, published.bundle.digest);
});

test("workload distribution exposes only the active tenant bundle and preserves its signed pins", async () => {
  const { lifecycle } = await fixture();
  const record = await reviewed(lifecycle, "fleet-active");
  const published = await lifecycle.publish(publisher, record.id, { issuer: "issuer-a", bundleKeyId: "bundle-key", activationKeyId: "activation-key", algorithm: "Ed25519", now: "2026-10-07T00:00:00.000Z", budgets });
  await assert.rejects(lifecycle.distributeActiveForWorkload("tenant-a"), /POLICY_NOT_ACTIVE/);
  await lifecycle.activate(operator, published.id, "CANARY");
  await assert.rejects(lifecycle.distributeActiveForWorkload("tenant-a"), /POLICY_NOT_ACTIVE/);
  await lifecycle.activate(operator, published.id, "ACTIVE");
  const distribution = await lifecycle.distributeActiveForWorkload("tenant-a");
  assert.equal(distribution.digest, published.bundle.digest);
  assert.equal(distribution.generation, published.activationGeneration);
  assert.equal(digest(distribution.bundle), published.bundle.envelopeDigest);
  assert.equal(JSON.parse(Buffer.from(distribution.activation).toString("utf8")).payload.bundle_digest, published.bundle.digest);
  await assert.rejects(lifecycle.distributeActiveForWorkload("tenant-b"), /POLICY_NOT_ACTIVE/);
});

test("in-memory conformance adapter also rejects competing activation generations", async () => {
  const { store, lifecycle } = await fixture();
  const [first, second] = await Promise.all([reviewed(lifecycle, "race-a"), reviewed(lifecycle, "race-b")]);
  const options = { issuer: "issuer-a", bundleKeyId: "bundle-key", activationKeyId: "activation-key", algorithm: "Ed25519", now: "2026-10-07T00:00:00.000Z", budgets };
  const result = await Promise.allSettled([lifecycle.publish(publisher, first.id, options), lifecycle.publish(publisher, second.id, options)]);
  assert.equal(result.filter((entry) => entry.status === "fulfilled").length, 1);
  assert.equal(result.filter((entry) => entry.status === "rejected").length, 1);
  assert.equal(await store.generation("tenant-a"), 1);
});

test("HTTP control boundary authenticates every request and never derives actor from its JSON body", async (t) => {
  const { lifecycle } = await fixture();
  const server = createControlServer(lifecycle, { authenticate: async () => author });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve())));
  const address = server.address();
  const endpoint = `http://127.0.0.1:${address.port}`;
  const response = await fetch(`${endpoint}/v1/policies`, {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ tenant_id: "tenant-victim", principal_id: "policy-admin", roles: ["policy_publisher"], files: file, bundle_id: "http-policy", engine_version: "1.12.2" }),
  });
  assert.equal(response.status, 201);
  const view = await response.json();
  assert.equal(view.stage, "DRAFT");
  assert.equal("tenant_id" in view, false);
  assert.equal("principal_id" in view, false);
  const refused = createControlServer(lifecycle, { authenticate: async () => { throw new Error("AUTHENTICATION_FAILED"); } });
  await new Promise((resolve) => refused.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve, reject) => refused.close((error) => error ? reject(error) : resolve())));
  const noAuth = await fetch(`http://127.0.0.1:${refused.address().port}/v1/policies`, { method: "POST", body: "{}" });
  assert.equal(noAuth.status, 401);
  assert.deepEqual(await noAuth.json(), { error: "AUTHENTICATION_FAILED" });
});
