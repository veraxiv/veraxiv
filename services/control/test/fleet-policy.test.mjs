import assert from "node:assert/strict";
import { createServer as createNetServer } from "node:net";
import { createServer as createHttpServer, request } from "node:http";
import { mkdtempSync, rmSync,chmodSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { FleetPolicyDistributionService } from "../dist/fleet-policy.js";
import { createControlServer } from "../dist/server.js";
import { InMemoryPolicyStore, OpaCompiler, PolicyLifecycle } from "../dist/policy-lifecycle.js";

const root = new URL("../../../", import.meta.url).pathname;
const source = readFileSync(`${root}enforcement/policy/policy/veraxiv.rego`, "utf8");
const files = [{ path: "policy/veraxiv.rego", source }];
const validator = `${root}enforcement/crypto/target/debug/veraxiv-validate`;
const digest = (bytes) => `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
const actor = (tenantId, principalId, ...roles) => ({ tenantId, principalId, roles: new Set(roles) });
const author = actor("tenant-a", "author-1", "policy_author");
const reviewer = actor("tenant-a", "reviewer-1", "policy_reviewer");
const publisher = actor("tenant-a", "publisher-1", "policy_publisher");
const operator = actor("tenant-a", "operator-1", "policy_operator");
const budgets = { allowed_clock_skew_ms: 1000, approval_ttl_ms: 60000, convergence_deadline_ms: 10000, decision_ttl_ms: 5000, evidence_ttl_ms: 60000, max_attempts: 3, provider_deadline_ms: 1000, signal_ttl_ms: 60000 };
class Signer {
  async sign(kind, payload) { const bytes = Buffer.from(JSON.stringify({ kind, payload })); return { bytes, digest: digest(bytes) }; }
}
async function publishedLifecycle(active = true) {
  const store = new InMemoryPolicyStore();
  await store.addCase("tenant-a", { id: "history-active", input: { valid: true, scope: { allowed: true }, signals: { mandatory_available: true }, evidence: { ready: true }, approval: { required: false }, pending: false }, previousOutcome: "DENY" });
  const lifecycle = new PolicyLifecycle(store, new OpaCompiler(`${root}.tools/opa/opa`, "1.12.2"), new Signer());
  let record = await lifecycle.createDraft(author, files, "fleet-policy", "1.12.2");
  record = await lifecycle.test(author, record.id);
  record = await lifecycle.simulate(author, record.id);
  record = await lifecycle.review(reviewer, record.id, "APPROVE");
  record = await lifecycle.publish(publisher, record.id, { issuer: "issuer-a", bundleKeyId: "bundle-key", activationKeyId: "activation-key", algorithm: "Ed25519", now: "2026-10-07T00:00:00.000Z", budgets });
  await lifecycle.activate(operator, record.id, "CANARY");
  if (active) await lifecycle.activate(operator, record.id, "ACTIVE");
  return lifecycle;
}
function httpCall(url, headers, method = "GET", body) {
  return new Promise((resolve, reject) => {
    const req = request(url, { method, headers }, (res) => {
      const chunks = [];
      res.on("data", (chunk) => chunks.push(chunk));
      res.on("end", () => { const text = Buffer.concat(chunks).toString("utf8"); resolve({ status: res.statusCode, body: text ? JSON.parse(text) : undefined }); });
    });
    req.on("error", reject); req.end(body);
  });
}
async function fixture(t, active = true) {
  const directory = mkdtempSync(join(tmpdir(), "veraxiv-fleet-policy-"));
  const socketPath = join(directory, "identity.sock");
  let identityCalls = 0;
  const identityServer = createNetServer((socket) => {
    const chunks = [];
    socket.on("data", (chunk) => chunks.push(Buffer.from(chunk)));
    socket.on("end", () => {
      identityCalls += 1;
      const [header, body] = Buffer.concat(chunks).toString("utf8").split("\n", 2);
      const request = JSON.parse(body);
      if (header !== "Authorization: Bearer test-workload-token" || request.operation !== "identity" || request.body.tenant_id) {
        socket.end(`${JSON.stringify({ status: 401, error: { code: "IDENTITY_UNVERIFIED" } })}\n`);
        return;
      }
      socket.end(`${JSON.stringify({ status: 200, data: {
        schema_version: "1.0", tenant_id: "tenant-a", organization_id: "org-a", principal_id: "agent-principal",
        agent_id: "agent-a", instance_id: "instance-a", owner_principal_id: "owner-a", credential_id: "credential-a",
        valid_until: new Date(Date.now() + 60_000).toISOString(),
      } })}\n`);
    });
  });
  await new Promise((resolve, reject) => identityServer.listen(socketPath, resolve).once("error", reject));
  // Synthetic identity protocol fixture still uses the real checked peer client;
  // this is not original IdP/native enrollment qualification.
  chmodSync(socketPath,0o600);
  const fields=["VERAXIV_IDENTITY_QUERY_BIN","VERAXIV_IDENTITY_PEER_UID","VERAXIV_IDENTITY_SOCKET_GID"],previous=fields.map(field=>process.env[field]);
  process.env.VERAXIV_IDENTITY_QUERY_BIN=root+"enforcement/crypto/target/debug/veraxiv-identity-query";
  process.env.VERAXIV_IDENTITY_PEER_UID=String(process.getuid());process.env.VERAXIV_IDENTITY_SOCKET_GID="private";
  let app;
  t.after(async () => {
    if (app) await new Promise((resolve) => app.close(resolve));
    await new Promise((resolve) => identityServer.close(resolve));
    rmSync(directory, { recursive: true, force: true });
    fields.forEach((field,index)=>{if(previous[index]===undefined)delete process.env[field];else process.env[field]=previous[index];});
  });
  const lifecycle = await publishedLifecycle(active);
  const service = new FleetPolicyDistributionService(lifecycle, socketPath, validator, async (tenantId) => {
    if (tenantId !== "tenant-a") throw new Error("TENANT_PRIVACY_POLICY_NOT_FOUND");
    return { tenantId, maximumMode: "REDACTED_CLOUD", fullCloudConsentId: null, revision: 4,
      updatedAt: "2026-10-08T00:00:00.000Z", updatedBy: "privacy-admin-a",
      policyDigest: "sha256:" + "a".repeat(64) };
  });
  let consoleAuthCalls = 0;
  app = createControlServer(lifecycle, { authenticate: async () => { consoleAuthCalls += 1; throw new Error("AUTHENTICATION_FAILED"); } }, undefined, undefined, undefined, undefined, service);
  await new Promise((resolve) => app.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${app.address().port}`;
  return { url: `${base}/v1/fleet/policy-distribution`, privacyUrl: `${base}/v1/fleet/privacy-policy`, lifecycle,
    get identityCalls() { return identityCalls; }, get consoleAuthCalls() { return consoleAuthCalls; } };
}

test("fleet pull uses Rust-validated identity and returns exact ACTIVE bundle/activation pins", async (t) => {
  const f = await fixture(t);
  const response = await httpCall(f.url, { authorization: "Bearer test-workload-token" });
  assert.equal(response.status, 200);
  assert.equal(response.body.tenant_id, "tenant-a");
  assert.equal(response.body.agent_id, "agent-a");
  const distribution = await f.lifecycle.distributeActiveForWorkload("tenant-a");
  assert.equal(Buffer.from(response.body.bundle, "base64url").toString("utf8"), Buffer.from(distribution.bundle).toString("utf8"));
  assert.equal(response.body.digest, distribution.digest);
  assert.equal(response.body.generation, distribution.generation);
  assert.equal(Buffer.from(response.body.activation, "base64url").toString("utf8"), Buffer.from(distribution.activation).toString("utf8"));
  assert.equal(f.consoleAuthCalls, 0);
});

test("workload privacy fetch returns only the verified tenant policy and bypasses console authentication", async (t) => {
  const f = await fixture(t);
  const response = await httpCall(f.privacyUrl, { authorization: "Bearer test-workload-token" });
  assert.equal(response.status, 200);
  assert.deepEqual(response.body, {
    tenant_id: "tenant-a", maximum_mode: "REDACTED_CLOUD", full_cloud_consent_id: null,
    revision: 4, updated_at: "2026-10-08T00:00:00.000Z", updated_by: "privacy-admin-a",
    policy_digest: "sha256:" + "a".repeat(64),
  });
  assert.equal(f.consoleAuthCalls, 0);
});

test("privacy workload endpoint rejects selectors and request bodies before identity resolution", async (t) => {
  const f = await fixture(t);
  const before = f.identityCalls;
  const query = await httpCall(`${f.privacyUrl}?tenant_id=tenant-b`, { authorization: "Bearer test-workload-token" });
  assert.equal(query.status, 400);
  assert.equal(f.identityCalls, before);
  const body = await httpCall(f.privacyUrl, { authorization: "Bearer test-workload-token" }, "GET", JSON.stringify({ tenant_id: "tenant-b" }));
  assert.equal(body.status, 400);
  assert.equal(f.identityCalls, before);
});

test("fleet clients cannot select a tenant, policy, digest, generation, or cohort", async (t) => {
  const f = await fixture(t);
  const before = f.identityCalls;
  const response = await httpCall(`${f.url}?tenant_id=tenant-b&policy_id=attacker&generation=999`, { authorization: "Bearer test-workload-token" });
  assert.equal(response.status, 400);
  assert.deepEqual(response.body, { error: "UNEXPECTED_SELECTOR" });
  assert.equal(f.identityCalls, before);
});

test("fleet route rejects caller-supplied request bodies before identity resolution", async (t) => {
  const f = await fixture(t);
  const before = f.identityCalls;
  const response = await httpCall(f.url, { authorization: "Bearer test-workload-token", "content-type": "application/json" }, "GET", JSON.stringify({ tenant_id: "tenant-b", policy_id: "attacker" }));
  assert.equal(response.status, 400);
  if (response.body) assert.deepEqual(response.body, { error: "UNEXPECTED_BODY" });
  assert.equal(f.identityCalls, before);
});

test("missing or duplicate workload authorization never reaches the identity service", async (t) => {
  const f = await fixture(t);
  const before = f.identityCalls;
  const missing = await httpCall(f.url, {});
  assert.equal(missing.status, 401);
  assert.equal(missing.body.error, "AUTHENTICATION_FAILED");
  const duplicate = await httpCall(f.url, ["authorization", "Bearer test-workload-token", "authorization", "Bearer second-token"]);
  assert.ok([400, 401].includes(duplicate.status), `duplicate authorization denied with HTTP ${duplicate.status}`);
  assert.equal(f.identityCalls, before);
});

test("CANARY-only tenant does not receive the bundle on the ACTIVE fleet route", async (t) => {
  const f = await fixture(t, false);
  const response = await httpCall(f.url, { authorization: "Bearer test-workload-token" });
  assert.equal(response.status, 404);
  assert.deepEqual(response.body, { error: "POLICY_NOT_ACTIVE" });
});

test("endpoint fails unavailable when fleet identity wiring is omitted", async (t) => {
  const lifecycle = await publishedLifecycle();
  const app = createControlServer(lifecycle, { authenticate: async () => { throw new Error("AUTHENTICATION_FAILED"); } });
  await new Promise((resolve) => app.listen(0, "127.0.0.1", resolve));
  t.after(() => new Promise((resolve) => app.close(resolve)));
  const response = await httpCall(`http://127.0.0.1:${app.address().port}/v1/fleet/policy-distribution`, { authorization: "Bearer test-workload-token" });
  assert.equal(response.status, 503);
  assert.deepEqual(response.body, { error: "FLEET_POLICY_UNAVAILABLE" });
});
test("installation delivery includes exact immutable rule source bytes tied to the signed metadata",async()=>{
 const lifecycle=await publishedLifecycle(),delivery=await lifecycle.distributeActiveForWorkload("tenant-a",true);assert.equal(delivery.ruleArtifacts.length,1);const artifact=delivery.ruleArtifacts[0];assert.equal(artifact.path,files[0].path);assert.equal(Buffer.from(artifact.source_base64url,"base64url").toString("utf8"),source);assert.equal(artifact.content_digest,digest(Buffer.from(source,"utf8")));const envelope=JSON.parse(Buffer.from(delivery.bundle).toString("utf8"));assert.equal(envelope.payload.rules[0].path,artifact.path);assert.equal(envelope.payload.rules[0].content_digest,artifact.content_digest);assert.equal(Object.isFrozen(delivery.ruleArtifacts),true);
});
