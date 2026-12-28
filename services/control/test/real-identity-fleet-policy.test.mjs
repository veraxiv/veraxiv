import assert from "node:assert/strict";
import { createServer, request } from "node:http";
import { spawnSync } from "node:child_process";
import { after, test } from "node:test";
import pg from "pg";
import { FleetPolicyDistributionService } from "../dist/fleet-policy.js";
import { createControlServer } from "../dist/server.js";
import { PolicyLifecycle } from "../dist/policy-lifecycle.js";
import { PostgresPolicyStore } from "../dist/postgres-store.js";

const databaseUrl = process.env.T23_DATABASE_URL;
const identitySocket = process.env.T23_IDENTITY_SOCKET;
const validator = new URL("../../../enforcement/crypto/target/debug/veraxiv-validate", import.meta.url).pathname;
const token = process.env.T23_WORKLOAD_TOKEN;
const revokedToken = process.env.T23_REVOKED_TOKEN;
const expiredToken = process.env.T23_EXPIRED_TOKEN;
if (!databaseUrl || !identitySocket || !token || !revokedToken || !expiredToken) throw new Error("T23_REAL_IDENTITY_CONFIGURATION_REQUIRED");

const pool = new pg.Pool({ connectionString: databaseUrl, max: 2 });
const store = new PostgresPolicyStore(pool);
const lifecycle = new PolicyLifecycle(store, { compileAndTest: async () => { throw new Error("NOT_USED"); }, evaluate: async () => { throw new Error("NOT_USED"); } });
const distribution = new FleetPolicyDistributionService(lifecycle, identitySocket, validator);
let consoleAuthCalls = 0;
const app = createControlServer(lifecycle, { authenticate: async () => { consoleAuthCalls += 1; throw new Error("AUTHENTICATION_FAILED"); } }, undefined, undefined, undefined, undefined, distribution);
await new Promise((resolve) => app.listen(0, "127.0.0.1", resolve));
const url = `http://127.0.0.1:${app.address().port}/v1/fleet/policy-distribution`;
after(async () => {
  await new Promise((resolve) => app.close(resolve));
  await pool.end();
});

function get(endpoint, headers) {
  return new Promise((resolve, reject) => {
    const req = request(endpoint, { method: "GET", headers }, (res) => {
      const chunks = [];
      res.on("data", (chunk) => chunks.push(chunk));
      res.on("end", () => {
        const text = Buffer.concat(chunks).toString("utf8");
        resolve({ status: res.statusCode, body: text ? JSON.parse(text) : undefined, headers: res.headers });
      });
    });
    req.on("error", reject);
    req.end();
  });
}

test("real Rust identity and PostgreSQL tenant policy compose through the fleet endpoint", async () => {
  const selectorAttempt = await get(`${url}?tenant_id=tenant-b`, { authorization: `Bearer ${token}` });
  assert.equal(selectorAttempt.status, 400);
  assert.deepEqual(selectorAttempt.body, { error: "UNEXPECTED_SELECTOR" });

  const response = await get(url, { authorization: `Bearer ${token}` });
  assert.equal(response.status, 200, JSON.stringify(response.body));
  assert.equal(response.headers["cache-control"], "no-store");
  assert.equal(response.body.schema_version, "1.0");
  assert.equal(response.body.tenant_id, "tenant-a");
  assert.equal(response.body.principal_id, process.env.T23_EXPECTED_PRINCIPAL);
  assert.equal(response.body.agent_id, process.env.T23_EXPECTED_AGENT);
  assert.equal(response.body.agent_instance_id, process.env.T23_EXPECTED_INSTANCE);
  assert.equal(response.body.digest, process.env.T23_EXPECTED_DIGEST);
  assert.equal(response.body.generation, 10);
  assert.equal(response.body.bundle, process.env.T23_EXPECTED_BUNDLE);
  assert.equal(response.body.activation, process.env.T23_EXPECTED_ACTIVATION);
  const verifiedBundle = spawnSync(process.env.T23_VERIFIER, [process.env.T23_BUNDLE_VERIFY_CONFIG], { input: Buffer.from(response.body.bundle, "base64url"), encoding: "buffer", timeout: 5_000 });
  assert.equal(verifiedBundle.status, 0, verifiedBundle.stderr.toString("utf8"));
  const verifiedActivation = spawnSync(process.env.T23_VERIFIER, [process.env.T23_ACTIVATION_VERIFY_CONFIG], { input: Buffer.from(response.body.activation, "base64url"), encoding: "buffer", timeout: 5_000 });
  assert.equal(verifiedActivation.status, 0, verifiedActivation.stderr.toString("utf8"));
  assert.equal(consoleAuthCalls, 0, "workload route must not authenticate as a console user");

  const replay = await get(url, { authorization: `Bearer ${token}` });
  assert.equal(replay.status, 401, "identity service rejects replayed one-use assertions");
  const revoked = await get(url, { authorization: `Bearer ${revokedToken}` });
  assert.equal(revoked.status, 401, "identity service rejects a credential revoked before acceptance");
  const expired = await get(url, { authorization: `Bearer ${expiredToken}` });
  assert.equal(expired.status, 401, "identity service rejects expired workload assertions");
});
