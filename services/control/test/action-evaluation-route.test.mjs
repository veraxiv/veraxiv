import assert from "node:assert/strict";
import { createServer as createNetServer } from "node:net";
import { createServer as createHttpServer, request } from "node:http";
import { chmodSync, mkdtempSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { ActionProposalService } from "../dist/action-proposals.js";
import { createControlServer } from "../dist/server.js";

// Own the real native checked transport configuration for this isolated module.
const transportKeys=["VERAXIV_GATEWAY_QUERY_BIN","VERAXIV_GATEWAY_PEER_UID","VERAXIV_GATEWAY_SOCKET_GID"];
const previousTransport=Object.fromEntries(transportKeys.map(key=>[key,process.env[key]]));
test.before(()=>{
  process.env.VERAXIV_GATEWAY_QUERY_BIN=new URL("../../../enforcement/crypto/target/debug/veraxiv-gateway-query",import.meta.url).pathname;
  process.env.VERAXIV_GATEWAY_PEER_UID=String(process.geteuid());
  process.env.VERAXIV_GATEWAY_SOCKET_GID="private";
});
test.after(()=>{for(const key of transportKeys){if(previousTransport[key]===undefined)delete process.env[key];else process.env[key]=previousTransport[key];}});

function call(url, headers, body) {
  return new Promise((resolve, reject) => {
    const req = request(url, { method: "POST", headers }, (res) => {
      const chunks = [];
      res.on("data", (chunk) => chunks.push(chunk));
      res.on("end", () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString("utf8") }));
    });
    req.on("error", reject);
    req.end(body);
  });
}

async function fixture(t, responseStatus = 200, responseBody = { status: "EVALUATED" }, operation = "evaluate") {
  const directory = realpathSync(mkdtempSync("/tmp/vrx-evaluate-route-"));
  chmodSync(directory, 0o700);
  const socketPath = join(directory, "evaluation.sock");
  const requests = [];
  const evaluator = createNetServer((socket) => {
    const chunks = [];
    socket.on("data", (chunk) => chunks.push(Buffer.from(chunk)));
    socket.on("end", () => {
      requests.push(Buffer.concat(chunks).toString("utf8"));
      const payload = Buffer.from(JSON.stringify(responseBody));
      socket.end(`HTTP/1.1 ${responseStatus} Result\r\nContent-Type: application/json\r\nContent-Length: ${payload.length}\r\nConnection: close\r\n\r\n${payload}`);
    });
  });
  await new Promise((resolve, reject) => evaluator.listen(socketPath, resolve).once("error", reject));
  chmodSync(socketPath, 0o600);
  let api;
  t.after(async () => {
    if (api) await new Promise((resolve) => api.close(resolve));
    await new Promise((resolve) => evaluator.close(resolve));
    rmSync(directory, { recursive: true, force: true });
  });
  let consoleAuthCalls = 0;
  api = createControlServer({}, { authenticate: async () => { consoleAuthCalls += 1; throw new Error("SHOULD_NOT_USE_CONSOLE_AUTH"); } }, undefined, undefined, undefined,
    new ActionProposalService({}, "unused-identity.sock", process.env.VERAXIV_TEST_VALIDATOR_BIN ?? new URL("../../../enforcement/crypto/target/debug/veraxiv-validate", import.meta.url).pathname, socketPath));
  await new Promise((resolve) => api.listen(0, "127.0.0.1", resolve));
  return { url: `http://127.0.0.1:${api.address().port}/v1/actions/action-123/${operation}`, requests, get consoleAuthCalls() { return consoleAuthCalls; } };
}

test("evaluate endpoint forwards only the fresh bearer and action path to Rust", async (t) => {
  const f = await fixture(t);
  const response = await call(f.url, { authorization: "Bearer one-use-assertion" });
  assert.equal(response.status, 200);
  assert.deepEqual(JSON.parse(response.body), { status: "EVALUATED" });
  assert.equal(f.requests.length, 1);
  assert.match(f.requests[0], /^POST \/v1\/actions\/action-123\/evaluate HTTP\/1\.1\r\n/);
  assert.match(f.requests[0], /\r\nAuthorization: Bearer one-use-assertion\r\n/);
  assert.match(f.requests[0], /\r\nContent-Length: 0\r\n/);
  assert.equal(f.requests[0].includes("tenant_id"), false);
  assert.equal(f.consoleAuthCalls, 0);
});

test("evaluate endpoint rejects selectors, bodies, and duplicate bearer before Rust", async (t) => {
  const f = await fixture(t);
  assert.equal((await call(`${f.url}?outcome=ALLOW`, { authorization: "Bearer token" })).status, 400);
  assert.equal((await call(f.url, { authorization: "Bearer token", "content-type": "application/json" }, JSON.stringify({ outcome: "ALLOW" }))).status, 400);
  const duplicate = await call(f.url, { authorization: ["Bearer first", "Bearer second"] });
  assert.equal(duplicate.status, 401);
  assert.equal(f.requests.length, 0);
});

test("missing evaluator fails unavailable without falling through to console authentication", async (t) => {
  let api;
  t.after(async () => { if (api) await new Promise((resolve) => api.close(resolve)); });
  let authCalls = 0;
  api = createControlServer({}, { authenticate: async () => { authCalls += 1; throw new Error("SHOULD_NOT_USE_CONSOLE_AUTH"); } }, undefined, undefined, undefined,
    new ActionProposalService({}, "unused-identity.sock", "unused-validator"));
  await new Promise((resolve) => api.listen(0, "127.0.0.1", resolve));
  const response = await call(`http://127.0.0.1:${api.address().port}/v1/actions/action-123/evaluate`, { authorization: "Bearer token" });
  assert.equal(response.status, 503);
  assert.equal(authCalls, 0);
});

test("managed execute validates the contract and forwards workload authority to Rust", async (t) => {
  const operationResponse = { schema_version: "1.0", operation_id: "claim-1", action_id: "action-123", state: {
    schema_version: "1.0", tenant_id: "tenant-a", action_id: "action-123", action_version: 2,
    lifecycle: "EVALUATING", authorization: "ALLOW", approval_status: "NOT_REQUIRED", execution: "CLAIMED", reconciliation: "NOT_STARTED",
    normalization_complete: true, receipt: "NOT_ISSUED",
  } };
  const f = await fixture(t, 200, { claim_id: "claim-1", authorization_id: "authorization-1", status: "COMPLETED", adapter_permission: false, operation_response: operationResponse }, "execute");
  const body = JSON.stringify({ schema_version: "1.0", idempotency_key: "execute-123" });
  const response = await call(f.url, { authorization: "Bearer one-use-assertion", "content-type": "application/json" }, body);
  assert.equal(response.status, 202);
  assert.deepEqual(JSON.parse(response.body), operationResponse);
  assert.equal(f.requests.length, 1);
  assert.match(f.requests[0], /^POST \/v1\/actions\/action-123\/execute HTTP\/1\.1\r\n/);
  assert.match(f.requests[0], /\r\nAuthorization: Bearer one-use-assertion\r\n/);
  assert.match(f.requests[0], /\r\nContent-Type: application\/json\r\n/);
  assert.match(f.requests[0], /\r\n\r\n\{"idempotency_key":"execute-123","schema_version":"1.0"\}$/);
  assert.equal(f.consoleAuthCalls, 0);
});

test("managed execute rejects malformed contracts and duplicate bearer before Rust", async (t) => {
  const f = await fixture(t, 202, { status: "DISPATCHED" }, "execute");
  const malformed = await call(f.url, { authorization: "Bearer token", "content-type": "application/json" }, JSON.stringify({ schema_version: "1.0", idempotency_key: "bad key", outcome: "ALLOW" }));
  assert.equal(malformed.status, 400);
  assert.deepEqual(JSON.parse(malformed.body), { error: "INVALID_EXECUTE_REQUEST" });
  const duplicate = await call(f.url, { authorization: ["Bearer first", "Bearer second"], "content-type": "application/json" }, JSON.stringify({ schema_version: "1.0", idempotency_key: "execute-123" }));
  assert.equal(duplicate.status, 401);
  assert.equal(f.requests.length, 0);
  assert.equal(f.consoleAuthCalls, 0);
});

test("human approval forwards the dedicated bearer and exact request to Rust without console auth", async (t) => {
  const operationResponse = { schema_version: "1.0", operation_id: "approval-1", action_id: "action-123", state: {
    schema_version: "1.0", tenant_id: "tenant-a", action_id: "action-123", action_version: 3,
    lifecycle: "EVALUATING", authorization: "REQUIRE_APPROVAL", approval_status: "WAITING_APPROVAL", execution: "NOT_STARTED", reconciliation: "NOT_STARTED",
    normalization_complete: true, receipt: "NOT_ISSUED",
  } };
  const f = await fixture(t, 200, operationResponse, "approvals");
  const request = { schema_version: "1.0", idempotency_key: "approval-123", disposition: "APPROVED" };
  const response = await call(f.url, { authorization: "Bearer human-audience-token", "content-type": "application/json" }, JSON.stringify(request));
  assert.equal(response.status, 202);
  assert.deepEqual(JSON.parse(response.body), operationResponse);
  assert.equal(f.requests.length, 1);
  assert.match(f.requests[0], /^POST \/v1\/actions\/action-123\/approvals HTTP\/1\.1\r\n/);
  assert.match(f.requests[0], /\r\nAuthorization: Bearer human-audience-token\r\n/);
  assert.match(f.requests[0], /\r\n\r\n\{"disposition":"APPROVED","idempotency_key":"approval-123","schema_version":"1\.0"\}$/);
  assert.equal(f.requests[0].includes("tenant_id"), false);
  assert.equal(f.consoleAuthCalls, 0);
});

test("human approval rejects substituted fields, selectors and duplicate bearer before Rust", async (t) => {
  const f = await fixture(t, 200, {}, "approvals");
  const body = { schema_version: "1.0", idempotency_key: "approval-123", action_digest: `sha256:${"a".repeat(64)}`,
    decision_context_digest: `sha256:${"b".repeat(64)}`, disposition: "APPROVED" };
  assert.equal((await call(`${f.url}?tenant_id=tenant-a`, { authorization: "Bearer token", "content-type": "application/json" }, JSON.stringify(body))).status, 400);
  assert.equal((await call(f.url, { authorization: "Bearer token", "content-type": "application/json" }, JSON.stringify({ ...body, tenant_id: "tenant-a" }))).status, 400);
  assert.equal((await call(f.url, { authorization: ["Bearer first", "Bearer second"], "content-type": "application/json" }, JSON.stringify(body))).status, 401);
  assert.equal(f.requests.length, 0);
  assert.equal(f.consoleAuthCalls, 0);
});

test("human approval preserves fail-closed reviewer errors returned by Rust", async (t) => {
  const f = await fixture(t, 403, { error: "FORBIDDEN" }, "approvals");
  const body = { schema_version: "1.0", idempotency_key: "approval-forbidden", disposition: "APPROVED" };
  const response = await call(f.url, { authorization: "Bearer human-token", "content-type": "application/json" }, JSON.stringify(body));
  assert.equal(response.status, 403);
  assert.deepEqual(JSON.parse(response.body), { error: "FORBIDDEN" });
  assert.equal(f.consoleAuthCalls, 0);
});

test("human approval rejects a malformed success response from the private gateway", async (t) => {
  const f = await fixture(t, 200, { action_id: "action-123", authorization: "ALLOW" }, "approvals");
  const body = { schema_version: "1.0", idempotency_key: "approval-bad-response", disposition: "APPROVED" };
  const response = await call(f.url, { authorization: "Bearer human-token", "content-type": "application/json" }, JSON.stringify(body));
  assert.equal(response.status, 503);
  assert.deepEqual(JSON.parse(response.body), { error: "APPROVAL_GATEWAY_BAD_RESPONSE" });
  assert.equal(f.consoleAuthCalls, 0);
});

test("unconfigured human approval gateway fails closed without console-auth fallback", async (t) => {
  let api;
  t.after(async () => { if (api) await new Promise((resolve) => api.close(resolve)); });
  let authCalls = 0;
  const validator = process.env.VERAXIV_TEST_VALIDATOR_BIN ?? new URL("../../../enforcement/crypto/target/debug/veraxiv-validate", import.meta.url).pathname;
  api = createControlServer({}, { authenticate: async () => { authCalls += 1; throw new Error("SHOULD_NOT_USE_CONSOLE_AUTH"); } }, undefined, undefined, undefined,
    new ActionProposalService({}, "unused-identity.sock", validator));
  await new Promise((resolve) => api.listen(0, "127.0.0.1", resolve));
  const body = { schema_version: "1.0", idempotency_key: "approval-unconfigured", disposition: "APPROVED" };
  const response = await call(`http://127.0.0.1:${api.address().port}/v1/actions/action-123/approvals`,
    { authorization: "Bearer human-token", "content-type": "application/json" }, JSON.stringify(body));
  assert.equal(response.status, 503);
  assert.deepEqual(JSON.parse(response.body), { error: "APPROVAL_GATEWAY_UNAVAILABLE" });
  assert.equal(authCalls, 0);
});
