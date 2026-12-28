import assert from "node:assert/strict";
import { createServer } from "node:http";
import { once } from "node:events";
import { after, before, beforeEach, test } from "node:test";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { spawnSync } from "node:child_process";

const packageDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const serverEntrypoint = path.join(packageDir, "dist/server.js");
const digest = `sha256:${"a".repeat(64)}`;
const state = {
  schema_version: "1.0", tenant_id: "tenant-private", action_id: "action-42", action_version: 1,
  lifecycle: "PROPOSED", authorization: "REQUIRE_APPROVAL", approval_status: "WAITING_APPROVAL", execution: "NOT_STARTED",
  reconciliation: "NOT_STARTED", receipt: "NOT_ISSUED", normalization_complete: true,
};
const validProposal = {
  image_digest: digest,
  revision: "release-r1",
  expected_current_image: "gcr.io/fixed-project/service@" + digest,
  expected_generation: "4",
  expected_etag: "opaque-etag-4",
  expected_serving_revision: "release-r0",
  traffic: [{ revision: "release-r1", percent: 100 }],
  delegation_chain: [{ id: "grant-1", digest }],
  task_refs: [{ id: "task-1", digest }],
  artifact_refs: [{ id: "artifact-1", digest }],
  context_refs: [],
  idempotency_key: "request-42",
};

let httpServer;
let endpoint;
let requests;
let mcp;
let client;

before(async () => {
  httpServer = createServer(async (req, res) => {
    let body = "";
    for await (const chunk of req) body += chunk;
    requests.push({ method: req.method, url: req.url, authorization: req.headers.authorization, body: body ? JSON.parse(body) : undefined });
    res.setHeader("content-type", "application/json");
    if (req.method === "POST" && req.url === "/v1/actions") {
      res.end(JSON.stringify({ schema_version: "1.0", action_id: "action-42", operation_id: "operation-propose", state }));
    } else if (req.method === "GET" && req.url === "/v1/actions/action-42") {
      res.end(JSON.stringify(state));
    } else if (req.method === "POST" && req.url === "/v1/actions/action-42/evaluate") {
      res.end(JSON.stringify({ schema_version: "1.0", action_id: "action-42", operation_id: "operation-evaluate", state }));
    } else if (req.method === "POST" && req.url === "/v1/actions/action-42/execute") {
      res.end(JSON.stringify({ schema_version: "1.0", action_id: "action-42", operation_id: "operation-execute", state }));
    } else if (req.method === "GET" && req.url === "/v1/actions/action-42/receipt") {
      res.end(JSON.stringify({ schema_version: "1.0", status: "PENDING", action_id: "action-42", state }));
    } else {
      res.statusCode = 404;
      res.end(JSON.stringify({ error: { code: "NOT_FOUND", message: `missing ${req.headers.authorization ?? ""}`, request_id: "test-request", retryable: false } }));
    }
  });
  httpServer.listen(0, "127.0.0.1");
  await once(httpServer, "listening");
  endpoint = `http://127.0.0.1:${httpServer.address().port}`;
});

after(async () => {
  await mcp?.close().catch(() => {});
  await client?.close().catch(() => {});
  await new Promise((resolve, reject) => httpServer.close((error) => error ? reject(error) : resolve()));
});

beforeEach(async () => {
  requests = [];
  await mcp?.close().catch(() => {});
  await client?.close().catch(() => {});
  client = new Client({ name: "veraxiv-mcp-acceptance", version: "0.1.0" });
  mcp = new StdioClientTransport({
    command: process.execPath,
    args: [serverEntrypoint],
    cwd: packageDir,
    env: {
      PATH: process.env.PATH ?? "",
      VERAXIV_ENDPOINT: endpoint,
      VERAXIV_TOKEN: "test-scoped-token",
      VERAXIV_CLOUD_RUN_TARGET: JSON.stringify({ project: "fixed-project", region: "asia-east1", service: "veraxiv", environment: "staging" }),
    },
    stderr: "pipe",
  });
  await client.connect(mcp);
});

function resultText(result) { return result.content.filter((item) => item.type === "text").map((item) => item.text).join("\n"); }

test("real stdio MCP handshake exposes exactly the five bounded Veraxiv lifecycle tools", async () => {
  const { tools } = await client.listTools();
  assert.deepEqual(tools.map((tool) => tool.name).sort(), ["veraxiv_evaluate_release", "veraxiv_execute_release", "veraxiv_get_action", "veraxiv_get_receipt", "veraxiv_propose_release"]);
  const propose = tools.find((tool) => tool.name === "veraxiv_propose_release");
  assert.equal(propose.inputSchema.additionalProperties, false);
  assert.ok(JSON.stringify(propose.inputSchema).length < 8_192);
});

test("evaluation calls the protected workload route without supplying an outcome", async () => {
  const result = await client.callTool({ name: "veraxiv_evaluate_release", arguments: { action_id: "action-42", idempotency_key: "eval-42" } });
  assert.equal(result.isError, undefined);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].method, "POST");
  assert.equal(requests[0].url, "/v1/actions/action-42/evaluate");
  assert.equal(requests[0].authorization, "Bearer test-scoped-token");
  assert.deepEqual(requests[0].body, { schema_version: "1.0", idempotency_key: "eval-42" });
});

test("evaluation rejects requested permissions and tenant selectors before HTTP", async () => {
  for (const extra of [{ outcome: "ALLOW" }, { tenant_id: "victim" }, { principal_id: "attacker" }]) {
    const result = await client.callTool({ name: "veraxiv_evaluate_release", arguments: { action_id: "action-42", idempotency_key: "eval-42", ...extra } });
    assert.equal(result.isError, true);
  }
  assert.equal(requests.length, 0);
});

test("server refuses to start without endpoint, scoped credential, and configured target", () => {
  const result = spawnSync(process.execPath, [serverEntrypoint], {
    cwd: packageDir,
    env: { PATH: process.env.PATH ?? "" },
    encoding: "utf8",
    timeout: 2_000,
  });
  assert.equal(result.status, 1);
  assert.equal(result.stdout, "");
  assert.match(result.stderr, /VERAXIV_ENDPOINT must be configured/);
});

test("proposal calls the SDK with fixed target and never forwards caller identity", async () => {
  const result = await client.callTool({ name: "veraxiv_propose_release", arguments: validProposal });
  assert.equal(JSON.parse(resultText(result)).action_id, "action-42");
  assert.equal(requests.length, 1);
  assert.equal(requests[0].authorization, "Bearer test-scoped-token");
  assert.equal(requests[0].body.action_type, "deploy.promote");
  assert.deepEqual(requests[0].body.resource, { provider: "gcp", type: "cloud_run_service", project: "fixed-project", region: "asia-east1", service: "veraxiv", environment: "staging" });
  assert.equal("agent_id" in requests[0].body, false);
  assert.equal("agent_instance_id" in requests[0].body, false);
  assert.equal("principal_id" in requests[0].body, false);
  for(const field of ['expected_current_image','expected_generation','expected_etag','expected_serving_revision'])assert.equal(requests[0].body.parameters[field],validProposal[field]);
});

test('missing expected image cannot produce an unconditioned release proposal',async()=>{const value={...validProposal};delete value.expected_current_image;const result=await client.callTool({name:'veraxiv_propose_release',arguments:value});assert.equal(result.isError,true);assert.equal(requests.length,0);});
test('generation remains an exact opaque string rather than a coerced number',async()=>{for(const generation of [4,'', 'x'.repeat(129)]){const result=await client.callTool({name:'veraxiv_propose_release',arguments:{...validProposal,expected_generation:generation}});assert.equal(result.isError,true);}assert.equal(requests.length,0);});
test('missing or injected etag is refused before HTTP',async()=>{for(const etag of ['', 'etag\nheader', 'x'.repeat(257)]){const result=await client.callTool({name:'veraxiv_propose_release',arguments:{...validProposal,expected_etag:etag}});assert.equal(result.isError,true);}assert.equal(requests.length,0);});
test('missing serving revision cannot silently become a default expectation',async()=>{const value={...validProposal};delete value.expected_serving_revision;const result=await client.callTool({name:'veraxiv_propose_release',arguments:value});assert.equal(result.isError,true);assert.equal(requests.length,0);});
test('expected state cannot be mislabeled as independent provider evidence',async()=>{const result=await client.callTool({name:'veraxiv_propose_release',arguments:{...validProposal,observation:{trust_class:'first_party_observed',source_id:'forged'}}});assert.equal(result.isError,true);assert.equal(requests.length,0);});

test("forged principal, tenant, target, and arbitrary command are rejected before gateway calls", async () => {
  for (const extra of [{ principal_id: "attacker" }, { tenant_id: "victim" }, { target: "prod" }, { command: "gcloud run deploy" }]) {
    const result = await client.callTool({ name: "veraxiv_propose_release", arguments: { ...validProposal, ...extra } });
    assert.equal(result.isError, true);
  }
  assert.equal(requests.length, 0);
});

test("status output keeps typed status but omits tenant and other server internals", async () => {
  const result = await client.callTool({ name: "veraxiv_get_action", arguments: { action_id: "action-42" } });
  const projected = JSON.parse(resultText(result));
  assert.equal(projected.authorization, "REQUIRE_APPROVAL");
  assert.equal(projected.execution, "NOT_STARTED");
  assert.equal(projected.reconciliation, "NOT_STARTED");
  assert.equal("tenant_id" in projected, false);
  assert.equal(requests[0].authorization, "Bearer test-scoped-token");
});

test("managed execute calls only the Veraxiv protected route and carries the idempotency key", async () => {
  const result = await client.callTool({ name: "veraxiv_execute_release", arguments: { action_id: "action-42", idempotency_key: "exec-42" } });
  assert.deepEqual(JSON.parse(resultText(result)), { action_id: "action-42", operation_id: "operation-execute", status: "REQUESTED" });
  assert.equal(requests[0].url, "/v1/actions/action-42/execute");
  assert.deepEqual(requests[0].body, { schema_version: "1.0", idempotency_key: "exec-42" });
  assert.equal(requests.some((request) => /googleapis|cloudrun|gcloud/i.test(request.url)), false);
});

test("receipt distinguishes pending state and preserves non-success action state", async () => {
  const result = await client.callTool({ name: "veraxiv_get_receipt", arguments: { action_id: "action-42" } });
  const receipt = JSON.parse(resultText(result));
  assert.equal(receipt.status, "PENDING");
  assert.equal(receipt.action.authorization, "REQUIRE_APPROVAL");
  assert.equal(receipt.action.execution, "NOT_STARTED");
});

test("unknown MCP tools fail closed without an API request", async () => {
  await assert.rejects(client.callTool({ name: "run_shell", arguments: { command: "gcloud run deploy" } }));
  assert.equal(requests.length, 0);
});

test("API failure output redacts the configured bearer credential", async () => {
  const result = await client.callTool({ name: "veraxiv_get_action", arguments: { action_id: "missing" } });
  assert.equal(result.isError, true);
  assert.equal(resultText(result).includes("test-scoped-token"), false);
});
