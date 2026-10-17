import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { once } from "node:events";
import { after, before, beforeEach, test } from "node:test";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { fileURLToPath } from "node:url";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { loadConfig } from "../dist/server.js";

const packageDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const serverEntrypoint = path.join(packageDir, "dist/server.js");
const digest = `sha256:${"a".repeat(64)}`;
const state = {
  schema_version: "1.0", tenant_id: "tenant-private", action_id: "action-42", action_version: 1,
  lifecycle: "PROPOSED", authorization: "REQUIRE_APPROVAL", approval_status: "WAITING_APPROVAL", execution: "NOT_STARTED",
  reconciliation: "NOT_STARTED", receipt: "NOT_ISSUED", normalization_complete: true,
};
const databaseInput = {
  sql: "DELETE FROM app.sessions WHERE id = 42",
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
    let raw = "";
    for await (const chunk of req) raw += chunk;
    const body = raw ? JSON.parse(raw) : undefined;
    requests.push({ method: req.method, url: req.url, authorization: req.headers.authorization, body });
    res.setHeader("content-type", "application/json");
    if (req.method === "POST" && req.url === "/v1/actions/normalize/postgres-destructive-sql") {
      const { native_request, ...refs } = body;
      res.end(JSON.stringify({
        schema_version: "1.0",
        proposal: {
          schema_version: "1.0",
          action_type: "database.write",
          normalizer_id: "postgres-destructive-sql",
          normalizer_version: "1.0",
          resource: { provider: "postgres", type: "database_table", id: "app.sessions", database: "prod", schema: "app", table: "sessions", environment: "production" },
          parameters: {
            operation: "delete_rows",
            request_digest: `sha256:${createHash("sha256").update(native_request.sql).digest("hex")}`,
            predicate_digest: digest,
            target_state_digest: digest,
          },
          ...refs,
        },
      }));
    } else if (req.method === "POST" && req.url === "/v1/actions") {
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
    env: { PATH: process.env.PATH ?? "", VERAXIV_ENDPOINT: endpoint, VERAXIV_TOKEN: "test-scoped-token", VERAXIV_MCP_PROFILE: "postgres" },
    stderr: "pipe",
  });
  await client.connect(mcp);
});

function resultText(result) { return result.content.filter((item) => item.type === "text").map((item) => item.text).join("\n"); }

test("stdio MCP handshake exposes only the local PostgreSQL lifecycle tools", async () => {
  const { tools } = await client.listTools();
  assert.deepEqual(tools.map((tool) => tool.name).sort(), [
    "veraxiv_attach_task_reference", "veraxiv_evaluate_database", "veraxiv_execute_database",
    "veraxiv_get_action", "veraxiv_get_receipt", "veraxiv_propose_database",
  ]);
  assert.equal(tools.some((tool) => /release|cloud/i.test(tool.name)), false);
  const propose = tools.find((tool) => tool.name === "veraxiv_propose_database");
  assert.equal(propose.inputSchema.additionalProperties, false);
  assert.ok(JSON.stringify(propose.inputSchema).length < 8_192);
});

test("proposal stages exact SQL through native normalization, then persists the normalized action", async () => {
  const result = await client.callTool({ name: "veraxiv_propose_database", arguments: databaseInput });
  assert.equal(JSON.parse(resultText(result)).action_id, "action-42");
  assert.equal(requests.length, 2);
  assert.equal(requests[0].url, "/v1/actions/normalize/postgres-destructive-sql");
  assert.equal(requests[0].authorization, "Bearer test-scoped-token");
  assert.deepEqual(requests[0].body.native_request, { sql: databaseInput.sql });
  assert.equal(requests[1].url, "/v1/actions");
  assert.equal(requests[1].body.action_type, "database.write");
  assert.deepEqual(requests[1].body.resource, { provider: "postgres", type: "database_table", id: "app.sessions", database: "prod", schema: "app", table: "sessions", environment: "production" });
  for (const field of ["tenant_id", "principal_id", "agent_id", "target", "credential"]) assert.equal(field in requests[1].body, false);
});

test("caller supplied identity, target, and command selectors are rejected before HTTP", async () => {
  for (const extra of [
    { tenant_id: "victim" }, { principal_id: "attacker" }, { target: "production" },
    { credential: "attacker-secret" }, { command: "DROP DATABASE prod" },
  ]) {
    const result = await client.callTool({ name: "veraxiv_propose_database", arguments: { ...databaseInput, ...extra } });
    assert.equal(result.isError, true);
  }
  assert.equal(requests.length, 0);
});

test("configuration defaults to postgres and rejects external target profiles", () => {
  assert.equal(loadConfig({ VERAXIV_ENDPOINT: endpoint, VERAXIV_TOKEN: "scoped-token" }).profile, "postgres");
  assert.throws(() => loadConfig({ VERAXIV_ENDPOINT: endpoint, VERAXIV_TOKEN: "scoped-token", VERAXIV_MCP_PROFILE: "cloud-run" }), /Unsupported MCP profile/);
  assert.throws(() => loadConfig({ VERAXIV_ENDPOINT: endpoint, VERAXIV_TOKEN: "scoped-token", VERAXIV_CLOUD_RUN_TARGET: "{}" }), /not included/);
});

test("server refuses to start without endpoint and scoped credential", () => {
  const result = spawnSync(process.execPath, [serverEntrypoint], {
    cwd: packageDir, env: { PATH: process.env.PATH ?? "" }, encoding: "utf8", timeout: 2_000,
  });
  assert.equal(result.status, 1);
  assert.equal(result.stdout, "");
  assert.match(result.stderr, /VERAXIV_ENDPOINT must be configured/);
});

test("evaluation rejects caller permissions and uses the protected local route", async () => {
  for (const extra of [{ outcome: "ALLOW" }, { tenant_id: "victim" }, { principal_id: "attacker" }]) {
    const result = await client.callTool({ name: "veraxiv_evaluate_database", arguments: { action_id: "action-42", idempotency_key: "eval-42", ...extra } });
    assert.equal(result.isError, true);
  }
  assert.equal(requests.length, 0);
  const result = await client.callTool({ name: "veraxiv_evaluate_database", arguments: { action_id: "action-42", idempotency_key: "eval-42" } });
  assert.equal(result.isError, undefined);
  assert.equal(requests[0].url, "/v1/actions/action-42/evaluate");
  assert.deepEqual(requests[0].body, { schema_version: "1.0", idempotency_key: "eval-42" });
});

test("managed execution requests only the persisted database action with idempotency", async () => {
  const result = await client.callTool({ name: "veraxiv_execute_database", arguments: { action_id: "action-42", idempotency_key: "exec-42" } });
  assert.deepEqual(JSON.parse(resultText(result)), { action_id: "action-42", operation_id: "operation-execute", status: "REQUESTED" });
  assert.equal(requests[0].url, "/v1/actions/action-42/execute");
  assert.deepEqual(requests[0].body, { schema_version: "1.0", idempotency_key: "exec-42" });
});

test("status and receipt projections omit tenant internals and preserve pending state", async () => {
  const status = await client.callTool({ name: "veraxiv_get_action", arguments: { action_id: "action-42" } });
  const projected = JSON.parse(resultText(status));
  assert.equal(projected.authorization, "REQUIRE_APPROVAL");
  assert.equal("tenant_id" in projected, false);
  const receipt = await client.callTool({ name: "veraxiv_get_receipt", arguments: { action_id: "action-42" } });
  const pending = JSON.parse(resultText(receipt));
  assert.equal(pending.status, "PENDING");
  assert.equal(pending.action.execution, "NOT_STARTED");
});

test("unknown MCP tools fail closed without an API request", async () => {
  await assert.rejects(client.callTool({ name: "run_shell", arguments: { command: "DROP DATABASE prod" } }));
  assert.equal(requests.length, 0);
});

test("API failure output redacts the configured bearer credential", async () => {
  const result = await client.callTool({ name: "veraxiv_get_action", arguments: { action_id: "missing" } });
  assert.equal(result.isError, true);
  assert.equal(resultText(result).includes("test-scoped-token"), false);
});
