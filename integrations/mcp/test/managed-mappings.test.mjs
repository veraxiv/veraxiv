import test from "node:test";
import assert from "node:assert/strict";
import {
  mkdtempSync,
  writeFileSync,
  chmodSync,
  symlinkSync,
  linkSync,
  rmSync,
  realpathSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "node:http";
import { once } from "node:events";
import { createHash } from "node:crypto";
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { loadManagedMappings } from "../dist/managed-mappings.js";
const config = () => ({
  schema_version: "1.0",
  profile: "postgres",
  tools: [
    { name: "execute_sql", version: "1.0", operation: "postgres-sql-proposal" },
  ],
});
function file(run) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "veraxiv-mapping-")));
  const path = join(dir, "tools.json");
  writeFileSync(path, JSON.stringify(config()), { mode: 0o600 });
  try {
    return run(path, dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
test("loads immutable explicit native mapping and preserves the operator name", () =>
  file((path) => {
    const value = loadManagedMappings(path, "postgres");
    assert.deepEqual(value, config().tools);
    assert.equal(Object.isFrozen(value), true);
    assert.equal(Object.isFrozen(value[0]), true);
  }));
test("refuses unregistered operation, version, profile and privileged selectors", () =>
  file((path) => {
    for (const value of [
      { ...config(), profile: "cloud-run" },
      {
        ...config(),
        tools: [{ ...config().tools[0], operation: "raw-execute" }],
      },
      { ...config(), tools: [{ ...config().tools[0], version: "2.0" }] },
      { ...config(), endpoint: "http://attacker" },
    ]) {
      writeFileSync(path, JSON.stringify(value));
      assert.throws(() => loadManagedMappings(path, "postgres"));
    }
  }));
test("refuses duplicate aliases, reserved built-ins and duplicate JSON fields", () =>
  file((path) => {
    for (const value of [
      { ...config(), tools: [...config().tools, ...config().tools] },
      {
        ...config(),
        tools: [{ ...config().tools[0], name: "veraxiv_execute_database" }],
      },
    ]) {
      writeFileSync(path, JSON.stringify(value));
      assert.throws(() => loadManagedMappings(path, "postgres"));
    }
    writeFileSync(
      path,
      JSON.stringify(config()).replace(
        '"profile":',
        '"profile":"postgres","profile":',
      ),
    );
    assert.throws(() => loadManagedMappings(path, "postgres"));
  }));
test("refuses shared mapping permissions, symlinks and hardlinks", () =>
  file((path, dir) => {
    chmodSync(path, 0o640);
    assert.throws(() => loadManagedMappings(path, "postgres"));
    chmodSync(path, 0o600);
    const alias = join(dir, "alias.json");
    linkSync(path, alias);
    assert.throws(() => loadManagedMappings(path, "postgres"));
    rmSync(alias);
    symlinkSync(path, alias);
    assert.throws(() => loadManagedMappings(alias, "postgres"));
  }));
test("refuses oversized mapping and missing private source", () =>
  file((path) => {
    writeFileSync(path, " ".repeat(16385));
    assert.throws(() => loadManagedMappings(path, "postgres"));
    assert.throws(() => loadManagedMappings(path + ".missing", "postgres"));
  }));
test("real stdio mapped SQL creates exact native proposal and never calls raw execution", async () => {
  const dir = realpathSync(
    mkdtempSync(join(tmpdir(), "veraxiv-mapped-stdio-")),
  );
  const path = join(dir, "tools.json");
  writeFileSync(path, JSON.stringify(config()), { mode: 0o600 });
  const digest = `sha256:${"a".repeat(64)}`;
  const requests = [];
  const state = {
    schema_version: "1.0",
    tenant_id: "tenant-fixture",
    action_id: "action-1",
    action_version: 1,
    lifecycle: "PROPOSED",
    authorization: "EVALUATING",
    approval_status: "NOT_REQUIRED",
    execution: "NOT_STARTED",
    reconciliation: "NOT_STARTED",
    receipt: "NOT_ISSUED",
    normalization_complete: true,
  };
  const api = createServer(async (req, res) => {
    let raw = "";
    for await (const chunk of req) raw += chunk;
    const body = JSON.parse(raw);
    requests.push({ path: req.url, body });
    res.setHeader("content-type", "application/json");
    if (req.url === "/v1/actions/normalize/postgres-destructive-sql") {
      const { native_request, ...refs } = body;
      res.end(
        JSON.stringify({
          schema_version: "1.0",
          proposal: {
            schema_version: "1.0",
            action_type: "database.write",
            normalizer_id: "postgres-destructive-sql",
            normalizer_version: "1.0",
            resource: {
              provider: "postgres",
              type: "database_table",
              id: "app.sessions",
              database: "prod",
              schema: "app",
              table: "sessions",
              environment: "production",
            },
            parameters: {
              operation: "delete_rows",
              request_digest: `sha256:${createHash("sha256").update(native_request.sql).digest("hex")}`,
              predicate_digest: digest,
              target_state_digest: digest,
            },
            ...refs,
          },
        }),
      );
    } else if (req.url === "/v1/actions")
      res.end(
        JSON.stringify({
          schema_version: "1.0",
          operation_id: "proposal-1",
          action_id: "action-1",
          state,
        }),
      );
    else {
      res.statusCode = 500;
      res.end("{}");
    }
  });
  api.listen(0, "127.0.0.1");
  await once(api, "listening");
  const client = new Client({ name: "mapping-contract", version: "1" });
  try {
    await client.connect(
      new StdioClientTransport({
        command: process.execPath,
        args: ["dist/server.js"],
        cwd: new URL("../", import.meta.url).pathname,
        env: {
          VERAXIV_ENDPOINT: `http://127.0.0.1:${api.address().port}`,
          VERAXIV_TOKEN: "fixture-proof",
          VERAXIV_MCP_PROFILE: "postgres",
          VERAXIV_MCP_TOOL_MAPPING_FILE: path,
        },
        stderr: "pipe",
      }),
    );
    const input = {
      sql: "DELETE FROM app.sessions WHERE id = 1",
      delegation_chain: [{ id: "grant-1", digest }],
      task_refs: [],
      artifact_refs: [],
      context_refs: [],
      idempotency_key: "mapped-1",
    };
    const response = await client.callTool({
      name: "execute_sql",
      arguments: input,
    });
    assert.equal(response.isError, undefined);
    assert.deepEqual(JSON.parse(response.content[0].text), {
      action_id: "action-1",
      status: "PROPOSED",
    });
    assert.deepEqual(
      requests.map((item) => item.path),
      ["/v1/actions/normalize/postgres-destructive-sql", "/v1/actions"],
    );
    assert.equal(requests[0].body.native_request.sql, input.sql);
    const rejected = await client.callTool({
      name: "execute_sql",
      arguments: { ...input, connection: "attacker" },
    });
    assert.equal(rejected.isError, true);
    assert.equal(requests.length, 2);
    const resource = await client.readResource({
      uri: "veraxiv://tool-contracts/1.0",
    });
    assert.equal(
      JSON.parse(resource.contents[0].text).contracts.find(
        (item) => item.name === "execute_sql",
      ).effect,
      "stage-proposal",
    );
  } finally {
    await client.close();
    api.closeAllConnections();
    await new Promise((resolve) => api.close(resolve));
    rmSync(dir, { recursive: true, force: true });
  }
});
