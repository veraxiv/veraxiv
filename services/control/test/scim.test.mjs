import test from "node:test";
import assert from "node:assert/strict";
import { createControlServer } from "../dist/server.js";
import { localControlRuntimeConfig, startLocalControlRuntime } from "../dist/main.js";
import { scimConnectorConfigFromEnvironment } from "../dist/scim-config.js";
import { ScimProvisioningService, SCIM_PATCH_SCHEMA, SCIM_USER_SCHEMA } from "../dist/scim.js";
import { PostgresScimDirectory } from "../dist/scim-postgres.js";

test("SCIM revocation selects its reservation from locked OIDC membership state", async () => {
  for (const [membershipRows, expected] of [[0, "USER_ONLY"], [1, "USER"]]) {
    const order = [];
    const client = {
      async query(sql) {
        if (sql.includes("FOR UPDATE OF u,p")) return { rows: [
          { resource_id: "user-a", issuer: "issuer-a", external_id: "subject-a", status: "active" },
        ] };
        if (sql.startsWith("SELECT 1 FROM vrx_control.oidc_memberships") && sql.endsWith("FOR UPDATE")) {
          order.push("lock");
          return { rowCount: membershipRows };
        }
        if (sql.startsWith("UPDATE ")) order.push("write");
        if (sql === "COMMIT") order.push("commit");
        return { rows: [] };
      },
      release() {},
    };
    const directory = new PostgresScimDirectory({ connect: async () => client }, (tenant, kind) => ({
      async start() {
        assert.equal(tenant, "tenant-a");
        return {
          async beforeWrite() { order.push(kind()); },
          async stage() { order.push("stage"); },
          async acknowledgeCommit() { order.push("ack"); },
          close() {},
        };
      },
    }));
    assert.equal(await directory.revoke(baseConfig.connectors[0], "user-a", "request-a"), true);
    assert.deepEqual(order, ["lock", expected, "write", "write", "write", "stage", "commit", "ack"]);
  }
});

const token = `scim-local-${"x".repeat(40)}`;
const baseConfig = {
  publicOrigin: "http://127.0.0.1:8080",
  connectors: [{ id: "entra-prod", tenantId: "tenant-a", organizationId: "org-a", issuer: "https://login.example.test/", token }],
};
const newUser = (overrides = {}) => ({
  schemas: [SCIM_USER_SCHEMA], externalId: "00u-subject-1", userName: "alice@example.test", active: true, ...overrides,
});

class MemoryDirectory {
  users = new Map();
  calls = [];
  async create(connector, input, requestId) {
    this.calls.push(["create", connector.tenantId, connector.issuer, requestId]);
    if ([...this.users.values()].some((u) => u.externalId === input.externalId || u.userName.toLowerCase() === input.userName.toLowerCase())) throw new Error("SCIM_RESOURCE_CONFLICT");
    const createdAt = new Date("2026-10-07T00:00:00.000Z").toISOString();
    const user = { id: "scim_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", ...input, version: 1, createdAt, modifiedAt: createdAt };
    this.users.set(user.id, user); return user;
  }
  async get(connector, id) { this.calls.push(["get", connector.tenantId]); return this.users.get(id); }
  async list(connector, filter, startIndex, count) {
    this.calls.push(["list", connector.tenantId, filter, startIndex, count]);
    const found = [...this.users.values()].filter((u) => !filter || (filter.attribute === "externalId" ? u.externalId === filter.value : u.userName.toLowerCase() === filter.value.toLowerCase()));
    return { totalResults: found.length, users: count === 0 ? [] : found.slice(startIndex - 1, startIndex - 1 + count) };
  }
  async setActive(connector, id, active) {
    this.calls.push(["setActive", connector.tenantId]); const old = this.users.get(id); if (!old) return undefined;
    const user = { ...old, active, version: old.version + 1, modifiedAt: new Date("2026-10-07T00:01:00.000Z").toISOString() };
    this.users.set(id, user); return user;
  }
  async revoke(connector, id) { this.calls.push(["revoke", connector.tenantId]); return this.users.delete(id); }
}

async function withServer(run, config = baseConfig) {
  const directory = new MemoryDirectory();
  const service = new ScimProvisioningService(config, directory);
  const auth = { authenticate: async () => { throw new Error("AUTHENTICATION_FAILED"); } };
  const server = createControlServer({}, auth, undefined, undefined, service);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  try { await run(`http://127.0.0.1:${address.port}/scim/v2`, directory); }
  finally { await new Promise((resolve, reject) => server.close((err) => err ? reject(err) : resolve())); }
}
const headers = { authorization: `Bearer ${token}`, "content-type": "application/scim+json" };

test("SCIM connector configuration pins tenant, organization and issuer to server context", () => {
  const config = scimConnectorConfigFromEnvironment({
    VERAXIV_CONTROL_PUBLIC_ORIGIN: "https://control.example.test/",
    VERAXIV_SCIM_CONNECTORS: JSON.stringify([{ id: "idp-1", tenant_id: "tenant-a", organization_id: "org-a", issuer: "https://idp.example.test/tenant/123/", token }]),
  });
  assert.equal(config.connectors[0].tenantId, "tenant-a");
  assert.throws(() => scimConnectorConfigFromEnvironment({ VERAXIV_CONTROL_PUBLIC_ORIGIN: "https://control.example.test/", VERAXIV_SCIM_CONNECTORS: JSON.stringify([{ id: "idp-1", tenant_id: "tenant-a", organization_id: "org-a", issuer: "https://idp.example.test/", token, tenantId: "attacker" }]) }), /SCIM_CONFIGURATION_INVALID/);
  assert.throws(() => scimConnectorConfigFromEnvironment({ VERAXIV_CONTROL_PUBLIC_ORIGIN: "https://control.example.test/", VERAXIV_SCIM_CONNECTORS: "not-json" }), /SCIM_CONFIGURATION_INVALID/);
});

test("SCIM runtime requires a separate PostgreSQL URL using the restricted database login", async () => {
  const env = {
    VERAXIV_CONTROL_RUNTIME_MODE: "LOCAL_SANDBOX",
    VERAXIV_CONTROL_DATABASE_URL: "postgres://vrx_control_runtime:runtime@127.0.0.1:5432/veraxiv",
    VERAXIV_CONTROL_OPA_BINARY: "/usr/local/bin/opa", VERAXIV_CONTROL_OPA_VERSION: "1.2.3",
    VERAXIV_CONTROL_SIGNER_BINARY: "/usr/local/bin/veraxiv-signer", VERAXIV_CONTROL_SIGNER_CONFIG: "/tmp/signer.json",
    VERAXIV_CONTROL_PUBLIC_ORIGIN: "https://control.example.test/",
    VERAXIV_SCIM_CONNECTORS: JSON.stringify([{ id: "idp-1", tenant_id: "tenant-a", organization_id: "org-a", issuer: "https://idp.example.test/tenant/123/", token }]),
  };
  assert.throws(() => localControlRuntimeConfig(env), /SCIM_DATABASE_CONFIGURATION_REQUIRED/);
  assert.throws(() => localControlRuntimeConfig({ ...env, VERAXIV_SCIM_DATABASE_URL: "postgres://vrx_control_runtime:runtime@127.0.0.1:5432/veraxiv" }), /SCIM_DATABASE_URL_INVALID/);
  const configured = localControlRuntimeConfig({ ...env, VERAXIV_SCIM_DATABASE_URL: "postgres://vrx_control_scim_admin:secret@127.0.0.1:5432/veraxiv" });
  assert.equal(configured.scimDatabaseUrl, "postgres://vrx_control_scim_admin:secret@127.0.0.1:5432/veraxiv");
  const managedEnv = { ...env, VERAXIV_SCIM_DATABASE_URL: configured.scimDatabaseUrl,
    VERAXIV_SCIM_CONTINUITY_INSTALLATION: "local-scim" };
  assert.equal(localControlRuntimeConfig(managedEnv).scimContinuityInstallation, "local-scim");
  assert.throws(() => localControlRuntimeConfig({ ...managedEnv, VERAXIV_SCIM_CONTINUITY_INSTALLATION: "invalid id" }),
    /SCIM_CONTINUITY_CONFIGURATION_INVALID/);
  await assert.rejects(startLocalControlRuntime(managedEnv), /SCIM_CONTINUITY_WITNESS_CONFIGURATION_REQUIRED/);
});

test("SCIM endpoints reject missing or malformed bearer credentials", async () => {
  await withServer(async (base) => {
    const response = await fetch(`${base}/ServiceProviderConfig`);
    assert.equal(response.status, 401);
    assert.match(response.headers.get("content-type"), /application\/scim\+json/);
    const body = await response.json(); assert.match(body.schemas[0], /:Error$/);
  });
});

test("SCIM connector credentials do not authenticate protected control-plane routes", async () => {
  await withServer(async (base) => {
    const origin = new URL(base).origin;
    const response = await fetch(`${origin}/v1/policies`, { headers });
    assert.equal(response.status, 401);
  });
});

test("ServiceProviderConfig advertises only implemented bounded capabilities", async () => {
  await withServer(async (base) => {
    const response = await fetch(`${base}/ServiceProviderConfig`, { headers });
    assert.equal(response.status, 200);
    const body = await response.json(); assert.equal(body.bulk.supported, false); assert.equal(body.sort.supported, false); assert.equal(body.filter.maxResults, 100);
    const resourceTypes = await fetch(`${base}/ResourceTypes`, { headers });
    assert.equal(resourceTypes.status, 200); assert.equal((await resourceTypes.json()).Resources[0].endpoint, "/Users");
  });
});

test("create/read use fixed tenant context and return a stable SCIM User representation", async () => {
  await withServer(async (base, directory) => {
    const created = await fetch(`${base}/Users`, { method: "POST", headers, body: JSON.stringify(newUser({ displayName: "Alice" })) });
    assert.equal(created.status, 201);
    assert.equal(created.headers.get("location"), `${baseConfig.publicOrigin}/scim/v2/Users/scim_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`);
    const body = await created.json(); assert.equal(body.userName, "alice@example.test"); assert.equal(body.displayName, "Alice"); assert.equal(body.active, true);
    assert.equal(Object.hasOwn(body, "tenantId"), false);
    assert.deepEqual(directory.calls[0].slice(0, 3), ["create", "tenant-a", "https://login.example.test/"]);
    const read = await fetch(`${base}/Users/${encodeURIComponent(body.id)}`, { headers });
    assert.equal(read.status, 200); assert.equal((await read.json()).id, body.id);
  });
});

test("duplicate JSON keys and caller-supplied tenant/role attributes fail before directory mutation", async () => {
  await withServer(async (base, directory) => {
    const duplicate = await fetch(`${base}/Users`, { method: "POST", headers, body: `{"schemas":["${SCIM_USER_SCHEMA}"],"schemas":["${SCIM_USER_SCHEMA}"],"externalId":"x","userName":"x"}` });
    assert.equal(duplicate.status, 400);
    const forged = await fetch(`${base}/Users`, { method: "POST", headers, body: JSON.stringify(newUser({ tenant_id: "tenant-b", roles: ["policy_operator"] })) });
    assert.equal(forged.status, 400); assert.equal(directory.calls.length, 0);
  });
});

test("SCIM requires exact core User schema and bounded valid identity fields", async () => {
  await withServer(async (base, directory) => {
    const response = await fetch(`${base}/Users`, { method: "POST", headers, body: JSON.stringify(newUser({ schemas: ["urn:untrusted"], active: "true" })) });
    assert.equal(response.status, 400); assert.equal(directory.calls.length, 0);
  });
});

test("User listing supports only the scoped equality filters and bounded index pagination", async () => {
  await withServer(async (base, directory) => {
    await fetch(`${base}/Users`, { method: "POST", headers, body: JSON.stringify(newUser()) });
    const result = await fetch(`${base}/Users?filter=userName%20eq%20%22ALICE%40EXAMPLE.TEST%22&startIndex=1&count=1`, { headers });
    assert.equal(result.status, 200); const body = await result.json(); assert.equal(body.totalResults, 1); assert.equal(body.itemsPerPage, 1);
    assert.equal(directory.calls.at(-1)[1], "tenant-a");
    const unsupported = await fetch(`${base}/Users?filter=displayName%20co%20%22Alice%22`, { headers }); assert.equal(unsupported.status, 400);
    const excessive = await fetch(`${base}/Users?count=101`, { headers }); assert.equal(excessive.status, 400);
    const ambiguous = await fetch(`${base}/Users?count=1&count=2`, { headers }); assert.equal(ambiguous.status, 400);
  });
});

test("PATCH can only reversibly activate or suspend; unsupported role patches fail", async () => {
  await withServer(async (base, directory) => {
    const created = await fetch(`${base}/Users`, { method: "POST", headers, body: JSON.stringify(newUser()) }); const user = await created.json();
    const patch = await fetch(`${base}/Users/${user.id}`, { method: "PATCH", headers, body: JSON.stringify({ schemas: [SCIM_PATCH_SCHEMA], Operations: [{ op: "replace", path: "active", value: false }] }) });
    assert.equal(patch.status, 200); assert.equal((await patch.json()).active, false);
    const forged = await fetch(`${base}/Users/${user.id}`, { method: "PATCH", headers, body: JSON.stringify({ schemas: [SCIM_PATCH_SCHEMA], Operations: [{ op: "replace", path: "roles", value: ["policy_operator"] }] }) });
    assert.equal(forged.status, 400); assert.equal(directory.calls.filter((call) => call[0] === "setActive").length, 1);
  });
});

test("resource identifiers are tenant scoped and DELETE records terminal revocation", async () => {
  await withServer(async (base, directory) => {
    const missing = await fetch(`${base}/Users/scim_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`, { headers }); assert.equal(missing.status, 404);
    const created = await fetch(`${base}/Users`, { method: "POST", headers, body: JSON.stringify(newUser()) }); const user = await created.json();
    const removed = await fetch(`${base}/Users/${user.id}`, { method: "DELETE", headers }); assert.equal(removed.status, 204);
    const hidden = await fetch(`${base}/Users/${user.id}`, { headers }); assert.equal(hidden.status, 404);
  });
});
