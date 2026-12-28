import test from "node:test";
import assert from "node:assert/strict";
import { Pool } from "pg";
import { PostgresConsoleMembershipResolver } from "../dist/oidc-authenticator.js";

const pool = () => new Pool({ host: process.env.PGHOST, port: Number(process.env.PGPORT), user: process.env.PGUSER, database: process.env.PGDATABASE, max: 2, connectionTimeoutMillis: 3000 });

test("PostgreSQL OIDC directory enforces active tenant membership, role resolution and lookup-only runtime grants", async (t) => {
  const db = pool();
  t.after(() => db.end());
  const resolver = new PostgresConsoleMembershipResolver(db);
  await assert.rejects(resolver.resolve("https://idp.example.test/", "subject-shared"), { message: "TENANT_SELECTION_REQUIRED" });
  const selected = await resolver.resolve("https://idp.example.test/", "subject-shared", "tenant-a");
  assert.equal(selected.tenantId, "tenant-a");
  assert.equal(selected.principalId, "reviewer-a");
  assert.deepEqual([...selected.roles].sort(), ["console_reader", "incident_responder"]);
  const other = await resolver.resolve("https://idp.example.test/", "subject-shared", "tenant-b");
  assert.equal(other.tenantId, "tenant-b");
  assert.deepEqual([...other.roles], ["console_reader"]);
  await assert.rejects(resolver.resolve("https://idp.example.test/", "subject-shared", "tenant-c"), { message: "AUTHENTICATION_FAILED" });
  await assert.rejects(resolver.resolve("https://idp.example.test/", "subject-no-role", "tenant-a"), { message: "AUTHENTICATION_FAILED" });
  await assert.rejects(db.query("SELECT * FROM vrx_control.oidc_memberships"), /permission denied/);
  await assert.rejects(db.query("SELECT * FROM vrx_control.oidc_directory_audit"), /permission denied/);
});
