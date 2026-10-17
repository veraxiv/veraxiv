import assert from "node:assert/strict";
import { after, test } from "node:test";
import pg from "pg";
import { PostgresPolicyStore } from "../dist/postgres-store.js";

const connectionString = process.env.T23_DATABASE_URL;
if (!connectionString) throw new Error("T23_DATABASE_URL_REQUIRED");
const pool = new pg.Pool({ connectionString, max: 2 });
const store = new PostgresPolicyStore(pool);
after(async () => { await pool.end(); });

test("PostgreSQL ACTIVE selector ignores newer CANARY rows and picks greatest active generation", async () => {
  const active = await store.active("tenant-a");
  assert.equal(active.id, "00000000-0000-4000-8000-000000000005");
  assert.equal(active.stage, "ACTIVE");
  assert.equal(active.activationGeneration, 10);
  assert.match(Buffer.from(active.bundle.bytes).toString("utf8"), /policy-bundle/);
});

test("PostgreSQL tenant context returns only that tenant's active policy", async () => {
  const tenantA = await store.active("tenant-a");
  const tenantB = await store.active("tenant-b");
  assert.equal(tenantA.tenantId, "tenant-a");
  assert.equal(tenantB.tenantId, "tenant-b");
  assert.equal(tenantB.id, "00000000-0000-4000-8000-000000000004");
});
