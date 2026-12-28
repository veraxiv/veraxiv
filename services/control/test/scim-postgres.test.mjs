import test from "node:test";
import assert from "node:assert/strict";
import { Pool } from "pg";
import { PostgresScimDirectory } from "../dist/scim-postgres.js";

function makePool(user) {
  return new Pool({ host: process.env.PGHOST, port: Number(process.env.PGPORT), user, database: process.env.PGDATABASE, max: 2, connectionTimeoutMillis: 3000 });
}
const scimPool = () => makePool(process.env.PGSCIMUSER ?? "vrx_control_scim_admin");
const migratorPool = () => makePool(process.env.PGMIGRATOR ?? "s15_migrator");
const connector = (tenantId, organizationId) => ({ id: `scim-${tenantId}`, tenantId, organizationId, issuer: "https://scim-idp.example.test/", tokenDigest: Buffer.alloc(32) });

test("PostgreSQL SCIM directory supports tenant-bound reversible suspension and terminal revoke", async (t) => {
  const scim = scimPool(); const admin = migratorPool();
  t.after(async () => { await scim.end(); await admin.end(); });
  const directory = new PostgresScimDirectory(scim);
  const identity = connector("tenant-a", "org-a");
  const externalId = `scim-subject-${Date.now()}`;
  const created = await directory.create(identity, { externalId, userName: `${externalId}@example.test`, active: true }, "request-create");
  assert.equal(created.active, true);
  const suspended = await directory.setActive(identity, created.id, false, "request-disable");
  assert.equal(suspended.active, false); assert.equal(suspended.version, 2);
  const reactivated = await directory.setActive(identity, created.id, true, "request-enable");
  assert.equal(reactivated.active, true); assert.equal(reactivated.version, 3);
  assert.equal(await directory.revoke(identity, created.id, "request-delete"), true);
  assert.equal(await directory.get(identity, created.id), undefined);
  const row = await admin.query("SELECT p.status AS principal_status,m.status AS membership_status FROM vrx_identity.principals p JOIN vrx_control.oidc_memberships m USING(tenant_id,principal_id) WHERE p.tenant_id=$1 AND p.principal_id=$2", ["tenant-a", created.id]);
  assert.deepEqual(row.rows, [{ principal_status: "revoked", membership_status: "revoked" }]);
  const audit = await admin.query("SELECT operation,version,connector_id,request_id,actor_db_role FROM vrx_control.scim_directory_audit WHERE tenant_id=$1 AND resource_id=$2 ORDER BY version", ["tenant-a", created.id]);
  assert.deepEqual(audit.rows.map((r) => [r.operation, Number(r.version), r.request_id]), [["INSERT", 1, "request-create"], ["UPDATE", 2, "request-disable"], ["UPDATE", 3, "request-enable"], ["UPDATE", 4, "request-delete"]]);
  assert.ok(audit.rows.every((r) => r.connector_id === "scim-tenant-a" && r.actor_db_role === "vrx_control_scim_admin"));
});

test("SCIM database RLS isolates tenants and cross-tenant resource identifiers are invisible", async (t) => {
  const pool = scimPool();
  t.after(() => pool.end());
  const directory = new PostgresScimDirectory(pool);
  const id = `scim-isolation-${Date.now()}`;
  const a = await directory.create(connector("tenant-a", "org-a"), { externalId: `${id}-a`, userName: `${id}-a@example.test`, active: true }, "request-a");
  const b = await directory.create(connector("tenant-b", "org-b"), { externalId: `${id}-b`, userName: `${id}-b@example.test`, active: true }, "request-b");
  assert.equal(await directory.get(connector("tenant-b", "org-b"), a.id), undefined);
  assert.equal(await directory.setActive(connector("tenant-b", "org-b"), a.id, false, "request-cross-tenant"), undefined);
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)", ["tenant-a"]);
    const rows = await client.query("SELECT resource_id FROM vrx_control.scim_users WHERE resource_id=ANY($1::text[])", [[a.id, b.id]]);
    assert.deepEqual(rows.rows.map((r) => r.resource_id), [a.id]);
    await client.query("ROLLBACK");
  } finally { client.release(); }
});

test("SCIM database login cannot read role grants or mutate the SCIM audit ledger", async (t) => {
  const pool = scimPool();
  const runtime = makePool(process.env.PGUSER ?? "vrx_control_runtime");
  t.after(async () => { await pool.end(); await runtime.end(); });
  assert.deepEqual((await pool.query("SELECT resource_id FROM vrx_control.scim_users")).rows, []);
  assert.deepEqual((await pool.query("SELECT subject FROM vrx_control.oidc_memberships")).rows, []);
  await assert.rejects(pool.query("SELECT * FROM vrx_control.console_roles"), /permission denied/);
  await assert.rejects(pool.query("SELECT * FROM vrx_control.scim_directory_audit"), /permission denied/);
  await assert.rejects(pool.query("UPDATE vrx_control.scim_directory_audit SET request_id='forged'"), /permission denied/);
  await assert.rejects(pool.query("UPDATE vrx_identity.principals SET principal_type='agent' WHERE tenant_id='tenant-a' AND principal_id='reviewer-a'"), /permission denied/);
  await assert.rejects(pool.query("UPDATE vrx_control.oidc_memberships SET principal_id='operator-a' WHERE tenant_id='tenant-a' AND subject='subject-shared'"), /permission denied/);
  await assert.rejects(runtime.query("SELECT * FROM vrx_control.scim_users"), /permission denied/);
  await assert.rejects(runtime.query("INSERT INTO vrx_control.scim_users(tenant_id,resource_id,principal_id,issuer,external_id,user_name,status,version) VALUES('tenant-a','scim_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','reviewer-a','https://idp.example.test/','forged','forged@example.test','active',1)"), /permission denied/);
});

test("SCIM database login cannot create a non-human principal", async (t) => {
  const pool = scimPool();
  const admin = migratorPool();
  t.after(async () => { await pool.end(); await admin.end(); });
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)", ["tenant-a"]);
    await assert.rejects(client.query(
      "INSERT INTO vrx_identity.principals(tenant_id,principal_id,organization_id,principal_type,status,version) VALUES($1,$2,$3,'agent','active',1)",
      ["tenant-a", `scim-agent-${Date.now()}`, "org-a"],
    ), /SCIM may provision human principals only/);
    await client.query("ROLLBACK");
  } finally { client.release(); }
  const grants = await admin.query("SELECT has_function_privilege('vrx_control_scim_admin','vrx_control.guard_scim_principal_type()','EXECUTE') AS can_call");
  assert.equal(grants.rows[0].can_call, false);
});

test("concurrent SCIM provisioning is unique and deprovision wins over suspension", async (t) => {
  const pool = scimPool();
  const admin = migratorPool();
  t.after(async () => { await pool.end(); await admin.end(); });
  const directory = new PostgresScimDirectory(pool);
  const identity = connector("tenant-a", "org-a");
  const externalId = `scim-race-${Date.now()}-${Math.random().toString(16).slice(2)}`;
  const input = { externalId, userName: `${externalId}@example.test`, active: true };
  const created = await Promise.allSettled([
    directory.create(identity, input, "race-create-a"),
    directory.create(identity, input, "race-create-b"),
  ]);
  const winners = created.filter((result) => result.status === "fulfilled");
  const conflicts = created.filter((result) => result.status === "rejected" && result.reason instanceof Error && result.reason.message === "SCIM_RESOURCE_CONFLICT");
  assert.equal(winners.length, 1, "unique issuer/externalId constraints must choose one concurrent provisioning winner");
  assert.equal(conflicts.length, 1, "the losing duplicate must be a conflict, never a partial second identity");
  const user = winners[0].value;

  const lifecycle = await Promise.all([
    directory.setActive(identity, user.id, false, "race-suspend"),
    directory.revoke(identity, user.id, "race-deprovision"),
  ]);
  assert.equal(lifecycle.filter((result) => result !== undefined && result !== false).length >= 1, true);
  assert.equal(await directory.get(identity, user.id), undefined, "terminal deprovision must hide the resource");

  const state = await admin.query(
    `SELECT p.status AS principal_status,m.status AS membership_status,u.status AS scim_status,
       (SELECT count(*)::int FROM vrx_control.scim_directory_audit a WHERE a.tenant_id=u.tenant_id AND a.resource_id=u.resource_id) AS audit_count
     FROM vrx_control.scim_users u
     JOIN vrx_identity.principals p USING(tenant_id,principal_id)
     JOIN vrx_control.oidc_memberships m ON m.tenant_id=u.tenant_id AND m.issuer=u.issuer AND m.subject=u.external_id
     WHERE u.tenant_id=$1 AND u.resource_id=$2`, [identity.tenantId, user.id],
  );
  assert.deepEqual(state.rows, [{ principal_status: "revoked", membership_status: "revoked", scim_status: "revoked", audit_count: lifecycle[0] === undefined || lifecycle[1] === false ? 2 : 3 }]);
});
