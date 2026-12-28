import assert from "node:assert/strict";
import { Pool } from "pg";
import { test } from "node:test";
import { PostgresPrivacySettingsStore } from "../dist/privacy-postgres-store.js";
import { PrivacySettingsService } from "../dist/privacy-settings.js";

const db = new Pool({ host: process.env.PGHOST, port: Number(process.env.PGPORT), user: process.env.PGUSER,
  database: process.env.PGDATABASE, max: 5, connectionTimeoutMillis: 3000 });
const actor = (tenantId, principalId, role = "privacy_admin") => ({ tenantId, principalId, roles: new Set([role]) });
test.after(() => db.end());

test("PostgreSQL stores privacy authority with tenant RLS, actor role checks, CAS, and immutable history", async () => {
  const service = new PrivacySettingsService(new PostgresPrivacySettingsStore(db), () => "2026-10-08T00:00:00.000Z");
  assert.equal((await service.get(actor("tenant-a", "privacy-a"))).maximumMode, "LOCAL_ONLY");
  const full = await service.update(actor("tenant-a", "privacy-a"), {
    maximumMode: "FULL_CLOUD", fullCloudConsentId: "consent-a-001", expectedRevision: 0,
  });
  assert.equal(full.maximumMode, "FULL_CLOUD");
  assert.equal(full.revision, 1);
  assert.equal(full.fullCloudConsentId, "consent-a-001");
  assert.match(full.policyDigest, /^sha256:[0-9a-f]{64}$/);
  assert.equal((await service.get(actor("tenant-b", "privacy-b"))).maximumMode, "LOCAL_ONLY");

  const racers = await Promise.allSettled([
    service.update(actor("tenant-a", "privacy-a"), { maximumMode: "REDACTED_CLOUD", fullCloudConsentId: null, expectedRevision: 1 }),
    service.update(actor("tenant-a", "privacy-a"), { maximumMode: "LOCAL_ONLY", fullCloudConsentId: null, expectedRevision: 1 }),
  ]);
  assert.equal(racers.filter((item) => item.status === "fulfilled").length, 1);
  assert.equal(racers.filter((item) => item.status === "rejected").length, 1);

  await assert.rejects(service.update(actor("tenant-a", "reader-a", "console_reader"), {
    maximumMode: "FULL_CLOUD", fullCloudConsentId: "consent-forged", expectedRevision: 2,
  }), { message: "FORBIDDEN" });
  await assert.rejects(service.update(actor("tenant-a", "not-enrolled"), {
    maximumMode: "FULL_CLOUD", fullCloudConsentId: "consent-forged", expectedRevision: 2,
  }), /PRIVACY_ADMIN_REQUIRED/);

  const client = await db.connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)", ["tenant-b"]);
    const hidden = await client.query("SELECT count(*)::int AS n FROM vrx_control.tenant_privacy_settings WHERE tenant_id='tenant-a'");
    assert.equal(hidden.rows[0].n, 0);
    await client.query("SAVEPOINT denied_update");
    await assert.rejects(client.query("UPDATE vrx_control.tenant_privacy_settings SET maximum_mode='LOCAL_ONLY' WHERE tenant_id='tenant-a'"), /permission denied/);
    await client.query("ROLLBACK TO SAVEPOINT denied_update");
    await client.query("SAVEPOINT denied_audit");
    await assert.rejects(client.query("INSERT INTO vrx_control.tenant_privacy_setting_events(tenant_id,event_id,actor_principal_id,next_mode,next_revision,previous_revision,occurred_at) VALUES('tenant-b',gen_random_uuid(),'privacy-b','LOCAL_ONLY',1,0,clock_timestamp())"), /permission denied/);
    await client.query("ROLLBACK TO SAVEPOINT denied_audit");
    await client.query("ROLLBACK");
  } finally { client.release(); }

  await assert.rejects(db.query("UPDATE vrx_control.tenant_privacy_setting_events SET next_mode='LOCAL_ONLY' WHERE tenant_id='tenant-a'"), /permission denied/);
  const auditClient = await db.connect();
  try {
    await auditClient.query("BEGIN");
    await auditClient.query("SELECT set_config('veraxiv.tenant_id',$1,true)", ["tenant-a"]);
    const eventCount = await auditClient.query("SELECT count(*)::int AS n FROM vrx_control.tenant_privacy_setting_events WHERE tenant_id='tenant-a'");
    assert.equal(eventCount.rows[0].n, 2);
    await auditClient.query("ROLLBACK");
  } finally { auditClient.release(); }
  const migrationDb = new Pool({ host: process.env.PGHOST, port: Number(process.env.PGPORT), user: process.env.PGMIGRATOR_USER,
    database: process.env.PGDATABASE, max: 1, connectionTimeoutMillis: 3000 });
  try {
    await assert.rejects(migrationDb.query("UPDATE vrx_control.tenant_privacy_setting_events SET next_mode='LOCAL_ONLY' WHERE tenant_id='tenant-a'"), /append-only|permission denied/);
  } finally { await migrationDb.end(); }
});
