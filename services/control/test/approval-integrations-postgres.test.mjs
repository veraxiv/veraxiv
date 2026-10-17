import test from "node:test";
import assert from "node:assert/strict";
import { Pool } from "pg";
import { PostgresGitHubReviewBindingResolver, PostgresReviewHandoffStore } from "../dist/approval-integrations.js";

function pool(user) {
  return new Pool({ host: process.env.PGHOST, port: Number(process.env.PGPORT), user, database: process.env.PGDATABASE, max: 2, connectionTimeoutMillis: 3000 });
}
const runtime = () => pool(process.env.PGUSER ?? "vrx_control_runtime");
const admin = () => pool(process.env.PGMIGRATOR ?? "s15_migrator");
const digest = (v) => `sha256:${v.repeat(64)}`;
const unique = () => `${Date.now()}-${Math.random().toString(16).slice(2)}`;
const handoff = ({ tenantId = "tenant-a", reviewerPrincipalId = "reviewer-a", provider = "slack", installationId = "team-1", providerEventId = unique(), nonce = `N${unique().replace(/[^A-Za-z0-9]/g, "")}` } = {}) => ({
  provider, installationId, providerEventId, tenantId, reviewerPrincipalId,
  actionId: "action-approval", actionDigest: digest("a"), decisionContextDigest: digest("b"),
  disposition: "APPROVED", expiresAt: new Date(Date.now() + 120_000).toISOString(),
  requiresBrowserStepUp: true, approvalAuthority: "NONE",
});

async function adminTransaction(work) {
  const db = admin();
  const client = await db.connect();
  try { await client.query("BEGIN"); await work(client); await client.query("COMMIT"); }
  catch (error) { await client.query("ROLLBACK"); throw error; }
  finally { client.release(); await db.end(); }
}

test("PostgreSQL resolves channel identity only through active server-owned human reviewer binding", async (t) => {
  const db = runtime(); t.after(() => db.end());
  const store = new PostgresReviewHandoffStore(db);
  const externalId = `slack-${unique()}`;
  await adminTransaction(async (client) => {
    await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)", ["tenant-a"]);
    await client.query("INSERT INTO vrx_control.approval_channel_reviewer_bindings(provider,installation_id,external_user_id,tenant_id,principal_id) VALUES('slack','team-1',$1,'tenant-a','reviewer-a')", [externalId]);
  });
  assert.deepEqual(await store.resolve("slack", "team-1", externalId, "tenant-a"), { tenantId: "tenant-a", principalId: "reviewer-a", roles: ["release-manager"], active: true });
  assert.equal(await store.resolve("slack", "team-1", externalId, "tenant-b"), undefined);
  await assert.rejects(db.query("SELECT * FROM vrx_control.approval_channel_reviewer_bindings"), /permission denied/);
});

test("PostgreSQL persists a handoff once, refuses nonce replay, and withholds rows from runtime reads", async (t) => {
  const db = runtime(); const owner = admin();
  t.after(async () => { await db.end(); await owner.end(); });
  const store = new PostgresReviewHandoffStore(db);
  const item = handoff({ nonce: `n-${unique().replace(/[^A-Za-z0-9]/g, "")}` });
  assert.equal(await store.record(item, item.providerEventId.padEnd(36, "x").slice(0, 128)), true);
  assert.equal(await store.record(item, item.providerEventId.padEnd(36, "x").slice(0, 128)), false);
  const visible = await store.readForReviewer(item.tenantId, item.reviewerPrincipalId, item.providerEventId);
  assert.equal(visible?.actionDigest, item.actionDigest, "the assigned reviewer can load the exact digested action context");
  assert.equal(visible?.approvalAuthority, "NONE");
  assert.equal(await store.readForReviewer("tenant-b", item.reviewerPrincipalId, item.providerEventId), undefined, "tenant selector mismatch is hidden as not found");
  assert.equal(await store.readForReviewer(item.tenantId, "another-reviewer", item.providerEventId), undefined, "reviewer mismatch is hidden as not found");
  const next = handoff({ provider: "teams", installationId: "teams-tenant", nonce: item.providerEventId.padEnd(36, "x").slice(0, 128) });
  assert.equal(await store.record(next, item.providerEventId.padEnd(36, "x").slice(0, 128)), false, "same action nonce cannot be replayed through another provider");
  await assert.rejects(db.query("SELECT * FROM vrx_control.approval_channel_handoffs"), /permission denied/);
  const recorded = await owner.query("SELECT provider,tenant_id,reviewer_principal_id,action_digest,decision_context_digest,disposition FROM vrx_control.approval_channel_handoffs WHERE provider_event_id=$1", [item.providerEventId]);
  assert.deepEqual(recorded.rows, [{ provider: "slack", tenant_id: "tenant-a", reviewer_principal_id: "reviewer-a", action_digest: digest("a"), decision_context_digest: digest("b"), disposition: "APPROVED" }]);
  await assert.rejects(owner.query("UPDATE vrx_control.approval_channel_handoffs SET disposition='DENIED' WHERE provider_event_id=$1", [item.providerEventId]), /permission denied|immutable/);
});

test("GitHub binding is immutable, exact-head scoped, expires, and carries only persisted action digests", async (t) => {
  const db = runtime(); const owner = admin();
  t.after(async () => { await db.end(); await owner.end(); });
  const repo = `veraxiv/repo-${unique().replace(/[^a-z0-9-]/gi, "")}`;
  const nonce = `gh-${unique().replace(/[^A-Za-z0-9]/g, "")}`.padEnd(40, "g");
  const expires = new Date(Date.now() + 120_000);
  await adminTransaction(async (client) => {
    await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)", ["tenant-a"]);
    await client.query(
      `INSERT INTO vrx_control.github_review_bindings(installation_id,repository,pull_number,tenant_id,action_id,action_digest,decision_context_digest,expected_head_sha,expires_at,nonce)
       VALUES('101',$1,7,'tenant-a','action-github',$2,$3,$4,$5,$6)`,
      [repo, digest("c"), digest("d"), "a".repeat(40), expires, nonce],
    );
  });
  const resolver = new PostgresGitHubReviewBindingResolver(db);
  assert.deepEqual(await resolver.resolve("101", repo, 7), {
    schema_version: "1.0", installation_id: "101", tenant_id: "tenant-a", action_id: "action-github",
    action_digest: digest("c"), decision_context_digest: digest("d"), expected_head_sha: "a".repeat(40),
    expires_at: Math.floor(expires.getTime() / 1000), nonce,
  });
  assert.equal(await resolver.resolve("101", repo, 8), undefined);
  await assert.rejects(owner.query("UPDATE vrx_control.github_review_bindings SET action_digest=$1 WHERE repository=$2", [digest("e"), repo]), /immutable/);
  await assert.rejects(db.query("SELECT * FROM vrx_control.github_review_bindings"), /permission denied/);
});

test("binding audit is append-only and caller-owned GUC does not become reviewer identity", async (t) => {
  const runtimeDB = runtime(); const owner = admin();
  t.after(async () => { await runtimeDB.end(); await owner.end(); });
  const externalId = `teams-${unique()}`;
  await adminTransaction(async (client) => {
    await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)", ["tenant-a"]);
    await client.query("INSERT INTO vrx_control.approval_channel_reviewer_bindings(provider,installation_id,external_user_id,tenant_id,principal_id) VALUES('teams','tenant-x',$1,'tenant-a','reviewer-a')", [externalId]);
  });
  const rows = await owner.query("SELECT binding_type,provider,installation_id,subject,operation,actor_db_role FROM vrx_control.approval_channel_binding_events WHERE subject=$1", [externalId]);
  assert.deepEqual(rows.rows, [{ binding_type: "reviewer", provider: "teams", installation_id: "tenant-x", subject: externalId, operation: "BIND", actor_db_role: process.env.PGMIGRATOR ?? "s15_migrator" }]);
  await assert.rejects(runtimeDB.query("UPDATE vrx_control.approval_channel_binding_events SET subject='forged'"), /permission denied/);
  await assert.rejects(owner.query("DELETE FROM vrx_control.approval_channel_binding_events WHERE subject=$1", [externalId]), /append-only/);
});
