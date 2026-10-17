// Real isolated SQL pagination over deliberately invalid receipt fixtures.
// INVALID status is preserved; these rows are not signed platform evidence.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { randomUUID, createHash } from "node:crypto";
import {readFile} from "node:fs/promises";
import { receiptLeafHash, inclusionProofTree } from "../dist/evidence.js";
import { Pool } from "pg";
import { PostgresOperationalStore } from "../dist/operational-postgres-store.js";
import { OperationalConsoleService } from "../dist/operations.js";
import {ActionProposalStore} from "../dist/action-proposals.js";
import {inventoryPosition,inventoryPage} from "../dist/inventory-position.js";
const name = `veraxiv-evidence-history-task-${randomUUID()}`;
let admin, runtime, store;
const actor = {
  tenantId: "tenant-a",
  principalId: "reader-a",
  roles: new Set(["console_reader"]),
};
async function seed(tenant, log, count, start = 1) {
  for (let n = start; n < start + count; n++)
    await admin.query(
      "INSERT INTO vrx_log.entries(tenant_id,log_id,tree_size,receipt_id,receipt_digest,envelope,appended_at) VALUES($1,$2,$3,$4,$5,$6,clock_timestamp())",
      [
        tenant,
        log,
        n,
        `${log}-receipt-${n}`,
        `sha256:${"a".repeat(64)}`,
        Buffer.from(
          JSON.stringify({
            payload: {
              tenant_id: tenant,
              receipt_id: `${log}-receipt-${n}`,
              action_id: n % 2 ? "action-odd" : "action-even",
            },
          }),
        ),
      ],
    );
}
function docker(args) {
  const result = spawnSync("docker", args, {
    encoding: "utf8",
    timeout: 30000,
  });
  if (result.status !== 0)
    throw new Error(
      `Owned evidence_history PostgreSQL operation failed: ${result.stderr.slice(0, 500)}`,
    );
  return result.stdout.trim();
}
async function cleanup() {
  await runtime?.end();
  runtime = undefined;
  await admin?.end();
  admin = undefined;
  spawnSync("docker", ["rm", "-f", "-v", name], {
    stdio: "ignore",
    timeout: 30000,
  });
}
for (const signal of ["SIGINT", "SIGTERM"])
  process.once(signal, () => {
    spawnSync("docker", ["rm", "-f", "-v", name], {
      stdio: "ignore",
      timeout: 30000,
    });
    process.exit(signal === "SIGINT" ? 130 : 143);
  });
test.before(async () => {
  try {
    docker([
      "run",
      "-d",
      "--rm",
      "--name",
      name,
      "-p",
      "127.0.0.1::5432",
      "-e",
      "POSTGRES_PASSWORD=synthetic-evidence_history-test-only",
      "-e",
      "POSTGRES_DB=evidence_history_task",
      "veraxiv-postgres:17.6-local",
      "postgres",
    ]);
    const port = Number(docker(["port", name, "5432/tcp"]).split(":").at(-1));
    const settings = {
      host: "127.0.0.1",
      port,
      database: "evidence_history_task",
      connectionTimeoutMillis: 1000,
    };
    admin = new Pool({
      ...settings,
      user: "postgres",
      password: "synthetic-evidence_history-test-only",
    });
    let ready = false;
    for (let attempt = 0; attempt < 40; attempt++) {
      try {
        await admin.query("SELECT 1");
        ready = true;
        break;
      } catch {
        await new Promise((resolve) => setTimeout(resolve, 250));
      }
    }
    assert(ready, "Owned evidence_history PostgreSQL did not become ready");
    await admin.query(`CREATE SCHEMA vrx_log; CREATE SCHEMA vrx_execution; CREATE SCHEMA vrx_control;
     CREATE TABLE vrx_control.action_snapshots(tenant_id text,action_id text,version bigint,snapshot jsonb,PRIMARY KEY(tenant_id,action_id,version));
     CREATE TABLE vrx_control.incidents(tenant_id text,incident_id text,action_id text,action_version bigint,version bigint,status text,summary text,expected_state jsonb,observed_state jsonb,opened_at timestamptz,updated_at timestamptz,disposition text);
     CREATE TABLE vrx_control.action_proposals(tenant_id text,action_id text,principal_id text,request_digest text,created_at timestamptz);
     CREATE TABLE vrx_control.action_proposal_state(tenant_id text,action_id text,version bigint,authorization_outcome text,execution text,reconciliation text,receipt text,updated_at timestamptz);
     CREATE TABLE vrx_execution.claims(tenant_id text,action_id text,claim_id text,created_at timestamptz);
     CREATE TABLE vrx_execution.dispatch_admissions(tenant_id text,action_id text,claim_id text,status text,issued_at timestamptz,authorization_id text);
     CREATE TABLE vrx_execution.execution_receipt_outbox(tenant_id text,action_id text,status text,receipt_id text,created_at timestamptz,authorization_id text);
     ALTER TABLE vrx_control.incidents ENABLE ROW LEVEL SECURITY; ALTER TABLE vrx_control.incidents FORCE ROW LEVEL SECURITY;
     CREATE POLICY incidents_tenant ON vrx_control.incidents USING(tenant_id=current_setting('veraxiv.tenant_id',true));
     ALTER TABLE vrx_control.action_proposals ENABLE ROW LEVEL SECURITY; ALTER TABLE vrx_control.action_proposals FORCE ROW LEVEL SECURITY;
     CREATE POLICY proposals_tenant ON vrx_control.action_proposals USING(tenant_id=current_setting('veraxiv.tenant_id',true));
     ALTER TABLE vrx_control.action_proposal_state ENABLE ROW LEVEL SECURITY; ALTER TABLE vrx_control.action_proposal_state FORCE ROW LEVEL SECURITY;
     CREATE POLICY proposal_state_tenant ON vrx_control.action_proposal_state USING(tenant_id=current_setting('veraxiv.tenant_id',true));
     ALTER TABLE vrx_control.action_snapshots ENABLE ROW LEVEL SECURITY; ALTER TABLE vrx_control.action_snapshots FORCE ROW LEVEL SECURITY;
     CREATE POLICY snapshots_tenant ON vrx_control.action_snapshots USING(tenant_id=current_setting('veraxiv.tenant_id',true));
     CREATE TABLE vrx_log.entries(tenant_id text,log_id text,tree_size bigint,receipt_id text,receipt_digest text,envelope bytea,appended_at timestamptz,PRIMARY KEY(tenant_id,log_id,tree_size));
     CREATE TABLE vrx_execution.actions(tenant_id text,action_id text,intent jsonb);
     ALTER TABLE vrx_log.entries ADD COLUMN leaf_hash text;
     CREATE TABLE vrx_log.checkpoints(tenant_id text,log_id text,tree_size bigint,envelope bytea,root_hash text);
     ALTER TABLE vrx_log.checkpoints ENABLE ROW LEVEL SECURITY; ALTER TABLE vrx_log.checkpoints FORCE ROW LEVEL SECURITY;
     CREATE POLICY checkpoint_tenant ON vrx_log.checkpoints USING(tenant_id=current_setting('veraxiv.tenant_id',true));
     ALTER TABLE vrx_log.entries ENABLE ROW LEVEL SECURITY; ALTER TABLE vrx_log.entries FORCE ROW LEVEL SECURITY;
     ALTER TABLE vrx_execution.actions ENABLE ROW LEVEL SECURITY; ALTER TABLE vrx_execution.actions FORCE ROW LEVEL SECURITY;
     CREATE POLICY log_tenant ON vrx_log.entries USING(tenant_id=current_setting('veraxiv.tenant_id',true));
     CREATE POLICY action_tenant ON vrx_execution.actions USING(tenant_id=current_setting('veraxiv.tenant_id',true));
     CREATE ROLE evidence_history_task_runtime LOGIN PASSWORD 'synthetic-evidence_history-worker-only' NOSUPERUSER NOBYPASSRLS;
     GRANT USAGE ON SCHEMA vrx_log,vrx_execution,vrx_control TO evidence_history_task_runtime;
     GRANT SELECT ON vrx_log.entries,vrx_log.checkpoints,vrx_execution.actions,vrx_control.action_snapshots TO evidence_history_task_runtime;`);
    await admin.query("GRANT SELECT ON vrx_control.incidents,vrx_control.action_proposals,vrx_control.action_proposal_state,vrx_execution.claims,vrx_execution.dispatch_admissions,vrx_execution.execution_receipt_outbox TO evidence_history_task_runtime");
    await seed("tenant-a", "log-A", 31);
    await seed("tenant-a", "log-b", 3);
    await seed("tenant-b", "log-A", 10);
    runtime = new Pool({
      ...settings,
      user: "evidence_history_task_runtime",
      password: "synthetic-evidence_history-worker-only",
      max: 8,
    });
    store = new PostgresOperationalStore(runtime);
  } catch (error) {
    await cleanup();
    throw error;
  }
});
test.after(cleanup);
test("SQL history page has stable log ordering and retains invalid receipt status", async () => {
  const service = new OperationalConsoleService(store);
  const page = await service.evidenceHistory(actor);
  assert.equal(page.records.length, 25);
  assert.deepEqual(
    page.records.map((r) => r.treeSize),
    Array.from({ length: 25 }, (_, i) => 31 - i),
  );
  assert(page.nextCursor);
  assert(page.records.every((r) => r.status === "INVALID"));
});
test("new entries and new logs do not alter the existing history snapshot continuation", async () => {
  const service = new OperationalConsoleService(store);
  const first = await service.evidenceHistory(actor);
  await seed("tenant-a", "log-A", 1, 32);
  await seed("tenant-a", "log-0-new", 2);
  const next = await service.evidenceHistory(actor, "", {}, first.nextCursor);
  assert.deepEqual(
    next.records.map((r) => `${r.logId}:${r.treeSize}`),
    [
      "log-A:6",
      "log-A:5",
      "log-A:4",
      "log-A:3",
      "log-A:2",
      "log-A:1",
      "log-b:3",
      "log-b:2",
      "log-b:1",
    ],
  );
  assert.equal(next.nextCursor, null);
  const refreshed = await service.evidenceHistory(actor);
  assert.equal(refreshed.records[0].logId, "log-0-new");
});
test("filter-bound pagination queries actual immutable receipt facts and refuses changed filters", async () => {
  const service = new OperationalConsoleService(store);
  const page = await service.evidenceHistory(actor, "action-odd");
  assert(page.records.every((r) => r.actionId === "action-odd"));
  assert(page.records.length > 1);
  // Obtain a full first page with a continuation, then substitute a valid filter.
  const full = await service.evidenceHistory(actor);
  await assert.rejects(
    service.evidenceHistory(actor, "action-odd", {}, full.nextCursor),
    /INVALID_EVIDENCE_CURSOR/,
  );
});
test("authenticated tenant selection and forced RLS prevent cross-tenant history traversal", async () => {
  const service = new OperationalConsoleService(store);
  const first = await service.evidenceHistory(actor);
  await assert.rejects(
    service.evidenceHistory(
      { ...actor, tenantId: "tenant-b" },
      "",
      {},
      first.nextCursor,
    ),
    /INVALID_EVIDENCE_CURSOR/,
  );
  const other = await service.evidenceHistory({
    ...actor,
    tenantId: "tenant-b",
  });
  assert.equal(other.records.length, 10);
  assert(other.records.every((r) => r.treeSize <= 10));
  assert.equal(
    (await runtime.query("SELECT * FROM vrx_log.entries")).rowCount,
    0,
  );
});
test("several pages are disjoint and complete without requiring a successful verifier result", async () => {
  await seed("tenant-a", "log-z", 60);
  const service = new OperationalConsoleService(store);
  const all = [];
  let cursor;
  do {
    const page = await service.evidenceHistory(actor, "", {}, cursor);
    all.push(...page.records);
    cursor = page.nextCursor ?? undefined;
  } while (cursor);
  assert.equal(all.length, 97);
  assert.equal(new Set(all.map((r) => `${r.logId}:${r.treeSize}`)).size, 97);
  assert(all.every((r) => r.status === "INVALID"));
});
test("more than 64 source logs reports unavailable rather than silently skipping history", async () => {
  for (let i = 0; i < 65; i++) await seed("tenant-many", `log-${i}`, 1);
  await assert.rejects(
    new OperationalConsoleService(store).evidenceHistory({
      ...actor,
      tenantId: "tenant-many",
    }),
    /EVIDENCE_HISTORY_UNAVAILABLE/,
  );
});

// Unsigned envelopes intentionally cannot qualify as VERIFIED. These exercise
// SQL proof hydration and corruption handling, independently of signature tests.
async function proofFixture(tenant, count = 3, padding = '') {
  const hashes = [];
  let batch=[];
  async function flush(){
    await admin.query(`INSERT INTO vrx_log.entries SELECT $1,'proof-log',r.n,r.id,r.digest,decode(r.envelope,'base64'),clock_timestamp(),r.leaf FROM jsonb_to_recordset($2::jsonb) AS r(n bigint,id text,digest text,envelope text,leaf text)`,[tenant,JSON.stringify(batch)]);
    batch=[];
  }
  for (let n = 1; n <= count; n++) {
    const envelope = Buffer.from(
      JSON.stringify({padding,
        payload: {
          tenant_id: tenant,
          receipt_id: `proof-${n}`,
          action_id: "proof-action",
          action_digest: `sha256:${"a".repeat(64)}`,
        },
      }),
    );
    const leaf = receiptLeafHash(envelope);
    hashes.push(leaf);
    batch.push({n,id:`proof-${n}`,digest:`sha256:${createHash('sha256').update(envelope).digest('hex')}`,envelope:envelope.toString('base64'),leaf});
    if(batch.length===250)await flush();
  }
  if(batch.length)await flush();
  const root = inclusionProofTree(hashes, "proof-log").proof(0).root_hash;
  await admin.query("INSERT INTO vrx_log.checkpoints VALUES($1,$2,$3,$4,$5)", [
    tenant,
    "proof-log",
    count,
    Buffer.from("{}"),
    root,
  ]);
}
test("SQL proof hydration never treats an unsigned checkpoint as verified", async () => {
  await proofFixture("proof-good");
  const rows = await store.listEvidence("proof-good", "", 25, {});
  assert.equal(rows.length, 3);
  assert(
    rows.every((r) =>
      ["NOT_CONFIGURED", "INVALID", "UNAVAILABLE"].includes(r.status),
    ),
  );
});
test('SQL proof hydration covers 10001 large envelopes without loading the whole envelope log',async()=>{
  await proofFixture('proof-large',10001,'x'.repeat(2000));
  const stats=await admin.query("SELECT count(*)::int AS count,sum(octet_length(envelope))::bigint AS bytes FROM vrx_log.entries WHERE tenant_id='proof-large'");
  assert.equal(stats.rows[0].count,10001);assert(Number(stats.rows[0].bytes)>16*1024*1024);
  const rows=await store.listEvidence('proof-large','',25,{});assert.equal(rows.length,25);
  // Without a configured verifier, reaching NOT_CONFIGURED demonstrates that
  // the SQL hydration/root branch completed; it is not a signed-proof claim.
  assert(rows.every(row=>row.status==='NOT_CONFIGURED'));assert.equal(rows[0].treeSize,10001);
});
test("selected receipt bytes disagreeing with their stored leaf are invalid", async () => {
  await proofFixture("proof-leaf");
  await admin.query(
    "UPDATE vrx_log.entries SET leaf_hash=$1 WHERE tenant_id='proof-leaf' AND tree_size=3",
    [`sha256:${"b".repeat(64)}`],
  );
  const rows = await store.listEvidence("proof-leaf", "", 25, {});
  assert.equal(rows.find((r) => r.treeSize === 3).status, "INVALID");
});
test("altered unselected leaf prevents the checkpoint root from validating", async () => {
  await proofFixture("proof-other");
  await admin.query(
    "UPDATE vrx_log.entries SET leaf_hash=$1 WHERE tenant_id='proof-other' AND tree_size=1",
    [`sha256:${"b".repeat(64)}`],
  );
  assert(
    (await store.listEvidence("proof-other", "", 25, {})).every(
      (r) => r.status === "INVALID",
    ),
  );
});
test("missing leaf sequence is unavailable rather than a fabricated proof", async () => {
  await proofFixture("proof-gap");
  await admin.query(
    "DELETE FROM vrx_log.entries WHERE tenant_id='proof-gap' AND tree_size=2",
  );
  assert(
    (await store.listEvidence("proof-gap", "", 25, {})).every(
      (r) => r.status === "UNAVAILABLE",
    ),
  );
});
test("malformed cached hash is unavailable and never falls back to unsigned evidence", async () => {
  await proofFixture("proof-malformed");
  await admin.query(
    "UPDATE vrx_log.entries SET leaf_hash='not-a-hash' WHERE tenant_id='proof-malformed' AND tree_size=1",
  );
  assert(
    (await store.listEvidence("proof-malformed", "", 25, {})).every(
      (r) => r.status === "UNAVAILABLE",
    ),
  );
});
test("substituted checkpoint root invalidates every otherwise matching receipt", async () => {
  await proofFixture("proof-root");
  await admin.query(
    "UPDATE vrx_log.checkpoints SET root_hash=$1 WHERE tenant_id='proof-root'",
    [`sha256:${"f".repeat(64)}`],
  );
  assert(
    (await store.listEvidence("proof-root", "", 25, {})).every(
      (r) => r.status === "INVALID",
    ),
  );
});
async function actionFixture(tenant='history-action-tenant',count=55,start=1){
  const snapshot={tenantId:tenant,actionId:'action-history',principalId:'principal-a',actionDigest:`sha256:${'a'.repeat(64)}`,riskTier:'R3',decision:'ALLOW',reasonCodes:['POLICY_MATCH'],execution:'EXECUTED',reconciliation:'VERIFIED',assurance:'MANAGED_EXECUTION',receiptStatus:'ISSUED',logStatus:'COMMITTED',observedAt:'2026-10-11T00:00:00.000Z'};
  await admin.query("INSERT INTO vrx_control.action_snapshots SELECT $1,'action-history',n,$2::jsonb||jsonb_build_object('version',n) FROM generate_series($3::bigint,$4::bigint) n",[tenant,JSON.stringify(snapshot),start,start+count-1]);
}
test('SQL action history traverses all immutable versions and excludes later appends',async()=>{
  await actionFixture();const service=new OperationalConsoleService(store),reader={...actor,tenantId:'history-action-tenant'};
  const first=await service.actionHistory(reader,'action-history');assert.equal(first.records[0].version,55);assert.equal(first.records.length,25);
  await actionFixture('history-action-tenant',1,56);
  const second=await service.actionHistory(reader,'action-history',first.nextCursor),last=await service.actionHistory(reader,'action-history',second.nextCursor);
  const versions=[...first.records,...second.records,...last.records].map(r=>r.version);
  assert.deepEqual(versions,Array.from({length:55},(_,n)=>55-n));assert.equal(last.nextCursor,null);
  assert.equal((await service.actionHistory(reader,'action-history')).records[0].version,56);
});
test('SQL action history enforces tenant scope for identical action identifiers',async()=>{
  await actionFixture('history-other-tenant',3);
  const service=new OperationalConsoleService(store),page=await service.actionHistory({...actor,tenantId:'history-other-tenant'},'action-history');
  assert.equal(page.records.length,3);assert(page.records.every(r=>r.tenantId==='history-other-tenant'));
  assert.equal((await runtime.query('SELECT * FROM vrx_control.action_snapshots')).rowCount,0);
  await assert.rejects(service.actionHistory({...actor,tenantId:'history-other-tenant'},'unknown'),/NOT_FOUND/);
});
test('SQL action history does not trust a JSON version substituted for its row version',async()=>{
  await actionFixture('history-corrupt-version',1);
  await admin.query("UPDATE vrx_control.action_snapshots SET snapshot=jsonb_set(snapshot,'{version}','2') WHERE tenant_id='history-corrupt-version'");
  await assert.rejects(new OperationalConsoleService(store).actionHistory({...actor,tenantId:'history-corrupt-version'},'action-history'),/ACTION_HISTORY_UNAVAILABLE/);
});
test('SQL action history refuses a substituted JSON tenant even inside a scoped row',async()=>{
  await actionFixture('history-corrupt-tenant',1);
  await admin.query("UPDATE vrx_control.action_snapshots SET snapshot=jsonb_set(snapshot,'{tenantId}',to_jsonb('another-tenant'::text)) WHERE tenant_id='history-corrupt-tenant'");
  await assert.rejects(new OperationalConsoleService(store).actionHistory({...actor,tenantId:'history-corrupt-tenant'},'action-history'),/ACTION_HISTORY_UNAVAILABLE/);
});
test('SQL current action inventory merges overlapping proposals and snapshots across all pages',async()=>{
  const tenant='inventory-action-tenant',reader={...actor,tenantId:tenant},service=new OperationalConsoleService(store),proposalStore=new ActionProposalStore(runtime);
  const snapshot={tenantId:tenant,principalId:'principal-a',actionDigest:`sha256:${'a'.repeat(64)}`,riskTier:'R3',decision:'ALLOW',reasonCodes:['POLICY_MATCH'],execution:'EXECUTED',reconciliation:'VERIFIED',assurance:'MANAGED_EXECUTION',receiptStatus:'ISSUED',logStatus:'COMMITTED',observedAt:'2026-10-12T00:00:00.000Z'};
  await admin.query("INSERT INTO vrx_control.action_snapshots SELECT $1,'inventory-'||lpad(n::text,3,'0'),v,$2::jsonb||jsonb_build_object('actionId','inventory-'||lpad(n::text,3,'0'),'version',v) FROM generate_series(0,54) n CROSS JOIN generate_series(1,2) v",[tenant,JSON.stringify(snapshot)]);
  for(const scope of [tenant,'inventory-other-tenant']){
    await admin.query("INSERT INTO vrx_control.action_proposals SELECT $1,'inventory-'||lpad(n::text,3,'0'),'principal-a',$2,clock_timestamp() FROM generate_series(10,64) n",[scope,`sha256:${'b'.repeat(64)}`]);
    await admin.query("INSERT INTO vrx_control.action_proposal_state SELECT $1,'inventory-'||lpad(n::text,3,'0'),1,'EVALUATING','NOT_STARTED','NOT_STARTED','NOT_ISSUED',clock_timestamp() FROM generate_series(10,64) n",[scope]);
  }
  let position=inventoryPosition(tenant,'actions',new Date().toISOString());const all=[];
  do{
    const sources=await Promise.all([service.actionInventoryRows(reader,position.after),proposalStore.listConsoleStatus(tenant,26,position.after,true)]);
    const page=inventoryPage(position,sources,row=>row.actionId);all.push(...page.records);
    if(!page.nextCursor)break;position=inventoryPosition(tenant,'actions',new Date().toISOString(),page.nextCursor);
  }while(true);
  assert.deepEqual(all.map(row=>row.actionId),Array.from({length:65},(_,n)=>`inventory-${String(n).padStart(3,'0')}`));
  assert.equal(all[30].version,2);assert.equal(all[30].decision,'ALLOW');assert.equal(all[60].source,'ACTION_PROPOSAL');assert.equal(all[60].decision,'EVALUATING');
  assert.equal((await runtime.query('SELECT * FROM vrx_control.action_proposals')).rowCount,0);
});
test('SQL current incident traversal remains ordered through updates and respects tenant RLS',async()=>{
  const tenant='inventory-incident-tenant',service=new OperationalConsoleService(store),reader={...actor,tenantId:tenant};
  const ids=Array.from({length:55},(_,n)=>`inc-${String(n).padStart(8,'0')}-0000-0000-0000-000000000000`);
  for(const scope of [tenant,'inventory-incident-other'])await admin.query("INSERT INTO vrx_control.incidents SELECT $1,id,'action-a',1,1,'OPEN','Synthetic investigation','{}'::jsonb,'{}'::jsonb,clock_timestamp(),clock_timestamp(),NULL FROM unnest($2::text[]) id",[scope,ids]);
  let position=inventoryPosition(tenant,'incidents',new Date().toISOString());const all=[];
  const first=inventoryPage(position,[await service.incidentInventoryRows(reader,null)],row=>row.id);all.push(...first.records);
  await admin.query("UPDATE vrx_control.incidents SET updated_at=clock_timestamp(),version=2,status='ACKNOWLEDGED' WHERE tenant_id=$1 AND incident_id=$2",[tenant,ids[30]]);
  position=inventoryPosition(tenant,'incidents',new Date().toISOString(),first.nextCursor);
  do{const page=inventoryPage(position,[await service.incidentInventoryRows(reader,position.after)],row=>row.id);all.push(...page.records);if(!page.nextCursor)break;position=inventoryPosition(tenant,'incidents',new Date().toISOString(),page.nextCursor);}while(true);
  assert.deepEqual(all.map(row=>row.id),ids);assert.equal(all[30].status,'ACKNOWLEDGED');assert(all.every(row=>row.tenantId===tenant));
  assert.equal((await runtime.query('SELECT * FROM vrx_control.incidents')).rowCount,0);
});
test('SQL inventory rejects a substituted snapshot identity instead of emitting a misleading cursor',async()=>{
  await actionFixture('inventory-corrupt-action',1);
  await admin.query("UPDATE vrx_control.action_snapshots SET snapshot=jsonb_set(snapshot,'{actionId}',to_jsonb('different-action'::text)) WHERE tenant_id='inventory-corrupt-action'");
  await assert.rejects(new OperationalConsoleService(store).actionInventoryRows({...actor,tenantId:'inventory-corrupt-action'},null),/INVENTORY_UNAVAILABLE/);
});
test('offline read-index migration preserves existing records and tenant isolation',async()=>{
  const before=await admin.query("SELECT (SELECT count(*) FROM vrx_control.action_snapshots)::int AS actions,(SELECT count(*) FROM vrx_control.incidents)::int AS incidents");
  await admin.query(`CREATE ROLE vrx_control_owner NOLOGIN NOSUPERUSER NOBYPASSRLS;
    CREATE ROLE vrx_identity_owner NOLOGIN NOSUPERUSER NOBYPASSRLS;
    CREATE SCHEMA vrx_identity AUTHORIZATION vrx_identity_owner;
    CREATE TABLE vrx_identity.identity_events(tenant_id text,occurred_at bigint,event_id text,operation text);
    ALTER TABLE vrx_identity.identity_events OWNER TO vrx_identity_owner;
    SET ROLE vrx_identity_owner;
    CREATE INDEX identity_change_history ON vrx_identity.identity_events(tenant_id,occurred_at DESC,event_id DESC) WHERE operation IN ('enroll','revoke');
    RESET ROLE;
    GRANT USAGE,CREATE ON SCHEMA vrx_control TO vrx_control_owner;
    ALTER TABLE vrx_control.action_snapshots OWNER TO vrx_control_owner;
    ALTER TABLE vrx_control.action_proposals OWNER TO vrx_control_owner;
    ALTER TABLE vrx_control.incidents OWNER TO vrx_control_owner;`);
  await admin.query(await readFile(new URL('../migrations/049_console_inventory_read_indexes.sql',import.meta.url),'utf8'));
  const after=await admin.query("SELECT (SELECT count(*) FROM vrx_control.action_snapshots)::int AS actions,(SELECT count(*) FROM vrx_control.incidents)::int AS incidents");assert.deepEqual(after.rows,before.rows);
  const service=new OperationalConsoleService(store),reader={...actor,tenantId:'inventory-action-tenant'};
  const records=await service.actionInventoryRows(reader,'inventory-025');assert.equal(records.length,26);assert.equal(records[0].actionId,'inventory-026');
  assert.equal((await runtime.query('SELECT * FROM vrx_control.action_snapshots')).rowCount,0);
  await assert.rejects(runtime.query('DROP INDEX vrx_control.action_inventory_ids'),/permission|owner/i);
});
