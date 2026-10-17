// Scoped owned PostgreSQL service; no vendor calls or global regression.
import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { Pool } from "pg";
import { PostgresApprovalDeliveryStore } from "../dist/approval-delivery-store.js";
const name = `veraxiv-approval-delivery-task-${randomUUID()}`;
let admin, runtime, store;
const claims = {
  schema_version: "1.0",
  provider: "slack",
  installation_id: "T123",
  tenant_id: "tenant-a",
  action_id: "action-1",
  action_digest: `sha256:${"a".repeat(64)}`,
  decision_context_digest: `sha256:${"b".repeat(64)}`,
  disposition: "APPROVED",
  expires_at: Math.floor(Date.now() / 1000) + 240,
  nonce: "n".repeat(40),
};
const enqueue = async (suffix = "b") =>
  store.enqueue("installed", 1, {
    ...claims,
    decision_context_digest: `sha256:${suffix.repeat(64)}`,
  });
function docker(args) {
  const result = spawnSync("docker", args, {
    encoding: "utf8",
    timeout: 30000,
  });
  if (result.status !== 0)
    throw new Error(
      `Owned delivery PostgreSQL operation failed: ${result.stderr.slice(0, 500)}`,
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
      "POSTGRES_PASSWORD=synthetic-delivery-test-only",
      "-e",
      "POSTGRES_DB=delivery_task",
      "veraxiv-postgres:17.6-local",
      "postgres",
    ]);
    const port = Number(docker(["port", name, "5432/tcp"]).split(":").at(-1));
    const settings = {
      host: "127.0.0.1",
      port,
      database: "delivery_task",
      connectionTimeoutMillis: 1000,
    };
    admin = new Pool({
      ...settings,
      user: "postgres",
      password: "synthetic-delivery-test-only",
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
    assert(ready, "Owned delivery PostgreSQL did not become ready");
    await admin.query(
      "CREATE ROLE vrx_control_owner NOLOGIN; CREATE ROLE vrx_control_runtime NOLOGIN; CREATE SCHEMA vrx_control AUTHORIZATION vrx_control_owner; CREATE TABLE vrx_control.action_proposals(tenant_id text,action_id text,PRIMARY KEY(tenant_id,action_id)); CREATE TABLE vrx_control.action_evaluations(tenant_id text,action_id text,action_digest text,outcome text); CREATE TABLE vrx_control.action_proposal_state(tenant_id text,action_id text,approval_status text,authorization_outcome text NOT NULL DEFAULT 'REQUIRE_APPROVAL',execution text NOT NULL DEFAULT 'NOT_STARTED',updated_at timestamptz NOT NULL DEFAULT clock_timestamp()); ALTER TABLE vrx_control.action_proposals OWNER TO vrx_control_owner; ALTER TABLE vrx_control.action_evaluations OWNER TO vrx_control_owner; ALTER TABLE vrx_control.action_proposal_state OWNER TO vrx_control_owner",
    );
    await admin.query(
      readFileSync(
        new URL("../migrations/048_approval_delivery.sql", import.meta.url),
        "utf8",
      ),
    );
    await admin.query(readFileSync(new URL("../migrations/094_approval_delivery_begin_lock.sql",import.meta.url),"utf8"));
    await admin.query(readFileSync(new URL("../migrations/097_approval_delivery_discovery_indexes.sql",import.meta.url),"utf8"));
    await admin.query(
      "CREATE ROLE delivery_task_runtime LOGIN PASSWORD 'synthetic-delivery-worker-only' IN ROLE vrx_approval_delivery_runtime",
    );
    await admin.query(
      "INSERT INTO vrx_control.action_proposals VALUES('tenant-a','action-1'),('tenant-b','action-2')",
    );
    await admin.query(
      "INSERT INTO vrx_control.action_evaluations VALUES('tenant-a','action-1',$1,'REQUIRE_APPROVAL')",
      [claims.action_digest],
    );
    await admin.query(
      "INSERT INTO vrx_control.action_proposal_state(tenant_id,action_id,approval_status) VALUES('tenant-a','action-1','WAITING_APPROVAL')",
    );
    await admin.query(
      "INSERT INTO vrx_control.approval_delivery_installations VALUES('tenant-a','installed','slack','T123','C123','B123',1,'ACTIVE'),('tenant-b','installed','slack','T999','C999','B999',1,'ACTIVE')",
    );
    runtime = new Pool({
      ...settings,
      user: "delivery_task_runtime",
      password: "synthetic-delivery-worker-only",
      max: 8,
    });
    store = new PostgresApprovalDeliveryStore(runtime);
  } catch (error) {
    await cleanup();
    throw error;
  }
});
test.after(cleanup);
test("concurrent duplicate enqueue and lease claims yield one durable send candidate", async () => {
  const jobs = await Promise.all(Array.from({ length: 8 }, () => enqueue()));
  assert.equal(new Set(jobs).size, 1);
  const leases = await Promise.all(
    Array.from({ length: 6 }, () => store.claim("tenant-a", jobs[0])),
  );
  assert.equal(leases.filter(Boolean).length, 1);
  const lease = leases.find(Boolean);
  assert.equal(await store.begin(lease), true);
  await store.finish(lease, {
    status: "SENT",
    channelId: "C123",
    messageId: "100.1",
    approvalAuthority: "NONE",
  });
  assert.equal(await store.claim("tenant-a", jobs[0]), null);
  await assert.rejects(
    store.finish(lease, { status: "REJECTED", approvalAuthority: "NONE" }),
    /DELIVERY_LEASE_CHANGED/,
  );
});
test("pre-dispatch crash recovery replaces lease and refuses old worker", async () => {
  const job = await enqueue("c");
  const old = await store.claim("tenant-a", job);
  await admin.query(
    "UPDATE vrx_control.approval_delivery_jobs SET lease_until=clock_timestamp()-interval '1 second' WHERE job_id=$1",
    [job],
  );
  const current = await store.claim("tenant-a", job);
  assert(current);
  assert.notEqual(current.leaseId, old.leaseId);
  assert.equal(await store.begin(old), false);
  assert.equal(await store.begin(current), true);
  await store.finish(current, {
    status: "REJECTED",
    approvalAuthority: "NONE",
  });
});
test("post-dispatch crash becomes unknown and cannot be automatically resent", async () => {
  const job = await enqueue("d");
  const lease = await store.claim("tenant-a", job, 1);
  assert.equal(await store.begin(lease), true);
  await new Promise((resolve) => setTimeout(resolve, 1150));
  assert.equal(await store.claim("tenant-a", job), null);
  assert.equal(await store.claim("tenant-a", job), null);
  const row = await admin.query(
    "SELECT state FROM vrx_control.approval_delivery_jobs WHERE job_id=$1",
    [job],
  );
  assert.equal(row.rows[0].state, "OUTCOME_UNKNOWN");
  await assert.rejects(
    admin.query(
      "UPDATE vrx_control.approval_delivery_jobs SET state='PENDING' WHERE job_id=$1",
      [job],
    ),
    /transition refused/,
  );
});
test("disconnect and changed action state refuse prepared dispatch", async () => {
  const job = await enqueue("e");
  const lease = await store.claim("tenant-a", job);
  await admin.query(
    "UPDATE vrx_control.approval_delivery_installations SET status='DISCONNECTED' WHERE tenant_id='tenant-a'",
  );
  assert.equal(await store.begin(lease), false);
  await assert.rejects(enqueue("f"), /DELIVERY_CONTEXT_UNAVAILABLE/);
  await admin.query(
    "UPDATE vrx_control.approval_delivery_installations SET status='ACTIVE' WHERE tenant_id='tenant-a'",
  );
  await admin.query(
    "UPDATE vrx_control.action_proposal_state SET approval_status='APPROVED'",
  );
  assert.equal(await store.begin(lease), false);
  await admin.query(
    "UPDATE vrx_control.action_proposal_state SET approval_status='WAITING_APPROVAL'",
  );
});
test("expiry, installation substitution and tenant isolation cannot create or claim work", async () => {
  await assert.rejects(
    store.enqueue("installed", 1, {
      ...claims,
      expires_at: Math.floor(Date.now() / 1000) - 1,
    }),
    /DELIVERY_CONTEXT_INVALID/,
  );
  await assert.rejects(
    store.enqueue("installed", 1, { ...claims, installation_id: "T999" }),
    /DELIVERY_CONTEXT_UNAVAILABLE/,
  );
  const job = await enqueue("f");
  assert.equal(await store.claim("tenant-b", job), null);
  assert.equal(
    (await runtime.query("SELECT * FROM vrx_control.approval_delivery_jobs"))
      .rowCount,
    0,
  );
  await assert.rejects(
    runtime.query(
      "UPDATE vrx_control.approval_delivery_installations SET status='ACTIVE'",
    ),
    /permission denied/,
  );
});
test("context and delivery history are immutable and wrong-channel success is refused", async () => {
  const job = await enqueue("a");
  const lease = await store.claim("tenant-a", job);
  assert.equal(await store.begin(lease), true);
  await assert.rejects(
    store.finish(lease, {
      status: "SENT",
      channelId: "C999",
      messageId: "100.1",
      approvalAuthority: "NONE",
    }),
    /DELIVERY_LEASE_CHANGED/,
  );
  await store.finish(lease, {
    status: "OUTCOME_UNKNOWN",
    approvalAuthority: "NONE",
  });
  await assert.rejects(
    admin.query(
      "UPDATE vrx_control.approval_delivery_jobs SET claims='{}' WHERE job_id=$1",
      [job],
    ),
    /context is immutable/,
  );
  await assert.rejects(
    admin.query("DELETE FROM vrx_control.approval_delivery_events"),
    /append-only/,
  );
  const events = await admin.query(
    "SELECT state FROM vrx_control.approval_delivery_events WHERE job_id=$1 ORDER BY recorded_at",
    [job],
  );
  assert.deepEqual(
    events.rows.map((x) => x.state),
    ["PENDING", "CLAIMED", "DISPATCHING", "OUTCOME_UNKNOWN"],
  );
});
test("current installation read binds the exact claimed lease and immutable claims",async()=>{
 const lease=await store.claim('tenant-a',await enqueue('1'));
 assert.deepEqual(await store.currentInstallation(lease),{tenantId:'tenant-a',installationId:'installed',generation:1,provider:'slack',teamId:'T123',channelId:'C123',botId:'B123'});
 for(const changed of [{...lease,installationId:'other'},{...lease,installationGeneration:2},{...lease,claims:{...lease.claims,action_digest:'sha256:'+'2'.repeat(64)}}])assert.equal(await store.currentInstallation(changed),null);
});
test("installation preparation refuses expired replaced and already dispatching claims",async()=>{
 const job=await enqueue('2'),old=await store.claim('tenant-a',job,1);await new Promise(resolve=>setTimeout(resolve,1150));
 assert.equal(await store.currentInstallation(old),null);const current=await store.claim('tenant-a',job);assert(current);assert.equal(await store.currentInstallation(old),null);assert(await store.currentInstallation(current));
 assert.equal(await store.begin(current),true);assert.equal(await store.currentInstallation(current),null);await store.finish(current,{status:'REJECTED',approvalAuthority:'NONE'});
});
test("installation preparation rechecks disconnect and generation without worker provisioning privilege",async()=>{
 const lease=await store.claim('tenant-a',await enqueue('3'));
 try{await admin.query("UPDATE vrx_control.approval_delivery_installations SET status='DISCONNECTED' WHERE tenant_id='tenant-a'");assert.equal(await store.currentInstallation(lease),null);
 await admin.query("UPDATE vrx_control.approval_delivery_installations SET status='ACTIVE',generation=2 WHERE tenant_id='tenant-a'");assert.equal(await store.currentInstallation(lease),null);
 await assert.rejects(runtime.query("UPDATE vrx_control.approval_delivery_installations SET generation=3"),/permission denied/);
 }finally{await admin.query("UPDATE vrx_control.approval_delivery_installations SET status='ACTIVE',generation=1 WHERE tenant_id='tenant-a'");}
});
test("installation preparation cannot read another tenant through a copied lease",async()=>{
 const lease=await store.claim('tenant-a',await enqueue('4'));
 await assert.rejects(store.currentInstallation({...lease,tenantId:'tenant-b'}),/DELIVERY_CONTEXT_INVALID/);
 assert.equal(await store.currentInstallation({...lease,tenantId:'tenant-b',claims:{...lease.claims,tenant_id:'tenant-b'}}),null);
});
test("disconnect holding the installation lock wins over concurrent begin",async()=>{
 const lease=await store.claim('tenant-a',await enqueue('5'));
 const owner=await admin.connect();let began,pending;
 try{
  await owner.query('BEGIN');
  await owner.query("UPDATE vrx_control.approval_delivery_installations SET status='DISCONNECTED',generation=2 WHERE tenant_id='tenant-a' AND installation_id='installed'");
  pending=store.begin(lease).then(result=>{began=result;return result;});
  let waiting=false;
  for(let attempt=0;attempt<100;attempt++){
   const result=await admin.query("SELECT count(*)::integer AS n FROM pg_stat_activity WHERE usename='delivery_task_runtime' AND wait_event_type='Lock' AND query LIKE '%lock_approval_delivery_installation%'");
   if(result.rows[0].n>0){waiting=true;break;}
   await new Promise(resolve=>setTimeout(resolve,10));
  }
  assert(waiting,'begin must wait for the exact installation row lock');assert.equal(began,undefined);
  await owner.query('COMMIT');assert.equal(await pending,false);
  assert.equal((await admin.query('SELECT state FROM vrx_control.approval_delivery_jobs WHERE job_id=$1',[lease.jobId])).rows[0].state,'CLAIMED');
 }finally{
  await owner.query('ROLLBACK');owner.release();await pending;
  await admin.query("UPDATE vrx_control.approval_delivery_installations SET status='ACTIVE',generation=1 WHERE tenant_id='tenant-a' AND installation_id='installed'");
 }
});
test("dispatch lock cannot accept a copied lease with substituted installation pins",async()=>{
 const lease=await store.claim('tenant-a',await enqueue('6'));
 for(const changed of [{...lease,installationId:'other'},{...lease,installationGeneration:2},{...lease,claims:{...lease.claims,installation_id:'T999'}},{...lease,tenantId:'tenant-b',claims:{...lease.claims,tenant_id:'tenant-b'}}])assert.equal(await store.begin(changed),false);
 assert.equal(await store.begin(lease),true);await store.finish(lease,{status:'REJECTED',approvalAuthority:'NONE'});
});
test("contended installation lock times out without a dispatch transition",async()=>{
 const lease=await store.claim('tenant-a',await enqueue('7')),owner=await admin.connect();
 try{await owner.query('BEGIN');await owner.query("SELECT 1 FROM vrx_control.approval_delivery_installations WHERE tenant_id='tenant-a' AND installation_id='installed' FOR UPDATE");
 await assert.rejects(store.begin(lease),/lock timeout/);
 assert.equal((await admin.query('SELECT state FROM vrx_control.approval_delivery_jobs WHERE job_id=$1',[lease.jobId])).rows[0].state,'CLAIMED');
 }finally{await owner.query('ROLLBACK');owner.release();}
 assert.equal(await store.begin(lease),true);await store.finish(lease,{status:'REJECTED',approvalAuthority:'NONE'});
});
test("scheduling installation reads are exact tenant and installation scoped",async()=>{
 assert.equal((await store.installationForScheduling('tenant-a','installed')).teamId,'T123');assert.equal((await store.installationForScheduling('tenant-b','installed')).teamId,'T999');assert.equal(await store.installationForScheduling('tenant-a','other'),null);await assert.rejects(store.installationForScheduling('tenant-a','../other'),/DELIVERY_CONTEXT_INVALID/);
});
test("scheduling cannot observe a disconnected installation as active",async()=>{
 try{await admin.query("UPDATE vrx_control.approval_delivery_installations SET status='DISCONNECTED' WHERE tenant_id='tenant-a'");assert.equal(await store.installationForScheduling('tenant-a','installed'),null);}finally{await admin.query("UPDATE vrx_control.approval_delivery_installations SET status='ACTIVE' WHERE tenant_id='tenant-a'");}
});
test('bounded recovery records uncertain dispatch once without another send candidate',async()=>{
 const job=await enqueue('8'),lease=await store.claim('tenant-a',job,1);assert.equal(await store.begin(lease),true);await new Promise(resolve=>setTimeout(resolve,1150));
 assert.deepEqual(await store.recover('tenant-a','installed',1),{expired:0,unknown:1});assert.deepEqual(await store.recover('tenant-a','installed',25),{expired:0,unknown:0});assert.equal(await store.claim('tenant-a',job),null);assert.equal((await admin.query("SELECT count(*)::integer n FROM vrx_control.approval_delivery_events WHERE job_id=$1 AND state='OUTCOME_UNKNOWN'",[job])).rows[0].n,1);
});
test('pending and claimed deadlines expire without ever becoming dispatching',async()=>{
 const expires_at=Math.floor(Date.now()/1000)+3,jobs=[];for(const hex of ['9','0'])jobs.push(await store.enqueue('installed',1,{...claims,decision_context_digest:'sha256:'+hex.repeat(64),expires_at}));await store.claim('tenant-a',jobs[1]);await new Promise(resolve=>setTimeout(resolve,3100));
 assert.deepEqual(await store.recover('tenant-a','installed',2),{expired:2,unknown:0});const states=await admin.query('SELECT state FROM vrx_control.approval_delivery_jobs WHERE job_id=ANY($1::uuid[])',[jobs]);assert(states.rows.every(r=>r.state==='EXPIRED'));assert.equal((await admin.query("SELECT count(*)::integer n FROM vrx_control.approval_delivery_events WHERE job_id=ANY($1::uuid[]) AND state='DISPATCHING'",[jobs])).rows[0].n,0);
});
test('recovery cannot change another installation or accept an unbounded scan',async()=>{assert.deepEqual(await store.recover('tenant-a','other'),{expired:0,unknown:0});assert.deepEqual(await store.recover('tenant-b','installed'),{expired:0,unknown:0});for(const limit of [0,26,NaN,1.5])await assert.rejects(store.recover('tenant-a','installed',limit),/DELIVERY_CONTEXT_INVALID/);});
async function discoveryFixtures(){
 await admin.query("INSERT INTO vrx_control.approval_delivery_installations VALUES('discovery','channel','slack','TDDD','CDDD','BDDD',1,'ACTIVE')");for(const action of ['discover-a','discover-b','discover-c','discover-d']){await admin.query('INSERT INTO vrx_control.action_proposals VALUES($1,$2)',['discovery',action]);await admin.query("INSERT INTO vrx_control.action_proposal_state(tenant_id,action_id,approval_status) VALUES('discovery',$1,'WAITING_APPROVAL')",[action]);}
}
test('pending discovery returns a bounded immutable tenant and installation scoped candidate list',async()=>{await discoveryFixtures();const list=await store.discoverPendingReviewActions('discovery','channel',2);assert.deepEqual(list,['discover-a','discover-b']);assert(Object.isFrozen(list));assert.deepEqual(await store.discoverPendingReviewActions('tenant-a','channel'),[]);assert.deepEqual(await store.discoverPendingReviewActions('discovery','other'),[]);for(const limit of [0,26,1.5])await assert.rejects(store.discoverPendingReviewActions('discovery','channel',limit));});
test('discovery refuses disconnected nonwaiting authorized and already executing candidates',async()=>{
 await admin.query("UPDATE vrx_control.action_proposal_state SET approval_status='APPROVED' WHERE action_id='discover-b';UPDATE vrx_control.action_proposal_state SET authorization_outcome='ALLOW' WHERE action_id='discover-c';UPDATE vrx_control.action_proposal_state SET execution='EXECUTED' WHERE action_id='discover-d';");assert.deepEqual(await store.discoverPendingReviewActions('discovery','channel'),['discover-a']);
 await admin.query("UPDATE vrx_control.approval_delivery_installations SET status='DISCONNECTED' WHERE tenant_id='discovery'");assert.deepEqual(await store.discoverPendingReviewActions('discovery','channel'),[]);await admin.query("UPDATE vrx_control.approval_delivery_installations SET status='ACTIVE' WHERE tenant_id='discovery';UPDATE vrx_control.action_proposal_state SET approval_status='WAITING_APPROVAL',authorization_outcome='REQUIRE_APPROVAL',execution='NOT_STARTED' WHERE tenant_id='discovery'");
});
test('live claims and recent uncertain attempts are excluded while later state is only a new native verification hint',async()=>{
 const lease=randomUUID(),unknown=randomUUID();await admin.query("INSERT INTO vrx_control.approval_delivery_jobs(tenant_id,job_id,installation_id,installation_generation,action_id,action_digest,decision_context_digest,claims,expires_at,state,lease_id,lease_until) VALUES('discovery',$1,'channel',1,'discover-a',$3,$3,'{}',clock_timestamp()+interval '120 seconds','CLAIMED',$2,clock_timestamp()+interval '30 seconds')",[randomUUID(),lease,claims.action_digest]);
 await admin.query("INSERT INTO vrx_control.approval_delivery_jobs(tenant_id,job_id,installation_id,installation_generation,action_id,action_digest,decision_context_digest,claims,expires_at,state) VALUES('discovery',$1,'channel',1,'discover-b',$2,$2,'{}',clock_timestamp()+interval '120 seconds','OUTCOME_UNKNOWN')",[unknown,claims.action_digest]);assert.deepEqual(await store.discoverPendingReviewActions('discovery','channel'),['discover-c','discover-d']);
 await admin.query("UPDATE vrx_control.action_proposal_state SET updated_at=clock_timestamp() WHERE tenant_id='discovery' AND action_id='discover-b'");assert((await store.discoverPendingReviewActions('discovery','channel')).includes('discover-b'));assert.equal((await admin.query('SELECT state FROM vrx_control.approval_delivery_jobs WHERE job_id=$1',[unknown])).rows[0].state,'OUTCOME_UNKNOWN');
});
