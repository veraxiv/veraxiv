// Owned task process only. Actual fixed peer login + current compiled store.
// Controlled structural SQL fixtures do not qualify native MFA or Microsoft.
import pg from '/app/node_modules/pg/lib/index.js';
const {Pool}=pg;
import {PostgresTeamsDeliveryStore} from '/app/dist/teams-delivery-store.js';
let raw='';for await(const part of process.stdin){raw+=part;if(raw.length>32768)throw Error('TASK_INPUT_TOO_LARGE');}
const input=JSON.parse(raw),pool=new Pool({host:'/run/veraxiv-postgres',database:'veraxiv',user:'vrx_teams_delivery',max:2,connectionTimeoutMillis:3000,statement_timeout:5000,idle_in_transaction_session_timeout:10000}),store=new PostgresTeamsDeliveryStore(pool);
Object.assign(process.env,{VERAXIV_CHANNEL_REVIEWER_CHECK_BIN:'/usr/local/bin/veraxiv-channel-reviewer-check',VERAXIV_CHANNEL_REVIEWER_TRUST_CONFIG:'/run/task-roots/channel-roots.json'});
delete process.env.VERAXIV_CHANNEL_REVIEWER_TRUST_DIRECTORY;
try{
 let value;
 if(input.op==='enqueue')value=await store.enqueue('owned-teams',input.generation??2,input.claims);
 else if(input.op==='concurrent-enqueue')value=await Promise.all(Array.from({length:8},()=>store.enqueue('owned-teams',input.generation??2,input.claims)));
 else if(input.op==='concurrent-claim')value=await Promise.all(Array.from({length:6},()=>store.claim('tenant-local',input.job)));
 else if(input.op==='claim')value=await store.claim(input.tenant??'tenant-local',input.job);
 else if(input.op==='begin')value=await store.begin(input.lease);
 else if(input.op==='finish')value=await store.finish(input.lease,input.result)??'DONE';
 else if(input.op==='installation')value=await store.installationForScheduling(input.tenant??'tenant-local','owned-teams');
 else if(input.op==='generation')value=await store.reviewerGeneration(input.tenant??'tenant-local',input.reference,'reviewer');
 else if(input.op==='discover')value=await store.discoverPendingReviewActions('tenant-local','owned-teams',input.limit??10);
 else if(input.op==='recover')value=await store.recover('tenant-local','owned-teams',input.limit??25);
 else if(input.op==='query'){const client=await pool.connect();try{await client.query('BEGIN');await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)",[input.tenant??'tenant-local']);value=(await client.query(input.sql)).rows;await client.query('COMMIT');}catch(error){await client.query('ROLLBACK');throw error;}finally{client.release();}}
 else throw Error('UNKNOWN_TASK_OPERATION');
 process.stdout.write(JSON.stringify(value));
}catch(error){process.stderr.write(error.message+'\n');process.exitCode=1;}finally{await pool.end();}
