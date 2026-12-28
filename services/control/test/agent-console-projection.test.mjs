import test from 'node:test';
import assert from 'node:assert/strict';
import {PostgresOperationalStore} from '../dist/operational-postgres-store.js';

const record=()=>({agent_id:'agent-a',organization_id:'org-a',owner_principal_id:'human-a',
  runtime_type:'custom',trust_domain:'local-development',status:'active',version:'1',
  instance_id:'instance-a',agent_principal_id:'principal-a',instance_status:'active',
  expires_at:'1791622800',last_activity:null,recorded_actions:'3',denied_actions:'1',
  risk_history:{R0:0,R1:2,R2:1,R3:0,R4:0,UNRECORDED:0},grant_ids:['grant-a']});
async function project(row,limit=100){
  const queries=[];let released=false;
  const client={query:async(sql,parameters)=>{queries.push({sql,parameters});return {rows:sql.includes('WITH latest_snapshots')?[row]:[]};},release(){released=true;}};
  const rows=await new PostgresOperationalStore({connect:async()=>client}).listAgents('tenant-a',limit);
  assert.equal(released,true);assert.deepEqual(queries[1].parameters,['tenant-a']);
  assert.deepEqual(queries[2].parameters,['tenant-a',Math.min(100,Math.max(1,limit))]);
  return rows[0];
}
test('agent expiry converts identity epoch seconds into the correct UTC date',async()=>{
  const result=await project(record());assert.equal(result.expiresAt,'2026-10-10T09:00:00.000Z');
});
test('agent without an instance does not manufacture expiry or an instance binding',async()=>{
  const row=record();row.instance_id=null;row.instance_status=null;row.expires_at=null;
  const result=await project(row);assert.equal(result.instanceId,undefined);assert.equal(result.expiresAt,undefined);
});
test('recorded activity and risk history retain actual counts and timestamp',async()=>{
  const row=record();row.last_activity=new Date('2026-10-10T08:00:00Z');
  const result=await project(row);assert.equal(result.recordedActions,3);assert.equal(result.deniedActions,1);
  assert.deepEqual(result.recordedRiskHistory,row.risk_history);assert.equal(result.lastActivityAt,'2026-10-10T08:00:00.000Z');
});
test('registered grant projection preserves identifiers without inferring runtime authority',async()=>{
  const row=record();const result=await project(row,10000);assert.deepEqual(result.registeredGrantIds,['grant-a']);
  assert.equal(Object.isFrozen(result.registeredGrantIds),true);assert.equal('authorized' in result,false);
});
test('negative recorded counts are rejected instead of displayed as metrics',async()=>{
  const row=record();row.denied_actions='-1';await assert.rejects(project(row),/AGENT_ACTIVITY_COUNT_INVALID/);
});
test('unsafe risk counts are rejected instead of rounded into a plausible total',async()=>{
  const row=record();row.risk_history.R1=Number.MAX_SAFE_INTEGER+1;await assert.rejects(project(row),/AGENT_ACTIVITY_COUNT_INVALID/);
});
