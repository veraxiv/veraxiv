// Store fixtures isolate dashboard projection boundaries. They do not count
// as native cryptographic or live browser evidence.
import test from 'node:test';
import assert from 'node:assert/strict';
import {ActionProposalStore} from '../dist/action-proposals.js';
import {PostgresOperationalStore} from '../dist/operational-postgres-store.js';

const digest = `sha256:${'a'.repeat(64)}`;
const row = () => ({action_id:'action-a',principal_id:'principal-a',request_digest:digest,
  version:3,authorization_outcome:'ALLOW',execution:'EXECUTED',reconciliation:'NOT_STARTED',
  receipt:'COMMITTED',receipt_id:'receipt-a',observed_at:'2026-10-10T00:00:00.000Z'});
const receipt = () => ({status:'VERIFIED_UNDER_POLICY',actionId:'action-a',receiptId:'receipt-a',
  bundle:{receipt:{payload:{tenant_id:'tenant-a',action_id:'action-a',principal_id:'principal-a',
    execution_status:'EXECUTED',reconciliation_status:'VERIFIED',
    raw_result_evidence:{id:'result-a',digest},post_state:{id:'post-a',digest}}}}});

async function project(t,record=receipt(),selected=row()) {
  let released=false;
  const client={query:async sql=>({rows:sql.includes('SELECT p.action_id')?[selected]:[]}),
    release(){assert.equal(released,false,'release exactly once');released=true;}};
  t.mock.method(PostgresOperationalStore.prototype,'listEvidence',async(tenant,query,limit,filters)=>{
    assert.equal(released,true,'release proposal connection before evidence transaction');
    assert.equal(tenant,'tenant-a');assert.equal(query,'receipt-a');assert.equal(limit,1);
    assert.deepEqual(filters,{actionId:'action-a',receiptId:'receipt-a'});return record?[record]:[];
  });
  return new ActionProposalStore({connect:async()=>client}).listConsoleStatus('tenant-a');
}

test('dashboard uses independently verified post-state instead of stale proposal reconciliation',async t=>{
  const [result]=await project(t);assert.equal(result.reconciliation,'VERIFIED');
  assert.equal(result.execution,'EXECUTED');assert.equal(result.logStatus,'COMMITTED');
});
test('dispatch completion without committed evidence does not imply reconciliation',async t=>{
  const selected=row();selected.receipt='NOT_ISSUED';const [result]=await project(t,null,selected);
  assert.equal(result.execution,'EXECUTED');assert.equal(result.reconciliation,'NOT_STARTED');
  assert.equal(result.logStatus,'NOT_COMMITTED');
});
test('observed drift remains drift despite completed dispatch',async t=>{
  const record=receipt();record.bundle.receipt.payload.reconciliation_status='DRIFT_DETECTED';
  assert.equal((await project(t,record))[0].reconciliation,'DRIFT_DETECTED');
});
for(const [name,change] of [
  ['missing receipt',()=>null],
  ['invalid verifier result',record=>({...record,status:'INVALID'})],
  ['different tenant',record=>{record.bundle.receipt.payload.tenant_id='tenant-b';return record;}],
  ['different principal',record=>{record.bundle.receipt.payload.principal_id='principal-b';return record;}],
  ['different action',record=>{record.bundle.receipt.payload.action_id='action-b';return record;}],
  ['another attempt receipt',record=>({...record,receiptId:'receipt-older'})],
  ['missing observed-state evidence',record=>{delete record.bundle.receipt.payload.post_state;return record;}],
  ['unrecognized reconciliation',record=>{record.bundle.receipt.payload.reconciliation_status='SUCCESS';return record;}],
]) test(`committed dashboard projection rejects ${name}`,async t=>{
  await assert.rejects(project(t,change(receipt())),{code:'ACTION_STATE_EVIDENCE_UNAVAILABLE'});
});
