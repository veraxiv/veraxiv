// Synthetic store fixtures exercise projection boundaries, not signatures.
// Native receipt verification is exercised by the live Docker product test.
import test from 'node:test';
import assert from 'node:assert/strict';
import {ActionProposalStore} from '../dist/action-proposals.js';
import {PostgresOperationalStore} from '../dist/operational-postgres-store.js';

const identity={tenant_id:'tenant-a',principal_id:'principal-a'};
const row={action_id:'action-a',version:3,lifecycle:'EVALUATING',authorization_outcome:'ALLOW',approval_status:'APPROVED',execution:'EXECUTED',reconciliation:'NOT_STARTED',normalization_complete:true,receipt:'COMMITTED',receipt_id:'receipt-a'};
const ref={id:'observed-a',digest:`sha256:${'a'.repeat(64)}`};
const fixture=()=>({status:'VERIFIED_UNDER_POLICY',actionId:'action-a',receiptId:'receipt-a',receiptDigest:ref.digest,
  bundle:{receipt:{payload:{tenant_id:'tenant-a',action_id:'action-a',principal_id:'principal-a',execution_status:'EXECUTED',reconciliation_status:'VERIFIED',raw_result_evidence:ref,post_state:ref}},inclusion:{log_id:'log-a',leaf_index:0,tree_size:1,siblings:[]},checkpoint:{payload:{kind:'log-checkpoint'}}}});
function store(){const client={query:async(sql)=>({rows:sql.includes('SELECT p.action_id')?[row]:[]}),release(){}};return new ActionProposalStore({connect:async()=>client});}
async function read(t,record){t.mock.method(PostgresOperationalStore.prototype,'listEvidence',async(tenant,query,limit,filter)=>{assert.equal(tenant,'tenant-a');assert.equal(query,'receipt-a');assert.equal(limit,1);assert.deepEqual(filter,{actionId:'action-a',receiptId:'receipt-a'});return record?[record]:[];});return store().readState(identity,'action-a');}
test('completed state carries original verified receipt, observation and log references',async t=>{const record=fixture();const state=await read(t,record);assert.equal(state.reconciliation,'VERIFIED');assert.equal(state.receipt,'COMMITTED');assert.deepEqual(state.signed_snapshot,{id:'receipt-a',digest:ref.digest});assert.deepEqual(state.dispatch_evidence,ref);assert.deepEqual(state.trusted_observations,[ref]);assert.deepEqual(state.log_inclusion,record.bundle.inclusion);assert.deepEqual(state.checkpoint,record.bundle.checkpoint);});
test('missing receipt cannot establish committed state',async t=>{await assert.rejects(read(t,undefined),{code:'ACTION_STATE_EVIDENCE_UNAVAILABLE'});});
test('invalid native verification result cannot establish committed state',async t=>{const record=fixture();record.status='INVALID';await assert.rejects(read(t,record),{code:'ACTION_STATE_EVIDENCE_UNAVAILABLE'});});
test('receipt from another tenant is rejected',async t=>{const record=fixture();record.bundle.receipt.payload.tenant_id='tenant-b';await assert.rejects(read(t,record),{code:'ACTION_STATE_EVIDENCE_UNAVAILABLE'});});
test('receipt from another principal is rejected',async t=>{const record=fixture();record.bundle.receipt.payload.principal_id='principal-b';await assert.rejects(read(t,record),{code:'ACTION_STATE_EVIDENCE_UNAVAILABLE'});});
test('substituted action binding is rejected',async t=>{const record=fixture();record.bundle.receipt.payload.action_id='action-b';await assert.rejects(read(t,record),{code:'ACTION_STATE_EVIDENCE_UNAVAILABLE'});});
test('verified reconciliation still requires original post-state evidence',async t=>{const record=fixture();delete record.bundle.receipt.payload.post_state;await assert.rejects(read(t,record),{code:'ACTION_STATE_EVIDENCE_UNAVAILABLE'});});
