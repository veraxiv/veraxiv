import test from 'node:test';
import assert from 'node:assert/strict';
import {PostgresOperationalStore} from '../dist/operational-postgres-store.js';
// Store fixtures check disclosure selection; native signatures are checked separately.
function fixture(refs=[{id:'fresh-signal',digest:'digest-a'}], missing=false) {
  const issued='2026-10-10T00:00:10Z';
  const decision={payload:{issued_at:issued,signal_refs:refs}};
  let selection;
  const client={release(){},async query(sql,args){
    if(sql.includes('SELECT e.normalized_intent'))return {rows:[{decision_envelope:Buffer.from(JSON.stringify(decision)),records:[],active_policy_matches:true}]};
    if(sql.includes('decision_signal_evidence')){
      selection={sql,args};
      return {rows:missing?[]:args[2].map(id=>({signal_id:id,expires_at:'2026-10-10T00:01:00Z'}))};
    }
    return {rows:[]};
  }};
  return {store:new PostgresOperationalStore({connect:async()=>client}),get selection(){return selection},issued};
}
test('review selects only current signed signal IDs within tenant and action',async()=>{
  const f=fixture();const review=await f.store.actionReview('tenant-a','action-a');
  assert.match(f.selection.sql,/signal_id=ANY\(\$3\)/);
  assert.deepEqual(f.selection.args,['tenant-a','action-a',['fresh-signal']]);
  assert.deepEqual(review.signals.map(s=>s.signal_id),['fresh-signal']);
});
test('review attestation uses current decision issuance',async()=>{const f=fixture();const r=await f.store.actionReview('tenant-a','action-a');assert.equal(r.signals[0].issued_at,f.issued);});
test('no current signals discloses no historical signal rows',async()=>{const f=fixture([]);const r=await f.store.actionReview('tenant-a','action-a');assert.deepEqual(f.selection.args[2],[]);assert.deepEqual(r.signals,[]);});
test('missing current evidence rejects review',async()=>{const f=fixture(undefined,true);await assert.rejects(f.store.actionReview('tenant-a','action-a'),/REVIEW_CONTEXT_UNAVAILABLE/);});
test('duplicate current references reject review',async()=>{const f=fixture([{id:'same'},{id:'same'}]);await assert.rejects(f.store.actionReview('tenant-a','action-a'),/REVIEW_CONTEXT_UNAVAILABLE/);});
test('malformed or oversized reference manifest rejects before evidence query',async()=>{for(const refs of [null,[{}],Array.from({length:65},(_,i)=>({id:String(i)}))]){const f=fixture(refs);await assert.rejects(f.store.actionReview('tenant-a','action-a'),/REVIEW_CONTEXT_UNAVAILABLE/);assert.equal(f.selection,undefined);}});
