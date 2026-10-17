import {test,after} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {AdvisorySummaryService} from '../dist/advisory-summary.js';
const directory=mkdtempSync(join(tmpdir(),'vrx-summary-source-')),old=process.env.VERAXIV_ADVISORY_CONFIG;
const config={schema_version:'1.0',tenant_id:'tenant-a',profile_id:'summary',provider_id:'local-ollama',provider_model:'ollama/small-model',provider_version:'local-1',socket_path:'/run/summary/evaluator.sock',peer_uid:21003,socket_gid:21043};
writeFileSync(join(directory,'profile.json'),JSON.stringify(config),{mode:0o600});process.env.VERAXIV_ADVISORY_CONFIG=join(directory,'profile.json');
after(()=>{rmSync(directory,{recursive:true,force:true});if(old===undefined)delete process.env.VERAXIV_ADVISORY_CONFIG;else process.env.VERAXIV_ADVISORY_CONFIG=old;});
const digest=`sha256:${'a'.repeat(64)}`,witness=`sha256:${'b'.repeat(64)}`;
const actor={tenantId:'tenant-a',principalId:'reader',roles:new Set(['console_reader'])};
function fixture(change=()=>{}){
 const state={action:{actionId:'action-a',actionDigest:digest,version:1,decision:'ALLOW',execution:'EXECUTED',reconciliation:'VERIFIED',assurance:'MANAGED_EXECUTION',receiptStatus:'ISSUED',logStatus:'COMMITTED',reasonCodes:[]},enabled:true,revision:1,witness};
 let calls=0;
 const operations={action:async()=>structuredClone(state.action)};
 const inventory={inventory:async()=>({profiles:[{profile:{...config,category:'ADVISORY_SUMMARY',implementation:'GENERAL_LLM_SUMMARY'},profileChanged:false,revision:state.revision,desired:{facts:{witness_digest:state.witness,configuration:{enabled:state.enabled}}}}]})};
 const transport=async(_,frame)=>{
  calls++;const input=JSON.parse(frame);frame.fill(0);
  const result={schema_version:'1.0',kind:'ADVISORY_UNVERIFIED',tenant_id:'tenant-a',source_digest:input.source_digest,provider_id:config.provider_id,provider_model:config.provider_model,provider_version:config.provider_version,configuration_revision:state.revision,configuration_witness_digest:state.witness,summary:'The recorded state reports verified reconciliation.',created_at:new Date().toISOString()};
  change(state,result);return Buffer.from(JSON.stringify(result));
 };
 return {state,calls:()=>calls,service:new AdvisorySummaryService(operations,inventory,transport)};
}
const run=f=>f.service.summarize(actor,'action-a',1,digest);
test('unchanged source returns an explicitly unverified version-bound narrative',async()=>{const f=fixture(),result=await run(f);assert.equal(result.kind,'ADVISORY_UNVERIFIED');assert.equal(result.source_action_version,1);assert.equal(f.calls(),1);assert.equal(result.authorization,undefined);});
test('action version change during inference discards narrative',async()=>{const f=fixture(s=>s.action.version++);await assert.rejects(run(f),{message:'ADVISORY_SOURCE_CHANGED'});});
test('source fact change without version movement cannot receive old summary',async()=>{const f=fixture(s=>s.action.reconciliation='DRIFT_DETECTED');await assert.rejects(run(f),{message:'ADVISORY_SOURCE_CHANGED'});});
test('disabled provider during inference cannot return its result',async()=>{const f=fixture(s=>s.enabled=false);await assert.rejects(run(f),{message:'ADVISORY_UNAVAILABLE'});});
test('provider revision and witness changes discard old response',async()=>{for(const mutate of [s=>s.revision++,s=>s.witness=digest]){const f=fixture(mutate);await assert.rejects(run(f),{message:'ADVISORY_UNAVAILABLE'});}});
test('wrong source selection and missing reader role refuse before model invocation',async()=>{const f=fixture();await assert.rejects(f.service.summarize(actor,'action-a',2,digest),{message:'ADVISORY_SOURCE_CHANGED'});await assert.rejects(f.service.summarize({...actor,roles:new Set()},'action-a',1,digest),{message:'FORBIDDEN'});assert.equal(f.calls(),0);});
