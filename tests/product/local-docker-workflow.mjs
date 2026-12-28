// Task-scoped live local Docker exercise; no hosted resources or regression runner.
import assert from "node:assert/strict";
import {readFileSync,writeFileSync,existsSync,mkdirSync} from "node:fs";
import {execFileSync} from "node:child_process";
import {Browser,config,origin,root,otpPath} from './local-oidc-browser.mjs';

const browsers={};
const sessionPath=otpPath.replace(/\.json$/,"-sessions.json");
const savedSessions=existsSync(sessionPath)?JSON.parse(readFileSync(sessionPath,"utf8")):{};
for(const [name,label] of [["CONSOLE","author"],["REVIEWER","reviewer"],["PUBLISHER","publisher"]]){
 const browser=new Browser();browser.cookies=savedSessions[label]??[];
 if(!savedSessions[label]||(await browser.request("/auth/workspaces")).status===401){browser.cookies=[];await browser.login(config[`VERAXIV_LOCAL_${name}_USERNAME`],config[`VERAXIV_LOCAL_${name}_PASSWORD`]);}
 const workspaces=await browser.api("/auth/workspaces");assert(workspaces.workspaces.some(w=>w.tenantId==="tenant-local"));
 console.log(`PASS: actual local OIDC/password/OTP ${label} login and authenticated tenant membership`);
 browsers[label]=browser;
 savedSessions[label]=browser.cookies;writeFileSync(sessionPath,JSON.stringify(savedSessions),{mode:0o600});
}

if(process.env.VERAXIV_LOCAL_TEST_RECEIPT_ACTION){
 const records=await browsers.reviewer.api(`/v1/evidence?q=${encodeURIComponent(process.env.VERAXIV_LOCAL_TEST_RECEIPT_ACTION)}`);
 for(const record of records)console.log("Receipt verification:",record.status,"diagnostics:",(record.diagnostics??[]).join(","),"checks:",Object.entries(record.checks??{}).map(([key,value])=>`${key}=${value}`).join(","));
 assert(records.length>0);assert.equal(records[0].status,"VERIFIED_UNDER_POLICY");
}
if(process.env.VERAXIV_LOCAL_TEST_LOGIN_ONLY!=="1"&&!process.env.VERAXIV_LOCAL_TEST_RECEIPT_ACTION){
 const {author,reviewer,publisher}=browsers;
 const suffix=Date.now().toString();
 const input={valid:true,scope:{allowed:true},signals:{mandatory_available:true},evidence:{ready:true},approval:{required:true,satisfied:false,denied:false},pending:false};
 await author.api("/v1/policies/reference-cases",{case_id:`local-reference-${suffix}`,input,previous_outcome:"REQUIRE_APPROVAL"});
 // This author-selected policy requires human approval even for the R1 local
 // target. Runtime risk classification and authentication remain unchanged.
 const policySource=readFileSync(new URL("enforcement/policy/policy/veraxiv.rego",root),"utf8").replaceAll("input.approval.required","true");
 const draft=await author.api("/v1/policies",{bundle_id:`local-workflow-${suffix}`,engine_version:"1.12.2",files:[{path:"policy/veraxiv.rego",source:policySource}],requirements:{required_facts:[],required_signals:[],required_approvals:["local-approver"]}});
 await author.api(`/v1/policies/${draft.id}/test`,{});await author.api(`/v1/policies/${draft.id}/simulate`,{});
 await reviewer.api(`/v1/policies/${draft.id}/review`,{disposition:"APPROVE"});
 const metadata=await publisher.api("/v1/policies/signing-metadata");
 await publisher.api(`/v1/policies/${draft.id}/publish`,{issuer:metadata.issuer,bundleKeyId:metadata.bundle_key_id,activationKeyId:metadata.activation_key_id,algorithm:metadata.algorithm,now:new Date().toISOString(),budgets:{allowed_clock_skew_ms:1000,approval_ttl_ms:300000,convergence_deadline_ms:10000,decision_ttl_ms:process.env.VERAXIV_LOCAL_TEST_BROWSER_HOLD==="1"?300000:60000,evidence_ttl_ms:300000,max_attempts:3,provider_deadline_ms:1000,signal_ttl_ms:60000}});
 await publisher.api(`/v1/policies/${draft.id}/activate`,{cohort:"CANARY"});
 await publisher.api(`/v1/policies/${draft.id}/activate`,{cohort:"ACTIVE"});
 console.log("PASS: actual author, independent reviewer, independent publisher, native signing and policy activation");
 const compose=["compose","-p",process.env.VERAXIV_LOCAL_TEST_PROJECT??"veraxiv-validation-oss","--env-file",process.env.VERAXIV_LOCAL_TEST_ENV_FILE??"deploy/local/.env","-f","deploy/local/compose.yaml"];
 if(process.env.VERAXIV_LOCAL_TEST_POSTGRES==="1")compose.push("-f","deploy/local/postgres-target.compose.yaml");
 if(process.env.VERAXIV_LOCAL_TEST_PRIVATE_COMPOSE)compose.push("-f",process.env.VERAXIV_LOCAL_TEST_PRIVATE_COMPOSE);
 function cli(command,action,body){
  try {return JSON.parse(execFileSync("docker",[...compose,"run","--no-deps","--rm","-T","local-agent-cli",command,...(action?[action]:[])],{cwd:root,input:body===undefined?undefined:JSON.stringify(body),encoding:"utf8",timeout:45000,stdio:["pipe","pipe","pipe"]}));}
  catch(error){const failure=new Error(`Local workload CLI ${command} failed; inspect local service diagnostics`);try{failure.response=JSON.parse(error.stdout);}catch{}throw failure;}
 }
 if(process.env.VERAXIV_LOCAL_TEST_BROWSER_HOLD==='1'){
  const loginCheckpoint=otpPath.replace(/\.json$/,'-browser-login.json');
  writeFileSync(loginCheckpoint,JSON.stringify({project:process.env.VERAXIV_LOCAL_TEST_PROJECT,stage:'LOGIN_BEFORE_PROPOSAL'}),{mode:0o600});
  console.log(`Browser login checkpoint ready: ${loginCheckpoint}`);
  const deadline=Date.now()+600000;
  while(!existsSync(loginCheckpoint+'.continue')){assert(Date.now()<deadline,'Browser login checkpoint timed out');await new Promise(resolve=>setTimeout(resolve,1000));}
 }
 const target=cli("target");const task={schema_version:"1.0",task_id:"local-product-task",document:{purpose:"Isolated local acceptance",run:suffix}};const taskRef=cli("task-digest",undefined,task);
 let proposal={schema_version:"1.0",action_type:"local.conformance",resource:{provider:"local",type:"conformance",id:"local-conformance-target",environment:"sandbox"},parameters:{content_digest:taskRef.digest},delegation_chain:[{id:target.grant_id,digest:target.grant_digest}],task_refs:[taskRef],artifact_refs:[],context_refs:[],normalizer_id:"local-conformance",normalizer_version:"1.0",idempotency_key:`local-proposal-${suffix}`};
 const databaseMode=process.env.VERAXIV_LOCAL_TEST_POSTGRES==="1";
 const sdkMcpMode=process.env.VERAXIV_LOCAL_TEST_CLIENT==="sdk-mcp";
 assert(!sdkMcpMode||databaseMode,'SDK/MCP task requires disposable database profile');
 const productClient=sdkMcpMode?await (await import('../../integrations/mcp/test/local-product-client.mjs')).localProductClient({origin,compose,root}):undefined;
 let databaseInput;
 function rows(){return execFileSync('docker',[...compose,'exec','-T','disposable-target','gosu','postgres','psql','-h','/run/target-postgres','-U','postgres','-d','veraxiv_disposable','-At','-c','SELECT id,tenant_id FROM app.sessions ORDER BY id'],{cwd:root,encoding:'utf8',timeout:15000}).trim();}
 if(databaseMode){
  assert.equal(rows(),'1|tenant-local\n2|tenant-other\n3|tenant-local');
  assert.throws(()=>execFileSync('docker',[...compose,'exec','-T','disposable-target','gosu','postgres','psql','-h','/run/target-postgres','-U','vrx_target_runner','-d','veraxiv_disposable','-At','-c','SELECT 1'],{cwd:root,encoding:'utf8',timeout:15000,stdio:['pipe','pipe','pipe']}));
  const normal={idempotency_key:proposal.idempotency_key,native_request:{sql:"DELETE FROM app.sessions WHERE tenant_id = 'tenant-local' AND id = 1"},delegation_chain:proposal.delegation_chain,task_refs:[taskRef],artifact_refs:[],context_refs:[]};
  for(const sql of ['DELETE FROM app.sessions','DELETE FROM app.sessions WHERE id=1; DROP TABLE app.sessions'])assert.throws(()=>cli('normalize-postgres',undefined,{...normal,native_request:{sql}}));
  assert.throws(()=>cli('normalize-postgres',undefined,{...normal,tenant_id:'tenant-other'}));
  databaseInput=normal;
  proposal=productClient?await productClient.sdk.actions.normalizePostgres(normal):cli('normalize-postgres',undefined,normal).proposal;
  assert.equal(proposal.action_type,'database.write');assert(!JSON.stringify(proposal).includes('DELETE FROM'));
  assert.equal(rows(),'1|tenant-local\n2|tenant-other\n3|tenant-local');
  console.log('PASS: authenticated read-only normalization, unbounded/multiple SQL and identity override refused; target unchanged');
 }
 const proposed=productClient?await productClient.tool('veraxiv_propose_database',{...databaseInput,native_request:undefined,sql:databaseInput.native_request.sql}):cli("propose",undefined,proposal);const actionId=proposed.action_id;assert(actionId);
 cli("register-task",actionId,task);
 if(productClient)await productClient.tool('veraxiv_evaluate_database',{action_id:actionId,idempotency_key:`mcp-evaluate-${suffix}`});else cli("evaluate",actionId);
 const decision=productClient?await productClient.sdk.actions.getDecision(actionId):cli("decision",actionId);
 assert.equal(decision.status,"DECIDED");assert.equal(decision.state.authorization,"REQUIRE_APPROVAL");
 if(databaseMode)assert.equal(decision.decision.payload.risk_tier,'R4');
 assert.throws(()=>cli("execute",actionId,{schema_version:"1.0",idempotency_key:`local-forbidden-execute-${suffix}`}),error=>error.response?.error==="request_denied");
 if(productClient)await assert.rejects(productClient.tool('veraxiv_execute_database',{action_id:actionId,idempotency_key:`mcp-premature-${suffix}`}),/MCP_REQUEST_REFUSED/);
 const beforeApproval=productClient?await productClient.sdk.actions.get(actionId):cli("state",actionId);assert.notEqual(beforeApproval.execution,"EXECUTED");
 if(databaseMode)assert.equal(rows(),'1|tenant-local\n2|tenant-other\n3|tenant-local');
 console.log("PASS: fresh workload proposal, signed encrypted task reference and REQUIRE_APPROVAL decision");
 let review=await reviewer.api(`/v1/actions/${encodeURIComponent(actionId)}/review-context`);assert.equal(review.actionId,actionId);assert.equal(review.activePolicyMatches,true);
 if(databaseMode){
  const sql=databaseInput.native_request.sql;
  const readable=await reviewer.api(`/v1/actions/${actionId}/review-postgres`,{sql});
  assert.equal(readable.verification,'EXACT_SQL_AND_NORMALIZATION_VERIFIED');assert.equal(readable.actionDigest,review.actionDigest);assert.equal(readable.authorization,'NONE');assert.equal(readable.predicate,"tenant_id = 'tenant-local' AND id = 1");
  await assert.rejects(reviewer.api(`/v1/actions/${actionId}/review-postgres`,{sql:sql.replace('id = 1','id = 2')}));
  console.log('PASS: authenticated native readable SQL review matches exact action; altered predicate refused');
  if(process.env.VERAXIV_LOCAL_TEST_SQL_REVIEW==='1'){
    const methods=await reviewer.api('/auth/login-methods');assert.equal(methods.sql_review_step_up,true);
    const begin=await reviewer.api('/auth/sql-review/start',{action_id:actionId,idempotency_key:'read-sql-'+suffix,action_digest:review.actionDigest,decision_digest:review.decisionDigest});
    const page=await reviewer.login(config.VERAXIV_LOCAL_REVIEWER_USERNAME,config.VERAXIV_LOCAL_REVIEWER_PASSWORD,begin.authorization_url,'/auth/sql-review/callback');
    assert.equal(page.headers['cache-control'],'no-store');assert.match(page.headers['content-security-policy'],/default-src 'none'/);
    const frame=/window\.opener\.postMessage\((\{.*\}),"https?:[^"\n]+"\);window\.close\(\)/.exec(page.body);assert(frame,'Bound popup result required');
    const result=JSON.parse(frame[1]).value;assert.equal(result.action_id,actionId);assert.equal(result.actionDigest,review.actionDigest);assert.equal(result.decisionDigest,review.decisionDigest);assert.equal(result.request_digest,proposal.parameters.request_digest);assert.equal(result.authorization,'NONE');assert.equal(result.predicate,readable.predicate);
    assert.equal(rows(),'1|tenant-local\n2|tenant-other\n3|tenant-local');
    const counts=execFileSync('docker',[...compose,'exec','-T','database','gosu','postgres','psql','-X','-At','-U','postgres','-d','veraxiv','-c',`SELECT (SELECT count(*) FROM vrx_approval.sql_review_access WHERE action_id='${actionId}'),(SELECT count(*) FROM vrx_approval.approvals WHERE action_id='${actionId}'),(SELECT count(*) FROM vrx_execution.claims WHERE action_id='${actionId}')`],{cwd:root,encoding:'utf8',timeout:15000,stdio:['pipe','pipe','pipe']}).trim();
    assert.equal(counts,'1|0|0','Original read must commit one audit without approval or execution');
    const audit=JSON.parse(execFileSync('docker',[...compose,'exec','-T','database','gosu','postgres','psql','-X','-At','-U','postgres','-d','veraxiv','-c',`SELECT json_build_object('envelope',envelope,'content',content) FROM vrx_approval.sql_review_access WHERE action_id='${actionId}'`],{cwd:root,encoding:'utf8',timeout:15000,stdio:['pipe','pipe','pipe']}));
    const owner=process.env.VERAXIV_LOCAL_TEST_PROJECT;assert(/^veraxiv-[a-f0-9]{12}$/.test(owner??''));
    const publicRoot=JSON.parse(execFileSync('docker',['run','--rm','--name',owner+'-public-root','--network','none','--user','21003:21003','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges:true','-v',owner+'_gateway-configuration:/root-config:ro','node:22.23.3-bookworm-slim@sha256:c3de60bf2f9dd0ac6370e6117950ff62d6e339527e7472301c9c78a017978392','node','-e',"const fs=require('node:fs');const c=JSON.parse(fs.readFileSync('/root-config/service.json'));const k=c.evaluation.evidence.trusted_keys.find(k=>k.issuer==='veraxiv-local-sql-review'&&k.kind==='evidence-record');if(!k)process.exit(1);process.stdout.write(JSON.stringify({tenant_id:k.tenant_id,issuer:k.issuer,kind:k.kind,key_id:k.key_id,algorithm:k.algorithm,public_key:Buffer.from(k.public_key_hex,'hex').toString('base64url'),not_before:k.not_before,not_after:k.not_after,retired_at:null,invalid_from:null,entire_history_invalid:false}))"],{cwd:root,encoding:'utf8',timeout:15000,stdio:['pipe','pipe','pipe']}));
    const proofDirectory=process.env.VERAXIV_LOCAL_TEST_EVIDENCE_DIR??new URL('docs/generated/evidence/S35-sql-custody/',root).pathname;mkdirSync(proofDirectory,{recursive:true});
    writeFileSync(`${proofDirectory}/original-sql-access.json`,JSON.stringify(audit),{mode:0o600});
    writeFileSync(`${proofDirectory}/original-sql-access-public-trust.json`,JSON.stringify({expected_kind:'evidence-record',trusted_tenant:'tenant-local',p256_enabled:false,keys:[publicRoot]}),{mode:0o600});
    const verifyArgs=['run','--rm','-i','--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges:true','--user','0:0','-v',proofDirectory+':/proof:ro','--entrypoint','/usr/local/bin/veraxiv-sql-review-access-verify','veraxiv-control:0.1.0-local','/proof/original-sql-access-public-trust.json'];
    const verified=JSON.parse(execFileSync('docker',verifyArgs,{cwd:root,input:JSON.stringify(audit),encoding:'utf8',timeout:15000,stdio:['pipe','pipe','pipe']}));assert.equal(verified.status,'SIGNATURE_CONTENT_AND_BINDINGS_VERIFIED');assert.equal(verified.authorization,'NONE');assert.equal(verified.action_id,actionId);
    const changed=structuredClone(audit);changed.content.reviewer_principal_id='other-reader';assert.throws(()=>execFileSync('docker',verifyArgs,{cwd:root,input:JSON.stringify(changed),timeout:15000,stdio:['pipe','pipe','pipe']}));
    writeFileSync(`${proofDirectory}/original-sql-access-verification.json`,JSON.stringify(verified),{mode:0o600});
    console.log('PASS: exported actual signed SQL access fact verifies offline using independent public roots; changed actor commitment refuses');

    console.log('PASS: original fresh password/OTP retrieves exact encrypted SQL through native role/policy custody and commits signed access evidence without approval or target mutation');
    const replay=await reviewer.request(page.url);assert.equal(replay.status,401);
    console.log('PASS: original SQL review callback is consumed once and replay cannot retrieve data again');
    // The OTP wait consumes genuine time. Renew evaluation, not the original
    // decision TTL, before beginning the separate approval operation.
    cli('evaluate',actionId);review=await reviewer.api(`/v1/actions/${encodeURIComponent(actionId)}/review-context`);
  }

 }
 if(process.env.VERAXIV_LOCAL_TEST_BROWSER_HOLD==='1'){
  const checkpoint=otpPath.replace(/\.json$/,'-browser.json'),resume=checkpoint+'.continue';
  writeFileSync(checkpoint,JSON.stringify({project:process.env.VERAXIV_LOCAL_TEST_PROJECT,actionId,sql:databaseInput.native_request.sql,expiresAt:review.decision.payload.expires_at}),{mode:0o600});
  console.log(`Browser checkpoint ready: ${checkpoint}`);
  const actionExpiry=Date.parse(String(review.intent.expires_at));
  assert(Number.isFinite(actionExpiry),'Browser checkpoint requires the original action expiry');
  const deadline=Math.min(Date.now()+180000,actionExpiry-5000);
  while(!existsSync(resume)){assert(Date.now()<deadline,'Browser approval checkpoint timed out');await new Promise(resolve=>setTimeout(resolve,1000));}
 }else{
 const begin=await reviewer.api("/auth/approval/start",{action_id:actionId,idempotency_key:`local-approval-${suffix}`,action_digest:review.actionDigest,decision_digest:review.decisionDigest,disposition:"APPROVED"});
 await reviewer.login(config.VERAXIV_LOCAL_REVIEWER_USERNAME,config.VERAXIV_LOCAL_REVIEWER_PASSWORD,begin.authorization_url);
 }
 console.log("PASS: original issuer fresh password/OTP approval through native reviewer boundary");
 if(productClient)await productClient.tool('veraxiv_evaluate_database',{action_id:actionId,idempotency_key:`mcp-reevaluate-${suffix}`});else cli("evaluate",actionId);
 const allowed=productClient?await productClient.sdk.actions.getDecision(actionId):cli("decision",actionId);assert.equal(allowed.state.authorization,"ALLOW");
 if(productClient)await productClient.tool('veraxiv_execute_database',{action_id:actionId,idempotency_key:`mcp-execute-${suffix}`});else cli("execute",actionId,{schema_version:"1.0",idempotency_key:`local-execute-${suffix}`});
 let state;for(let attempt=0;attempt<20;attempt++){try{state=productClient?await productClient.sdk.actions.get(actionId):cli("state",actionId);}catch(error){if(error.response?.error!=="ACTION_STATE_EVIDENCE_UNAVAILABLE")throw error;}if(state?.receipt==="COMMITTED")break;await new Promise(resolve=>setTimeout(resolve,500));}
 assert.equal(state.execution,"EXECUTED");assert.equal(state.reconciliation,"VERIFIED");assert.equal(state.receipt,"COMMITTED");
 if(productClient){
  const expected=await productClient.sdk.actions.getEvents(actionId,{limit:100});
  assert.equal(expected.next_cursor,undefined,'Owned proposal-event history must fit the comparison page');
  assert(expected.events.length>2,'Persisted proposal-event history must exercise multiple iterator pages');
  const observed=[];
  for await(const event of productClient.sdk.actions.iterateEvents(actionId,{limit:2,maxPages:100})){
   assert.equal(event.action_id,actionId);assert.equal(event.tenant_id,'tenant-local');observed.push(event);
  }
  assert.deepEqual(observed,expected.events);
  assert.equal(new Set(observed.map(event=>event.event_id)).size,observed.length);
  console.log(`PASS: SDK bounded event traversal matches ${observed.length} persisted proposal events across cursor pages; observations do not replace receipt verification`);
 }
 const receipts=await reviewer.api(`/v1/evidence?actionId=${encodeURIComponent(actionId)}`);assert(receipts.length>0);assert.equal(receipts[0].status,"VERIFIED_UNDER_POLICY");
 const history=await reviewer.api(`/v1/evidence/history?actionId=${encodeURIComponent(actionId)}`);
 assert.equal(history.ordering,'LOG_ID_ASC_TREE_SIZE_DESC');assert.equal(history.records.length,receipts.length);assert.equal(history.records[0].status,'VERIFIED_UNDER_POLICY');assert.equal(history.nextCursor,null);
 const deniedImport=await reviewer.request(`/v1/actions/receipts/${encodeURIComponent(receipts[0].receiptId)}/import`,'POST');assert.equal(deniedImport.status,403);
 const imported=await author.request(`/v1/actions/receipts/${encodeURIComponent(receipts[0].receiptId)}/import`,'POST');
 assert.equal(imported.status,200);const importedRecord=JSON.parse(imported.body);assert.equal(importedRecord.actionId,actionId);
 const actionHistory=await reviewer.api(`/v1/actions/${encodeURIComponent(actionId)}/history`);
 assert.equal(actionHistory.source,'RECORDED_ACTION_SNAPSHOTS');assert.equal(actionHistory.records[0].actionId,actionId);assert.equal(actionHistory.records[0].actionDigest,review.actionDigest);assert.equal(actionHistory.records[0].execution,'EXECUTED');assert.equal(actionHistory.records[0].reconciliation,'VERIFIED');
 console.log('PASS: authenticated evidence history retains native verified receipts; imported action history binds the executed action and observed outcome');
 console.log(`PASS: managed execution, observed-state reconciliation, committed receipt and native receipt verification; action ${actionId}`);
 if(databaseMode){
  assert.equal(rows(),'2|tenant-other\n3|tenant-local');
  const changed=structuredClone(proposal);changed.idempotency_key=`postgres-altered-${suffix}`;changed.parameters.request_digest=`sha256:${'f'.repeat(64)}`;
  const other=cli('propose',undefined,changed);cli('register-task',other.action_id,task);cli('evaluate',other.action_id);
  assert.throws(()=>cli('execute',other.action_id,{schema_version:'1.0',idempotency_key:`postgres-altered-execute-${suffix}`}));
  assert.equal(rows(),'2|tenant-other\n3|tenant-local');
  const drop=cli('normalize-postgres',undefined,{idempotency_key:`postgres-drop-${suffix}`,native_request:{sql:'DROP TABLE app.sessions'},delegation_chain:proposal.delegation_chain,task_refs:[taskRef],artifact_refs:[],context_refs:[]}).proposal;
  const forbidden=cli('propose',undefined,drop);
  try{const result=cli('evaluate',forbidden.action_id);assert.notEqual(result.state?.authorization,'ALLOW');}catch(error){assert.equal(error.response?.error,'request_denied');}
  assert.throws(()=>cli('execute',forbidden.action_id,{schema_version:'1.0',idempotency_key:`postgres-drop-execute-${suffix}`}));
  assert.equal(rows(),'2|tenant-other\n3|tenant-local');
  console.log('PASS: only exact approved row deleted; other tenant and other same-tenant row retained; altered request has no execution authority');
  console.log('PASS: DROP scope expansion refused and wrong database peer rejected');
  if(productClient){const projection=await productClient.tool('veraxiv_get_action',{action_id:actionId});assert.equal(projection.execution,'EXECUTED');assert.equal(projection.reconciliation,'VERIFIED');const receipt=await productClient.tool('veraxiv_get_receipt',{action_id:actionId});assert.equal(receipt.status,'AVAILABLE');console.log('PASS: real stdio MCP and TypeScript SDK against native authority, managed target and signed receipt');await productClient.close();}
 }
}
