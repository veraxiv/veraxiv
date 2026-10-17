// Read-only export from an explicitly owned controlled workflow. Never exports
// tokens, enrollment secrets, private signer configuration or provider keys.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdirSync,writeFileSync} from 'node:fs';
import {resolve} from 'node:path';
const project=process.argv[2];assert(/^vrx-managed-merge-[a-f0-9]{8}$/.test(project??''));
const directory=resolve('docs/generated/evidence/S30-managed-merge/original-controlled-workflow');mkdirSync(directory,{recursive:true});
const query=`SELECT json_build_object('schema_version','1.0','receipt',o.receipt_envelope,'inclusion',o.commitment->'inclusion','checkpoint',o.commitment->'checkpoint','action',a.intent,'decision',a.decision_envelope,'policy',convert_from(p.bundle_bytes,'UTF8')::jsonb,
 'approvals',(SELECT coalesce(json_agg(e->'envelope'),'[]'::json) FROM jsonb_array_elements(am.snapshot->'records') e WHERE e->>'eligible'='true' AND e->'envelope'->'payload'->>'disposition'='APPROVED'),
 'delegations',(SELECT json_agg(g.envelope::jsonb ORDER BY r.ordinality) FROM jsonb_array_elements(o.receipt_envelope->'payload'->'delegation_refs') WITH ORDINALITY r(value,ordinality) JOIN vrx_delegation.grants g ON g.tenant_id=o.tenant_id AND g.id=r.value->>'id' AND g.digest=r.value->>'digest'),
 'evidence',m.records)
 FROM vrx_execution.execution_receipt_outbox o JOIN vrx_execution.dispatch_admissions d USING(tenant_id,authorization_id)
 JOIN vrx_execution.actions a ON a.tenant_id=o.tenant_id AND a.action_id=o.action_id
 JOIN vrx_control.policy_records p ON p.tenant_id=a.tenant_id AND p.bundle_digest=a.policy_bundle_digest
 JOIN vrx_control.action_approval_manifests am ON am.tenant_id=a.tenant_id AND am.action_id=a.action_id AND am.decision_digest=a.decision_digest
 JOIN vrx_control.action_evidence_manifests m ON m.tenant_id=a.tenant_id AND m.action_id=a.action_id AND m.decision_digest=a.decision_digest
 WHERE o.status='COMMITTED' AND d.status='COMPLETED' LIMIT 1`;
let bundle;
for(let n=0;n<120;n++){
 const r=spawnSync('docker',['exec',project+'-database-1','gosu','postgres','psql','-X','-h','/run/veraxiv-postgres','-U','postgres','-d','veraxiv','-Atc',query],{encoding:'utf8',timeout:10000});assert.ifError(r.error);assert.equal(r.status,0,r.stderr);if(r.stdout.trim()){bundle=JSON.parse(r.stdout);break;}await new Promise(r=>setTimeout(r,2000));
}
assert(bundle,'owned committed receipt export deadline');
const image='veraxiv-control:s30-merge-normalization';
const roots=spawnSync('docker',['run','--rm','--pull','never','--network','none','--read-only','--cap-drop','ALL','--user',`${process.getuid()}:${process.getgid()}`,'--mount',`type=volume,src=${project}_control-configuration,dst=/public-config,readonly`,'--entrypoint','node',image,'-e',"process.stdout.write(require('node:fs').readFileSync('/public-config/receipt-trust.json','utf8'))"],{encoding:'utf8',timeout:15000});assert.ifError(roots.error);assert.equal(roots.status,0,roots.stderr);const trust=JSON.parse(roots.stdout);
const bundleName=`full-receipt-bundle-${project}.json`,trustName=`public-trust-${project}.json`;
writeFileSync(directory+'/'+bundleName,JSON.stringify(bundle,null,2)+'\n');writeFileSync(directory+'/'+trustName,JSON.stringify(trust,null,2)+'\n');
function verify(name){return spawnSync('docker',['run','--rm','--pull','never','--network','none','--read-only','--cap-drop','ALL','--mount','type=bind,src='+directory+',dst=/proof,readonly','--entrypoint','/usr/local/bin/veraxiv-receipt-verify',image,'/proof/'+trustName,'/proof/'+name],{encoding:'utf8',timeout:15000});}
const valid=verify(bundleName);assert.ifError(valid.error);writeFileSync(directory+`/offline-verification-${project}.log`,valid.stdout+valid.stderr);assert.equal(valid.status,0,valid.stderr+valid.stdout);
const altered=structuredClone(bundle);altered.receipt.payload.actual_capability='L5';const badName=`tampered-receipt-bundle-${project}.json`;writeFileSync(directory+'/'+badName,JSON.stringify(altered)+'\n');const bad=verify(badName);assert.ifError(bad.error);writeFileSync(directory+`/offline-tamper-refusal-${project}.log`,bad.stdout+bad.stderr);assert.notEqual(bad.status,0,'altered receipt must refuse');
console.log('PASS: original complete receipt bundle verifies offline with public roots and no database; changed signed capability refuses. Action '+bundle.action.action_id);
