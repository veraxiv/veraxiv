import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {OperationalConsoleService} from '../dist/operations.js';
const actor={tenantId:'tenant-a',principalId:'reviewer-a',roles:new Set(['console_reader'])};
const service=()=>new OperationalConsoleService({});
test('reader role is required before SQL checking',async()=>{await assert.rejects(service().reviewPostgres({...actor,roles:new Set()},'action-a',{sql:'DELETE FROM app.sessions WHERE id=1'}),/FORBIDDEN/);});
test('identity selectors and unknown fields are refused',async()=>{await assert.rejects(service().reviewPostgres(actor,'action-a',{sql:'x',tenant_id:'tenant-other'}),/INVALID_POSTGRES_REVIEW/);});
test('SQL bytes are bounded, including multibyte text',async()=>{for(const sql of ['', '界'.repeat(6000)])await assert.rejects(service().reviewPostgres(actor,'action-a',{sql}),/INVALID_POSTGRES_REVIEW/);});
test('missing or invalid action cannot become readable SQL',async()=>{await assert.rejects(service().reviewPostgres(actor,'../action',{sql:'x'}),/INVALID_ACTION_ID/);});
test('review packet verification failure prevents native projection',async()=>{const s=service();s.reviewContext=async()=>{throw new Error('REVIEW_CONTEXT_UNAVAILABLE');};await assert.rejects(s.reviewPostgres(actor,'action-a',{sql:'x'}),/REVIEW_CONTEXT_UNAVAILABLE/);});
test('missing configured native checker fails closed',async()=>{const previous=process.env.VERAXIV_POSTGRES_REVIEW_BIN;delete process.env.VERAXIV_POSTGRES_REVIEW_BIN;try{const s=service();s.reviewContext=async()=>({intent:{}});await assert.rejects(s.reviewPostgres(actor,'action-a',{sql:'x'}),/POSTGRES_REVIEW_UNAVAILABLE/);}finally{if(previous!==undefined)process.env.VERAXIV_POSTGRES_REVIEW_BIN=previous;}});
test('native projection is bound to the reviewed action and has no authority',async()=>{const directory=mkdtempSync(join(tmpdir(),'veraxiv-sql-unit-'));const previous=process.env.VERAXIV_POSTGRES_REVIEW_BIN;try{const path=join(directory,'checker');process.env.VERAXIV_POSTGRES_REVIEW_BIN=path;const s=service();s.reviewContext=async()=>({intent:{},actionDigest:'action-hash',decisionDigest:'decision-hash'});
 for(const action of ['action-other','action-a']){writeFileSync(path,`#!/usr/bin/env node\nprocess.stdin.resume();process.stdin.on('end',()=>console.log(JSON.stringify({verification:'EXACT_SQL_AND_NORMALIZATION_VERIFIED',authorization:'NONE',action_id:${JSON.stringify(action)}})));`,{mode:0o700});if(action==='action-other')await assert.rejects(s.reviewPostgres(actor,'action-a',{sql:'x'}),/POSTGRES_REVIEW_UNAVAILABLE/);else{const result=await s.reviewPostgres(actor,'action-a',{sql:'x'});assert.equal(result.tenantId,actor.tenantId);assert.equal(result.actionDigest,'action-hash');assert.equal(result.authorization,'NONE');}}
 }finally{rmSync(directory,{recursive:true,force:true});if(previous===undefined)delete process.env.VERAXIV_POSTGRES_REVIEW_BIN;else process.env.VERAXIV_POSTGRES_REVIEW_BIN=previous;}});
