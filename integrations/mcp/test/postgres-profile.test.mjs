import test from 'node:test';
import assert from 'node:assert/strict';
import {Client} from '@modelcontextprotocol/client';
import {StdioClientTransport} from '@modelcontextprotocol/client/stdio';
import {loadConfig} from '../dist/server.js';
const env={VERAXIV_ENDPOINT:'http://localhost:8080',VERAXIV_TOKEN:'contract-fixture',VERAXIV_MCP_PROFILE:'postgres'};
test('postgres profile is the only supported local profile',()=>{const c=loadConfig(env);assert.equal(c.profile,'postgres');assert.equal(c.target,undefined);});
test('unknown profile is refused',()=>assert.throws(()=>loadConfig({...env,VERAXIV_MCP_PROFILE:'arbitrary'}),/Unsupported MCP profile/));
test('external target settings are refused by the local profile',()=>assert.throws(()=>loadConfig({...env,VERAXIV_CLOUD_RUN_TARGET:'{}'}),/not included/));
test('hosted runtime mode is not enabled in the local package',()=>assert.throws(()=>loadConfig({...env,VERAXIV_RUNTIME_MODE:'HOSTED_MANAGED'}),/local self-hosted/));
test('real stdio postgres tool list has no release tool or approval tool',async()=>{const c=new Client({name:'profile-contract',version:'1'});const transport=new StdioClientTransport({command:process.execPath,args:['dist/server.js'],cwd:new URL('../',import.meta.url).pathname,env,stderr:'pipe'});try{await c.connect(transport);const {tools}=await c.listTools();assert.deepEqual(tools.map(t=>t.name).sort(),['veraxiv_attach_task_reference','veraxiv_evaluate_database','veraxiv_execute_database','veraxiv_get_action','veraxiv_get_receipt','veraxiv_propose_database']);for(const t of tools)assert.equal(t.inputSchema.additionalProperties,false);
 const registry=await c.readResource({uri:'veraxiv://tool-contracts/1.0'});const contracts=JSON.parse(registry.contents[0].text);assert.equal(contracts.upstream_passthrough,false);assert.deepEqual(contracts.contracts.map(t=>t.name).sort(),tools.map(t=>t.name).sort());assert.equal(tools.find(t=>t.name==='veraxiv_get_action').annotations.readOnlyHint,true);assert.equal(tools.find(t=>t.name==='veraxiv_execute_database').annotations.destructiveHint,true);
 const d=`sha256:${'a'.repeat(64)}`;const args={sql:'DELETE FROM app.sessions WHERE id=1',delegation_chain:[{id:'grant-1',digest:d}],task_refs:[],artifact_refs:[],context_refs:[],idempotency_key:'proposal-1'};
 for(const selector of ['tenant_id','connection','approval','principal_id','endpoint']){const result=await c.callTool({name:'veraxiv_propose_database',arguments:{...args,[selector]:'forged'}});assert.equal(result.isError,true);}
 }finally{await c.close();}});
