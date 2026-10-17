import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {once} from 'node:events';
import {createHash} from 'node:crypto';
import {createRequire} from 'node:module';
import {Client} from '@modelcontextprotocol/client';
import {StdioClientTransport} from '@modelcontextprotocol/client/stdio';
const require=createRequire(import.meta.url);
const {canonicalize}=require('../../../packages/sdk-typescript/dist/contracts/runtime/typescript/canonical.js');
const hash=value=>`sha256:${createHash('sha256').update(canonicalize(Buffer.from(JSON.stringify(value)))).digest('hex')}`;
const args={action_id:'action-1',task_id:'task-1',document:{purpose:'local exact database task',version:1}};
// Real HTTP/stdio transport with a contract fixture. This is not native
// collector admission, actual host qualification or a managed target proof.
async function fixture(run,mode='valid'){
 const requests=[];const api=createServer(async(req,res)=>{let body='';for await(const bytes of req)body+=bytes;requests.push({path:req.url,body:JSON.parse(body),authorization:req.headers.authorization});const value=JSON.parse(body);const digest=hash(value.document);res.setHeader('content-type','application/json');if(mode==='unavailable'){res.statusCode=503;res.end('{}');return;}res.end(JSON.stringify({evidence_id:`task-ref-${hash({action_id:'action-1',task_id:value.task_id,digest}).slice(7)}`,content_digest:digest,trust_class:mode==='upgraded'?'verified':'agent_asserted'}));});
 api.listen(0,'127.0.0.1');await once(api,'listening');
 const client=new Client({name:'task-contract',version:'1'});const transport=new StdioClientTransport({command:process.execPath,args:['dist/server.js'],cwd:new URL('../',import.meta.url).pathname,env:{VERAXIV_ENDPOINT:`http://127.0.0.1:${api.address().port}`,VERAXIV_TOKEN:'fixture-original-proof',VERAXIV_MCP_PROFILE:'postgres'},stderr:'pipe'});
 try{await client.connect(transport);await run(client,requests);}finally{await client.close();api.closeAllConnections();await new Promise(resolve=>api.close(resolve));}
}
test('stdio task tool sends only original action-bound metadata to fixed API',()=>fixture(async(client,requests)=>{const response=await client.callTool({name:'veraxiv_attach_task_reference',arguments:args});assert.equal(response.isError,undefined);const output=JSON.parse(response.content[0].text);assert.equal(output.trust_class,'agent_asserted');assert.equal('document' in output,false);assert.equal(requests.length,1);assert.equal(requests[0].path,'/v1/actions/action-1/task-reference');assert.equal(requests[0].authorization,'Bearer fixture-original-proof');assert.deepEqual(requests[0].body,{schema_version:'1.0',task_id:args.task_id,document:args.document});}));
test('stdio refuses injected tenant, trust, approval and target before HTTP',()=>fixture(async(client,requests)=>{for(const key of ['tenant_id','trust_class','approval','endpoint','connection']){const response=await client.callTool({name:'veraxiv_attach_task_reference',arguments:{...args,[key]:'forged'}});assert.equal(response.isError,true);}assert.equal(requests.length,0);}));
test('stdio enforces task document byte limit before HTTP',()=>fixture(async(client,requests)=>{const response=await client.callTool({name:'veraxiv_attach_task_reference',arguments:{...args,document:{text:'界'.repeat(12000)}}});assert.equal(response.isError,true);assert.equal(requests.length,0);}));
test('stdio rejects upgraded evidence trust without claiming success',()=>fixture(async(client,requests)=>{const response=await client.callTool({name:'veraxiv_attach_task_reference',arguments:args});assert.equal(response.isError,true);assert.equal(requests.length,1);assert.equal(response.content[0].text.includes('fixture-original-proof'),false);},'upgraded'));
test('stdio unavailable task endpoint is not retried or converted to authorization',()=>fixture(async(client,requests)=>{const response=await client.callTool({name:'veraxiv_attach_task_reference',arguments:args});assert.equal(response.isError,true);assert.equal(requests.length,1);},'unavailable'));
test('stdio rejects task response rebound to another action',()=>fixture(async(client,requests)=>{const response=await client.callTool({name:'veraxiv_attach_task_reference',arguments:{...args,action_id:'action-2'}});assert.equal(response.isError,true);assert.equal(requests[0].path,'/v1/actions/action-2/task-reference');}));
