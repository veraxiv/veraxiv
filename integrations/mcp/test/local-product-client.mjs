import {Client} from '@modelcontextprotocol/client';
import {StdioClientTransport} from '@modelcontextprotocol/client/stdio';
import {VeraxivClient} from '@veraxiv/sdk';
import {execFileSync} from 'node:child_process';
import assert from 'node:assert/strict';
export async function localProductClient({origin,compose,root}) {
 const sdk=new VeraxivClient({endpoint:origin,timeoutMs:45000,maxReadAttempts:1,credential:()=>execFileSync('docker',[...compose,'run','--no-deps','--rm','-T','local-agent-cli','assertion'],{cwd:root,encoding:'utf8',timeout:30000,stdio:['ignore','pipe','pipe']}).trim()});
 const client=new Client({name:'veraxiv-local-product-journey',version:'0.1.0'});
 const transport=new StdioClientTransport({command:process.execPath,args:process.env.VERAXIV_LOCAL_TEST_LAUNCHER_STATE?['tools/distribution/veraxiv.mjs','mcp','--state',process.env.VERAXIV_LOCAL_TEST_LAUNCHER_STATE]:['integrations/mcp/test/local-product-server.mjs'],cwd:root.pathname,env:{PATH:process.env.PATH??'',VERAXIV_ENDPOINT:origin,VERAXIV_LOCAL_TEST_PROJECT:process.env.VERAXIV_LOCAL_TEST_PROJECT,VERAXIV_LOCAL_TEST_ENV_FILE:process.env.VERAXIV_LOCAL_TEST_ENV_FILE},stderr:'pipe'});
 const cleanup=()=>{if(transport.pid)try{process.kill(transport.pid,'SIGTERM');}catch{}};
 process.on('exit',cleanup);
 try{await client.connect(transport);const {tools}=await client.listTools();assert.deepEqual(tools.map(t=>t.name).sort(),['veraxiv_attach_task_reference','veraxiv_evaluate_database','veraxiv_execute_database','veraxiv_get_action','veraxiv_get_receipt','veraxiv_propose_database']);for(const tool of tools)assert.equal(tool.inputSchema.additionalProperties,false);}
 catch(error){await client.close();process.removeListener('exit',cleanup);throw error;}
 async function tool(name,args){const result=await client.callTool({name,arguments:args},{},{timeout:90000});if(result.isError)throw new Error('MCP_REQUEST_REFUSED');return JSON.parse(result.content.find(c=>c.type==='text').text);}
 return {sdk,tool,close:async()=>{await client.close();process.removeListener('exit',cleanup);}};
}
