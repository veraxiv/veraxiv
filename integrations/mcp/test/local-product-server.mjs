// Task-only stdio child. Every SDK request obtains an original sandbox assertion.
// This does not manufacture human credentials, replace the API, or own target keys.
import {execFileSync} from 'node:child_process';
import {StdioServerTransport} from '@modelcontextprotocol/server/stdio';
import {VeraxivClient} from '@veraxiv/sdk';
import {createVeraxivMcpServer} from '../dist/server.js';
const project=process.env.VERAXIV_LOCAL_TEST_PROJECT;
if(!/^veraxiv-postgres-task-[0-9]+$/.test(project??''))throw new Error('Owned task project required');
const endpoint=process.env.VERAXIV_ENDPOINT;
if(!/^http:\/\/localhost:[0-9]+$/.test(endpoint??''))throw new Error('Local endpoint required');
const envFile=process.env.VERAXIV_LOCAL_TEST_ENV_FILE;
if(!/^\/(?:private\/)?tmp\/veraxiv-postgres-task-[A-Za-z0-9_-]+\/task\.env$/.test(envFile??''))throw new Error('Owned task environment required');
const compose=['compose','-p',project,'--env-file',envFile,'-f','deploy/local/compose.yaml','-f','deploy/local/postgres-target.compose.yaml'];
const client=new VeraxivClient({endpoint,timeoutMs:45000,maxReadAttempts:1,credential:()=>execFileSync('docker',[...compose,'run','--no-deps','--rm','-T','local-agent-cli','assertion'],{encoding:'utf8',timeout:30000,stdio:['ignore','pipe','pipe']}).trim()});
const server=createVeraxivMcpServer({endpoint,token:'',profile:'postgres'},client);
await server.connect(new StdioServerTransport());
