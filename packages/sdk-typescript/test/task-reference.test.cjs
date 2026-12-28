const {test}=require('node:test');
const assert=require('node:assert/strict');
const {createHash}=require('node:crypto');
const {VeraxivClient}=require('../dist/sdk-typescript/src/index.js');
const {canonicalize}=require('../dist/contracts/runtime/typescript/canonical.js');
const hash=value=>`sha256:${createHash('sha256').update(canonicalize(Buffer.from(JSON.stringify(value)))).digest('hex')}`;
const input=()=>({task_id:'task-1',document:{purpose:'delete only the expired local session',version:1}});
const result=(body,action='action-1')=>{const digest=hash(body.document);return {evidence_id:`task-ref-${hash({action_id:action,task_id:body.task_id,digest}).slice(7)}`,content_digest:digest,trust_class:'agent_asserted'};};
const client=fetch=>new VeraxivClient({endpoint:'http://localhost:8080',credential:()=> 'original-proof',fetch,maxReadAttempts:4});
test('task attachment sends fixed route and exact original document with original proof',async()=>{
 let seen;const c=client(async(url,init)=>{seen={url:String(url),init};return new Response(JSON.stringify(result(JSON.parse(init.body))));});
 const value=await c.actions.registerTaskReference('action-1',input());
 assert.equal(seen.url,'http://localhost:8080/v1/actions/action-1/task-reference');
 assert.equal(new Headers(seen.init.headers).get('authorization'),'Bearer original-proof');
 assert.deepEqual(JSON.parse(seen.init.body),{schema_version:'1.0',...input()});assert.deepEqual(value,result(input()));
});
test('rejects selectors, non-object documents and UTF8 oversize before transport',async()=>{
 let calls=0;const c=client(async()=>{calls++;throw Error('unexpected');});
 for(const value of [{...input(),tenant_id:'other'},{task_id:'task-1',document:[]},{task_id:'task-1',document:{text:'界'.repeat(12000)}},{task_id:undefined,document:{}}])await assert.rejects(c.actions.registerTaskReference('action-1',value));
 assert.equal(calls,0);
});
test('captures original task and document before asynchronous digest computation',async()=>{
 const value=input();const original=input();let seen;
 const pending=client(async(_url,init)=>{seen=JSON.parse(init.body);return new Response(JSON.stringify(result(seen)));}).actions.registerTaskReference('action-1',value);
 value.task_id='substituted';value.document.purpose='substituted';await pending;
 assert.deepEqual(seen,{schema_version:'1.0',...original});
});
test('rejects rebound digest, action evidence identifier, trust upgrade and unexpected fields',async()=>{
 const correct=result(input());
 for(const changed of [{...correct,content_digest:hash({other:true})},result(input(),'action-2'),{...correct,trust_class:'verified'},{...correct,approval:'APPROVED'}])await assert.rejects(client(async()=>new Response(JSON.stringify(changed))).actions.registerTaskReference('action-1',input()),error=>error.code==='RESPONSE_SCHEMA_INVALID');
});
test('rejects duplicate native response fields',async()=>{
 const correct=result(input());const raw=JSON.stringify(correct).replace('"trust_class":','"content_digest":"forged","trust_class":');
 await assert.rejects(client(async()=>new Response(raw)).actions.registerTaskReference('action-1',input()),error=>error.code==='RESPONSE_SCHEMA_INVALID');
});
test('does not retry task attachment after uncertain transport or server failure',async()=>{
 for(const fail of [()=>{throw Error('connection lost');},()=>new Response('{}',{status:503})]){let calls=0;await assert.rejects(client(async()=>{calls++;return fail();}).actions.registerTaskReference('action-1',input()));assert.equal(calls,1);}
});
test('rejects excessive nesting and circular task documents without sending',async()=>{
 let deep={};for(let i=0;i<35;i++)deep={nested:deep};const cycle={};cycle.self=cycle;
 let calls=0;for(const document of [deep,cycle])await assert.rejects(client(async()=>{calls++;}).actions.registerTaskReference('action-1',{task_id:'task-1',document}));assert.equal(calls,0);
});
