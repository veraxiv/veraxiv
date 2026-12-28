const {test}=require('node:test');
const assert=require('node:assert/strict');
const {VeraxivClient}=require('../dist/sdk-typescript/src/index.js');
const digest=`sha256:${'a'.repeat(64)}`;
const requestDigest=`sha256:${require('node:crypto').createHash('sha256').update('DELETE FROM app.sessions WHERE id=1').digest('hex')}`;
const input=()=>({idempotency_key:'normalize-1',native_request:{sql:'DELETE FROM app.sessions WHERE id=1'},delegation_chain:[{id:'grant-1',digest}],task_refs:[],artifact_refs:[],context_refs:[]});
const proposal={schema_version:'1.0',action_type:'database.write',normalizer_id:'postgres-destructive-sql',normalizer_version:'1.0',resource:{provider:'postgres',type:'database_table',id:'app.sessions',database:'prod',schema:'app',table:'sessions',environment:'production'},parameters:{operation:'delete_rows',request_digest:requestDigest,predicate_digest:digest,target_state_digest:digest},delegation_chain:[{id:'grant-1',digest}],task_refs:[],artifact_refs:[],context_refs:[],idempotency_key:'normalize-1'};
const client=(fetch)=>new VeraxivClient({endpoint:'http://localhost:8080',credential:()=> 'original-proof',fetch,maxReadAttempts:1});
test('SQL normalization captures input before asynchronous credentials mutate caller fields',async()=>{
 const value=input(),expected=structuredClone(value);
 const c=new VeraxivClient({endpoint:'http://localhost:8080',credential:async()=>{value.native_request.sql='DELETE FROM app.sessions WHERE id=2';value.delegation_chain[0].id='changed-grant';value.native_request.password='must-not-send';return 'fixture-proof'},fetch:async(url,init)=>{assert.deepEqual(JSON.parse(init.body),expected);return new Response(JSON.stringify({schema_version:'1.0',proposal}));}});
 assert.equal((await c.actions.normalizePostgres(value)).parameters.request_digest,requestDigest);
});
test('caller mutation cannot make a substituted SQL response appear to match the original request',async()=>{
 const value=input();const changedSQL='DELETE FROM app.sessions WHERE id=2';
 const c=client(async(url,init)=>{assert.equal(JSON.parse(init.body).native_request.sql,'DELETE FROM app.sessions WHERE id=1');value.native_request.sql=changedSQL;
 return new Response(JSON.stringify({schema_version:'1.0',proposal:{...proposal,parameters:{...proposal.parameters,request_digest:'sha256:'+require('node:crypto').createHash('sha256').update(changedSQL).digest('hex')}}}));});
 await assert.rejects(c.actions.normalizePostgres(value),e=>e.code==='NORMALIZATION_BINDING_MISMATCH');
});
test('reference mutation during the response cannot launder a substituted task binding',async()=>{
 const value=input();const c=client(async()=>{value.task_refs=[{id:'injected-task',digest}];return new Response(JSON.stringify({schema_version:'1.0',proposal:{...proposal,task_refs:value.task_refs}}));});
 await assert.rejects(c.actions.normalizePostgres(value),e=>e.code==='NORMALIZATION_BINDING_MISMATCH');
});
test('serialization hooks cannot add credentials or trust fields to the captured request',async()=>{
 for(const mutate of [value=>Object.defineProperty(value.native_request,'toJSON',{value:()=>({sql:value.native_request.sql,password:'must-not-send'})}),value=>Object.defineProperty(value.delegation_chain[0],'toJSON',{value:()=>({id:'grant-1',digest,trust_class:'first_party_observed'})})]){
  const value=input();mutate(value);let calls=0;await assert.rejects(client(async()=>{calls++;}).actions.normalizePostgres(value),e=>e.code==='REQUEST_SCHEMA_INVALID');assert.equal(calls,0);
 }
});
test('coercible reference digest values are refused before credentials or transport',async()=>{
 for(const malformed of [[digest],{toString:()=>digest}]){
  const value=input();value.delegation_chain[0].digest=malformed;let credentials=0,calls=0;
  const c=new VeraxivClient({endpoint:'http://localhost:8080',credential:()=>{credentials++;return 'fixture-proof'},fetch:async()=>{calls++;}});
  await assert.rejects(c.actions.normalizePostgres(value),e=>e.code==='REQUEST_SCHEMA_INVALID');assert.equal(credentials,0);assert.equal(calls,0);
 }
});
test('captured SQL and references survive asynchronous credential mutation over actual loopback HTTP',async()=>{
 const http=require('node:http');const value=input(),expected=structuredClone(value);let seen;
 const server=http.createServer(async(request,response)=>{const chunks=[];for await(const chunk of request)chunks.push(chunk);seen={method:request.method,path:request.url,body:JSON.parse(Buffer.concat(chunks).toString('utf8'))};response.setHeader('content-type','application/json');response.end(JSON.stringify({schema_version:'1.0',proposal}));});
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 try{
  const c=new VeraxivClient({endpoint:'http://127.0.0.1:'+server.address().port,credential:async()=>{value.native_request.sql='DELETE FROM app.sessions WHERE id=99';value.delegation_chain.length=0;await new Promise(resolve=>setImmediate(resolve));return 'synthetic-protocol-proof'},maxReadAttempts:1});
  const result=await c.actions.normalizePostgres(value);assert.equal(result.parameters.request_digest,requestDigest);assert.deepEqual(seen,{method:'POST',path:'/v1/actions/normalize/postgres-destructive-sql',body:expected});
 }finally{await new Promise(resolve=>server.close(resolve));}
});
test('normalization sends the exact SQL to the fixed route and decodes a proposal',async()=>{let seen;const c=client(async(url,init)=>{seen={url:String(url),init};return new Response(JSON.stringify({schema_version:'1.0',proposal}));});assert.deepEqual(JSON.parse(JSON.stringify(await c.actions.normalizePostgres(input()))),proposal);assert.equal(seen.url,'http://localhost:8080/v1/actions/normalize/postgres-destructive-sql');assert.deepEqual(JSON.parse(seen.init.body),input());});
test('caller identity selectors are refused before transport',async()=>{let called=false;await assert.rejects(client(async()=>{called=true;}).actions.normalizePostgres({...input(),tenant_id:'tenant-other'}));assert.equal(called,false);});
test('credential selectors in native requests are refused',async()=>{await assert.rejects(client(()=>{throw new Error('called');}).actions.normalizePostgres({...input(),native_request:{sql:'x',password:'x'}}));});
test('SQL UTF8 byte limit is enforced',async()=>{await assert.rejects(client(()=>{}).actions.normalizePostgres({...input(),native_request:{sql:'界'.repeat(6000)}}));});
test('duplicate response fields fail closed',async()=>{await assert.rejects(client(async()=>new Response(`{"schema_version":"1.0","proposal":${JSON.stringify(proposal)},"proposal":${JSON.stringify(proposal)}}`)).actions.normalizePostgres(input()),e=>e.code==='RESPONSE_SCHEMA_INVALID');});
test('malformed proposal response fails closed',async()=>{await assert.rejects(client(async()=>new Response(JSON.stringify({schema_version:'1.0',proposal:{...proposal,tenant_id:'other'}}))).actions.normalizePostgres(input()),e=>e.code==='RESPONSE_SCHEMA_INVALID');});
test('normalization is never automatically retried after failure',async()=>{let calls=0;await assert.rejects(client(async()=>{calls++;throw new Error('lost');}).actions.normalizePostgres(input()));assert.equal(calls,1);});
test('changed normalization request hash and references fail closed',async()=>{for(const changed of [{...proposal,parameters:{...proposal.parameters,request_digest:digest}},{...proposal,task_refs:[{id:'injected',digest}]}])await assert.rejects(client(async()=>new Response(JSON.stringify({schema_version:'1.0',proposal:changed}))).actions.normalizePostgres(input()),e=>e.code==='NORMALIZATION_BINDING_MISMATCH');});
