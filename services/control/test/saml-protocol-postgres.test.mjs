import {OidcBrowserAuthenticator} from '../dist/oidc-browser-auth.js';
import {PostgresBrowserSessionStore} from '../dist/browser-session-store.js';
import {samlProviderDigest} from '../dist/saml-session-binding.js';
import {SamlConsoleAuthenticator} from '../dist/saml-console-auth.js';
import {createServer} from 'node:http';
import {inflateRawSync} from 'node:zlib';
import {SignedXml} from 'xml-crypto';
import {DOMParser} from '@xmldom/xmldom';
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,readFileSync,rmSync,chmodSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {spawnSync} from 'node:child_process';
import {randomBytes,verify,X509Certificate,createHash} from 'node:crypto';
import {Pool} from 'pg';
import {PostgresSamlProtocolStore} from '../dist/saml-protocol-store.js';
let folder,admin,runtime,a,b,idpKey,idpCert,browserA,browserB,spKey,spCert;
const pg='/opt/homebrew/bin';
function command(name,args){const r=spawnSync(join(pg,name),args,{encoding:'utf8',timeout:30000});assert.equal(r.status,0,'owned PostgreSQL command must succeed');return r.stdout;}
async function cleanup(){await runtime?.end();await admin?.end();if(folder){spawnSync(join(pg,'pg_ctl'),['-D',join(folder,'db'),'-m','immediate','-w','stop'],{stdio:'ignore',timeout:10000});rmSync(folder,{recursive:true,force:true});}}
test.before(async()=>{folder=mkdtempSync(join(tmpdir(),'veraxiv-saml-state-'));mkdirSync(join(folder,'socket'),{mode:0o700});try{command('initdb',['-D',join(folder,'db'),'--auth-local=trust','--auth-host=reject','--no-locale','-U','saml_task_migrator']);command('pg_ctl',['-D',join(folder,'db'),'-l',join(folder,'postgres.log'),'-o','-F -h "" -k '+join(folder,'socket')+' -p 5432','-w','start']);const settings={host:join(folder,'socket'),port:5432,database:'postgres'};admin=new Pool({...settings,user:'saml_task_migrator'});for(const file of ['026_durable_browser_sessions.sql','084_private_saml_protocol_state.sql','085_private_saml_logout_state.sql','086_private_saml_session_index.sql','087_private_saml_logout_evidence.sql','089_private_saml_logout_replay.sql'])await admin.query(readFileSync(resolve('services/control/migrations',file),'utf8'));runtime=new Pool({...settings,user:'vrx_control_session_runtime',max:8});const certificate=spawnSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-keyout',join(folder,'idp.key'),'-out',join(folder,'idp.crt'),'-subj','/CN=veraxiv-owned-idp-proof','-days','1'],{encoding:'utf8',timeout:30000});assert.equal(certificate.status,0);chmodSync(join(folder,'idp.key'),0o600);idpKey=readFileSync(join(folder,'idp.key'),'utf8');idpCert=readFileSync(join(folder,'idp.crt'),'utf8');const sp=spawnSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-keyout',join(folder,'sp.key'),'-out',join(folder,'sp.crt'),'-subj','/CN=veraxiv-owned-sp-proof','-days','1'],{encoding:'utf8',timeout:30000});assert.equal(sp.status,0);chmodSync(join(folder,'sp.key'),0o600);spKey=readFileSync(join(folder,'sp.key'),'utf8');spCert=readFileSync(join(folder,'sp.crt'),'utf8');const key=randomBytes(32);a=new PostgresSamlProtocolStore(runtime,'fixed-alpha-issuer-root-profile',key);b=new PostgresSamlProtocolStore(runtime,'fixed-alpha-issuer-root-profile',key);browserA=new PostgresBrowserSessionStore(runtime,'fixed-browser-profile',key);browserB=new PostgresBrowserSessionStore(runtime,'fixed-browser-profile',key);key.fill(0);await a.ready();await b.ready();}catch(e){await cleanup();throw e;}});
test.after(cleanup);
for(const signal of ['SIGINT','SIGTERM'])process.once(signal,()=>{void cleanup().finally(()=>process.exit(signal==='SIGINT'?130:143));});
test('SAML actual PostgreSQL relay crosses replicas and wrong cookie cannot consume it',async()=>{const binding='a'.repeat(64);await a.putRelay('relay-one',{bindingHash:binding,requestId:'_storage_contract_request',expiresAt:Date.now()+60000});assert.equal(await b.consumeRelay('relay-one','b'.repeat(64)),undefined);assert.equal((await b.consumeRelay('relay-one',binding)).bindingHash,binding);assert.equal(await a.consumeRelay('relay-one',binding),undefined);});
test('SAML actual PostgreSQL concurrent relay consumption admits one winner',async()=>{const binding='c'.repeat(64);await a.putRelay('relay-race',{bindingHash:binding,requestId:'_storage_contract_request',expiresAt:Date.now()+60000});const values=await Promise.all(Array.from({length:8},()=>b.consumeRelay('relay-race',binding)));assert.equal(values.filter(Boolean).length,1);});
test('SAML actual PostgreSQL protocol request cache crosses replicas and removes once',async()=>{const value=new Date().toISOString();await a.requestCache.saveAsync('_request_one',value);assert.equal(await b.requestCache.getAsync('_request_one'),value);const values=await Promise.all([a.requestCache.removeAsync('_request_one'),b.requestCache.removeAsync('_request_one')]);assert.equal(values.filter(v=>v===value).length,1);assert.equal(await b.requestCache.getAsync('_request_one'),null);assert.equal(await b.requestCache.removeAsync(null),null);});
test('SAML actual PostgreSQL ciphertext and scope separation reject cross-root or altered proof',async()=>{await a.putRelay('relay-private',{bindingHash:'d'.repeat(64),requestId:'_storage_contract_request',expiresAt:Date.now()+60000});const rows=await admin.query('SELECT ciphertext FROM vrx_sessions.saml_state');assert(rows.rows.every(r=>!r.ciphertext.toString().includes('d'.repeat(64))));const foreign=new PostgresSamlProtocolStore(runtime,'fixed-beta-issuer-root-profile',randomBytes(32));assert.equal(await foreign.consumeRelay('relay-private','d'.repeat(64)),undefined);await admin.query("UPDATE vrx_sessions.saml_state SET ciphertext=set_byte(ciphertext,28,get_byte(ciphertext,28)#1) WHERE purpose='relay'");await assert.rejects(a.consumeRelay('relay-private','d'.repeat(64)),/SAML_PROTOCOL_STATE_UNAVAILABLE/);});
test('SAML actual PostgreSQL limits expiry inputs ordinary mutation and privileged login cannot create fallback',async()=>{await assert.rejects(a.putRelay('relay-expired',{bindingHash:'e'.repeat(64),requestId:'_storage_contract_request',expiresAt:Date.now()-1}));await assert.rejects(a.putRelay('relay-long',{bindingHash:'e'.repeat(64),requestId:'_storage_contract_request',expiresAt:Date.now()+360000}));await assert.rejects(a.requestCache.saveAsync('bad/key','value'));await assert.rejects(runtime.query('UPDATE vrx_sessions.saml_state SET ciphertext=ciphertext'),/permission denied/);await assert.rejects(new PostgresSamlProtocolStore(admin,'scope',randomBytes(32)).ready(),/SAML_PROTOCOL_STATE_UNAVAILABLE/);});

const protocolConfig=()=>({idpIssuer:'https://idp.example.test/entity',entryPoint:'https://idp.example.test/sso',idpCertificate:idpCert,spIssuer:'https://console.example.test/entity',callbackUrl:'https://login.example.test/auth/saml/acs',publicOrigin:'https://login.example.test',webOrigin:'https://console.example.test'});
function signedResponse(requestId){
 const now=new Date().toISOString(),before=new Date(Date.now()-60000).toISOString(),after=new Date(Date.now()+240000).toISOString(),assertionId='_assertion_'+randomBytes(16).toString('hex'),responseId='_response_'+randomBytes(16).toString('hex'),config=protocolConfig();
 let assertion=`<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${assertionId}" Version="2.0" IssueInstant="${now}"><saml:Issuer>${config.idpIssuer}</saml:Issuer><saml:Subject><saml:NameID>owned-saml-subject</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData InResponseTo="${requestId}" Recipient="${config.callbackUrl}" NotOnOrAfter="${after}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="${before}" NotOnOrAfter="${after}"><saml:AudienceRestriction><saml:Audience>${config.spIssuer}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="${now}" SessionIndex="owned-local-session"><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement></saml:Assertion>`;
 function sign(xml,id){const signer=new SignedXml({privateKey:idpKey,publicCert:idpCert,signatureAlgorithm:'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',canonicalizationAlgorithm:'http://www.w3.org/2001/10/xml-exc-c14n#'});signer.addReference({xpath:`//*[@ID='${id}']`,transforms:['http://www.w3.org/2000/09/xmldsig#enveloped-signature','http://www.w3.org/2001/10/xml-exc-c14n#'],digestAlgorithm:'http://www.w3.org/2001/04/xmlenc#sha256'});signer.computeSignature(xml,{location:{reference:`//*[@ID='${id}']/*[local-name(.)='Issuer']`,action:'after'}});return signer.getSignedXml();}
 assertion=sign(assertion,assertionId);const response=`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${responseId}" Version="2.0" IssueInstant="${now}" Destination="${config.callbackUrl}" InResponseTo="${requestId}"><saml:Issuer>${config.idpIssuer}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>${assertion}</samlp:Response>`;return Buffer.from(sign(response,responseId)).toString('base64');
}
async function withProtocol(run,{config=protocolConfig(),firstStore=a,secondStore=b,fenced}={}){const sessions=[],sessionHandler={establishFederatedSession:async(res,issuer,subject)=>{sessions.push({issuer,subject});res.writeHead(303,{location:'https://console.example.test/console'});res.end();}},first=new SamlConsoleAuthenticator(config,sessionHandler,undefined,firstStore,fenced),second=new SamlConsoleAuthenticator(config,sessionHandler,undefined,secondStore,fenced),foreignStore=new PostgresSamlProtocolStore(runtime,'unrelated-idp-root-profile',randomBytes(32)),foreign=new SamlConsoleAuthenticator(protocolConfig(),sessionHandler,undefined,foreignStore),server=createServer(async(req,res)=>{req.headers.host='login.example.test';const handler=req.headers['x-owned-replica']==='first'?first:req.headers['x-owned-replica']==='foreign'?foreign:second;if(!await handler.handlePublic(req,res)){res.writeHead(404);res.end();}});await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));const origin='http://127.0.0.1:'+server.address().port;try{await run({sessions,start:async()=>{const r=await fetch(origin+'/auth/saml/start',{redirect:'manual',headers:{'x-owned-replica':'first'}});assert.equal(r.status,302);const url=new URL(r.headers.get('location')),xml=inflateRawSync(Buffer.from(url.searchParams.get('SAMLRequest'),'base64')).toString(),doc=new DOMParser().parseFromString(xml,'text/xml');return {requestId:doc.documentElement.getAttribute('ID'),relay:url.searchParams.get('RelayState'),cookie:r.headers.get('set-cookie').split(';')[0]};},post:(s,replica='second',cookie=s.cookie,tamper=false)=>fetch(origin+'/auth/saml/acs',{method:'POST',redirect:'manual',headers:{'x-owned-replica':replica,cookie,'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({SAMLResponse:tamper?Buffer.from(Buffer.from(signedResponse(s.requestId),"base64").toString().replaceAll("owned-saml-subject","forged-saml-subject")).toString("base64"):signedResponse(s.requestId),RelayState:s.relay})})});}finally{await new Promise(resolve=>server.close(resolve));}}
test('SAML actual signed response and PostgreSQL protocol cache complete callback on another replica',()=>withProtocol(async({sessions,start,post})=>{const s=await start();assert.equal((await post(s)).status,303);assert.deepEqual(sessions,[{issuer:'https://idp.example.test/entity',subject:'owned-saml-subject'}]);assert.equal(await a.requestCache.getAsync(s.requestId),null);}));
test('SAML actual signed concurrent callbacks establish one federated identity session',()=>withProtocol(async({sessions,start,post})=>{const s=await start(),responses=await Promise.all([post(s),post(s)]);assert.deepEqual(responses.map(r=>r.status).sort(),[303,401]);assert.equal(sessions.length,1);}));
test('SAML actual signed wrong cookie does not consume durable login before correct cross-replica callback',()=>withProtocol(async({sessions,start,post})=>{const s=await start();assert.equal((await post(s,'second','vrx_saml_tx=wrong-binding')).status,401);assert.equal(sessions.length,0);assert.equal((await post(s)).status,303);}));
test('SAML actual signed foreign store scope cannot consume configured IdP transaction',()=>withProtocol(async({sessions,start,post})=>{const s=await start();assert.equal((await post(s,'foreign')).status,401);assert.equal(sessions.length,0);assert.equal((await post(s)).status,303);}));
test('SAML actual PostgreSQL outage fails callback without in-memory fallback or session',()=>withProtocol(async({sessions,start,post})=>{const s=await start();await admin.query('REVOKE SELECT ON vrx_sessions.saml_state FROM vrx_control_session_runtime');try{assert.equal((await post(s)).status,401);assert.equal(sessions.length,0);}finally{await admin.query('GRANT SELECT ON vrx_sessions.saml_state TO vrx_control_session_runtime');}assert.equal((await post(s)).status,303);}));

test('SAML actual signed response from another pending login cannot substitute exact durable request',()=>withProtocol(async({sessions,start,post})=>{const first=await start(),second=await start();assert.equal((await post({...second,requestId:first.requestId})).status,401);assert.equal(sessions.length,0);assert.equal((await post(first)).status,303);assert.equal(sessions.length,1);}));

test('SAML actual modified signed identity payload cannot establish a federated session',()=>withProtocol(async({sessions,start,post})=>{const s=await start();assert.equal((await post(s,'second',s.cookie,true)).status,401);assert.equal(sessions.length,0);}));

const privateSession=()=>({issuer:protocolConfig().idpIssuer,subject:'private-subject-sentinel',expiresAt:Date.now()+60000,samlBinding:{providerDigest:samlProviderDigest(protocolConfig()),nameIdFormat:'urn:opaque',sessionIndex:'private-index-sentinel'}});
test('SAML actual encrypted browser session preserves exact provider correlation across replicas',async()=>{const value=privateSession(),key='1'.repeat(64);await browserA.putSession(key,value);assert.deepEqual(await browserB.getSession(key),value);});
test('SAML actual browser state contains no clear subject or session index and is purpose scoped',async()=>{const rows=await admin.query("SELECT ciphertext FROM vrx_sessions.browser_state WHERE kind='session'");assert(rows.rows.every(row=>!row.ciphertext.includes(Buffer.from('private-subject-sentinel'))&&!row.ciphertext.includes(Buffer.from('private-index-sentinel'))));const other=new PostgresBrowserSessionStore(runtime,'other-browser-profile',randomBytes(32));assert.equal(await other.getSession('1'.repeat(64)),undefined);});
test('SAML actual encrypted browser session rejects unknown role or tenant metadata on read',async()=>{for(const [digit,field] of [['2','roles'],['3','tenantId']]){const value=privateSession();value.samlBinding[field]='attacker';await assert.rejects(browserA.putSession(digit.repeat(64),value),/SAML_SESSION_BINDING_INVALID/);assert.equal(await browserB.getSession(digit.repeat(64)),undefined);}});
test('SAML actual encrypted browser session cannot accept expanded or malformed logout references',async()=>{for(const [digit,change] of [['4',v=>v.samlBinding.sessionIndex='x'.repeat(257)],['5',v=>v.samlBinding.providerDigest='bad']]){const value=privateSession();change(value);await assert.rejects(browserA.putSession(digit.repeat(64),value),/SAML_SESSION_BINDING_INVALID/);assert.equal(await browserB.getSession(digit.repeat(64)),undefined);}});
test('SAML actual encrypted browser session removal invalidates correlation on every replica',async()=>{await browserA.removeSession('1'.repeat(64));assert.equal(await browserB.getSession('1'.repeat(64)),undefined);});

const logoutConfig=()=>({...protocolConfig(),webOrigin:'https://login.example.test:3000',idpInitiatedLogout:true,idpLogoutUrl:'https://idp.example.test/slo',signing:{privateKey:spKey,certificate:spCert}});
function logoutResponse(requestId,options={}){
 const config=logoutConfig(),id='_logout_response_'+randomBytes(16).toString('hex'),xml=`<samlp:LogoutResponse xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${id}" Version="2.0" IssueInstant="${new Date().toISOString()}" Destination="${options.destination??'https://login.example.test/auth/saml/logout/acs'}" InResponseTo="${options.requestId??requestId}"><saml:Issuer>${options.issuer??config.idpIssuer}</saml:Issuer><samlp:Status><samlp:StatusCode Value="${options.status??'urn:oasis:names:tc:SAML:2.0:status:Success'}"/></samlp:Status></samlp:LogoutResponse>`,signer=new SignedXml({privateKey:idpKey,publicCert:idpCert,signatureAlgorithm:'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',canonicalizationAlgorithm:'http://www.w3.org/2001/10/xml-exc-c14n#'});signer.addReference({xpath:`//*[@ID='${id}']`,transforms:['http://www.w3.org/2000/09/xmldsig#enveloped-signature','http://www.w3.org/2001/10/xml-exc-c14n#'],digestAlgorithm:'http://www.w3.org/2001/04/xmlenc#sha256'});signer.computeSignature(xml,{location:{reference:`//*[@ID='${id}']/*[local-name(.)='Issuer']`,action:'after'}});return Buffer.from(signer.getSignedXml()).toString('base64');
}
async function withLogout(run,sessionStore=browserA){const config=logoutConfig(),digest=samlProviderDigest(config),membership={available:async()=>[{tenantId:'tenant-fixture',principalId:'human-fixture'}],resolve:async()=>({tenantId:'tenant-fixture',principalId:'human-fixture',roles:new Set(['console_reader'])})},auth=new OidcBrowserAuthenticator({issuer:'https://oidc.example.test/entity',audience:'veraxiv-test',jwksUri:'https://oidc.example.test/keys',authorizationEndpoint:'https://oidc.example.test/authorize',tokenEndpoint:'https://oidc.example.test/token',clientId:'owned-local-test',clientSecret:'synthetic-test-only',redirectUri:'https://login.example.test/auth/oidc/callback',publicOrigin:config.publicOrigin,webOrigin:config.webOrigin,samlEnabled:true,samlProviderDigests:[digest],samlLogoutProviders:[{providerDigest:digest,issuer:config.idpIssuer,path:"/auth/saml/logout"}]},membership,undefined,async()=>{throw Error('No real provider calls allowed in this fixture');},sessionStore),handler=new SamlConsoleAuthenticator(config,auth,undefined,b),server=createServer(async(req,res)=>{req.headers.host='login.example.test';if(!await handler.handlePublic(req,res)&&!await auth.handlePublic(req,res)){res.writeHead(404);res.end();}});await a.ready(true);await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));const origin='http://127.0.0.1:'+server.address().port;async function session(){let headers;await auth.establishFederatedSession({writeHead:(_status,value)=>{headers=value},end:()=>{}},config.idpIssuer,'owned-saml-subject',{providerDigest:digest,nameIdFormat:'urn:opaque',sessionIndex:'owned-local-session'});return headers['set-cookie'].find(v=>v.startsWith('vrx_console_session=')).split(';')[0];}
 try{await run({auth,config,session,prepare:(cookie,path="/auth/logout-preparation")=>fetch(origin+path,{headers:{cookie}}),idpPost:encoded=>fetch(origin+"/auth/saml/logout/acs",{method:"POST",redirect:"manual",headers:{"content-type":"application/x-www-form-urlencoded"},body:new URLSearchParams({SAMLRequest:encoded,RelayState:"owned-idp-return"})}),start:async(cookie,options={})=>{const response=await fetch(origin+'/auth/saml/logout',{method:'POST',redirect:'manual',headers:{cookie,origin:options.origin??config.webOrigin},...(options.body!==undefined?{body:options.body}:{})});if(response.status!==303)return {response};const url=new URL(response.headers.get('location')),xml=inflateRawSync(Buffer.from(url.searchParams.get('SAMLRequest'),'base64')).toString(),doc=new DOMParser().parseFromString(xml,'text/xml');return {response,url,xml,requestId:doc.documentElement.getAttribute('ID'),relay:url.searchParams.get('RelayState'),cookie:response.headers.getSetCookie().find(v=>v.startsWith('vrx_saml_tx_logout=')).split(';')[0]};},post:(s,options={})=>fetch(origin+'/auth/saml/logout/acs',{method:'POST',redirect:'manual',headers:{cookie:options.cookie??s.cookie,'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({SAMLResponse:logoutResponse(s.requestId,options),RelayState:s.relay})})});}finally{await new Promise(resolve=>server.close(resolve));}
}
test('SAML actual protected logout signs exact IdP request and immediately revokes only current local session',()=>withLogout(async({auth,config,session,start})=>{const cookie=await session(),s=await start(cookie);assert.equal(s.response.status,303);assert.equal(s.url.origin,new URL(config.idpLogoutUrl).origin);assert.equal(s.url.pathname,'/slo');assert(s.xml.includes('owned-saml-subject'));assert(s.xml.includes('owned-local-session'));const signed=s.url.search.slice(1).split('&').filter(part=>!part.startsWith('Signature=')).join('&');assert(verify('RSA-SHA256',Buffer.from(signed),new X509Certificate(config.signing.certificate).publicKey,Buffer.from(s.url.searchParams.get('Signature'),'base64')));await assert.rejects(auth.authenticate({headers:{cookie,host:'login.example.test'},url:'/v1/actions',method:'GET'}),/AUTHENTICATION_FAILED/);}));
test('SAML actual signed successful logout callback has exact issuer status destination request and once consumption',()=>withLogout(async({session,start,post})=>{const s=await start(await session()),response=await post(s);assert.equal(response.status,303);assert.equal(response.headers.get('location'),'https://login.example.test:3000/console?saml_logout=confirmed');assert.equal(response.headers.get('cache-control'),'no-store');assert.equal((await post(s)).status,401);}));
test('SAML actual signed foreign issuer failed status destination or request cannot confirm logout',()=>withLogout(async({session,start,post})=>{for(const options of [{issuer:'https://foreign.example.test/entity'},{status:'urn:oasis:names:tc:SAML:2.0:status:Requester'},{destination:'https://attacker.test/acs'},{requestId:'_other_request'}]){const s=await start(await session());assert.equal((await post(s,options)).status,401);}}));
test('SAML protected logout refuses foreign origin body claims and wrong correlation cookie',()=>withLogout(async({session,start,post})=>{const cookie=await session();assert.equal((await start(cookie,{origin:'https://attacker.test'})).response.status,401);assert.equal((await start(cookie,{body:'subject=attacker'})).response.status,401);const s=await start(cookie);assert.equal((await post(s,{cookie:'vrx_saml_tx_logout=wrong'})).status,401);assert.equal((await post(s)).status,303);}));
test('SAML actual signed concurrent logout callbacks admit one confirmation without session revival',()=>withLogout(async({session,start,post})=>{const s=await start(await session()),responses=await Promise.all([post(s),post(s)]);assert.deepEqual(responses.map(r=>r.status).sort(),[303,401]);}));

test('SAML logout preparation actual HTTP selects only current configured session provider path',()=>withLogout(async({session,prepare})=>{const r=await prepare(await session());assert.equal(r.status,200);assert.equal(r.headers.get('cache-control'),'no-store');assert.deepEqual(await r.json(),{path:'/auth/saml/logout',federated:true});}));
test('SAML logout preparation actual HTTP missing session exposes only local signout path',()=>withLogout(async({prepare})=>{const r=await prepare('');assert.equal(r.status,200);assert.deepEqual(await r.json(),{path:'/auth/logout',federated:false});}));
test('SAML logout preparation actual HTTP refuses identity or provider selectors',()=>withLogout(async({session,prepare})=>{const cookie=await session();for(const query of ['provider=foreign','subject=other','tenant_id=other'])assert.equal((await prepare(cookie,'/auth/logout-preparation?'+query)).status,400);}));
test('SAML logout preparation actual revocation removes remote choice without stale capability',()=>withLogout(async({session,start,prepare})=>{const cookie=await session();assert.equal((await start(cookie)).response.status,303);const response=await prepare(cookie);assert.deepEqual(await response.json(),{path:'/auth/logout',federated:false});}));
test('SAML logout preparation actual HTTP cannot disclose issuer subject private index or digest',()=>withLogout(async({session,prepare})=>{const text=await(await prepare(await session())).text();for(const hidden of ['owned-saml-subject','owned-local-session','providerDigest','idp.example.test','PRIVATE KEY'])assert(!text.includes(hidden));}));
const indexedSession=(index,changes={})=>({...privateSession(),subject:'indexed-private-subject',samlBinding:{providerDigest:samlProviderDigest(protocolConfig()),nameIdFormat:'urn:opaque',sessionIndex:index},...changes});
test('SAML actual private index revokes only exact signed-identity session index across replicas',async()=>{for(const [digit,index] of [['6','index-one'],['7','index-two']])await browserA.putSession(digit.repeat(64),indexedSession(index));assert.equal(await browserB.revokeSamlIdentity(samlProviderDigest(protocolConfig()),protocolConfig().idpIssuer,'indexed-private-subject',['index-one']),1);assert.equal(await browserA.getSession('6'.repeat(64)),undefined);assert(await browserA.getSession('7'.repeat(64)));});
test('SAML actual private index stores keyed hashes without clear identities or indexes',async()=>{const rows=await admin.query('SELECT * FROM vrx_sessions.saml_session_index');const text=JSON.stringify(rows.rows);assert(!text.includes('indexed-private-subject'));assert(!text.includes('index-two'));assert(rows.rows.every(row=>/^[a-f0-9]{64}$/.test(row.identity_hash)));});
test('SAML actual private index wrong issuer subject provider or encryption scope cannot revoke another session',async()=>{for(const args of [[samlProviderDigest(protocolConfig()),'https://foreign.test','indexed-private-subject'],[samlProviderDigest(protocolConfig()),protocolConfig().idpIssuer,'foreign-subject'],['sha256:'+'f'.repeat(64),protocolConfig().idpIssuer,'indexed-private-subject']])assert.equal(await browserB.revokeSamlIdentity(...args,[]),0);const other=new PostgresBrowserSessionStore(runtime,'foreign-browser-profile',randomBytes(32));assert.equal(await other.revokeSamlIdentity(samlProviderDigest(protocolConfig()),protocolConfig().idpIssuer,'indexed-private-subject',[]),0);assert(await browserA.getSession('7'.repeat(64)));});
test('SAML actual private index empty signed index list revokes all matching identity sessions and cascades lookup rows',async()=>{await browserA.putSession('8'.repeat(64),indexedSession('index-three'));assert.equal(await browserB.revokeSamlIdentity(samlProviderDigest(protocolConfig()),protocolConfig().idpIssuer,'indexed-private-subject',[]),2);assert.equal(await browserA.getSession('7'.repeat(64)),undefined);assert.equal(await browserA.getSession('8'.repeat(64)),undefined);const rows=await admin.query("SELECT count(*)::int AS count FROM vrx_sessions.saml_session_index WHERE session_key=ANY($1)",[['7'.repeat(64),'8'.repeat(64)]]);assert.equal(rows.rows[0].count,0);});
test('SAML actual private index malformed or duplicate selectors refuse and ordinary updates remain denied',async()=>{await assert.rejects(browserB.revokeSamlIdentity(samlProviderDigest(protocolConfig()),protocolConfig().idpIssuer,'indexed-private-subject',['same','same']),/SAML_SESSION_REVOCATION_INVALID/);await assert.rejects(browserB.revokeSamlIdentity(samlProviderDigest(protocolConfig()),protocolConfig().idpIssuer,'indexed-private-subject',['bad\nindex']),/SAML_SESSION_REVOCATION_INVALID/);await assert.rejects(runtime.query('UPDATE vrx_sessions.saml_session_index SET identity_hash=identity_hash'),/permission denied/);});

function idpLogoutRequest(options={}){const config=logoutConfig(),id=options.id??('_idp_logout_'+randomBytes(16).toString('hex')),xml=`<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="${id}" Version="2.0" IssueInstant="${options.time??new Date().toISOString()}" Destination="${options.destination??'https://login.example.test/auth/saml/logout/acs'}"><saml:Issuer>${options.issuer??config.idpIssuer}</saml:Issuer><saml:NameID Format="urn:opaque">${options.subject??'owned-saml-subject'}</saml:NameID>${options.index===null?'':`<samlp:SessionIndex>${options.index??'owned-local-session'}</samlp:SessionIndex>`}</samlp:LogoutRequest>`,signer=new SignedXml({privateKey:idpKey,publicCert:idpCert,signatureAlgorithm:'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',canonicalizationAlgorithm:'http://www.w3.org/2001/10/xml-exc-c14n#'});signer.addReference({xpath:`//*[@ID='${id}']`,transforms:['http://www.w3.org/2000/09/xmldsig#enveloped-signature','http://www.w3.org/2001/10/xml-exc-c14n#'],digestAlgorithm:'http://www.w3.org/2001/04/xmlenc#sha256'});signer.computeSignature(xml,{location:{reference:`//*[@ID='${id}']/*[local-name(.)='Issuer']`,action:'after'}});return Buffer.from(signer.getSignedXml()).toString('base64');}
const activeSessionRequest=cookie=>({headers:{cookie,host:'login.example.test'},url:'/v1/actions',method:'GET'});
test('SAML actual signed IdP logout revokes indexed sessions and returns independently signed SP response',()=>withLogout(async({auth,config,session,idpPost})=>{const cookie=await session(),response=await idpPost(idpLogoutRequest());assert.equal(response.status,303);const url=new URL(response.headers.get('location'));assert.equal(url.origin,new URL(config.idpLogoutUrl).origin);const payload=url.search.slice(1).split('&').filter(part=>!part.startsWith('Signature=')).join('&');assert(verify('RSA-SHA256',Buffer.from(payload),new X509Certificate(spCert).publicKey,Buffer.from(url.searchParams.get('Signature'),'base64')));await assert.rejects(auth.authenticate(activeSessionRequest(cookie)),/AUTHENTICATION_FAILED/);}));
test('SAML actual modified IdP signed request cannot revoke active session',()=>withLogout(async({auth,session,idpPost})=>{const cookie=await session(),encoded=Buffer.from(Buffer.from(idpLogoutRequest(),'base64').toString().replace('owned-saml-subject','forged-subject')).toString('base64');assert.equal((await idpPost(encoded)).status,401);assert.equal((await auth.authenticate(activeSessionRequest(cookie))).principalId,'human-fixture');}));
test('SAML actual signed wrong issuer destination or stale request refuses before revocation',()=>withLogout(async({auth,session,idpPost})=>{const cookie=await session();for(const options of [{issuer:'https://foreign.test/entity'},{destination:'https://attacker.test/logout'},{time:new Date(Date.now()-360000).toISOString()}])assert.equal((await idpPost(idpLogoutRequest(options))).status,401);assert.equal((await auth.authenticate(activeSessionRequest(cookie))).principalId,'human-fixture');}));
test('SAML actual persistent logout replay cannot revoke a session created after original request',()=>withLogout(async({auth,session,idpPost})=>{const encoded=idpLogoutRequest();await session();assert.equal((await idpPost(encoded)).status,303);const fresh=await session();assert.equal((await idpPost(encoded)).status,303);assert.equal((await auth.authenticate(activeSessionRequest(fresh))).principalId,'human-fixture');const rows=await admin.query('SELECT ciphertext FROM vrx_sessions.saml_logout_evidence');assert(rows.rows.every(row=>!row.ciphertext.includes(Buffer.from('owned-saml-subject'))));await assert.rejects(runtime.query('UPDATE vrx_sessions.saml_logout_evidence SET revoked_count=0'),/permission denied/);}));
test('SAML actual evidence storage failure rolls back identity revocation with no unsigned fallback',()=>withLogout(async({auth,session,idpPost})=>{const cookie=await session();await admin.query('REVOKE INSERT ON vrx_sessions.saml_logout_evidence FROM vrx_control_session_runtime');try{assert.equal((await idpPost(idpLogoutRequest())).status,401);assert.equal((await auth.authenticate(activeSessionRequest(cookie))).principalId,'human-fixture');}finally{await admin.query('GRANT INSERT ON vrx_sessions.saml_logout_evidence TO vrx_control_session_runtime');}}));

test('S52 actual signed logout replay survives browser encryption key rotation without revoking new session',async()=>{
 const encoded=idpLogoutRequest();
 await withLogout(async({session,idpPost})=>{await session();assert.equal((await idpPost(encoded)).status,303);});
 const rotated=new PostgresBrowserSessionStore(runtime,'fixed-browser-profile',randomBytes(32));
 await withLogout(async({auth,session,idpPost})=>{const fresh=await session();assert.equal((await idpPost(encoded)).status,303);assert.equal((await auth.authenticate(activeSessionRequest(fresh))).principalId,'human-fixture');},rotated);
});

async function legacyReplayIndexGap(encoded){
 const requestDigest='sha256:'+createHash('sha256').update(Buffer.from(encoded,'base64')).digest('hex');
 const client=await admin.connect();try{await client.query('BEGIN');await client.query('ALTER TABLE vrx_sessions.saml_logout_replay DISABLE TRIGGER USER');const deleted=await client.query('DELETE FROM vrx_sessions.saml_logout_replay r USING vrx_sessions.saml_logout_evidence e WHERE r.scope_id=e.scope_id AND r.provider_digest=e.provider_digest AND r.evidence_request_hash=e.request_id_hash AND e.request_digest=$1',[requestDigest]);assert.equal(deleted.rowCount,1);await client.query('ALTER TABLE vrx_sessions.saml_logout_replay ENABLE TRIGGER USER');await client.query('COMMIT');}catch(error){await client.query('ROLLBACK');throw error;}finally{client.release();}
}
test('S52 altered validly signed request reusing old id after key rotation cannot revoke new session',async()=>{
 const encoded=idpLogoutRequest(),document=new DOMParser().parseFromString(Buffer.from(encoded,'base64').toString(),'text/xml'),id=document.documentElement.getAttribute('ID');
 await withLogout(async({session,idpPost})=>{await session();assert.equal((await idpPost(encoded)).status,303);});
 const rotated=new PostgresBrowserSessionStore(runtime,'fixed-browser-profile',randomBytes(32));
 await withLogout(async({auth,session,idpPost})=>{const fresh=await session();const altered=idpLogoutRequest({id,subject:'changed-signed-subject'});assert.equal((await idpPost(altered)).status,401);assert.equal((await auth.authenticate(activeSessionRequest(fresh))).principalId,'human-fixture');},rotated);
});
test('S52 missing replay index storage authority rolls back signed logout and encrypted evidence',()=>withLogout(async({auth,session,idpPost})=>{
 const fresh=await session(),before=await admin.query('SELECT count(*)::int AS count FROM vrx_sessions.saml_logout_evidence');await admin.query('REVOKE INSERT ON vrx_sessions.saml_logout_replay FROM vrx_control_session_runtime');try{assert.equal((await idpPost(idpLogoutRequest())).status,401);assert.equal((await auth.authenticate(activeSessionRequest(fresh))).principalId,'human-fixture');const after=await admin.query('SELECT count(*)::int AS count FROM vrx_sessions.saml_logout_evidence');assert.equal(after.rows[0].count,before.rows[0].count);}finally{await admin.query('GRANT INSERT ON vrx_sessions.saml_logout_replay TO vrx_control_session_runtime');}
}));
test('S52 legacy encrypted proof backfills stable replay before key rotation and preserves original evidence',async()=>{
 const encoded=idpLogoutRequest();await withLogout(async({session,idpPost})=>{await session();assert.equal((await idpPost(encoded)).status,303);});await legacyReplayIndexGap(encoded);
 const before=await admin.query('SELECT request_id_hash,ciphertext FROM vrx_sessions.saml_logout_evidence ORDER BY request_id_hash');await browserA.readySamlLogoutEvidence();const after=await admin.query('SELECT request_id_hash,ciphertext FROM vrx_sessions.saml_logout_evidence ORDER BY request_id_hash');assert.deepEqual(after.rows,before.rows);
 const rotated=new PostgresBrowserSessionStore(runtime,'fixed-browser-profile',randomBytes(32));await rotated.readySamlLogoutEvidence();
 await withLogout(async({auth,session,idpPost})=>{const fresh=await session();assert.equal((await idpPost(encoded)).status,303);assert.equal((await auth.authenticate(activeSessionRequest(fresh))).principalId,'human-fixture');},rotated);
});
test('S52 missing old encryption key refuses legacy backfill and logout admission without deleting new session',async()=>{
 const encoded=idpLogoutRequest();await withLogout(async({session,idpPost})=>{await session();assert.equal((await idpPost(encoded)).status,303);});await legacyReplayIndexGap(encoded);
 const rotated=new PostgresBrowserSessionStore(runtime,'fixed-browser-profile',randomBytes(32));try{await assert.rejects(rotated.readySamlLogoutEvidence(),/SAML_LOGOUT_EVIDENCE_UNAVAILABLE/);
 await withLogout(async({auth,session,idpPost})=>{const fresh=await session();assert.equal((await idpPost(encoded)).status,401);assert.equal((await auth.authenticate(activeSessionRequest(fresh))).principalId,'human-fixture');},rotated);
 }finally{await browserA.readySamlLogoutEvidence();}
});
test('S52 stable replay ledger contains no plaintext identities and cannot be mutated by runtime',async()=>{
 const rows=await admin.query('SELECT * FROM vrx_sessions.saml_logout_replay');assert(rows.rowCount>=1);assert(rows.rows.every(row=>/^[a-f0-9]{64}$/.test(row.nonce_digest)));const text=JSON.stringify(rows.rows);assert(!text.includes('owned-saml-subject'));assert(!text.includes('owned-local-session'));
 await assert.rejects(runtime.query('UPDATE vrx_sessions.saml_logout_replay SET nonce_digest=nonce_digest'),/permission denied/);await assert.rejects(runtime.query('DELETE FROM vrx_sessions.saml_logout_replay'),/permission denied/);
});

test('fenced SAML protocol writes clean up at most 64 expired rows in their own scope and purpose', async () => {
  const browserScope = 'bounded-cleanup-browser';
  const providerScope = 'bounded-cleanup-provider';
  const hash = (value) => createHash('sha256').update(value).digest('hex');
  const scope = hash(`veraxiv:saml-protocol:v1:${hash(browserScope)}:${providerScope}`);
  const foreign = hash('bounded-cleanup-foreign');
  const store = new PostgresBrowserSessionStore(runtime, browserScope, randomBytes(32), true)
    .samlProtocolStore(providerScope);
  await admin.query(`
    INSERT INTO vrx_sessions.saml_state(scope_id,purpose,key_hash,ciphertext,expires_at,created_at)
    SELECT $1,'relay',lpad(to_hex(n),64,'0'),decode(repeat('00',30),'hex'),
           clock_timestamp()-interval '1 minute',clock_timestamp()-interval '2 minutes'
    FROM generate_series(1,70) n
    UNION ALL
    SELECT x.scope_id,x.purpose,repeat('f',64),decode(repeat('00',30),'hex'),
           clock_timestamp()-interval '1 minute',clock_timestamp()-interval '2 minutes'
    FROM (VALUES ($1,'request'),($2,'relay')) AS x(scope_id,purpose)
  `, [scope, foreign]);
  const relay = {bindingHash:'d'.repeat(64),requestId:'bounded_cleanup_request',expiresAt:Date.now()+60_000};
  await store.putRelay('bounded-cleanup-first', relay);
  const count = async (selectedScope, purpose) => Number((await admin.query(
    'SELECT count(*) FROM vrx_sessions.saml_state WHERE scope_id=$1 AND purpose=$2',
    [selectedScope, purpose],
  )).rows[0].count);
  assert.equal(await count(scope,'relay'),7);
  assert.equal(await count(scope,'request'),1);
  assert.equal(await count(foreign,'relay'),1);
  await store.putRelay('bounded-cleanup-second', relay);
  assert.equal(await count(scope,'relay'),2);
  assert.deepEqual(await store.consumeRelay('bounded-cleanup-first',relay.bindingHash),relay);
});

async function prepareFencedBrowserFixture() {
  const installed = await admin.query("SELECT to_regnamespace('vrx_saml_revocation_trial') IS NOT NULL AS present");
  if (installed.rows[0].present) return;
  const proposal = (name) => readFileSync(resolve('services/continuity/proposed',name),'utf8');
  await admin.query('BEGIN;'+proposal('saml_session_revocation_fence_trial.sql')
    +proposal('saml_session_revocation_index_trial.sql')+'COMMIT;');
}

test('fenced browser store applies an evidence-bound logout atomically and admits only a fresh generation', async () => {
  await prepareFencedBrowserFixture();
  const scope = 'fenced-browser-logout-fixture';
  const phases = [];
  const capture = {
    async start() {
      phases.push('start');
      return {
        async stage() { phases.push('stage'); },
        async acknowledgeCommit() { phases.push('acknowledge'); },
        close() { phases.push('close'); },
      };
    },
  };
  const store = new PostgresBrowserSessionStore(runtime,scope,randomBytes(32),true,capture);
  const oldKey = 'a'.repeat(64);
  const unaffectedKey = 'b'.repeat(64);
  const freshKey = 'c'.repeat(64);
  const session = indexedSession('fenced-target');
  const provider = session.samlBinding.providerDigest;
  const generation = await store.samlLoginGeneration(provider);
  assert.equal(generation,'0');
  await store.putSession(oldKey,{...session,samlRevocationGeneration:generation});
  await store.putSession(unaffectedKey,{...indexedSession('fenced-other'),samlRevocationGeneration:generation});
  assert.deepEqual(phases.splice(0),['start','stage','acknowledge','close','start','stage','acknowledge','close']);
  const id = '_fenced_signed_logout';
  const xmlBase64 = idpLogoutRequest({id,subject:session.subject});
  const evidence = {
    requestId:id,
    requestDigest:'sha256:'+createHash('sha256').update(Buffer.from(xmlBase64,'base64')).digest('hex'),
    xmlBase64,
    issuedAt:Date.now(),
  };
  const logout = () => store.revokeSamlIdentityWithEvidence(provider,session.issuer,session.subject,['fenced-target'],evidence);
  await admin.query('REVOKE INSERT ON vrx_sessions.saml_logout_evidence FROM vrx_control_session_runtime');
  try {
    await assert.rejects(logout(),/SAML_SESSION_REVOCATION_UNAVAILABLE/);
    assert.deepEqual(phases.splice(0),['start','close']);
    assert.equal(await store.samlLoginGeneration(provider),'0');
    assert.ok(await store.getSession(oldKey));
  } finally {
    await admin.query('GRANT INSERT ON vrx_sessions.saml_logout_evidence TO vrx_control_session_runtime');
  }
  assert.deepEqual(await logout(),{revoked:1,replayed:false});
  assert.deepEqual(phases.splice(0),['start','stage','acknowledge','close']);
  assert.equal(await store.getSession(oldKey),undefined);
  assert.ok(await store.getSession(unaffectedKey));
  const rows = await admin.query('SELECT count(*)::int AS count FROM vrx_sessions.saml_session_index WHERE scope_id=$1',
    [createHash('sha256').update(scope).digest('hex')]);
  assert.equal(rows.rows[0].count,2);
  await assert.rejects(store.putSession(freshKey,{...session,samlRevocationGeneration:generation}),/SAML_SESSION_ADMISSION_REFUSED/);
  const freshGeneration = await store.samlLoginGeneration(provider);
  assert.equal(freshGeneration,'1');
  await store.putSession(freshKey,{...session,samlRevocationGeneration:freshGeneration});
  assert.deepEqual(await logout(),{revoked:1,replayed:true});
  assert.ok(await store.getSession(freshKey));
  assert.equal(await store.samlLoginGeneration(provider),freshGeneration);
  await store.removeSession(freshKey);
  assert.equal(await store.getSession(freshKey),undefined);
  assert.deepEqual(phases.slice(-4),['start','stage','acknowledge','close']);
});

test('fenced HTTP logout verifies the IdP signature before applying the PostgreSQL fence', async () => {
  await prepareFencedBrowserFixture();
  const config = logoutConfig();
  const provider = samlProviderDigest(config);
  const store = new PostgresBrowserSessionStore(runtime,'fenced-http-logout',randomBytes(32),true);
  const key = 'd'.repeat(64);
  const subject = 'owned-saml-subject';
  const generation = await store.samlLoginGeneration(provider);
  await store.putSession(key,{
    issuer:config.idpIssuer,subject,expiresAt:Date.now()+60_000,
    samlBinding:{providerDigest:provider,nameIdFormat:'urn:opaque',sessionIndex:'owned-local-session'},
    samlRevocationGeneration:generation,
  });
  const handler = new SamlConsoleAuthenticator(config,{},undefined,store.samlProtocolStore('fenced-http'),{
    loginGeneration: (digest) => store.samlLoginGeneration(digest),
    establish: async () => { throw Error('This fixture handles logout only'); },
    revoke: async (...args) => { await store.revokeSamlIdentityWithEvidence(...args); },
  });
  const server = createServer(async (request,response) => {
    request.headers.host='login.example.test';
    if (!await handler.handlePublic(request,response)) response.writeHead(404).end();
  });
  await new Promise(resolve => server.listen(0,'127.0.0.1',resolve));
  const send = encoded => fetch(`http://127.0.0.1:${server.address().port}/auth/saml/logout/acs`,{
    method:'POST',redirect:'manual',body:new URLSearchParams({SAMLRequest:encoded,RelayState:'owned-return'}),
  });
  try {
    const signed = idpLogoutRequest();
    const tampered = Buffer.from(Buffer.from(signed,'base64').toString()
      .replace('owned-local-session','tampered-index')).toString('base64');
    assert.notEqual(tampered,signed);
    assert.equal((await send(tampered)).status,401);
    assert.ok(await store.getSession(key));
    assert.equal(await store.samlLoginGeneration(provider),generation);
    const response = await send(signed);
    assert.equal(response.status,303);
    assert.equal(new URL(response.headers.get('location')).origin,new URL(config.idpLogoutUrl).origin);
    assert.equal(await store.getSession(key),undefined);
    assert.equal(await store.samlLoginGeneration(provider),'1');
    assert.equal((await send(signed)).status,303);
    assert.equal(await store.samlLoginGeneration(provider),'1');
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
});

test('fenced browser admission issues a cookie only after persisting the relay generation', async () => {
  await prepareFencedBrowserFixture();
  const store = new PostgresBrowserSessionStore(runtime,'fenced-cookie-admission',randomBytes(32),true);
  await withLogout(async ({auth,config}) => {
    const providerDigest = samlProviderDigest(config);
    const binding = {providerDigest,nameIdFormat:'urn:opaque',sessionIndex:'owned-local-session'};
    const subject = 'owned-saml-subject';
    await assert.rejects(auth.establishFencedSamlSession({
      writeHead: () => assert.fail('invalid generation emitted a cookie'),
      end: () => assert.fail('invalid generation completed an admission'),
    },config.idpIssuer,subject,binding,'1'),/SAML_SESSION_ADMISSION_REFUSED/);
    let headers;
    await auth.establishFencedSamlSession({
      writeHead: (status,value) => { assert.equal(status,303); headers=value; },
      end: () => {},
    },config.idpIssuer,subject,binding,await store.samlLoginGeneration(providerDigest));
    const cookie = headers['set-cookie'].find(value => value.startsWith('vrx_console_session=')).split(';')[0];
    assert.equal((await auth.authenticate(activeSessionRequest(cookie))).principalId,'human-fixture');
    const result = await admin.query('SELECT revocation_generation::text FROM vrx_sessions.saml_session_index WHERE scope_id=$1',[
      createHash('sha256').update('fenced-cookie-admission').digest('hex'),
    ]);
    assert.deepEqual(result.rows,[{revocation_generation:'0'}]);
  },store);
});

test('signed SAML login started before logout is refused on a second replica', async () => {
  await prepareFencedBrowserFixture();
  const encryptionKey = randomBytes(32);
  const store = new PostgresBrowserSessionStore(runtime,'fenced-relay-race',encryptionKey,true);
  const secondStore = new PostgresBrowserSessionStore(runtime,'fenced-relay-race',encryptionKey,true);
  await withLogout(async ({auth,config,idpPost}) => {
    const provider = samlProviderDigest(config);
    await withProtocol(async ({start,post}) => {
      const stale = await start();
      assert.equal(await store.samlLoginGeneration(provider),'0');
      assert.equal((await idpPost(idpLogoutRequest({index:null}))).status,303);
      assert.equal(await store.samlLoginGeneration(provider),'1');
      const refused = await post(stale);
      assert.equal(refused.status,401);
      assert.ok(!refused.headers.getSetCookie().some(value => value.startsWith('vrx_console_session=')));
      const accepted = await post(await start());
      assert.equal(accepted.status,303);
      const cookie = accepted.headers.getSetCookie().find(value => value.startsWith('vrx_console_session=')).split(';')[0];
      assert.equal((await auth.authenticate(activeSessionRequest(cookie))).principalId,'human-fixture');
    },{
      config,
      firstStore:store.samlProtocolStore('relay-race'),
      secondStore:secondStore.samlProtocolStore('relay-race'),
      fenced:{
        loginGeneration: (digest) => store.samlLoginGeneration(digest),
        establish: (...args) => auth.establishFencedSamlSession(...args),
        revoke: async (...args) => { await store.revokeSamlIdentityWithEvidence(...args); },
      },
    });
  },store);
});

test('session capture stages SAML save and consume on the writer connection and fails closed on stage errors', async () => {
  let refuseStage = false;
  const phases = [];
  const capture = {
    async start(client) {
      assert.equal((await client.query('SHOW transaction_isolation')).rows[0].transaction_isolation,'read committed');
      phases.push('start');
      return {
        async stage() {
          phases.push('stage');
          if (refuseStage) throw Error('fixture stage refused');
        },
        async acknowledgeCommit() { phases.push('acknowledge'); },
        close() { phases.push('close'); },
      };
    },
  };
  const scope = 'protocol-capture-lifecycle';
  const store = new PostgresSamlProtocolStore(runtime,scope,randomBytes(32),true,capture);
  const relay = {bindingHash:'d'.repeat(64),requestId:'_capture_lifecycle',expiresAt:Date.now()+60_000};
  await store.putRelay('capture-relay',relay);
  assert.deepEqual(phases.splice(0),['start','stage','acknowledge','close']);
  refuseStage = true;
  await assert.rejects(store.consumeRelay('capture-relay',relay.bindingHash),/SAML_PROTOCOL_STATE_UNAVAILABLE/);
  assert.deepEqual(phases.splice(0),['start','stage','close']);
  refuseStage = false;
  assert.deepEqual(await store.consumeRelay('capture-relay',relay.bindingHash),relay);
  assert.deepEqual(phases.splice(0),['start','stage','acknowledge','close']);
  await store.requestCache.saveAsync('_capture_request','response');
  assert.deepEqual(phases.splice(0),['start','stage','acknowledge','close']);
  assert.equal(await store.requestCache.getAsync('_capture_request'),'response');
  assert.deepEqual(phases,[]);
  assert.equal(await store.requestCache.removeAsync('_capture_request'),'response');
  assert.deepEqual(phases,['start','stage','acknowledge','close']);
});
