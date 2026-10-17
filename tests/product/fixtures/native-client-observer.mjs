// Owned local task diagnostics only. Forward original calls/input/output unchanged.
// Never persist assertions, bearer strings, identities, keys or response bodies.
import childProcess from 'node:child_process';
import {syncBuiltinESMExports} from 'node:module';
import {appendFileSync} from 'node:fs';
const original=childProcess.spawn;
childProcess.spawn=function(binary,args,options){
 const child=original.call(this,binary,args,options);
 if(!['/usr/local/bin/veraxiv-registry-query','/usr/local/bin/veraxiv-gateway-query'].includes(binary))return child;
 const record={helper:binary.split('/').at(-1)},end=child.stdin.end.bind(child.stdin);let output='',stderr='';
 child.stdin.end=function(frame,...rest){
  try{const token=/Bearer ([A-Za-z0-9._~-]+)/.exec(frame.toString())?.[1];if(token){const [h,p]=token.split('.'),header=JSON.parse(Buffer.from(h,'base64url')),claims=JSON.parse(Buffer.from(p,'base64url')),now=Math.floor(Date.now()/1000);record.human={rs256:header.alg==='RS256',typExpected:header.typ==='JWT',kidIdentifier:typeof header.kid==='string'&&/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(header.kid),sidIdentifier:typeof claims.sid==='string'&&/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(claims.sid),jtiIdentifier:typeof claims.jti==='string'&&/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(claims.jti),signatureBytes:Buffer.from(token.split('.')[2],'base64url').length,canonicalSegments:token.split('.').every(v=>Buffer.from(v,'base64url').toString('base64url')===v),issuerExpected:claims.iss===process.env.VERAXIV_OIDC_ISSUER,audienceExpected:claims.aud==='veraxiv-console'||Array.isArray(claims.aud)&&claims.aud.includes('veraxiv-console'),partyExpected:claims.azp==='veraxiv-console',acrExpected:claims.acr==='1',amrArray:Array.isArray(claims.amr),otp:Array.isArray(claims.amr)&&claims.amr.includes('otp'),expiryRemaining:Number.isFinite(claims.exp)?claims.exp-now:null,issuedOffset:Number.isFinite(claims.iat)?now-claims.iat:null,authAge:Number.isFinite(claims.auth_time)?now-claims.auth_time:null};}}catch{}
  return end(frame,...rest);
 };
 child.stdout.on('data',chunk=>{if(output.length<98304)output+=chunk.toString();});child.stderr.on('data',chunk=>{if(stderr.length<1024)stderr+=chunk.toString();});
 child.once('close',code=>{record.exitCode=code;try{if(output.startsWith('HTTP/'))record.nativeStatus=Number(/^HTTP\/1\.[01] (\d{3})/.exec(output)?.[1])||null;else record.nativeStatus=JSON.parse(output).status??null;}catch{}record.transportRefused=/REGISTRY_CHANGE_OUTCOME_UNCONFIRMED|GATEWAY_QUERY_REJECTED/.test(stderr);try{appendFileSync('/run/task-diagnostics/native.jsonl',JSON.stringify(record)+'\n',{mode:0o600});}catch{}output='';stderr='';});
 return child;
};
syncBuiltinESMExports();
