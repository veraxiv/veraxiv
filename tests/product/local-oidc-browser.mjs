// Task-scoped live local Docker exercise; never targets hosted resources.
// Real Keycloak authorization-code flow and OTP enrollment; no minted human
// tokens, authentication bypass, injected sessions, or SQL-installed policy.
import assert from "node:assert/strict";
import {readFileSync,writeFileSync,existsSync} from "node:fs";
import {request as httpRequest} from "node:http";
import {request as httpsRequest} from "node:https";
import {createHmac} from "node:crypto";

const root=new URL("../../",import.meta.url);
const config=Object.fromEntries(readFileSync(process.env.VERAXIV_LOCAL_TEST_ENV_FILE??new URL("deploy/local/.env",root),"utf8").split("\n").filter(line=>line&&!line.startsWith("#")).map(line=>{const i=line.indexOf("=");return [line.slice(0,i),line.slice(i+1)];}));
const origin=`http://localhost:${config.VERAXIV_WEB_HOST_PORT}`;
const ca=readFileSync(process.env.VERAXIV_LOCAL_TEST_CA_FILE??new URL("deploy/local/identity/identity.local.crt",root));
const otpPath=process.env.VERAXIV_LOCAL_TEST_OTP_FILE;
assert(otpPath?.startsWith("/private/tmp/"),"Set a private /private/tmp/ OTP record path for this isolated sandbox");
const otpSecrets=existsSync(otpPath)?JSON.parse(readFileSync(otpPath,"utf8")):{};
function otp(secret){
 let bits="";for(const character of secret.replace(/\s|=/g,"")){const n="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(character.toUpperCase());assert(n>=0);bits+=n.toString(2).padStart(5,"0");}
 const key=Buffer.from(bits.match(/.{8}/g).map(byte=>parseInt(byte,2)));const counter=Buffer.alloc(8);counter.writeBigUInt64BE(BigInt(Math.floor(Date.now()/30000)));
 const digest=createHmac("sha1",key).update(counter).digest();key.fill(0);const offset=digest[19]&15;
 return ((digest.readUInt32BE(offset)&0x7fffffff)%1000000).toString().padStart(6,"0");
}
const decode=text=>text.replaceAll("&amp;","&").replaceAll("&quot;",'"').replace(/&#(x[0-9a-f]+|[0-9]+);/gi,(_,code)=>String.fromCodePoint(code[0].toLowerCase()==="x"?parseInt(code.slice(1),16):parseInt(code,10)));
export class Browser {
 cookies=[];
 async request(address,method="GET",payload,contentType="application/json"){
  const url=new URL(address,origin);assert(["localhost","identity.localhost"].includes(url.hostname),"Unexpected test destination");
  const headers={};const cookie=this.cookies.filter(c=>c.host===url.hostname&&url.pathname.startsWith(c.path)).map(c=>c.value).join("; ");if(cookie)headers.cookie=cookie;
  if(method!=="GET")headers.origin=origin;
  if(payload!==undefined){headers["content-type"]=contentType;headers["content-length"]=Buffer.byteLength(payload);}
  const response=await new Promise((resolve,reject)=>{
   const req=(url.protocol==="https:"?httpsRequest:httpRequest)(url,{method,headers,ca,lookup:(_host,options,callback)=>options.all?callback(null,[{address:"127.0.0.1",family:4}]):callback(null,"127.0.0.1",4)},res=>{
    let body="";res.on("data",chunk=>{body+=chunk; if(body.length>2_000_000)req.destroy(new Error("Response bound exceeded"));});res.on("end",()=>resolve({status:res.statusCode,headers:res.headers,body,url:url.href}));
   });req.setTimeout(15000,()=>req.destroy(new Error("Local response timeout")));req.on("error",reject);req.end(payload);
  });
  for(const line of response.headers["set-cookie"]??[]){const value=line.split(";")[0],name=value.split("=")[0],path=/;\s*Path=([^;]+)/i.exec(line)?.[1]??"/";this.cookies=this.cookies.filter(c=>!(c.host===url.hostname&&c.name===name&&c.path===path));if(!/Max-Age=0(?:;|$)/i.test(line))this.cookies.push({host:url.hostname,path,name,value});}
  return response;
 }
 async follow(response){for(let i=0;i<20&&[302,303,307].includes(response.status);i++){assert(response.headers.location);response=await this.request(new URL(response.headers.location,response.url).href);}return response;}
 async login(username,password,address="/auth/oidc/start",completionPath="/console"){
  let page=await this.follow(await this.request(address));
  for(let step=0;step<8;step++){
   if(process.env.VERAXIV_LOCAL_TEST_DEBUG==="1")console.log("Login step",step,new URL(page.url).pathname,[...page.body.matchAll(/<input\b[^>]*name="([^"]+)"/gi)].map(match=>match[1]).join(","),[...page.body.matchAll(/<span[^>]*class="pf-v5-c-alert__title"[^>]*>([^<]*)/g)].map(match=>match[1]));
   if(new URL(page.url).hostname==="localhost"&&new URL(page.url).pathname===completionPath){assert.equal(page.status,200);return page;}
   if(/name="totpSecret"/.test(page.body)&&!/<span id="kc-totp-secret-key">/.test(page.body)){
    const manual=/<a\b[^>]*href="([^"]+)"[^>]*id="mode-manual"/.exec(page.body)?.[1];assert(manual,"OTP manual enrollment link missing");page=await this.follow(await this.request(decode(manual)));continue;
   }
   const action=/<form\b[^>]*action="([^"]+)"/i.exec(page.body)?.[1];assert(action,`Login form unavailable at step ${step}; HTTP ${page.status}`);
   const fields=new URLSearchParams();for(const input of page.body.matchAll(/<input\b[^>]*>/gi)){const name=/\bname="([^"]+)"/.exec(input[0])?.[1],value=/\bvalue="([^"]*)"/.exec(input[0])?.[1];if(name&&/\btype="hidden"/i.test(input[0]))fields.set(name,decode(value??""));}
   if(/name="password"/.test(page.body)){fields.set("username",username);fields.set("password",password);}
   else if(/name="totpSecret"/.test(page.body)){
    const secret=/<span id="kc-totp-secret-key">([^<]+)<\/span>/.exec(page.body)?.[1];assert(secret,"OTP enrollment secret missing");otpSecrets[username]=decode(secret);writeFileSync(otpPath,JSON.stringify(otpSecrets),{mode:0o600});fields.set("totp",otp(decode(secret)));fields.set("userLabel","Isolated Docker acceptance");
   }else if(/name="otp"/.test(page.body)){assert(otpSecrets[username],"Existing OTP requires this sandbox's original private enrollment record");await new Promise(resolve=>setTimeout(resolve,30000-Date.now()%30000+100));fields.set("otp",otp(otpSecrets[username]));}
   else if(/name="email"/.test(page.body)&&/name="firstName"/.test(page.body)){fields.set("email",`${username}@local.invalid`);fields.set("firstName","Local");fields.set("lastName",username);}
   else throw new Error(`Unexpected local login step ${step}; form fields: ${[...page.body.matchAll(/<input\b[^>]*name="([^"]+)"/gi)].map(match=>match[1]).join(",")}`);
   page=await this.follow(await this.request(decode(action),"POST",fields.toString(),"application/x-www-form-urlencoded"));
  }
  throw new Error("Local MFA login did not complete");
 }
 async api(path,body){const response=await this.request(path,body===undefined?"GET":"POST",body===undefined?undefined:JSON.stringify(body));assert(response.status>=200&&response.status<300,`${path}: HTTP ${response.status}; ${response.body.slice(0,160)}`);return JSON.parse(response.body);}
}

export {config,origin,root,otpPath};
