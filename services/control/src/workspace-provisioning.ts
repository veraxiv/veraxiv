import {spawnSync} from "node:child_process";
import {createHash,randomUUID} from "node:crypto";
import {constants,closeSync,fstatSync,lstatSync,openSync,readSync} from "node:fs";
import type {Pool} from "pg";
import {queryProvisioning} from "./identity-transport.js";
import {rejectDuplicateJsonKeys} from "./strict-json.js";
import {verifyConsoleRootReference} from "./console-access-verification.js";
import {canonicalJson} from "./decision-inventory.js";
type Slot={tenant_id:string;organization_id:string;principal_id:string;expected_generation:number};
export type WorkspaceCreationIntent=Readonly<{tenantId:string;principalId:string;organizationId:string;catalogDigest:string;draft:string;digest:string}>;
const digest=(bytes:Buffer)=>`sha256:${createHash("sha256").update(bytes).digest("hex")}`;
function parse(bytes:Buffer):Record<string,unknown>{const text=new TextDecoder("utf-8",{fatal:true}).decode(bytes);rejectDuplicateJsonKeys(text);const value=JSON.parse(text);if(!value||typeof value!=="object"||Array.isArray(value))throw Error("WORKSPACE_PROVISIONING_UNAVAILABLE");return value;}
function canonical(binary:string|undefined,input:Buffer,limit:number){
 if(!binary?.startsWith("/")||input.length>limit)throw Error("WORKSPACE_PROVISIONING_UNAVAILABLE");
 const result=spawnSync(binary,[],{input,encoding:null,timeout:2000,maxBuffer:limit,windowsHide:true,env:{PATH:process.env.PATH??"/usr/bin:/bin",LANG:"C",LC_ALL:"C"}});
 if(result.error||result.status!==0||!result.stdout.length||result.stdout.length>limit)throw Error("WORKSPACE_PROVISIONING_UNAVAILABLE");parse(result.stdout);return result.stdout;
}
function catalog(){
 const path=process.env.VERAXIV_WORKSPACE_PROVISIONING_CATALOG;if(!path?.startsWith("/"))throw Error("WORKSPACE_PROVISIONING_UNAVAILABLE");
 const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW);
 try{
  const stat=fstatSync(fd),named=lstatSync(path),uid=process.getuid?.();
  if(!stat.isFile()||stat.nlink!==1||(stat.mode&0o777)!==0o600||(stat.uid!==0&&stat.uid!==uid)||stat.size<1||stat.size>65536||named.ino!==stat.ino||named.dev!==stat.dev||named.isSymbolicLink())throw Error("WORKSPACE_PROVISIONING_UNAVAILABLE");
  const raw=Buffer.alloc(65537);let length=0;
  while(length<raw.length){const count=readSync(fd,raw,length,raw.length-length,null);if(count===0)break;length+=count;}
  if(length>65536)throw Error("WORKSPACE_PROVISIONING_UNAVAILABLE");
  const bytes=canonical(process.env.VERAXIV_WORKSPACE_CATALOG_BIN,raw.subarray(0,length),65536),value=parse(bytes);return {slots:value.slots as Slot[],digest:digest(bytes)};
 }finally{closeSync(fd);}
}
/** Public control has allocation facts and a checked worker client, never the
 * native administrator socket, signing seed or directory mutation login. */
export class WorkspaceProvisioning {
 constructor(private readonly pool:Pool,private readonly socket:string){if(!socket.startsWith("/"))throw Error("WORKSPACE_PROVISIONING_CONFIGURATION_INVALID");}
 async creationDraft():Promise<WorkspaceCreationIntent>{
  const configured=catalog(),client=await this.pool.connect();let broken=false;
  try{
   await client.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");
   for(const slot of configured.slots){
    await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)",[slot.tenant_id]);
    const available=(await client.query<{available:boolean}>("SELECT vrx_control.workspace_provisioning_candidate($1,$2,$3,$4) AS available",[slot.tenant_id,slot.organization_id,slot.principal_id,slot.expected_generation])).rows[0]?.available;
    if(available!==true)continue;
    const bytes=canonical(process.env.VERAXIV_CONSOLE_ROOT_REQUEST_BIN,Buffer.from(JSON.stringify({schema_version:"1.0",tenant_id:slot.tenant_id,principal_id:slot.principal_id,expected_generation:slot.expected_generation,idempotency_key:`workspace-${randomUUID()}`})),4096);
    await client.query("COMMIT");return Object.freeze({tenantId:slot.tenant_id,principalId:slot.principal_id,organizationId:slot.organization_id,catalogDigest:configured.digest,draft:bytes.toString("utf8"),digest:digest(bytes)});
   }
   throw Error("WORKSPACE_PROVISIONING_CAPACITY_UNAVAILABLE");
  }catch(error){try{await client.query("ROLLBACK");}catch{broken=true;}throw error;}finally{client.release(broken);}
 }
 private admitted(intent:WorkspaceCreationIntent){
  if(!intent||Object.keys(intent).length!==6||typeof intent.draft!=="string")throw Error("WORKSPACE_CREATION_UNCONFIRMED");
  const configured=catalog(),bytes=canonical(process.env.VERAXIV_CONSOLE_ROOT_REQUEST_BIN,Buffer.from(intent.draft),4096),request=parse(bytes),slot=configured.slots.find(slot=>slot.tenant_id===intent.tenantId);
  if(configured.digest!==intent.catalogDigest||bytes.toString("utf8")!==intent.draft||digest(bytes)!==intent.digest||!slot||slot.principal_id!==intent.principalId||slot.organization_id!==intent.organizationId||request.tenant_id!==slot.tenant_id||request.principal_id!==slot.principal_id||request.expected_generation!==slot.expected_generation)throw Error("WORKSPACE_CREATION_UNCONFIRMED");return request;
 }
 /** A timeout is never retried. Only the exact current original-creator signed
  * request can confirm an ambiguous outcome. */
 async confirmation(intent:WorkspaceCreationIntent,issuer:string,subject:string){
  const request=this.admitted(intent),client=await this.pool.connect();let broken=false;
  try{
   await client.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)",[intent.tenantId]);
   const root=(await client.query<{root:Record<string,unknown>|null}>("SELECT vrx_control.console_root_candidate($1,$2) AS root",[intent.tenantId,intent.principalId])).rows[0]?.root;
   if(!root||root.root_ordinal!==0||root.organization_id!==intent.organizationId||root.identity_generation!==Number(request.expected_generation)+1)throw Error("WORKSPACE_CREATION_UNCONFIRMED");
   const reference=await verifyConsoleRootReference(intent.tenantId,intent.principalId,issuer,subject,root),witness=(root.witness as Record<string,unknown>)?.payload as Record<string,unknown>;
   if(!witness||witness.kind!=="console-root-bootstrap"||witness.request_digest!==intent.digest||canonicalJson(witness.request)!==intent.draft||typeof witness.event_id!=="string")throw Error("WORKSPACE_CREATION_UNCONFIRMED");
   await client.query("COMMIT");return Object.freeze({tenantId:intent.tenantId,principalId:intent.principalId,organizationId:intent.organizationId,eventId:witness.event_id,rootDigest:reference.digest,identityGeneration:root.identity_generation,verification:"CURRENT_NATIVE_VERIFIED_FIRST_OWNER",workloadAuthority:"NOT_GRANTED"});
  }catch(error){try{await client.query("ROLLBACK");}catch{broken=true;}throw error;}finally{client.release(broken);}
 }
 async submit(token:string,intent:WorkspaceCreationIntent,issuer:string,subject:string){
  const request=this.admitted(intent);if(typeof token!=="string"||token.length>16384||!/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token))throw Error("WORKSPACE_CREATION_UNCONFIRMED");
  const frame=Buffer.from(`Provisioning-Caller: Bearer ${token}\n${JSON.stringify({schema_version:"1.0",operation:"provision-first-owner",body:request})}`);let reply:Record<string,unknown>|undefined;
  try{reply=parse(await queryProvisioning(this.socket,frame));}catch{/* No repeat mutation. Exact independent readback below is required. */}finally{frame.fill(0);}
  const confirmed=await this.confirmation(intent,issuer,subject);
  if(reply){const data=reply.data as Record<string,unknown>;if(reply.status!==200||!data||data.tenant_id!==confirmed.tenantId||data.principal_id!==confirmed.principalId||data.event_id!==confirmed.eventId||data.root_digest!==confirmed.rootDigest||data.identity_generation!==confirmed.identityGeneration||data.workload_authority!=="NOT_GRANTED")throw Error("WORKSPACE_CREATION_UNCONFIRMED");}return confirmed;
 }
}
