import {randomUUID} from "node:crypto";
import type {Pool} from "pg";
import type {TrustedControlContext} from "./policy-lifecycle.js";
import {canonicalOwnershipProposal,verifyConsoleOwnership} from "./console-ownership-native.js";
import {verifyConsoleRootReference} from "./console-access-verification.js";
import {canonicalJson} from "./decision-inventory.js";
import {rejectDuplicateJsonKeys} from "./strict-json.js";
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
function authorize(actor:TrustedControlContext){if(!id.test(actor.tenantId)||!id.test(actor.principalId)||!actor.roles.has("access_admin")||!actor.roles.has("console_reader"))throw new Error("FORBIDDEN");}
type Candidate={transfer_id:string;owner_principal_id:string;target_principal_id:string;target_organization_id:string;target_identity_issuer:string;target_identity_subject:string;
 previous_ordinal:string;previous_root_digest:string;previous_generation:string;approval_valid_until:string;status:string;version:string;proposal_witness:unknown;acceptance_witness:unknown|null;
 owner_root:Record<string,unknown>|null;target_root:Record<string,unknown>|null;target_current:boolean;reader_overlap:boolean};
export class ConsoleOwnershipAdministration {
 private readonly webOrigin?:string;
 constructor(private readonly pool:Pool,private readonly issuer:string,webOrigin?:string){
  const parsed=new URL(issuer);if(parsed.protocol!=="https:"||parsed.username||parsed.password||parsed.hash||parsed.search)throw new Error("CONSOLE_OWNERSHIP_CONFIGURATION_INVALID");
  if(webOrigin){const web=new URL(webOrigin);if((web.protocol!=="https:"&&!(web.protocol==="http:"&&["localhost","127.0.0.1","[::1]"].includes(web.hostname)))||web.username||web.password||web.hash||web.search||web.pathname!=="/")throw new Error("CONSOLE_OWNERSHIP_CONFIGURATION_INVALID");this.webOrigin=web.origin;}
 }
 private async records(tenant:string,after:string|null,transfer:string|null){
  const client=await this.pool.connect();let broken=false;
  try{
   await client.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)",[tenant]);
   const rows=(await client.query<Candidate>("SELECT * FROM vrx_control.console_ownership_transfer_candidates($1,$2,$3)",[tenant,after,transfer])).rows;
   if(rows.length>26)throw new Error("CONSOLE_OWNERSHIP_UNVERIFIED");let previous=after??"";const records=[];
   for(const row of rows){
    if(!id.test(row.transfer_id)||row.transfer_id<=previous||(transfer!==null&&row.transfer_id!==transfer)
      ||![row.owner_principal_id,row.target_principal_id,row.target_organization_id].every(value=>id.test(value))||row.target_identity_issuer!==this.issuer
      ||!["pending","accepted"].includes(row.status)||typeof row.target_current!=="boolean"||typeof row.reader_overlap!=="boolean")throw new Error("CONSOLE_OWNERSHIP_UNVERIFIED");previous=row.transfer_id;
    const origin=await verifyConsoleOwnership(tenant,row.transfer_id,row.proposal_witness),proposal=origin.proposal as Record<string,unknown>;
    if(origin.operation!=="PROPOSE"||origin.owner_principal_id!==row.owner_principal_id||origin.target_organization_id!==row.target_organization_id
      ||proposal.target_principal_id!==row.target_principal_id||proposal.target_identity_issuer!==row.target_identity_issuer||proposal.target_identity_subject!==row.target_identity_subject
      ||origin.previous_ordinal!==Number(row.previous_ordinal)||proposal.expected_root_digest!==row.previous_root_digest||origin.previous_generation!==Number(row.previous_generation)
      ||origin.authentication_valid_until!==row.approval_valid_until)throw new Error("CONSOLE_OWNERSHIP_UNVERIFIED");
    let accepted:Readonly<Record<string,unknown>>|undefined;
    if(row.status==="pending"){
     if(Number(row.version)!==1||row.acceptance_witness!==null)throw new Error("CONSOLE_OWNERSHIP_UNVERIFIED");
    }else{
     accepted=await verifyConsoleOwnership(tenant,row.transfer_id,row.acceptance_witness);
     if(Number(row.version)!==2||accepted.operation!=="ACCEPT"||accepted.owner_principal_id!==row.owner_principal_id||accepted.target_organization_id!==row.target_organization_id
      ||canonicalJson(accepted.proposal)!==canonicalJson(proposal)||canonicalJson(accepted.approval)!==canonicalJson(row.proposal_witness))throw new Error("CONSOLE_OWNERSHIP_UNVERIFIED");
    }
    let ownerCurrent=false,generationCurrent=false,targetIsCurrentOwner=false;
    if(row.owner_root!==null){
     const root=row.owner_root;if(typeof root.identity_issuer!=="string"||typeof root.identity_subject!=="string")throw new Error("CONSOLE_OWNERSHIP_UNVERIFIED");
     const reference=await verifyConsoleRootReference(tenant,row.owner_principal_id,root.identity_issuer,root.identity_subject,root);
     ownerCurrent=reference.digest===row.previous_root_digest&&root.identity_issuer===origin.owner_identity_issuer&&root.identity_subject===origin.owner_identity_subject&&root.root_ordinal===Number(row.previous_ordinal);
     generationCurrent=root.identity_generation===Number(row.previous_generation);
    }
    if(accepted&&row.target_root!==null){
     const root=row.target_root;if(typeof root.identity_issuer!=="string"||typeof root.identity_subject!=="string")throw new Error("CONSOLE_OWNERSHIP_UNVERIFIED");
     await verifyConsoleRootReference(tenant,row.target_principal_id,root.identity_issuer,root.identity_subject,root);
     const chain=root.witness as Record<string,unknown>;
     targetIsCurrentOwner=root.root_ordinal===accepted.ordinal&&root.identity_issuer===row.target_identity_issuer&&root.identity_subject===row.target_identity_subject
      &&Array.isArray(chain?.transfers)&&canonicalJson(chain.transfers.at(-1))===canonicalJson(row.acceptance_witness);
    }
    const acceptance=this.webOrigin?new URL("/setup/ownership",this.webOrigin):null;
    if(acceptance){acceptance.searchParams.set("workspace",tenant);acceptance.searchParams.set("transfer",row.transfer_id);}
    records.push(Object.freeze({tenantId:tenant,transferId:row.transfer_id,ownerPrincipalId:row.owner_principal_id,targetPrincipalId:row.target_principal_id,targetOrganizationId:row.target_organization_id,
     recipientIssuer:row.target_identity_issuer,recipientSubject:row.target_identity_subject,status:row.status.toUpperCase(),approvalValidUntil:row.approval_valid_until,
     previousOrdinal:Number(row.previous_ordinal),ownerCurrent,generationCurrent,targetCurrent:row.target_current,readerOverlap:row.reader_overlap,targetIsCurrentOwner,
     expired:Date.parse(row.approval_valid_until)<=Date.now(),acceptanceUrl:acceptance?.href??null,workloadAuthority:"NOT_GRANTED_BY_OWNERSHIP",
     verification:"NATIVE_VERIFIED_ADMINISTRATIVE_FACT",proposal:row.proposal_witness,acceptance:row.acceptance_witness}));
   }
   await client.query("COMMIT");return records;
  }catch(error){try{await client.query("ROLLBACK");}catch{broken=true;}throw error;}finally{client.release(broken);}
 }
 /** Internal original-recipient lookup. The browser must authenticate the
  * returned original identity before releasing any details or requesting MFA. */
 async recipientContext(tenant:string,transfer:string){
  if(!id.test(tenant)||!id.test(transfer))throw new Error("CONSOLE_OWNERSHIP_UNAVAILABLE");
  const records=await this.records(tenant,null,transfer);if(records.length!==1)throw new Error("CONSOLE_OWNERSHIP_UNAVAILABLE");return records[0]!;
 }
 async inventory(actor:TrustedControlContext,cursor?:string){
  authorize(actor);let after:string|null=null;
  if(cursor!==undefined){try{
   if(!/^[A-Za-z0-9_-]{1,2048}$/.test(cursor))throw Error();const bytes=Buffer.from(cursor,"base64url");if(bytes.toString("base64url")!==cursor)throw Error();
   const source=new TextDecoder("utf-8",{fatal:true}).decode(bytes);rejectDuplicateJsonKeys(source);const value=JSON.parse(source);
   if(!value||Array.isArray(value)||Object.keys(value).length!==3||value.tenantId!==actor.tenantId||typeof value.after!=="string"||!id.test(value.after)
    ||!Number.isSafeInteger(value.expiresAt)||value.expiresAt<=Date.now()||value.expiresAt>Date.now()+300000)throw Error();after=value.after;
  }catch{throw new Error("INVALID_OWNERSHIP_CURSOR");}}
  const records=await this.records(actor.tenantId,after,null),page=records.slice(0,25);
  return Object.freeze({tenantId:actor.tenantId,source:"CURRENT_PAGE",limit:25,records:page,nextCursor:records.length>25?Buffer.from(JSON.stringify({tenantId:actor.tenantId,after:page[24]!.transferId,expiresAt:Date.now()+300000})).toString("base64url"):null});
 }
 async proposalDraft(actor:TrustedControlContext,input:Record<string,unknown>){
  authorize(actor);if(Object.keys(input).length!==1||typeof input.target_principal_id!=="string"||!id.test(input.target_principal_id)||input.target_principal_id===actor.principalId)throw new Error("INVALID_CONSOLE_OWNERSHIP");
  const client=await this.pool.connect();let broken=false;
  try{
   await client.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)",[actor.tenantId]);
   const root=(await client.query<{root:Record<string,unknown>|null}>("SELECT vrx_control.console_root_candidate($1,$2) AS root",[actor.tenantId,actor.principalId])).rows[0]?.root;
   if(!root||typeof root.identity_issuer!=="string"||typeof root.identity_subject!=="string"||!Number.isSafeInteger(root.root_ordinal)||Number(root.root_ordinal)>=64)throw new Error("CONSOLE_OWNERSHIP_UNAVAILABLE");
   const reference=await verifyConsoleRootReference(actor.tenantId,actor.principalId,root.identity_issuer,root.identity_subject,root);
   const target=(await client.query<{organization_id:string;identity_subject:string;identity_generation:string;reader_overlap:boolean}>("SELECT * FROM vrx_control.console_ownership_target_candidate($1,$2,$3)",[actor.tenantId,input.target_principal_id,this.issuer])).rows[0];
   if(!target||target.reader_overlap||Number(target.identity_generation)!==root.identity_generation)throw new Error("CONSOLE_OWNERSHIP_TARGET_UNAVAILABLE");
   await client.query("COMMIT");
   return canonicalOwnershipProposal(actor,{schema_version:"1.0",tenant_id:actor.tenantId,transfer_id:`transfer-${randomUUID()}`,target_principal_id:input.target_principal_id,
    target_identity_issuer:this.issuer,target_identity_subject:target.identity_subject,expected_root_ordinal:root.root_ordinal,expected_root_digest:reference.digest,
    expected_generation:Number(target.identity_generation),idempotency_key:`transfer-${randomUUID()}`});
  }catch(error){try{await client.query("ROLLBACK");}catch{broken=true;}throw error;}finally{client.release(broken);}
 }
}
