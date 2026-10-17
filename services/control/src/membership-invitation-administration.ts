import {randomUUID} from "node:crypto";
import type {Pool} from "pg";
import type {TrustedControlContext} from "./policy-lifecycle.js";
import {canonicalInvitationDraft,verifyMembershipInvitation} from "./membership-invitation-native.js";
import {verifyConsoleRootReference} from "./console-access-verification.js";
import {rejectDuplicateJsonKeys} from "./strict-json.js";
const id=/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
function authorize(actor:TrustedControlContext){if(!id.test(actor.tenantId)||!id.test(actor.principalId)||!actor.roles.has("access_admin")||!actor.roles.has("console_reader"))throw new Error("FORBIDDEN");}
type Candidate={invitation_id:string;organization_id:string;principal_id:string;owner_principal_id:string;recipient_issuer:string;recipient_subject:string;status:string;version:string;expires_at:string;origin_witness:unknown;transition_witness:unknown|null;owner_root:unknown|null};
export class MembershipInvitationAdministration {
 private readonly webOrigin?:string;
 constructor(private readonly pool:Pool,private readonly issuer:string,webOrigin?:string){const parsed=new URL(issuer);if(parsed.protocol!=="https:"||parsed.search||parsed.hash||parsed.username||parsed.password)throw new Error("MEMBERSHIP_INVITATION_CONFIGURATION_INVALID");
  if(webOrigin){const web=new URL(webOrigin);if((web.protocol!=="https:"&&!(web.protocol==="http:"&&["localhost","127.0.0.1","[::1]"].includes(web.hostname)))||web.username||web.password||web.search||web.hash||web.pathname!=="/")throw new Error("MEMBERSHIP_INVITATION_CONFIGURATION_INVALID");this.webOrigin=web.origin;}
 }
 /** Internal recipient lookup. Selectors are never authenticated identity. The
  * browser layer must match original IdP subject before releasing this result. */
 async recipientContext(tenant:string,invitationId:string){
  if(!id.test(tenant)||!id.test(invitationId))throw new Error("MEMBERSHIP_INVITATION_UNAVAILABLE");
  const client=await this.pool.connect();let broken=false;
  try{
   await client.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)",[tenant]);
   const row=(await client.query<Candidate&{membership_current:boolean}>("SELECT * FROM vrx_control.recipient_invitation_candidate($1,$2)",[tenant,invitationId])).rows[0];
   if(!row||row.invitation_id!==invitationId||!id.test(row.organization_id)||!id.test(row.principal_id)||!id.test(row.owner_principal_id)||row.recipient_issuer!==this.issuer
    ||!["pending","accepted","revoked"].includes(row.status)||typeof row.membership_current!=="boolean")throw new Error("MEMBERSHIP_INVITATION_UNAVAILABLE");
   const origin=await verifyMembershipInvitation(tenant,invitationId,row.origin_witness),invitation=origin.invitation as Record<string,unknown>;
   if(origin.operation!=="CREATE"||origin.owner_principal_id!==row.owner_principal_id||invitation.organization_id!==row.organization_id||invitation.principal_id!==row.principal_id
     ||invitation.recipient_issuer!==row.recipient_issuer||invitation.recipient_subject!==row.recipient_subject||invitation.expires_at!==row.expires_at)throw new Error("MEMBERSHIP_INVITATION_UNVERIFIED");
   if(row.status==="pending"){
    if(Number(row.version)!==1||row.transition_witness!==null)throw new Error("MEMBERSHIP_INVITATION_UNVERIFIED");
   }else{
    const transition=await verifyMembershipInvitation(tenant,invitationId,row.transition_witness),original=transition.invitation as Record<string,unknown>;
    if(Number(row.version)!==2||transition.version!==2||transition.operation!==(row.status==="accepted"?"ACCEPT":"REVOKE")||transition.owner_root_digest!==origin.owner_root_digest
     ||Object.keys(invitation).some(field=>original[field]!==invitation[field]))throw new Error("MEMBERSHIP_INVITATION_UNVERIFIED");
   }
   let ownerCurrent=false;
   if(row.owner_root!==null){
    if(typeof row.owner_root!=="object"||Array.isArray(row.owner_root))throw new Error("MEMBERSHIP_INVITATION_UNVERIFIED");const root=row.owner_root as Record<string,unknown>;
    if(typeof root.identity_issuer!=="string"||typeof root.identity_subject!=="string")throw new Error("MEMBERSHIP_INVITATION_UNVERIFIED");
    const reference=await verifyConsoleRootReference(tenant,row.owner_principal_id,root.identity_issuer,root.identity_subject,root);
    ownerCurrent=reference.digest===origin.owner_root_digest&&root.identity_issuer===origin.authentication_issuer&&root.identity_subject===origin.authentication_subject;
   }
   await client.query("COMMIT");
   return Object.freeze({tenantId:tenant,invitationId,organizationId:row.organization_id,principalId:row.principal_id,recipientIssuer:row.recipient_issuer,recipientSubject:row.recipient_subject,
    status:row.status.toUpperCase(),expiresAt:row.expires_at,ownerCurrent,membershipCurrent:row.membership_current,expired:Date.parse(row.expires_at)<=Date.now(),
    origin:row.origin_witness,transition:row.transition_witness,consoleAccess:"NOT_GRANTED_BY_INVITATION",workloadAuthority:"NOT_GRANTED_BY_INVITATION"});
  }catch(error){try{await client.query("ROLLBACK");}catch{broken=true;}throw error;}finally{client.release(broken);}
 }
 async inventory(actor:TrustedControlContext,cursor?:string){
  authorize(actor);let after:string|null=null;
  if(cursor!==undefined){
   try{
    if(!/^[A-Za-z0-9_-]{1,2048}$/.test(cursor))throw Error();const bytes=Buffer.from(cursor,"base64url");if(bytes.toString("base64url")!==cursor)throw Error();
    const source=new TextDecoder("utf-8",{fatal:true}).decode(bytes);rejectDuplicateJsonKeys(source);const value=JSON.parse(source);
    if(!value||Array.isArray(value)||Object.keys(value).length!==3||value.tenantId!==actor.tenantId||typeof value.after!=="string"||!id.test(value.after)
     ||!Number.isSafeInteger(value.expiresAt)||value.expiresAt<=Date.now()||value.expiresAt>Date.now()+300000)throw Error();after=value.after;
   }catch{throw new Error("INVALID_INVITATION_CURSOR");}
  }
  const client=await this.pool.connect();let broken=false;
  try{
   await client.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)",[actor.tenantId]);
   const rows=(await client.query<Candidate>("SELECT * FROM vrx_control.workspace_invitation_candidates($1,$2)",[actor.tenantId,after])).rows;
   if(rows.length>26)throw new Error("MEMBERSHIP_INVITATION_UNVERIFIED");
   let previous=after??"";const records=[];
   for(const row of rows){
    if(!id.test(row.invitation_id)||row.invitation_id<=previous||!id.test(row.organization_id)||!id.test(row.principal_id)||!id.test(row.owner_principal_id)
      ||!["pending","accepted","revoked"].includes(row.status)||!Number.isFinite(Date.parse(row.expires_at)))throw new Error("MEMBERSHIP_INVITATION_UNVERIFIED");previous=row.invitation_id;
    const origin=await verifyMembershipInvitation(actor.tenantId,row.invitation_id,row.origin_witness);
    const invitation=origin.invitation as Record<string,unknown>;
    if(origin.operation!=="CREATE"||origin.version!==1||origin.owner_principal_id!==row.owner_principal_id||invitation.organization_id!==row.organization_id
      ||invitation.principal_id!==row.principal_id||invitation.recipient_issuer!==row.recipient_issuer||invitation.recipient_subject!==row.recipient_subject||invitation.expires_at!==row.expires_at)
      throw new Error("MEMBERSHIP_INVITATION_UNVERIFIED");
    if(row.status==="pending"){
     if(Number(row.version)!==1||row.transition_witness!==null)throw new Error("MEMBERSHIP_INVITATION_UNVERIFIED");
    }else{
     const transition=await verifyMembershipInvitation(actor.tenantId,row.invitation_id,row.transition_witness);
     const target=transition.invitation as Record<string,unknown>;
     if(Number(row.version)!==2||transition.version!==2||transition.operation!==(row.status==="accepted"?"ACCEPT":"REVOKE")
      ||transition.owner_principal_id!==origin.owner_principal_id||transition.owner_root_digest!==origin.owner_root_digest
      ||Object.keys(invitation).some(field=>target[field]!==invitation[field]))throw new Error("MEMBERSHIP_INVITATION_UNVERIFIED");
    }
    let currentOwner=false;
    if(row.owner_root!==null){
     if(typeof row.owner_root!=="object"||Array.isArray(row.owner_root))throw new Error("MEMBERSHIP_INVITATION_UNVERIFIED");const root=row.owner_root as Record<string,unknown>;
     if(typeof root.identity_issuer!=="string"||typeof root.identity_subject!=="string")throw new Error("MEMBERSHIP_INVITATION_UNVERIFIED");
     const reference=await verifyConsoleRootReference(actor.tenantId,row.owner_principal_id,root.identity_issuer,root.identity_subject,root);
     currentOwner=reference.digest===origin.owner_root_digest&&root.identity_issuer===origin.authentication_issuer&&root.identity_subject===origin.authentication_subject;
    }
    const acceptance=this.webOrigin?new URL("/setup/invitation",this.webOrigin):null;
    if(acceptance){acceptance.searchParams.set("workspace",actor.tenantId);acceptance.searchParams.set("invitation",row.invitation_id);}
    records.push(Object.freeze({invitationId:row.invitation_id,organizationId:row.organization_id,principalId:row.principal_id,ownerPrincipalId:row.owner_principal_id,acceptanceUrl:acceptance?.href??null,
     recipientIssuer:row.recipient_issuer,recipientSubject:row.recipient_subject,status:row.status.toUpperCase(),version:Number(row.version),expiresAt:row.expires_at,
     ownerCurrent:currentOwner,expired:Date.parse(row.expires_at)<=Date.now(),consoleAccess:"NOT_GRANTED_BY_INVITATION",workloadAuthority:"NOT_GRANTED_BY_INVITATION",
     verification:"NATIVE_VERIFIED_ADMINISTRATIVE_FACT",origin:row.origin_witness,transition:row.transition_witness}));
   }
   await client.query("COMMIT");const page=records.slice(0,25);
   return Object.freeze({tenantId:actor.tenantId,source:"CURRENT_PAGE",limit:25,records:page,nextCursor:records.length>25?Buffer.from(JSON.stringify({tenantId:actor.tenantId,after:page[24]!.invitationId,expiresAt:Date.now()+300000})).toString("base64url"):null});
  }catch(error){try{await client.query("ROLLBACK");}catch{broken=true;}throw error;}finally{client.release(broken);}
 }
 async createDraft(actor:TrustedControlContext,input:Record<string,unknown>){
  authorize(actor);
  if(Object.keys(input).length!==4||typeof input.organization_id!=="string"||!id.test(input.organization_id)||typeof input.principal_id!=="string"||!id.test(input.principal_id)
    ||typeof input.recipient_subject!=="string"||!input.recipient_subject||input.recipient_subject.length>512||/[\u0000-\u001f\u007f]/.test(input.recipient_subject)
    ||!Number.isSafeInteger(input.lifetime_minutes)||Number(input.lifetime_minutes)<1||Number(input.lifetime_minutes)>10080)throw new Error("INVALID_MEMBERSHIP_INVITATION");
  const client=await this.pool.connect();let broken=false;
  try{
   await client.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)",[actor.tenantId]);
   const row=(await client.query<{identity_generation:string|null}>("SELECT vrx_control.invitation_creation_context($1,$2) AS identity_generation",[actor.tenantId,input.organization_id])).rows[0];
   if(!row||!Number.isSafeInteger(Number(row.identity_generation))||Number(row.identity_generation)<1)throw new Error("MEMBERSHIP_INVITATION_TARGET_UNAVAILABLE");
   await client.query("COMMIT");
   return canonicalInvitationDraft(actor,"create-membership-invitation",{schema_version:"1.0",tenant_id:actor.tenantId,organization_id:input.organization_id,principal_id:input.principal_id,
    invitation_id:`invite-${randomUUID()}`,recipient_issuer:this.issuer,recipient_subject:input.recipient_subject,expected_generation:Number(row.identity_generation),
    expires_at:new Date((Math.floor(Date.now()/1000)+Number(input.lifetime_minutes)*60)*1000).toISOString(),idempotency_key:`invite-${randomUUID()}`});
  }catch(error){try{await client.query("ROLLBACK");}catch{broken=true;}throw error;}finally{client.release(broken);}
 }
 async revokeDraft(actor:TrustedControlContext,input:Record<string,unknown>){
  authorize(actor);if(Object.keys(input).length!==1||typeof input.invitation_id!=="string"||!id.test(input.invitation_id))throw new Error("INVALID_MEMBERSHIP_INVITATION");
  // Native authority rechecks the immutable origin/current owner/version at
  // mutation. This closed draft itself grants no revocation capability.
  return canonicalInvitationDraft(actor,"revoke-membership-invitation",{schema_version:"1.0",tenant_id:actor.tenantId,invitation_id:input.invitation_id,expected_version:1,idempotency_key:`revoke-invite-${randomUUID()}`});
 }
}
