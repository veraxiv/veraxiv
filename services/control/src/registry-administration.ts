import {verifyBillingCheckoutResolution} from './billing-checkout-resolution-native.js';
import {createHash} from "node:crypto";
import {queryRegistry} from "./identity-transport.js";
import {rejectDuplicateJsonKeys} from "./strict-json.js";
import type {BrowserRegistryIntent,BrowserInvitationIntent,BrowserOwnershipIntent,BrowserRetirementConfirmation} from "./browser-session-store.js";
import {verifyConsoleAccessWitnesses} from "./console-access-verification.js";
import {verifyRuntimeConfiguration} from "./runtime-configuration-native.js";
import {verifyChannelReviewerChange} from './channel-reviewer-native.js';
import {verifyMembershipInvitation} from "./membership-invitation-native.js";
import {verifyConsoleOwnership} from "./console-ownership-native.js";
import {verifyBillingPortalAuthorization} from './billing-portal-native.js';
import {verifyBillingAccountBinding} from "./billing-account-native.js";
import {canonicalJson} from "./decision-inventory.js";
import {verifyOrganizationRetirement} from "./organization-retirement-native.js";
/** Incoming ownership consent has its own original-identity session namespace.
 * This only confirms the recorded native transition; it mints no browser session. */
export async function submitOwnershipAcceptance(token:string,intent:BrowserOwnershipIntent):Promise<void>{
  const socket=process.env.VERAXIV_IDENTITY_WORKLOAD_SOCKET;
  if(intent.stage!=="ACCEPT"||!socket?.startsWith("/")||!/^[A-Za-z0-9._~-]{1,16384}$/.test(token)
    ||`sha256:${createHash("sha256").update(intent.draft).digest("hex")}`!==intent.digest)throw new Error("CONSOLE_OWNERSHIP_UNCONFIRMED");
  rejectDuplicateJsonKeys(intent.draft);const body=JSON.parse(intent.draft);
  if(Object.keys(body).length!==5||body.tenant_id!==intent.tenantId||body.transfer_id!==intent.transferId||body.expected_version!==1)throw new Error("CONSOLE_OWNERSHIP_UNCONFIRMED");
  const frame=Buffer.from(`Human-Admin: Bearer ${token}\n${JSON.stringify({schema_version:"1.0",operation:"accept-console-ownership",body})}`);
  try{
    const raw=await queryRegistry(socket,frame),source=new TextDecoder("utf-8",{fatal:true}).decode(raw);rejectDuplicateJsonKeys(source);const result=JSON.parse(source);
    if(result.status!==200||Object.keys(result.data??{}).length!==9||result.data.tenant_id!==intent.tenantId||result.data.transfer_id!==intent.transferId||result.data.principal_id!==intent.principalId
      ||result.data.status!=="ACCEPTED"||result.data.workload_authority!=="NOT_GRANTED")throw new Error("CONSOLE_OWNERSHIP_UNCONFIRMED");
    const witness=await verifyConsoleOwnership(intent.tenantId,intent.transferId,result.data.witness),proposal=witness.proposal as Record<string,unknown>;
    if(witness.operation!=="ACCEPT"||witness.event_id!==result.data.event_id||witness.request_digest!==intent.digest||witness.authentication_subject!==intent.recipientSubject
      ||proposal.target_identity_subject!==intent.recipientSubject||proposal.target_principal_id!==intent.principalId||witness.ordinal!==result.data.root_ordinal)throw new Error("CONSOLE_OWNERSHIP_UNCONFIRMED");
  }catch{throw new Error("CONSOLE_OWNERSHIP_UNCONFIRMED");}finally{frame.fill(0);}
}
/** Pre-membership recipient path. It cannot mint a console session or role. */
export async function submitInvitationAcceptance(token:string,intent:BrowserInvitationIntent):Promise<void>{
  const socket=process.env.VERAXIV_IDENTITY_WORKLOAD_SOCKET;
  if(intent.stage!=="ACCEPT"||!socket?.startsWith("/")||!/^[A-Za-z0-9._~-]{1,16384}$/.test(token)
    ||`sha256:${createHash("sha256").update(intent.draft).digest("hex")}`!==intent.digest)throw new Error("MEMBERSHIP_INVITATION_UNCONFIRMED");
  rejectDuplicateJsonKeys(intent.draft);const body=JSON.parse(intent.draft);
  if(Object.keys(body).length!==5||body.tenant_id!==intent.tenantId||body.invitation_id!==intent.invitationId||body.expected_version!==1)throw new Error("MEMBERSHIP_INVITATION_UNCONFIRMED");
  const frame=Buffer.from(`Human-Admin: Bearer ${token}\n${JSON.stringify({schema_version:"1.0",operation:"accept-membership-invitation",body})}`);
  try{
    const raw=await queryRegistry(socket,frame),source=new TextDecoder("utf-8",{fatal:true}).decode(raw);rejectDuplicateJsonKeys(source);const result=JSON.parse(source);
    if(result.status!==200||Object.keys(result.data??{}).length!==9||result.data.tenant_id!==intent.tenantId||result.data.invitation_id!==intent.invitationId||result.data.principal_id!==intent.principalId
      ||result.data.status!=="ACCEPTED"||result.data.console_access!=="NOT_GRANTED"||result.data.workload_authority!=="NOT_GRANTED")throw new Error("MEMBERSHIP_INVITATION_UNCONFIRMED");
    const witness=await verifyMembershipInvitation(intent.tenantId,intent.invitationId,result.data.witness),invitation=witness.invitation as Record<string,unknown>;
    if(witness.operation!=="ACCEPT"||witness.event_id!==result.data.event_id||witness.request_digest!==intent.digest||witness.authentication_subject!==intent.recipientSubject
      ||invitation.recipient_subject!==intent.recipientSubject||invitation.principal_id!==intent.principalId)throw new Error("MEMBERSHIP_INVITATION_UNCONFIRMED");
  }catch{throw new Error("MEMBERSHIP_INVITATION_UNCONFIRMED");}finally{frame.fill(0);}
}

/** Original fresh MFA token travels only to the checked native workload peer.
 * Unconfirmed responses never trigger another mutation. */
export async function submitRegistryChange(token:string,intent:BrowserRegistryIntent):Promise<void|BrowserRetirementConfirmation> {
  if(intent.operation==='authorize-billing-checkout'||intent.operation==='inspect-billing-checkout')throw Error('BILLING_CHECKOUT_DISPATCH_UNAVAILABLE');
  const socket=process.env.VERAXIV_IDENTITY_WORKLOAD_SOCKET;
  if(!socket?.startsWith("/") || !/^[A-Za-z0-9._~-]{1,16384}$/.test(token)
    || `sha256:${createHash("sha256").update(intent.draft).digest("hex")}`!==intent.digest)throw new Error("REGISTRY_CHANGE_UNCONFIRMED");
  rejectDuplicateJsonKeys(intent.draft);
  const body=JSON.parse(intent.draft);
  if(body.tenant_id!==intent.tenantId)throw new Error("REGISTRY_CHANGE_UNCONFIRMED");
  const frame=Buffer.from(`Human-Admin: Bearer ${token}\n${JSON.stringify({schema_version:"1.0",operation:intent.operation,body})}`);
  try {
    const raw=await queryRegistry(socket,frame);
    const source=new TextDecoder("utf-8",{fatal:true}).decode(raw);rejectDuplicateJsonKeys(source);
    const result=JSON.parse(source);
    if(intent.operation==='change-channel-reviewer'){
      if(result.status!==200||!result.data||typeof result.data!=='object'||Array.isArray(result.data)||Object.keys(result.data).length!==2)throw Error('REGISTRY_CHANGE_UNCONFIRMED');
      const facts=await verifyChannelReviewerChange(intent.tenantId,result.data);
      if(facts.actor_principal_id!==intent.principalId||facts.request_digest!==intent.digest||facts.revision!==body.expected_revision+1||canonicalJson(facts.change)!==intent.draft)throw Error('REGISTRY_CHANGE_UNCONFIRMED');
      return;
    }
    if(result.status!==200 || result.data?.tenant_id!==intent.tenantId || typeof result.data.event_id!=="string"
      || (intent.operation==="enroll" && (result.data.binding_id!==body.binding.binding_id || result.data.instance_id!==body.instance.instance_id))
      || (intent.operation==="revoke" && (result.data.target_kind!==body.target_kind || result.data.target_id!==body.target_id)))throw new Error("REGISTRY_CHANGE_UNCONFIRMED");
    if(intent.operation==="authorize-billing-portal"){
      if(Object.keys(result.data).length!==6||result.data.status!=="PORTAL_AUTHORIZED"||result.data.commercial_authority!=="NONE"||result.data.account_id!==body.account_id)throw Error("REGISTRY_CHANGE_UNCONFIRMED");
      const facts=await verifyBillingPortalAuthorization(intent.tenantId,body.account_id,result.data.witness);
      if(facts.actor_principal_id!==intent.principalId||facts.request_digest!==intent.digest||facts.event_id!==result.data.event_id||facts.profile_digest!==body.expected_profile_digest||facts.binding_event_id!==body.expected_binding_event_id||canonicalJson(facts.request)!==intent.draft)throw Error("REGISTRY_CHANGE_UNCONFIRMED");
      return;
    }
    if(intent.operation==='resolve-billing-checkout'){
      if(Object.keys(result.data).length!==6||result.data.status!=='CHECKOUT_RESOLVED_NO_PURCHASE'||result.data.commercial_authority!=='NONE'||typeof result.data.account_id!=='string')throw Error('REGISTRY_CHANGE_UNCONFIRMED');
      const facts=await verifyBillingCheckoutResolution(intent.tenantId,result.data.account_id,result.data.witness);
      if(facts.actor_principal_id!==intent.principalId||facts.request_digest!==intent.digest||facts.event_id!==result.data.event_id||facts.observation_event_id!==body.observation_event_id||facts.observation_digest!==body.expected_observation_digest||canonicalJson(facts.request)!==intent.draft)throw Error('REGISTRY_CHANGE_UNCONFIRMED');return;
    }
    if(intent.operation==="configure-billing-account"||intent.operation==="bind-billing-checkout"){
      if(Object.keys(result.data).length!==6||result.data.status!=="BOUND_PENDING_RECONCILIATION"||result.data.commercial_authority!=="NONE"||typeof result.data.account_id!=="string")throw new Error("REGISTRY_CHANGE_UNCONFIRMED");
      const facts=await verifyBillingAccountBinding(intent.tenantId,result.data.account_id,result.data.witness);
      if(facts.actor_principal_id!==intent.principalId||facts.request_digest!==intent.digest||facts.event_id!==result.data.event_id||(intent.operation==="configure-billing-account"?facts.profile_digest!==body.expected_profile_digest:facts.observation_event_id!==body.observation_event_id||facts.observation_digest!==body.expected_observation_digest)||canonicalJson(facts.request)!==intent.draft)throw new Error("REGISTRY_CHANGE_UNCONFIRMED");
      return;
    }
    if(intent.operation==="retire-organization"){
      const data=result.data;if(Object.keys(data).length!==10||data.organization_id!==body.organization_id||data.status!=="REVOKED"||data.version!==body.expected_version+1)throw new Error("REGISTRY_CHANGE_UNCONFIRMED");
      const facts=await verifyOrganizationRetirement(intent.tenantId,body.organization_id,data.witness);
      if(facts.actor_principal_id!==intent.principalId||facts.event_id!==data.event_id||facts.request_digest!==intent.digest||facts.version!==data.version||facts.identity_generation!==data.identity_generation||facts.revoked_principals!==data.revoked_principals
        ||canonicalJson(facts.request)!==intent.draft||`sha256:${createHash('sha256').update(canonicalJson(data.witness)).digest('hex')}`!==data.witness_digest)throw new Error("REGISTRY_CHANGE_UNCONFIRMED");
      return Object.freeze({tenantId:intent.tenantId,organizationId:body.organization_id,actorPrincipalId:intent.principalId,draft:intent.draft,digest:intent.digest,witnessDigest:data.witness_digest,witness:Object.freeze(data.witness)});
    }
    if(intent.operation==="propose-console-ownership"){
      if(Object.keys(result.data).length!==9||result.data.transfer_id!==body.transfer_id||result.data.principal_id!==body.target_principal_id
        ||result.data.status!=="PENDING"||result.data.root_ordinal!==body.expected_root_ordinal||result.data.workload_authority!=="NOT_GRANTED")throw new Error("REGISTRY_CHANGE_UNCONFIRMED");
      const witness=await verifyConsoleOwnership(intent.tenantId,body.transfer_id,result.data.witness);
      if(witness.operation!=="PROPOSE"||witness.owner_principal_id!==intent.principalId||witness.event_id!==result.data.event_id||witness.request_digest!==intent.digest
        ||canonicalJson(witness.proposal)!==canonicalJson(body))throw new Error("REGISTRY_CHANGE_UNCONFIRMED");
    }
    if(intent.operation==="configure-runtime"){
      if(Object.keys(result.data).length!==7||result.data.profile_id!==body.profile_id||result.data.revision!==body.expected_revision+1
        ||result.data.applied_status!=="NOT_CONFIRMED")throw new Error("REGISTRY_CHANGE_UNCONFIRMED");
      const witness=await verifyRuntimeConfiguration(intent.tenantId,body.profile_id,result.data.desired_witness);
      if(witness.actor_principal_id!==intent.principalId||witness.event_id!==result.data.event_id||witness.request_digest!==intent.digest
        ||witness.revision!==result.data.revision||witness.previous_revision!==body.expected_revision
        ||witness.profile_digest!==body.expected_profile_digest)throw new Error("REGISTRY_CHANGE_UNCONFIRMED");
    }
    if(intent.operation==="create-membership-invitation"||intent.operation==="revoke-membership-invitation"){
      if(Object.keys(result.data).length!==9||result.data.invitation_id!==body.invitation_id||result.data.console_access!=="NOT_GRANTED"||result.data.workload_authority!=="NOT_GRANTED")throw new Error("REGISTRY_CHANGE_UNCONFIRMED");
      const witness=await verifyMembershipInvitation(intent.tenantId,body.invitation_id,result.data.witness);
      const invitation=witness.invitation as Record<string,unknown>;
      if(witness.owner_principal_id!==intent.principalId||witness.request_digest!==intent.digest||witness.event_id!==result.data.event_id
        ||witness.operation!==(intent.operation==="create-membership-invitation"?"CREATE":"REVOKE")||result.data.principal_id!==invitation.principal_id
        ||result.data.status!==(intent.operation==="create-membership-invitation"?"PENDING":"REVOKED"))throw new Error("REGISTRY_CHANGE_UNCONFIRMED");
      if(intent.operation==="create-membership-invitation"&&Object.keys(body).some(field=>body[field]!==invitation[field]))throw new Error("REGISTRY_CHANGE_UNCONFIRMED");
    }
    if(intent.operation==="grant-role"||intent.operation==="revoke-role"){
      if(result.data.principal_id!==body.principal_id||result.data.role!==body.role
        ||result.data.operation!==(intent.operation==="grant-role"?"GRANT":"REVOKE"))throw new Error("REGISTRY_CHANGE_UNCONFIRMED");
      const witnesses=await verifyConsoleAccessWitnesses(intent.tenantId,body.principal_id,result.data.witnesses);
      const last=witnesses[witnesses.length-1];
      if(!last||last.event_id!==result.data.event_id||last.actor_principal_id!==intent.principalId||last.request_digest!==intent.digest
        ||last.role!==body.role||last.previous_grant!==body.expected_grant||last.operation!==result.data.operation
        ||last.grant_ordinal!==(intent.operation==="grant-role"?body.expected_ordinal+1:body.expected_ordinal)
        ||(intent.operation==="grant-role"&&last.grant_expires_at!==body.expires_at)
        ||last.next_grant!==(intent.operation==="grant-role"?body.grant_id:"NONE"))throw new Error("REGISTRY_CHANGE_UNCONFIRMED");
    }
  } catch {throw new Error("REGISTRY_CHANGE_UNCONFIRMED");}
  finally {frame.fill(0);}
}
