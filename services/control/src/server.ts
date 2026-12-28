import type {BrowserClientRoutes} from './browser-client-routes.js';
import {decodeWire} from '@veraxiv/sdk';
import {genericPublicationIdentity} from './generic-connections-native.js';
import type {AgentConfigurationService} from "./agent-configuration.js";
import type {BillingCheckoutResolutionAdministration} from './billing-checkout-resolution-administration.js';
import type {BillingCheckoutInspection} from './billing-checkout-inspection.js';
import type {BillingCheckoutBindingAdministration} from "./billing-checkout-binding-administration.js";
import type {BillingCheckoutAdministration} from './billing-checkout-administration.js';
import type {BillingCheckoutDispatcher} from './billing-checkout-dispatch.js';
import type {FleetRolloutInventory} from './fleet-rollout-inventory.js';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import {TextDecoder} from "node:util";
import type { PolicyLifecycle, PolicyRecord, TrustedControlContext } from "./policy-lifecycle.js";
import type { OperationalConsoleService } from "./operations.js";
import type { DecisionInventoryService } from "./decision-inventory.js";
import type { ScimProvisioningService } from "./scim.js";
import { ActionProposalError, type ActionProposalService } from "./action-proposals.js";
import type { FleetPolicyDistributionService } from "./fleet-policy.js";
import type {FleetInstallationInventory} from "./fleet-installation-inventory.js";
import type {FleetInstallationSubmission} from "./fleet-installation-submission.js";
import type {OrganizationRetirementAdministration} from './organization-retirement-administration.js';
import type { PrivacySettingsService } from "./privacy-settings.js";
import type { ApprovalChannelWebhookService } from "./approval-integrations.js";
import type {ConsoleAccessAdministration} from "./console-access-administration.js";
import type {RuntimeConfigurationAdministration} from "./runtime-configuration-administration.js";
import type {ChannelReviewerAdministration} from './channel-reviewer-administration.js';
import type {AdvisoryEvidenceService} from './advisory-evidence.js';
import type {AdvisorySummaryService} from "./advisory-summary.js";
import { beginControlTelemetry, type ControlTelemetrySink } from "./telemetry.js";
import {rejectDuplicateJsonKeys} from "./strict-json.js";
import {inventoryPosition,inventoryPage} from "./inventory-position.js";
import type {MembershipInvitationAdministration} from "./membership-invitation-administration.js";
import type {ConsoleOwnershipAdministration} from "./console-ownership-administration.js";
export {rejectDuplicateJsonKeys} from "./strict-json.js";

import type {BillingPortalDispatcher} from './billing-portal-dispatch.js';
import type {BillingAccountAdministration} from "./billing-account-administration.js";
import {previewAgentOpenApiImport,previewOpenApiImport} from "./operation-import-preview.js";
import {prepareAgentOpenApiImport,prepareOpenApiImport} from "./operation-import-preview.js";
import type {PostgresOperationImportDraftStore} from "./operation-import-drafts.js";
import {prepareOperationPackActivation} from "./operation-import-activation.js";
import {SAAS_PLANNING_CATALOG} from "./saas-planning-catalog.js";
import type {GenericAgentConfigurationService} from "./generic-agent-configuration.js";
import {genericProblem} from './generic-api-problem.js';
import type {GenericRuntimeService} from './generic-runtime-native.js';
import type {TaskCapabilityRoutes} from './task-capability-routes.js';
import type {IsolatedTaskRoutes} from './isolated-task-routes.js';

export interface ControlAuthenticator {
  /** Verify session/token using configured issuer/audience and load tenant roles from server state. */
  authenticate(request: IncomingMessage): Promise<TrustedControlContext>;
  /** Handle explicitly allowlisted login/logout routes before protected API authentication. */
  handlePublic?(request: IncomingMessage, response: ServerResponse): Promise<boolean>;
}

const MAX_BODY = 1_048_576;
const json = (response: ServerResponse, status: number, value: unknown) => {
  response.writeHead(status, { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", "x-content-type-options": "nosniff" });
  response.end(JSON.stringify(value));
};
function policyView(record: PolicyRecord) {
  return {
    id: record.id,
    version: record.version,
    stage: record.stage,
    test_digest: record.testEvidence?.digest,
    simulation: record.simulation && { digest: record.simulation.digest, case_count: record.simulation.caseCount, changes: record.simulation.changes },
    review_digest: record.reviewDigest,
    bundle_digest: record.bundle?.digest,
    activation_generation: record.activationGeneration,
  };
}
async function body(request: IncomingMessage,maximum=MAX_BODY): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    size += bytes.length;
    if (size > maximum) throw new Error("BODY_TOO_LARGE");
    chunks.push(bytes);
  }
  let raw: string;
  try {raw = new TextDecoder("utf-8",{fatal:true}).decode(Buffer.concat(chunks));}
  catch {throw new Error("INVALID_BODY");}
  rejectDuplicateJsonKeys(raw);
  const value: unknown = JSON.parse(raw);
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("INVALID_BODY");
  return value as Record<string, unknown>;
}


function statusFor(error: unknown) {
  const message = error instanceof Error ? error.message : "INTERNAL_ERROR";
  if(message==='MCP_ADMIN_UNAVAILABLE'||message==='MCP_ADMIN_OUTCOME_UNKNOWN'||message==='CONNECTIONS_OUTCOME_UNKNOWN')return 503;
  if(message==="CONFIGURATION_CREDENTIAL_REJECTED")return 401;
  if(message==="CONFIGURATION_IDEMPOTENCY_CONFLICT")return 409;
  if(message.startsWith("CONFIGURATION_")||message==="DELEGATION_SCOPE_VIOLATION")return message.endsWith("UNAVAILABLE")?503:400;
  if(message==="INVALID_INVENTORY_CURSOR")return 400;
  if(message==="INVENTORY_UNAVAILABLE")return 503;
  if(message==='CHANNEL_REVIEWER_UNAVAILABLE'||message==='CHANNEL_REVIEWER_UNVERIFIED')return 503;
  if(message === "EVIDENCE_HISTORY_UNAVAILABLE" || message === "EVIDENCE_UNAVAILABLE")return 503;
  if(message === "INVALID_EVIDENCE_CURSOR")return 400;
  if(message === "INVALID_ACTION_HISTORY_CURSOR")return 400;
  if(message === "ACTION_HISTORY_UNAVAILABLE")return 503;
  if(message === "APPROVAL_DELIVERY_HISTORY_UNAVAILABLE")return 503;
  if(["CONSOLE_ACCESS_UNAVAILABLE","CONSOLE_ACCESS_UNVERIFIED","CONSOLE_ACCESS_TARGET_UNAVAILABLE"].includes(message))return 503;
  if(message==="CONSOLE_ACCESS_STATE_CHANGED")return 409;
  if(["RUNTIME_CONFIGURATION_UNAVAILABLE","RUNTIME_CONFIGURATION_UNVERIFIED"].includes(message))return 503;
  if(message==="RUNTIME_HEALTH_UNAVAILABLE")return 503;
  if(message==="ADVISORY_UNAVAILABLE")return 503;
  if(message==="ADVISORY_SOURCE_CHANGED")return 409;
  if(["MEMBERSHIP_INVITATION_UNAVAILABLE","MEMBERSHIP_INVITATION_UNVERIFIED"].includes(message))return 503;
  if(message==="MEMBERSHIP_INVITATION_TARGET_UNAVAILABLE")return 409;
  if(["CONSOLE_OWNERSHIP_UNAVAILABLE","CONSOLE_OWNERSHIP_UNVERIFIED"].includes(message))return 503;
  if(message==="CONSOLE_OWNERSHIP_TARGET_UNAVAILABLE")return 409;
  if(message==='INITIAL_CHOICE_PROVIDER_UNAVAILABLE'||message==='INITIAL_CONTRACT_REDACTION_CONTEXT_UNAVAILABLE'||message==='FLEET_ROLLOUT_UNVERIFIED'||message==='ORGANIZATION_RETIREMENT_UNAVAILABLE'||message==='ORGANIZATION_RETIREMENT_UNVERIFIED')return 503;
  if(["BILLING_ACCOUNT_UNAVAILABLE","BILLING_ACCOUNT_UNVERIFIED","BILLING_ACCOUNT_PROFILES_UNAVAILABLE","BILLING_AUTHORITY_UNAVAILABLE"].includes(message))return 503;
  if(["BILLING_ACCOUNT_PROFILE_CHANGED","BILLING_ACCOUNT_BINDING_ALREADY_EXISTS"].includes(message))return 409;
  if(message==="BILLING_ACCOUNT_INVALID")return 400;
  if(["BILLING_PROVIDER_UNAVAILABLE","BILLING_ACCOUNT_MISMATCH","BILLING_PORTAL_NOT_CONFIGURED","BILLING_PORTAL_UNAVAILABLE","BILLING_PORTAL_UNVERIFIED","BILLING_PORTAL_OUTCOME_UNAVAILABLE","BILLING_PORTAL_SECRET_UNAVAILABLE","BILLING_PORTAL_DISPATCH_UNCONFIRMED"].includes(message))return 503;
  if(message==="BILLING_PORTAL_CONTEXT_CHANGED")return 409;
  if(['BILLING_CHECKOUT_CONTEXT_CHANGED','BILLING_CHECKOUT_ACCOUNT_EXISTS'].includes(message))return 409;
  if(['BILLING_CHECKOUT_INSPECTION_UNAVAILABLE','BILLING_CHECKOUT_INSPECTION_UNCONFIRMED','BILLING_COLLECTOR_UNAVAILABLE','BILLING_CHECKOUT_NOT_CONFIGURED','BILLING_CHECKOUT_UNAVAILABLE','BILLING_CHECKOUT_UNVERIFIED','BILLING_CHECKOUT_OUTCOME_UNAVAILABLE','BILLING_CHECKOUT_PROFILES_UNAVAILABLE','BILLING_CHECKOUT_SECRET_UNAVAILABLE','BILLING_CHECKOUT_DISPATCH_UNCONFIRMED'].includes(message))return 503;
  if(['BILLING_CHECKOUT_RESOLUTION_INVALID','BILLING_CHECKOUT_READ_INVALID','BILLING_CHECKOUT_INSPECTION_INVALID','BILLING_CHECKOUT_BINDING_INVALID','BILLING_CHECKOUT_INVALID','BILLING_CHECKOUT_OUTCOME_INVALID','BILLING_CHECKOUT_PROFILE_INVALID','BILLING_CHECKOUT_CONTEXT_INVALID'].includes(message))return 400;
  if(message==="BILLING_PORTAL_INVALID")return 400;
  if(message==="REVIEW_CONTEXT_UNAVAILABLE")return 503;
  if(["WORKSPACE_DIRECTORY_UNAVAILABLE","WORKSPACE_DIRECTORY_CAPACITY","REGISTRY_STEP_UP_UNAVAILABLE","APPROVAL_STEP_UP_UNAVAILABLE"].includes(message))return 503;
  if (["LIFECYCLE_ANALYTICS_UNAVAILABLE","FLEET_OVERVIEW_UNAVAILABLE","INCIDENT_TIMELINE_UNAVAILABLE","INCIDENT_EXPORT_UNAVAILABLE","IDENTITY_HISTORY_UNAVAILABLE","IDENTITY_HISTORY_INVALID","INTEGRATION_USAGE_UNAVAILABLE","ENROLLMENT_DRAFT_UNAVAILABLE","REGISTRY_DRAFT_UNAVAILABLE"].includes(message)) return 503;
  if (message === "FLEET_OFFER_CONTEXT_CHANGED") return 409;
  if (message === "FORBIDDEN" || message === "PRIVACY_ADMIN_REQUIRED" || message === "CSRF_ORIGIN_INVALID") return 403;
  if (message === "IMPORT_TARGET_SCOPE_VIOLATION") return 403;
  if (message === "NOT_FOUND" || message === "POLICY_NOT_ACTIVE") return 404;
  if (message === "IMPORT_IDEMPOTENCY_CONFLICT") return 409;
  if (message === "OPERATION_IMPORT_DRAFT_UNAVAILABLE" || message === "OPERATION_IMPORT_DRAFT_CORRUPT"
    || message.startsWith("OPERATION_IMPORT_DRAFT_STORAGE_")) return 503;
  if (message === "BODY_TOO_LARGE") return 413;
  if (message === "IMPORT_DRAFT_TOO_LARGE" || message === "IMPORT_DRAFT_CAPACITY") return 413;
  if (message.startsWith("IMPORT_")) return 400;
  if (message === "INVALID_BODY" || message.startsWith("INVALID_") || message.includes("_REQUIRED")) return 400;
  if (message.includes("CONFLICT") || message.includes("IMMUTABLE") || message === "ACTION_ALREADY_IMPORTED" || message === "INVALID_TRANSITION" || message === "PIN_MISMATCH") return 409;
  if (message === "SIGNER_UNAVAILABLE" || message === "DISTRIBUTION_CORRUPT" || message === "DECISION_NOT_CONFIGURED" || message === "DECISION_UNAVAILABLE" || message === "DECISION_EVALUATION_UNAVAILABLE" || message === "EVALUATION_TRUST_UNAVAILABLE") return 503;
  return 422;
}

/** Build the control HTTP boundary. Authentication is mandatory and exclusively host-provided. */
/** Never persist a request's own authentication proof in agent-authored v2
 * policy/spec/action data, even when it is hidden in a schema-valid string. */
async function v2Body(request:IncomingMessage,limit?:number){
 const value=await body(request,limit);const authorization=request.headers.authorization;
 if(typeof authorization==='string'&&authorization.startsWith('Bearer ')&&JSON.stringify(value).includes(authorization.slice(7)))throw Error('INVALID_INPUT');
 return value;
}
export function createControlServer(lifecycle: PolicyLifecycle, auth: ControlAuthenticator, operations?: OperationalConsoleService, models?: DecisionInventoryService, scim?:ScimProvisioningService,proposals?:ActionProposalService,fleetPolicy?:FleetPolicyDistributionService,privacy?:PrivacySettingsService,approvalWebhooks?:ApprovalChannelWebhookService,telemetry?:ControlTelemetrySink,consoleAccess?:ConsoleAccessAdministration,runtimeConfiguration?:RuntimeConfigurationAdministration,advisory?:AdvisorySummaryService,evidenceReview?:AdvisoryEvidenceService,invitations?:MembershipInvitationAdministration,ownership?:ConsoleOwnershipAdministration,fleetInstallations?:FleetInstallationInventory,fleetInstallationSubmission?:FleetInstallationSubmission,organizationRetirement?:OrganizationRetirementAdministration,fleetRollout?:FleetRolloutInventory,billingAccounts?:BillingAccountAdministration,billingPortal?:BillingPortalDispatcher,billingCheckouts?:BillingCheckoutAdministration,billingCheckout?:BillingCheckoutDispatcher,billingCheckoutBinding?:BillingCheckoutBindingAdministration,billingCheckoutInspection?:BillingCheckoutInspection,billingCheckoutResolution?:BillingCheckoutResolutionAdministration,channelReviewers?:ChannelReviewerAdministration,agentConfiguration?:AgentConfigurationService,operationImportDrafts?:PostgresOperationImportDraftStore,genericAgentConfiguration?:GenericAgentConfigurationService,genericRuntime?:GenericRuntimeService,browserClients:BrowserClientRoutes|undefined=undefined,taskCapabilities:TaskCapabilityRoutes|undefined=undefined,isolatedTasks:IsolatedTaskRoutes|undefined=undefined):Server {
  if (!auth || typeof auth.authenticate !== "function") throw new Error("AUTHENTICATOR_REQUIRED");
  return createServer(async (request, response) => {
    let telemetryTenantId: string | undefined;
    const finishTelemetry = beginControlTelemetry(request, telemetry);
    response.once("finish", () => finishTelemetry(response.statusCode, telemetryTenantId));
    try {
      if (approvalWebhooks && await approvalWebhooks.handle(request, response)) return;
      if (scim && await scim.handle(request, response)) return;
      if (isolatedTasks && await isolatedTasks.handle(request,response)) return;
      if (taskCapabilities && await taskCapabilities.handle(request,response)) return;
      if (auth.handlePublic && await auth.handlePublic(request, response)) return;
      if(browserClients&&await browserClients.handle(request,response))return;
      const pathname = new URL(request.url ?? "/", "http://control.invalid").pathname;
      if(pathname==='/v2/actions'||pathname.startsWith('/v2/actions/')){
        const refuse=(code:string)=>{const p=genericProblem(code,request.method??'GET');return json(response,p.status,p.value);};
        if(!genericRuntime)return refuse('GENERIC_RUNTIME_UNAVAILABLE');
        const url=new URL(request.url??'/', 'http://control.invalid');if(url.search)return refuse('UNEXPECTED_SELECTOR');
        const match=/^\/v2\/actions\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})(?:\/(evaluate|execute|receipt|approval-requests))?$/.exec(pathname);
        if(request.method==='GET'){
          if(!match||match[2]&&match[2]!=='receipt')return refuse('NOT_FOUND');
          if(request.headers['transfer-encoding']||request.headers['content-length']&&request.headers['content-length']!=='0')return refuse('UNEXPECTED_BODY');
          return json(response,200,await genericRuntime.action(request,match[2]==='receipt'?'action-receipt':'action-inspect',{schema_version:'2.0',action_id:match[1]}));
        }
        if(request.method!=='POST')return refuse('NOT_FOUND');
        if(request.headers['content-type']?.split(';')[0]!=='application/json')return refuse('INVALID_CONTENT_TYPE');
        const input=await v2Body(request);
        if(pathname==='/v2/actions')return json(response,200,await genericRuntime.action(request,'action-propose',input));
        if(match?.[2]==='approval-requests'){if(input.action_id!==match[1])return refuse('INVALID_INPUT');return json(response,201,await genericRuntime.approvalRequest(request,input));}
        if(!match?.[2]||match[2]==='receipt')return refuse('NOT_FOUND');if(input.action_id!==match[1])return refuse('INVALID_INPUT');
        return json(response,200,await genericRuntime.action(request,match[2]==='execute'?'action-execute':'action-evaluate',input));
      }
      if(pathname==='/v2/tasks'||pathname.startsWith('/v2/tasks/')){
        const refuse=(code:string)=>{const p=genericProblem(code,request.method??'GET');return json(response,p.status,p.value);};
        if(!genericRuntime)return refuse('GENERIC_RUNTIME_UNAVAILABLE');
        const url=new URL(request.url??'/', 'http://control.invalid');
        const match=/^\/v2\/tasks\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})(\/revocations)?$/.exec(pathname);
        if(request.method==='GET'){
          if(!match||match[2]||url.searchParams.getAll('digest').length!==1||[...url.searchParams.keys()].some(k=>k!=='digest'))return refuse('INVALID_INPUT');
          if(request.headers['transfer-encoding']||request.headers['content-length']&&request.headers['content-length']!=='0')return refuse('UNEXPECTED_BODY');
          return json(response,200,await genericRuntime.task(request,'task-inspect',{schema_version:'2.0',task_ref:{id:match[1],digest:url.searchParams.get('digest')}}));
        }
        if(request.method!=='POST')return refuse('NOT_FOUND');
        if(url.search)return refuse('UNEXPECTED_SELECTOR');
        if(request.headers['content-type']?.split(';')[0]!=='application/json')return refuse('INVALID_CONTENT_TYPE');
        const input=await v2Body(request,98304);
        if(pathname==='/v2/tasks')return json(response,200,await genericRuntime.task(request,'task-register',input));
        if(match?.[2]){
          if((input.task_ref as {id?:unknown})?.id!==match[1])return refuse('INVALID_INPUT');
          return json(response,200,await genericRuntime.task(request,'task-revoke',input));
        }
        return refuse('NOT_FOUND');
      }
      if(['/v2/capabilities','/v2/connections','/v2/operations','/v2/task-drafts','/v2/operation-imports'].some(p=>pathname===p||pathname.startsWith(p+'/'))){
        const reject=(error:string)=>{const p=genericProblem(error,request.method??'GET');return json(response,p.status,p.value);};
        if(!genericAgentConfiguration)return reject('CONFIGURATION_UNAVAILABLE');
        if(new URL(request.url??'/', 'http://control.invalid').search)return reject('UNEXPECTED_SELECTOR');
        const identity=await genericAgentConfiguration.authenticate(request);telemetryTenantId=identity.tenantId;
        const method=request.method??'GET';
        if(method==='GET'&&(request.headers['transfer-encoding']||request.headers['content-length']&&request.headers['content-length']!=='0'))return reject('UNEXPECTED_BODY');
        if(method==='POST'&&request.headers['content-type']?.split(';')[0]!=='application/json')return reject('INVALID_CONTENT_TYPE');
        if(pathname==='/v2/capabilities'&&method==='GET')return json(response,200,await genericAgentConfiguration.catalog(identity));
        const connection=/^\/v2\/connections\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})$/.exec(pathname);
        if(connection&&method==='GET')return json(response,200,await genericAgentConfiguration.inspectConnection(identity,connection[1]!));
        const connectionCheck=/^\/v2\/connections\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/checks$/.exec(pathname);
        if(connectionCheck&&method==='POST'){
          let input;try{input=decodeWire('generic-connection-check-request',Buffer.from(JSON.stringify(await v2Body(request,16384))));}catch{return reject('INVALID_INPUT');}if(input.connection_ref.id!==connectionCheck[1])return reject('INVALID_INPUT');
          return json(response,200,await genericAgentConfiguration.checkConnection(identity,input));
        }
        if(pathname==='/v2/operation-imports'&&method==='POST'){
          if(!operationImportDrafts)return reject('OPERATION_IMPORT_DRAFT_UNAVAILABLE');
          let input;try{input=decodeWire('generic-operation-import-request',Buffer.from(JSON.stringify(await v2Body(request,1_052_672))));}catch{return reject('INVALID_INPUT');}
          const context=await genericAgentConfiguration.importContext(identity,input.connection_ref);
          const prepared=prepareOpenApiImport({tenantId:identity.tenantId,principalId:identity.principalId,roles:new Set(['policy_author'])},{spec:input.spec,connection_id:context.reference.id,origin:context.origin,authority_id:context.authority_id,account_id:context.account_id,credential_binding_id:context.credential_binding_id,publisher_id:context.publication.publisher_id});
          const saved=await operationImportDrafts.create({tenantId:identity.tenantId,principalId:identity.principalId,idempotencyKey:input.idempotency_key,binding:prepared.binding,result:prepared.result,guard:c=>genericAgentConfiguration.lockDraftAuthor(c,identity)});
          return json(response,201,{schema_version:'2.0',import_id:saved.import_id,connection_id:saved.connection_id,spec_digest:saved.spec_digest,status:saved.status,artifact:saved.result,publication_identity:context.publication,execution_authority:false});
        }
        const imported=/^\/v2\/operation-imports\/([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})$/.exec(pathname);
        if(imported&&method==='GET'){
          if(!operationImportDrafts)return reject('OPERATION_IMPORT_DRAFT_UNAVAILABLE');
          const saved=await operationImportDrafts.read(identity.tenantId,imported[1]!,identity.principalId);
          if(!saved||saved.connection_id!==identity.targetRef)return reject('NOT_FOUND');
          await genericAgentConfiguration.inspectConnection(identity,saved.connection_id);
          const publication=genericPublicationIdentity({tenantId:identity.tenantId,principalId:identity.principalId,roles:new Set(['console_reader'])});
          if(saved.result?.drafts.some(d=>d.definition.publisher_id!==publication.publisher_id))return reject('TARGET_CHANGED');
          return json(response,200,{schema_version:'2.0',import_id:saved.import_id,connection_id:saved.connection_id,spec_digest:saved.spec_digest,status:saved.status,artifact:saved.result,publication_identity:publication,execution_authority:false});
        }
        const operation=/^\/v2\/operations\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})$/.exec(pathname);
        if(operation&&method==='GET')return json(response,200,await genericAgentConfiguration.inspectOperation(identity,operation[1]!));
        if(pathname==='/v2/task-drafts'&&method==='POST')return json(response,200,await genericAgentConfiguration.submit(identity,await v2Body(request,98304)));
        const draft=/^\/v2\/task-drafts\/([a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})(\/tests)?$/.exec(pathname);
        if(draft&&(!draft[2]&&method==='GET'||draft[2]&&method==='POST')){
          if(draft[2]&&Object.keys(await v2Body(request,1024)).length)return reject('UNEXPECTED_BODY');
          return json(response,200,await genericAgentConfiguration.read(identity,draft[1]!,!!draft[2]));
        }
        return reject('NOT_FOUND');
      }
      if(pathname.startsWith("/v1/agent-configuration/")&&!pathname.startsWith("/v1/agent-configuration/credentials")){
        if(!agentConfiguration)return json(response,503,{error:"CONFIGURATION_UNAVAILABLE"});
        if(new URL(request.url??"/","http://control.invalid").search)return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        const identity=await agentConfiguration.authenticate(request);telemetryTenantId=identity.tenantId;
        const method=request.method??"GET";
        if(method==="GET"&&(request.headers['transfer-encoding']||request.headers['content-length']&&request.headers['content-length']!=="0"))return json(response,400,{error:"UNEXPECTED_BODY"});
        if(method==="POST"&&request.headers['content-type']?.split(';')[0]!=="application/json")return json(response,400,{error:"INVALID_CONTENT_TYPE"});
        if(pathname==="/v1/agent-configuration/capabilities"&&method==="GET")return json(response,200,await agentConfiguration.catalog(identity));
        if(pathname==="/v1/agent-configuration/drafts"&&method==="POST")return json(response,200,await agentConfiguration.submit(identity,await body(request,98304)));
        if(pathname==="/v1/agent-configuration/operations/import-preview"&&method==="POST"){
          const result=previewAgentOpenApiImport(identity,await body(request,6_300_000));
          if(Buffer.byteLength(JSON.stringify(result),"utf8")>MAX_BODY)return json(response,413,{error:"IMPORT_PREVIEW_TOO_LARGE"});
          return json(response,200,result);
        }
        if(pathname==="/v1/agent-configuration/operations/import-drafts"&&method==="POST"){
          if(!operationImportDrafts)return json(response,503,{error:"OPERATION_IMPORT_DRAFT_UNAVAILABLE"});
          const requestBody=await body(request,6_300_000);
          const {idempotency_key,...importInput}=requestBody;
          const prepared=prepareAgentOpenApiImport(identity,importInput);
          if(typeof idempotency_key!=="string")return json(response,400,{error:"IMPORT_REQUEST_INVALID"});
          if(Buffer.byteLength(JSON.stringify(prepared.result),"utf8")>MAX_BODY-8192)return json(response,413,{error:"IMPORT_DRAFT_TOO_LARGE"});
          return json(response,201,await operationImportDrafts.create({tenantId:identity.tenantId,principalId:identity.principalId,
            idempotencyKey:idempotency_key,binding:prepared.binding,result:prepared.result}));
        }
        const agentImportDraft=/^\/v1\/agent-configuration\/operations\/import-drafts\/([a-f0-9-]{36})$/.exec(pathname);
        if(agentImportDraft&&method==="GET"){
          if(!operationImportDrafts)return json(response,503,{error:"OPERATION_IMPORT_DRAFT_UNAVAILABLE"});
          const result=await operationImportDrafts.read(identity.tenantId,agentImportDraft[1]!);
          // A configuration key may read only imports bound to its configured
          // connection. Tenant isolation alone is too broad for a target-scoped key.
          return result&&result.connection_id===identity.targetRef?json(response,200,result):json(response,404,{error:"NOT_FOUND"});
        }
        if(pathname==="/v1/agent-configuration/delegation-proposals"&&method==="POST")return json(response,200,await agentConfiguration.proposeDelegation(identity,await body(request,16384)));
        if(pathname==="/v1/agent-configuration/root-grant-requests"&&method==="POST")return json(response,200,await agentConfiguration.requestRootGrant(identity,await body(request,16384)));
        const grantRequest=/^\/v1\/agent-configuration\/root-grant-requests\/([a-f0-9-]{36})$/.exec(pathname);
        if(grantRequest&&method==='GET')return json(response,200,await agentConfiguration.readRootGrantRequest(identity,grantRequest[1]!));
        const draft=/^\/v1\/agent-configuration\/drafts\/([a-f0-9-]{36})(?:\/(exercise))?$/.exec(pathname);
        if(draft&&((method==="GET"&&!draft[2])||(method==="POST"&&draft[2]==="exercise"))){
          if(method==="POST"&&Object.keys(await body(request,1024)).length)return json(response,400,{error:"CONFIGURATION_INVALID_INPUT"});
          return json(response,200,await agentConfiguration.read(identity,draft[1]!,Boolean(draft[2])));
        }
        return json(response,404,{error:"NOT_FOUND"});
      }
      if (pathname === "/v1/fleet/policy-distribution" && request.method === "GET") {
        if (new URL(request.url ?? "/", "http://control.invalid").search) return json(response, 400, { error: "UNEXPECTED_SELECTOR" });
        if (request.headers["content-length"] && request.headers["content-length"] !== "0" || request.headers["transfer-encoding"]) return json(response, 400, { error: "UNEXPECTED_BODY" });
        if (!fleetPolicy) return json(response, 503, { error: "FLEET_POLICY_UNAVAILABLE" });
        return json(response, 200, await fleetPolicy.active(request));
      }
      if (pathname === "/v1/fleet/privacy-policy" && request.method === "GET") {
        if (new URL(request.url ?? "/", "http://control.invalid").search) return json(response, 400, { error: "UNEXPECTED_SELECTOR" });
        if (request.headers["content-length"] && request.headers["content-length"] !== "0" || request.headers["transfer-encoding"]) return json(response, 400, { error: "UNEXPECTED_BODY" });
        if (!fleetPolicy) return json(response, 503, { error: "FLEET_POLICY_UNAVAILABLE" });
        return json(response, 200, await fleetPolicy.privacyPolicy(request));
      }
      if(pathname==="/v1/fleet/policy-installations"&&request.method==="POST"){
        if(new URL(request.url??"/","http://control.invalid").search)return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if(request.headers["content-type"]?.split(';')[0]!=="application/json")return json(response,400,{error:"INVALID_CONTENT_TYPE"});
        if(!fleetInstallationSubmission)return json(response,503,{error:"FLEET_INSTALLATION_UNAVAILABLE"});
        return json(response,200,await fleetInstallationSubmission.submit(request,await body(request,16384)));
      }
      if (pathname === "/v1/actions" && request.method === "POST") {
        if (!proposals) return json(response, 503, { error: "ACTION_PROPOSAL_NOT_CONFIGURED" });
        const result = await proposals.propose(request);
        return json(response, result.status, result.body);
      }
      if(pathname==='/v1/actions/normalize/azure-blob-publish'&&request.method==='POST'){
        const url=new URL(request.url??'/', 'http://control.invalid');
        if(url.search||request.url?.includes('?'))return json(response,400,{error:'UNEXPECTED_SELECTOR'});
        if(request.headers['content-type']?.split(';')[0]!=='application/json')return json(response,400,{error:'INVALID_CONTENT_TYPE'});
        if(!proposals)return json(response,503,{error:'NORMALIZER_UNAVAILABLE'});
        const result=await proposals.normalizeAzurePublication(request);return json(response,result.status,result.body);
      }
      if(pathname==='/v1/actions/normalize/github-merge'&&request.method==='POST'){
        if(new URL(request.url??'/', 'http://control.invalid').search||request.url?.includes('?'))return json(response,400,{error:'UNEXPECTED_SELECTOR'});
        if(request.headers['content-type']?.split(';')[0]!=='application/json')return json(response,400,{error:'INVALID_CONTENT_TYPE'});
        if(!proposals)return json(response,503,{error:'NORMALIZER_UNAVAILABLE'});
        const result=await proposals.normalizeGitHubMerge(request);return json(response,result.status,result.body);
      }
      if(pathname==='/v1/actions/normalize/github-new-release-tag'&&request.method==='POST'){
        if(new URL(request.url??'/', 'http://control.invalid').search)return json(response,400,{error:'UNEXPECTED_SELECTOR'});
        if(!proposals)return json(response,503,{error:'NORMALIZER_UNAVAILABLE'});
        const result=await proposals.normalizeGitHubReleaseTag(request);return json(response,result.status,result.body);
      }
      if(pathname==='/v1/actions/normalize/native-application-secret-read'&&request.method==='POST'){
        if(new URL(request.url??'/', 'http://control.invalid').search)return json(response,400,{error:'UNEXPECTED_SELECTOR'});
        if(!proposals)return json(response,503,{error:'NORMALIZER_UNAVAILABLE'});
        const result=await proposals.normalizeApplicationSecret(request);return json(response,result.status,result.body);
      }
      if(pathname==='/v1/actions/normalize/gcp-cloud-run-create'&&request.method==='POST'){
        if(new URL(request.url??'/', 'http://control.invalid').search)return json(response,400,{error:'UNEXPECTED_SELECTOR'});
        if(!proposals)return json(response,503,{error:'NORMALIZER_UNAVAILABLE'});
        const result=await proposals.normalizeCloudRunCreation(request);return json(response,result.status,result.body);
      }
      if(pathname==='/v1/actions/normalize/gcp-cloud-run-delete'&&request.method==='POST'){
        if(new URL(request.url??'/', 'http://control.invalid').search)return json(response,400,{error:'UNEXPECTED_SELECTOR'});
        if(!proposals)return json(response,503,{error:'NORMALIZER_UNAVAILABLE'});
        const result=await proposals.normalizeCloudRunDeletion(request);return json(response,result.status,result.body);
      }
      if(pathname==='/v1/actions/normalize/kubernetes-deployment-image'&&request.method==='POST'){
        if(new URL(request.url??'/', 'http://control.invalid').search)return json(response,400,{error:'UNEXPECTED_SELECTOR'});
        if(!proposals)return json(response,503,{error:'NORMALIZER_UNAVAILABLE'});
        const result=await proposals.normalizeKubernetes(request);return json(response,result.status,result.body);
      }
      if(pathname==='/v1/actions/normalize/postgres-destructive-sql'&&request.method==='POST'){
        if(new URL(request.url??'/', 'http://control.invalid').search)return json(response,400,{error:'UNEXPECTED_SELECTOR'});
        if(!proposals)return json(response,503,{error:'NORMALIZER_UNAVAILABLE'});
        const result=await proposals.normalizePostgres(request);return json(response,result.status,result.body);
      }
      const workloadEventsMatch = /^\/v1\/actions\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/events$/.exec(pathname);
      if (workloadEventsMatch && request.method === "GET") {
        const query = new URL(request.url ?? "/", "http://control.invalid").searchParams;
        if ([...query.keys()].some((key) => !["cursor", "limit"].includes(key))
          || query.getAll("cursor").length > 1 || query.getAll("limit").length > 1) {
          return json(response, 400, { error: "INVALID_SELECTOR" });
        }
        if (!proposals) return json(response, 503, { error: "ACTION_PROPOSAL_NOT_CONFIGURED" });
        const rawLimit = query.get("limit");
        const limit = rawLimit === null ? 100 : Number(rawLimit);
        if (rawLimit !== null && !/^[0-9]+$/.test(rawLimit)) return json(response, 400, { error: "INVALID_LIMIT" });
        return json(response, 200, await proposals.readEvents(request, workloadEventsMatch[1]!, query.get("cursor") ?? undefined, limit));
      }
      const workloadEvaluateMatch = /^\/v1\/actions\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/evaluate$/.exec(pathname);
      const workloadCollectCloudRunMatch = /^\/v1\/actions\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/collect-cloud-run-state$/.exec(pathname);
      if (workloadCollectCloudRunMatch && request.method === "POST") {
        if (!proposals) return json(response, 503, { error: "ACTION_PROPOSAL_NOT_CONFIGURED" });
        const result = await proposals.collectCloudRunState(request, workloadCollectCloudRunMatch[1]!);
        return json(response, result.status, result.body);
      }
      const workloadTaskReferenceMatch = /^\/v1\/actions\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/task-reference$/.exec(pathname);
      if (workloadTaskReferenceMatch && request.method === "POST") {
        if (new URL(request.url ?? "/", "http://control.invalid").search) return json(response, 400, { error: "UNEXPECTED_SELECTOR" });
        if (!proposals) return json(response, 503, { error: "ACTION_PROPOSAL_NOT_CONFIGURED" });
        const result = await proposals.registerTaskReference(request, workloadTaskReferenceMatch[1]!);
        return json(response, result.status, result.body);
      }
      if (workloadEvaluateMatch && request.method === "POST") {
        if (new URL(request.url ?? "/", "http://control.invalid").search) return json(response, 400, { error: "UNEXPECTED_SELECTOR" });
        if (!proposals) return json(response, 503, { error: "ACTION_PROPOSAL_NOT_CONFIGURED" });
        const result = await proposals.evaluate(request, workloadEvaluateMatch[1]!);
        return json(response, result.status, result.body);
      }
      const workloadExecuteMatch = /^\/v1\/actions\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/execute$/.exec(pathname);
      const workloadSecretReadMatch=/^\/v1\/actions\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/read-secret$/.exec(pathname);
      if(workloadSecretReadMatch&&request.method==='POST'){
        if(new URL(request.url??'/', 'http://control.invalid').search)return json(response,400,{error:'UNEXPECTED_SELECTOR'});
        if(!proposals)return json(response,503,{error:'SECRET_READ_UNAVAILABLE'});
        const cancellation=new AbortController();const cancel=()=>cancellation.abort();response.once('close',cancel);
        try{
          const value=await proposals.readApplicationSecret(request,workloadSecretReadMatch[1]!,cancellation.signal);
          if(response.destroyed){value.fill(0);return;}
          response.writeHead(200,{'Content-Type':'application/octet-stream','Content-Length':value.length,'Cache-Control':'no-store','Pragma':'no-cache','X-Content-Type-Options':'nosniff'});
          response.once('close',()=>value.fill(0));response.end(value,()=>value.fill(0));return;
        }finally{response.removeListener('close',cancel);}
      }
      if (workloadExecuteMatch && request.method === "POST") {
        if (!proposals) return json(response, 503, { error: "EXECUTION_GATEWAY_UNAVAILABLE" });
        const result = await proposals.execute(request, workloadExecuteMatch[1]!);
        return json(response, result.status, result.body);
      }
      const workloadApprovalMatch = /^\/v1\/actions\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/approvals$/.exec(pathname);
      if (workloadApprovalMatch && request.method === "POST") {
        if (!proposals) return json(response, 503, { error: "APPROVAL_GATEWAY_UNAVAILABLE" });
        const result = await proposals.approve(request, workloadApprovalMatch[1]!);
        return json(response, result.status, result.body);
      }
      const workloadReceiptMatch=/^\/v1\/actions\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/receipt$/.exec(pathname);
      if(workloadReceiptMatch && request.method==="GET") {
        if(new URL(request.url??"/","http://control.invalid").search)return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if(!proposals)return json(response,503,{error:"RECEIPT_UNAVAILABLE"});
        return json(response,200,await proposals.readReceipt(request,workloadReceiptMatch[1]!));
      }
      const workloadDecisionMatch = /^\/v1\/actions\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/decision$/.exec(pathname);
      if (workloadDecisionMatch && request.method === "GET") {
        if (new URL(request.url ?? "/", "http://control.invalid").search) return json(response, 400, { error: "UNEXPECTED_SELECTOR" });
        if (!proposals) return json(response, 503, { error: "ACTION_PROPOSAL_NOT_CONFIGURED" });
        return json(response, 200, await proposals.readDecision(request, workloadDecisionMatch[1]!));
      }
      const workloadActionMatch = /^\/v1\/actions\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})$/.exec(pathname);
      if (workloadActionMatch && request.method === "GET") {
        if (new URL(request.url ?? "/", "http://control.invalid").search) return json(response, 400, { error: "UNEXPECTED_SELECTOR" });
        if (!proposals) return json(response, 503, { error: "ACTION_PROPOSAL_NOT_CONFIGURED" });
        return json(response, 200, await proposals.readState(request, workloadActionMatch[1]!));
      }
      const actor = await auth.authenticate(request);
      telemetryTenantId = actor.tenantId;
      if(pathname==="/v1/operations/saas-planning-catalog"&&request.method==="GET"){
        if(new URL(request.url??"/","http://control.invalid").search)return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if(request.headers["transfer-encoding"]||request.headers["content-length"]&&request.headers["content-length"]!=="0")return json(response,400,{error:"UNEXPECTED_BODY"});
        if(!actor.roles.has("console_reader"))return json(response,403,{error:"FORBIDDEN"});
        return json(response,200,SAAS_PLANNING_CATALOG);
      }
      if(pathname==="/v1/operations/import-preview"&&request.method==="POST"){
        if(new URL(request.url??"/","http://control.invalid").search)return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if(request.headers["content-type"]?.split(";")[0]!=="application/json")return json(response,400,{error:"INVALID_CONTENT_TYPE"});
        return json(response,200,previewOpenApiImport(actor,await body(request,6_300_000)));
      }
      if(pathname==="/v1/operations/import-drafts"&&request.method==="POST"){
        if(new URL(request.url??"/","http://control.invalid").search)return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if(request.headers["content-type"]?.split(";")[0]!=="application/json")return json(response,400,{error:"INVALID_CONTENT_TYPE"});
        if(!operationImportDrafts)return json(response,503,{error:"OPERATION_IMPORT_DRAFT_UNAVAILABLE"});
        const requestBody=await body(request,6_300_000);
        const {idempotency_key,...importInput}=requestBody;
        const prepared=prepareOpenApiImport(actor,importInput);
        if(typeof idempotency_key!=="string")return json(response,400,{error:"IMPORT_REQUEST_INVALID"});
        if(Buffer.byteLength(JSON.stringify(prepared.result),"utf8")>MAX_BODY-8192)return json(response,413,{error:"IMPORT_DRAFT_TOO_LARGE"});
        return json(response,201,await operationImportDrafts.create({tenantId:actor.tenantId,principalId:actor.principalId,
          idempotencyKey:idempotency_key,binding:prepared.binding,result:prepared.result}));
      }
      const humanImportActivationPreview=/^\/v1\/operations\/import-drafts\/([a-f0-9-]{36})\/activation-preview$/.exec(pathname);
      if(humanImportActivationPreview&&request.method==="POST"){
        if(new URL(request.url??"/","http://control.invalid").search)return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if(request.headers["content-type"]?.split(";")[0]!=="application/json")return json(response,400,{error:"INVALID_CONTENT_TYPE"});
        if(!actor.roles.has("console_reader")||!actor.roles.has("policy_operator"))return json(response,403,{error:"FORBIDDEN"});
        if(!operationImportDrafts)return json(response,503,{error:"OPERATION_IMPORT_DRAFT_UNAVAILABLE"});
        const input=await body(request,4096);
        if(Object.keys(input).sort().join(",")!=="effect_reviewed,idempotency_key,operation_id,publisher_key_id,schema_reviewed"
          ||typeof input.publisher_key_id!=="string"||typeof input.idempotency_key!=="string"||typeof input.operation_id!=="string"
          ||input.schema_reviewed!==true||input.effect_reviewed!==true)return json(response,400,{error:"IMPORT_ACTIVATION_INVALID"});
        const saved=await operationImportDrafts.read(actor.tenantId,humanImportActivationPreview[1]!);
        if(!saved)return json(response,404,{error:"NOT_FOUND"});
        const activation=prepareOperationPackActivation(actor,saved,input.publisher_key_id,input.idempotency_key,undefined,input.operation_id,
          {schema_reviewed:true,effect_reviewed:true});
        return json(response,200,activation);
      }
      const humanImportDraft=/^\/v1\/operations\/import-drafts\/([a-f0-9-]{36})$/.exec(pathname);
      if(humanImportDraft&&request.method==="GET"){
        if(new URL(request.url??"/","http://control.invalid").search)return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if(request.headers["transfer-encoding"]||request.headers["content-length"]&&request.headers["content-length"]!=="0")return json(response,400,{error:"UNEXPECTED_BODY"});
        if(!actor.roles.has("policy_author"))return json(response,403,{error:"FORBIDDEN"});
        if(!operationImportDrafts)return json(response,503,{error:"OPERATION_IMPORT_DRAFT_UNAVAILABLE"});
        const result=await operationImportDrafts.read(actor.tenantId,humanImportDraft[1]!);
        return result?json(response,200,result):json(response,404,{error:"NOT_FOUND"});
      }
      if(pathname==="/v1/agent-configuration/credentials"&&request.method==="POST"){
        if(!agentConfiguration)return json(response,503,{error:"CONFIGURATION_UNAVAILABLE"});
        if(new URL(request.url??"/","http://control.invalid").search||request.headers['content-type']?.split(';')[0]!=="application/json")return json(response,400,{error:"CONFIGURATION_INVALID_INPUT"});
        return json(response,201,await agentConfiguration.issue(actor,await body(request,8192)));
      }
      const revokeConfiguration=/^\/v1\/agent-configuration\/credentials\/([a-f0-9-]{36})\/revoke$/.exec(pathname);
      if(revokeConfiguration&&request.method==="POST"){
        if(!agentConfiguration)return json(response,503,{error:"CONFIGURATION_UNAVAILABLE"});
        if(new URL(request.url??"/","http://control.invalid").search||request.headers['content-type']?.split(';')[0]!=="application/json")return json(response,400,{error:"CONFIGURATION_INVALID_INPUT"});
        if(Object.keys(await body(request,1024)).length)return json(response,400,{error:"CONFIGURATION_INVALID_INPUT"});
        return json(response,200,await agentConfiguration.revoke(actor,revokeConfiguration[1]!));
      }

      const method = request.method ?? "GET";
      if((pathname==="/v1/console/action-inventory"||pathname==="/v1/console/incident-inventory")&&method==="GET"){
        if(!operations)return json(response,503,{error:"OPERATIONAL_SERVICE_UNAVAILABLE"});
        const query=new URL(request.url??"/","http://control.invalid").searchParams;
        if([...query.keys()].some(key=>key!=="cursor")||query.getAll("cursor").length>1)return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        const kind=pathname==="/v1/console/action-inventory"?"actions":"incidents";
        const position=inventoryPosition(actor.tenantId,kind,new Date().toISOString(),query.get("cursor")??undefined);
        if(kind==="incidents")return json(response,200,{...inventoryPage(position,[await operations.incidentInventoryRows(actor,position.after)],row=>row.id),source:"CURRENT_INCIDENTS"});
        const [recorded,current]=await Promise.all([operations.actionInventoryRows(actor,position.after),proposals?.listConsoleInventory(actor,position.after)??[]]);
        return json(response,200,{...inventoryPage<{actionId:string}>(position,[recorded,current],row=>row.actionId),source:proposals?"RECORDED_SNAPSHOTS_AND_CURRENT_PROPOSALS":"RECORDED_SNAPSHOTS"});
      }
      const consoleActionMatch=/^\/v1\/console\/actions\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})$/.exec(pathname);
      if(consoleActionMatch&&method==="GET"){
        if(!operations)return json(response,503,{error:"OPERATIONAL_CONSOLE_UNAVAILABLE"});
        if(new URL(request.url??"/","http://control.invalid").search)return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        return json(response,200,await operations.action(actor,consoleActionMatch[1]!));
      }
      if((pathname==="/v1/integrations/local-model-health"||pathname==="/v1/integrations/model-health")&&method==="POST"){
        if(!advisory)return json(response,503,{error:"ADVISORY_UNAVAILABLE"});
        if(new URL(request.url??"/","http://control.invalid").search)return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        const input=await body(request);
        if(Object.keys(input).join(",")!=="profile_id"||typeof input.profile_id!=="string")return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        return json(response,200,await advisory.probeModel(actor,input.profile_id,pathname==="/v1/integrations/local-model-health"));
      }
      const evidenceReviewMatch=/^\/v1\/actions\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/advisory-evidence-review$/.exec(pathname);
      if(evidenceReviewMatch&&method==="POST"){
        if(!evidenceReview)return json(response,503,{error:"ADVISORY_UNAVAILABLE"});
        if(new URL(request.url??"/","http://control.invalid").search)return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        const input=await body(request);
        if(Object.keys(input).sort().join(',')!=='claim,expected_action_digest,expected_version')return json(response,400,{error:'INVALID_ADVISORY_SOURCE'});
        return json(response,200,await evidenceReview.review(actor,evidenceReviewMatch[1]!,input.claim,input.expected_version,input.expected_action_digest));
      }
      const advisoryMatch=/^\/v1\/actions\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/advisory-summary$/.exec(pathname);
      if(advisoryMatch&&method==="POST"){
        if(!advisory)return json(response,503,{error:"ADVISORY_UNAVAILABLE"});
        if(new URL(request.url??"/","http://control.invalid").search)return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        const input=await body(request);
        if(Object.keys(input).sort().join(",")!=="expected_action_digest,expected_version")return json(response,400,{error:"INVALID_ADVISORY_SOURCE"});
        return json(response,200,await advisory.summarize(actor,advisoryMatch[1]!,input.expected_version,input.expected_action_digest));
      }
      if(pathname==="/v1/integrations/health"&&method==="GET"){
        if(new URL(request.url??"/","http://control.invalid").search||request.headers["transfer-encoding"]||(request.headers["content-length"]&&request.headers["content-length"]!=="0"))return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if(!runtimeConfiguration)return json(response,503,{error:"RUNTIME_HEALTH_UNAVAILABLE"});
        return json(response,200,await runtimeConfiguration.health(actor));
      }
      if(pathname==="/v1/workspace/runtime-configuration"&&method==="GET"){
        if(new URL(request.url??"/","http://control.invalid").search||request.headers["transfer-encoding"]||(request.headers["content-length"]&&request.headers["content-length"]!=="0"))return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if(!runtimeConfiguration)return json(response,503,{error:"RUNTIME_CONFIGURATION_UNAVAILABLE"});
        return json(response,200,await runtimeConfiguration.inventory(actor));
      }
      if(pathname==='/v1/workspace/channel-reviewers'&&method==='GET'){
        const query=new URL(request.url??'/','http://control.invalid').searchParams;
        if(query.size!==2||query.getAll('provider').length!==1||query.getAll('installation').length!==1
          ||request.headers['transfer-encoding']||(request.headers['content-length']&&request.headers['content-length']!=='0'))return json(response,400,{error:'INVALID_CHANNEL_REVIEWER_CHANGE'});
        if(!channelReviewers)return json(response,503,{error:'CHANNEL_REVIEWER_UNAVAILABLE'});
        return json(response,200,await channelReviewers.inventory(actor,query.get('provider')!,query.get('installation')!));
      }
      if(pathname==='/v1/workspace/channel-reviewer-draft'&&method==='POST'){
        if(new URL(request.url??'/','http://control.invalid').search)return json(response,400,{error:'UNEXPECTED_SELECTOR'});
        if(!channelReviewers)return json(response,503,{error:'CHANNEL_REVIEWER_UNAVAILABLE'});
        return json(response,200,await channelReviewers.draft(actor,await body(request)));
      }
      if(pathname==="/v1/workspace/runtime-configuration-draft"&&method==="POST"){
        if(new URL(request.url??"/","http://control.invalid").search)return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if(!runtimeConfiguration)return json(response,503,{error:"RUNTIME_CONFIGURATION_UNAVAILABLE"});
        return json(response,200,await runtimeConfiguration.draft(actor,await body(request)));
      }
      const accessMatch=/^\/v1\/workspace\/members\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/access$/.exec(pathname);
      if(accessMatch&&method==="GET"){
        if(new URL(request.url??"/","http://control.invalid").search||request.headers["transfer-encoding"]||(request.headers["content-length"]&&request.headers["content-length"]!=="0"))return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if(!consoleAccess)return json(response,503,{error:"CONSOLE_ACCESS_UNAVAILABLE"});
        return json(response,200,await consoleAccess.inventory(actor,accessMatch[1]!));
      }
      if(pathname==="/v1/workspace/access-draft"&&method==="POST"){
        if(new URL(request.url??"/","http://control.invalid").search)return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if(!consoleAccess)return json(response,503,{error:"CONSOLE_ACCESS_UNAVAILABLE"});
        return json(response,200,await consoleAccess.draft(actor,await body(request)));
      }
      if(pathname==="/v1/workspace/members" && method==="GET") {
        const selectors=new URL(request.url??"/","http://control.invalid").searchParams;
        if([...selectors.keys()].some(key=>key!=="cursor" || selectors.getAll(key).length!==1) || request.headers["transfer-encoding"] || (request.headers["content-length"] && request.headers["content-length"]!=="0"))return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if(!operations)return json(response,503,{error:"WORKSPACE_DIRECTORY_UNAVAILABLE"});
        return json(response,200,await operations.workspaceMembers(actor,selectors.get("cursor")??undefined));
      }
      if(pathname==="/v1/workspace/organizations"&&method==="GET"){
        const selectors=new URL(request.url??"/","http://control.invalid").searchParams;
        if([...selectors.keys()].some(key=>key!=="cursor"||selectors.getAll(key).length!==1)||request.headers["transfer-encoding"]||(request.headers["content-length"]&&request.headers["content-length"]!=="0"))return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if(!operations)return json(response,503,{error:"WORKSPACE_DIRECTORY_UNAVAILABLE"});
        return json(response,200,await operations.workspaceOrganizations(actor,selectors.get("cursor")??undefined));
      }
      if(pathname==='/v1/billing/checkout/resolution/candidates'&&method==='GET'){
        if(new URL(request.url??'/','http://control.invalid').search||request.headers['transfer-encoding']||(request.headers['content-length']&&request.headers['content-length']!=='0'))return json(response,400,{error:'UNEXPECTED_SELECTOR'});
        if(!billingCheckoutResolution)return json(response,503,{error:'BILLING_CHECKOUT_RESOLUTION_NOT_CONFIGURED'});
        return json(response,200,await billingCheckoutResolution.candidates(actor));
      }
      if(pathname==='/v1/billing/checkout/resolution/draft'&&method==='POST'){
        if(new URL(request.url??'/','http://control.invalid').search)return json(response,400,{error:'UNEXPECTED_SELECTOR'});
        if(!billingCheckoutResolution)return json(response,503,{error:'BILLING_CHECKOUT_RESOLUTION_NOT_CONFIGURED'});
        return json(response,200,await billingCheckoutResolution.draft(actor,await body(request)));
      }
      if(pathname==='/v1/billing/checkout/inspection/draft'&&method==='POST'){
        if(new URL(request.url??'/','http://control.invalid').search)return json(response,400,{error:'UNEXPECTED_SELECTOR'});
        if(!billingCheckoutInspection||!billingCheckout)return json(response,503,{error:'BILLING_CHECKOUT_INSPECTION_NOT_CONFIGURED'});
        const input=await body(request);if(Object.keys(input).length!==1||typeof input.operation_key!=='string')return json(response,400,{error:'BILLING_CHECKOUT_INSPECTION_INVALID'});
        return json(response,200,await billingCheckout.inspectionDraft(actor,input.operation_key));
      }
      if(pathname==='/v1/billing/checkout/binding/candidates'&&method==='GET'){
        if(new URL(request.url??'/','http://control.invalid').search||request.headers['transfer-encoding']||(request.headers['content-length']&&request.headers['content-length']!=='0'))return json(response,400,{error:'UNEXPECTED_SELECTOR'});
        if(!billingCheckoutBinding)return json(response,503,{error:'BILLING_CHECKOUT_BINDING_NOT_CONFIGURED'});
        return json(response,200,await billingCheckoutBinding.candidates(actor));
      }
      if(pathname==='/v1/billing/checkout/binding/draft'&&method==='POST'){
        if(new URL(request.url??'/','http://control.invalid').search)return json(response,400,{error:'UNEXPECTED_SELECTOR'});
        if(!billingCheckoutBinding)return json(response,503,{error:'BILLING_CHECKOUT_BINDING_NOT_CONFIGURED'});
        return json(response,200,await billingCheckoutBinding.draft(actor,await body(request)));
      }
      if(pathname==='/v1/billing/checkout/offers'&&method==='GET'){
        if(new URL(request.url??'/','http://control.invalid').search||request.headers['transfer-encoding']||(request.headers['content-length']&&request.headers['content-length']!=='0'))return json(response,400,{error:'UNEXPECTED_SELECTOR'});
        if(!billingCheckouts)return json(response,503,{error:'BILLING_CHECKOUT_NOT_CONFIGURED'});
        return json(response,200,await billingCheckouts.inventory(actor));
      }
      if(pathname==='/v1/billing/checkout/draft'&&method==='POST'){
        if(new URL(request.url??'/','http://control.invalid').search)return json(response,400,{error:'UNEXPECTED_SELECTOR'});
        if(!billingCheckouts)return json(response,503,{error:'BILLING_CHECKOUT_NOT_CONFIGURED'});
        return json(response,200,await billingCheckouts.draft(actor,await body(request)));
      }
      if(['/v1/billing/checkout/outcome','/v1/billing/checkout/readback'].includes(pathname)&&method==='GET'){
        const selectors=new URL(request.url??'/','http://control.invalid').searchParams;
        if([...selectors.keys()].some(key=>key!=='operation_key')||selectors.getAll('operation_key').length!==1||request.headers['transfer-encoding']||(request.headers['content-length']&&request.headers['content-length']!=='0'))return json(response,400,{error:'UNEXPECTED_SELECTOR'});
        if(!billingCheckout)return json(response,503,{error:'BILLING_CHECKOUT_NOT_CONFIGURED'});
        return json(response,200,pathname.endsWith('/readback')?await billingCheckout.readback(actor,selectors.get('operation_key')!):await billingCheckout.outcome(actor,selectors.get('operation_key')!));
      }
      if(pathname==="/v1/billing/portal/outcome"&&method==="GET"){
        const selectors=new URL(request.url??"/","http://control.invalid").searchParams;
        if([...selectors.keys()].some(key=>key!=='operation_key')||selectors.getAll('operation_key').length!==1||request.headers['transfer-encoding']||(request.headers['content-length']&&request.headers['content-length']!=='0'))return json(response,400,{error:'UNEXPECTED_SELECTOR'});
        if(!billingPortal)return json(response,503,{error:'BILLING_PORTAL_NOT_CONFIGURED'});
        return json(response,200,await billingPortal.outcome(actor,selectors.get('operation_key')!));
      }
      if(pathname==="/v1/billing/portal/preparation"&&method==="GET"){
        if(new URL(request.url??"/","http://control.invalid").search||request.headers["transfer-encoding"]||(request.headers["content-length"]&&request.headers["content-length"]!=="0"))return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if(!billingAccounts)return json(response,503,{error:"BILLING_ACCOUNT_UNAVAILABLE"});
        return json(response,200,await billingAccounts.portalPreparation(actor));
      }
      if(pathname==="/v1/billing/portal/draft"&&method==="POST"){
        if(new URL(request.url??"/","http://control.invalid").search)return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if(!billingAccounts)return json(response,503,{error:"BILLING_ACCOUNT_UNAVAILABLE"});
        return json(response,200,await billingAccounts.portalDraft(actor,await body(request)));
      }
      if(pathname==='/v1/billing/invoice/portal'&&method==='GET'){
        if(new URL(request.url??'/','http://control.invalid').search||request.headers['transfer-encoding']||(request.headers['content-length']&&request.headers['content-length']!=='0'))return json(response,400,{error:'UNEXPECTED_SELECTOR'});
        if(!billingAccounts)return json(response,503,{error:'BILLING_INVOICE_UNAVAILABLE'});
        return json(response,200,await billingAccounts.invoicePortalStatus(actor));
      }
      if(pathname==='/v1/billing/invoice'&&method==='GET'){
        if(new URL(request.url??'/','http://control.invalid').search||request.headers['transfer-encoding']||(request.headers['content-length']&&request.headers['content-length']!=='0'))return json(response,400,{error:'UNEXPECTED_SELECTOR'});
        if(!billingAccounts)return json(response,503,{error:'BILLING_INVOICE_UNAVAILABLE'});
        return json(response,200,await billingAccounts.invoiceStatus(actor));
      }
      if(pathname==='/v1/billing/usage'&&method==='GET'){
        if(new URL(request.url??'/','http://control.invalid').search||request.headers['transfer-encoding']||(request.headers['content-length']&&request.headers['content-length']!=='0'))return json(response,400,{error:'UNEXPECTED_SELECTOR'});
        if(!billingAccounts||!operations)return json(response,503,{error:'BILLING_USAGE_UNAVAILABLE'});
        return json(response,200,await billingAccounts.usage(actor,operations));
      }
      if(pathname==='/v1/billing/financial'&&method==='GET'){
        if(new URL(request.url??'/','http://control.invalid').search||request.headers['transfer-encoding']||(request.headers['content-length']&&request.headers['content-length']!=='0'))return json(response,400,{error:'UNEXPECTED_SELECTOR'});
        if(!billingAccounts)return json(response,503,{error:'BILLING_ACCOUNT_NOT_CONFIGURED'});
        return json(response,200,await billingAccounts.financialStatus(actor));
      }
      if(pathname==="/v1/billing/status"&&method==="GET"){
        if(new URL(request.url??"/","http://control.invalid").search||request.headers["transfer-encoding"]||(request.headers["content-length"]&&request.headers["content-length"]!=="0"))return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if(!billingAccounts)return json(response,503,{error:"BILLING_ACCOUNT_UNAVAILABLE"});
        return json(response,200,await billingAccounts.status(actor));
      }
      if(pathname==="/v1/billing/account"&&method==="GET"){
        if(new URL(request.url??"/","http://control.invalid").search||request.headers["transfer-encoding"]||(request.headers["content-length"]&&request.headers["content-length"]!=="0"))return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if(!billingAccounts)return json(response,503,{error:"BILLING_ACCOUNT_UNAVAILABLE"});
        return json(response,200,await billingAccounts.inventory(actor));
      }
      if(pathname==="/v1/billing/account/initial-draft"&&method==="POST"){
        if(new URL(request.url??"/","http://control.invalid").search)return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if(!billingAccounts)return json(response,503,{error:"BILLING_ACCOUNT_UNAVAILABLE"});
        return json(response,200,await billingAccounts.draft(actor,await body(request)));
      }
      const channelHistoryMatch=/^\/v1\/actions\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/channel-notification-history$/.exec(pathname);
      if(channelHistoryMatch&&method==='GET'){
        const search=new URL(request.url??'/','http://control.invalid').search;
        if((search!==''&&search!=='?schema=1.2')||request.headers['transfer-encoding']||(request.headers['content-length']&&request.headers['content-length']!=='0'))return json(response,400,{error:'UNEXPECTED_SELECTOR'});
        if(!operations)return json(response,503,{error:'APPROVAL_DELIVERY_HISTORY_UNAVAILABLE'});
        return json(response,200,search==='?schema=1.2'?await operations.allChannelDeliveryHistory(actor,channelHistoryMatch[1]!):await operations.channelDeliveryHistory(actor,channelHistoryMatch[1]!));
      }
      const deliveryHistoryMatch=/^\/v1\/actions\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/notification-history$/.exec(pathname);
      if(deliveryHistoryMatch&&method==='GET'){
        if(new URL(request.url??'/','http://control.invalid').search||request.headers['transfer-encoding']||(request.headers['content-length']&&request.headers['content-length']!=='0'))return json(response,400,{error:'UNEXPECTED_SELECTOR'});
        if(!operations)return json(response,503,{error:'APPROVAL_DELIVERY_HISTORY_UNAVAILABLE'});
        return json(response,200,await operations.approvalDeliveryHistory(actor,deliveryHistoryMatch[1]!));
      }
      const reviewMatch=/^\/v1\/actions\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/review-context$/.exec(pathname);
      if(reviewMatch && method==="GET") {
        if(new URL(request.url??"/","http://control.invalid").search || request.headers["transfer-encoding"] || (request.headers["content-length"] && request.headers["content-length"]!=="0"))return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if(!operations)return json(response,503,{error:"REVIEW_CONTEXT_UNAVAILABLE"});
        return json(response,200,await operations.reviewContext(actor,reviewMatch[1]!));
      }
      const postgresReviewMatch=/^\/v1\/actions\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/review-postgres$/.exec(pathname);
      if(postgresReviewMatch && method==="POST") {
        if(new URL(request.url??"/","http://control.invalid").search)return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if(!operations)return json(response,503,{error:"POSTGRES_REVIEW_UNAVAILABLE"});
        return json(response,200,await operations.reviewPostgres(actor,postgresReviewMatch[1]!,await body(request)));
      }
      if (pathname === "/v1/agents/revocation-draft" && method === "POST") {
        if (new URL(request.url ?? "/", "http://control.invalid").search) return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if (!operations) return json(response,503,{error:"REGISTRY_DRAFT_UNAVAILABLE"});
        return json(response,200,await operations.revocationDraft(actor,await body(request)));
      }
      if(pathname==='/v1/workspace/organizations/retirement-draft'&&method==='POST'){
        if(new URL(request.url??'/','http://control.invalid').search)return json(response,400,{error:'UNEXPECTED_SELECTOR'});
        if(!organizationRetirement)return json(response,503,{error:'ORGANIZATION_RETIREMENT_UNAVAILABLE'});
        return json(response,200,await organizationRetirement.draft(actor,await body(request,4096)));
      }
      if(pathname==="/v1/workspace/ownership"&&method==="GET"){
        const selectors=new URL(request.url??"/","http://control.invalid").searchParams;
        if([...selectors.keys()].some(key=>key!=="cursor")||selectors.getAll("cursor").length>1||request.headers["transfer-encoding"]||(request.headers["content-length"]&&request.headers["content-length"]!=="0"))return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if(!ownership)return json(response,503,{error:"CONSOLE_OWNERSHIP_UNAVAILABLE"});
        return json(response,200,await ownership.inventory(actor,selectors.get("cursor")??undefined));
      }
      if(pathname==="/v1/workspace/ownership/proposal-draft"&&method==="POST"){
        if(new URL(request.url??"/","http://control.invalid").search)return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if(!ownership)return json(response,503,{error:"CONSOLE_OWNERSHIP_UNAVAILABLE"});
        return json(response,200,await ownership.proposalDraft(actor,await body(request)));
      }
      if(pathname==="/v1/workspace/invitations"&&method==="GET"){
        const selectors=new URL(request.url??"/","http://control.invalid").searchParams;
        if([...selectors.keys()].some(key=>key!=="cursor")||selectors.getAll("cursor").length>1||request.headers["transfer-encoding"]||(request.headers["content-length"]&&request.headers["content-length"]!=="0"))return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if(!invitations)return json(response,503,{error:"MEMBERSHIP_INVITATION_UNAVAILABLE"});
        return json(response,200,await invitations.inventory(actor,selectors.get("cursor")??undefined));
      }
      if(["/v1/workspace/invitations/create-draft","/v1/workspace/invitations/revoke-draft"].includes(pathname)&&method==="POST"){
        if(new URL(request.url??"/","http://control.invalid").search)return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if(!invitations)return json(response,503,{error:"MEMBERSHIP_INVITATION_UNAVAILABLE"});
        const input=await body(request);
        return json(response,200,await(pathname.endsWith("create-draft")?invitations.createDraft(actor,input):invitations.revokeDraft(actor,input)));
      }
      if (pathname === "/v1/agents/enrollment-draft" && method === "POST") {
        if (new URL(request.url ?? "/", "http://control.invalid").search) return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if (!operations) return json(response,503,{error:"ENROLLMENT_DRAFT_UNAVAILABLE"});
        return json(response,200,await operations.enrollmentDraft(actor,await body(request)));
      }
      if (pathname === "/v1/integrations/usage" && method === "GET") {
        if (new URL(request.url ?? "/", "http://control.invalid").search || request.headers["transfer-encoding"] || (request.headers["content-length"] && request.headers["content-length"] !== "0")) return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if (!operations) return json(response,503,{error:"INTEGRATION_USAGE_UNAVAILABLE"});
        return json(response,200,await operations.integrations(actor));
      }
      if (pathname === "/v1/fleet/identity-history" && method === "GET") {
        if (new URL(request.url ?? "/", "http://control.invalid").search || request.headers["transfer-encoding"] || (request.headers["content-length"] && request.headers["content-length"] !== "0")) return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if (!operations) return json(response,503,{error:"IDENTITY_HISTORY_UNAVAILABLE"});
        return json(response,200,await operations.identityHistory(actor));
      }
      if (pathname === "/v1/fleet/overview" && method === "GET") {
        const selectors=new URL(request.url??"/","http://control.invalid").searchParams;
        if ([...selectors.keys()].some(key=>key!=="cursor") || selectors.getAll("cursor").length>1 || request.headers["transfer-encoding"] || (request.headers["content-length"] && request.headers["content-length"]!=="0")) return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if (!operations) return json(response,503,{error:"FLEET_OVERVIEW_UNAVAILABLE"});
        return json(response,200,await operations.fleet(actor,selectors.get("cursor")??undefined));
      }
      if(pathname==='/v1/fleet/rollout'&&method==='GET'){
        const selectors=new URL(request.url??'/','http://control.invalid').searchParams;
        if([...selectors.keys()].some(key=>key!=='after')||selectors.getAll('after').length>1||request.headers['transfer-encoding']||(request.headers['content-length']&&request.headers['content-length']!=='0'))return json(response,400,{error:'UNEXPECTED_SELECTOR'});
        if(!fleetRollout)return json(response,503,{error:'FLEET_ROLLOUT_UNAVAILABLE'});
        return json(response,200,await fleetRollout.inventory(actor,selectors.get('after')??undefined));
      }
      if(pathname==="/v1/fleet/installations"&&method==="GET"){
        const selectors=new URL(request.url??"/","http://control.invalid").searchParams;
        if([...selectors.keys()].some(key=>key!=="after")||selectors.getAll("after").length>1||request.headers["transfer-encoding"]||(request.headers["content-length"]&&request.headers["content-length"]!=="0"))return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if(!fleetInstallations)return json(response,503,{error:"FLEET_INSTALLATION_UNAVAILABLE"});
        const after=selectors.get("after")??undefined;
        if(after!==undefined&&!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(after))return json(response,400,{error:"INVALID_FLEET_INSTALLATION_CURSOR"});
        try{return json(response,200,await fleetInstallations.inventory(actor,after));}catch(error){if(error instanceof Error&&error.message==="FLEET_INSTALLATION_UNVERIFIED")return json(response,503,{error:"FLEET_INSTALLATION_UNVERIFIED"});throw error;}
      }
      if(pathname==="/v1/models/attempts"&&method==="GET"){
        if(new URL(request.url??"/","http://control.invalid").search||request.headers["transfer-encoding"]||(request.headers["content-length"]&&request.headers["content-length"]!=="0"))return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if(!operations)return json(response,503,{error:"MODEL_ATTEMPTS_UNAVAILABLE"});
        try{return json(response,200,await operations.modelAttempts(actor));}catch(error){if(error instanceof Error&&error.message==="MODEL_ATTEMPTS_UNAVAILABLE")return json(response,503,{error:"MODEL_ATTEMPTS_UNAVAILABLE"});throw error;}
      }
      if(pathname==="/v1/models/orchestration"&&method==="GET"){
        if(new URL(request.url??"/","http://control.invalid").search||request.headers["transfer-encoding"]||(request.headers["content-length"]&&request.headers["content-length"]!=="0"))return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if(!operations)return json(response,503,{error:"MODEL_ORCHESTRATION_UNAVAILABLE"});
        try{return json(response,200,await operations.modelOrchestration(actor));}catch(error){if(error instanceof Error&&error.message==="MODEL_ORCHESTRATION_UNAVAILABLE")return json(response,503,{error:"MODEL_ORCHESTRATION_UNAVAILABLE"});throw error;}
      }
      if (pathname === "/v1/observability/lifecycle" && method === "GET") {
        if (new URL(request.url ?? "/", "http://control.invalid").search || request.headers["transfer-encoding"] || (request.headers["content-length"] && request.headers["content-length"] !== "0")) return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        if (!operations) return json(response,503,{error:"LIFECYCLE_ANALYTICS_UNAVAILABLE"});
        return json(response,200,await operations.lifecycleAnalytics(actor));
      }
      if (pathname === "/v1/session" && method === "GET") {
        if(new URL(request.url??"/","http://control.invalid").search || request.headers["transfer-encoding"] || (request.headers["content-length"] && request.headers["content-length"]!=="0"))return json(response,400,{error:"UNEXPECTED_SELECTOR"});
        return json(response, 200, {tenant_id: actor.tenantId, principal_id: actor.principalId, roles: [...actor.roles].sort()});
      }
      const approvalHandoffMatch = /^\/v1\/approvals\/channel-handoffs\/([A-Za-z0-9._:-]{1,256})$/.exec(pathname);
      if (approvalHandoffMatch && method === "GET") {
        if (new URL(request.url ?? "/", "http://control.invalid").search) return json(response, 400, { error: "UNEXPECTED_SELECTOR" });
        if (!actor.roles.has("console_reader")) return json(response, 403, { error: "FORBIDDEN" });
        if (!approvalWebhooks) return json(response, 503, { error: "APPROVAL_CHANNEL_UNAVAILABLE" });
        if (request.headers["content-length"] && request.headers["content-length"] !== "0" || request.headers["transfer-encoding"]) return json(response, 400, { error: "UNEXPECTED_BODY" });
        const handoff = await approvalWebhooks.readHandoff(actor.tenantId, actor.principalId, approvalHandoffMatch[1]!);
        return json(response, 200, {
          provider: handoff.provider, installation_id: handoff.installationId, handoff_id: handoff.providerEventId,
          action_id: handoff.actionId, action_digest: handoff.actionDigest,
          decision_context_digest: handoff.decisionContextDigest, disposition: handoff.disposition,
          expires_at: handoff.expiresAt, requires_browser_step_up: true, approval_authority: "NONE",
        });
      }
      if (pathname === "/v1/privacy/settings" && (method === "GET" || method === "PUT")) {
        if (!privacy) return json(response, 503, { error: "PRIVACY_SETTINGS_UNAVAILABLE" });
        if (new URL(request.url ?? "/", "http://control.invalid").search) return json(response, 400, { error: "UNEXPECTED_SELECTOR" });
        if (method === "GET") {
          if (request.headers["content-length"] && request.headers["content-length"] !== "0" || request.headers["transfer-encoding"]) return json(response, 400, { error: "UNEXPECTED_BODY" });
          const value = await privacy.get(actor);
          return json(response, 200, { tenant_id: value.tenantId, maximum_mode: value.maximumMode, full_cloud_consent_id: value.fullCloudConsentId,
            revision: value.revision, updated_at: value.updatedAt, updated_by: value.updatedBy, policy_digest: value.policyDigest,
            default_processing_mode: privacy.defaultProcessingMode, default_model_usage: "DISABLED" });
        }
        const input = await body(request);
        const keys = Object.keys(input).sort().join(",");
        const acceptedKeys = ["expected_revision,full_cloud_consent_id,maximum_mode", "expected_policy_digest,expected_revision,full_cloud_consent_id,maximum_mode",
          "expected_revision,full_cloud_consent_confirmed,full_cloud_consent_id,maximum_mode", "expected_policy_digest,expected_revision,full_cloud_consent_confirmed,full_cloud_consent_id,maximum_mode"];
        if (!acceptedKeys.includes(keys)) return json(response, 400, { error: "INVALID_PRIVACY_SETTINGS" });
        const value = await privacy.update(actor, { maximumMode: input.maximum_mode, fullCloudConsentId: input.full_cloud_consent_id, fullCloudConsentConfirmed: input.full_cloud_consent_confirmed, expectedRevision: input.expected_revision, expectedPolicyDigest: input.expected_policy_digest });
        return json(response, 200, { tenant_id: value.tenantId, maximum_mode: value.maximumMode, full_cloud_consent_id: value.fullCloudConsentId,
          revision: value.revision, updated_at: value.updatedAt, updated_by: value.updatedBy, policy_digest: value.policyDigest,
          default_processing_mode: privacy.defaultProcessingMode, default_model_usage: "DISABLED" });
      }
      if (pathname === "/v1/observability/summary" && method === "GET") {
        if (!operations) return json(response, 503, { error: "OPERATIONAL_SERVICE_UNAVAILABLE" });
        if (new URL(request.url ?? "/", "http://control.invalid").search) return json(response, 400, { error: "UNEXPECTED_SELECTOR" });
        return json(response, 200, await operations.observability(actor));
      }
      if (pathname === "/v1/policies" && method === "GET") return json(response, 200, (await lifecycle.list(actor)).map(policyView));
      if (pathname === "/v1/policies/signing-metadata" && method === "GET") return json(response, 200, await lifecycle.signingMetadata(actor));
      if (pathname === "/v1/policies/reference-cases" && (method === "GET" || method === "POST")) {
        if (new URL(request.url ?? "/", "http://control.invalid").search) return json(response, 400, { error: "UNEXPECTED_SELECTOR" });
        if (method === "GET") return json(response, 200, await lifecycle.referenceCases(actor));
        return json(response, 201, await lifecycle.registerReferenceCase(actor, await body(request)));
      }
      if(pathname==='/v1/models/contracts/initial-catalog'&&method==='GET'){
        if(new URL(request.url??'/','http://control.invalid').search||request.headers['transfer-encoding']||(request.headers['content-length']&&request.headers['content-length']!=='0'))return json(response,400,{error:'UNEXPECTED_SELECTOR'});
        if(!models)return json(response,503,{error:'DECISION_INVENTORY_UNAVAILABLE'});
        return json(response,200,models.initialCatalog(actor));
      }
      if(pathname==='/v1/models/contracts/initial-draft'&&method==='POST'){
        if(new URL(request.url??'/','http://control.invalid').search)return json(response,400,{error:'UNEXPECTED_SELECTOR'});
        if(!models)return json(response,503,{error:'DECISION_INVENTORY_UNAVAILABLE'});
        return json(response,200,models.initialDraft(actor,await body(request,8192)));
      }
      if (pathname === "/v1/models/contracts" && method === "GET") {
        if (!models) return json(response, 503, { error: "DECISION_INVENTORY_UNAVAILABLE" });
        return json(response, 200, await models.listContracts(actor));
      }
      if (pathname === "/v1/models/contracts" && method === "POST") {
        if (!models) return json(response, 503, { error: "DECISION_INVENTORY_UNAVAILABLE" });
        const input = await body(request);
        await models.registerContract(actor, input);
        return json(response, 201, { status: "REGISTERED" });
      }
      if (pathname === "/v1/models/providers" && method === "GET") {
        if (!models) return json(response, 503, { error: "DECISION_INVENTORY_UNAVAILABLE" });
        return json(response, 200, await models.listProviders(actor));
      }
      if (pathname === "/v1/models/providers" && method === "POST") {
        if (!models) return json(response, 503, { error: "DECISION_INVENTORY_UNAVAILABLE" });
        const input = await body(request);
        await models.registerProvider(actor, input);
        return json(response, 201, { status: "REGISTERED", lifecycle: "UNQUALIFIED" });
      }
      const modelEvaluationMatch = /^\/v1\/models\/providers\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/evaluations$/.exec(pathname);
      if (modelEvaluationMatch && method === "POST") {
        if (new URL(request.url ?? "/", "http://control.invalid").search) return json(response, 400, { error: "UNEXPECTED_SELECTOR" });
        if (!models) return json(response, 503, { error: "DECISION_INVENTORY_UNAVAILABLE" });
        const input = await body(request);
        return json(response, 201, await models.recordProviderEvaluation(actor, modelEvaluationMatch[1]!, input));
      }
      if (pathname === "/v1/actions" && method === "GET") {
        if (!operations) return json(response, 503, { error: "OPERATIONAL_SERVICE_UNAVAILABLE" });
        const [snapshots, proposalRows] = await Promise.all([operations.actions(actor), proposals?.listConsoleStatus(actor) ?? []]);
        const byId = new Map<string, unknown>();
        for (const item of [...snapshots, ...proposalRows]) {
          const id = item && typeof item === "object" && "actionId" in item ? String(item.actionId) : "";
          if (id && !byId.has(id)) byId.set(id, item);
        }
        return json(response, 200, [...byId.values()].slice(0, 100));
      }
      const consoleEventsMatch = /^\/v1\/console\/actions\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/events$/.exec(pathname);
      if (consoleEventsMatch && method === "GET") {
        if (!proposals) return json(response, 503, { error: "ACTION_EVENTS_UNAVAILABLE" });
        if (request.headers["content-length"] && request.headers["content-length"] !== "0" || request.headers["transfer-encoding"]) return json(response, 400, { error: "UNEXPECTED_BODY" });
        const selectors = new URL(request.url ?? "/", "http://control.invalid").searchParams;
        if ([...selectors.keys()].some(key => key !== "cursor") || selectors.getAll("cursor").length > 1) return json(response, 400, { error: "UNEXPECTED_SELECTOR" });
        return json(response, 200, await proposals.readConsoleEvents(actor, consoleEventsMatch[1]!, selectors.get("cursor") ?? undefined));
      }
      const actionHistoryMatch=/^\/v1\/actions\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/history$/.exec(pathname);
      if(actionHistoryMatch&&method==='GET'){
        if(!operations)return json(response,503,{error:'OPERATIONAL_SERVICE_UNAVAILABLE'});
        const selectors=new URL(request.url??'/', 'http://control.invalid').searchParams;
        if([...selectors.keys()].some(key=>key!=='cursor')||selectors.getAll('cursor').length>1)return json(response,400,{error:'UNEXPECTED_SELECTOR'});
        return json(response,200,await operations.actionHistory(actor,actionHistoryMatch[1]!,selectors.get('cursor')??undefined));
      }
      const receiptImportMatch = /^\/v1\/actions\/receipts\/([A-Za-z0-9._:-]+)\/import$/.exec(pathname);
      if (receiptImportMatch && method === "POST") {
        if (!operations) return json(response, 503, { error: "OPERATIONAL_SERVICE_UNAVAILABLE" });
        if (request.headers["content-length"] && request.headers["content-length"] !== "0" || request.headers["transfer-encoding"]) return json(response, 400, { error: "INVALID_BODY" });
        return json(response, 200, await operations.importReceipt(actor, receiptImportMatch[1]!));
      }
      if (pathname === "/v1/incidents" && method === "GET") {
        if (!operations) return json(response, 503, { error: "OPERATIONAL_SERVICE_UNAVAILABLE" });
        return json(response, 200, await operations.incidents(actor));
      }
      const incidentExportMatch = /^\/v1\/incidents\/([A-Za-z0-9-]+)\/export$/.exec(pathname);
      if (incidentExportMatch && method === "GET") {
        if (!operations) return json(response, 503, { error: "OPERATIONAL_SERVICE_UNAVAILABLE" });
        const query = new URL(request.url ?? "/", "http://control.invalid").searchParams;
        if ([...query.keys()].some((key) => key !== "include_proof") || query.getAll("include_proof").length > 1) return json(response, 400, { error: "INVALID_EXPORT_SELECTOR" });
        const includeProofValue = query.get("include_proof");
        if (includeProofValue !== null && includeProofValue !== "true" && includeProofValue !== "false") return json(response, 400, { error: "INVALID_EXPORT_SELECTOR" });
        return json(response, 200, await operations.exportIncident(actor, incidentExportMatch[1]!, includeProofValue === "true"));
      }
      if (pathname === "/v1/agents" && method === "GET") {
        if (!operations) return json(response, 503, { error: "OPERATIONAL_SERVICE_UNAVAILABLE" });
        return json(response, 200, await operations.agents(actor));
      }
      if (pathname === "/v1/delegations" && method === "GET") {
        if (!operations) return json(response, 503, { error: "OPERATIONAL_SERVICE_UNAVAILABLE" });
        return json(response, 200, await operations.delegations(actor));
      }
      if (pathname === "/v1/approvals" && method === "GET") {
        if (!operations) return json(response, 503, { error: "OPERATIONAL_SERVICE_UNAVAILABLE" });
        return json(response, 200, await operations.approvals(actor));
      }
      if (pathname === "/v1/evidence/control-map" && method === "GET") {
        if (!operations) return json(response, 503, { error: "OPERATIONAL_SERVICE_UNAVAILABLE" });
        const selectors = new URL(request.url ?? "/", "http://control.invalid").searchParams;
        if ([...selectors.keys()].some(key => !["control", "receiptId"].includes(key)) || selectors.getAll("control").length !== 1) return json(response, 400, {error:"INVALID_EVIDENCE_QUERY"});
        return json(response, 200, await operations.evidenceControlMap(actor, selectors.get("control")!, selectors.getAll("receiptId")));
      }
      if ((pathname === "/v1/evidence" || pathname === "/v1/evidence/history") && method === "GET") {
        if (!operations) return json(response, 503, { error: "OPERATIONAL_SERVICE_UNAVAILABLE" });
        const selectors = new URL(request.url ?? "/", "http://control.invalid").searchParams;
        const allowed = new Set([...(pathname === "/v1/evidence/history"?["cursor"]:[]),"q","receiptId","actionId","principalId","agentId","resource","policyDigest","ticketId","commit","executionStatus","reconciliationStatus","from","to"]);
        if ([...selectors.keys()].some((key) => !allowed.has(key) || selectors.getAll(key).length !== 1)) return json(response, 400, { error: "INVALID_EVIDENCE_QUERY" });
        const filters = Object.fromEntries([...selectors.entries()].filter(([key]) => key !== "q" && key !== "cursor"));
        if(pathname === "/v1/evidence/history")return json(response,200,await operations.evidenceHistory(actor,selectors.get("q")??"",filters,selectors.get("cursor")??undefined));
        return json(response, 200, await operations.evidence(actor, selectors.get("q") ?? "", filters));
      }
      const incidentTimelineMatch = /^\/v1\/incidents\/([A-Za-z0-9][A-Za-z0-9._:-]{0,127})\/timeline$/.exec(pathname);
      if (incidentTimelineMatch && method === "GET") {
        if (new URL(request.url ?? "/", "http://control.invalid").search) return json(response, 400, {error: "UNEXPECTED_SELECTOR"});
        if (request.headers["content-length"] && request.headers["content-length"] !== "0" || request.headers["transfer-encoding"]) return json(response, 400, {error: "INVALID_BODY"});
        if (!operations) return json(response, 503, {error: "OPERATIONAL_SERVICE_UNAVAILABLE"});
        return json(response, 200, await operations.incidentTimeline(actor, incidentTimelineMatch[1]!));
      }
      const incidentMatch = /^\/v1\/incidents\/([A-Za-z0-9-]+)(?:\/(acknowledge|resolve))?$/.exec(pathname);
      if (incidentMatch && method === "GET" && !incidentMatch[2]) {
        if (!operations) return json(response, 503, { error: "OPERATIONAL_SERVICE_UNAVAILABLE" });
        return json(response, 200, await operations.incident(actor, incidentMatch[1]!));
      }
      if (incidentMatch && method === "POST" && incidentMatch[2]) {
        if (!operations) return json(response, 503, { error: "OPERATIONAL_SERVICE_UNAVAILABLE" });
        const input = await body(request);
        if (!Number.isSafeInteger(input.expected_version) || (input.expected_version as number) < 1) return json(response, 400, { error: "INVALID_INCIDENT_VERSION" });
        const result = incidentMatch[2] === "acknowledge"
          ? await operations.acknowledge(actor, incidentMatch[1]!, input.expected_version as number)
          : await operations.resolve(actor, incidentMatch[1]!, input.expected_version as number, input.disposition as string);
        return json(response, 200, result);
      }
      if (method === "POST" && pathname === "/v1/policies") {
        const input = await body(request);
        const result = await lifecycle.createDraft(actor, input.files as never, input.bundle_id as string, input.engine_version as string, input.requirements);
        return json(response, 201, policyView(result));
      }
      const match = /^\/v1\/policies\/([A-Za-z0-9-]+)\/(test|simulate|review|publish|activate|distribution|source)$/.exec(pathname);
      if (!match) return json(response, 404, { error: "NOT_FOUND" });
      const [, id, operation] = match;
      if (!id || !operation) return json(response, 404, { error: "NOT_FOUND" });
      if (method === "GET" && operation === "source") return json(response, 200, await lifecycle.source(actor, id));
      if (method === "POST" && operation === "test") return json(response, 200, policyView(await lifecycle.test(actor, id)));
      if (method === "POST" && operation === "simulate") return json(response, 200, policyView(await lifecycle.simulate(actor, id)));
      if (method === "POST" && operation === "review") {
        const input = await body(request);
        return json(response, 200, policyView(await lifecycle.review(actor, id, input.disposition as "APPROVE" | "REJECT")));
      }
      if (method === "POST" && operation === "publish") {
        const input = await body(request);
        return json(response, 200, policyView(await lifecycle.publish(actor, id, input as never)));
      }
      if (method === "POST" && operation === "activate") {
        const input = await body(request);
        return json(response, 200, policyView(await lifecycle.activate(actor, id, input.cohort as "CANARY" | "ACTIVE")));
      }
      if (method === "GET" && operation === "distribution") {
        const query = new URL(request.url ?? "/", "http://control.invalid").searchParams;
        const generation = Number(query.get("generation"));
        if (!Number.isSafeInteger(generation) || generation < 1) return json(response, 400, { error: "INVALID_GENERATION" });
        const result = await lifecycle.distribute(actor, id, query.get("digest") ?? "", generation);
        return json(response, 200, { bundle: Buffer.from(result.bundle).toString("base64url"), digest: result.digest, activation: Buffer.from(result.activation).toString("base64url"), generation: result.generation });
      }
      return json(response, 404, { error: "NOT_FOUND" });
    } catch (error) {
      if(request.url?.startsWith('/v2/')){const p=genericProblem(error,request.method??'GET');return json(response,p.status,p.value);}
      if (error instanceof ActionProposalError) return json(response, error.status, { error: error.code });
      const message = error instanceof Error ? error.message : "REQUEST_FAILED";
      if (message === "AUTHENTICATION_FAILED") return json(response, 401, { error: message });
      return json(response, statusFor(error), { error: message.replace(/[^A-Z0-9_]/g, "").slice(0, 64) || "REQUEST_FAILED" });
    }
  });
}
