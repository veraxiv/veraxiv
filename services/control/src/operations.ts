import {evidenceHistoryStart,evidenceHistoryDecode,evidenceHistoryNext,type EvidenceLogHead,type EvidenceHistoryPosition} from "./evidence-history-position.js";
import {actionHistoryStart,actionHistoryDecode,actionHistoryNext,type ActionHistoryPosition} from './action-history-position.js';
import { createHash, randomUUID } from "node:crypto";
import {spawnSync} from "node:child_process";
import {mkdtempSync,rmSync,writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {readTenantTrust} from "./tenant-trust.js";
import {rejectDuplicateJsonKeys} from "./strict-json.js";
import type { TrustedControlContext } from "./policy-lifecycle.js";
import type { EvidenceRecord } from "./evidence.js";
import { buildIncidentExport, type IncidentExport } from "./incident-export.js";
import { verifyPolicyDecision } from "./decision-verification.js";
import {projectOrchestration,type OrchestrationRecord} from "./model-orchestration-journal.js";
import {projectApprovalDeliveryHistory,projectAllChannelDeliveryHistory,projectChannelDeliveryHistory,type ApprovalDeliveryAttempt,type AllChannelDeliveryAttempt,type ChannelDeliveryAttempt} from './approval-delivery-history.js';

export type ExecutionState = "NOT_STARTED" | "CLAIMED" | "EXECUTING" | "EXECUTED" | "EXECUTION_FAILED" | "OUTCOME_UNKNOWN";
export type ReconciliationState = "NOT_STARTED" | "IN_PROGRESS" | "VERIFIED" | "DRIFT_DETECTED" | "RECONCILIATION_FAILED" | "INDETERMINATE";
export type IncidentStatus = "OPEN" | "ACKNOWLEDGED" | "RESOLVED";

export type ActionSnapshot = Readonly<{
  tenantId: string;
  actionId: string;
  version: number;
  principalId: string;
  agentInstanceId?: string;
  actionDigest: string;
  riskTier: "R0" | "R1" | "R2" | "R3" | "R4";
  decision: "ALLOW" | "DENY" | "REQUIRE_APPROVAL" | "REQUIRE_VERIFICATION" | "DEFER" | "ERROR_FAIL_CLOSED";
  reasonCodes: readonly string[];
  execution: ExecutionState;
  reconciliation: ReconciliationState;
  assurance: string;
  receiptStatus: "NOT_ISSUED" | "ISSUED" | "INVALID";
  logStatus: "NOT_COMMITTED" | "COMMITTED" | "WITNESSED" | "FAILED";
  expectedState?: unknown;
  observedState?: unknown;
  sourceReceiptId?: string;
  sourceReceiptDigest?: string;
  observedAt: string;
}>;

export type ReceiptImport = Readonly<{ receiptId: string; receiptDigest: string; actionId: string; actionVersion: number }>;
export type ReceiptImportResult = Readonly<{ status: "IMPORTED" | "ALREADY_IMPORTED"; receiptId: string; actionId: string; actionVersion: number; incidentId?: string }>;

export type EvidenceSearch = Readonly<{
  receiptId?: string; actionId?: string; principalId?: string; agentId?: string; resource?: string;
  policyDigest?: string; ticketId?: string; commit?: string;
  executionStatus?: "EXECUTED" | "EXECUTION_FAILED" | "OUTCOME_UNKNOWN";
  reconciliationStatus?: ReconciliationState; from?: string; to?: string;
}>;

export type Incident = Readonly<{
  tenantId: string;
  id: string;
  actionId: string;
  actionVersion: number;
  version: number;
  status: IncidentStatus;
  summary: string;
  expectedState: unknown;
  observedState: unknown;
  openedAt: string;
  updatedAt: string;
  disposition?: string;
}>;

export type OperationalAudit = Readonly<{
  tenantId: string;
  eventId: string;
  actorPrincipalId: string;
  objectType: "incident";
  objectId: string;
  objectVersion: number;
  operation: "OPEN" | "ACKNOWLEDGE" | "RESOLVE";
  occurredAt: string;
}>;
export type IncidentExportAudit = Readonly<{
  tenantId: string;
  exportId: string;
  incidentId: string;
  incidentVersion: number;
  actorPrincipalId: string;
  manifestDigest: string;
  exportedAt: string;
}>;
export type AgentConsoleRecord = Readonly<{
  agentId: string; organizationId: string; ownerPrincipalId: string; runtimeType: string; trustDomain: string;
  status: string; version: number; instanceId?: string; agentPrincipalId?: string; instanceStatus?: string; expiresAt?: string;
  lastActivityAt?: string; recordedActions?: number; deniedActions?: number;
  recordedRiskHistory?: Readonly<Record<"R0" | "R1" | "R2" | "R3" | "R4" | "UNRECORDED",number>>;
  registeredGrantIds?: readonly string[];
}>;
export type DelegationConsoleRecord = Readonly<{
  kind: "root" | "grant" | "ceiling"; id: string; organizationId: string; issuerId?: string; subjectId?: string;
  parentId?: string; rootId?: string; digest: string; status: string; version: number; cap?: number;
  charged?: number; reserved?: number; payload: unknown;
}>;
export type ApprovalConsoleRecord = Readonly<{
  approvalId: string; actionId: string; actionDigest: string; decisionContextDigest: string;
  reviewerPrincipalId: string; disposition: "APPROVED" | "DENIED"; issuedAt: string; expiresAt: string;
  signatureStatus: "VERIFIED" | "INVALID" | "NOT_CONFIGURED" | "UNAVAILABLE";
}>;
export type OperationalMetricDimension = "decision" | "execution" | "reconciliation" | "risk_tier" | "incident_status";
export type ModelAttemptRecord = Readonly<{attempt_id:string;stage:"PREPARED"|"BINDING_VERIFIED"|"UNCONFIRMED";action_id:string;action_digest:string;principal_id:string;
  profile_id:string;revision:number;witness_digest:string;contract_id:string;contract_version:number;provider_id:string;provider_model:string;provider_version:string;
  privacy_mode:"REDACTED_CLOUD"|"FULL_CLOUD";original_input_digest:string;egress_input_digest:string;request_digest:string;redaction_profile:string|null;recorded_at:string}>;
export type OperationalMetricRow = Readonly<{ dimension: OperationalMetricDimension; value: string; count: number }>;
export type LifecyclePhase = "PROPOSAL_TO_FIRST_DECISION" | "DISPATCH_TO_TERMINAL" | "RECEIPT_SIGNING" | "RECEIPT_COMMITMENT";
export type LifecycleMetric = Readonly<{ phase: LifecyclePhase; completedCount: number; pendingCount: number; invalidCount: number;
  meanMs: number | null; p50Ms: number | null; p95Ms: number | null; maximumMs: number | null }>;
export type LifecycleAnalytics = Readonly<{ generatedAt: string; from: string; to: string; window: "LAST_24_HOURS_BY_PHASE_START";
  phases: readonly LifecycleMetric[] }>;
export type FleetOverview = Readonly<{ tenantId: string; tenantStatus: string; generatedAt: string;
  currentPolicy: Readonly<{digest: string; generation: number; status: "active" | "suspended"}> | null;
  agentCount: number; activeInstanceCount: number; offeredCurrentPolicyCount: number; limit: 100; hasMore?: boolean; nextCursor?: string | null;
  instances: readonly Readonly<{agentId: string; instanceId: string; principalId: string; organizationId: string; status: string;
    expiresAt: string; lastOfferedAt: string | null; lastOfferedDigest: string | null; lastOfferedGeneration: number | null; offeredCurrentPolicy: boolean}>[] }>;
export type IdentityChange = Readonly<{eventId: string; actorId: string; objectId: string; version: number;
  identityGeneration: number; operation: "enroll" | "revoke" | "retire-organization" | "bootstrap-organization" | "bootstrap-console-root"; occurredAt: string}>;
export type IntegrationUsage = Readonly<{adapterId: string; adapterVersion: string; registeredActionCount: number;
  lastRegisteredAt: string; admissions: Readonly<Record<"NONE" | "READY" | "CONSUMED" | "COMPLETED" | "FAILED" | "OUTCOME_UNKNOWN" | "EXPIRED", number>>}>;
export type EnrollmentContext = Readonly<{tenantId:string;ownerPrincipalId:string;organizationId:string;organizationVersion:number;identityGeneration:number}>;
export type WorkspaceMember=Readonly<{principalId:string;organizationId:string;status:"active"|"suspended"|"revoked";assignedRoles:readonly string[];consoleEligible:boolean}>;
export type WorkspaceOrganization=Readonly<{organizationId:string;status:"active"|"suspended"|"revoked";version:number;identityGeneration:number}>;
export type ActionReviewSource = Readonly<{actionDigest:string;decisionDigest:string;intent:unknown;decision:unknown;
  evidence:readonly unknown[];signals:readonly unknown[];activePolicyMatches:boolean;authorizationOutcome:string}>;
export type OperationalMetricsSummary = Readonly<{
  generatedAt: string; window: "CURRENT_LATEST_STATE"; actionCount: number; incidentCount: number;
  decisions: Readonly<Record<ActionSnapshot["decision"] | "EVALUATING", number>>;
  executions: Readonly<Record<ExecutionState, number>>;
  reconciliations: Readonly<Record<ReconciliationState, number>>;
  riskTiers: Readonly<Record<ActionSnapshot["riskTier"] | "UNRECORDED", number>>;
  incidentStatuses: Readonly<Record<IncidentStatus, number>>;
}>;

export interface OperationalStore {
  appendAction(snapshot: ActionSnapshot, incident?: Incident, audit?: OperationalAudit): Promise<void>;
  findReceiptImport(tenantId: string, receiptId: string): Promise<ReceiptImport | undefined>;
  appendImportedAction(snapshot: ActionSnapshot, importerPrincipalId: string, importedAt: string, incident?: Incident, audit?: OperationalAudit): Promise<"RECORDED" | "ALREADY_RECORDED">;
  listActions(tenantId: string, limit: number): Promise<readonly ActionSnapshot[]>;
  listActionsById?(tenantId:string,after:string|null):Promise<readonly ActionSnapshot[]>;
  listIncidentsById?(tenantId:string,after:string|null):Promise<readonly Incident[]>;
  latestAction?(tenantId:string,actionId:string):Promise<ActionSnapshot|undefined>;
  actionHistoryHead?(tenantId:string,actionId:string):Promise<number|undefined>;
  listActionHistory?(tenantId:string,actionId:string,position:ActionHistoryPosition):Promise<readonly ActionSnapshot[]>;
  listIncidents(tenantId: string, limit: number): Promise<readonly Incident[]>;
  listAgents(tenantId: string, limit: number): Promise<readonly AgentConsoleRecord[]>;
  listDelegations(tenantId: string, limit: number): Promise<readonly DelegationConsoleRecord[]>;
  listApprovals(tenantId: string, limit: number): Promise<readonly ApprovalConsoleRecord[]>;
  evidenceHeads?(tenantId:string):Promise<readonly EvidenceLogHead[]>;
  listEvidenceHistory?(tenantId:string,query:string,limit:number,filters:EvidenceSearch,position:EvidenceHistoryPosition):Promise<readonly EvidenceRecord[]>;
  listEvidence(tenantId: string, query: string, limit: number, filters?: EvidenceSearch): Promise<readonly EvidenceRecord[]>;
  listEvidenceByReceiptIds?(tenantId:string, receiptIds:readonly string[]):Promise<readonly EvidenceRecord[]>;
  operationalMetricRows(tenantId: string): Promise<readonly OperationalMetricRow[]>;
  lifecycleMetrics?(tenantId: string, from: string, to: string): Promise<readonly LifecycleMetric[]>;
  fleetOverview?(tenantId: string, generatedAt: string, after?: string): Promise<FleetOverview>;
  modelAttempts?(tenantId:string):Promise<readonly ModelAttemptRecord[]>;
  modelOrchestration?(tenantId:string):Promise<readonly OrchestrationRecord[]>;
  identityChanges?(tenantId: string): Promise<readonly IdentityChange[]>;
  integrationUsage?(tenantId: string): Promise<readonly IntegrationUsage[]>;
  enrollmentContext?(tenantId: string, principalId: string): Promise<EnrollmentContext | undefined>;
  workspaceMembers?(tenantId:string,after?:string):Promise<readonly WorkspaceMember[]>;
  workspaceOrganizations?(tenantId:string,after?:string):Promise<readonly WorkspaceOrganization[]>;
  ownedRevocationVersion?(tenantId:string, principalId:string, targetKind:"agent"|"instance", targetId:string): Promise<number|undefined>;
  actionReview?(tenantId:string,actionId:string):Promise<ActionReviewSource|undefined>;
  approvalDeliveryHistory?(tenantId:string,actionId:string):Promise<readonly ApprovalDeliveryAttempt[]|undefined>;
  channelDeliveryHistory?(tenantId:string,actionId:string):Promise<readonly ChannelDeliveryAttempt[]|undefined>;
  allChannelDeliveryHistory?(tenantId:string,actionId:string):Promise<readonly AllChannelDeliveryAttempt[]|undefined>;
  getIncident(tenantId: string, id: string): Promise<Incident | undefined>;
  getActionSnapshot?(tenantId: string, actionId: string, version: number): Promise<ActionSnapshot | undefined>;
  listIncidentAudit?(tenantId: string, incidentId: string): Promise<readonly OperationalAudit[]>;
  recordIncidentExport?(audit: IncidentExportAudit): Promise<void>;
  transitionIncident(next: Incident, expectedVersion: number, audit: OperationalAudit): Promise<void>;
}

const safeId = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const digest = /^sha256:[0-9a-f]{64}$/;
const closed = (value: string, allowed: readonly string[]) => allowed.includes(value);
const iso = (value: string) => /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(value) && Number.isFinite(Date.parse(value));
const error = (code: string) => new Error(code);
function validateIncident(row:Incident){
  if(!row||!safeId.test(row.tenantId)||!/^inc-[0-9a-f-]{36}$/.test(row.id)||!safeId.test(row.actionId)||!Number.isSafeInteger(row.actionVersion)||row.actionVersion<1||!Number.isSafeInteger(row.version)||row.version<1||row.version>3||!closed(row.status,["OPEN","ACKNOWLEDGED","RESOLVED"])||typeof row.summary!=="string"||row.summary.length<1||row.summary.length>512||!iso(row.openedAt)||!iso(row.updatedAt)||row.updatedAt<row.openedAt||(row.status==="RESOLVED")!==(row.disposition!==undefined)||row.disposition!==undefined&&!/^[A-Z][A-Z0-9_]{2,63}$/.test(row.disposition))throw error("INVENTORY_UNAVAILABLE");
}

export function canonicalRegistryDraft(actor: TrustedControlContext, schema: "identity-enrollment" | "identity-revocation-request", draft: unknown) {
  const validator = process.env.VERAXIV_CONTRACT_VALIDATOR_BIN;
  if (!validator?.startsWith("/")) throw error("REGISTRY_DRAFT_UNAVAILABLE");
  const result = spawnSync(validator, [schema], {input:Buffer.from(JSON.stringify(draft)),encoding:null,maxBuffer:262_144,timeout:2000,windowsHide:true});
  if (result.error || result.status !== 0 || result.stdout.length===0 || result.stdout.length>262_144) throw error("REGISTRY_DRAFT_UNAVAILABLE");
  return Object.freeze({tenantId:actor.tenantId,ownerPrincipalId:actor.principalId,authorization:"NONE",operatorReviewRequired:true,
    draft:result.stdout.toString("utf8"),digest:`sha256:${createHash("sha256").update(result.stdout).digest("hex")}`});
}

function authorize(actor: TrustedControlContext, role: "console_reader" | "incident_responder") {
  if (!actor || !safeId.test(actor.tenantId) || !safeId.test(actor.principalId) || !actor.roles.has(role)) throw error("FORBIDDEN");
}

function validateSnapshot(value: ActionSnapshot) {
  if (!value || !safeId.test(value.tenantId) || !safeId.test(value.actionId) || !safeId.test(value.principalId)
    || (value.agentInstanceId !== undefined && !safeId.test(value.agentInstanceId)) || !Number.isSafeInteger(value.version) || value.version < 1
    || !digest.test(value.actionDigest) || !closed(value.riskTier, ["R0", "R1", "R2", "R3", "R4"])
    || !closed(value.decision, ["ALLOW", "DENY", "REQUIRE_APPROVAL", "REQUIRE_VERIFICATION", "DEFER", "ERROR_FAIL_CLOSED"])
    || !Array.isArray(value.reasonCodes) || value.reasonCodes.length > 64 || value.reasonCodes.some((item) => typeof item !== "string" || !/^[A-Z0-9_]{1,96}$/.test(item))
    || !closed(value.execution, ["NOT_STARTED", "CLAIMED", "EXECUTING", "EXECUTED", "EXECUTION_FAILED", "OUTCOME_UNKNOWN"])
    || !closed(value.reconciliation, ["NOT_STARTED", "IN_PROGRESS", "VERIFIED", "DRIFT_DETECTED", "RECONCILIATION_FAILED", "INDETERMINATE"])
    || typeof value.assurance !== "string" || value.assurance.length > 64
    || !closed(value.receiptStatus, ["NOT_ISSUED", "ISSUED", "INVALID"]) || !closed(value.logStatus, ["NOT_COMMITTED", "COMMITTED", "WITNESSED", "FAILED"])
    || (value.sourceReceiptId !== undefined && !safeId.test(value.sourceReceiptId)) || (value.sourceReceiptDigest !== undefined && !digest.test(value.sourceReceiptDigest))
    || !iso(value.observedAt)) throw error("INVALID_ACTION_SNAPSHOT");
}

function object(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === "object" && !Array.isArray(value) ? value as Record<string, unknown> : undefined;
}

export class OperationalConsoleService {
  constructor(private readonly store: OperationalStore, private readonly clock: () => string = () => new Date().toISOString()) {}
  async workspaceMembers(actor:TrustedControlContext,cursor?:string) {
    authorize(actor,"console_reader");if(!actor.roles.has("identity_admin")&&!actor.roles.has("access_admin"))throw error("FORBIDDEN");
    if(!this.store.workspaceMembers)throw error("WORKSPACE_DIRECTORY_UNAVAILABLE");
    let after:string|undefined;
    if(cursor!==undefined) {
      try {
        if(!/^[A-Za-z0-9_-]{1,1024}$/.test(cursor))throw error("INVALID_DIRECTORY_CURSOR");
        const bytes=Buffer.from(cursor,"base64url");if(bytes.toString("base64url")!==cursor)throw error("INVALID_DIRECTORY_CURSOR");
        const source=new TextDecoder("utf-8",{fatal:true}).decode(bytes);rejectDuplicateJsonKeys(source);
        const value=JSON.parse(source);
        if(!value || Array.isArray(value) || Object.keys(value).length!==2 || value.tenantId!==actor.tenantId || typeof value.after!=="string" || !safeId.test(value.after))throw error("INVALID_DIRECTORY_CURSOR");
        after=value.after;
      } catch {throw error("INVALID_DIRECTORY_CURSOR");}
    }
    const members=await this.store.workspaceMembers(actor.tenantId,after).catch(()=>{throw error("WORKSPACE_DIRECTORY_UNAVAILABLE");});
    const roles=["policy_author","policy_reviewer","policy_publisher","policy_operator","console_reader","incident_responder","operational_ingestor","privacy_admin","identity_admin","access_admin"];
    if(members.length>101)throw error("WORKSPACE_DIRECTORY_UNAVAILABLE");
    if(new Set(members.map(member=>member.principalId)).size!==members.length || members.some(member=>!safeId.test(member.principalId)||!safeId.test(member.organizationId)
      || !["active","suspended","revoked"].includes(member.status) || typeof member.consoleEligible!=="boolean" || (member.status!=="active"&&member.consoleEligible)
      || !Array.isArray(member.assignedRoles) || member.assignedRoles.length>roles.length || new Set(member.assignedRoles).size!==member.assignedRoles.length
      || member.assignedRoles.some(role=>!roles.includes(role))))throw error("WORKSPACE_DIRECTORY_UNAVAILABLE");
    const page=members.slice(0,100);
    const nextCursor=members.length>100?Buffer.from(JSON.stringify({tenantId:actor.tenantId,after:page[99]!.principalId})).toString("base64url"):null;
    return Object.freeze({tenantId:actor.tenantId,source:"CURRENT_SERVER_DIRECTORY",limit:100,members:page,nextCursor});
  }

  async workspaceOrganizations(actor:TrustedControlContext,cursor?:string){
    authorize(actor,"console_reader");if(!actor.roles.has("identity_admin")&&!actor.roles.has("access_admin"))throw error("FORBIDDEN");
    if(!this.store.workspaceOrganizations)throw error("WORKSPACE_DIRECTORY_UNAVAILABLE");
    let after:string|undefined;
    if(cursor!==undefined){try{
      if(!/^[A-Za-z0-9_-]{1,1024}$/.test(cursor))throw error("INVALID_DIRECTORY_CURSOR");
      const bytes=Buffer.from(cursor,"base64url");if(bytes.toString("base64url")!==cursor)throw error("INVALID_DIRECTORY_CURSOR");
      const source=new TextDecoder("utf-8",{fatal:true}).decode(bytes);rejectDuplicateJsonKeys(source);const value=JSON.parse(source);
      if(!value||Array.isArray(value)||Object.keys(value).length!==3||value.kind!=="organizations"||value.tenantId!==actor.tenantId||typeof value.after!=="string"||!safeId.test(value.after))throw error("INVALID_DIRECTORY_CURSOR");
      after=value.after;
    }catch{throw error("INVALID_DIRECTORY_CURSOR");}}
    const rows=await this.store.workspaceOrganizations(actor.tenantId,after).catch(()=>{throw error("WORKSPACE_DIRECTORY_UNAVAILABLE");});
    if(rows.length>101||new Set(rows.map(row=>row.organizationId)).size!==rows.length||rows.some(row=>!safeId.test(row.organizationId)
      ||!["active","suspended","revoked"].includes(row.status)||!Number.isSafeInteger(row.version)||row.version<1||!Number.isSafeInteger(row.identityGeneration)||row.identityGeneration<1))throw error("WORKSPACE_DIRECTORY_UNAVAILABLE");
    const organizations=rows.slice(0,100);
    return Object.freeze({tenantId:actor.tenantId,source:"CURRENT_SERVER_DIRECTORY",limit:100,organizations,
      nextCursor:rows.length>100?Buffer.from(JSON.stringify({kind:"organizations",tenantId:actor.tenantId,after:organizations[99]!.organizationId})).toString("base64url"):null});
  }
  async actions(actor: TrustedControlContext) {
    authorize(actor, "console_reader");
    return this.store.listActions(actor.tenantId, 100);
  }
  async actionInventoryRows(actor:TrustedControlContext,after:string|null){
    authorize(actor,"console_reader");
    if(after!==null&&!safeId.test(after))throw error("INVALID_INVENTORY_CURSOR");
    if(!this.store.listActionsById)throw error("INVENTORY_UNAVAILABLE");
    const rows=await this.store.listActionsById(actor.tenantId,after);
    for(const row of rows){validateSnapshot(row);if(row.tenantId!==actor.tenantId)throw error("INVENTORY_UNAVAILABLE");}
    return rows;
  }
  async incidentInventoryRows(actor:TrustedControlContext,after:string|null){
    authorize(actor,"console_reader");
    if(after!==null&&!safeId.test(after))throw error("INVALID_INVENTORY_CURSOR");
    if(!this.store.listIncidentsById)throw error("INVENTORY_UNAVAILABLE");
    const rows=await this.store.listIncidentsById(actor.tenantId,after);
    for(const row of rows){validateIncident(row);if(row.tenantId!==actor.tenantId)throw error("INVENTORY_UNAVAILABLE");}
    return rows;
  }
  async action(actor:TrustedControlContext,actionId:string){
    authorize(actor,"console_reader");
    if(!safeId.test(actionId))throw error("INVALID_ACTION_ID");
    if(!this.store.latestAction)throw error("ACTION_SNAPSHOT_UNAVAILABLE");
    const snapshot=await this.store.latestAction(actor.tenantId,actionId);
    if(!snapshot)throw error("NOT_FOUND");
    validateSnapshot(snapshot);
    if(snapshot.tenantId!==actor.tenantId||snapshot.actionId!==actionId)throw error("ACTION_SNAPSHOT_UNAVAILABLE");
    return Object.freeze({...snapshot});
  }

  async incidents(actor: TrustedControlContext) {
    authorize(actor, "console_reader");
    return this.store.listIncidents(actor.tenantId, 100);
  }

  async actionHistory(actor:TrustedControlContext,actionId:string,cursor?:string){
    authorize(actor,'console_reader');
    if(!safeId.test(actionId))throw error('INVALID_ACTION_ID');
    if(!this.store.actionHistoryHead||!this.store.listActionHistory)throw error('ACTION_HISTORY_UNAVAILABLE');
    const now=this.clock();
    let position:ActionHistoryPosition;
    if(cursor!==undefined)position=actionHistoryDecode(cursor,actor.tenantId,actionId,now);
    else {
      const head=await this.store.actionHistoryHead(actor.tenantId,actionId);
      if(head===undefined)throw error('NOT_FOUND');
      position=actionHistoryStart(actor.tenantId,actionId,head,now);
    }
    const rows=await this.store.listActionHistory(actor.tenantId,actionId,position);
    if(rows.length>26)throw error('ACTION_HISTORY_UNAVAILABLE');
    let previous=position.before;
    for(const row of rows){
      validateSnapshot(row);
      if(row.tenantId!==actor.tenantId||row.actionId!==actionId||row.version>position.head||previous!==null&&row.version>=previous)throw error('ACTION_HISTORY_UNAVAILABLE');
      previous=row.version;
    }
    const records=rows.slice(0,25).map(row=>Object.freeze(structuredClone(row)));
    return Object.freeze({records:Object.freeze(records),nextCursor:rows.length>25?actionHistoryNext(position,records.at(-1)!.version):null,ordering:'VERSION_DESC' as const,snapshotExpiresAt:position.expiresAt,
      source:'RECORDED_ACTION_SNAPSHOTS' as const});
  }

  async agents(actor: TrustedControlContext) {
    authorize(actor, "console_reader");
    return this.store.listAgents(actor.tenantId, 100);
  }

  async delegations(actor: TrustedControlContext) {
    authorize(actor, "console_reader");
    return this.store.listDelegations(actor.tenantId, 100);
  }

  async approvals(actor: TrustedControlContext) {
    authorize(actor, "console_reader");
    return this.store.listApprovals(actor.tenantId, 100);
  }

  private evidenceSearch(query:string,filters:EvidenceSearch | Readonly<Record<string,unknown>>):EvidenceSearch {
    if (typeof query !== "string" || query.length > 128 || !/^[A-Za-z0-9._:-]*$/.test(query)) throw error("INVALID_EVIDENCE_QUERY");
    if (!filters || typeof filters !== "object" || Array.isArray(filters)) throw error("INVALID_EVIDENCE_QUERY");
    const ids = new Set(["receiptId", "actionId", "principalId", "agentId", "ticketId"]);
    const allowed = new Set([...ids, "resource", "policyDigest", "commit", "executionStatus", "reconciliationStatus", "from", "to"]);
    for (const [name,value] of Object.entries(filters)) {
      if (!allowed.has(name) || typeof value !== "string" || !value) throw error("INVALID_EVIDENCE_QUERY");
      if (ids.has(name) && !safeId.test(value)) throw error("INVALID_EVIDENCE_QUERY");
      if (name === "resource" && !/^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,255}$/.test(value)) throw error("INVALID_EVIDENCE_QUERY");
      if (name === "policyDigest" && !digest.test(value)) throw error("INVALID_EVIDENCE_QUERY");
      if (name === "commit" && !/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(value)) throw error("INVALID_EVIDENCE_QUERY");
      if (name === "executionStatus" && !["EXECUTED","EXECUTION_FAILED","OUTCOME_UNKNOWN"].includes(value)) throw error("INVALID_EVIDENCE_QUERY");
      if (name === "reconciliationStatus" && !["NOT_STARTED","IN_PROGRESS","VERIFIED","DRIFT_DETECTED","RECONCILIATION_FAILED","INDETERMINATE"].includes(value)) throw error("INVALID_EVIDENCE_QUERY");
      if ((name === "from" || name === "to") && (!iso(value) || new Date(value).toISOString() !== value)) throw error("INVALID_EVIDENCE_QUERY");
    }
    const search = filters as EvidenceSearch;
    if (search.from && search.to && search.from >= search.to) throw error("INVALID_EVIDENCE_QUERY");
    return Object.freeze({...search});
  }
  async evidence(actor: TrustedControlContext, query = "", filters: EvidenceSearch | Readonly<Record<string,unknown>> = {}) {
    authorize(actor,"console_reader");
    return this.store.listEvidence(actor.tenantId,query,25,this.evidenceSearch(query,filters));
  }
  /** Caller-supplied control citations are not assessments or certifications. */
  async evidenceControlMap(actor: TrustedControlContext, control: string, receiptIds: readonly string[]) {
    authorize(actor, "console_reader");
    if (typeof control !== "string" || !safeId.test(control) || !Array.isArray(receiptIds) || receiptIds.length < 1 || receiptIds.length > 20)
      throw error("INVALID_EVIDENCE_QUERY");
    const selectors = Object.freeze(Array.from(receiptIds));
    if (selectors.length < 1 || selectors.length > 20 || selectors.some(id => typeof id !== "string" || !safeId.test(id)) || new Set(selectors).size !== selectors.length)
      throw error("INVALID_EVIDENCE_QUERY");
    const tenantId = actor.tenantId;
    const entries = [];
    const batch = this.store.listEvidenceByReceiptIds ? await this.store.listEvidenceByReceiptIds(tenantId,selectors) : undefined;
    if (this.store.listEvidenceByReceiptIds && (!Array.isArray(batch) || batch.length>20 || Array.from(batch).some(row=>!row || typeof row!=="object" || !selectors.includes(row.receiptId)))) throw error("EVIDENCE_UNAVAILABLE");
    for (const id of selectors) {
      const rows = batch !== undefined ? batch.filter(row=>row.receiptId===id) : await this.store.listEvidence(tenantId, "", 2, {receiptId:id});
      if (!Array.isArray(rows) || rows.length > 1 || Array.from(rows).some(row => !row || typeof row!=="object" || row.receiptId !== id)) throw error("EVIDENCE_UNAVAILABLE");
      const row = rows[0];
      if (row && !["VERIFIED_UNDER_POLICY","INCOMPLETE","INVALID","NOT_CONFIGURED","UNAVAILABLE"].includes(row.status)) throw error("EVIDENCE_UNAVAILABLE");
      if (!row || row.status !== "VERIFIED_UNDER_POLICY") {
        entries.push(Object.freeze({receiptId:id, status:"GAP" as const, reason:!row ? "NOT_FOUND" : "NOT_VERIFIED"}));
        continue;
      }
      if (typeof row.actionId !== "string" || !safeId.test(row.actionId) || typeof row.logId !== "string" || !safeId.test(row.logId) || typeof row.receiptDigest !== "string" || !digest.test(row.receiptDigest) || typeof row.actionDigest !== "string" || !digest.test(row.actionDigest) || !Number.isSafeInteger(row.treeSize) || row.treeSize < 1) throw error("EVIDENCE_UNAVAILABLE");
      entries.push(Object.freeze({receiptId:id, status:"CITED" as const, actionId:row.actionId, actionDigest:row.actionDigest, receiptDigest:row.receiptDigest, logId:row.logId, treeSize:row.treeSize}));
    }
    return Object.freeze({tenantId, control, mappingSource:"CALLER_SUPPLIED" as const, assessment:"NOT_ASSESSED" as const, entries:Object.freeze(entries)});
  }
  async evidenceHistory(actor:TrustedControlContext,query="",filters:EvidenceSearch|Readonly<Record<string,unknown>>={},cursor?:string){
    authorize(actor,"console_reader");const search=this.evidenceSearch(query,filters);
    if(!this.store.evidenceHeads||!this.store.listEvidenceHistory)throw error("EVIDENCE_HISTORY_UNAVAILABLE");
    const now=Math.floor(Date.parse(this.clock())/1000);
    const position=cursor===undefined?evidenceHistoryStart(actor.tenantId,query,search,await this.store.evidenceHeads(actor.tenantId),now):evidenceHistoryDecode(cursor,actor.tenantId,query,search,now);
    const rows=await this.store.listEvidenceHistory(actor.tenantId,query,26,search,position);
    if(rows.length>26||rows.some(row=>!position.heads.some(h=>h.logId===row.logId&&Number.isSafeInteger(row.treeSize)&&row.treeSize>=1&&row.treeSize<=h.treeSize)))throw error("EVIDENCE_HISTORY_UNAVAILABLE");
    for(let index=0;index<rows.length;index++){
      const previous=index===0?position.after:rows[index-1];const row=rows[index]!;
      if(previous&&(row.logId<previous.logId||row.logId===previous.logId&&row.treeSize>=previous.treeSize))throw error("EVIDENCE_HISTORY_UNAVAILABLE");
    }
    const records=Object.freeze(rows.slice(0,25));const last=records.at(-1);
    return Object.freeze({records,nextCursor:rows.length>25&&last?evidenceHistoryNext(position,{logId:last.logId,treeSize:last.treeSize}):null,ordering:"LOG_ID_ASC_TREE_SIZE_DESC",snapshotExpiresAt:new Date(position.expiresAt*1000).toISOString()});
  }

  /** Tenant-scoped, bounded-cardinality aggregates; identifiers and free-form reasons are never labels. */
  async observability(actor: TrustedControlContext): Promise<OperationalMetricsSummary> {
    authorize(actor, "console_reader");
    const generatedAt = this.clock();
    if (!iso(generatedAt)) throw error("CLOCK_INVALID");
    const rows = await this.store.operationalMetricRows(actor.tenantId);
    const decisions = Object.fromEntries(["EVALUATING", "ALLOW", "DENY", "REQUIRE_APPROVAL", "REQUIRE_VERIFICATION", "DEFER", "ERROR_FAIL_CLOSED"].map((key) => [key, 0])) as Record<ActionSnapshot["decision"] | "EVALUATING", number>;
    const executions = Object.fromEntries(["NOT_STARTED", "CLAIMED", "EXECUTING", "EXECUTED", "EXECUTION_FAILED", "OUTCOME_UNKNOWN"].map((key) => [key, 0])) as Record<ExecutionState, number>;
    const reconciliations = Object.fromEntries(["NOT_STARTED", "IN_PROGRESS", "VERIFIED", "DRIFT_DETECTED", "RECONCILIATION_FAILED", "INDETERMINATE"].map((key) => [key, 0])) as Record<ReconciliationState, number>;
    const riskTiers = Object.fromEntries(["R0", "R1", "R2", "R3", "R4", "UNRECORDED"].map((key) => [key, 0])) as Record<ActionSnapshot["riskTier"] | "UNRECORDED", number>;
    const incidentStatuses = Object.fromEntries(["OPEN", "ACKNOWLEDGED", "RESOLVED"].map((key) => [key, 0])) as Record<IncidentStatus, number>;
    const targets: Record<OperationalMetricDimension, Record<string, number>> = {
      decision: decisions, execution: executions, reconciliation: reconciliations, risk_tier: riskTiers, incident_status: incidentStatuses,
    };
    for (const row of rows) {
      const target = targets[row.dimension];
      if (!target || !Object.hasOwn(target, row.value) || !Number.isSafeInteger(row.count) || row.count < 0) throw error("METRICS_SOURCE_INVALID");
      target[row.value] = row.count;
    }
    const actionCount = Object.values(decisions).reduce((sum, count) => sum + count, 0);
    const incidentCount = Object.values(incidentStatuses).reduce((sum, count) => sum + count, 0);
    return Object.freeze({ generatedAt, window: "CURRENT_LATEST_STATE" as const, actionCount, incidentCount,
      decisions: Object.freeze(decisions), executions: Object.freeze(executions), reconciliations: Object.freeze(reconciliations),
      riskTiers: Object.freeze(riskTiers), incidentStatuses: Object.freeze(incidentStatuses) });
  }

  /** Persisted lifecycle durations; pending samples are never assigned zero latency. */
  async lifecycleAnalytics(actor: TrustedControlContext): Promise<LifecycleAnalytics> {
    authorize(actor, "console_reader");
    if (!this.store.lifecycleMetrics) throw error("LIFECYCLE_ANALYTICS_UNAVAILABLE");
    const to = this.clock();
    if (!iso(to)) throw error("CLOCK_INVALID");
    const from = new Date(Date.parse(to) - 24 * 60 * 60 * 1000).toISOString();
    const phases = await this.store.lifecycleMetrics(actor.tenantId, from, to);
    const expected: LifecyclePhase[] = ["PROPOSAL_TO_FIRST_DECISION", "DISPATCH_TO_TERMINAL", "RECEIPT_SIGNING", "RECEIPT_COMMITMENT"];
    if (phases.length !== expected.length || new Set(phases.map((item) => item.phase)).size !== expected.length) throw error("METRICS_SOURCE_INVALID");
    for (const phase of phases) {
      if (!expected.includes(phase.phase) || [phase.completedCount,phase.pendingCount,phase.invalidCount].some((count) => !Number.isSafeInteger(count) || count < 0)
        || [phase.meanMs,phase.p50Ms,phase.p95Ms,phase.maximumMs].some((value) => value !== null && (!Number.isFinite(value) || value < 0))
        || (phase.completedCount === 0 && [phase.meanMs,phase.p50Ms,phase.p95Ms,phase.maximumMs].some((value) => value !== null))
        || (phase.completedCount > 0 && [phase.meanMs,phase.p50Ms,phase.p95Ms,phase.maximumMs].some((value) => value === null))
        || (phase.p50Ms !== null && phase.p95Ms !== null && phase.maximumMs !== null && (phase.p50Ms > phase.p95Ms || phase.p95Ms > phase.maximumMs))) throw error("METRICS_SOURCE_INVALID");
    }
    return Object.freeze({generatedAt:to,from,to,window:"LAST_24_HOURS_BY_PHASE_START",phases:Object.freeze(phases.map((phase) => Object.freeze({...phase})))});
  }

  async fleet(actor: TrustedControlContext, cursor?: string): Promise<FleetOverview> {
    authorize(actor,"console_reader");
    if (!this.store.fleetOverview) throw error("FLEET_OVERVIEW_UNAVAILABLE");
    let after: string | undefined;
    if (cursor !== undefined) {
      try {
        if (!/^[A-Za-z0-9_-]{1,1024}$/.test(cursor)) throw error("INVALID_FLEET_CURSOR");
        const bytes = Buffer.from(cursor,"base64url");
        if (bytes.toString("base64url") !== cursor) throw error("INVALID_FLEET_CURSOR");
        const source = new TextDecoder("utf-8",{fatal:true}).decode(bytes);
        rejectDuplicateJsonKeys(source);
        const value = JSON.parse(source);
        if (!value || Array.isArray(value) || Object.keys(value).length !== 3 || value.kind !== "fleet-instances"
          || value.tenantId !== actor.tenantId || typeof value.after !== "string" || !safeId.test(value.after)) throw error("INVALID_FLEET_CURSOR");
        after = value.after;
      } catch { throw error("INVALID_FLEET_CURSOR"); }
    }
    const generatedAt=this.clock();
    if (!iso(generatedAt)) throw error("CLOCK_INVALID");
    const value=await this.store.fleetOverview(actor.tenantId,generatedAt,after);
    if (value.tenantId!==actor.tenantId || value.limit!==100 || value.instances.length>100
      || value.generatedAt!==generatedAt || ![undefined,true,false].includes(value.hasMore)
      || (value.hasMore && value.instances.length!==100)
      || new Set(value.instances.map(row=>row.instanceId)).size!==value.instances.length
      || value.instances.some(row=>![row.agentId,row.instanceId,row.principalId,row.organizationId].every(id=>safeId.test(id))
        || !["active","suspended","revoked","expired"].includes(row.status) || !iso(row.expiresAt)
        || typeof row.offeredCurrentPolicy!=="boolean" || (row.lastOfferedAt!==null&&!iso(row.lastOfferedAt))
        || (row.lastOfferedDigest!==null&&!digest.test(row.lastOfferedDigest))
        || (row.lastOfferedGeneration!==null&&(!Number.isSafeInteger(row.lastOfferedGeneration)||row.lastOfferedGeneration<1)))
      || [value.agentCount,value.activeInstanceCount,value.offeredCurrentPolicyCount].some((count)=>!Number.isSafeInteger(count)||count<0)
      || value.offeredCurrentPolicyCount>value.activeInstanceCount
      || (value.currentPolicy!==null && (!digest.test(value.currentPolicy.digest)||!Number.isSafeInteger(value.currentPolicy.generation)||value.currentPolicy.generation<1))) throw error("METRICS_SOURCE_INVALID");
    const {hasMore,...page}=value;
    return Object.freeze({...page,nextCursor:hasMore?Buffer.from(JSON.stringify({kind:"fleet-instances",tenantId:actor.tenantId,after:value.instances[99]!.instanceId})).toString("base64url"):null});
  }

  async modelAttempts(actor:TrustedControlContext) {
    authorize(actor,"console_reader");
    if(!this.store.modelAttempts)throw error("MODEL_ATTEMPTS_UNAVAILABLE");
    const rows=await this.store.modelAttempts(actor.tenantId).catch(()=>{throw error("MODEL_ATTEMPTS_UNAVAILABLE");});
    if(rows.length>100||rows.some(row=>![row.attempt_id,row.action_id,row.principal_id,row.profile_id,row.contract_id,row.provider_id].every(id=>safeId.test(id))
      ||![row.action_digest,row.witness_digest,row.original_input_digest,row.egress_input_digest,row.request_digest].every(value=>digest.test(value))
      ||!["PREPARED","BINDING_VERIFIED","UNCONFIRMED"].includes(row.stage)||!["REDACTED_CLOUD","FULL_CLOUD"].includes(row.privacy_mode)
      ||!Number.isSafeInteger(row.revision)||row.revision<1||!Number.isSafeInteger(row.contract_version)||row.contract_version<1||!iso(row.recorded_at)
      ||typeof row.provider_model!=="string"||row.provider_model.length<1||row.provider_model.length>256||typeof row.provider_version!=="string"||row.provider_version.length<1||row.provider_version.length>128
      ||(row.privacy_mode==="FULL_CLOUD"&&(row.redaction_profile!==null||row.original_input_digest!==row.egress_input_digest))
      ||(row.privacy_mode==="REDACTED_CLOUD"&&row.redaction_profile!=="veraxiv-schema-redaction-v1")))throw error("MODEL_ATTEMPTS_UNAVAILABLE");
    return Object.freeze({tenantId:actor.tenantId,limit:100,source:"NATIVE_TRANSPORT_JOURNAL",records:rows});
  }

  async modelOrchestration(actor:TrustedControlContext){
    authorize(actor,"console_reader");
    if(!this.store.modelOrchestration)throw error("MODEL_ORCHESTRATION_UNAVAILABLE");
    const rows=await this.store.modelOrchestration(actor.tenantId).catch(()=>{throw error("MODEL_ORCHESTRATION_UNAVAILABLE");});
    return Object.freeze({tenantId:actor.tenantId,limit:100,source:"NATIVE_COMPARISON_JOURNAL",records:projectOrchestration(rows)});
  }

  async identityHistory(actor: TrustedControlContext) {
    authorize(actor, "console_reader");
    if (!this.store.identityChanges) throw error("IDENTITY_HISTORY_UNAVAILABLE");
    const entries = await this.store.identityChanges(actor.tenantId).catch(() => {throw error("IDENTITY_HISTORY_UNAVAILABLE");});
    if (!Array.isArray(entries) || entries.length > 100
      || entries.some((entry) => !entry || !safeId.test(entry.eventId) || !safeId.test(entry.actorId)
        || !(safeId.test(entry.objectId) || digest.test(entry.objectId)) || !["enroll", "revoke", "retire-organization", "bootstrap-organization", "bootstrap-console-root"].includes(entry.operation)
        || !Number.isSafeInteger(entry.version) || entry.version < 1 || !Number.isSafeInteger(entry.identityGeneration)
        || entry.identityGeneration < 1 || !iso(entry.occurredAt))
      || new Set(entries.map((entry) => entry.eventId)).size !== entries.length) throw error("IDENTITY_HISTORY_INVALID");
    return Object.freeze({tenantId: actor.tenantId, limit: 100, entries: Object.freeze(entries.map((entry) => Object.freeze({...entry})))});
  }

  async integrations(actor: TrustedControlContext) {
    authorize(actor, "console_reader");
    if (!this.store.integrationUsage) throw error("INTEGRATION_USAGE_UNAVAILABLE");
    const entries = await this.store.integrationUsage(actor.tenantId).catch(() => {throw error("INTEGRATION_USAGE_UNAVAILABLE");});
    const states = ["NONE","READY","CONSUMED","COMPLETED","FAILED","OUTCOME_UNKNOWN","EXPIRED"] as const;
    if (!Array.isArray(entries) || entries.length > 100 || entries.some((entry) => !entry || !safeId.test(entry.adapterId)
      || !safeId.test(entry.adapterVersion) || !Number.isSafeInteger(entry.registeredActionCount) || entry.registeredActionCount < 1
      || !iso(entry.lastRegisteredAt) || !entry.admissions || Object.keys(entry.admissions).length !== states.length
      || states.some((state) => !Number.isSafeInteger(entry.admissions[state]) || entry.admissions[state] < 0)
      || states.reduce((sum,state) => sum+entry.admissions[state],0) !== entry.registeredActionCount)
      || new Set(entries.map((entry) => `${entry.adapterId}\0${entry.adapterVersion}`)).size !== entries.length) throw error("INTEGRATION_USAGE_UNAVAILABLE");
    return Object.freeze({tenantId: actor.tenantId, source: "RECORDED_MANAGED_ACTIONS", limit:100,
      entries:Object.freeze(entries.map((entry) => Object.freeze({...entry, admissions:Object.freeze({...entry.admissions})})))});
  }

  /** A schema-valid draft has no operator, delegation or execution authority. */
  async enrollmentDraft(actor: TrustedControlContext, input: Readonly<Record<string,unknown>>) {
    authorize(actor, "console_reader");
    const fields = ["agentId","principalId","runtimeType","trustDomain","issuer","subject","externalRunId","audience","lifetimeMinutes"];
    if (!input || Object.keys(input).length !== fields.length || Object.keys(input).some((key) => !fields.includes(key))
      || ["agentId","principalId","trustDomain","externalRunId"].some((key) => typeof input[key] !== "string" || !safeId.test(input[key] as string))
      || !["openai","anthropic","google","custom","codex","claude-code","other"].includes(input.runtimeType as string)
      || ["issuer","subject","audience"].some((key) => typeof input[key] !== "string" || !(input[key] as string).trim()
        || (input[key] as string).length > 2048 || /[\u0000-\u001f\u007f]/.test(input[key] as string))
      || !Number.isSafeInteger(input.lifetimeMinutes) || (input.lifetimeMinutes as number)<1 || (input.lifetimeMinutes as number)>1440) throw error("INVALID_ENROLLMENT_DRAFT");
    let issuer: URL;
    try {issuer = new URL(input.issuer as string);} catch {throw error("INVALID_ENROLLMENT_DRAFT");}
    if (issuer.protocol !== "https:" || issuer.username || issuer.password || issuer.search || issuer.hash) throw error("INVALID_ENROLLMENT_DRAFT");
    if (!this.store.enrollmentContext) throw error("ENROLLMENT_DRAFT_UNAVAILABLE");
    const context = await this.store.enrollmentContext(actor.tenantId, actor.principalId).catch(() => {throw error("ENROLLMENT_DRAFT_UNAVAILABLE");});
    if (!context) throw error("FORBIDDEN");
    if (context.tenantId !== actor.tenantId || context.ownerPrincipalId !== actor.principalId || !safeId.test(context.organizationId)
      || !Number.isSafeInteger(context.organizationVersion) || context.organizationVersion<1
      || !Number.isSafeInteger(context.identityGeneration) || context.identityGeneration<1) throw error("ENROLLMENT_DRAFT_UNAVAILABLE");
    if (input.principalId === actor.principalId) throw error("INVALID_ENROLLMENT_DRAFT");
    const now = this.clock(); if (!iso(now)) throw error("CLOCK_INVALID");
    const created = Math.floor(Date.parse(now)/1000)*1000-1000;
    const createdAt = new Date(created).toISOString();
    const expiresAt = new Date(created+(input.lifetimeMinutes as number)*60_000).toISOString();
    const instanceId = `instance-${randomUUID()}`, bindingId = `binding-${randomUUID()}`;
    const base = {schema_version:"1.0",tenant_id:actor.tenantId,organization_id:context.organizationId,status:"active"};
    const draft = {schema_version:"1.0",tenant_id:actor.tenantId,expected_generation:context.identityGeneration,idempotency_key:randomUUID(),
      organization:{...base,version:context.organizationVersion},owner:{...base,principal_id:actor.principalId,principal_type:"human"},
      principal:{...base,principal_id:input.principalId,principal_type:"agent"},
      agent:{...base,agent_id:input.agentId,owner_principal_id:actor.principalId,runtime_type:input.runtimeType,trust_domain:input.trustDomain},
      instance:{...base,instance_id:instanceId,agent_id:input.agentId,principal_id:input.principalId,created_at:createdAt,expires_at:expiresAt},
      binding:{...base,binding_id:bindingId,agent_id:input.agentId,principal_id:input.principalId,instance_id:instanceId,issuer:input.issuer,
        subject:input.subject,external_run_id:input.externalRunId,audience:input.audience,purpose:"workload",version:1,not_before:createdAt,expires_at:expiresAt}};
    return canonicalRegistryDraft(actor,"identity-enrollment",draft);
  }

  async revocationDraft(actor: TrustedControlContext, input: Readonly<Record<string,unknown>>) {
    authorize(actor,"console_reader");
    if (!input || Object.keys(input).length!==2 || Object.keys(input).some((key)=>!['targetKind','targetId'].includes(key))
      || !['agent','instance'].includes(input.targetKind as string) || typeof input.targetId!=='string' || !safeId.test(input.targetId)) throw error("INVALID_REVOCATION_DRAFT");
    if (!this.store.ownedRevocationVersion) throw error("REGISTRY_DRAFT_UNAVAILABLE");
    const version = await this.store.ownedRevocationVersion(actor.tenantId,actor.principalId,input.targetKind as "agent"|"instance",input.targetId)
      .catch(()=>{throw error("REGISTRY_DRAFT_UNAVAILABLE");});
    if (version===undefined) throw error("FORBIDDEN");
    if (!Number.isSafeInteger(version) || version<1) throw error("REGISTRY_DRAFT_UNAVAILABLE");
    return canonicalRegistryDraft(actor,"identity-revocation-request",{schema_version:"1.0",tenant_id:actor.tenantId,
      target_kind:input.targetKind,target_id:input.targetId,expected_version:version,idempotency_key:randomUUID()});
  }

  async approvalDeliveryHistory(actor:TrustedControlContext,actionId:string){
    authorize(actor,'console_reader');
    if(!safeId.test(actionId))throw error('INVALID_ACTION_ID');
    if(!this.store.approvalDeliveryHistory)throw error('APPROVAL_DELIVERY_HISTORY_UNAVAILABLE');
    const rows=await this.store.approvalDeliveryHistory(actor.tenantId,actionId).catch(()=>{throw error('APPROVAL_DELIVERY_HISTORY_UNAVAILABLE');});
    if(rows===undefined)throw error('NOT_FOUND');
    return projectApprovalDeliveryHistory(actor.tenantId,actionId,rows);
  }

  async channelDeliveryHistory(actor:TrustedControlContext,actionId:string){
    authorize(actor,'console_reader');
    if(!safeId.test(actionId))throw error('INVALID_ACTION_ID');
    if(!this.store.channelDeliveryHistory)throw error('APPROVAL_DELIVERY_HISTORY_UNAVAILABLE');
    const rows=await this.store.channelDeliveryHistory(actor.tenantId,actionId).catch(()=>{throw error('APPROVAL_DELIVERY_HISTORY_UNAVAILABLE');});
    if(rows===undefined)throw error('NOT_FOUND');
    return projectChannelDeliveryHistory(actor.tenantId,actionId,rows);
  }
  async allChannelDeliveryHistory(actor:TrustedControlContext,actionId:string){
    authorize(actor,'console_reader');
    if(!safeId.test(actionId))throw error('INVALID_ACTION_ID');
    if(!this.store.allChannelDeliveryHistory)throw error('APPROVAL_DELIVERY_HISTORY_UNAVAILABLE');
    const rows=await this.store.allChannelDeliveryHistory(actor.tenantId,actionId).catch(()=>{throw error('APPROVAL_DELIVERY_HISTORY_UNAVAILABLE');});
    if(rows===undefined)throw error('NOT_FOUND');
    return projectAllChannelDeliveryHistory(actor.tenantId,actionId,rows);
  }

  async reviewContext(actor:TrustedControlContext,actionId:string) {
    authorize(actor,"console_reader");
    if (!safeId.test(actionId)) throw error("INVALID_ACTION_ID");
    if (!this.store.actionReview) throw error("REVIEW_CONTEXT_UNAVAILABLE");
    const source=await this.store.actionReview(actor.tenantId,actionId).catch(()=>{throw error("REVIEW_CONTEXT_UNAVAILABLE");});
    if (!source) throw error("NOT_FOUND");
    if (!digest.test(source.actionDigest) || !digest.test(source.decisionDigest) || typeof source.activePolicyMatches!=="boolean"
      || !Array.isArray(source.evidence) || source.evidence.length>64 || !Array.isArray(source.signals) || source.signals.length>64
      || !source.decision || typeof source.decision!=="object" || Array.isArray(source.decision)) throw error("REVIEW_CONTEXT_UNAVAILABLE");
    const decision=source.decision as {payload?:unknown};
    if (!decision.payload || typeof decision.payload!=="object" || Array.isArray(decision.payload)
      || (decision.payload as Record<string,unknown>).outcome!==source.authorizationOutcome) throw error("REVIEW_CONTEXT_UNAVAILABLE");
    const verifier=process.env.VERAXIV_REVIEW_CHECK_BIN;
    if (!verifier?.startsWith("/")) throw error("REVIEW_CONTEXT_UNAVAILABLE");
    let directory:string|undefined;
    try {
      const configured=readTenantTrust(actor.tenantId,"VERAXIV_RECEIPT_TRUST_CONFIG","VERAXIV_RECEIPT_TRUST_DIRECTORY");
      if (!configured || configured.value.tenant_id!==actor.tenantId || typeof configured.value.p256_enabled!=="boolean"
        || !Array.isArray(configured.value.keys)) throw error("REVIEW_CONTEXT_UNAVAILABLE");
      directory=mkdtempSync(join(tmpdir(),"veraxiv-review-trust-"));
      const path=join(directory,"trust.json");
      writeFileSync(path,JSON.stringify({tenant_id:actor.tenantId,p256_enabled:configured.value.p256_enabled,keys:configured.value.keys}),{mode:0o600,flag:"wx"});
      const packet={intent:source.intent,decision:source.decision,evidence:source.evidence,signals:source.signals};
      const bytes=Buffer.from(JSON.stringify(packet));
      if (bytes.length>4_194_304) throw error("REVIEW_CONTEXT_UNAVAILABLE");
      const result=spawnSync(verifier,[path,actor.tenantId,actionId,source.actionDigest,source.decisionDigest],
        {input:bytes,encoding:null,timeout:3000,maxBuffer:16_384,windowsHide:true});
      if (result.error || result.status!==0) throw error("REVIEW_CONTEXT_UNAVAILABLE");
      const verified=JSON.parse(result.stdout.toString("utf8"));
      if (verified.status!=="SIGNATURES_ROOT_AND_BINDINGS_VERIFIED" || verified.authorization!=="NONE") throw error("REVIEW_CONTEXT_UNAVAILABLE");
      return Object.freeze({tenantId:actor.tenantId,actionId,actionDigest:source.actionDigest,decisionDigest:source.decisionDigest,
        activePolicyMatches:source.activePolicyMatches,verification:"SIGNATURES_ROOT_AND_BINDINGS_VERIFIED",authorization:"NONE",...packet});
    } catch {throw error("REVIEW_CONTEXT_UNAVAILABLE");}
    finally {if(directory)rmSync(directory,{recursive:true,force:true});}
  }

  async reviewPostgres(actor:TrustedControlContext,actionId:string,input:Readonly<Record<string,unknown>>) {
    authorize(actor,"console_reader");
    if(!input || Object.keys(input).length!==1 || typeof input.sql!=="string" || !input.sql || Buffer.byteLength(input.sql)>16_384) throw error("INVALID_POSTGRES_REVIEW");
    const context=await this.reviewContext(actor,actionId);
    const binary=process.env.VERAXIV_POSTGRES_REVIEW_BIN;
    if(!binary?.startsWith("/"))throw error("POSTGRES_REVIEW_UNAVAILABLE");
    const result=spawnSync(binary,[],{input:JSON.stringify({intent:context.intent,sql:input.sql}),encoding:"utf8",timeout:3000,maxBuffer:65_536,windowsHide:true});
    if(result.error || result.status!==0)throw error("POSTGRES_REVIEW_UNAVAILABLE");
    try {
      const projection=JSON.parse(result.stdout);
      if(projection.verification!=="EXACT_SQL_AND_NORMALIZATION_VERIFIED" || projection.authorization!=="NONE" || projection.action_id!==actionId)throw new Error();
      return {...projection,tenantId:actor.tenantId,actionDigest:context.actionDigest,decisionDigest:context.decisionDigest};
    }catch{throw error("POSTGRES_REVIEW_UNAVAILABLE");}
  }

  /** Import only the server's exact tenant-local receipt bundle; request bodies never carry projections. */
  async importReceipt(actor: TrustedControlContext, receiptId: string): Promise<ReceiptImportResult> {
    if (!actor || !safeId.test(actor.tenantId) || !safeId.test(actor.principalId) || !actor.roles.has("operational_ingestor")) throw error("FORBIDDEN");
    if (!safeId.test(receiptId)) throw error("INVALID_RECEIPT_ID");
    const records = await this.store.listEvidence(actor.tenantId, receiptId, 1);
    const record = records.find((item) => item.receiptId === receiptId);
    if (!record) throw error("NOT_FOUND");
    if (record.status !== "VERIFIED_UNDER_POLICY" || !record.checks || record.checks.signature !== "PASS" || record.checks.transparency !== "PASS" || !record.bundle) {
      throw error("RECEIPT_NOT_VERIFIED");
    }
    const receiptEnvelope = object(record.bundle.receipt);
    const receipt = object(receiptEnvelope?.payload);
    const action = object(record.bundle.action);
    const decisionEnvelope = object(record.bundle.decision);
    const decision = object(decisionEnvelope?.payload);
    if (!receiptEnvelope || !receipt || !action || !decisionEnvelope || !decision
      || receipt.kind !== "execution-receipt" || receipt.tenant_id !== actor.tenantId || receipt.receipt_id !== receiptId
      || receipt.action_id !== record.actionId || receipt.action_digest !== record.actionDigest
      || action.tenant_id !== actor.tenantId || action.action_id !== record.actionId
      || decision.kind !== "policy-decision" || decision.tenant_id !== actor.tenantId
      || decision.action_id !== receipt.action_id || decision.action_digest !== receipt.action_digest
      || decision.decision_id !== receipt.decision_id || decision.principal_id !== receipt.principal_id
      || decision.policy_bundle_digest !== receipt.policy_bundle_digest) throw error("RECEIPT_BINDING_INVALID");
    if (typeof receipt.decision_digest !== "string") throw error("RECEIPT_BINDING_INVALID");
    const decisionVerification = verifyPolicyDecision(actor.tenantId, decisionEnvelope, receipt.decision_digest);
    if (decisionVerification.status !== "VERIFIED") throw error(`DECISION_${decisionVerification.status}`);
    const imported = await this.store.findReceiptImport(actor.tenantId, receiptId);
    if (imported) {
      if (imported.receiptDigest !== record.receiptDigest || imported.actionId !== record.actionId) throw error("RECEIPT_IMPORT_CONFLICT");
      return Object.freeze({ status: "ALREADY_IMPORTED", receiptId, actionId: imported.actionId, actionVersion: imported.actionVersion });
    }
    const executionStatus = receipt.execution_status;
    const reconciliationStatus = receipt.reconciliation_status;
    const execution = executionStatus === "DISPATCHING" || executionStatus === "IN_PROGRESS" ? "EXECUTING" : executionStatus;
    if (!closed(execution as string, ["NOT_STARTED", "CLAIMED", "EXECUTING", "EXECUTED", "EXECUTION_FAILED", "OUTCOME_UNKNOWN"])
      || !closed(reconciliationStatus as string, ["NOT_STARTED", "IN_PROGRESS", "VERIFIED", "DRIFT_DETECTED", "RECONCILIATION_FAILED", "INDETERMINATE"])
      || !closed(decision.outcome as string, ["ALLOW", "DENY", "REQUIRE_APPROVAL", "REQUIRE_VERIFICATION", "DEFER", "ERROR_FAIL_CLOSED"])
      || !closed(decision.risk_tier as string, ["R0", "R1", "R2", "R3", "R4"])
      || !Array.isArray(decision.reason_codes) || decision.reason_codes.length > 64
      || decision.reason_codes.some((item) => typeof item !== "string" || !/^[A-Z0-9_]{1,96}$/.test(item))
      || typeof receipt.principal_id !== "string" || typeof receipt.issued_at !== "string") throw error("RECEIPT_PROJECTION_INVALID");
    const snapshot: ActionSnapshot = Object.freeze({
      tenantId: actor.tenantId, actionId: record.actionId, version: 1, principalId: receipt.principal_id,
      ...(typeof receipt.agent_instance_id === "string" ? { agentInstanceId: receipt.agent_instance_id } : {}),
      actionDigest: record.actionDigest, riskTier: decision.risk_tier as ActionSnapshot["riskTier"], decision: decision.outcome as ActionSnapshot["decision"],
      reasonCodes: decision.reason_codes as string[], execution: execution as ExecutionState, reconciliation: reconciliationStatus as ReconciliationState,
      assurance: typeof receipt.assurance === "string" ? receipt.assurance : "", receiptStatus: "ISSUED", logStatus: "COMMITTED",
      expectedState: Object.freeze({source: "IMMUTABLE_ACTION_PARAMETERS", action_digest: record.actionDigest,
        resource: action.resource, parameters: action.parameters,
        ...(receipt.pre_state === undefined ? {} : {pre_execution_reference: receipt.pre_state})}),
      observedState: receipt.post_state === undefined
        ? Object.freeze({status: "OBSERVATION_REFERENCE_UNAVAILABLE"})
        : Object.freeze({status: "SIGNED_RECEIPT_OBSERVATION_REFERENCE", reference: receipt.post_state}),
      sourceReceiptId: receiptId, sourceReceiptDigest: record.receiptDigest, observedAt: receipt.issued_at,
    });
    validateSnapshot(snapshot);
    const importedAt = this.clock();
    if (!iso(importedAt)) throw error("CLOCK_INVALID");
    let incident: Incident | undefined;
    let audit: OperationalAudit | undefined;
    if (snapshot.reconciliation === "DRIFT_DETECTED") {
      incident = Object.freeze({ tenantId: actor.tenantId, id: `inc-${randomUUID()}`, actionId: snapshot.actionId, actionVersion: snapshot.version,
        version: 1, status: "OPEN", summary: `Observed state differs from the approved state for action ${snapshot.actionId}.`,
        expectedState: snapshot.expectedState, observedState: snapshot.observedState, openedAt: importedAt, updatedAt: importedAt });
      audit = Object.freeze({ tenantId: actor.tenantId, eventId: randomUUID(), actorPrincipalId: actor.principalId, objectType: "incident",
        objectId: incident.id, objectVersion: incident.version, operation: "OPEN", occurredAt: importedAt });
    }
    const stored = await this.store.appendImportedAction(snapshot, actor.principalId, importedAt, incident, audit);
    return Object.freeze({ status: stored === "RECORDED" ? "IMPORTED" : "ALREADY_IMPORTED", receiptId, actionId: snapshot.actionId, actionVersion: snapshot.version, ...(incident ? { incidentId: incident.id } : {}) });
  }

  async incident(actor: TrustedControlContext, id: string) {
    authorize(actor, "console_reader");
    if (!safeId.test(id)) throw error("INVALID_INCIDENT_ID");
    const incident = await this.store.getIncident(actor.tenantId, id);
    if (!incident) throw error("NOT_FOUND");
    return incident;
  }

  async incidentTimeline(actor: TrustedControlContext, id: string) {
    authorize(actor, "console_reader");
    if (!safeId.test(id)) throw error("INVALID_INCIDENT_ID");
    if (!this.store.listIncidentAudit) throw error("INCIDENT_TIMELINE_UNAVAILABLE");
    const incident = await this.store.getIncident(actor.tenantId, id);
    if (!incident) throw error("NOT_FOUND");
    if (!Number.isSafeInteger(incident.version) || incident.version < 1 || incident.version > 3) throw error("INCIDENT_TIMELINE_UNAVAILABLE");
    const rows = await this.store.listIncidentAudit(actor.tenantId, id);
    if (rows.length > 3 || rows.some((row) => row.tenantId !== actor.tenantId || row.objectId !== id || row.objectType !== "incident"
      || !safeId.test(row.eventId) || !safeId.test(row.actorPrincipalId) || !iso(row.occurredAt)
      || !Number.isSafeInteger(row.objectVersion) || row.objectVersion < 1 || row.objectVersion > 3
      || !closed(row.operation, ["OPEN", "ACKNOWLEDGE", "RESOLVE"]))) throw error("INCIDENT_TIMELINE_UNAVAILABLE");
    // A concurrent later transition cannot alter the earlier immutable audit rows.
    const selected = [...rows].filter((row) => row.objectVersion <= incident.version).sort((a, b) => a.objectVersion - b.objectVersion);
    const operations = ["OPEN", "ACKNOWLEDGE", "RESOLVE"];
    if (new Set(selected.map((row) => row.objectVersion)).size !== selected.length
      || selected.some((row) => row.operation !== operations[row.objectVersion - 1])) throw error("INCIDENT_TIMELINE_UNAVAILABLE");
    const complete = selected.length === incident.version && selected.every((row, index) => row.objectVersion === index + 1);
    return Object.freeze({incidentId: id, actionId: incident.actionId, actionVersion: incident.actionVersion,
      incidentVersion: incident.version, status: complete ? "COMPLETE" as const : "INCOMPLETE" as const,
      entries: Object.freeze(selected.map((row) => Object.freeze({eventId: row.eventId, actorPrincipalId: row.actorPrincipalId,
        version: row.objectVersion, operation: row.operation, occurredAt: row.occurredAt}))) });
  }

  /** Export a minimized, tenant-scoped incident package and persist its digest audit before returning it. */
  async exportIncident(actor: TrustedControlContext, id: string, discloseProof = false): Promise<IncidentExport> {
    authorize(actor, "incident_responder");
    if (!safeId.test(id)) throw error("INVALID_INCIDENT_ID");
    if (!this.store.getActionSnapshot || !this.store.listIncidentAudit || !this.store.recordIncidentExport) throw error("INCIDENT_EXPORT_UNAVAILABLE");
    const incident = await this.store.getIncident(actor.tenantId, id);
    if (!incident) throw error("NOT_FOUND");
    const [action, timeline, receipts] = await Promise.all([
      this.store.getActionSnapshot(actor.tenantId, incident.actionId, incident.actionVersion),
      this.store.listIncidentAudit(actor.tenantId, id),
      this.store.listEvidence(actor.tenantId, incident.actionId, 25),
    ]);
    const generatedAt = this.clock();
    if (!iso(generatedAt)) throw error("CLOCK_INVALID");
    const manifest = buildIncidentExport({ tenantId: actor.tenantId, generatedAt, incident, action, timeline, receipts }, discloseProof);
    await this.store.recordIncidentExport(Object.freeze({
      tenantId: actor.tenantId,
      exportId: randomUUID(),
      incidentId: incident.id,
      incidentVersion: incident.version,
      actorPrincipalId: actor.principalId,
      manifestDigest: manifest.manifest_digest,
      exportedAt: generatedAt,
    }));
    return manifest;
  }

  /** Trusted ingestion is a server-side adapter boundary; browser requests are never ingestion authority. */
  async ingestVerifiedAction(actor: TrustedControlContext, snapshot: ActionSnapshot) {
    if (!actor || !safeId.test(actor.tenantId) || !actor.roles.has("operational_ingestor")) throw error("FORBIDDEN");
    validateSnapshot(snapshot);
    if (snapshot.tenantId !== actor.tenantId) throw error("TENANT_MISMATCH");
    if (snapshot.reconciliation !== "DRIFT_DETECTED") return this.store.appendAction(snapshot);
    if (snapshot.expectedState === undefined || snapshot.observedState === undefined || JSON.stringify(snapshot.expectedState) === JSON.stringify(snapshot.observedState)) throw error("DRIFT_STATES_REQUIRED");
    const openedAt = this.clock();
    if (!iso(openedAt)) throw error("CLOCK_INVALID");
    const incident: Incident = Object.freeze({
      tenantId: actor.tenantId, id: `inc-${randomUUID()}`, actionId: snapshot.actionId, actionVersion: snapshot.version,
      version: 1, status: "OPEN", summary: `Observed state differs from the approved state for action ${snapshot.actionId}.`,
      expectedState: snapshot.expectedState, observedState: snapshot.observedState, openedAt, updatedAt: openedAt,
    });
    const audit: OperationalAudit = Object.freeze({ tenantId: actor.tenantId, eventId: randomUUID(), actorPrincipalId: actor.principalId,
      objectType: "incident", objectId: incident.id, objectVersion: incident.version, operation: "OPEN", occurredAt: openedAt });
    await this.store.appendAction(snapshot, incident, audit);
    return incident;
  }

  async acknowledge(actor: TrustedControlContext, id: string, expectedVersion: number) {
    authorize(actor, "incident_responder");
    const prior = await this.requireIncident(actor, id, expectedVersion, "OPEN");
    return this.update(actor, prior, "ACKNOWLEDGE", { status: "ACKNOWLEDGED" });
  }

  async resolve(actor: TrustedControlContext, id: string, expectedVersion: number, disposition: string) {
    authorize(actor, "incident_responder");
    if (typeof disposition !== "string" || !/^[A-Z][A-Z0-9_]{2,63}$/.test(disposition)) throw error("INVALID_DISPOSITION");
    const prior = await this.requireIncident(actor, id, expectedVersion, "ACKNOWLEDGED");
    return this.update(actor, prior, "RESOLVE", { status: "RESOLVED", disposition });
  }

  private async requireIncident(actor: TrustedControlContext, id: string, expectedVersion: number, status: IncidentStatus) {
    if (!safeId.test(id) || !Number.isSafeInteger(expectedVersion) || expectedVersion < 1) throw error("INVALID_INCIDENT_VERSION");
    const prior = await this.store.getIncident(actor.tenantId, id);
    if (!prior) throw error("NOT_FOUND");
    if (prior.version !== expectedVersion) throw error("INCIDENT_VERSION_CONFLICT");
    if (prior.status !== status) throw error("INVALID_INCIDENT_TRANSITION");
    return prior;
  }

  private async update(actor: TrustedControlContext, prior: Incident, operation: OperationalAudit["operation"], patch: Partial<Incident>) {
    const now = this.clock();
    if (!iso(now)) throw error("CLOCK_INVALID");
    const next = Object.freeze({ ...prior, ...patch, version: prior.version + 1, updatedAt: now });
    const audit: OperationalAudit = Object.freeze({
      tenantId: actor.tenantId, eventId: randomUUID(), actorPrincipalId: actor.principalId, objectType: "incident",
      objectId: prior.id, objectVersion: next.version, operation, occurredAt: now,
    });
    await this.store.transitionIncident(next, prior.version, audit);
    return next;
  }
}

export class InMemoryOperationalStore implements OperationalStore {
  #actions = new Map<string, ActionSnapshot[]>();
  #incidents = new Map<string, Incident>();
  #audits: OperationalAudit[] = [];
  #receiptImports = new Map<string, ReceiptImport>();
  #incidentExports: IncidentExportAudit[] = [];
  async appendAction(snapshot: ActionSnapshot, incident?: Incident, audit?: OperationalAudit) {
    const key = `${snapshot.tenantId}\0${snapshot.actionId}`;
    const versions = this.#actions.get(key) ?? [];
    if (versions.some((item) => item.version === snapshot.version) || (versions.length && Math.max(...versions.map((item) => item.version)) + 1 !== snapshot.version)) throw error("ACTION_VERSION_CONFLICT");
    if (incident && (!audit || audit.tenantId !== snapshot.tenantId || audit.objectId !== incident.id || audit.objectVersion !== incident.version || audit.operation !== "OPEN" || incident.tenantId !== snapshot.tenantId || incident.actionId !== snapshot.actionId || incident.actionVersion !== snapshot.version || this.#incidents.has(incident.id))) throw error("INCIDENT_ACTION_MISMATCH");
    versions.push(Object.freeze({ ...snapshot, reasonCodes: Object.freeze([...snapshot.reasonCodes]) }));
    this.#actions.set(key, versions);
    if (incident && audit) { this.#incidents.set(incident.id, incident); this.#audits.push(audit); }
  }
  async findReceiptImport(tenantId: string, receiptId: string) { return this.#receiptImports.get(`${tenantId}\0${receiptId}`); }
  async appendImportedAction(snapshot: ActionSnapshot, importerPrincipalId: string, importedAt: string, incident?: Incident, audit?: OperationalAudit) {
    const key = `${snapshot.tenantId}\0${snapshot.sourceReceiptId}`;
    const prior = this.#receiptImports.get(key);
    if (prior) {
      if (prior.receiptDigest !== snapshot.sourceReceiptDigest || prior.actionId !== snapshot.actionId) throw error("RECEIPT_IMPORT_CONFLICT");
      return "ALREADY_RECORDED" as const;
    }
    if (this.#actions.has(`${snapshot.tenantId}\0${snapshot.actionId}`)) throw error("ACTION_ALREADY_IMPORTED");
    if (!safeId.test(importerPrincipalId) || !iso(importedAt)) throw error("INVALID_RECEIPT_IMPORT");
    await this.appendAction(snapshot, incident, audit);
    this.#receiptImports.set(key, Object.freeze({ receiptId: snapshot.sourceReceiptId!, receiptDigest: snapshot.sourceReceiptDigest!, actionId: snapshot.actionId, actionVersion: snapshot.version }));
    return "RECORDED" as const;
  }
  async listActions(tenantId: string, limit = 100) { return Object.freeze([...this.#actions.entries()].filter(([key]) => key.startsWith(`${tenantId}\0`)).flatMap(([, values]) => values.slice(-1)).sort((a, b) => b.observedAt.localeCompare(a.observedAt)).slice(0, limit)); }
  async listActionsById(tenantId:string,after:string|null){return Object.freeze([...this.#actions.entries()].filter(([key])=>key.startsWith(`${tenantId}\0`)).flatMap(([,values])=>values.slice(-1)).filter(row=>after===null||row.actionId>after).sort((a,b)=>a.actionId<b.actionId?-1:a.actionId>b.actionId?1:0).slice(0,26));}
  async listIncidentsById(tenantId:string,after:string|null){return Object.freeze([...this.#incidents.values()].filter(row=>row.tenantId===tenantId&&(after===null||row.id>after)).sort((a,b)=>a.id<b.id?-1:a.id>b.id?1:0).slice(0,26));}
  async latestAction(tenantId:string,actionId:string){return this.#actions.get(`${tenantId}\0${actionId}`)?.at(-1);}
  async actionHistoryHead(tenantId:string,actionId:string){return this.#actions.get(`${tenantId}\0${actionId}`)?.at(-1)?.version;}
  async listActionHistory(tenantId:string,actionId:string,position:ActionHistoryPosition){
    if(tenantId!==position.tenantId||actionId!==position.actionId)throw error('INVALID_ACTION_HISTORY_CURSOR');
    return Object.freeze((this.#actions.get(`${tenantId}\0${actionId}`)??[]).filter(row=>row.version<=position.head&&(position.before===null||row.version<position.before)).slice().reverse().slice(0,26));
  }
  async operationalMetricRows(tenantId: string): Promise<readonly OperationalMetricRow[]> {
    const actions = [...this.#actions.entries()].filter(([key]) => key.startsWith(`${tenantId}\0`)).flatMap(([, values]) => values.slice(-1));
    const incidents = [...this.#incidents.values()].filter((item) => item.tenantId === tenantId);
    const grouped = new Map<string, OperationalMetricRow>();
    const add = (dimension: OperationalMetricDimension, value: string) => {
      const key = `${dimension}\0${value}`;
      const prior = grouped.get(key);
      grouped.set(key, Object.freeze({ dimension, value, count: (prior?.count ?? 0) + 1 }));
    };
    for (const action of actions) { add("decision", action.decision); add("execution", action.execution); add("reconciliation", action.reconciliation); add("risk_tier", action.riskTier); }
    for (const incident of incidents) add("incident_status", incident.status);
    return Object.freeze([...grouped.values()]);
  }
  async listIncidents(tenantId: string, limit = 100) { return Object.freeze([...this.#incidents.values()].filter((item) => item.tenantId === tenantId).sort((a, b) => b.updatedAt.localeCompare(a.updatedAt)).slice(0, limit)); }
  async listAgents(_tenantId: string, _limit = 100) { return Object.freeze([]); }
  async listDelegations(_tenantId: string, _limit = 100) { return Object.freeze([]); }
  async listApprovals(_tenantId: string, _limit = 100): Promise<readonly ApprovalConsoleRecord[]> { return Object.freeze([]); }
  async listEvidence(_tenantId: string, _query = "", _limit = 25): Promise<readonly EvidenceRecord[]> { return Object.freeze([]); }
  async getIncident(tenantId: string, id: string) { const item = this.#incidents.get(id); return item?.tenantId === tenantId ? item : undefined; }
  async getActionSnapshot(tenantId: string, actionId: string, version: number) { return this.#actions.get(`${tenantId}\0${actionId}`)?.find((item) => item.version === version); }
  async listIncidentAudit(tenantId: string, incidentId: string) { return Object.freeze(this.#audits.filter((item) => item.tenantId === tenantId && item.objectId === incidentId)); }
  async recordIncidentExport(audit: IncidentExportAudit) {
    if (!safeId.test(audit.tenantId) || !safeId.test(audit.incidentId) || !safeId.test(audit.actorPrincipalId)
      || !digest.test(audit.manifestDigest) || !iso(audit.exportedAt) || !Number.isSafeInteger(audit.incidentVersion) || audit.incidentVersion < 1) throw error("INVALID_EXPORT_AUDIT");
    this.#incidentExports.push(Object.freeze(audit));
  }
  incidentExportAudits() { return Object.freeze([...this.#incidentExports]); }
  async transitionIncident(next: Incident, expectedVersion: number, audit: OperationalAudit) {
    const prior = this.#incidents.get(next.id);
    if (!prior || prior.tenantId !== next.tenantId) throw error("NOT_FOUND");
    if (prior.version !== expectedVersion || next.version !== expectedVersion + 1) throw error("INCIDENT_VERSION_CONFLICT");
    this.#incidents.set(next.id, next);
    this.#audits.push(audit);
  }
  auditEvents() { return Object.freeze([...this.#audits]); }
}
