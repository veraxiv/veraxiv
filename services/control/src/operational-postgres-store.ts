import type {EvidenceLogHead, EvidenceHistoryPosition} from "./evidence-history-position.js";
import type {ActionHistoryPosition} from './action-history-position.js';
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync,rmSync,writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readTenantTrust } from "./tenant-trust.js";
import {rejectDuplicateJsonKeys} from "./strict-json.js";
import {TextDecoder} from "node:util";
import type { Pool, PoolClient } from "pg";
import type { ActionReviewSource, ActionSnapshot, AgentConsoleRecord, ApprovalConsoleRecord, DelegationConsoleRecord, EnrollmentContext, EvidenceSearch, FleetOverview, IdentityChange, IntegrationUsage, Incident, IncidentExportAudit, LifecycleMetric, OperationalAudit, OperationalMetricRow, OperationalStore, ReceiptImport } from "./operations.js";
import { assembleGenericReceiptBundle, buildInclusionProof, inclusionProofTree, receiptLeafHash, verifyGenericReceiptBundle, verifyReceiptBundle, type EvidenceRecord, type EvidenceVerificationStatus } from "./evidence.js";
import { policyDecisionEnvelopeDigest } from "./decision-verification.js";
import type {ConsoleEpochVerifier,ConsoleRootVerifier} from "./console-access-verification.js";
import type {ApprovalDeliveryAttempt,ChannelDeliveryAttempt,AllChannelDeliveryAttempt} from './approval-delivery-history.js';

// pg_settings reports statement_timeout in milliseconds. Preserve any
// stricter session or role setting; zero means that no limit is configured.
const limitEvidenceStatement = `SELECT set_config('statement_timeout',
  CASE WHEN setting::bigint = 0 OR setting::bigint > 5000 THEN '5000' ELSE setting END, true)
  FROM pg_settings WHERE name = 'statement_timeout'`;

/** Tenant-RLS PostgreSQL projection for console actions and incident investigations. */
export class PostgresOperationalStore implements OperationalStore {
  constructor(private readonly pool: Pool,private readonly epochVerifier?:ConsoleEpochVerifier,private readonly rootVerifier?:ConsoleRootVerifier) {
    if(rootVerifier&&!epochVerifier)throw new Error("CONSOLE_ROOT_CONFIGURATION_INVALID");
  }
  async modelOrchestration(tenantId:string):Promise<readonly import("./model-orchestration-journal.js").OrchestrationRecord[]>{
    return this.withTenant(tenantId,async client=>{
      const result=await client.query<Omit<import("./model-orchestration-journal.js").OrchestrationRecord,"recorded_at">&{recorded_at:Date}>(
        "SELECT run_id,stage,action_id,action_digest,metadata,metadata_digest,recorded_at FROM vrx_control.model_orchestration_journal WHERE tenant_id=$1 ORDER BY recorded_at DESC,run_id,stage LIMIT 100",[tenantId]);
      return result.rows.map(row=>({...row,recorded_at:row.recorded_at.toISOString()}));
    });
  }
  async modelAttempts(tenantId:string):Promise<readonly import("./operations.js").ModelAttemptRecord[]> {
    return this.withTenant(tenantId,async client=>{
      const result=await client.query<Omit<import("./operations.js").ModelAttemptRecord,"revision"|"contract_version"|"recorded_at">&{revision:string;contract_version:string;recorded_at:Date}>(`SELECT attempt_id,stage,action_id,action_digest,principal_id,profile_id,revision, witness_digest,
        contract_id,contract_version,provider_id,provider_model,provider_version,privacy_mode,original_input_digest,egress_input_digest,
        request_digest,redaction_profile,recorded_at FROM vrx_control.model_attempt_journal WHERE tenant_id=$1
        ORDER BY recorded_at DESC,attempt_id,stage LIMIT 100`,[tenantId]);
      return result.rows.map(row=>({...row,revision:Number(row.revision),contract_version:Number(row.contract_version),recorded_at:row.recorded_at.toISOString()}));
    },true);
  }
  async workspaceOrganizations(tenantId:string,after?:string){
    return this.withTenant(tenantId,async(client)=>{
      const result=await client.query<{organization_id:string;status:"active"|"suspended"|"revoked";version:string;identity_generation:string}>(
        `SELECT o.organization_id,o.status,o.version,t.identity_generation FROM vrx_identity.organizations o
         JOIN vrx_identity.tenants t USING(tenant_id) WHERE o.tenant_id=$1 AND t.status='active' AND ($2::text IS NULL OR o.organization_id COLLATE "C">$2 COLLATE "C")
         ORDER BY o.organization_id COLLATE "C" LIMIT 101`,[tenantId,after??null]);
      return result.rows.map(row=>({organizationId:row.organization_id,status:row.status,version:Number(row.version),identityGeneration:Number(row.identity_generation)}));
    },true);
  }
  async workspaceMembers(tenantId:string,after?:string) {
    return this.withTenant(tenantId,async(client)=>{
      const result=await client.query<{principal_id:string;organization_id:string;status:"active"|"suspended"|"revoked";assigned_roles:string[];console_eligible?:boolean;directory_eligible?:boolean;epochs?:unknown;root?:unknown}>(
        this.rootVerifier?"SELECT * FROM vrx_control.workspace_human_directory_v3($1,$2)":this.epochVerifier?"SELECT * FROM vrx_control.workspace_human_directory_v2($1,$2)":"SELECT * FROM vrx_control.workspace_human_directory($1,$2)",[tenantId,after??null]);
      if(result.rows.length>101)throw new Error("WORKSPACE_DIRECTORY_UNAVAILABLE");
      const members=[];
      for(const row of result.rows){
        if(!Array.isArray(row.assigned_roles))throw new Error("WORKSPACE_DIRECTORY_UNAVAILABLE");
        const assigned=[...row.assigned_roles];
        if(this.epochVerifier){
          if(typeof row.directory_eligible!=="boolean")throw new Error("WORKSPACE_DIRECTORY_UNAVAILABLE");
          for(const role of await this.epochVerifier(tenantId,row.principal_id,row.epochs)){
            if(assigned.includes(role))throw new Error("WORKSPACE_DIRECTORY_UNAVAILABLE");
            assigned.push(role);
          }
        }
        if(this.rootVerifier&&row.root!==null&&row.root!==undefined){
          if(!row.root||typeof row.root!=="object"||Array.isArray(row.root))throw new Error("WORKSPACE_DIRECTORY_UNAVAILABLE");
          const candidate=row.root as Record<string,unknown>;
          if(typeof candidate.identity_issuer!=="string"||typeof candidate.identity_subject!=="string"||candidate.organization_id!==row.organization_id)
            throw new Error("WORKSPACE_DIRECTORY_UNAVAILABLE");
          const rootRoles=await this.rootVerifier(tenantId,row.principal_id,candidate.identity_issuer,candidate.identity_subject,candidate);
          if(rootRoles.length!==2||rootRoles[0]!=="access_admin"||rootRoles[1]!=="console_reader")throw new Error("WORKSPACE_DIRECTORY_UNAVAILABLE");
          for(const role of rootRoles){if(assigned.includes(role))throw new Error("WORKSPACE_DIRECTORY_UNAVAILABLE");assigned.push(role);}
        }
        members.push({principalId:row.principal_id,organizationId:row.organization_id,status:row.status,assignedRoles:assigned,
          consoleEligible:this.epochVerifier?row.directory_eligible===true&&assigned.length>0:row.console_eligible===true});
      }
      return members;
    },true);
  }

  async approvalDeliveryHistory(tenantId:string,actionId:string):Promise<readonly ApprovalDeliveryAttempt[]|undefined>{
    return this.withTenant(tenantId,async client=>{
      const exists=await client.query('SELECT 1 FROM vrx_control.action_proposals WHERE tenant_id=$1 AND action_id=$2',[tenantId,actionId]);
      if(exists.rows.length===0)return undefined;
      const result=await client.query<Omit<ApprovalDeliveryAttempt,"installationGeneration">&{generation:string}>(`SELECT tenant_id AS "tenantId",action_id AS "actionId",job_id::text AS "jobId",
        installation_id AS "installationId",installation_generation::text AS generation,action_digest AS "actionDigest",decision_context_digest AS "decisionContextDigest",state,
        to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS "createdAt",
        to_char(updated_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS "updatedAt",
        to_char(expires_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS "expiresAt"
        FROM vrx_control.approval_delivery_jobs WHERE tenant_id=$1 AND action_id=$2 ORDER BY created_at DESC,job_id DESC LIMIT 26`,[tenantId,actionId]);
      return result.rows.map(row=>{const {generation,...fields}=row;return {...fields,installationGeneration:Number(generation)};});
    },true);
  }

  async channelDeliveryHistory(tenantId:string,actionId:string):Promise<readonly ChannelDeliveryAttempt[]|undefined>{
    return this.readChannelDeliveryHistory(tenantId,actionId,false) as Promise<readonly ChannelDeliveryAttempt[]|undefined>;
  }
  async allChannelDeliveryHistory(tenantId:string,actionId:string):Promise<readonly AllChannelDeliveryAttempt[]|undefined>{
    return this.readChannelDeliveryHistory(tenantId,actionId,true);
  }
  private async readChannelDeliveryHistory(tenantId:string,actionId:string,github:boolean):Promise<readonly AllChannelDeliveryAttempt[]|undefined>{
    return this.withTenant(tenantId,async client=>{
      const exists=await client.query('SELECT 1 FROM vrx_control.action_proposals WHERE tenant_id=$1 AND action_id=$2',[tenantId,actionId]);
      if(exists.rows.length===0)return undefined;
      // Both fixed table names are internal constants, never client selectors.
      const tables=[['slack','approval_delivery_jobs'],['teams','teams_delivery_jobs']];if(github)tables.push(['github','github_review_delivery_jobs']);
      const parts=tables.map(([provider,table])=>`(SELECT '${provider}'::text AS provider,
        tenant_id AS "tenantId",action_id AS "actionId",job_id::text AS "jobId",installation_id AS "installationId",installation_generation::text AS generation,
        action_digest AS "actionDigest",decision_context_digest AS "decisionContextDigest",state,
        to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS "createdAt",
        to_char(updated_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS "updatedAt",
        to_char(expires_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS "expiresAt"
        FROM vrx_control.${table} WHERE tenant_id=$1 AND action_id=$2 ORDER BY created_at DESC,job_id DESC LIMIT 26)`);
      const result=await client.query<Omit<AllChannelDeliveryAttempt,'installationGeneration'>&{generation:string}>(
        `SELECT * FROM (${parts.join(' UNION ALL ')}) AS attempts ORDER BY "createdAt" DESC,"jobId" DESC,provider DESC LIMIT 26`,[tenantId,actionId]);
      return result.rows.map(({generation,...fields})=>({...fields,installationGeneration:Number(generation)}));
    },true);
  }

  async actionReview(tenantId:string,actionId:string):Promise<ActionReviewSource|undefined> {
    return this.withTenant(tenantId,async(client)=>{
      const result=await client.query<{normalized_intent:unknown;action_digest:string;decision_digest:string;decision_envelope:Buffer;
        records:unknown;active_policy_matches:boolean;authorization_outcome:string}>(
        `SELECT e.normalized_intent,e.action_digest,COALESCE(r.decision_digest,e.decision_digest) AS decision_digest,
          COALESCE(r.decision_envelope,e.decision_envelope) AS decision_envelope,m.records,s.authorization_outcome,
          EXISTS(SELECT 1 FROM vrx_execution.policy_activation p WHERE p.tenant_id=e.tenant_id AND p.status='active'
            AND p.bundle_digest=COALESCE(r.policy_bundle_digest,e.policy_bundle_digest)
            AND p.generation=COALESCE(r.activation_generation,e.activation_generation)) AS active_policy_matches
        FROM vrx_control.action_evaluations e JOIN vrx_control.action_proposal_state s USING(tenant_id,action_id)
        LEFT JOIN LATERAL (SELECT decision_digest,decision_envelope,policy_bundle_digest,activation_generation
          FROM vrx_control.action_reevaluation_runs WHERE tenant_id=e.tenant_id AND action_id=e.action_id ORDER BY run_number DESC LIMIT 1) r ON true
        LEFT JOIN vrx_control.action_evidence_manifests m ON m.tenant_id=e.tenant_id AND m.action_id=e.action_id
          AND m.decision_digest=COALESCE(r.decision_digest,e.decision_digest)
        WHERE e.tenant_id=$1 AND e.action_id=$2`,[tenantId,actionId]);
      const row=result.rows[0];if(!row)return undefined;
      if(result.rows.length!==1 || !Buffer.isBuffer(row.decision_envelope) || row.decision_envelope.length>262_144)throw new Error("REVIEW_CONTEXT_UNAVAILABLE");
      const raw=new TextDecoder("utf-8",{fatal:true}).decode(row.decision_envelope);rejectDuplicateJsonKeys(raw);
      const decision=JSON.parse(raw);
      const references=decision.payload?.signal_refs;
      if(!Array.isArray(references)||references.length>64||references.some((r)=>!r||typeof r.id!=="string"))throw new Error("REVIEW_CONTEXT_UNAVAILABLE");
      const signalIds=references.map((r)=>r.id);
      const signals=await client.query<Record<string,unknown>>(`SELECT * FROM vrx_control.decision_signal_evidence WHERE tenant_id=$1 AND action_id=$2 AND signal_id=ANY($3) ORDER BY signal_id LIMIT 65`,[tenantId,actionId,signalIds]);
      if(signals.rows.length!==signalIds.length || new Set(signalIds).size!==signalIds.length)throw new Error("REVIEW_CONTEXT_UNAVAILABLE");
      const attestations=signals.rows.map((signal)=>({schema_version:"1.1",tenant_id:tenantId,action_id:actionId,action_digest:signal.action_digest,
        signal_id:signal.signal_id,signal_digest:signal.signal_digest,contract_id:signal.contract_id,contract_package_digest:signal.contract_digest,
        provider_id:signal.provider_id,provider_model:signal.provider_model,provider_version:signal.provider_version,
        lifecycle_evidence_digest:signal.lifecycle_evidence_digest,input_digest:signal.input_digest,issued_at:decision.payload?.issued_at,
        expires_at:new Date(signal.expires_at as Date|string).toISOString(),signal:signal.signal_payload,
        lifecycle_evidence:{envelope:signal.lifecycle_envelope,report:signal.lifecycle_report,report_digest:signal.provider_report_digest,
          transition:{from_lifecycle:"CANARY",to_lifecycle:"ACTIVE"}}}));
      if(row.records!==null && !Array.isArray(row.records))throw new Error("REVIEW_CONTEXT_UNAVAILABLE");
      return {actionDigest:row.action_digest,decisionDigest:row.decision_digest,intent:row.normalized_intent,decision,
        evidence:row.records??[],signals:attestations,activePolicyMatches:row.active_policy_matches,authorizationOutcome:row.authorization_outcome};
    },true);
  }

  async ownedRevocationVersion(tenantId:string,principalId:string,targetKind:"agent"|"instance",targetId:string):Promise<number|undefined> {
    return this.withTenant(tenantId,async (client)=>{
      const target = targetKind==="agent"
        ? "SELECT version FROM vrx_identity.agents WHERE tenant_id=$1 AND agent_id=$3 AND owner_principal_id=$2 AND status IN ('active','suspended')"
        : `SELECT i.version FROM vrx_identity.agent_instances i JOIN vrx_identity.agents a USING(tenant_id,organization_id,agent_id)
           WHERE i.tenant_id=$1 AND i.instance_id=$3 AND a.owner_principal_id=$2 AND a.status IN ('active','suspended') AND i.status IN ('active','suspended')`;
      const result = await client.query<{version:string}>(`WITH target AS (${target}) SELECT target.version FROM target
        JOIN vrx_identity.principals p ON p.tenant_id=$1 AND p.principal_id=$2
        JOIN vrx_identity.organizations o ON o.tenant_id=p.tenant_id AND o.organization_id=p.organization_id
        JOIN vrx_identity.tenants t ON t.tenant_id=p.tenant_id
        WHERE p.principal_type='human' AND p.status='active' AND o.status='active' AND t.status='active'`,[tenantId,principalId,targetId]);
      return result.rows.length===1 ? Number(result.rows[0]!.version) : undefined;
    },true);
  }

  async enrollmentContext(tenantId: string, principalId: string): Promise<EnrollmentContext | undefined> {
    return this.withTenant(tenantId, async (client) => {
      const result = await client.query<{organization_id:string;version:string;identity_generation:string}>(
        `SELECT p.organization_id,o.version,t.identity_generation FROM vrx_identity.principals p
         JOIN vrx_identity.organizations o USING(tenant_id,organization_id) JOIN vrx_identity.tenants t USING(tenant_id)
         WHERE p.tenant_id=$1 AND p.principal_id=$2 AND p.principal_type='human' AND p.status='active' AND o.status='active' AND t.status='active'`,[tenantId,principalId]);
      const row = result.rows[0];
      return row && result.rows.length===1 ? {tenantId,ownerPrincipalId:principalId,organizationId:row.organization_id,
        organizationVersion:Number(row.version),identityGeneration:Number(row.identity_generation)} : undefined;
    }, true);
  }

  async integrationUsage(tenantId: string): Promise<readonly IntegrationUsage[]> {
    return this.withTenant(tenantId, async (client) => {
      const result = await client.query<{adapter_id:string; adapter_version:string; total:string; last_registered_at:Date|string;
        none:string; ready:string; consumed:string; completed:string; failed:string; unknown:string; expired:string}>(
        `SELECT a.adapter_id,a.adapter_version,count(*)::text AS total,max(a.created_at) AS last_registered_at,
          count(*) FILTER(WHERE d.status IS NULL)::text AS none,
          count(*) FILTER(WHERE d.status='READY')::text AS ready,
          count(*) FILTER(WHERE d.status='CONSUMED')::text AS consumed,
          count(*) FILTER(WHERE d.status='COMPLETED')::text AS completed,
          count(*) FILTER(WHERE d.status='FAILED')::text AS failed,
          count(*) FILTER(WHERE d.status='OUTCOME_UNKNOWN')::text AS unknown,
          count(*) FILTER(WHERE d.status='EXPIRED')::text AS expired
        FROM vrx_execution.actions a LEFT JOIN LATERAL
          (SELECT status FROM vrx_execution.dispatch_admissions WHERE tenant_id=a.tenant_id AND action_id=a.action_id ORDER BY issued_at DESC LIMIT 1) d ON true
        WHERE a.tenant_id=$1 GROUP BY a.adapter_id,a.adapter_version
        ORDER BY max(a.created_at) DESC,a.adapter_id,a.adapter_version LIMIT 100`, [tenantId]);
      return result.rows.map((row) => ({adapterId:row.adapter_id,adapterVersion:row.adapter_version,
        registeredActionCount:Number(row.total),lastRegisteredAt:new Date(row.last_registered_at).toISOString(),
        admissions:{NONE:Number(row.none),READY:Number(row.ready),CONSUMED:Number(row.consumed),COMPLETED:Number(row.completed),
          FAILED:Number(row.failed),OUTCOME_UNKNOWN:Number(row.unknown),EXPIRED:Number(row.expired)}}));
    }, true);
  }

  async identityChanges(tenantId: string): Promise<readonly IdentityChange[]> {
    return this.withTenant(tenantId, async (client) => {
      const result = await client.query<{event_id: string; actor_id: string; object_id: string; version: string;
        identity_generation: string; operation: "enroll" | "revoke" | "retire-organization" | "bootstrap-organization" | "bootstrap-console-root"; occurred_at: string}>(
        `SELECT event_id,actor_id,object_id,version,identity_generation,operation,occurred_at
         FROM vrx_identity.identity_events WHERE tenant_id=$1 AND operation IN ('enroll','revoke','retire-organization','bootstrap-organization','bootstrap-console-root')
         ORDER BY occurred_at DESC,event_id DESC LIMIT 100`, [tenantId]);
      return result.rows.map((row) => ({eventId: row.event_id, actorId: row.actor_id, objectId: row.object_id,
        version: Number(row.version), identityGeneration: Number(row.identity_generation), operation: row.operation,
        occurredAt: new Date(Number(row.occurred_at) * 1000).toISOString()}));
    }, true);
  }

  async appendAction(snapshot: ActionSnapshot, incident?: Incident, audit?: OperationalAudit) {
    await this.withTenant(snapshot.tenantId, async (client) => {
      await client.query(
        "INSERT INTO vrx_control.action_snapshots(tenant_id,action_id,version,snapshot) VALUES($1,$2,$3,$4::jsonb)",
        [snapshot.tenantId, snapshot.actionId, snapshot.version, JSON.stringify(snapshot)],
      );
      if (incident) {
        if (!audit || audit.tenantId !== snapshot.tenantId || audit.objectId !== incident.id || audit.objectVersion !== incident.version || audit.operation !== "OPEN" || incident.tenantId !== snapshot.tenantId || incident.actionId !== snapshot.actionId || incident.actionVersion !== snapshot.version || incident.status !== "OPEN" || incident.version !== 1) throw new Error("INCIDENT_ACTION_MISMATCH");
        await client.query(
          `INSERT INTO vrx_control.incidents
            (tenant_id,incident_id,action_id,action_version,version,status,summary,expected_state,observed_state,opened_at,updated_at,disposition)
           VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb,$10,$11,$12)`,
          [incident.tenantId, incident.id, incident.actionId, incident.actionVersion, incident.version, incident.status,
            incident.summary, JSON.stringify(incident.expectedState), JSON.stringify(incident.observedState), incident.openedAt,
            incident.updatedAt, incident.disposition ?? null],
        );
        await client.query(
          `INSERT INTO vrx_control.operational_audit
            (tenant_id,event_id,actor_principal_id,object_type,object_id,object_version,operation,occurred_at)
           VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
          [audit.tenantId, audit.eventId, audit.actorPrincipalId, audit.objectType, audit.objectId, audit.objectVersion, audit.operation, audit.occurredAt],
        );
      }
    });
  }

  async findReceiptImport(tenantId: string, receiptId: string): Promise<ReceiptImport | undefined> {
    return this.withTenant(tenantId, async (client) => {
      const result = await client.query<{ receipt_id: string; receipt_digest: string; action_id: string; action_version: string }>(
        "SELECT receipt_id,receipt_digest,action_id,action_version FROM vrx_control.receipt_imports WHERE tenant_id=$1 AND receipt_id=$2",
        [tenantId, receiptId],
      );
      const row = result.rows[0];
      return row ? Object.freeze({ receiptId: row.receipt_id, receiptDigest: row.receipt_digest, actionId: row.action_id, actionVersion: Number(row.action_version) }) : undefined;
    });
  }

  async appendImportedAction(snapshot: ActionSnapshot, importerPrincipalId: string, importedAt: string, incident?: Incident, audit?: OperationalAudit): Promise<"RECORDED" | "ALREADY_RECORDED"> {
    if (!snapshot.sourceReceiptId || !snapshot.sourceReceiptDigest || !/^sha256:[0-9a-f]{64}$/.test(snapshot.sourceReceiptDigest)
      || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(importerPrincipalId) || !Number.isFinite(Date.parse(importedAt))) throw new Error("INVALID_RECEIPT_IMPORT");
    return this.withTenant(snapshot.tenantId, async (client) => {
      await client.query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))", [`receipt-import:${snapshot.tenantId}:${snapshot.sourceReceiptId}`]);
      const prior = await client.query<{ receipt_digest: string; action_id: string; action_version: string }>(
        "SELECT receipt_digest,action_id,action_version FROM vrx_control.receipt_imports WHERE tenant_id=$1 AND receipt_id=$2",
        [snapshot.tenantId, snapshot.sourceReceiptId],
      );
      if (prior.rows[0]) {
        if (prior.rows[0].receipt_digest !== snapshot.sourceReceiptDigest || prior.rows[0].action_id !== snapshot.actionId) throw new Error("RECEIPT_IMPORT_CONFLICT");
        return "ALREADY_RECORDED";
      }
      await client.query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))", [`receipt-action:${snapshot.tenantId}:${snapshot.actionId}`]);
      const priorAction = await client.query("SELECT receipt_id FROM vrx_control.receipt_imports WHERE tenant_id=$1 AND action_id=$2", [snapshot.tenantId, snapshot.actionId]);
      if (priorAction.rows.length) throw new Error("ACTION_ALREADY_IMPORTED");
      await client.query(
        "INSERT INTO vrx_control.action_snapshots(tenant_id,action_id,version,snapshot) VALUES($1,$2,$3,$4::jsonb)",
        [snapshot.tenantId, snapshot.actionId, snapshot.version, JSON.stringify(snapshot)],
      );
      await client.query(
        `INSERT INTO vrx_control.receipt_imports
          (tenant_id,receipt_id,receipt_digest,action_id,action_version,importer_principal_id,imported_at)
         VALUES($1,$2,$3,$4,$5,$6,$7)`,
        [snapshot.tenantId, snapshot.sourceReceiptId, snapshot.sourceReceiptDigest, snapshot.actionId, snapshot.version, importerPrincipalId, importedAt],
      );
      if (incident) {
        if (!audit || audit.tenantId !== snapshot.tenantId || audit.objectId !== incident.id || audit.objectVersion !== incident.version || audit.operation !== "OPEN"
          || incident.tenantId !== snapshot.tenantId || incident.actionId !== snapshot.actionId || incident.actionVersion !== snapshot.version
          || incident.status !== "OPEN" || incident.version !== 1) throw new Error("INCIDENT_ACTION_MISMATCH");
        await client.query(
          `INSERT INTO vrx_control.incidents
            (tenant_id,incident_id,action_id,action_version,version,status,summary,expected_state,observed_state,opened_at,updated_at,disposition)
           VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb,$10,$11,$12)`,
          [incident.tenantId, incident.id, incident.actionId, incident.actionVersion, incident.version, incident.status, incident.summary,
            JSON.stringify(incident.expectedState), JSON.stringify(incident.observedState), incident.openedAt, incident.updatedAt, incident.disposition ?? null],
        );
        await client.query(
          `INSERT INTO vrx_control.operational_audit
            (tenant_id,event_id,actor_principal_id,object_type,object_id,object_version,operation,occurred_at)
           VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
          [audit.tenantId, audit.eventId, audit.actorPrincipalId, audit.objectType, audit.objectId, audit.objectVersion, audit.operation, audit.occurredAt],
        );
      }
      return "RECORDED";
    });
  }

  async listActions(tenantId: string, limit = 100) {
    return this.withTenant(tenantId, async (client) => {
      const result = await client.query<{ snapshot: ActionSnapshot }>(
        "SELECT snapshot FROM (SELECT DISTINCT ON(action_id) action_id,snapshot FROM vrx_control.action_snapshots WHERE tenant_id=$1 ORDER BY action_id,version DESC) latest ORDER BY (snapshot->>'observedAt') DESC,action_id LIMIT $2",
        [tenantId, Math.max(1, Math.min(100, limit))],
      );
      return Object.freeze(result.rows.map((row) => Object.freeze(row.snapshot)));
    });
  }

  async latestAction(tenantId:string,actionId:string){
    return this.withTenant(tenantId,async client=>{
      const result=await client.query<{snapshot:ActionSnapshot}>("SELECT snapshot FROM vrx_control.action_snapshots WHERE tenant_id=$1 AND action_id=$2 ORDER BY version DESC LIMIT 1",[tenantId,actionId]);
      return result.rows[0]?.snapshot;
    });
  }
  async listActionsById(tenantId:string,after:string|null){
    return this.withTenant(tenantId,async client=>{
      const result=await client.query<{action_id:string;version:string;snapshot:ActionSnapshot}>(`SELECT action_id,version,snapshot FROM (SELECT DISTINCT ON(action_id COLLATE "C") action_id,version,snapshot FROM vrx_control.action_snapshots WHERE tenant_id=$1 AND ($2::text IS NULL OR action_id COLLATE "C">$2) ORDER BY action_id COLLATE "C",version DESC) latest ORDER BY action_id COLLATE "C" LIMIT 26`,[tenantId,after]);
      if(result.rows.some(row=>row.snapshot.actionId!==row.action_id||row.snapshot.version!==Number(row.version)))throw new Error("INVENTORY_UNAVAILABLE");
      return Object.freeze(result.rows.map(row=>row.snapshot));
    });
  }
  async listIncidentsById(tenantId:string,after:string|null){
    return this.withTenant(tenantId,async client=>{
      const result=await client.query<IncidentRow>(`SELECT * FROM vrx_control.incidents WHERE tenant_id=$1 AND ($2::text IS NULL OR incident_id COLLATE "C">$2) ORDER BY incident_id COLLATE "C" LIMIT 26`,[tenantId,after]);
      return Object.freeze(result.rows.map(decodeIncident));
    });
  }

  async operationalMetricRows(tenantId: string): Promise<readonly OperationalMetricRow[]> {
    return this.withTenant(tenantId, async (client) => {
      const result = await client.query<{ dimension: OperationalMetricRow["dimension"]; value: string; count: string }>(
        `WITH imported AS (
           SELECT DISTINCT ON(action_id) action_id,snapshot FROM vrx_control.action_snapshots
            WHERE tenant_id=$1 ORDER BY action_id,version DESC
         ), proposal_current AS (
           SELECT p.action_id,jsonb_build_object(
             'decision',s.authorization_outcome,
             'execution',COALESCE(x.execution,CASE WHEN s.execution='DISPATCHING' THEN 'EXECUTING' ELSE s.execution END),
             'reconciliation',s.reconciliation,
             'riskTier',COALESCE(convert_from(COALESCE(r.decision_envelope,e.decision_envelope),'UTF8')::jsonb #>> '{payload,risk_tier}','UNRECORDED')
           ) AS snapshot
           FROM vrx_control.action_proposals p JOIN vrx_control.action_proposal_state s USING(tenant_id,action_id)
           LEFT JOIN vrx_control.action_evaluations e USING(tenant_id,action_id)
           LEFT JOIN LATERAL (
             SELECT decision_envelope FROM vrx_control.action_reevaluation_runs r
             WHERE r.tenant_id=p.tenant_id AND r.action_id=p.action_id ORDER BY run_number DESC LIMIT 1
           ) r ON true
           LEFT JOIN LATERAL (
             SELECT CASE d.status WHEN 'READY' THEN 'CLAIMED' WHEN 'CONSUMED' THEN 'EXECUTING'
               WHEN 'COMPLETED' THEN 'EXECUTED' WHEN 'FAILED' THEN 'EXECUTION_FAILED'
               WHEN 'EXPIRED' THEN 'EXECUTION_FAILED' WHEN 'OUTCOME_UNKNOWN' THEN 'OUTCOME_UNKNOWN' ELSE 'CLAIMED' END AS execution
             FROM vrx_execution.claims c LEFT JOIN LATERAL (
               SELECT status FROM vrx_execution.dispatch_admissions d
               WHERE d.tenant_id=c.tenant_id AND d.action_id=c.action_id AND d.claim_id=c.claim_id
               ORDER BY d.issued_at DESC,d.authorization_id DESC LIMIT 1
             ) d ON true WHERE c.tenant_id=p.tenant_id AND c.action_id=p.action_id ORDER BY c.created_at DESC LIMIT 1
           ) x ON true
           WHERE p.tenant_id=$1 AND NOT EXISTS(SELECT 1 FROM imported i WHERE i.action_id=p.action_id)
         ), latest AS (
           SELECT action_id,snapshot FROM imported UNION ALL SELECT action_id,snapshot FROM proposal_current
         ), metrics AS (
           SELECT 'decision'::text AS dimension,CASE WHEN snapshot->>'decision' IN ('EVALUATING','ALLOW','DENY','REQUIRE_APPROVAL','REQUIRE_VERIFICATION','DEFER','ERROR_FAIL_CLOSED') THEN snapshot->>'decision' ELSE '__INVALID__' END AS value,count(*)::text AS count FROM latest GROUP BY 1,2
           UNION ALL SELECT 'execution',CASE WHEN snapshot->>'execution' IN ('NOT_STARTED','CLAIMED','EXECUTING','EXECUTED','EXECUTION_FAILED','OUTCOME_UNKNOWN') THEN snapshot->>'execution' ELSE '__INVALID__' END,count(*)::text FROM latest GROUP BY 1,2
           UNION ALL SELECT 'reconciliation',CASE WHEN snapshot->>'reconciliation' IN ('NOT_STARTED','IN_PROGRESS','VERIFIED','DRIFT_DETECTED','RECONCILIATION_FAILED','INDETERMINATE') THEN snapshot->>'reconciliation' ELSE '__INVALID__' END,count(*)::text FROM latest GROUP BY 1,2
           UNION ALL SELECT 'risk_tier',CASE WHEN snapshot->>'riskTier' IN ('R0','R1','R2','R3','R4','UNRECORDED') THEN snapshot->>'riskTier' ELSE '__INVALID__' END,count(*)::text FROM latest GROUP BY 1,2
           UNION ALL SELECT 'incident_status',CASE WHEN status IN ('OPEN','ACKNOWLEDGED','RESOLVED') THEN status ELSE '__INVALID__' END,count(*)::text FROM vrx_control.incidents WHERE tenant_id=$1 GROUP BY 1,2
         ) SELECT dimension,value,count FROM metrics ORDER BY dimension,value`,
        [tenantId],
      );
      return Object.freeze(result.rows.map((row) => Object.freeze({ dimension: row.dimension, value: row.value, count: Number(row.count) })));
    });
  }

  async listIncidents(tenantId: string, limit = 100) {
    return this.withTenant(tenantId, async (client) => {
      const result = await client.query<IncidentRow>("SELECT * FROM vrx_control.incidents WHERE tenant_id=$1 ORDER BY updated_at DESC,incident_id LIMIT $2", [tenantId, Math.max(1, Math.min(100, limit))]);
      return Object.freeze(result.rows.map(decodeIncident));
    });
  }

  async actionHistoryHead(tenantId:string,actionId:string){
    return this.withTenant(tenantId,async client=>{
      const result=await client.query<{head:string|null}>('SELECT max(version)::text AS head FROM vrx_control.action_snapshots WHERE tenant_id=$1 AND action_id=$2',[tenantId,actionId]);
      return result.rows[0]?.head===null||!result.rows[0]?undefined:Number(result.rows[0].head);
    });
  }
  async listActionHistory(tenantId:string,actionId:string,position:ActionHistoryPosition){
    if(tenantId!==position.tenantId||actionId!==position.actionId)throw new Error('INVALID_ACTION_HISTORY_CURSOR');
    return this.withTenant(tenantId,async client=>{
      const result=await client.query<{version:string;snapshot:ActionSnapshot}>(`SELECT version,snapshot FROM vrx_control.action_snapshots WHERE tenant_id=$1 AND action_id=$2 AND version<=$3 AND ($4::bigint IS NULL OR version<$4) ORDER BY version DESC LIMIT 26`,[tenantId,actionId,position.head,position.before]);
      if(result.rows.some(row=>row.snapshot.version!==Number(row.version)))throw new Error('ACTION_HISTORY_UNAVAILABLE');
      return Object.freeze(result.rows.map(row=>row.snapshot));
    });
  }

  async lifecycleMetrics(tenantId: string, from: string, to: string): Promise<readonly LifecycleMetric[]> {
    return this.withTenant(tenantId, async (client) => {
      const result = await client.query<{
        phase: LifecycleMetric["phase"]; completed_count: string; pending_count: string; invalid_count: string;
        mean_ms: number | null; p50_ms: number | null; p95_ms: number | null; maximum_ms: number | null;
      }>(`WITH phases(phase) AS (VALUES ('PROPOSAL_TO_FIRST_DECISION'),('DISPATCH_TO_TERMINAL'),('RECEIPT_SIGNING'),('RECEIPT_COMMITMENT')),
        samples AS (
          SELECT 'PROPOSAL_TO_FIRST_DECISION'::text AS phase,p.created_at AS started,e.published_at AS ended
            FROM vrx_control.action_proposals p LEFT JOIN vrx_control.action_evaluations e USING(tenant_id,action_id) WHERE p.tenant_id=$1
          UNION ALL SELECT 'DISPATCH_TO_TERMINAL',consumed_at,completed_at FROM vrx_execution.dispatch_admissions WHERE tenant_id=$1 AND consumed_at IS NOT NULL
          UNION ALL SELECT 'RECEIPT_SIGNING',created_at,signed_at FROM vrx_execution.execution_receipt_outbox WHERE tenant_id=$1
          UNION ALL SELECT 'RECEIPT_COMMITMENT',signed_at,committed_at FROM vrx_execution.execution_receipt_outbox WHERE tenant_id=$1 AND signed_at IS NOT NULL
        ), bounded AS (
          SELECT phase,ended,
            ended IS NOT NULL AND (NOT isfinite(ended) OR ended<started OR ended>$3::timestamptz) AS invalid,
            CASE WHEN ended IS NOT NULL AND isfinite(ended) AND ended>=started AND ended<=$3::timestamptz THEN extract(epoch FROM (ended-started))*1000 END AS ms
          FROM samples WHERE isfinite(started) AND started>=$2::timestamptz AND started<$3::timestamptz
        ) SELECT p.phase,
          count(b.ms)::text AS completed_count,
          count(*) FILTER(WHERE b.phase IS NOT NULL AND b.ended IS NULL)::text AS pending_count,
          count(*) FILTER(WHERE b.invalid)::text AS invalid_count,
          avg(b.ms)::double precision AS mean_ms,
          percentile_cont(0.5) WITHIN GROUP(ORDER BY b.ms)::double precision AS p50_ms,
          percentile_cont(0.95) WITHIN GROUP(ORDER BY b.ms)::double precision AS p95_ms,
          max(b.ms)::double precision AS maximum_ms
        FROM phases p LEFT JOIN bounded b USING(phase) GROUP BY p.phase ORDER BY p.phase`,[tenantId,from,to]);
      return Object.freeze(result.rows.map((row) => Object.freeze({phase:row.phase,completedCount:Number(row.completed_count),
        pendingCount:Number(row.pending_count),invalidCount:Number(row.invalid_count),meanMs:row.mean_ms,p50Ms:row.p50_ms,p95Ms:row.p95_ms,maximumMs:row.maximum_ms})));
    });
  }

  async listAgents(tenantId: string, limit = 100) {
    return this.agentRecords(tenantId,limit);
  }

  async fleetOverview(tenantId: string, generatedAt: string, after?: string): Promise<FleetOverview> {
    return this.withTenant(tenantId,async (client) => {
      const source=await client.query<{tenant_status:string;bundle_digest:string|null;generation:string|null;policy_status:"active"|"suspended"|null}>(
        `SELECT t.status AS tenant_status,p.bundle_digest,p.generation::text,p.status AS policy_status
          FROM vrx_identity.tenants t LEFT JOIN vrx_execution.policy_activation p USING(tenant_id) WHERE t.tenant_id=$1`,[tenantId]);
      const state=source.rows[0];
      if (!state) throw new Error("FLEET_OVERVIEW_UNAVAILABLE");
      const counts=await client.query<{agent_count:string;active_count:string;offered_count:string}>(
        `WITH active AS (SELECT i.instance_id FROM vrx_identity.agent_instances i
          JOIN vrx_identity.agents a USING(tenant_id,organization_id,agent_id)
          JOIN vrx_identity.principals p USING(tenant_id,organization_id,principal_id)
          JOIN vrx_identity.organizations o USING(tenant_id,organization_id)
          JOIN vrx_identity.tenants t USING(tenant_id)
          WHERE i.tenant_id=$1 AND i.status='active' AND a.status='active' AND p.status='active' AND o.status='active' AND t.status='active'
            AND i.expires_at>extract(epoch FROM $2::timestamptz)) SELECT
          (SELECT count(*)::text FROM vrx_identity.agents WHERE tenant_id=$1) AS agent_count,
          (SELECT count(*)::text FROM active) AS active_count,
          (SELECT count(*)::text FROM active i JOIN vrx_control.fleet_policy_offers f ON f.tenant_id=$1 AND f.instance_id=i.instance_id
            WHERE f.policy_digest=$3 AND f.generation=$4 AND $5::boolean) AS offered_count`,
        [tenantId,generatedAt,state.bundle_digest,state.generation,state.policy_status==='active']);
      const records=await client.query<{agent_id:string;instance_id:string;principal_id:string;organization_id:string;status:string;expires_at:string;
        last_offered_at:Date|null;policy_digest:string|null;generation:string|null;offered_current:boolean}>(
        `SELECT i.agent_id,i.instance_id,i.principal_id,i.organization_id,i.status,i.expires_at::text,
          f.last_offered_at,f.policy_digest,f.generation::text,
          EXISTS(SELECT 1 FROM vrx_control.fleet_policy_offers offered
            WHERE offered.tenant_id=i.tenant_id AND offered.instance_id=i.instance_id
              AND offered.policy_digest=$2 AND offered.generation=$3 AND $4::boolean) AS offered_current
          FROM vrx_identity.agent_instances i LEFT JOIN LATERAL (
            SELECT last_offered_at,policy_digest,generation FROM vrx_control.fleet_policy_offers f
            WHERE f.tenant_id=i.tenant_id AND f.instance_id=i.instance_id ORDER BY last_offered_at DESC,policy_digest LIMIT 1
          ) f ON true WHERE i.tenant_id=$1 AND ($5::text IS NULL OR i.instance_id COLLATE "C">$5::text COLLATE "C")
          ORDER BY i.instance_id COLLATE "C" LIMIT 101`,
        [tenantId,state.bundle_digest,state.generation,state.policy_status==='active',after??null]);
      const total=counts.rows[0]!;
      return Object.freeze({tenantId,tenantStatus:state.tenant_status,generatedAt,
        currentPolicy:state.bundle_digest&&state.generation&&state.policy_status?Object.freeze({digest:state.bundle_digest,generation:Number(state.generation),status:state.policy_status}):null,
        agentCount:Number(total.agent_count),activeInstanceCount:Number(total.active_count),offeredCurrentPolicyCount:Number(total.offered_count),limit:100 as const,
        hasMore:records.rows.length>100,
        instances:Object.freeze(records.rows.slice(0,100).map((row)=>Object.freeze({agentId:row.agent_id,instanceId:row.instance_id,principalId:row.principal_id,
          organizationId:row.organization_id,status:row.status,expiresAt:new Date(Number(row.expires_at)*1000).toISOString(),
          lastOfferedAt:row.last_offered_at?.toISOString()??null,lastOfferedDigest:row.policy_digest,lastOfferedGeneration:row.generation?Number(row.generation):null,
          offeredCurrentPolicy:row.offered_current}))) });
    },true);
  }

  private async agentRecords(tenantId: string, limit = 100) {
    return this.withTenant(tenantId, async (client) => {
      const result = await client.query<{
        agent_id: string; organization_id: string; owner_principal_id: string; runtime_type: string; trust_domain: string;
        status: string; version: string; instance_id: string | null; agent_principal_id: string | null; instance_status: string | null; expires_at: string | null;
        last_activity: Date | null; recorded_actions: string; denied_actions: string;
        risk_history: Record<"R0" | "R1" | "R2" | "R3" | "R4" | "UNRECORDED",number>; grant_ids: string[];
      }>(
        `WITH latest_snapshots AS (
           SELECT DISTINCT ON(action_id) action_id,snapshot,recorded_at FROM vrx_control.action_snapshots
            WHERE tenant_id=$1 ORDER BY action_id,version DESC
         ), history AS (
           SELECT p.action_id,p.identity_projection->>'agent_id' AS agent_id,
                  COALESCE(s.authorization_outcome,'EVALUATING') AS decision,
                  snapshot.snapshot->>'riskTier' AS risk_tier,
                  GREATEST(p.created_at,s.updated_at,snapshot.recorded_at) AS activity_at
             FROM vrx_control.action_proposals p
             LEFT JOIN vrx_control.action_proposal_state s ON s.tenant_id=p.tenant_id AND s.action_id=p.action_id
             LEFT JOIN latest_snapshots snapshot ON snapshot.action_id=p.action_id WHERE p.tenant_id=$1
           UNION ALL
           SELECT snapshot.action_id,link.agent_id,snapshot.snapshot->>'decision',snapshot.snapshot->>'riskTier',snapshot.recorded_at
             FROM latest_snapshots snapshot JOIN vrx_identity.agent_principal_links link
               ON link.tenant_id=$1 AND link.principal_id=snapshot.snapshot->>'principalId'
            WHERE NOT EXISTS(SELECT 1 FROM vrx_control.action_proposals p WHERE p.tenant_id=$1 AND p.action_id=snapshot.action_id)
         ), activity AS (
           SELECT agent_id,max(activity_at) AS last_activity,count(*)::text AS recorded_actions,
                  count(*) FILTER(WHERE decision='DENY')::text AS denied_actions,
                  jsonb_build_object('R0',count(*) FILTER(WHERE risk_tier='R0'),'R1',count(*) FILTER(WHERE risk_tier='R1'),
                    'R2',count(*) FILTER(WHERE risk_tier='R2'),'R3',count(*) FILTER(WHERE risk_tier='R3'),
                    'R4',count(*) FILTER(WHERE risk_tier='R4'),
                    'UNRECORDED',count(*) FILTER(WHERE risk_tier IS NULL OR risk_tier NOT IN ('R0','R1','R2','R3','R4'))) AS risk_history
             FROM history GROUP BY agent_id
         ) SELECT a.agent_id,a.organization_id,a.owner_principal_id,a.runtime_type,a.trust_domain,a.status,a.version,
                i.instance_id,link.principal_id AS agent_principal_id,i.status AS instance_status,i.expires_at,
                activity.last_activity,COALESCE(activity.recorded_actions,'0') AS recorded_actions,
                COALESCE(activity.denied_actions,'0') AS denied_actions,
                COALESCE(activity.risk_history,'{"R0":0,"R1":0,"R2":0,"R3":0,"R4":0,"UNRECORDED":0}'::jsonb) AS risk_history,
                ARRAY(SELECT g.id FROM vrx_delegation.grants g WHERE g.tenant_id=a.tenant_id
                  AND g.organization_id=a.organization_id AND g.subject_id=link.principal_id AND g.status='active'
                  ORDER BY g.id LIMIT 100) AS grant_ids
           FROM vrx_identity.agents a LEFT JOIN vrx_identity.agent_instances i
             ON i.tenant_id=a.tenant_id AND i.organization_id=a.organization_id AND i.agent_id=a.agent_id
           LEFT JOIN vrx_identity.agent_principal_links link ON link.tenant_id=a.tenant_id AND link.agent_id=a.agent_id
           LEFT JOIN activity ON activity.agent_id=a.agent_id
          WHERE a.tenant_id=$1 ORDER BY a.agent_id,i.instance_id LIMIT $2`,
        [tenantId, Math.max(1, Math.min(100, limit))],
      );
      const count=(value: string | number) => {
        const number=Number(value);
        if (!Number.isSafeInteger(number) || number<0) throw new Error("AGENT_ACTIVITY_COUNT_INVALID");
        return number;
      };
      return Object.freeze(result.rows.map((row): AgentConsoleRecord => Object.freeze({
        agentId: row.agent_id, organizationId: row.organization_id, ownerPrincipalId: row.owner_principal_id,
        runtimeType: row.runtime_type, trustDomain: row.trust_domain, status: row.status, version: Number(row.version),
        ...(row.instance_id ? { instanceId: row.instance_id } : {}), ...(row.agent_principal_id ? { agentPrincipalId: row.agent_principal_id } : {}),
        ...(row.instance_status ? { instanceStatus: row.instance_status } : {}),
        ...(row.expires_at ? { expiresAt: new Date(Number(row.expires_at) * 1000).toISOString() } : {}),
        ...(row.last_activity ? { lastActivityAt: new Date(row.last_activity).toISOString() } : {}),
        recordedActions:count(row.recorded_actions), deniedActions:count(row.denied_actions),
        recordedRiskHistory:Object.freeze({R0:count(row.risk_history.R0),R1:count(row.risk_history.R1),R2:count(row.risk_history.R2),
          R3:count(row.risk_history.R3),R4:count(row.risk_history.R4),UNRECORDED:count(row.risk_history.UNRECORDED)}),registeredGrantIds:Object.freeze([...row.grant_ids]),
      })));
    });
  }

  async listDelegations(tenantId: string, limit = 100) {
    return this.withTenant(tenantId, async (client) => {
      const result = await client.query<{
        kind: DelegationConsoleRecord["kind"]; id: string; organization_id: string; issuer_id: string | null; subject_id: string | null;
        parent_id: string | null; root_id: string | null; digest: string; status: string; version: string;
        cap: string | null; charged: string | null; reserved: string | null; payload: string;
      }>(
        `SELECT * FROM (
           SELECT 'root'::text AS kind,id,organization_id,issuer_id,NULL::text AS subject_id,NULL::text AS parent_id,id AS root_id,
                  digest,status,version,cap,charged,reserved,payload FROM vrx_delegation.roots WHERE tenant_id=$1
           UNION ALL
           SELECT 'grant'::text,id,organization_id,issuer_id,subject_id,parent_id,root_id,digest,status,version,cap,charged,reserved,payload
             FROM vrx_delegation.grants WHERE tenant_id=$1
           UNION ALL
           SELECT 'ceiling'::text,id,organization_id,NULL::text AS issuer_id,agent_id AS subject_id,NULL::text AS parent_id,NULL::text AS root_id,
                  digest,status,version,NULL::bigint AS cap,NULL::bigint AS charged,NULL::bigint AS reserved,payload
             FROM vrx_delegation.ceilings WHERE tenant_id=$1
         ) nodes ORDER BY kind,id LIMIT $2`,
        [tenantId, Math.max(1, Math.min(100, limit))],
      );
      return Object.freeze(result.rows.map((row): DelegationConsoleRecord => {
        if (Buffer.byteLength(row.payload, "utf8") > 65_536) throw new Error("DELEGATION_PROJECTION_TOO_LARGE");
        let payload: unknown;
        try { payload = JSON.parse(row.payload) as unknown; } catch { throw new Error("INVALID_DELEGATION_PROJECTION"); }
        return Object.freeze({ kind: row.kind, id: row.id, organizationId: row.organization_id,
          ...(row.issuer_id ? { issuerId: row.issuer_id } : {}), ...(row.subject_id ? { subjectId: row.subject_id } : {}),
          ...(row.parent_id ? { parentId: row.parent_id } : {}), ...(row.root_id ? { rootId: row.root_id } : {}),
          digest: row.digest, status: row.status, version: Number(row.version), ...(row.cap ? { cap: Number(row.cap) } : {}),
          ...(row.charged ? { charged: Number(row.charged) } : {}), ...(row.reserved ? { reserved: Number(row.reserved) } : {}), payload });
      }));
    });
  }

  async listApprovals(tenantId: string, limit = 100) {
    return this.withTenant(tenantId, async (client) => {
      const result = await client.query<{
        approval_id: string; action_id: string; action_digest: string; decision_context_digest: string;
        reviewer_principal_id: string; disposition: ApprovalConsoleRecord["disposition"]; envelope: unknown;
        issued_at: Date | string; expires_at: Date | string;
      }>(
        `SELECT approval_id,action_id,action_digest,decision_context_digest,reviewer_principal_id,disposition,issued_at,expires_at,envelope
           FROM vrx_approval.approvals WHERE tenant_id=$1 ORDER BY issued_at DESC,approval_id LIMIT $2`,
        [tenantId, Math.max(1, Math.min(100, limit))],
      );
      return Object.freeze(result.rows.map((row): ApprovalConsoleRecord => {
        const issuedAt = new Date(row.issued_at).toISOString();
        const expiresAt = new Date(row.expires_at).toISOString();
        return Object.freeze({
          approvalId: row.approval_id, actionId: row.action_id, actionDigest: row.action_digest,
          decisionContextDigest: row.decision_context_digest, reviewerPrincipalId: row.reviewer_principal_id,
          disposition: row.disposition, issuedAt, expiresAt,
          signatureStatus: verifyApprovalEnvelope(tenantId, row, issuedAt, expiresAt),
        });
      }));
    });
  }

  async evidenceHeads(tenantId:string):Promise<readonly EvidenceLogHead[]> {
    return this.withTenant(tenantId, async client=>{
      const result=await client.query<{log_id:string;tree_size:string}>('SELECT log_id,max(tree_size)::text AS tree_size FROM vrx_log.entries WHERE tenant_id=$1 GROUP BY log_id ORDER BY log_id COLLATE "C" LIMIT 65',[tenantId]);
      if(result.rows.length>64)throw new Error("EVIDENCE_HISTORY_UNAVAILABLE");
      return Object.freeze(result.rows.map(row=>Object.freeze({logId:row.log_id,treeSize:Number(row.tree_size)})));
    });
  }
  async listEvidenceHistory(tenantId:string,query:string,limit:number,filters:EvidenceSearch,position:EvidenceHistoryPosition){
    if(position.tenantId!==tenantId)throw new Error("INVALID_EVIDENCE_CURSOR");
    return this.readEvidence(tenantId,query,limit,filters,position);
  }
  async listEvidence(tenantId: string, query = "", limit = 25, filters: EvidenceSearch = {}): Promise<readonly EvidenceRecord[]> {
    return this.readEvidence(tenantId,query,limit,filters);
  }
  async listEvidenceByReceiptIds(tenantId:string,receiptIds:readonly string[]):Promise<readonly EvidenceRecord[]> {
    if(!Array.isArray(receiptIds)||receiptIds.length<1||receiptIds.length>20||new Set(receiptIds).size!==receiptIds.length||receiptIds.some(id=>typeof id!=='string'||!id.length||id.length>128||/[\r\n]/.test(id)||!/^[A-Za-z0-9][A-Za-z0-9._:-]*$/.test(id)))throw Error('INVALID_EVIDENCE_QUERY');
    const deadline=performance.now()+5_000;
    const legacy=await this.readEvidence(tenantId,'',21,{},undefined,receiptIds).catch(()=>{throw Error('EVIDENCE_UNAVAILABLE');});
    const ids=receiptIds.filter(id=>/^v2:[a-f0-9]{64}$/.test(id));
    if(!ids.length)return legacy;
    return this.withTenant(tenantId,async client=>{
      await client.query(limitEvidenceStatement);
      const selected=await client.query<{action_id:string;authorization_id:string;receipt_id:string;committed_at:Date|string;bundle:unknown;commitment:unknown}>(
        'SELECT action_id,authorization_id,receipt_id,committed_at,bundle,commitment FROM vrx_execution_private.generic_console_receipts($1,$2)',[tenantId,ids]);
      if(selected.rows.length>ids.length||new Set(selected.rows.map(row=>row.receipt_id)).size!==selected.rows.length||selected.rows.some(row=>!ids.includes(row.receipt_id)))throw Error('EVIDENCE_UNAVAILABLE');
      const results=[...legacy];
      for(const row of selected.rows){
        const matches=legacy.filter(item=>item.receiptId===row.receipt_id);
        if(matches.length!==1)throw Error('EVIDENCE_UNAVAILABLE');
        const logged=matches[0]!;
        // The generic source supersedes any legacy projection with the same
        // identifier.  Legacy checks, diagnostics and bundle describe a
        // different verification and must not accompany the generic status.
        const base:EvidenceRecord=Object.freeze({receiptId:logged.receiptId,actionId:logged.actionId,actionDigest:logged.actionDigest,receiptDigest:logged.receiptDigest,logId:logged.logId,treeSize:logged.treeSize,appendedAt:logged.appendedAt,status:'INVALID'});
        let projected:EvidenceRecord;
        try {
          const bundle=assembleGenericReceiptBundle({tenantId,actionId:row.action_id,receiptId:row.receipt_id,authorizationId:row.authorization_id,status:'COMMITTED',bundle:row.bundle,commitment:row.commitment});
          const transparency=bundle.transparency as {checkpoint:{payload:{log_id:string}};inclusion:{leaf_index:number}};
          const disclosure=bundle.disclosure as {payload:{action_digest:string}};
          const commitment=row.commitment as {receipt_digest:string};
          if(logged.logId!==transparency.checkpoint.payload.log_id||logged.treeSize!==transparency.inclusion.leaf_index+1||logged.receiptDigest!==commitment.receipt_digest||typeof disclosure.payload.action_digest!=='string'||!/^sha256:[0-9a-f]{64}$/.test(disclosure.payload.action_digest))throw Error('MISMATCH');
          const remaining=Math.min(3_000,Math.floor(deadline-performance.now()));
          const verified=remaining<1?{status:'UNAVAILABLE' as const}:verifyGenericReceiptBundle(tenantId,bundle,remaining);
          projected=Object.freeze({...base,actionId:row.action_id,actionDigest:disclosure.payload.action_digest,status:performance.now()>=deadline?'UNAVAILABLE':verified.status});
        } catch { projected=base; }
        results.splice(results.indexOf(logged),1,projected);
      }
      return Object.freeze(results);
    }).catch(()=>{throw Error('EVIDENCE_UNAVAILABLE');});
  }
  private async readEvidence(tenantId: string, query: string, limit: number, filters: EvidenceSearch,position?:EvidenceHistoryPosition,receiptIds?:readonly string[]): Promise<readonly EvidenceRecord[]> {
    const batchDeadline = receiptIds ? performance.now()+5_000 : undefined;
    return this.withTenant(tenantId, async (client) => {
      if (receiptIds) await client.query(limitEvidenceStatement);
      const selected = await client.query<{
        log_id: string; tree_size: string; receipt_id: string; receipt_digest: string; envelope: Buffer; appended_at: Date | string;
      }>(
        `SELECT l.log_id,l.tree_size,l.receipt_id,l.receipt_digest,l.envelope,l.appended_at
           FROM vrx_log.entries l
           CROSS JOIN LATERAL (SELECT convert_from(l.envelope,'UTF8')::jsonb->'payload' AS payload) r
           LEFT JOIN vrx_execution.actions a ON a.tenant_id=l.tenant_id AND a.action_id=r.payload->>'action_id'
          WHERE l.tenant_id=$1 AND ($2='' OR l.receipt_id=$2 OR r.payload->>'action_id'=$2)
            AND ($4::text IS NULL OR l.receipt_id=$4)
            AND ($19::text[] IS NULL OR l.receipt_id=ANY($19::text[]))
            AND ($5::text IS NULL OR r.payload->>'action_id'=$5)
            AND ($6::text IS NULL OR r.payload->>'principal_id'=$6)
            AND ($7::text IS NULL OR r.payload->>'agent_id'=$7)
            AND ($8::text IS NULL OR $8 IN (a.intent #>> '{resource,id}',a.intent #>> '{resource,service}',
                a.intent #>> '{resource,database}',a.intent #>> '{resource,container}',a.intent #>> '{resource,role_arn}',
                (a.intent #>> '{resource,owner}')||'/'||(a.intent #>> '{resource,repository}')))
            AND ($9::text IS NULL OR r.payload->>'policy_bundle_digest'=$9)
            AND ($10::text IS NULL OR EXISTS(SELECT 1 FROM jsonb_array_elements(COALESCE(a.intent->'task_refs','[]'::jsonb)) task(value) WHERE task.value->>'id'=$10))
            AND ($11::text IS NULL OR a.intent #>> '{parameters,head_commit}'=$11)
            AND ($12::text IS NULL OR r.payload->>'execution_status'=$12)
            AND ($13::text IS NULL OR r.payload->>'reconciliation_status'=$13)
            AND ($14::timestamptz IS NULL OR l.appended_at >= $14)
            AND ($15::timestamptz IS NULL OR l.appended_at < $15)
          AND ($16::jsonb IS NULL OR EXISTS(SELECT 1 FROM jsonb_array_elements($16::jsonb) h WHERE h->>'logId'=l.log_id AND l.tree_size<=(h->>'treeSize')::bigint))
            AND ($17::text IS NULL OR l.log_id COLLATE "C">$17 OR (l.log_id=$17 AND l.tree_size<$18::bigint))
          ORDER BY CASE WHEN $16::jsonb IS NULL THEN l.appended_at END DESC,l.log_id COLLATE "C",l.tree_size DESC LIMIT $3`,
        [tenantId, query, Math.max(1, Math.min(position?26:25, limit)), filters.receiptId ?? null, filters.actionId ?? null,
          filters.principalId ?? null, filters.agentId ?? null, filters.resource ?? null, filters.policyDigest ?? null,
          filters.ticketId ?? null, filters.commit ?? null, filters.executionStatus ?? null, filters.reconciliationStatus ?? null,
          filters.from ?? null, filters.to ?? null, position?JSON.stringify(position.heads):null,position?.after?.logId??null,position?.after?.treeSize??null,receiptIds??null],
      );
      const byLog = new Map<string, { treeSize: number; hashes: string[]; tree?:ReturnType<typeof inclusionProofTree>;checkpoint?: Buffer; checkpointRoot?: string; proofUnavailable?: boolean }>();
      const results: EvidenceRecord[] = [];
      let proofLeaves=0;
      for (const row of selected.rows) {
        let receipt: Record<string, unknown>;
        try { receipt = JSON.parse(row.envelope.toString("utf8")) as Record<string, unknown>; }
        catch { results.push(unavailableEvidence(row, "INVALID")); continue; }
        const payload = receipt.payload;
        if (!payload || typeof payload !== "object" || Array.isArray(payload)) { results.push(unavailableEvidence(row, "INVALID")); continue; }
        const facts = payload as Record<string, unknown>;
        if (facts.tenant_id !== tenantId || facts.receipt_id !== row.receipt_id || typeof facts.action_id !== "string" || typeof facts.action_digest !== "string") {
          results.push(unavailableEvidence(row, "INVALID", typeof facts.action_id === "string" ? facts.action_id : "")); continue;
        }
        if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(facts.action_id) || !/^sha256:[0-9a-f]{64}$/.test(facts.action_digest)
          || `sha256:${createHash("sha256").update(row.envelope).digest("hex")}` !== row.receipt_digest) {
          results.push(unavailableEvidence(row, "INVALID", facts.action_id)); continue;
        }
        let log = byLog.get(row.log_id);
        if (!log) {
          const stats = await client.query<{ count: string; bytes: string }>(
            "SELECT count(*)::text AS count,COALESCE(sum(octet_length(leaf_hash)),0)::text AS bytes FROM vrx_log.entries WHERE tenant_id=$1 AND log_id=$2 AND ($3::bigint IS NULL OR tree_size<=$3)",
            [tenantId, row.log_id,position?.heads.find(h=>h.logId===row.log_id)?.treeSize??null],
          );
          const treeSize = Number(stats.rows[0]?.count ?? 0);
          const totalBytes = Number(stats.rows[0]?.bytes ?? 0);
          const proofUnavailable = !Number.isSafeInteger(treeSize)||treeSize<1||treeSize>100_000||proofLeaves+treeSize>100_000||totalBytes>7_100_000;
          if(!proofUnavailable)proofLeaves+=treeSize;
          const entries = proofUnavailable ? { rows: [] as { tree_size: string; leaf_hash:string }[] } : await client.query<{ tree_size: string; leaf_hash:string }>(
            "SELECT tree_size,leaf_hash FROM vrx_log.entries WHERE tenant_id=$1 AND log_id=$2 AND ($3::bigint IS NULL OR tree_size<=$3) ORDER BY tree_size LIMIT 100001",
            [tenantId, row.log_id,position?.heads.find(h=>h.logId===row.log_id)?.treeSize??null],
          );
          const sequenceValid = entries.rows.length === treeSize && entries.rows.every((item, index) => Number(item.tree_size) === index + 1);
          const hashes = entries.rows.map((item) => item.leaf_hash);
          let tree: ReturnType<typeof inclusionProofTree> | undefined;
          if (!proofUnavailable && sequenceValid) {
            try { tree = inclusionProofTree(hashes, row.log_id); } catch { /* Invalid stored material stays unavailable. */ }
          }
          const checkpoint = !proofUnavailable && sequenceValid && treeSize > 0
            ? await client.query<{ envelope: Buffer; root_hash: string }>(
              "SELECT envelope,root_hash FROM vrx_log.checkpoints WHERE tenant_id=$1 AND log_id=$2 AND tree_size=$3",
              [tenantId, row.log_id, treeSize],
            )
            : { rows: [] };
          log = { treeSize, hashes,...(tree?{tree}:{}), ...(!sequenceValid || proofUnavailable || !tree ? { proofUnavailable: true } : {}), ...(checkpoint.rows[0] ? { checkpoint: checkpoint.rows[0].envelope, checkpointRoot: checkpoint.rows[0].root_hash } : {}) };
          byLog.set(row.log_id, log);
          if (proofUnavailable) {
            results.push(unavailableEvidence(row, "UNAVAILABLE", facts.action_id)); continue;
          }
        }
        const index = Number(row.tree_size) - 1;
        if (log.proofUnavailable || !log.checkpoint || !log.checkpointRoot || log.treeSize < 1 || log.hashes.length !== log.treeSize || index < 0 || index >= log.treeSize
          || Number(row.tree_size) < 1 || !log.tree) {
          results.push(unavailableEvidence(row, "UNAVAILABLE", facts.action_id)); continue;
        }
        if(log.hashes[index]!==receiptLeafHash(row.envelope)){
          results.push(unavailableEvidence(row,"INVALID",facts.action_id));continue;
        }
        let checkpointEnvelope: unknown;
        let proof: ReturnType<typeof buildInclusionProof>;
        try {
          proof = log.tree.proof(index);
          checkpointEnvelope = JSON.parse(log.checkpoint.toString("utf8")) as unknown;
        } catch { results.push(unavailableEvidence(row, "UNAVAILABLE", facts.action_id)); continue; }
        const bundle: Record<string, unknown> = {
          schema_version: "1.0", receipt, inclusion: { log_id: row.log_id, leaf_index: index, tree_size: log.treeSize, siblings: proof.siblings }, checkpoint: checkpointEnvelope,
        };
        if (query || filters.receiptId || filters.actionId || receiptIds) {
          // Exact receipt disclosure only. Each artifact is fetched from its
          // tenant-RLS source; absence remains absence for the verifier.
          const action = await client.query<{ intent: unknown; action_digest: string; decision_envelope: unknown; decision_digest: string }>(
            "SELECT intent,action_digest,decision_envelope,decision_digest FROM vrx_execution.actions WHERE tenant_id=$1 AND action_id=$2",
            [tenantId, facts.action_id],
          );
          if (action.rows[0]) {
            bundle.action = action.rows[0].intent;
            try {
              if (facts.decision_digest === action.rows[0].decision_digest
                && policyDecisionEnvelopeDigest(action.rows[0].decision_envelope) === action.rows[0].decision_digest) {
                bundle.decision = action.rows[0].decision_envelope;
                const decision = action.rows[0].decision_envelope as { payload?: Record<string, unknown> };
                const references = decision.payload?.signal_refs;
                if (!Array.isArray(references) || references.length > 64 || references.some(reference => !reference || typeof reference.id !== "string") || new Set(references.map(reference => reference.id)).size !== references.length) throw new Error("SIGNAL_EVIDENCE_UNAVAILABLE");
                if (references.length > 0) {
                  bundle.schema_version = "1.1";
                  const signals = await client.query<{
                    action_digest: string; signal_id: string; signal_digest: string; contract_id: string;
                    contract_digest: string; provider_id: string; provider_model: string; provider_version: string;
                    input_digest: string; lifecycle_evidence_digest: string; signal_payload: unknown; expires_at: Date | string;
                    lifecycle_envelope: unknown; lifecycle_report: unknown; provider_report_digest: string;
                  }>(
                    "SELECT action_digest,signal_id,signal_digest,contract_id,contract_digest,provider_id,provider_model,provider_version,input_digest,lifecycle_evidence_digest,signal_payload,expires_at,lifecycle_envelope,lifecycle_report,provider_report_digest FROM vrx_control.decision_signal_evidence WHERE tenant_id=$1 AND action_id=$2 AND signal_id=ANY($3) ORDER BY signal_id",
                    [tenantId, facts.action_id, references.map((reference) => (reference as {id?:unknown})?.id)],
                  );
                  bundle.signal_evidence = signals.rows.map((signal) => ({
                    schema_version: "1.1", tenant_id: tenantId, action_id: facts.action_id,
                    action_digest: signal.action_digest, signal_id: signal.signal_id,
                    signal_digest: signal.signal_digest, contract_id: signal.contract_id,
                    contract_package_digest: signal.contract_digest, provider_id: signal.provider_id,
                    provider_model: signal.provider_model, provider_version: signal.provider_version,
                    input_digest: signal.input_digest, lifecycle_evidence_digest: signal.lifecycle_evidence_digest,
                    issued_at: decision.payload?.issued_at,
                    expires_at: new Date(signal.expires_at).toISOString(), signal: signal.signal_payload,
                    lifecycle_evidence: {
                      envelope: signal.lifecycle_envelope, report: signal.lifecycle_report,
                      report_digest: signal.provider_report_digest,
                      transition: { from_lifecycle: "CANARY", to_lifecycle: "ACTIVE" },
                    },
                  }));
                }
              }
            } catch { /* malformed supplemental decision remains unavailable */ }
          }

          if (typeof facts.policy_bundle_digest === "string" && /^sha256:[0-9a-f]{64}$/.test(facts.policy_bundle_digest)) {
            const policy = await client.query<{ bundle_bytes: Buffer; bundle_digest: string }>(
              "SELECT bundle_bytes,bundle_digest FROM vrx_control.policy_records WHERE tenant_id=$1 AND bundle_digest=$2 AND bundle_bytes IS NOT NULL LIMIT 1",
              [tenantId, facts.policy_bundle_digest],
            );
            if (policy.rows[0]?.bundle_bytes && policy.rows[0].bundle_digest === facts.policy_bundle_digest) {
              try { bundle.policy = JSON.parse(policy.rows[0].bundle_bytes.toString("utf8")) as unknown; }
              catch { /* malformed source bytes are omitted, never repaired */ }
            }
          }

          const noApprovals = Array.isArray(facts.approval_refs) && facts.approval_refs.length === 0;
          const approvalManifest = noApprovals ? {rows: []} : await client.query<{ snapshot: { records?: unknown[] } }>(
            "SELECT snapshot FROM vrx_control.action_approval_manifests WHERE tenant_id=$1 AND action_id=$2 AND decision_digest=$3",
            [tenantId, facts.action_id, facts.decision_digest],
          );
          const approvalRecords = approvalManifest.rows[0]?.snapshot?.records;
          if (Array.isArray(approvalRecords) && approvalRecords.length <= 1024) {
            bundle.approvals = approvalRecords.flatMap((entry) => {
              if (!entry || typeof entry !== "object") return [];
              const record = entry as { eligible?: boolean; envelope?: { payload?: { disposition?: string } } };
              return record.eligible === true && record.envelope?.payload?.disposition === "APPROVED" ? [record.envelope] : [];
            });
          } else if (Array.isArray(facts.approval_refs) && facts.approval_refs.length === 0) bundle.approvals = [];

          if (Array.isArray(facts.delegation_refs) && facts.delegation_refs.length === 0) bundle.delegations = [];
          else if (Array.isArray(facts.delegation_refs) && facts.delegation_refs.length <= 32) {
            const grants = await client.query<{ envelope: unknown }>(
              `SELECT g.envelope::jsonb AS envelope FROM jsonb_array_elements($2::jsonb) WITH ORDINALITY AS ref(value,ordinality)
               JOIN vrx_delegation.grants g ON g.tenant_id=$1 AND g.id=ref.value->>'id' AND g.digest=ref.value->>'digest' ORDER BY ref.ordinality`,
              [tenantId, JSON.stringify(facts.delegation_refs)],
            );
            bundle.delegations = grants.rows.map((grant) => grant.envelope);
          }

          if (facts.evidence_root === "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") {
            bundle.evidence = [];
          } else {
            const manifest = await client.query<{ evidence_root: string; records: unknown }>(
              "SELECT evidence_root,records FROM vrx_control.action_evidence_manifests WHERE tenant_id=$1 AND action_id=$2 AND decision_digest=$3",
              [tenantId, facts.action_id, facts.decision_digest],
            );
            const snapshot = manifest.rows[0];
            if (snapshot && snapshot.evidence_root === facts.evidence_root && Array.isArray(snapshot.records) && snapshot.records.length <= 64
              && Buffer.byteLength(JSON.stringify(snapshot.records), "utf8") <= 1_048_576) {
              bundle.evidence = snapshot.records;
            }
          }
        } else if (facts.evidence_root === "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") {
          bundle.evidence = [];
        }
        const remaining = batchDeadline === undefined ? 3_000 : Math.min(3_000,Math.floor(batchDeadline-performance.now()));
        let verification = proof.root_hash !== log.checkpointRoot ? {status:"INVALID" as const}
          : remaining < 1 ? {status:"UNAVAILABLE" as const} : verifyReceiptBundle(tenantId,bundle,remaining);
        if(batchDeadline!==undefined && performance.now()>=batchDeadline)verification={status:"UNAVAILABLE" as const};
        const serializedBundle = query || filters.receiptId ? JSON.stringify(bundle) : undefined;
        const bundleWithinLimit = serializedBundle !== undefined && Buffer.byteLength(serializedBundle, "utf8") <= 1_048_576;
        results.push(Object.freeze({
          receiptId: row.receipt_id, actionId: facts.action_id, actionDigest: facts.action_digest, receiptDigest: row.receipt_digest,
          logId: row.log_id, treeSize: Number(row.tree_size), appendedAt: new Date(row.appended_at).toISOString(),
          status: bundleWithinLimit || !query ? verification.status : "UNAVAILABLE",
          ...(verification.checks ? { checks: verification.checks } : {}), ...(verification.diagnostics ? { diagnostics: verification.diagnostics } : {}),
          ...(bundleWithinLimit ? { bundle: JSON.parse(serializedBundle!) as Record<string, unknown> } : {}),
        }));
      }
      return Object.freeze(results);
    });
  }

  async getIncident(tenantId: string, id: string) {
    return this.withTenant(tenantId, async (client) => {
      const result = await client.query<IncidentRow>("SELECT * FROM vrx_control.incidents WHERE tenant_id=$1 AND incident_id=$2", [tenantId, id]);
      return result.rows[0] ? decodeIncident(result.rows[0]) : undefined;
    });
  }

  async getActionSnapshot(tenantId: string, actionId: string, version: number) {
    return this.withTenant(tenantId, async (client) => {
      const result = await client.query<{ snapshot: ActionSnapshot }>(
        "SELECT snapshot FROM vrx_control.action_snapshots WHERE tenant_id=$1 AND action_id=$2 AND version=$3",
        [tenantId, actionId, version],
      );
      return result.rows[0]?.snapshot;
    });
  }

  async listIncidentAudit(tenantId: string, incidentId: string) {
    return this.withTenant(tenantId, async (client) => {
      const result = await client.query<{
        tenant_id: string; event_id: string; actor_principal_id: string; object_type: "incident";
        object_id: string; object_version: string; operation: OperationalAudit["operation"]; occurred_at: Date | string;
      }>(
        "SELECT tenant_id,event_id,actor_principal_id,object_type,object_id,object_version,operation,occurred_at FROM vrx_control.operational_audit WHERE tenant_id=$1 AND object_id=$2 ORDER BY object_version,event_id LIMIT 100",
        [tenantId, incidentId],
      );
      return Object.freeze(result.rows.map((row): OperationalAudit => Object.freeze({
        tenantId: row.tenant_id, eventId: row.event_id, actorPrincipalId: row.actor_principal_id,
        objectType: row.object_type, objectId: row.object_id, objectVersion: Number(row.object_version),
        operation: row.operation, occurredAt: new Date(row.occurred_at).toISOString(),
      })));
    });
  }

  async recordIncidentExport(audit: IncidentExportAudit) {
    await this.withTenant(audit.tenantId, async (client) => {
      await client.query(
        "INSERT INTO vrx_control.incident_export_audit(tenant_id,export_id,incident_id,incident_version,actor_principal_id,manifest_digest,exported_at) VALUES($1,$2,$3,$4,$5,$6,$7)",
        [audit.tenantId, audit.exportId, audit.incidentId, audit.incidentVersion, audit.actorPrincipalId, audit.manifestDigest, audit.exportedAt],
      );
    });
  }

  async transitionIncident(next: Incident, expectedVersion: number, audit: OperationalAudit) {
    if (audit.tenantId !== next.tenantId || audit.objectId !== next.id || audit.objectVersion !== next.version) throw new Error("AUDIT_OBJECT_VERSION_MISMATCH");
    await this.withTenant(next.tenantId, async (client) => {
      await client.query(
        "SELECT vrx_control.transition_incident($1,$2,$3,$4,$5,$6,$7)",
        [next.id, expectedVersion, next.status, next.disposition ?? null, audit.actorPrincipalId, audit.eventId, audit.occurredAt],
      );
    });
  }

  private async withTenant<T>(tenantId: string, operation: (client: PoolClient) => Promise<T>, repeatableRead = false): Promise<T> {
    if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(tenantId)) throw new Error("INVALID_TENANT_CONTEXT");
    const client = await this.pool.connect();
    let broken = false;
    try {
      await client.query(repeatableRead ? "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY" : "BEGIN");
      await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)", [tenantId]);
      const value = await operation(client);
      await client.query("COMMIT");
      return value;
    } catch (error) {
      try { await client.query("ROLLBACK"); } catch { broken = true; }
      throw error;
    } finally { client.release(broken); }
  }
}

function unavailableEvidence(row: { log_id: string; tree_size: string; receipt_id: string; receipt_digest: string; appended_at: Date | string }, status: EvidenceVerificationStatus, actionId = "") : EvidenceRecord {
  return Object.freeze({ receiptId: row.receipt_id, actionId, actionDigest: "", receiptDigest: row.receipt_digest, logId: row.log_id, treeSize: Number(row.tree_size), appendedAt: new Date(row.appended_at).toISOString(), status });
}

type ApprovalRow = {
  approval_id: string; action_id: string; action_digest: string; decision_context_digest: string;
  reviewer_principal_id: string; disposition: "APPROVED" | "DENIED"; issued_at: Date | string; expires_at: Date | string; envelope: unknown;
};

/** Verify immutable approval bytes only against operator-owned tenant trust; no private keys enter control. */
export function verifyApprovalEnvelope(tenantId: string, row: ApprovalRow, issuedAt: string, expiresAt: string): ApprovalConsoleRecord["signatureStatus"] {
  const verifier = process.env.VERAXIV_CRYPTO_VERIFY_BIN;
  if (!verifier || !process.env.VERAXIV_APPROVAL_TRUST_CONFIG && !process.env.VERAXIV_APPROVAL_TRUST_DIRECTORY) return "NOT_CONFIGURED";
  let directory: string | undefined;
  try {
    const configured=readTenantTrust(tenantId,"VERAXIV_APPROVAL_TRUST_CONFIG","VERAXIV_APPROVAL_TRUST_DIRECTORY");
    if (!configured) return "NOT_CONFIGURED";
    const trust=configured.value;
    if (trust.expected_kind !== "approval-record" || trust.trusted_tenant !== tenantId || !Array.isArray(trust.keys) || trust.keys.length === 0) return "NOT_CONFIGURED";
    if (trust.keys.some((value) => !value || typeof value !== "object" || (value as Record<string, unknown>).tenant_id !== tenantId || (value as Record<string, unknown>).kind !== "approval-record")) return "NOT_CONFIGURED";
    if (!row.envelope || typeof row.envelope !== "object" || Array.isArray(row.envelope)) return "INVALID";
    const payload = (row.envelope as { payload?: unknown }).payload;
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) return "INVALID";
    const record = payload as Record<string, unknown>;
    if (record.tenant_id !== tenantId || record.kind !== "approval-record" || record.approval_id !== row.approval_id
      || record.action_id !== row.action_id || record.action_digest !== row.action_digest
      || record.decision_context_digest !== row.decision_context_digest || record.reviewer_principal_id !== row.reviewer_principal_id
      || record.disposition !== row.disposition || record.issued_at !== issuedAt || record.expires_at !== expiresAt) return "INVALID";
    directory=mkdtempSync(join(tmpdir(),"veraxiv-approval-trust-"));
    const trustPath=join(directory,"trust.json");
    writeFileSync(trustPath,configured.bytes,{mode:0o600,flag:"wx"});
    const result = spawnSync(verifier, [trustPath], {
      input: Buffer.from(JSON.stringify(row.envelope)), encoding: "buffer", timeout: 2_000, maxBuffer: 16_384,
      env: { PATH: process.env.PATH ?? "/usr/bin:/bin", LANG: "C", LC_ALL: "C" },
    });
    if (result.error) return "UNAVAILABLE";
    if (result.status === 0) return "VERIFIED";
    try {
      const diagnostic = JSON.parse(Buffer.from(result.stderr ?? "").toString("utf8")) as { code?: unknown };
      if (diagnostic.code === "Trust" || diagnostic.code === "Key" || diagnostic.code === "Algorithm") return "UNAVAILABLE";
    } catch { /* verifier diagnostics are intentionally reduced to a closed status */ }
    return "INVALID";
  } catch {
    return "UNAVAILABLE";
  } finally {
    if (directory) rmSync(directory,{recursive:true,force:true});
  }
}

type IncidentRow = {
  tenant_id: string; incident_id: string; action_id: string; action_version: number; version: number;
  status: Incident["status"]; summary: string; expected_state: unknown; observed_state: unknown;
  opened_at: Date | string; updated_at: Date | string; disposition: string | null;
};
function decodeIncident(row: IncidentRow): Incident {
  return Object.freeze({
    tenantId: row.tenant_id, id: row.incident_id, actionId: row.action_id, actionVersion: Number(row.action_version),
    version: Number(row.version), status: row.status, summary: row.summary, expectedState: row.expected_state,
    observedState: row.observed_state, openedAt: new Date(row.opened_at).toISOString(),
    updatedAt: new Date(row.updated_at).toISOString(), ...(row.disposition ? { disposition: row.disposition } : {}),
  });
}
