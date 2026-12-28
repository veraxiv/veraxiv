import { deliveryStoreTransaction, type DeliveryCapture } from "./delivery-store-transaction.js";
import {normalizeGitHubMerge} from './github-merge-normalization.js';
import {normalizeGitHubReleaseTag} from './github-release-normalization.js';
import {normalizeAzurePublication} from './azure-publication-normalization.js';
import {rejectDuplicateJsonKeys} from "./strict-json.js";
import { createHash, randomUUID } from "node:crypto";
import { spawnSync } from "node:child_process";
import {IdentityTransportError, queryIdentity, queryGateway} from "./identity-transport.js";
import {PostgresOperationalStore} from "./operational-postgres-store.js";
import {normalizePostgres} from './postgres-normalization.js';
import {normalizeKubernetes} from './kubernetes-normalization.js';
import {normalizeApplicationSecret} from './application-secret-normalization.js';
import {readApplicationSecret} from './application-secret-read.js';
import {normalizeCloudRunCreation} from './cloudrun-creation-normalization.js';
import {normalizeCloudRunDeletion} from './cloudrun-deletion-normalization.js';
import type { EvidenceRecord } from "./evidence.js";
import type { IncomingMessage } from "node:http";
import type { Pool } from "pg";
import type { TrustedControlContext } from "./policy-lifecycle.js";

type IdentityProjection = Readonly<{
  schema_version: "1.0"; tenant_id: string; organization_id: string; principal_id: string;
  agent_id: string; instance_id: string; owner_principal_id: string; credential_id: string; valid_until: string;
}>;
type Proposal = Readonly<Record<string, unknown> & { idempotency_key: string }>;
type ActionState = Readonly<{
  schema_version: "1.0"; tenant_id: string; action_id: string; action_version: number;
  lifecycle: "PROPOSED" | "NORMALIZING" | "EVALUATING" | "REJECTED";
  authorization: "EVALUATING" | "ALLOW" | "DENY" | "REQUIRE_APPROVAL" | "REQUIRE_VERIFICATION" | "DEFER" | "ERROR_FAIL_CLOSED";
  approval_status: "NOT_REQUIRED" | "WAITING_APPROVAL" | "APPROVED" | "APPROVAL_DENIED";
  execution: "NOT_STARTED" | "CLAIMED" | "DISPATCHING" | "IN_PROGRESS" | "EXECUTED" | "EXECUTION_FAILED" | "OUTCOME_UNKNOWN";
  reconciliation: "NOT_STARTED" | "IN_PROGRESS" | "VERIFIED" | "DRIFT_DETECTED" | "RECONCILIATION_FAILED" | "INDETERMINATE";
  normalization_complete: boolean;
  receipt: "NOT_ISSUED" | "SIGNED" | "COMMITMENT_PENDING" | "COMMITTED";
}>;
type OperationResponse = Readonly<{ schema_version: "1.0"; operation_id: string; action_id: string; state: ActionState }>;
type ActionEvent = Readonly<{
  schema_version: "1.0"; tenant_id: string; action_id: string; event_id: string;
  action_version: number; event_type: "action.proposed" | "action.normalizing" | "action.evaluating" | "action.rejected" | "action.decided" | "action.reevaluated";
  occurred_at: string; refs: readonly Readonly<{ id: string; digest: string }> [];
}>;
type EventsResponse = Readonly<{ schema_version: "1.0"; events: readonly ActionEvent[]; next_cursor?: string }>;
export type ConsoleProposalStatus = Readonly<{
  source: "ACTION_PROPOSAL"; actionId: string; version: number; principalId: string; proposalDigest: string;
  decision: ActionState["authorization"]; execution: ActionState["execution"];
  reconciliation: ActionState["reconciliation"]; receiptStatus: "NOT_ISSUED" | "ISSUED";
  logStatus: "NOT_COMMITTED" | "COMMITTED"; observedAt: string;
}>;
export type ActionProposalLease = Readonly<{
  tenant_id: string; action_id: string; event_id: string; lease_owner: string; lease_token: string;
  lease_until: string; attempt: number; request_digest: string; intent: Readonly<Record<string, unknown>>;
}>;

export class ActionProposalError extends Error {
  constructor(readonly code: string, readonly status: number) { super(code); }
}

function verifiedExecutionPayload(record: EvidenceRecord | undefined, tenantId: string, actionId: string, principalId: string, receiptId: string) {
  const envelope = record?.bundle?.receipt as { payload?: Record<string, unknown> } | undefined;
  const payload = envelope?.payload;
  if (record?.status !== "VERIFIED_UNDER_POLICY" || !payload || record.actionId !== actionId || record.receiptId !== receiptId
    || payload.tenant_id !== tenantId || payload.action_id !== actionId || payload.principal_id !== principalId
    || !["NOT_STARTED", "CLAIMED", "DISPATCHING", "IN_PROGRESS", "EXECUTED", "EXECUTION_FAILED", "OUTCOME_UNKNOWN"].includes(String(payload.execution_status))
    || !["NOT_STARTED", "IN_PROGRESS", "VERIFIED", "DRIFT_DETECTED", "RECONCILIATION_FAILED", "INDETERMINATE"].includes(String(payload.reconciliation_status))
    || !payload.raw_result_evidence || (payload.reconciliation_status === "VERIFIED" && !payload.post_state)) {
    throw new ActionProposalError("ACTION_STATE_EVIDENCE_UNAVAILABLE", 503);
  }
  return payload as Record<string, unknown> & {
    execution_status: ActionState["execution"]; reconciliation_status: ActionState["reconciliation"];
  };
}

function validatedJson(validator: string, schema: string, raw: Buffer, failureCode?: string): Buffer {
  const result = spawnSync(validator, [schema], { input: raw, encoding: null, maxBuffer: 1_048_576, timeout: 5_000, windowsHide: true });
  if (result.error || result.status !== 0 || result.stdout.length === 0 || result.stdout.length > 1_048_576) {
    if (["action-proposal", "execute-request", "approval-request", "evaluate-request"].includes(schema)) {
      const code = schema === "action-proposal" ? "INVALID_ACTION_PROPOSAL"
        : schema === "execute-request" ? "INVALID_EXECUTE_REQUEST" : schema === "evaluate-request" ? "INVALID_EVALUATE_REQUEST" : "INVALID_APPROVAL_REQUEST";
      throw new ActionProposalError(code, 400);
    }
    if (schema === "operation-response") throw new ActionProposalError(failureCode ?? "EXECUTION_GATEWAY_BAD_RESPONSE", 503);
    if(failureCode)throw new ActionProposalError(failureCode,503);
    throw new ActionProposalError("IDENTITY_UNVERIFIED", 401);
  }
  return result.stdout;
}

function authorizationValues(request: IncomingMessage): string[] {
  const values: string[] = [];
  for (let index = 0; index < request.rawHeaders.length; index += 2) {
    if (request.rawHeaders[index]?.toLowerCase() === "authorization") values.push(request.rawHeaders[index + 1] ?? "");
  }
  return values;
}

async function identityProjection(socketPath: string, validator: string, request: IncomingMessage, proposal?: Proposal): Promise<IdentityProjection> {
  const authorization = authorizationValues(request);
  if (authorization.length !== 1 || !/^Bearer [A-Za-z0-9._~-]{1,16384}$/.test(authorization[0]!)) throw new ActionProposalError("AUTHENTICATION_FAILED", 401);
  const hints: Record<string, string> = { schema_version: "1.0" };
  for (const [from, to] of [["tenant_id", "tenant_id"], ["organization_id", "organization_id"], ["principal_id", "principal_id"], ["agent_id", "agent_id"], ["agent_instance_id", "agent_instance_id"]] as const) {
    const value = proposal?.[from];
    if (typeof value === "string") hints[to] = value;
  }
  const frame = Buffer.from(`Authorization: ${authorization[0]}\n${JSON.stringify({ schema_version: "1.0", operation: "identity", body: hints })}`, "utf8");
  const responseBytes = await queryIdentity(socketPath, frame).catch((failure) => {
    const status = failure instanceof IdentityTransportError ? failure.status : 503;
    throw new ActionProposalError(status === 401 ? "IDENTITY_UNVERIFIED" : "IDENTITY_SERVICE_UNAVAILABLE", status);
  });
  let envelope: unknown;
  try { envelope = JSON.parse(responseBytes.toString("utf8")) as unknown; }
  catch { throw new ActionProposalError("IDENTITY_UNVERIFIED", 401); }
  if (!envelope || typeof envelope !== "object" || !("status" in envelope) || envelope.status !== 200 || !("data" in envelope)) {
    const status = envelope && typeof envelope === "object" && "status" in envelope && envelope.status === 503 ? 503 : 401;
    throw new ActionProposalError(status === 503 ? "IDENTITY_SERVICE_UNAVAILABLE" : "IDENTITY_UNVERIFIED", status);
  }
  const raw = Buffer.from(JSON.stringify(envelope.data), "utf8");
  let projection: IdentityProjection;
  try { projection = JSON.parse(validatedJson(validator, "identity-projection", raw).toString("utf8")) as IdentityProjection; }
  catch (error) {
    if (error instanceof ActionProposalError) throw error;
    throw new ActionProposalError("IDENTITY_UNVERIFIED", 401);
  }
  if (Date.parse(projection.valid_until) <= Date.now()) throw new ActionProposalError("IDENTITY_UNVERIFIED", 401);
  return projection;
}

function responseFor(row: { tenant_id: string; action_id: string; version: number }): OperationResponse {
  return Object.freeze({ schema_version: "1.0", operation_id: row.action_id, action_id: row.action_id,
    state: Object.freeze({ schema_version: "1.0", tenant_id: row.tenant_id, action_id: row.action_id,
      action_version: row.version, lifecycle: "PROPOSED", authorization: "EVALUATING", execution: "NOT_STARTED",
      approval_status: "NOT_REQUIRED", reconciliation: "NOT_STARTED", normalization_complete: false, receipt: "NOT_ISSUED" }) });
}

export class ActionProposalStore {
  constructor(private readonly pool: Pool, private readonly proposalCapture?: DeliveryCapture) {}

  async listConsoleStatus(tenantId: string, limit = 100, after:string|null=null, byId=false): Promise<readonly ConsoleProposalStatus[]> {
    if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(tenantId)) throw new ActionProposalError("INVALID_TENANT_CONTEXT", 400);
    if(after!==null&&!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(after))throw new ActionProposalError("INVALID_INVENTORY_CURSOR",400);
    const client = await this.pool.connect();
    let released = false;
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)", [tenantId]);
      const result = await client.query<{
        action_id: string; principal_id: string; request_digest: string; version: string | number;
        authorization_outcome: ActionState["authorization"]; execution: ActionState["execution"];
        reconciliation: ActionState["reconciliation"]; receipt: ActionState["receipt"];
        receipt_id: string | null;
        observed_at: Date | string;
      }>(`SELECT p.action_id,p.principal_id,p.request_digest,s.version,s.authorization_outcome,
                 COALESCE(x.execution,s.execution) AS execution,
                 s.reconciliation,COALESCE(r.status,s.receipt) AS receipt,r.receipt_id, GREATEST(p.created_at,s.updated_at) AS observed_at
          FROM vrx_control.action_proposals p
          JOIN vrx_control.action_proposal_state s USING(tenant_id,action_id)
          LEFT JOIN LATERAL (
            SELECT CASE d.status
              WHEN 'READY' THEN 'CLAIMED' WHEN 'CONSUMED' THEN 'DISPATCHING'
              WHEN 'COMPLETED' THEN 'EXECUTED' WHEN 'FAILED' THEN 'EXECUTION_FAILED'
              WHEN 'EXPIRED' THEN 'EXECUTION_FAILED' WHEN 'OUTCOME_UNKNOWN' THEN 'OUTCOME_UNKNOWN'
              ELSE 'CLAIMED' END AS execution
            FROM vrx_execution.claims c
            LEFT JOIN LATERAL (
              SELECT status FROM vrx_execution.dispatch_admissions d
              WHERE d.tenant_id=c.tenant_id AND d.action_id=c.action_id AND d.claim_id=c.claim_id
              ORDER BY d.issued_at DESC,d.authorization_id DESC LIMIT 1
            ) d ON true
            WHERE c.tenant_id=p.tenant_id AND c.action_id=p.action_id
            ORDER BY c.created_at DESC LIMIT 1
          ) x ON true
          LEFT JOIN LATERAL (
            SELECT status,receipt_id FROM vrx_execution.execution_receipt_outbox r
            WHERE r.tenant_id=p.tenant_id AND r.action_id=p.action_id
            ORDER BY r.created_at DESC,r.authorization_id DESC LIMIT 1
          ) r ON true
          WHERE p.tenant_id=$1 AND ($3::text IS NULL OR p.action_id COLLATE "C">$3)
          ORDER BY CASE WHEN $4::boolean THEN NULL ELSE GREATEST(p.created_at,s.updated_at) END DESC,p.action_id COLLATE "C" LIMIT $2`,
        [tenantId, Math.max(1, Math.min(100, limit)),after,byId]);
      const rows = result.rows.map((row): ConsoleProposalStatus => {
        const version = Number(row.version);
        if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(row.action_id) || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(row.principal_id)
          || !/^sha256:[0-9a-f]{64}$/.test(row.request_digest) || !Number.isSafeInteger(version) || version < 1
          || !["EVALUATING", "ALLOW", "DENY", "REQUIRE_APPROVAL", "REQUIRE_VERIFICATION", "DEFER", "ERROR_FAIL_CLOSED"].includes(row.authorization_outcome)
          || !["NOT_STARTED", "CLAIMED", "DISPATCHING", "IN_PROGRESS", "EXECUTED", "EXECUTION_FAILED", "OUTCOME_UNKNOWN"].includes(row.execution)
          || !["NOT_STARTED", "IN_PROGRESS", "VERIFIED", "DRIFT_DETECTED", "RECONCILIATION_FAILED", "INDETERMINATE"].includes(row.reconciliation)
          || !["NOT_ISSUED", "SIGNED", "COMMITMENT_PENDING", "COMMITTED"].includes(row.receipt)) throw new ActionProposalError("ACTION_STATE_CORRUPT", 503);
        const observedAt = new Date(row.observed_at).toISOString();
        return Object.freeze({ source: "ACTION_PROPOSAL", actionId: row.action_id, version, principalId: row.principal_id,
          proposalDigest: row.request_digest, decision: row.authorization_outcome, execution: row.execution,
          reconciliation: row.reconciliation, receiptStatus: row.receipt === "NOT_ISSUED" ? "NOT_ISSUED" : "ISSUED",
          logStatus: row.receipt === "COMMITTED" ? "COMMITTED" : "NOT_COMMITTED", observedAt });
      });
      await client.query("COMMIT");
      // Dispatch completion is not observed-state reconciliation. Only the
      // independently checked receipt can supply the final observed outcome.
      // Release this connection before the evidence reader opens its own RLS
      // transaction, including when the pool has only one connection.
      client.release();
      released = true;
      const evidence = new PostgresOperationalStore(this.pool);
      const receiptIds = new Map(result.rows.map(row => [row.action_id, row.receipt_id]));
      const projected: ConsoleProposalStatus[] = [];
      for (const row of rows) {
        if (row.logStatus !== "COMMITTED") { projected.push(row); continue; }
        const receiptId = receiptIds.get(row.actionId);
        if (!receiptId) throw new ActionProposalError("ACTION_STATE_EVIDENCE_UNAVAILABLE", 503);
        const records = await evidence.listEvidence(tenantId, receiptId, 1, { actionId: row.actionId, receiptId });
        const payload = verifiedExecutionPayload(records[0], tenantId, row.actionId, row.principalId, receiptId);
        projected.push(Object.freeze({ ...row, execution: payload.execution_status,
          reconciliation: payload.reconciliation_status }));
      }
      return Object.freeze(projected);
    } catch (error) {
      if (!released) await client.query("ROLLBACK").catch(() => undefined);
      if (error instanceof ActionProposalError) throw error;
      const databaseCode = error && typeof error === "object" && "code" in error && typeof error.code === "string"
        ? error.code : "UNKNOWN";
      process.stderr.write(`${JSON.stringify({ event: "action.state.read_failed", database_code: databaseCode })}\n`);
      throw new ActionProposalError("ACTION_STATE_UNAVAILABLE", 503);
    } finally { if (!released) client.release(); }
  }

  async propose(identity: IdentityProjection, proposal: Proposal, canonicalIntent: Buffer): Promise<OperationResponse> {
    const digest = `sha256:${createHash("sha256").update(canonicalIntent).digest("hex")}`;
    try {
      return await deliveryStoreTransaction(this.pool, identity.tenant_id, async (client) => {
        await client.query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))", [`action-proposal:${identity.tenant_id}:${identity.principal_id}:${proposal.idempotency_key}`]);
        const prior = await client.query<{ action_id: string; request_digest: string; version: number }>(
          "SELECT p.action_id,p.request_digest,s.version FROM vrx_control.action_proposals p JOIN vrx_control.action_proposal_state s USING(tenant_id,action_id) WHERE p.tenant_id=$1 AND p.principal_id=$2 AND p.idempotency_key=$3",
          [identity.tenant_id, identity.principal_id, proposal.idempotency_key],
        );
        if (prior.rows[0]) {
          if (prior.rows[0].request_digest !== digest) throw new ActionProposalError("IDEMPOTENCY_CONFLICT", 409);
          return responseFor({ tenant_id: identity.tenant_id, action_id: prior.rows[0].action_id, version: Number(prior.rows[0].version) });
        }
        const actionId = randomUUID();
        const eventId = randomUUID();
        await client.query(
          "INSERT INTO vrx_control.action_proposals(tenant_id,action_id,principal_id,idempotency_key,request_digest,intent,identity_projection) VALUES($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb)",
          [identity.tenant_id, actionId, identity.principal_id, proposal.idempotency_key, digest, canonicalIntent.toString("utf8"), JSON.stringify(identity)],
        );
        await client.query("INSERT INTO vrx_control.action_proposal_state(tenant_id,action_id,lifecycle,authorization_outcome,execution,reconciliation) VALUES($1,$2,'PROPOSED','EVALUATING','NOT_STARTED','NOT_STARTED')", [identity.tenant_id, actionId]);
        await client.query("INSERT INTO vrx_control.action_proposal_events(tenant_id,event_id,action_id,action_version,event_type,payload) VALUES($1,$2,$3,1,'action.proposed',$4::jsonb)",
          [identity.tenant_id, eventId, actionId, JSON.stringify({ request_digest: digest, principal_id: identity.principal_id })]);
        await client.query("INSERT INTO vrx_control.action_proposal_outbox(tenant_id,event_id,action_id) VALUES($1,$2,$3)", [identity.tenant_id, eventId, actionId]);
        return responseFor({ tenant_id: identity.tenant_id, action_id: actionId, version: 1 });
      }, this.proposalCapture);
    } catch (error) {
      if (error instanceof ActionProposalError) throw error;
      throw new ActionProposalError("ACTION_PROPOSAL_UNAVAILABLE", 503);
    }
  }

  /** Claim work without granting authorization. Expired leases are reclaimed under row locks. */
  async leaseProposals(tenantId: string, owner: string, limit: number, leaseMs: number): Promise<readonly ActionProposalLease[]> {
    if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(tenantId)
      || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(owner)
      || !Number.isSafeInteger(limit) || limit < 1 || limit > 50
      || !Number.isSafeInteger(leaseMs) || leaseMs < 1_000 || leaseMs > 300_000) {
      throw new ActionProposalError("INVALID_OUTBOX_LEASE", 400);
    }
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)", [tenantId]);
      const result = await client.query<{
        tenant_id: string; action_id: string; event_id: string; lease_owner: string; lease_token: string;
        lease_until: Date; attempts: number; request_digest: string; intent: Record<string, unknown>;
      }>(
        `WITH locked AS MATERIALIZED (
           SELECT o.tenant_id,o.event_id,o.action_id,o.available_at
           FROM vrx_control.action_proposal_outbox o
           WHERE o.tenant_id=$1 AND o.attempts<12
             AND ((o.status='pending' AND o.available_at<=clock_timestamp())
               OR (o.status='leased' AND o.lease_until<=clock_timestamp()))
           ORDER BY o.available_at,o.event_id
           LIMIT $3 FOR UPDATE SKIP LOCKED
         ), candidates AS (
           SELECT l.tenant_id,l.event_id,l.action_id,
                  row_number() OVER(ORDER BY l.available_at,l.event_id) AS ordinal
           FROM locked l
         ), tokens AS (
           SELECT token,ordinal FROM unnest($5::text[]) WITH ORDINALITY AS t(token,ordinal)
         ), claimed AS (
           UPDATE vrx_control.action_proposal_outbox o
           SET status='leased',attempts=o.attempts+1,lease_owner=$2,
               lease_until=clock_timestamp()+($4::bigint * interval '1 millisecond'),lease_token=t.token
           FROM candidates c JOIN tokens t USING(ordinal)
           WHERE o.tenant_id=c.tenant_id AND o.event_id=c.event_id
           RETURNING o.tenant_id,o.event_id,o.action_id,o.lease_owner,o.lease_token,o.lease_until,o.attempts
         )
         SELECT c.tenant_id,c.action_id,c.event_id,c.lease_owner,c.lease_token,c.lease_until,c.attempts,
                p.request_digest,p.intent
         FROM claimed c JOIN vrx_control.action_proposals p USING(tenant_id,action_id)
         ORDER BY c.lease_until,c.event_id`,
        [tenantId, owner, limit, leaseMs, Array.from({ length: limit }, () => randomUUID())],
      );
      await client.query("COMMIT");
      return Object.freeze(result.rows.map((row) => Object.freeze({ tenant_id: row.tenant_id,
        action_id: row.action_id, event_id: row.event_id, lease_owner: row.lease_owner, lease_token: row.lease_token,
        lease_until: row.lease_until.toISOString(), attempt: row.attempts,
        request_digest: row.request_digest, intent: Object.freeze(row.intent) })));
    } catch (error) {
      await client.query("ROLLBACK").catch(() => undefined);
      if (error instanceof ActionProposalError) throw error;
      throw new ActionProposalError("ACTION_OUTBOX_UNAVAILABLE", 503);
    } finally { client.release(); }
  }

  /** Lease fencing makes stale workers unable to publish or retry a reclaimed item. */
  async finishLease(lease: ActionProposalLease, resultEnvelopeDigest: string): Promise<void> {
    if (!/^sha256:[0-9a-f]{64}$/.test(resultEnvelopeDigest)) throw new ActionProposalError("INVALID_EVALUATION_RESULT", 400);
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)", [lease.tenant_id]);
      const result = await client.query(
        `UPDATE vrx_control.action_proposal_outbox
         SET status='published',published_at=clock_timestamp(),evaluation_result_digest=$5,
             lease_owner=NULL,lease_until=NULL,lease_token=NULL
         WHERE tenant_id=$1 AND event_id=$2 AND action_id=$3 AND status='leased'
           AND lease_owner=$4 AND lease_token=$6 AND lease_until>clock_timestamp()`,
        [lease.tenant_id, lease.event_id, lease.action_id, lease.lease_owner, resultEnvelopeDigest, lease.lease_token],
      );
      if (result.rowCount !== 1) {
        const prior = await client.query<{ status: string; evaluation_result_digest: string | null }>(
          "SELECT status,evaluation_result_digest FROM vrx_control.action_proposal_outbox WHERE tenant_id=$1 AND event_id=$2 AND action_id=$3",
          [lease.tenant_id, lease.event_id, lease.action_id],
        );
        if (prior.rows[0]?.status !== "published" || prior.rows[0].evaluation_result_digest !== resultEnvelopeDigest) {
          throw new ActionProposalError("OUTBOX_LEASE_LOST", 409);
        }
      }
      await client.query("COMMIT");
    } catch (error) {
      await client.query("ROLLBACK").catch(() => undefined);
      if (error instanceof ActionProposalError) throw error;
      throw new ActionProposalError("ACTION_OUTBOX_UNAVAILABLE", 503);
    } finally { client.release(); }
  }

  /** Retry is bounded and deterministic; after the twelfth claim the row is terminally failed. */
  async retryLease(lease: ActionProposalLease): Promise<void> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)", [lease.tenant_id]);
      const result = await client.query(
        `UPDATE vrx_control.action_proposal_outbox
         SET status=CASE WHEN attempts>=12 THEN 'failed' ELSE 'pending' END,
             available_at=clock_timestamp()+((LEAST(30000,250*(2^LEAST(attempts,7)))::int) * interval '1 millisecond'),
             lease_owner=NULL,lease_until=NULL,lease_token=NULL
         WHERE tenant_id=$1 AND event_id=$2 AND action_id=$3 AND status='leased'
           AND lease_owner=$4 AND lease_token=$5 AND lease_until>clock_timestamp()`,
        [lease.tenant_id, lease.event_id, lease.action_id, lease.lease_owner, lease.lease_token],
      );
      if (result.rowCount !== 1) {
        const prior = await client.query<{ status: string; attempts: number; lease_token: string | null }>(
          "SELECT status,attempts,lease_token FROM vrx_control.action_proposal_outbox WHERE tenant_id=$1 AND event_id=$2 AND action_id=$3",
          [lease.tenant_id, lease.event_id, lease.action_id],
        );
        const state = prior.rows[0];
        if (!state || !["pending", "failed"].includes(state.status) || state.attempts !== lease.attempt || state.lease_token !== null) {
          throw new ActionProposalError("OUTBOX_LEASE_LOST", 409);
        }
      }
      await client.query("COMMIT");
    } catch (error) {
      await client.query("ROLLBACK").catch(() => undefined);
      if (error instanceof ActionProposalError) throw error;
      throw new ActionProposalError("ACTION_OUTBOX_UNAVAILABLE", 503);
    } finally { client.release(); }
  }

  async readState(identity: IdentityProjection, actionId: string): Promise<ActionState> {
    if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(actionId)) throw new ActionProposalError("INVALID_ACTION_ID", 400);
    const client = await this.pool.connect();
    let released = false;
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)", [identity.tenant_id]);
      const result = await client.query<{
        action_id: string; version: string | number; lifecycle: ActionState["lifecycle"];
        authorization_outcome: ActionState["authorization"]; execution: ActionState["execution"];
        approval_status: ActionState["approval_status"];
        reconciliation: ActionState["reconciliation"]; normalization_complete: boolean;
        receipt: ActionState["receipt"];
        receipt_id: string | null;
      }>(
        `SELECT p.action_id,s.version,CASE WHEN x.execution IS NOT NULL THEN 'EVALUATING' ELSE s.lifecycle END AS lifecycle,s.authorization_outcome,s.approval_status,
                COALESCE(x.execution,s.execution) AS execution,s.reconciliation,
                s.normalization_complete,COALESCE(r.status,s.receipt) AS receipt,r.receipt_id
         FROM vrx_control.action_proposals p
         JOIN vrx_control.action_proposal_state s USING(tenant_id,action_id)
         LEFT JOIN LATERAL (
           SELECT CASE d.status
             WHEN 'READY' THEN 'CLAIMED' WHEN 'CONSUMED' THEN 'DISPATCHING'
             WHEN 'COMPLETED' THEN 'EXECUTED' WHEN 'FAILED' THEN 'EXECUTION_FAILED'
             WHEN 'EXPIRED' THEN 'EXECUTION_FAILED' WHEN 'OUTCOME_UNKNOWN' THEN 'OUTCOME_UNKNOWN'
             ELSE 'CLAIMED' END AS execution
           FROM vrx_execution.claims c
           LEFT JOIN LATERAL (
             SELECT status FROM vrx_execution.dispatch_admissions d
             WHERE d.tenant_id=c.tenant_id AND d.action_id=c.action_id AND d.claim_id=c.claim_id
             ORDER BY d.issued_at DESC,d.authorization_id DESC LIMIT 1
           ) d ON true
           WHERE c.tenant_id=p.tenant_id AND c.action_id=p.action_id
           ORDER BY c.created_at DESC LIMIT 1
         ) x ON true
         LEFT JOIN LATERAL (
           SELECT status,receipt_id FROM vrx_execution.execution_receipt_outbox r
           WHERE r.tenant_id=p.tenant_id AND r.action_id=p.action_id
           ORDER BY r.created_at DESC,r.authorization_id DESC LIMIT 1
         ) r ON true
         WHERE p.tenant_id=$1 AND p.principal_id=$2 AND p.action_id=$3`,
        [identity.tenant_id, identity.principal_id, actionId],
      );
      const row = result.rows[0];
      if (!row) throw new ActionProposalError("NOT_FOUND", 404);
      const version = Number(row.version);
      if (!Number.isSafeInteger(version) || version < 1) throw new ActionProposalError("ACTION_STATE_CORRUPT", 503);
      const state: ActionState = Object.freeze({ schema_version: "1.0", tenant_id: identity.tenant_id,
        action_id: row.action_id, action_version: version, lifecycle: row.lifecycle,
        authorization: row.authorization_outcome, approval_status: row.approval_status, execution: row.execution,
        reconciliation: row.reconciliation, normalization_complete: row.normalization_complete,
        receipt: row.receipt });
      await client.query("COMMIT");
      client.release();
      released = true;
      if(state.receipt!=="NOT_ISSUED"){
        if (!row.receipt_id) throw new ActionProposalError("ACTION_STATE_EVIDENCE_UNAVAILABLE", 503);
        const records=await new PostgresOperationalStore(this.pool).listEvidence(identity.tenant_id,row.receipt_id,1,{actionId,receiptId:row.receipt_id});
        const record=records[0];const bundle=record?.bundle;
        const payload = verifiedExecutionPayload(record, identity.tenant_id, actionId, identity.principal_id, row.receipt_id);
        if (!bundle || !record) throw new ActionProposalError("ACTION_STATE_EVIDENCE_UNAVAILABLE", 503);
        return Object.freeze({...state,lifecycle:"EVALUATING" as const,
          execution:payload.execution_status as ActionState["execution"],reconciliation:payload.reconciliation_status as ActionState["reconciliation"],
          receipt:"COMMITTED" as const,signed_snapshot:{id:record.receiptId,digest:record.receiptDigest},
          dispatch_evidence:payload.raw_result_evidence,trusted_observations:payload.post_state?[payload.post_state]:[],
          log_inclusion:bundle.inclusion,checkpoint:bundle.checkpoint});
      }
      return state;
    } catch (error) {
      if (!released) await client.query("ROLLBACK").catch(() => undefined);
      if (error instanceof ActionProposalError) throw error;
      const databaseCode = error && typeof error === "object" && "code" in error && typeof error.code === "string"
        ? error.code : "UNKNOWN";
      process.stderr.write(`${JSON.stringify({ event: "action.state.read_failed", database_code: databaseCode })}\n`);
      throw new ActionProposalError("ACTION_STATE_UNAVAILABLE", 503);
    } finally { if (!released) client.release(); }
  }

  async readReceipt(identity:IdentityProjection,actionId:string):Promise<Readonly<Record<string,unknown>>> {
    // readState checks ownership with authenticated tenant + principal and verifies
    // committed observations. No second workload authentication consumes this proof.
    const state=await this.readState(identity,actionId);
    if(state.receipt!=="COMMITTED")return Object.freeze({schema_version:"1.0",status:"PENDING",action_id:actionId,state});
    const snapshot=(state as ActionState & {signed_snapshot?:{id:string;digest:string}}).signed_snapshot;
    if(!snapshot)throw new ActionProposalError("RECEIPT_UNAVAILABLE",503);
    const records=await new PostgresOperationalStore(this.pool).listEvidence(identity.tenant_id,snapshot.id,1,{actionId,receiptId:snapshot.id});
    const record=records[0];
    verifiedExecutionPayload(record,identity.tenant_id,actionId,identity.principal_id,snapshot.id);
    if(!record?.bundle || record.receiptDigest!==snapshot.digest)throw new ActionProposalError("RECEIPT_UNAVAILABLE",503);
    return Object.freeze({schema_version:"1.0",status:"AVAILABLE",action_id:actionId,bundle:record.bundle});
  }

  async readEvents(identity: IdentityProjection, actionId: string, cursor: string | undefined, limit: number): Promise<EventsResponse> {
    if (typeof identity.principal_id !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(identity.principal_id)) throw new ActionProposalError("INVALID_TENANT_CONTEXT", 400);
    return this.readEventPage(identity.tenant_id, actionId, cursor, limit, identity.principal_id);
  }

  /** Internal console reader path. The public service separately enforces console_reader. */
  async readConsoleEvents(tenantId: string, actionId: string, cursor: string | undefined): Promise<EventsResponse> {
    return this.readEventPage(tenantId, actionId, cursor, 25);
  }

  private async readEventPage(tenantId: string, actionId: string, cursor: string | undefined, limit: number, principalId?: string): Promise<EventsResponse> {
    if (typeof tenantId !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(tenantId) || principalId !== undefined && !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(principalId)) throw new ActionProposalError("INVALID_TENANT_CONTEXT", 400);
    if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(actionId)) throw new ActionProposalError("INVALID_ACTION_ID", 400);
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) throw new ActionProposalError("INVALID_LIMIT", 400);
    if (cursor !== undefined && !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(cursor)) throw new ActionProposalError("INVALID_CURSOR", 400);
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");
      await client.query("SET LOCAL statement_timeout='5s'; SET LOCAL lock_timeout='500ms'");
      await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)", [tenantId]);
      const owner = await client.query(
        "SELECT 1 FROM vrx_control.action_proposals WHERE tenant_id=$1 AND action_id=$2 AND ($3::text IS NULL OR principal_id=$3)",
        [tenantId, actionId, principalId ?? null],
      );
      if (owner.rowCount !== 1) throw new ActionProposalError("NOT_FOUND", 404);
      if (cursor) {
        const cursorRow = await client.query(
          "SELECT 1 FROM vrx_control.action_proposal_events WHERE tenant_id=$1 AND action_id=$2 AND event_id=$3",
          [tenantId, actionId, cursor],
        );
        if (cursorRow.rowCount !== 1) throw new ActionProposalError("INVALID_CURSOR", 400);
      }
      const rows = await client.query<{
        event_id: string; action_version: string | number; event_type: ActionEvent["event_type"];
        occurred_at: Date; request_digest: unknown;
      }>(
        "SELECT e.event_id,e.action_version,e.event_type,e.occurred_at,CASE WHEN jsonb_typeof(e.payload->'request_digest')='string' AND length(e.payload->>'request_digest')=71 THEN e.payload->>'request_digest' ELSE NULL END AS request_digest FROM vrx_control.action_proposal_events e WHERE e.tenant_id=$1 AND e.action_id=$2 AND ($3::text IS NULL OR (e.occurred_at,e.event_id)>((SELECT c.occurred_at FROM vrx_control.action_proposal_events c WHERE c.tenant_id=$1 AND c.action_id=$2 AND c.event_id=$3),$3)) ORDER BY e.occurred_at,e.event_id LIMIT $4",
        [tenantId, actionId, cursor ?? null, limit + 1],
      );
      const hasMore = rows.rows.length > limit;
      const selected = rows.rows.slice(0, limit);
      const events = selected.map((row): ActionEvent => {
        const version = Number(row.action_version);
        if (!Number.isSafeInteger(version) || version < 1) throw new ActionProposalError("ACTION_EVENT_CORRUPT", 503);
        const refs = typeof row.request_digest === "string" && /^sha256:[0-9a-f]{64}$/.test(row.request_digest)
          ? Object.freeze([Object.freeze({ id: row.event_id, digest: row.request_digest })])
          : Object.freeze([]);
        return Object.freeze({ schema_version: "1.0", tenant_id: tenantId, action_id: actionId,
          event_id: row.event_id, action_version: version, event_type: row.event_type,
          occurred_at: row.occurred_at.toISOString(), refs });
      });
      const response: EventsResponse = Object.freeze({ schema_version: "1.0", events: Object.freeze(events),
        ...(hasMore && selected.length ? { next_cursor: selected[selected.length - 1]!.event_id } : {}) });
      await client.query("COMMIT");
      return response;
    } catch (error) {
      await client.query("ROLLBACK").catch(() => undefined);
      if (error instanceof ActionProposalError) throw error;
      throw new ActionProposalError("ACTION_EVENTS_UNAVAILABLE", 503);
    } finally { client.release(); }
  }
}

/** Workload-authenticated proposal endpoint; only the Rust identity service establishes actor authority. */
export class ActionProposalService {
  constructor(private readonly store: ActionProposalStore, private readonly identitySocket: string, private readonly validator: string, private readonly evaluationSocket?: string) {}

  normalizePostgres(request:IncomingMessage){return normalizePostgres(request,this.evaluationSocket,this.validator);}
  normalizeGitHubMerge(request:IncomingMessage){return normalizeGitHubMerge(request,this.evaluationSocket,this.validator);}
  normalizeGitHubReleaseTag(request:IncomingMessage){return normalizeGitHubReleaseTag(request,this.evaluationSocket,this.validator);}
  normalizeAzurePublication(request:IncomingMessage){return normalizeAzurePublication(request,this.evaluationSocket,this.validator);}
  normalizeApplicationSecret(request:IncomingMessage){return normalizeApplicationSecret(request,this.evaluationSocket,this.validator);}
  readApplicationSecret(request:IncomingMessage,actionId:string,signal:AbortSignal){return readApplicationSecret(request,actionId,this.evaluationSocket,this.validator,signal);}
  normalizeCloudRunCreation(request:IncomingMessage){return normalizeCloudRunCreation(request,this.evaluationSocket,this.validator);}
  normalizeCloudRunDeletion(request:IncomingMessage){return normalizeCloudRunDeletion(request,this.evaluationSocket,this.validator);}
  normalizeKubernetes(request:IncomingMessage){return normalizeKubernetes(request,this.evaluationSocket,this.validator);}

  async listConsoleStatus(actor: TrustedControlContext): Promise<readonly ConsoleProposalStatus[]> {
    if (!actor || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(actor.tenantId) || !actor.roles.has("console_reader")) {
      throw new ActionProposalError("FORBIDDEN", 403);
    }
    return this.store.listConsoleStatus(actor.tenantId, 100);
  }
  async listConsoleInventory(actor:TrustedControlContext,after:string|null):Promise<readonly ConsoleProposalStatus[]>{
    if(!actor||!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(actor.tenantId)||!actor.roles.has("console_reader"))throw new ActionProposalError("FORBIDDEN",403);
    return this.store.listConsoleStatus(actor.tenantId,26,after,true);
  }

  async readConsoleEvents(actor: TrustedControlContext, actionId: string, cursor?: string) {
    if (!actor || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(actor.tenantId) || !actor.roles.has("console_reader")) throw new ActionProposalError("FORBIDDEN", 403);
    if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(actionId)) throw new ActionProposalError("INVALID_ACTION_ID", 400);
    if (cursor !== undefined && !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(cursor)) throw new ActionProposalError("INVALID_CURSOR", 400);
    const page = await this.store.readConsoleEvents(actor.tenantId, actionId, cursor);
    validatedJson(this.validator, "events-response", Buffer.from(JSON.stringify(page)), "ACTION_EVENT_CORRUPT");
    if (page.events.length > 25 || page.events.some(event => event.tenant_id !== actor.tenantId || event.action_id !== actionId)) throw new ActionProposalError("ACTION_EVENT_CORRUPT", 503);
    return Object.freeze({ ...page, source: "PERSISTED_PROPOSAL_EVENTS" as const, consistency: "CURRENT_PAGE" as const, ordering: "TIME_ID_ASC" as const });
  }

  async propose(request: IncomingMessage): Promise<Readonly<{ status: 201; body: OperationResponse }>> {
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of request) {
      const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      size += bytes.length;
      if (size > 1_048_576) throw new ActionProposalError("BODY_TOO_LARGE", 413);
      chunks.push(bytes);
    }
    const canonical = validatedJson(this.validator, "action-proposal", Buffer.concat(chunks));
    const proposal = JSON.parse(canonical.toString("utf8")) as Proposal;
    const identity = await identityProjection(this.identitySocket, this.validator, request, proposal);
    const body = await this.store.propose(identity, proposal, canonical);
    validatedJson(this.validator, "operation-response", Buffer.from(JSON.stringify(body), "utf8"));
    return Object.freeze({ status: 201, body });
  }

  async readState(request: IncomingMessage, actionId: string): Promise<ActionState> {
    if (request.headers["content-length"] && request.headers["content-length"] !== "0" || request.headers["transfer-encoding"]) {
      throw new ActionProposalError("UNEXPECTED_BODY", 400);
    }
    const identity = await identityProjection(this.identitySocket, this.validator, request);
    const state = await this.store.readState(identity, actionId);
    validatedJson(this.validator, "action-state", Buffer.from(JSON.stringify(state), "utf8"),"ACTION_STATE_CORRUPT");
    return state;
  }

  async readReceipt(request:IncomingMessage,actionId:string):Promise<Readonly<Record<string,unknown>>> {
    if(request.headers["content-length"]&&request.headers["content-length"]!=="0" || request.headers["transfer-encoding"])throw new ActionProposalError("UNEXPECTED_BODY",400);
    if(!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(actionId))throw new ActionProposalError("INVALID_ACTION_ID",400);
    const identity=await identityProjection(this.identitySocket,this.validator,request);
    const receipt=await this.store.readReceipt(identity,actionId);
    validatedJson(this.validator,"receipt-response",Buffer.from(JSON.stringify(receipt)),"RECEIPT_CORRUPT");
    return receipt;
  }

  /** Forward decision reads to Rust so the one-use workload assertion is consumed once. */
  async readDecision(request: IncomingMessage, actionId: string): Promise<Readonly<Record<string, unknown>>> {
    const evaluationSocket = this.evaluationSocket;
    if (!evaluationSocket) throw new ActionProposalError("EVALUATOR_UNAVAILABLE", 503);
    if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(actionId)) throw new ActionProposalError("INVALID_ACTION_ID", 400);
    if (request.headers["content-length"] && request.headers["content-length"] !== "0" || request.headers["transfer-encoding"]) {
      throw new ActionProposalError("UNEXPECTED_BODY", 400);
    }
    const authorization = authorizationValues(request);
    if (authorization.length !== 1 || !/^Bearer [A-Za-z0-9._~-]{1,16384}$/.test(authorization[0]!)) {
      throw new ActionProposalError("AUTHENTICATION_FAILED", 401);
    }
    const frame = Buffer.from(`GET /v1/actions/${actionId}/decision HTTP/1.1\r\nHost: veraxiv-rust\r\nAuthorization: ${authorization[0]}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`, "utf8");
    const response = await queryGateway(evaluationSocket, frame, 30).catch(() => { throw new ActionProposalError("DECISION_UNAVAILABLE", 503); });
    const headerEnd = response.indexOf("\r\n\r\n");
    if (headerEnd < 0) throw new ActionProposalError("DECISION_BAD_RESPONSE", 503);
    const headers = response.subarray(0, headerEnd).toString("latin1").split("\r\n");
    const match = /^HTTP\/1\.[01] ([1-5][0-9]{2})(?: |$)/.exec(headers[0] ?? "");
    const lengthHeader = headers.find((line) => /^content-length:/i.test(line));
    const lengthMatch = /^content-length:\s*(0|[1-9][0-9]*)\s*$/i.exec(lengthHeader ?? "");
    const payload = response.subarray(headerEnd + 4);
    if (!match || Number(match[1]) !== 200 || !lengthMatch || Number(lengthMatch[1]) !== payload.length
      || headers.some((line) => /^transfer-encoding:/i.test(line))) {
      const upstreamStatus = Number(match?.[1]);
      throw new ActionProposalError("DECISION_UNAVAILABLE", upstreamStatus === 401 || upstreamStatus === 404 ? upstreamStatus : 503);
    }
    let parsed: unknown;
    try { parsed = JSON.parse(payload.toString("utf8")) as unknown; }
    catch { throw new ActionProposalError("DECISION_BAD_RESPONSE", 503); }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)
      || !("action_id" in parsed) || parsed.action_id !== actionId) {
      throw new ActionProposalError("DECISION_BAD_RESPONSE", 503);
    }
    return JSON.parse(validatedJson(this.validator, "decision-response", Buffer.from(JSON.stringify(parsed), "utf8")).toString("utf8")) as Readonly<Record<string, unknown>>;
  }

  async readEvents(request: IncomingMessage, actionId: string, cursor: string | undefined, limit: number): Promise<EventsResponse> {
    if (request.headers["content-length"] && request.headers["content-length"] !== "0" || request.headers["transfer-encoding"]) {
      throw new ActionProposalError("UNEXPECTED_BODY", 400);
    }
    if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(actionId)) throw new ActionProposalError("INVALID_ACTION_ID", 400);
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) throw new ActionProposalError("INVALID_LIMIT", 400);
    if (cursor !== undefined && !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(cursor)) throw new ActionProposalError("INVALID_CURSOR", 400);
    const identity = await identityProjection(this.identitySocket, this.validator, request);
    const events = await this.store.readEvents(identity, actionId, cursor, limit);
    validatedJson(this.validator, "events-response", Buffer.from(JSON.stringify(events), "utf8"));
    return events;
  }

  /** Forward typed SDK or legacy bodyless evaluation to Rust without consuming the bearer here. */
  async evaluate(request: IncomingMessage, actionId: string): Promise<Readonly<{ status: number; body: Readonly<Record<string, unknown>> }>> {
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of request) {
      const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      size += bytes.length;
      if (size > 4096) throw new ActionProposalError("BODY_TOO_LARGE", 413);
      chunks.push(bytes);
    }
    const raw = Buffer.concat(chunks);
    const body = raw.length === 0 ? raw : validatedJson(this.validator, "evaluate-request", raw);
    return this.forwardEvaluation(request, actionId, "evaluate", body);
  }

  /** Request an actual provider observation. Rust owns collection, signing and trust. */
  async collectCloudRunState(request: IncomingMessage, actionId: string): Promise<Readonly<{ status: number; body: Readonly<Record<string, unknown>> }>> {
    if (request.headers["content-length"] && request.headers["content-length"] !== "0" || request.headers["transfer-encoding"]) {
      throw new ActionProposalError("UNEXPECTED_BODY", 400);
    }
    if (new URL(request.url ?? "/", "http://control.invalid").search) throw new ActionProposalError("UNEXPECTED_SELECTOR", 400);
    return this.forwardEvaluation(request, actionId, "collect-cloud-run-state", Buffer.alloc(0));
  }

  /** Rust binds this asserted document to the stored action/task digest; control assigns no trust. */
  async registerTaskReference(request: IncomingMessage, actionId: string): Promise<Readonly<{ status: number; body: Readonly<Record<string, unknown>> }>> {
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of request) {
      const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      size += bytes.length;
      if (size > 1_048_576) throw new ActionProposalError("BODY_TOO_LARGE", 413);
      chunks.push(bytes);
    }
    return this.forwardEvaluation(request, actionId, "task-reference", Buffer.concat(chunks));
  }

  private async forwardEvaluation(request: IncomingMessage, actionId: string, operation: "evaluate" | "task-reference" | "collect-cloud-run-state", body: Buffer): Promise<Readonly<{ status: number; body: Readonly<Record<string, unknown>> }>> {
    const evaluationSocket = this.evaluationSocket;
    if (!evaluationSocket) throw new ActionProposalError("EVALUATOR_UNAVAILABLE", 503);
    if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(actionId)) throw new ActionProposalError("INVALID_ACTION_ID", 400);
    const authorization = authorizationValues(request);
    if (authorization.length !== 1 || !/^Bearer [A-Za-z0-9._~-]{1,16384}$/.test(authorization[0]!)) {
      throw new ActionProposalError("AUTHENTICATION_FAILED", 401);
    }
    const frame = Buffer.concat([Buffer.from(`POST /v1/actions/${actionId}/${operation} HTTP/1.1\r\nHost: veraxiv-rust\r\nAuthorization: ${authorization[0]}\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n`, "utf8"), body]);
    const response = await queryGateway(evaluationSocket, frame, 30).catch(() => { throw new ActionProposalError("EVALUATOR_UNAVAILABLE", 503); });
    const headerEnd = response.indexOf("\r\n\r\n");
    if (headerEnd < 0) throw new ActionProposalError("EVALUATOR_BAD_RESPONSE", 503);
    const headers = response.subarray(0, headerEnd).toString("latin1").split("\r\n");
    const match = /^HTTP\/1\.[01] ([1-5][0-9]{2})(?: |$)/.exec(headers[0] ?? "");
    const lengthHeader = headers.find((line) => /^content-length:/i.test(line));
    const lengthMatch = /^content-length:\s*(0|[1-9][0-9]*)\s*$/i.exec(lengthHeader ?? "");
    const payload = response.subarray(headerEnd + 4);
    if (!match || !lengthMatch || Number(lengthMatch[1]) !== payload.length || headers.some((line) => /^transfer-encoding:/i.test(line))) {
      throw new ActionProposalError("EVALUATOR_BAD_RESPONSE", 503);
    }
    let parsed: unknown;
    try { parsed = JSON.parse(payload.toString("utf8")) as unknown; }
    catch { throw new ActionProposalError("EVALUATOR_BAD_RESPONSE", 503); }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new ActionProposalError("EVALUATOR_BAD_RESPONSE", 503);
    return Object.freeze({ status: Number(match[1]), body: Object.freeze(parsed as Record<string, unknown>) });
  }

  /**
   * Forward managed execution to the Rust execution gateway. The control API only
   * checks the public request contract and transports the workload bearer; Rust
   * authenticates it, rechecks live authority, admits the action and dispatches.
   */
  async execute(request: IncomingMessage, actionId: string): Promise<Readonly<{ status: number; body: Readonly<Record<string, unknown>> }>> {
    const evaluationSocket = this.evaluationSocket;
    if (!evaluationSocket) throw new ActionProposalError("EXECUTION_GATEWAY_UNAVAILABLE", 503);
    if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(actionId)) throw new ActionProposalError("INVALID_ACTION_ID", 400);
    if (new URL(request.url ?? "/", "http://control.invalid").search) throw new ActionProposalError("UNEXPECTED_SELECTOR", 400);
    const authorization = authorizationValues(request);
    if (authorization.length !== 1 || !/^Bearer [A-Za-z0-9._~-]{1,16384}$/.test(authorization[0]!)) {
      throw new ActionProposalError("AUTHENTICATION_FAILED", 401);
    }
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of request) {
      const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      size += bytes.length;
      if (size > 1_048_576) throw new ActionProposalError("BODY_TOO_LARGE", 413);
      chunks.push(bytes);
    }
    const payload = validatedJson(this.validator, "execute-request", Buffer.concat(chunks));
    const frame = Buffer.concat([
      Buffer.from(`POST /v1/actions/${actionId}/execute HTTP/1.1\r\nHost: veraxiv-rust\r\nAuthorization: ${authorization[0]}\r\nContent-Type: application/json\r\nContent-Length: ${payload.length}\r\nConnection: close\r\n\r\n`, "utf8"),
      payload,
    ]);
    const response = await queryGateway(evaluationSocket, frame, 120).catch(() => { throw new ActionProposalError("EXECUTION_GATEWAY_UNAVAILABLE", 503); });
    const headerEnd = response.indexOf("\r\n\r\n");
    if (headerEnd < 0) throw new ActionProposalError("EXECUTION_GATEWAY_BAD_RESPONSE", 503);
    const headers = response.subarray(0, headerEnd).toString("latin1").split("\r\n");
    const match = /^HTTP\/1\.[01] ([1-5][0-9]{2})(?: |$)/.exec(headers[0] ?? "");
    const lengthHeader = headers.find((line) => /^content-length:/i.test(line));
    const lengthMatch = /^content-length:\s*(0|[1-9][0-9]*)\s*$/i.exec(lengthHeader ?? "");
    const responseBody = response.subarray(headerEnd + 4);
    if (!match || !lengthMatch || Number(lengthMatch[1]) !== responseBody.length
      || headers.some((line) => /^transfer-encoding:/i.test(line))) {
      throw new ActionProposalError("EXECUTION_GATEWAY_BAD_RESPONSE", 503);
    }
    let parsed: unknown;
    try { parsed = JSON.parse(responseBody.toString("utf8")) as unknown; }
    catch { throw new ActionProposalError("EXECUTION_GATEWAY_BAD_RESPONSE", 503); }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new ActionProposalError("EXECUTION_GATEWAY_BAD_RESPONSE", 503);
    }
    if (Number(match[1]) !== 200) {
      return Object.freeze({ status: Number(match[1]), body: Object.freeze(parsed as Record<string, unknown>) });
    }
    if (!("operation_response" in parsed) || !parsed.operation_response || typeof parsed.operation_response !== "object"
      || Array.isArray(parsed.operation_response)) {
      throw new ActionProposalError("EXECUTION_GATEWAY_BAD_RESPONSE", 503);
    }
    const operationResponse = JSON.parse(validatedJson(
      this.validator,
      "operation-response",
      Buffer.from(JSON.stringify(parsed.operation_response), "utf8"),
    ).toString("utf8")) as Readonly<Record<string, unknown>>;
    if (operationResponse.action_id !== actionId) throw new ActionProposalError("EXECUTION_GATEWAY_BAD_RESPONSE", 503);
    return Object.freeze({ status: 202, body: operationResponse });
  }

  /** Human approval authority is deliberately passed through to Rust unchanged;
   * this service never treats console cookies or body claims as reviewer authority. */
  async approve(request: IncomingMessage, actionId: string): Promise<Readonly<{ status: number; body: Readonly<Record<string, unknown>> }>> {
    const gateway = this.evaluationSocket;
    if (!gateway) throw new ActionProposalError("APPROVAL_GATEWAY_UNAVAILABLE", 503);
    if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(actionId)) throw new ActionProposalError("INVALID_ACTION_ID", 400);
    if (new URL(request.url ?? "/", "http://control.invalid").search) throw new ActionProposalError("UNEXPECTED_SELECTOR", 400);
    const authorization = authorizationValues(request);
    if (authorization.length !== 1 || !/^Bearer [A-Za-z0-9._~-]{1,16384}$/.test(authorization[0]!)) {
      throw new ActionProposalError("AUTHENTICATION_FAILED", 401);
    }
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of request) {
      const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      size += bytes.length;
      if (size > 1_048_576) throw new ActionProposalError("BODY_TOO_LARGE", 413);
      chunks.push(bytes);
    }
    const payload = validatedJson(this.validator, "approval-request", Buffer.concat(chunks));
    const actionDigest=request.headers["x-veraxiv-reviewed-action"],decisionDigest=request.headers["x-veraxiv-reviewed-decision"];
    let reviewed: {actionDigest:string;decisionDigest:string}|undefined;
    if(actionDigest!==undefined || decisionDigest!==undefined) {
      if(typeof actionDigest!=="string" || typeof decisionDigest!=="string" || !/^sha256:[0-9a-f]{64}$/.test(actionDigest)
        || !/^sha256:[0-9a-f]{64}$/.test(decisionDigest))throw new ActionProposalError("INVALID_REVIEW_BINDING",400);
      reviewed={actionDigest,decisionDigest};
    }
    return this.forwardApprovalToken(authorization[0]!.slice(7), actionId, payload,reviewed);
  }

  /** Original fresh IdP proof is admitted only by the Rust reviewer/custody boundary. */
  async reviewOriginalSqlAuthenticatedToken(token:string,actionId:string,reviewed:{tenantId:string;actionDigest:string;decisionDigest:string}):Promise<Readonly<Record<string,unknown>>>{
    const gateway=this.evaluationSocket;
    if(!gateway || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(actionId) || !/^[A-Za-z0-9._~-]{1,16384}$/.test(token)
      || !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(reviewed.tenantId) || !/^sha256:[0-9a-f]{64}$/.test(reviewed.actionDigest) || !/^sha256:[0-9a-f]{64}$/.test(reviewed.decisionDigest))throw new ActionProposalError("SQL_REVIEW_UNAVAILABLE",503);
    const payload=Buffer.from(JSON.stringify({schema_version:"1.0",action_digest:reviewed.actionDigest,decision_digest:reviewed.decisionDigest}));
    const frame=Buffer.concat([Buffer.from(`POST /v1/actions/${actionId}/review-postgres-original HTTP/1.1\r\nHost: veraxiv-rust\r\nAuthorization: Bearer ${token}\r\nContent-Type: application/json\r\nContent-Length: ${payload.length}\r\nConnection: close\r\n\r\n`),payload]);
    let response:Buffer;
    try{response=await queryGateway(gateway,frame,30);}catch{throw new ActionProposalError("SQL_REVIEW_UNAVAILABLE",503);}finally{frame.fill(0);}
    const split=response.indexOf("\r\n\r\n");if(split<0 || response.length>81920)throw new ActionProposalError("SQL_REVIEW_UNAVAILABLE",503);
    const headers=response.subarray(0,split).toString("latin1").split("\r\n");
    const lengths=headers.filter(line=>/^content-length:/i.test(line));
    const length=/^content-length:\s*(0|[1-9][0-9]*)\s*$/i.exec(lengths[0]??"");
    if(!/^HTTP\/1\.[01] 200(?: |$)/.test(headers[0]??"") || lengths.length!==1 || !length || Number(length[1])!==response.length-split-4 || headers.some(line=>/^transfer-encoding:/i.test(line)))throw new ActionProposalError("SQL_REVIEW_UNAVAILABLE",503);
    let source:unknown;
    try{const raw=new TextDecoder("utf-8",{fatal:true}).decode(response.subarray(split+4));rejectDuplicateJsonKeys(raw);source=JSON.parse(raw);}catch{throw new ActionProposalError("SQL_REVIEW_UNAVAILABLE",503);}
    if(!source || typeof source!=="object" || Array.isArray(source))throw new ActionProposalError("SQL_REVIEW_UNAVAILABLE",503);
    const value=source as Record<string,unknown>,projection=value.projection as Record<string,unknown>|undefined;
    const fields=["authorization","verification","action_id","request_digest","predicate_digest","operation","database","environment","table","statement","predicate"];
    if(Object.keys(value).length!==5 || value.authorization!=="NONE" || value.tenant_id!==reviewed.tenantId || value.action_digest!==reviewed.actionDigest || value.decision_digest!==reviewed.decisionDigest
      || !projection || typeof projection!=="object" || Array.isArray(projection) || Object.keys(projection).length!==fields.length || fields.some(field=>!(field in projection))
      || projection.authorization!=="NONE" || projection.verification!=="EXACT_SQL_AND_NORMALIZATION_VERIFIED" || projection.action_id!==actionId
      || typeof projection.statement!=="string" || !projection.statement || Buffer.byteLength(projection.statement)>16384 || typeof projection.request_digest!=="string" || !/^sha256:[0-9a-f]{64}$/.test(projection.request_digest))throw new ActionProposalError("SQL_REVIEW_UNAVAILABLE",503);
    return Object.freeze({...projection,tenantId:reviewed.tenantId,actionDigest:reviewed.actionDigest,decisionDigest:reviewed.decisionDigest});
  }

  /** A freshly verified human IdP token remains authoritative only after Rust checks it. */
  async approveAuthenticatedToken(token: string, actionId: string, disposition: "APPROVED" | "DENIED", idempotencyKey: string, reviewed?:{actionDigest:string;decisionDigest:string}) {
    const payload = validatedJson(this.validator,"approval-request",Buffer.from(JSON.stringify({schema_version:"1.0",disposition,idempotency_key:idempotencyKey}),"utf8"));
    return this.forwardApprovalToken(token,actionId,payload,reviewed);
  }

  private async forwardApprovalToken(token: string, actionId: string, payload: Buffer, reviewed?:{actionDigest:string;decisionDigest:string}): Promise<Readonly<{ status: number; body: Readonly<Record<string, unknown>> }>> {
    const gateway = this.evaluationSocket;
    if (!gateway) throw new ActionProposalError("APPROVAL_GATEWAY_UNAVAILABLE",503);
    if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(actionId) || !/^[A-Za-z0-9._~-]{1,16384}$/.test(token)) throw new ActionProposalError("AUTHENTICATION_FAILED",401);
    if(reviewed && (!/^sha256:[0-9a-f]{64}$/.test(reviewed.actionDigest) || !/^sha256:[0-9a-f]{64}$/.test(reviewed.decisionDigest)))throw new ActionProposalError("INVALID_REVIEW_BINDING",400);
    const reviewHeaders=reviewed?`X-Veraxiv-Reviewed-Action: ${reviewed.actionDigest}\r\nX-Veraxiv-Reviewed-Decision: ${reviewed.decisionDigest}\r\n`:"";
    const frame = Buffer.concat([
      Buffer.from(`POST /v1/actions/${actionId}/approvals HTTP/1.1\r\nHost: veraxiv-rust\r\nAuthorization: Bearer ${token}\r\n${reviewHeaders}Content-Type: application/json\r\nContent-Length: ${payload.length}\r\nConnection: close\r\n\r\n`, "utf8"),
      payload,
    ]);
    const response = await queryGateway(gateway, frame, 30).catch(() => { throw new ActionProposalError("APPROVAL_GATEWAY_UNAVAILABLE", 503); });
    const headerEnd = response.indexOf("\r\n\r\n");
    if (headerEnd < 0) throw new ActionProposalError("APPROVAL_GATEWAY_BAD_RESPONSE", 503);
    const headers = response.subarray(0, headerEnd).toString("latin1").split("\r\n");
    const status = /^HTTP\/1\.[01] ([1-5][0-9]{2})(?: |$)/.exec(headers[0] ?? "");
    const lengthHeader = headers.find((line) => /^content-length:/i.test(line));
    const length = /^content-length:\s*(0|[1-9][0-9]*)\s*$/i.exec(lengthHeader ?? "");
    const body = response.subarray(headerEnd + 4);
    if (!status || !length || Number(length[1]) !== body.length || headers.some((line) => /^transfer-encoding:/i.test(line))) {
      throw new ActionProposalError("APPROVAL_GATEWAY_BAD_RESPONSE", 503);
    }
    let parsed: unknown;
    try { parsed = JSON.parse(body.toString("utf8")) as unknown; }
    catch { throw new ActionProposalError("APPROVAL_GATEWAY_BAD_RESPONSE", 503); }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new ActionProposalError("APPROVAL_GATEWAY_BAD_RESPONSE", 503);
    if (Number(status[1]) !== 200) return Object.freeze({ status: Number(status[1]), body: Object.freeze(parsed as Record<string, unknown>) });
    const operationResponse = JSON.parse(validatedJson(
      this.validator, "operation-response", Buffer.from(JSON.stringify(parsed), "utf8"), "APPROVAL_GATEWAY_BAD_RESPONSE",
    ).toString("utf8")) as Readonly<Record<string, unknown>>;
    if (operationResponse.action_id !== actionId) throw new ActionProposalError("APPROVAL_GATEWAY_BAD_RESPONSE", 503);
    return Object.freeze({ status: 202, body: operationResponse });
  }
}

export function actionProposalServiceFromEnvironment(pool: Pool, env: NodeJS.ProcessEnv = process.env, proposalCapture?: DeliveryCapture): ActionProposalService | undefined {
  const socket = env.VERAXIV_IDENTITY_WORKLOAD_SOCKET;
  const validator = env.VERAXIV_CONTRACT_VALIDATOR_BIN;
  if (!socket || !validator) return undefined;
  return new ActionProposalService(new ActionProposalStore(pool, proposalCapture), socket, validator, env.VERAXIV_EVALUATION_GATEWAY_SOCKET);
}
