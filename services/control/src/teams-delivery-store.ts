import { randomUUID } from "node:crypto";
import type { Pool, PoolClient } from "pg";
import {teamsReviewReference} from './teams-review-reference.js';
import type {TeamsInstallationPin} from './teams-review-configuration.js';
import {verifyChannelReviewerHead} from './channel-reviewer-resolution.js';
import {
  validActionClaims,
  type ManagedTeamsActionClaims,
} from "./approval-integrations.js";
import type { TeamsDeliveryResult } from "./teams-review-delivery.js";
export type TeamsDeliveryLease = Readonly<{
  tenantId: string;
  jobId: string;
  leaseId: string;
  installationId: string;
  installationGeneration: number;
  claims: ManagedTeamsActionClaims;
}>;
export type TeamsDeliveryInstallation = Readonly<{
  tenantId:string;installationId:string;generation:number;provider:"teams";managedTargetReference:string;destination:TeamsInstallationPin;
}>;
const id = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
function installation(row:Record<string,unknown>):TeamsDeliveryInstallation{
  const generation=Number(row.generation),m=row.metadata;
  if(typeof row.tenant_id!=='string'||!id.test(row.tenant_id)||typeof row.installation_id!=='string'||!id.test(row.installation_id)
    ||!Number.isSafeInteger(generation)||generation<1||!m||typeof m!=='object'||Array.isArray(m)
    ||Object.keys(m).sort().join(',')!=='app_id,bot_id,console_url,conversation_id,provider,schema_version,service_url,teams_tenant_id,tenant_id')throw Error('DELIVERY_CONTEXT_INVALID');
  const metadata=m as Record<string,unknown>;
  if(metadata.schema_version!=='1.0'||metadata.provider!=='teams'||metadata.tenant_id!==row.tenant_id)throw Error('DELIVERY_CONTEXT_INVALID');
  const destination=Object.freeze({tenantId:metadata.tenant_id,teamsTenantId:metadata.teams_tenant_id,appId:metadata.app_id,botId:metadata.bot_id,
    conversationId:metadata.conversation_id,serviceURL:metadata.service_url,consoleURL:metadata.console_url}) as TeamsInstallationPin;
  const reference=teamsReviewReference(destination);
  if(reference!==row.managed_target_reference)throw Error('DELIVERY_CONTEXT_INVALID');
  return Object.freeze({tenantId:row.tenant_id,installationId:row.installation_id,generation,provider:'teams',managedTargetReference:reference,destination});
}
/** Private repository. Installation provisioning is deliberately not a worker
 * privilege. Claims must first be derived by the native verified-context reader;
 * row checks below are additional freshness checks, not signature verification. */
export class PostgresTeamsDeliveryStore {
  #pool:Pool;
  constructor(pool: Pool) {this.#pool=pool;}
  async reviewerGeneration(tenantId:string,managedTargetReference:string,reviewer:string):Promise<number>{
    if(!/^teams-review-[0-9a-f]{64}$/.test(managedTargetReference)||!id.test(reviewer))throw Error('DELIVERY_CONTEXT_INVALID');
    return this.tenant(tenantId,async client=>{
      const result=await client.query<{generation:unknown}>("SELECT vrx_control.read_teams_reviewer_generation($1,$2,$3) AS generation",[tenantId,managedTargetReference,reviewer]);
      const value=result.rows[0]?.generation;
      if(result.rows.length!==1||!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).length!==2)throw Error('DELIVERY_CONTEXT_UNAVAILABLE');
      const candidate=value as {head:unknown;mapped:unknown};
      if(typeof candidate.mapped!=='boolean')throw Error('DELIVERY_CONTEXT_UNAVAILABLE');
      if(candidate.head===null||!candidate.mapped)throw Error('DELIVERY_CONTEXT_UNAVAILABLE');
      return verifyChannelReviewerHead(tenantId,'teams',managedTargetReference,candidate.head);
    });
  }
  private async tenant<T>(
    tenant: string,
    work: (client: PoolClient) => Promise<T>,
  ): Promise<T> {
    if (!id.test(tenant)) throw new Error("DELIVERY_TENANT_INVALID");
    const client = await this.#pool.connect();
    let broken = false;
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)", [
        tenant,
      ]);
      const result = await work(client);
      await client.query("COMMIT");
      return result;
    } catch (error) {
      try {
        await client.query("ROLLBACK");
      } catch {
        broken = true;
      }
      throw error;
    } finally {
      client.release(broken);
    }
  }
  private async event(
    client: PoolClient,
    tenant: string,
    job: string,
    state: string,
  ) {
    await client.query(
      "INSERT INTO vrx_control.teams_delivery_events(tenant_id,job_id,event_id,state) VALUES($1,$2,$3,$4)",
      [tenant, job, randomUUID(), state],
    );
  }
  /** Private discovery input only; signed settings and current native review
   * remain mandatory before creating a job. No installation provisioning. */
  async installationForScheduling(tenantId:string,installationId:string):Promise<TeamsDeliveryInstallation|null>{
    if(!id.test(installationId))throw new Error("DELIVERY_CONTEXT_INVALID");
    return this.tenant(tenantId,async client=>{
      const result=await client.query(`SELECT tenant_id,installation_id,generation,managed_target_reference,metadata FROM vrx_control.teams_delivery_installations WHERE tenant_id=$1 AND installation_id=$2 AND status='ACTIVE'`,[tenantId,installationId]);
      const row=result.rows[0];if(!row)return null;const generation=Number(row.generation);
      if(!Number.isSafeInteger(generation)||generation<1)throw new Error("DELIVERY_CONTEXT_INVALID");
      return installation(row);
    });
  }
  /** Bounded operational recovery only. Never retries a provider attempt. */
  async recover(tenantId:string,installationId:string,limit=25){
    if(!id.test(installationId)||!Number.isSafeInteger(limit)||limit<1||limit>25)throw new Error("DELIVERY_CONTEXT_INVALID");
    return this.tenant(tenantId,async client=>{
      const rows=await client.query(`SELECT job_id,state FROM vrx_control.teams_delivery_jobs WHERE tenant_id=$1 AND installation_id=$2
       AND ((state='DISPATCHING' AND lease_until<=clock_timestamp()) OR (state IN ('PENDING','CLAIMED') AND expires_at<=clock_timestamp()))
       ORDER BY updated_at,job_id LIMIT $3 FOR UPDATE SKIP LOCKED`,[tenantId,installationId,limit]);
      let expired=0,unknown=0;
      for(const row of rows.rows){const state=row.state==='DISPATCHING'?'OUTCOME_UNKNOWN':'EXPIRED';
       await client.query(`UPDATE vrx_control.teams_delivery_jobs SET state=$3,lease_id=NULL,lease_until=NULL,updated_at=clock_timestamp() WHERE tenant_id=$1 AND job_id=$2`,[tenantId,row.job_id,state]);
       await this.event(client,tenantId,row.job_id,state);if(state==='EXPIRED')expired++;else unknown++;
      }
      return Object.freeze({expired,unknown});
    });
  }
  /** Candidate hints only. Native current policy/reviewer/settings verification
   * and exact-context deduplication remain mandatory for every returned ID. */
  async discoverPendingReviewActions(tenantId:string,installationId:string,limit=10):Promise<readonly string[]>{
    if(!id.test(installationId)||!Number.isSafeInteger(limit)||limit<1||limit>25)throw new Error("DELIVERY_CONTEXT_INVALID");
    return this.tenant(tenantId,async client=>{
     const result=await client.query(`SELECT s.action_id FROM vrx_control.action_proposal_state s
      JOIN vrx_control.teams_delivery_installations i ON i.tenant_id=s.tenant_id
      WHERE s.tenant_id=$1 AND i.installation_id=$2  AND i.status='ACTIVE'
       AND s.authorization_outcome='REQUIRE_APPROVAL' AND s.approval_status='WAITING_APPROVAL' AND s.execution='NOT_STARTED'
       AND NOT EXISTS(SELECT 1 FROM vrx_control.teams_delivery_jobs j WHERE j.tenant_id=s.tenant_id AND j.installation_id=i.installation_id AND j.installation_generation=i.generation AND j.action_id=s.action_id
        AND ((j.state='CLAIMED' AND j.lease_until>clock_timestamp() AND j.expires_at>clock_timestamp())
         OR (j.state IN ('DISPATCHING','SENT','REJECTED','OUTCOME_UNKNOWN','EXPIRED') AND j.created_at>=s.updated_at)))
      ORDER BY s.updated_at,s.action_id LIMIT $3`,[tenantId,installationId,limit]);
     const ids=result.rows.map(row=>row.action_id);if(ids.some(value=>typeof value!=="string"||!id.test(value))||new Set(ids).size!==ids.length)throw new Error("DELIVERY_CONTEXT_UNAVAILABLE");return Object.freeze(ids);
    });
  }
  async enqueue(
    installationId: string,
    generation: number,
    claims: ManagedTeamsActionClaims,
  ): Promise<string> {
    claims = Object.freeze({ ...claims });
    if (
      (!validActionClaims(claims,"teams") || claims.schema_version!=="1.3") ||
      claims.disposition !== "APPROVED" ||
      claims.expires_at <= Math.floor(Date.now() / 1000) ||
      claims.expires_at > Math.floor(Date.now() / 1000) + 300
    )
      throw new Error("DELIVERY_CONTEXT_INVALID");
    if (
      claims.provider !== "teams" ||
      !id.test(installationId) ||
      !Number.isSafeInteger(generation) ||
      generation < 1
    )
      throw new Error("DELIVERY_CONTEXT_INVALID");
    return this.tenant(claims.tenant_id, async (client) => {
      const job = randomUUID();
      const result = await client.query(
        `INSERT INTO vrx_control.teams_delivery_jobs(tenant_id,job_id,installation_id,installation_generation,action_id,action_digest,decision_context_digest,claims,expires_at)
    SELECT $1,$2,$3,$4,$5,$6,$7,$8::jsonb,to_timestamp($9)
    FROM vrx_control.teams_delivery_installations i
    JOIN vrx_control.action_evaluations e ON e.tenant_id=i.tenant_id AND e.action_id=$5
    JOIN vrx_control.action_proposal_state s ON s.tenant_id=e.tenant_id AND s.action_id=e.action_id
    WHERE i.tenant_id=$1 AND i.installation_id=$3 AND i.generation=$4 AND i.status='ACTIVE' AND i.managed_target_reference=$10
    AND i.metadata->>'teams_tenant_id'=$11 AND i.metadata->>'app_id'=$12 AND i.metadata->>'conversation_id'=$13 AND i.metadata->>'service_url'=$14
    AND e.action_digest=$6 AND e.outcome='REQUIRE_APPROVAL' AND s.approval_status='WAITING_APPROVAL'
    AND to_timestamp($9)>clock_timestamp() AND to_timestamp($9)<=clock_timestamp()+interval '300 seconds'
    ON CONFLICT DO NOTHING RETURNING job_id`,
        [
          claims.tenant_id,
          job,
          installationId,
          generation,
          claims.action_id,
          claims.action_digest,
          claims.decision_context_digest,
          JSON.stringify(claims),
          claims.expires_at,
          claims.installation_id,
          claims.teams_tenant_id,claims.teams_app_id,claims.conversation_id,claims.service_url,
        ],
      );
      if (result.rows[0]) {
        await this.event(client, claims.tenant_id, job, "PENDING");
        return job;
      }
      const existing = await client.query(
        `SELECT job_id FROM vrx_control.teams_delivery_jobs WHERE tenant_id=$1 AND installation_id=$2 AND installation_generation=$3 AND action_id=$4 AND action_digest=$5 AND decision_context_digest=$6 AND claims->>'installation_id'=$7`,
        [
          claims.tenant_id,
          installationId,
          generation,
          claims.action_id,
          claims.action_digest,
          claims.decision_context_digest,
          claims.installation_id,
        ],
      );
      if (existing.rows[0]) return existing.rows[0].job_id;
      throw new Error("DELIVERY_CONTEXT_UNAVAILABLE");
    });
  }
  async claim(
    tenantId: string,
    jobId: string,
    leaseSeconds = 30,
  ): Promise<TeamsDeliveryLease | null> {
    if (
      !Number.isSafeInteger(leaseSeconds) ||
      leaseSeconds < 1 ||
      leaseSeconds > 30
    )
      throw new Error("DELIVERY_LEASE_INVALID");
    return this.tenant(tenantId, async (client) => {
      // A process may have died after beginning a send. Never blindly resend.
      const recovered = await client.query(
        `UPDATE vrx_control.teams_delivery_jobs SET state='OUTCOME_UNKNOWN',lease_id=NULL,lease_until=NULL,updated_at=clock_timestamp() WHERE tenant_id=$1 AND job_id=$2 AND state='DISPATCHING' AND lease_until<=clock_timestamp() RETURNING job_id`,
        [tenantId, jobId],
      );
      if (recovered.rowCount)
        await this.event(client, tenantId, jobId, "OUTCOME_UNKNOWN");
      const expired = await client.query(
        `UPDATE vrx_control.teams_delivery_jobs SET state='EXPIRED',lease_id=NULL,lease_until=NULL,updated_at=clock_timestamp() WHERE tenant_id=$1 AND job_id=$2 AND state IN ('PENDING','CLAIMED') AND expires_at<=clock_timestamp() RETURNING job_id`,
        [tenantId, jobId],
      );
      if (expired.rowCount)
        await this.event(client, tenantId, jobId, "EXPIRED");
      const leaseId = randomUUID();
      const result = await client.query(
        `UPDATE vrx_control.teams_delivery_jobs SET state='CLAIMED',lease_id=$3,lease_until=clock_timestamp()+($4::integer*interval '1 second'),updated_at=clock_timestamp()
    WHERE tenant_id=$1 AND job_id=$2 AND expires_at>clock_timestamp() AND (state='PENDING' OR (state='CLAIMED' AND lease_until<=clock_timestamp())) RETURNING *`,
        [tenantId, jobId, leaseId, leaseSeconds],
      );
      const row = result.rows[0];
      if (!row) return null;
      if(!validActionClaims(row.claims,'teams')||row.claims.schema_version!=='1.3'||row.claims.tenant_id!==tenantId)throw Error('DELIVERY_CONTEXT_INVALID');
      await this.event(client, tenantId, jobId, "CLAIMED");
      return Object.freeze({
        tenantId,
        jobId,
        leaseId,
        installationId: row.installation_id,
        installationGeneration: Number(row.installation_generation),
        claims: Object.freeze(row.claims),
      });
    });
  }
  async begin(lease: TeamsDeliveryLease): Promise<boolean> {
    return this.tenant(lease.tenantId, async (client) => {
      await client.query("SET LOCAL lock_timeout='2s'");
      await client.query("SET LOCAL statement_timeout='5s'");
      // Serialize admission against native disconnect/credential revision.
      // This lock is released only after the dispatch transition commits.
      const installation=await client.query(`SELECT vrx_control.lock_teams_delivery_installation($1,$2,$3,$4,$5,$6::jsonb) AS locked`,
        [lease.tenantId,lease.jobId,lease.leaseId,lease.installationId,lease.installationGeneration,JSON.stringify(lease.claims)]);
      if(installation.rows[0]?.locked!==true)return false;
      const result = await client.query(
        `UPDATE vrx_control.teams_delivery_jobs j SET state='DISPATCHING',updated_at=clock_timestamp()
   FROM vrx_control.teams_delivery_installations i,vrx_control.action_evaluations e,vrx_control.action_proposal_state s
   WHERE j.tenant_id=$1 AND j.job_id=$2 AND j.lease_id=$3 AND j.state='CLAIMED' AND j.claims=$4::jsonb AND j.installation_id=$5 AND j.installation_generation=$6 AND j.lease_until>clock_timestamp() AND j.expires_at>clock_timestamp()
   AND i.tenant_id=j.tenant_id AND i.installation_id=j.installation_id AND i.generation=j.installation_generation AND i.status='ACTIVE'
   AND e.tenant_id=j.tenant_id AND e.action_id=j.action_id AND e.action_digest=j.action_digest AND e.outcome='REQUIRE_APPROVAL'
   AND s.tenant_id=j.tenant_id AND s.action_id=j.action_id AND s.approval_status='WAITING_APPROVAL' RETURNING j.job_id`,
        [
          lease.tenantId,
          lease.jobId,
          lease.leaseId,
          JSON.stringify(lease.claims),
          lease.installationId,
          lease.installationGeneration,
        ],
      );
      if (result.rowCount) {
        await this.event(client, lease.tenantId, lease.jobId, "DISPATCHING");
        return true;
      }
      return false;
    });
  }
  /** Current installation for this exact live claim only. Native review proof
   * is still mandatory; returning a database row is never authorization. */
  async currentInstallation(lease:TeamsDeliveryLease):Promise<TeamsDeliveryInstallation|null>{
    if((!validActionClaims(lease.claims,"teams") || lease.claims.schema_version!=="1.3") || lease.claims.tenant_id!==lease.tenantId || !id.test(lease.installationId)
      ||!Number.isSafeInteger(lease.installationGeneration)||lease.installationGeneration<1)throw new Error("DELIVERY_CONTEXT_INVALID");
    return this.tenant(lease.tenantId,async client=>{
      const result=await client.query(`SELECT i.tenant_id,i.installation_id,i.generation,i.managed_target_reference,i.metadata
        FROM vrx_control.teams_delivery_jobs j JOIN vrx_control.teams_delivery_installations i ON i.tenant_id=j.tenant_id AND i.installation_id=j.installation_id
        WHERE j.tenant_id=$1 AND j.job_id=$2 AND j.lease_id=$3 AND j.installation_id=$4 AND j.installation_generation=$5 AND j.claims=$6::jsonb
          AND j.state='CLAIMED' AND j.lease_until>clock_timestamp() AND j.expires_at>clock_timestamp()
          AND i.generation=j.installation_generation AND i.status='ACTIVE' AND i.managed_target_reference=$7`,
        [lease.tenantId,lease.jobId,lease.leaseId,lease.installationId,lease.installationGeneration,JSON.stringify(lease.claims),lease.claims.installation_id]);
      const row=result.rows[0];if(!row)return null;
      const generation=Number(row.generation);if(!Number.isSafeInteger(generation)||generation<1)throw new Error("DELIVERY_CONTEXT_INVALID");
      return installation(row);
    });
  }
  async finish(
    lease: TeamsDeliveryLease,
    result: TeamsDeliveryResult,
  ): Promise<void> {
    return this.tenant(lease.tenantId, async (client) => {
      const done = await client.query(
        `UPDATE vrx_control.teams_delivery_jobs j SET state=$4,lease_id=NULL,lease_until=NULL,conversation_id=$5,message_id=$6,updated_at=clock_timestamp()
   WHERE tenant_id=$1 AND job_id=$2 AND lease_id=$3 AND state='DISPATCHING' AND lease_until>clock_timestamp()
   AND ($4<>'SENT' OR $5=(SELECT metadata->>'conversation_id' FROM vrx_control.teams_delivery_installations i WHERE i.tenant_id=j.tenant_id AND i.installation_id=j.installation_id)) RETURNING job_id`,
        [
          lease.tenantId,
          lease.jobId,
          lease.leaseId,
          result.status,
          result.status === "SENT" ? result.conversationId : null,
          result.status === "SENT" ? result.messageId : null,
        ],
      );
      if (!done.rowCount) throw new Error("DELIVERY_LEASE_CHANGED");
      await this.event(client, lease.tenantId, lease.jobId, result.status);
    });
  }
}
