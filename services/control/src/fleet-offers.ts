import type { Pool } from "pg";

export type FleetPolicyOffer = Readonly<{ tenantId: string; organizationId: string; principalId: string; agentId: string;
  instanceId: string; credentialId: string; validUntil: string; policyDigest: string; generation: number;identityGeneration?:number }>;

/** Records preparation of a response to a Rust-authenticated workload. This is
 * not an acknowledgement, installed policy claim, or execution permission. */
export class PostgresFleetOfferStore {
  constructor(private readonly pool: Pool) {}

  async record(value: FleetPolicyOffer): Promise<void> {
    if (![value.tenantId,value.organizationId,value.principalId,value.agentId,value.instanceId,value.credentialId].every((id) => /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(id))
      || !/^sha256:[0-9a-f]{64}$/.test(value.policyDigest) || !Number.isSafeInteger(value.generation) || value.generation < 1
      ||(value.identityGeneration!==undefined&&(!Number.isSafeInteger(value.identityGeneration)||value.identityGeneration<1))|| !Number.isFinite(Date.parse(value.validUntil)) || Date.parse(value.validUntil) <= Date.now()) throw new Error("FLEET_OFFER_INVALID");
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)",[value.tenantId]);
      const result = await client.query(`INSERT INTO vrx_control.fleet_policy_offers
        (tenant_id,organization_id,principal_id,agent_id,instance_id,policy_digest,generation)
        SELECT i.tenant_id,i.organization_id,i.principal_id,i.agent_id,i.instance_id,$6,$7
        FROM vrx_identity.agent_instances i
        JOIN vrx_identity.agents a USING(tenant_id,organization_id,agent_id)
        JOIN vrx_identity.principals p USING(tenant_id,organization_id,principal_id)
        JOIN vrx_identity.organizations o USING(tenant_id,organization_id)
        JOIN vrx_identity.tenants t USING(tenant_id)
        JOIN vrx_execution.policy_activation policy USING(tenant_id)
        JOIN vrx_identity.workload_bindings b USING(tenant_id,organization_id,agent_id,principal_id,instance_id)
        JOIN vrx_identity.identity_credentials credential ON credential.tenant_id=b.tenant_id AND credential.binding_id=b.binding_id AND credential.credential_id=$9
        WHERE i.tenant_id=$1 AND i.organization_id=$2 AND i.principal_id=$3 AND i.agent_id=$4 AND i.instance_id=$5
          AND i.status='active' AND a.status='active' AND p.status='active' AND o.status='active' AND t.status='active'
          AND i.expires_at>extract(epoch FROM clock_timestamp()) AND $8::timestamptz>clock_timestamp()
          AND policy.status='active' AND policy.bundle_digest=$6 AND policy.generation=$7
          AND b.status='active' AND b.not_before<=extract(epoch FROM clock_timestamp()) AND b.expires_at>extract(epoch FROM clock_timestamp())
          AND credential.status='active' AND credential.expires_at>extract(epoch FROM clock_timestamp())
          AND ($10::bigint IS NULL OR t.identity_generation=$10)
        ON CONFLICT(tenant_id,instance_id,policy_digest,generation) DO UPDATE
          SET last_offered_at=clock_timestamp(),offer_count=vrx_control.fleet_policy_offers.offer_count+1
        RETURNING instance_id`,[value.tenantId,value.organizationId,value.principalId,value.agentId,value.instanceId,value.policyDigest,value.generation,value.validUntil,value.credentialId,value.identityGeneration??null]);
      if (result.rowCount !== 1) throw new Error("FLEET_OFFER_CONTEXT_CHANGED");
      await client.query("COMMIT");
    } catch (error) { await client.query("ROLLBACK").catch(() => undefined); throw error; }
    finally { client.release(); }
  }
}
