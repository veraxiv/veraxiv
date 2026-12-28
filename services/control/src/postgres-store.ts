import type { Pool, PoolClient, QueryResultRow } from "pg";
import { randomUUID } from "node:crypto";
import type { ConfigurationDraft, HistoricalCase, PolicyAuditMutation, PolicyRecord, PolicyStore, SignedEnvelope } from "./policy-lifecycle.js";
import { referenceCaseBytes, policyRequirements } from "./policy-lifecycle.js";

type Row = QueryResultRow & {
  policy_id: string; tenant_id: string; owner_principal_id: string; reviewer_principal_id: string | null;
  bundle_id: string; engine_version: string; version: string; files: PolicyRecord["files"]; stage: PolicyRecord["stage"];
  test_evidence: PolicyRecord["testEvidence"] | null; simulation: PolicyRecord["simulation"] | null;
  review_digest: string | null; bundle_payload: PolicyRecord["bundlePayload"] | null;
  bundle_bytes: Buffer | null; bundle_digest: string | null; bundle_envelope_digest: string | null; activation_bytes: Buffer | null;
  activation_digest: string | null; activation_generation: string | null;
  requirements: PolicyRecord["requirements"] | null;
  generic_policy: PolicyRecord["genericPolicy"] | null;
};

/**
 * Tenant-scoped PostgreSQL store. Each operation runs in a transaction on one checked-out
 * client and sets the RLS context locally; no query interpolates tenant or object data.
 */
export class PostgresPolicyStore implements PolicyStore {
  constructor(private readonly pool: Pool) {}

  async close() { await this.pool.end(); }

  async createConfigurationDraft(record:PolicyRecord,audit:PolicyAuditMutation,configuration:ConfigurationDraft){
    return this.withTenant(record.tenantId,async client=>{
      const key=await client.query(`SELECT principal_id,target_ref FROM vrx_control.agent_configuration_keys
        WHERE tenant_id=$1 AND credential_id=$2 AND revoked_at IS NULL AND expires_at>clock_timestamp() FOR SHARE`,[record.tenantId,configuration.credentialId]);
      if(key.rows[0]?.principal_id!==record.ownerId||key.rows[0]?.target_ref!==configuration.targetRef)throw Error("CONFIGURATION_CREDENTIAL_REJECTED");
      await client.query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))",[JSON.stringify([record.tenantId,configuration.credentialId,configuration.idempotencyKey])]);
      if(!(await client.query('SELECT credential_id FROM vrx_control.agent_configuration_keys WHERE tenant_id=$1 AND credential_id=$2 AND revoked_at IS NULL AND expires_at>clock_timestamp()',[record.tenantId,configuration.credentialId])).rowCount)throw Error('CONFIGURATION_CREDENTIAL_REJECTED');
      const prior=await client.query(`SELECT request_digest,policy_id FROM vrx_control.agent_configuration_drafts
        WHERE tenant_id=$1 AND credential_id=$2 AND idempotency_key=$3`,[record.tenantId,configuration.credentialId,configuration.idempotencyKey]);
      if(prior.rows[0]){
        if(prior.rows[0].request_digest!==configuration.requestDigest)throw Error("CONFIGURATION_IDEMPOTENCY_CONFLICT");
        const previous=await client.query<Row>("SELECT * FROM vrx_control.policy_records WHERE tenant_id=$1 AND policy_id=$2",[record.tenantId,prior.rows[0].policy_id]);
        if(!previous.rows[0])throw Error("CONFIGURATION_DRAFT_UNAVAILABLE");return decode(previous.rows[0]);
      }
      await client.query("SELECT pg_advisory_xact_lock(hashtextextended($1,0))",[JSON.stringify([record.tenantId,"policy-bundle",record.bundleId])]);
      if(!(await client.query('SELECT credential_id FROM vrx_control.agent_configuration_keys WHERE tenant_id=$1 AND credential_id=$2 AND revoked_at IS NULL AND expires_at>clock_timestamp()',[record.tenantId,configuration.credentialId])).rowCount)throw Error('CONFIGURATION_CREDENTIAL_REJECTED');
      const version=await client.query("SELECT coalesce(max(version),0)+1 AS version FROM vrx_control.policy_records WHERE tenant_id=$1 AND bundle_id=$2",[record.tenantId,record.bundleId]);
      const next=Object.freeze({...record,version:Number(version.rows[0].version)});
      await writeRecord(client,next);await writePolicyAudit(client,next,audit);
      await client.query(`INSERT INTO vrx_control.agent_configuration_drafts(tenant_id,credential_id,idempotency_key,request_digest,policy_id,target_ref,scenarios)
        VALUES($1,$2,$3,$4,$5,$6,$7::jsonb)`,[record.tenantId,configuration.credentialId,configuration.idempotencyKey,configuration.requestDigest,record.id,configuration.targetRef,JSON.stringify(configuration.scenarios)]);
      await client.query(`INSERT INTO vrx_control.agent_configuration_audit(tenant_id,event_id,actor_id,operation,object_id,content_digest)
        VALUES($1,$2,$3,'SUBMIT_DRAFT',$4,$5)`,[record.tenantId,randomUUID(),record.ownerId,record.id,configuration.requestDigest]);
      return next;
    });
  }

  async get(tenantId: string, id: string) {
    return this.withTenant(tenantId, async (client) => {
      const result = await client.query<Row>("SELECT * FROM vrx_control.policy_records WHERE tenant_id=$1 AND policy_id=$2", [tenantId, id]);
      return result.rows[0] ? decode(result.rows[0]) : undefined;
    });
  }

  async list(tenantId: string, limit?: number) {
    return this.withTenant(tenantId, async (client) => {
      const result = limit === undefined
        ? await client.query<Row>("SELECT * FROM vrx_control.policy_records WHERE tenant_id=$1 ORDER BY bundle_id,version", [tenantId])
        : await client.query<Row>("SELECT * FROM vrx_control.policy_records WHERE tenant_id=$1 ORDER BY bundle_id,version DESC LIMIT $2", [tenantId, Math.max(1, Math.min(100, limit))]);
      return Object.freeze(result.rows.map(decode));
    });
  }

  async active(tenantId: string) {
    return this.withTenant(tenantId, async (client) => {
      const result = await client.query<Row>("SELECT * FROM vrx_control.policy_records WHERE tenant_id=$1 AND stage='ACTIVE' ORDER BY activation_generation DESC,policy_id LIMIT 1", [tenantId]);
      return result.rows[0] ? decode(result.rows[0]) : undefined;
    });
  }

  async put(record: PolicyRecord, audit: PolicyAuditMutation) {
    await this.withTenant(record.tenantId, async (client) => {
      await assertAuditStage(client, record, audit);
      await writeRecord(client, record);
      await writePolicyAudit(client, record, audit);
      if (audit.operation === "SET_ACTIVE") {
        const bundleDigest = record.bundle?.digest;
        const generation = record.activationGeneration;
        if (!bundleDigest || !Number.isSafeInteger(generation) || !generation || !record.activation) {
          throw new Error("EXECUTION_POLICY_ACTIVATION_INVALID");
        }
        const activation = await client.query(
          `INSERT INTO vrx_execution.policy_activation(tenant_id,bundle_digest,generation,status)
           VALUES($1,$2,$3,'active')
           ON CONFLICT(tenant_id) DO UPDATE SET bundle_digest=EXCLUDED.bundle_digest,
             generation=EXCLUDED.generation,status='active',activated_at=clock_timestamp()
           WHERE vrx_execution.policy_activation.generation<EXCLUDED.generation
             OR (vrx_execution.policy_activation.generation=EXCLUDED.generation
               AND vrx_execution.policy_activation.bundle_digest=EXCLUDED.bundle_digest
               AND vrx_execution.policy_activation.status='active')
           RETURNING generation`,
          [record.tenantId, bundleDigest, generation],
        );
        if (activation.rowCount !== 1) throw new Error("EXECUTION_POLICY_ACTIVATION_CONFLICT");
      }
    });
  }

  async cases(tenantId: string) {
    return this.withTenant(tenantId, async (client) => {
      const result = await client.query(`SELECT c.case_id,c.input,c.previous_outcome,p.source_kind,p.input_digest,p.registered_by,p.registered_at
        FROM vrx_control.historical_cases c LEFT JOIN vrx_control.policy_case_provenance p USING(tenant_id,case_id)
        WHERE c.tenant_id=$1 ORDER BY c.case_id`, [tenantId]);
      return Object.freeze(result.rows.map((row) => Object.freeze({ id: row.case_id as string, input: row.input, previousOutcome: row.previous_outcome as string,
        sourceKind: row.source_kind ?? "LEGACY_UNSPECIFIED", ...(row.input_digest ? { inputDigest: row.input_digest as string,
          registeredBy: row.registered_by as string, registeredAt: new Date(row.registered_at).toISOString() } : {}) })));
    });
  }

  async addCase(tenantId: string, sample: HistoricalCase, registeredBy?: string) {
    await this.withTenant(tenantId, async (client) => {
      const inserted = await client.query(
        `INSERT INTO vrx_control.historical_cases(tenant_id,case_id,input,previous_outcome) VALUES($1,$2,$3::jsonb,$4)
         ON CONFLICT(tenant_id,case_id) DO NOTHING RETURNING case_id`,
        [tenantId, sample.id, JSON.stringify(sample.input), sample.previousOutcome],
      );
      if (inserted.rowCount !== 1) {
        if (!registeredBy) throw new Error("HISTORICAL_CASE_IMMUTABLE");
        const existing = await client.query(`SELECT c.input,c.previous_outcome,p.source_kind FROM vrx_control.historical_cases c
          LEFT JOIN vrx_control.policy_case_provenance p USING(tenant_id,case_id) WHERE c.tenant_id=$1 AND c.case_id=$2`, [tenantId,sample.id]);
        const row = existing.rows[0];
        const same = row && row.previous_outcome === sample.previousOutcome
          && (await client.query("SELECT $1::jsonb=$2::jsonb AS same", [JSON.stringify(row.input),JSON.stringify(sample.input)])).rows[0]?.same;
        if (!same || registeredBy && row.source_kind !== "OPERATOR_REFERENCE") throw new Error("REFERENCE_CASE_CONFLICT");
        return;
      }
      if (registeredBy) await client.query(`INSERT INTO vrx_control.policy_case_provenance(tenant_id,case_id,source_kind,registered_by,input_bytes,input_digest)
        VALUES($1,$2,'OPERATOR_REFERENCE',$3,$4,'sha256:'||encode(sha256($4::bytea),'hex'))`,
        [tenantId,sample.id,registeredBy,referenceCaseBytes(sample.input)]);
    });
  }

  async generation(tenantId: string) {
    return this.withTenant(tenantId, async (client) => {
      const result = await client.query("SELECT generation FROM vrx_control.activation_heads WHERE tenant_id=$1", [tenantId]);
      return result.rows[0] ? Number(result.rows[0].generation) : 0;
    });
  }

  async publish(record: PolicyRecord, expectedGeneration: number, audit: PolicyAuditMutation) {
    if (!record.bundle || !record.activation || record.activationGeneration !== expectedGeneration + 1) throw new Error("INVALID_PUBLISHED_RECORD");
    await this.withTenant(record.tenantId, async (client) => {
      await assertAuditStage(client, record, audit);
      await client.query("INSERT INTO vrx_control.activation_heads(tenant_id,generation) VALUES($1,0) ON CONFLICT(tenant_id) DO NOTHING", [record.tenantId]);
      const head = await client.query(
        "UPDATE vrx_control.activation_heads SET generation=$3 WHERE tenant_id=$1 AND generation=$2 RETURNING generation",
        [record.tenantId, expectedGeneration, record.activationGeneration],
      );
      if (head.rowCount !== 1) throw new Error("ACTIVATION_GENERATION_CONFLICT");
      await writeRecord(client, record);
      await writePolicyAudit(client, record, audit);
    });
  }

  async envelope(tenantId: string, digest: string) {
    return this.withTenant(tenantId, async (client) => {
      const result = await client.query<{ bundle_bytes: Buffer; bundle_digest: string; bundle_envelope_digest: string | null }>(
        "SELECT bundle_bytes,bundle_digest,bundle_envelope_digest FROM vrx_control.policy_records WHERE tenant_id=$1 AND bundle_digest=$2 AND stage IN ('CANARY','ACTIVE')",
        [tenantId, digest],
      );
      const row = result.rows[0];
      return row ? Object.freeze({ bytes: Uint8Array.from(row.bundle_bytes), digest: row.bundle_digest, ...(row.bundle_envelope_digest ? { envelopeDigest: row.bundle_envelope_digest } : {}) }) : undefined;
    });
  }

  private async withTenant<T>(tenantId: string, operation: (client: PoolClient) => Promise<T>): Promise<T> {
    if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(tenantId)) throw new Error("INVALID_TENANT_CONTEXT");
    const client = await this.pool.connect();
    let broken = false;
    try {
      await client.query("BEGIN");
      await client.query("SELECT set_config('veraxiv.tenant_id',$1,true)", [tenantId]);
      await client.query("SELECT set_config('veraxiv.policy_contract_version','2.0',true)");
      const result = await operation(client);
      await client.query("COMMIT");
      return result;
    } catch (error) {
      try { await client.query("ROLLBACK"); } catch { broken = true; }
      throw error;
    } finally { client.release(broken); }
  }
}

async function assertAuditStage(client: PoolClient, record: PolicyRecord, audit: PolicyAuditMutation) {
  const current = await client.query<{ stage: PolicyRecord["stage"] }>("SELECT stage FROM vrx_control.policy_records WHERE tenant_id=$1 AND policy_id=$2 FOR UPDATE", [record.tenantId, record.id]);
  const stage = current.rows[0]?.stage ?? null;
  if (stage !== audit.previousStage) throw new Error("POLICY_AUDIT_STAGE_MISMATCH");
}

async function writePolicyAudit(client: PoolClient, record: PolicyRecord, audit: PolicyAuditMutation) {
  await client.query(
    `INSERT INTO vrx_control.policy_audit
      (tenant_id,event_id,actor_principal_id,object_id,object_version,operation,previous_stage,next_stage,occurred_at)
     VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
    [record.tenantId, randomUUID(), audit.actorPrincipalId, record.id, record.version, audit.operation, audit.previousStage, record.stage, audit.occurredAt],
  );
}

async function writeRecord(client: PoolClient, record: PolicyRecord) {
  const bundle = record.bundle;
  const activation = record.activation;
  await client.query(
    `INSERT INTO vrx_control.policy_records
      (tenant_id,policy_id,owner_principal_id,reviewer_principal_id,bundle_id,engine_version,version,files,stage,
       test_evidence,simulation,review_digest,bundle_payload,bundle_bytes,bundle_digest,bundle_envelope_digest,activation_bytes,activation_digest,activation_generation,requirements,generic_policy)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10::jsonb,$11::jsonb,$12,$13::jsonb,$14,$15,$16,$17,$18,$19,$20::jsonb,$21::jsonb)
     ON CONFLICT (tenant_id,policy_id) DO UPDATE SET
       reviewer_principal_id=EXCLUDED.reviewer_principal_id, stage=EXCLUDED.stage,
       test_evidence=EXCLUDED.test_evidence, simulation=EXCLUDED.simulation, review_digest=EXCLUDED.review_digest,
       bundle_payload=EXCLUDED.bundle_payload, bundle_bytes=EXCLUDED.bundle_bytes, bundle_digest=EXCLUDED.bundle_digest,
       bundle_envelope_digest=EXCLUDED.bundle_envelope_digest,
       activation_bytes=EXCLUDED.activation_bytes, activation_digest=EXCLUDED.activation_digest,
       activation_generation=EXCLUDED.activation_generation`,
    [record.tenantId, record.id, record.ownerId, record.reviewerId ?? null, record.bundleId, record.engineVersion,
      record.version, JSON.stringify(record.files), record.stage, record.testEvidence ? JSON.stringify(record.testEvidence) : null,
      record.simulation ? JSON.stringify(record.simulation) : null, record.reviewDigest ?? null,
      record.bundlePayload ? JSON.stringify(record.bundlePayload) : null, bundle ? Buffer.from(bundle.bytes) : null,
      bundle?.digest ?? null, bundle?.envelopeDigest ?? null, activation ? Buffer.from(activation.bytes) : null, activation?.digest ?? null,
      record.activationGeneration ?? null, JSON.stringify(policyRequirements(record.requirements)),record.genericPolicy?JSON.stringify(record.genericPolicy):null],
  );
}

function decode(row: Row): PolicyRecord {
  const bundle = row.bundle_bytes && row.bundle_digest ? Object.freeze({ bytes: Uint8Array.from(row.bundle_bytes), digest: row.bundle_digest, ...(row.bundle_envelope_digest ? { envelopeDigest: row.bundle_envelope_digest } : {}) }) : undefined;
  const activation = row.activation_bytes && row.activation_digest ? Object.freeze({ bytes: Uint8Array.from(row.activation_bytes), digest: row.activation_digest }) : undefined;
  return Object.freeze({
    id: row.policy_id, tenantId: row.tenant_id, ownerId: row.owner_principal_id,
    version: Number(row.version), files: Object.freeze(row.files), bundleId: row.bundle_id, engineVersion: row.engine_version,
    stage: row.stage, requirements: policyRequirements(row.requirements ?? (row.bundle_payload ? {
      required_facts:row.bundle_payload.required_facts,required_signals:row.bundle_payload.required_signals,required_approvals:row.bundle_payload.required_approvals,
    } : undefined)),
    ...(row.test_evidence ? { testEvidence: row.test_evidence } : {}),
    ...(row.generic_policy ? {genericPolicy:Object.freeze(row.generic_policy)} : {}),
    ...(row.simulation ? { simulation: row.simulation } : {}),
    ...(row.reviewer_principal_id ? { reviewerId: row.reviewer_principal_id } : {}),
    ...(row.review_digest ? { reviewDigest: row.review_digest } : {}),
    ...(row.bundle_payload ? { bundlePayload: row.bundle_payload } : {}),
    ...(bundle ? { bundle } : {}), ...(activation ? { activation } : {}),
    ...(row.activation_generation ? { activationGeneration: Number(row.activation_generation) } : {}),
  });
}
