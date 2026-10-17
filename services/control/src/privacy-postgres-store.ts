import type { Pool, PoolClient, QueryResultRow } from "pg";
import type { PrivacySettingsAudit, PrivacySettingsStore, TenantPrivacySettings } from "./privacy-settings.js";
import type {ConsoleEpochVerifier} from "./console-access-verification.js";

type Row = QueryResultRow & {
  tenant_id: string;
  maximum_mode: TenantPrivacySettings["maximumMode"];
  full_cloud_consent_id: string | null;
  revision: string;
  updated_at: Date | string;
  updated_by: string;
};

/** PostgreSQL-backed tenant privacy settings with forced RLS and atomic audit. */
export class PostgresPrivacySettingsStore implements PrivacySettingsStore {
  constructor(private readonly pool: Pool,private readonly epochVerifier?:ConsoleEpochVerifier) {}

  async get(tenantId: string) {
    return this.withTenant(tenantId, async (client) => {
      const result = await client.query<Row>("SELECT * FROM vrx_control.tenant_privacy_settings WHERE tenant_id=$1", [tenantId]);
      return result.rows[0] ? decode(result.rows[0]) : undefined;
    });
  }

  async compareAndSet(next: TenantPrivacySettings, expectedRevision: number, audit: PrivacySettingsAudit) {
    return this.withTenant(next.tenantId, async (client) => {
      if (audit.tenantId !== next.tenantId || audit.nextRevision !== next.revision
        || audit.nextMode !== next.maximumMode || audit.nextConsentId !== next.fullCloudConsentId) {
        throw new Error("PRIVACY_SETTINGS_REVISION_CONFLICT");
      }
      let verifiedEpoch:string|null=null;
      let deadline:number|undefined;
      if(this.epochVerifier){
        const context=await client.query<{context:{legacy:boolean;epoch:unknown}}>("SELECT vrx_control.lock_privacy_role_context($1,$2) AS context",[next.tenantId,audit.actorPrincipalId]);
        const row=context.rows[0]?.context;
        if(!row||typeof row.legacy!=="boolean"||(row.legacy&&row.epoch!==null))throw new Error("PRIVACY_ADMIN_REQUIRED");
        if(!row.legacy){
          const roles=await this.epochVerifier(next.tenantId,audit.actorPrincipalId,[row.epoch]);
          if(roles.length!==1||roles[0]!=="privacy_admin")throw new Error("PRIVACY_ADMIN_REQUIRED");
          verifiedEpoch=JSON.stringify(row.epoch);
          deadline=Date.parse((row.epoch as {expires_at:string}).expires_at);
          if(!Number.isFinite(deadline)||Date.now()>=deadline)throw new Error("PRIVACY_ADMIN_REQUIRED");
        }
      }
      const args:unknown[]=[next.tenantId,audit.actorPrincipalId,audit.eventId,next.maximumMode,next.fullCloudConsentId,expectedRevision];
      if(this.epochVerifier)args.push(verifiedEpoch);
      const saved=await client.query<Row>(this.epochVerifier
        ? "SELECT * FROM vrx_control.set_tenant_privacy_settings_v2($1,$2,$3,$4,$5,$6,$7)"
        : "SELECT * FROM vrx_control.set_tenant_privacy_settings($1,$2,$3,$4,$5,$6)",args);
      if(deadline!==undefined&&Date.now()>=deadline)throw new Error("PRIVACY_ADMIN_REQUIRED");
      if (!saved.rows[0]) throw new Error("PRIVACY_SETTINGS_WRITE_LOST");
      return decode(saved.rows[0]);
    });
  }

  private async withTenant<T>(tenantId: string, operation: (client: PoolClient) => Promise<T>): Promise<T> {
    if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(tenantId)) throw new Error("INVALID_TENANT_CONTEXT");
    const client = await this.pool.connect();
    let broken = false;
    try {
      await client.query("BEGIN");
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

function decode(row: Row): TenantPrivacySettings {
  const revision = Number(row.revision);
  if (!Number.isSafeInteger(revision) || revision < 1) throw new Error("PRIVACY_SETTINGS_CORRUPT");
  const updatedAt = row.updated_at instanceof Date ? row.updated_at.toISOString() : new Date(row.updated_at).toISOString();
  if (!Number.isFinite(Date.parse(updatedAt))) throw new Error("PRIVACY_SETTINGS_CORRUPT");
  return Object.freeze({
    tenantId: row.tenant_id,
    maximumMode: row.maximum_mode,
    fullCloudConsentId: row.full_cloud_consent_id,
    revision,
    updatedAt,
    updatedBy: row.updated_by,
    policyDigest: "",
  });
}
