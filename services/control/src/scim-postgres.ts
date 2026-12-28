import type { ScimCapture, ScimMutationKind } from './postgres-scim-capture.js';
import { sessionStoreTransaction } from './session-store-transaction.js';
import {PostgresScimGroups} from './scim-groups.js';
import { createHash } from "node:crypto";
import type { Pool, PoolClient } from "pg";
import type { ScimConnector, ScimDirectory, ScimUser, ScimUserFilter, ScimUserInput } from "./scim.js";

type Row = { resource_id: string; issuer: string; external_id: string; user_name: string; display_name: string | null; status: "active" | "suspended" | "revoked"; version: string | number; created_at: Date; modified_at: Date;principal_status?:"active"|"suspended"|"revoked" };
function user(row: Row): ScimUser {
  return Object.freeze({
    id: row.resource_id, externalId: row.external_id, userName: row.user_name,
    ...(row.display_name === null ? {} : { displayName: row.display_name }),
    active: row.status === "active", version: Number(row.version),
    createdAt: row.created_at.toISOString(), modifiedAt: row.modified_at.toISOString(),
  });
}
function principalId(issuer: string, subject: string) {
  const digest = createHash("sha256").update(issuer).update("\0").update(subject).digest("base64url");
  return `scim_${digest}`;
}

/** Dedicated SCIM database login only; do not pass the console runtime pool here. */
export class PostgresScimDirectory implements ScimDirectory {
  readonly groups:PostgresScimGroups;
  constructor(private readonly pool: Pool, private readonly capture?: ScimCapture) {
    this.groups = new PostgresScimGroups(pool, capture);
  }

  async create(connector: ScimConnector, input: ScimUserInput, requestId: string): Promise<ScimUser> {
    return this.transaction(connector, requestId, async (client, reserve) => {
      const principal = principalId(connector.issuer, input.externalId);
      const org = await client.query(
        "SELECT 1 FROM vrx_identity.organizations o JOIN vrx_identity.tenants t USING(tenant_id) WHERE o.tenant_id=$1 AND o.organization_id=$2 AND o.status='active' AND t.status='active'",
        [connector.tenantId, connector.organizationId],
      );
      if (org.rowCount !== 1) throw new Error("SCIM_RESOURCE_CONFLICT");
      await reserve();
      try {
        await client.query(
          "INSERT INTO vrx_identity.principals(tenant_id,principal_id,organization_id,principal_type,status,version) VALUES($1,$2,$3,'human',$4,1)",
          [connector.tenantId, principal, connector.organizationId, input.active ? "active" : "suspended"],
        );
        await client.query(
          "INSERT INTO vrx_control.oidc_memberships(issuer,subject,tenant_id,principal_id,status) VALUES($1,$2,$3,$4,$5)",
          [connector.issuer, input.externalId, connector.tenantId, principal, input.active ? "active" : "suspended"],
        );
        const result = await client.query<Row>(
          `INSERT INTO vrx_control.scim_users(tenant_id,resource_id,principal_id,issuer,external_id,user_name,display_name,status,version)
           VALUES($1,$2,$3,$4,$5,$6,$7,$8,1) RETURNING *`,
          [connector.tenantId, principal, principal, connector.issuer, input.externalId, input.userName, input.displayName ?? null, input.active ? "active" : "suspended"],
        );
        return user(result.rows[0]!);
      } catch (error) {
        if (isConstraintViolation(error)) throw new Error("SCIM_RESOURCE_CONFLICT");
        throw error;
      }
    });
  }

  async get(connector: ScimConnector, id: string): Promise<ScimUser | undefined> {
    return this.transaction(connector, undefined, async (client) => {
      const result = await client.query<Row>("SELECT u.* FROM vrx_control.scim_users u JOIN vrx_identity.principals p USING(tenant_id,principal_id) WHERE u.tenant_id=$1 AND u.resource_id=$2 AND u.issuer=$3 AND p.organization_id=$4 AND p.principal_type='human' AND p.status<>'revoked' AND u.status<>'revoked'", [connector.tenantId, id,connector.issuer,connector.organizationId]);
      return result.rows[0] ? user(result.rows[0]) : undefined;
    });
  }

  async list(connector: ScimConnector, filter: ScimUserFilter | undefined, startIndex: number, count: number) {
    return this.transaction(connector, undefined, async (client) => {
      const clauses = ["u.tenant_id=$1", "u.status<>'revoked'", "u.issuer=$2", "p.organization_id=$3", "p.principal_type='human'", "p.status<>'revoked'"];
      const values: unknown[] = [connector.tenantId,connector.issuer,connector.organizationId];
      if (filter) {
        values.push(filter.value);
        clauses.push(filter.attribute === "externalId" ? `u.external_id=$${values.length}` : `lower(u.user_name)=lower($${values.length})`);
      }
      const where = clauses.join(" AND ");
      const countResult = await client.query<{ total: string }>(`SELECT count(*)::text AS total FROM vrx_control.scim_users u JOIN vrx_identity.principals p USING(tenant_id,principal_id) WHERE ${where}`, values);
      const totalResults = Number(countResult.rows[0]?.total ?? "0");
      if (count === 0 || startIndex > totalResults) return { totalResults, users: [] };
      values.push(count, startIndex - 1);
      const rows = await client.query<Row>(
        `SELECT u.* FROM vrx_control.scim_users u JOIN vrx_identity.principals p USING(tenant_id,principal_id) WHERE ${where} ORDER BY u.resource_id LIMIT $${values.length - 1} OFFSET $${values.length}`,
        values,
      );
      return { totalResults, users: rows.rows.map(user) };
    });
  }

  async setActive(connector: ScimConnector, id: string, active: boolean, requestId: string): Promise<ScimUser | undefined> {
    return this.transaction(connector, requestId, async (client, reserve) => {
      const existing = await client.query<Row>("SELECT u.*,p.status AS principal_status FROM vrx_control.scim_users u JOIN vrx_identity.principals p USING(tenant_id,principal_id) WHERE u.tenant_id=$1 AND u.resource_id=$2 AND u.issuer=$3 AND p.organization_id=$4 AND p.principal_type='human' FOR UPDATE OF u,p", [connector.tenantId, id,connector.issuer,connector.organizationId]);
      const row = existing.rows[0];
      if (!row || row.status === "revoked"||row.principal_status==='revoked') return undefined;
      const next: Row["status"] = active ? "active" : "suspended";
      if (row.status === next) return user(row);
      await reserve(await this.membershipAuditExpected(client, connector, row));
      await client.query("UPDATE vrx_identity.principals SET status=$3,version=version+1 WHERE tenant_id=$1 AND principal_id=$2 AND status<>'revoked'", [connector.tenantId, row.resource_id, next]);
      await client.query("UPDATE vrx_control.oidc_memberships SET status=$4 WHERE issuer=$1 AND subject=$2 AND tenant_id=$3 AND status<>'revoked'", [row.issuer, row.external_id, connector.tenantId, next]);
      const updated = await client.query<Row>(
        "UPDATE vrx_control.scim_users SET status=$3,version=version+1 WHERE tenant_id=$1 AND resource_id=$2 RETURNING *",
        [connector.tenantId, id, next],
      );
      return user(updated.rows[0]!);
    });
  }

  async revoke(connector: ScimConnector, id: string, requestId: string): Promise<boolean> {
    return this.transaction(connector, requestId, async (client, reserve) => {
      const existing = await client.query<Row>("SELECT u.*,p.status AS principal_status FROM vrx_control.scim_users u JOIN vrx_identity.principals p USING(tenant_id,principal_id) WHERE u.tenant_id=$1 AND u.resource_id=$2 AND u.issuer=$3 AND p.organization_id=$4 AND p.principal_type='human' FOR UPDATE OF u,p", [connector.tenantId, id,connector.issuer,connector.organizationId]);
      const row = existing.rows[0];
      if (!row) return false;
      if (row.status === "revoked") return true;
      await reserve(await this.membershipAuditExpected(client, connector, row));
      await client.query("UPDATE vrx_identity.principals SET status='revoked',version=version+1 WHERE tenant_id=$1 AND principal_id=$2 AND status<>'revoked'", [connector.tenantId, row.resource_id]);
      await client.query("UPDATE vrx_control.oidc_memberships SET status='revoked' WHERE issuer=$1 AND subject=$2 AND tenant_id=$3 AND status<>'revoked'", [row.issuer, row.external_id, connector.tenantId]);
      await client.query("UPDATE vrx_control.scim_users SET status='revoked',version=version+1 WHERE tenant_id=$1 AND resource_id=$2", [connector.tenantId, id]);
      return true;
    });
  }

  private async membershipAuditExpected(client: PoolClient, connector: ScimConnector, row: Row): Promise<boolean> {
    if (!this.capture) return true;
    // The same status predicate is used by the write and keeps the chosen audit stream stable.
    const membership = await client.query(
      "SELECT 1 FROM vrx_control.oidc_memberships WHERE issuer=$1 AND subject=$2 AND tenant_id=$3 AND status<>'revoked' FOR UPDATE",
      [row.issuer, row.external_id, connector.tenantId],
    );
    return membership.rowCount === 1;
  }

  private transaction<T>(connector: ScimConnector, requestId: string | undefined,
                         work: (client: PoolClient, reserve: (directoryAuditExpected?: boolean) => Promise<void>) => Promise<T>): Promise<T> {
    let kind: ScimMutationKind = "USER";
    const capture = requestId === undefined ? undefined : this.capture?.(connector.tenantId, () => kind);
    return sessionStoreTransaction(this.pool, async (client, reserve) => {
      await client.query("SELECT set_config('veraxiv.tenant_id',$1,true),set_config('veraxiv.scim_connector_id',$2,true),set_config('veraxiv.scim_request_id',$3,true)",
        [connector.tenantId, connector.id, requestId ?? "read"]);
      return work(client, async (directoryAuditExpected = true) => {
        kind = directoryAuditExpected ? "USER" : "USER_ONLY";
        await reserve();
      });
    }, capture);
  }
}
function isConstraintViolation(error: unknown): error is { code: string } {
  return !!error && typeof error === "object" && "code" in error && ["23505", "23503", "23514"].includes(String((error as { code: unknown }).code));
}
