import type { IncomingMessage } from "node:http";
import { createRemoteJWKSet, jwtVerify, type JWTVerifyGetKey } from "jose";
import type { Pool } from "pg";
import type { ControlAuthenticator } from "./server.js";
import type { Role, TrustedControlContext } from "./policy-lifecycle.js";
import type {ConsoleEpochVerifier,ConsoleRootVerifier} from "./console-access-verification.js";

const roles = new Set<Role>(["policy_author", "policy_reviewer", "policy_publisher", "policy_operator", "console_reader", "incident_responder", "operational_ingestor", "privacy_admin", "identity_admin", "access_admin", "billing_admin"]);
const tenantPattern = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

export type OidcControlConfig = Readonly<{
  issuer: string;
  audience: string;
  jwksUri: string;
  maxTokenAgeSeconds?: number;
}>;

/** Resolves a verified OIDC identity to server-owned tenant and role authority. */
export class PostgresConsoleMembershipResolver {
  constructor(private readonly pool: Pool, private readonly epochVerifier?: ConsoleEpochVerifier, private readonly rootVerifier?: ConsoleRootVerifier) {
    if(rootVerifier&&!epochVerifier)throw new Error("CONSOLE_ROOT_CONFIGURATION_INVALID");
  }
  private async context(row:{tenant_id:string;principal_id:string;roles:string[];epochs?:unknown;root?:unknown},issuer:string,subject:string):Promise<TrustedControlContext> {
    if(!tenantPattern.test(row.tenant_id)||!tenantPattern.test(row.principal_id)||!Array.isArray(row.roles)
      ||row.roles.length>11||new Set(row.roles).size!==row.roles.length||row.roles.some((role)=>role==="billing_admin"||!roles.has(role as Role)))
      throw new Error("AUTHENTICATION_FAILED");
    const granted=new Set<Role>(row.roles as Role[]);
    if(this.epochVerifier){
      const epochRoles=await this.epochVerifier(row.tenant_id,row.principal_id,row.epochs);
      for(const role of epochRoles){
        if(!roles.has(role)||role==="access_admin"||granted.has(role))throw new Error("AUTHENTICATION_FAILED");
        granted.add(role);
      }
    }
    if(this.rootVerifier&&row.root!==null&&row.root!==undefined){
      const rootRoles=await this.rootVerifier(row.tenant_id,row.principal_id,issuer,subject,row.root);
      if(rootRoles.length!==2||rootRoles[0]!=="access_admin"||rootRoles[1]!=="console_reader")throw new Error("AUTHENTICATION_FAILED");
      for(const role of rootRoles){if(granted.has(role))throw new Error("AUTHENTICATION_FAILED");granted.add(role);}
    }
    if(granted.size===0)throw new Error("AUTHENTICATION_FAILED");
    return Object.freeze({tenantId:row.tenant_id,principalId:row.principal_id,roles:granted});
  }

  /** Enumerate only this verified issuer/subject's current human memberships.
   * A selected tenant is a lookup hint, never identity or role authority. */
  async available(issuer: string, subject: string): Promise<readonly TrustedControlContext[]> {
    const result = await this.pool.query<{tenant_id: string; principal_id: string; roles: string[];epochs?:unknown;root?:unknown}>(
      this.rootVerifier
        ? "SELECT tenant_id,principal_id,roles,epochs,root FROM vrx_control.resolve_console_identity_v3($1,$2,NULL) WHERE cardinality(roles)>0 OR jsonb_array_length(epochs)>0 OR root IS NOT NULL ORDER BY tenant_id LIMIT 101"
        :this.epochVerifier
        ? "SELECT tenant_id,principal_id,roles,epochs FROM vrx_control.resolve_console_identity_v2($1,$2,NULL) WHERE cardinality(roles)>0 OR jsonb_array_length(epochs)>0 ORDER BY tenant_id LIMIT 101"
        : "SELECT tenant_id,principal_id,roles FROM vrx_control.resolve_console_identity($1,$2,NULL) WHERE cardinality(roles)>0 ORDER BY tenant_id LIMIT 101",
      [issuer, subject]);
    if (result.rows.length === 0) throw new Error("AUTHENTICATION_FAILED");
    if (result.rows.length > 100) throw new Error("WORKSPACE_LIST_CAPACITY");
    const seen = new Set<string>();
    const contexts:TrustedControlContext[]=[];
    for(const row of result.rows){
      if(seen.has(row.tenant_id))throw new Error("AUTHENTICATION_FAILED");
      seen.add(row.tenant_id);
      contexts.push(await this.context(row,issuer,subject));
    }
    return Object.freeze(contexts);
  }

  async resolve(issuer: string, subject: string, tenantSelector?: string): Promise<TrustedControlContext> {
    if (tenantSelector !== undefined && !tenantPattern.test(tenantSelector)) throw new Error("AUTHENTICATION_FAILED");
    const result = await this.pool.query<{ tenant_id: string; principal_id: string; roles: string[]; epochs?:unknown;root?:unknown }>(
      this.rootVerifier
        ? "SELECT tenant_id,principal_id,roles,epochs,root FROM vrx_control.resolve_console_identity_v3($1,$2,$3)"
        :this.epochVerifier
        ? "SELECT tenant_id,principal_id,roles,epochs FROM vrx_control.resolve_console_identity_v2($1,$2,$3)"
        : "SELECT tenant_id,principal_id,roles FROM vrx_control.resolve_console_identity($1,$2,$3)",
      [issuer, subject, tenantSelector ?? null],
    );
    if (result.rows.length === 0) throw new Error("AUTHENTICATION_FAILED");
    if (result.rows.length !== 1) throw new Error("TENANT_SELECTION_REQUIRED");
    return this.context(result.rows[0]!,issuer,subject);
  }
}

/** JWT validation uses one configured issuer, audience, HTTPS JWKS URI and algorithm.
 * Claims such as tenant, role, groups and scope are intentionally ignored for authority.
 */
export class OidcControlAuthenticator implements ControlAuthenticator {
  private readonly issuer: string;
  private readonly audience: string;
  private readonly keySet: JWTVerifyGetKey;

  constructor(config: OidcControlConfig, private readonly membership: PostgresConsoleMembershipResolver, keySet?: JWTVerifyGetKey) {
    const issuer = new URL(config.issuer);
    const jwks = new URL(config.jwksUri);
    if (issuer.protocol !== "https:" || issuer.search || issuer.hash
      || jwks.protocol !== "https:" || !config.audience.trim()) {
      throw new Error("OIDC_CONFIGURATION_INVALID");
    }
    this.issuer = config.issuer;
    this.audience = config.audience;
    this.keySet = keySet ?? createRemoteJWKSet(jwks, { timeoutDuration: 3_000, cooldownDuration: 30_000, cacheMaxAge: 300_000 });
    this.maxTokenAge = config.maxTokenAgeSeconds ?? 900;
    if (!Number.isSafeInteger(this.maxTokenAge) || this.maxTokenAge < 60 || this.maxTokenAge > 3600) throw new Error("OIDC_CONFIGURATION_INVALID");
  }

  private readonly maxTokenAge: number;

  async authenticate(request: IncomingMessage): Promise<TrustedControlContext> {
    const authorization = request.headers.authorization;
    if (typeof authorization !== "string" || !/^Bearer [A-Za-z0-9._~-]+$/.test(authorization)) throw new Error("AUTHENTICATION_FAILED");
    try {
      const { payload } = await jwtVerify(authorization.slice(7), this.keySet, {
        issuer: this.issuer,
        audience: this.audience,
        algorithms: ["RS256", "ES256"],
        requiredClaims: ["iss", "sub", "iat", "exp"],
        maxTokenAge: `${this.maxTokenAge}s`,
        clockTolerance: 5,
      });
      if (typeof payload.iss !== "string" || typeof payload.sub !== "string" || payload.sub.length < 1 || payload.sub.length > 512) throw new Error("AUTHENTICATION_FAILED");
      const selectedTenant = request.headers["x-veraxiv-tenant"];
      if (selectedTenant !== undefined && (typeof selectedTenant !== "string" || !tenantPattern.test(selectedTenant))) throw new Error("AUTHENTICATION_FAILED");
      return await this.membership.resolve(payload.iss, payload.sub, selectedTenant);
    } catch (error) {
      if (error instanceof Error && (error.message === "TENANT_SELECTION_REQUIRED" || error.message === "AUTHENTICATION_FAILED")) throw error;
      throw new Error("AUTHENTICATION_FAILED");
    }
  }
}

export function oidcControlConfigFromEnvironment(env: NodeJS.ProcessEnv = process.env): OidcControlConfig {
  const issuer = env.VERAXIV_OIDC_ISSUER;
  const audience = env.VERAXIV_OIDC_AUDIENCE;
  const jwksUri = env.VERAXIV_OIDC_JWKS_URI;
  if (!issuer || !audience || !jwksUri) throw new Error("OIDC_CONFIGURATION_REQUIRED");
  const maxTokenAgeSeconds = env.VERAXIV_OIDC_MAX_TOKEN_AGE_SECONDS === undefined ? 900 : Number(env.VERAXIV_OIDC_MAX_TOKEN_AGE_SECONDS);
  return { issuer, audience, jwksUri, maxTokenAgeSeconds };
}
