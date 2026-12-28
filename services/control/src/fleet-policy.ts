import { spawnSync } from "node:child_process";
import {IdentityTransportError, queryIdentity,queryFleetPolicyContext} from "./identity-transport.js";
import type { IncomingMessage } from "node:http";
import { ActionProposalError } from "./action-proposals.js";
import type { PolicyLifecycle } from "./policy-lifecycle.js";
import type { FleetPolicyOffer } from "./fleet-offers.js";

type WorkloadIdentity = Readonly<{
  schema_version: "1.0"; tenant_id: string; organization_id: string; principal_id: string;
  agent_id: string; instance_id: string; owner_principal_id?: string; credential_id: string; valid_until: string;identity_generation?:number;
}>;
type TenantPrivacyPolicy = Readonly<{
  tenantId: string; maximumMode: "LOCAL_ONLY" | "REDACTED_CLOUD" | "FULL_CLOUD"; fullCloudConsentId: string | null;
  revision: number; updatedAt: string | null; updatedBy: string | null; policyDigest: string;
}>;

function validateProjection(validator: string, value: unknown): WorkloadIdentity {
  const result = spawnSync(validator, ["identity-projection"], { input: Buffer.from(JSON.stringify(value)), encoding: null, maxBuffer: 98_304, timeout: 2_000, windowsHide: true });
  if (result.error || result.status !== 0 || result.stdout.length === 0 || result.stdout.length > 98_304) throw new ActionProposalError("IDENTITY_UNVERIFIED", 401);
  let projection: WorkloadIdentity;
  try { projection = JSON.parse(result.stdout.toString("utf8")) as WorkloadIdentity; }
  catch { throw new ActionProposalError("IDENTITY_UNVERIFIED", 401); }
  if (Date.parse(projection.valid_until) <= Date.now()) throw new ActionProposalError("IDENTITY_UNVERIFIED", 401);
  return projection;
}

/** Agent pull surface. Tenant and principal are derived only from Rust's one-use assertion resolution. */
export class FleetPolicyDistributionService {
  constructor(private readonly lifecycle: PolicyLifecycle, private readonly identitySocket: string, private readonly validator: string,
    private readonly readPrivacyPolicy?: (tenantId: string) => Promise<TenantPrivacyPolicy>,
    private readonly recordOffer?: (value: FleetPolicyOffer) => Promise<void>,private readonly installationReporting=false) {}

  async active(request: IncomingMessage) {
    const identity = await this.authenticateWorkload(request);
    const result = await this.lifecycle.distributeActiveForWorkload(identity.tenant_id,this.installationReporting);
    if(this.installationReporting&&(!result.ruleArtifacts||result.ruleArtifacts.length<1))throw new ActionProposalError("FLEET_POLICY_ARTIFACTS_UNAVAILABLE",503);
    await this.recordOffer?.({tenantId:identity.tenant_id,organizationId:identity.organization_id,principalId:identity.principal_id,
      agentId:identity.agent_id,instanceId:identity.instance_id,credentialId:identity.credential_id,validUntil:identity.valid_until,policyDigest:result.digest,generation:result.generation,...(identity.identity_generation===undefined?{}:{identityGeneration:identity.identity_generation})});
    return Object.freeze({
      schema_version: "1.0", tenant_id: identity.tenant_id, principal_id: identity.principal_id,
      agent_id: identity.agent_id, agent_instance_id: identity.instance_id,
      bundle: Buffer.from(result.bundle).toString("base64url"), digest: result.digest,
      activation: Buffer.from(result.activation).toString("base64url"), generation: result.generation,
      ...(this.installationReporting?{rule_artifacts:result.ruleArtifacts,installation_context:{organization_id:identity.organization_id,credential_id:identity.credential_id,identity_generation:identity.identity_generation,valid_until:identity.valid_until}}:{}),
    });
  }

  async privacyPolicy(request: IncomingMessage) {
    if (!this.readPrivacyPolicy) throw new ActionProposalError("PRIVACY_SETTINGS_UNAVAILABLE", 503);
    const identity = await this.authenticateWorkload(request);
    const value = await this.readPrivacyPolicy(identity.tenant_id);
    if (value.tenantId !== identity.tenant_id) throw new ActionProposalError("PRIVACY_SETTINGS_UNAVAILABLE", 503);
    return Object.freeze({
      tenant_id: value.tenantId,
      maximum_mode: value.maximumMode,
      full_cloud_consent_id: value.fullCloudConsentId,
      revision: value.revision,
      updated_at: value.updatedAt,
      updated_by: value.updatedBy,
      policy_digest: value.policyDigest,
    });
  }

  private async authenticateWorkload(request: IncomingMessage): Promise<WorkloadIdentity> {
    const authorization: string[] = [];
    for (let index = 0; index < request.rawHeaders.length; index += 2) {
      if (request.rawHeaders[index]?.toLowerCase() === "authorization") authorization.push(request.rawHeaders[index + 1] ?? "");
    }
    if (authorization.length !== 1 || !/^Bearer [A-Za-z0-9._~-]{1,16384}$/.test(authorization[0]!)) throw new ActionProposalError("AUTHENTICATION_FAILED", 401);
    const hints = this.installationReporting?{}:{ schema_version: "1.0" };
    const frame = Buffer.from(`Authorization: ${authorization[0]}\n${JSON.stringify({ schema_version: "1.0", operation: this.installationReporting?"fleet-policy-context":"identity", body: hints })}`, "utf8");
    const raw = await (this.installationReporting?queryFleetPolicyContext(this.identitySocket,frame):queryIdentity(this.identitySocket, frame)).catch((failure) => {
      const status = failure instanceof IdentityTransportError ? failure.status : 503;
      throw new ActionProposalError(status === 401 ? "IDENTITY_UNVERIFIED" : "IDENTITY_SERVICE_UNAVAILABLE", status);
    });
    let envelope: unknown;
    try { envelope = JSON.parse(raw.toString("utf8")) as unknown; }
    catch { throw new ActionProposalError("IDENTITY_UNVERIFIED", 401); }
    if (!envelope || typeof envelope !== "object" || !("status" in envelope) || envelope.status !== 200 || !("data" in envelope)) {
      const unavailable = envelope && typeof envelope === "object" && "status" in envelope && envelope.status === 503;
      throw new ActionProposalError(unavailable ? "IDENTITY_SERVICE_UNAVAILABLE" : "IDENTITY_UNVERIFIED", unavailable ? 503 : 401);
    }
    const identity = this.installationReporting?envelope.data as WorkloadIdentity:validateProjection(this.validator, envelope.data);
    if(this.installationReporting&&(!identity||Object.keys(identity).length!==9||identity.schema_version!=="1.0"||!Number.isSafeInteger(identity.identity_generation)||Number(identity.identity_generation)<1||!Number.isFinite(Date.parse(identity.valid_until))||Date.parse(identity.valid_until)<=Date.now()))throw new ActionProposalError("IDENTITY_UNVERIFIED",401);
    if (!identity.agent_id || !identity.instance_id || !identity.credential_id) throw new ActionProposalError("IDENTITY_UNVERIFIED", 401);
    return identity;
  }
}

export function fleetPolicyDistributionFromEnvironment(lifecycle: PolicyLifecycle, env: NodeJS.ProcessEnv = process.env,
  readPrivacyPolicy?: (tenantId: string) => Promise<TenantPrivacyPolicy>, recordOffer?: (value: FleetPolicyOffer) => Promise<void>,installationReporting=false) {
  const socket = env.VERAXIV_IDENTITY_WORKLOAD_SOCKET;
  const validator = env.VERAXIV_CONTRACT_VALIDATOR_BIN;
  return socket && validator ? new FleetPolicyDistributionService(lifecycle, socket, validator, readPrivacyPolicy, recordOffer,installationReporting) : undefined;
}
