import {samlProviderDigest} from './saml-session-binding.js';
import {FleetRolloutInventory} from './fleet-rollout-inventory.js';
import {OrganizationRetirementAdministration} from './organization-retirement-administration.js';
import { closeSync, constants, fstatSync, openSync, readFileSync } from "node:fs";
import { isIP } from "node:net";
import { isAbsolute } from "node:path";
import { pathToFileURL } from "node:url";
import { Pool } from "pg";
import { PostgresConsoleMembershipResolver } from "./oidc-authenticator.js";
import {verifyConsoleEpochs,verifyConsoleRoot} from "./console-access-verification.js";
import type {BrowserRegistryIntent} from './browser-session-store.js';
import type {TrustedControlContext} from './policy-lifecycle.js';
import {ConsoleAccessAdministration} from "./console-access-administration.js";
import {RuntimeConfigurationAdministration} from "./runtime-configuration-administration.js";
import {ChannelReviewerAdministration} from './channel-reviewer-administration.js';
import {AdvisoryEvidenceService} from './advisory-evidence.js';
import {AdvisorySummaryService} from "./advisory-summary.js";
import { OidcBrowserAuthenticator, oidcBrowserConfigFromEnvironment } from "./oidc-browser-auth.js";
import { SamlConsoleAuthenticator, samlConsoleConfigsFromEnvironment } from "./saml-console-auth.js";
import { OperationalConsoleService } from "./operations.js";
import { DecisionInventoryService, PostgresDecisionInventoryStore } from "./decision-inventory.js";
import { RustDecisionEvaluationVerifier } from "./decision-evaluation-verifier.js";
import { scimConnectorConfigFromEnvironment } from "./scim-config.js";
import { ScimProvisioningService } from "./scim.js";
import { PostgresScimDirectory } from "./scim-postgres.js";
import { PostgresOperationalStore } from "./operational-postgres-store.js";
import { actionProposalServiceFromEnvironment } from "./action-proposals.js";
import { fleetPolicyDistributionFromEnvironment } from "./fleet-policy.js";
import { PostgresFleetOfferStore } from "./fleet-offers.js";
import { OpaCompiler, PolicyLifecycle, RustLocalPolicySigner } from "./policy-lifecycle.js";
import { PostgresPolicyStore } from "./postgres-store.js";
import { createControlServer } from "./server.js";
import {requireRecordedApproval} from './approval-submit-result.js';
import {clearApprovalChannelKeys} from './approval-channel-private-configuration.js';
import { PostgresPrivacySettingsStore } from "./privacy-postgres-store.js";
import { PrivacySettingsService } from "./privacy-settings.js";
import { ApprovalChannelWebhookService, approvalIntegrationConfigFromEnvironment } from "./approval-integrations.js";
import { controlTelemetryFromEnvironment } from "./telemetry.js";
import { PostgresBrowserSessionStore } from "./browser-session-store.js";
import {submitRegistryChange,submitInvitationAcceptance,submitOwnershipAcceptance} from "./registry-administration.js";
import {ConsoleOwnershipAdministration} from "./console-ownership-administration.js";
import {WorkspaceProvisioning} from "./workspace-provisioning.js";
import {FleetInstallationInventory} from "./fleet-installation-inventory.js";
import {FleetInstallationSubmission} from "./fleet-installation-submission.js";
import {MembershipInvitationAdministration} from "./membership-invitation-administration.js";

export type LocalControlRuntimeConfig = Readonly<{
  databaseUrl: string;
  databaseTls: boolean;
  databaseCaFile?: string;
  bindHost: string;
  port: number;
  opaBinary: string;
  opaVersion: string;
  signerBinary: string;
  signerConfig: string;
  evaluationVerifierBinary?: string;
  evaluationTrustDirectory?: string;
  scimDatabaseUrl?: string;
  sessionDatabaseUrl?: string;
  sessionEncryptionKeyFile?: string;
}>;

/** Local-only composition for the self-hosted Open Core. */
export function localControlRuntimeConfig(env: NodeJS.ProcessEnv = process.env): LocalControlRuntimeConfig {
  if (env.VERAXIV_CONTROL_RUNTIME_MODE !== "LOCAL_SANDBOX" || env.NODE_ENV === "production") throw new Error("LOCAL_SANDBOX_MODE_REQUIRED");
  const databaseUrl = env.VERAXIV_CONTROL_DATABASE_URL;
  const bindHost = env.VERAXIV_CONTROL_BIND_HOST ?? "127.0.0.1";
  const port = Number(env.VERAXIV_CONTROL_PORT ?? 8080);
  const opaBinary = env.VERAXIV_CONTROL_OPA_BINARY;
  const opaVersion = env.VERAXIV_CONTROL_OPA_VERSION;
  const signerBinary = env.VERAXIV_CONTROL_SIGNER_BINARY;
  const signerConfig = env.VERAXIV_CONTROL_SIGNER_CONFIG;
  const evaluationVerifierBinary = env.VERAXIV_CONTROL_EVALUATION_VERIFIER_BINARY;
  const evaluationTrustDirectory = env.VERAXIV_CONTROL_EVALUATION_TRUST_DIRECTORY;
  if (!databaseUrl || !opaBinary || !opaVersion || !signerBinary || !signerConfig) throw new Error("CONTROL_RUNTIME_CONFIGURATION_REQUIRED");
  if (![opaBinary,signerBinary,signerConfig].every(isAbsolute)) throw new Error("CONTROL_RUNTIME_CONFIGURATION_REQUIRED");
  if (Boolean(evaluationVerifierBinary) !== Boolean(evaluationTrustDirectory)
    || evaluationVerifierBinary && !isAbsolute(evaluationVerifierBinary)
    || evaluationTrustDirectory && !isAbsolute(evaluationTrustDirectory)) throw new Error("EVALUATION_VERIFIER_CONFIGURATION_INVALID");
  let database: URL;
  try { database = new URL(databaseUrl); } catch { throw new Error("CONTROL_DATABASE_URL_INVALID"); }
  if (!( ["postgres:", "postgresql:"].includes(database.protocol)) || database.hostname.length === 0) throw new Error("CONTROL_DATABASE_URL_INVALID");
  const databaseTls = env.VERAXIV_CONTROL_DATABASE_TLS !== "disable";
  const databaseHost = database.hostname.replace(/^\[|\]$/g, "");
  const loopbackDatabase = ["localhost", "127.0.0.1", "::1"].includes(databaseHost);
  const privateContainerNetwork = env.VERAXIV_CONTROL_CONTAINER_NETWORK_MODE === "isolated-bridge" && env.VERAXIV_CONTROL_HOST_PUBLISHED_LOOPBACK === "true";
  if (!databaseTls && !loopbackDatabase && !privateContainerNetwork) throw new Error("DATABASE_TLS_REQUIRED");
  const containerBridgeBind = bindHost === "0.0.0.0" && privateContainerNetwork;
  if (!isIP(bindHost) || !["127.0.0.1", "::1"].includes(bindHost) && !containerBridgeBind) throw new Error("LOCAL_BIND_ADDRESS_REQUIRED");
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535) throw new Error("CONTROL_PORT_INVALID");
  if (!/^\d+\.\d+\.\d+$/.test(opaVersion)) throw new Error("OPA_CONFIGURATION_INVALID");
  const scimConfig = scimConnectorConfigFromEnvironment(env);
  const scimDatabaseUrl = env.VERAXIV_SCIM_DATABASE_URL;
  const sessionDatabaseUrl = env.VERAXIV_SESSION_DATABASE_URL;
  const sessionEncryptionKeyFile = env.VERAXIV_SESSION_ENCRYPTION_KEY_FILE;
  if (Boolean(sessionDatabaseUrl) !== Boolean(sessionEncryptionKeyFile)) throw new Error("SESSION_STORE_CONFIGURATION_REQUIRED");
  if (sessionDatabaseUrl) {
    const sessionDatabase = new URL(sessionDatabaseUrl);
    if (!["postgres:", "postgresql:"].includes(sessionDatabase.protocol) || !sessionDatabase.hostname
      || decodeURIComponent(sessionDatabase.username) !== "vrx_control_session_runtime" || sessionDatabaseUrl === databaseUrl
      || !isAbsolute(sessionEncryptionKeyFile!)) throw new Error("SESSION_STORE_CONFIGURATION_INVALID");
    if (!databaseTls && !privateContainerNetwork && !["localhost","127.0.0.1","::1"].includes(sessionDatabase.hostname.replace(/^\[|\]$/g,""))) throw new Error("DATABASE_TLS_REQUIRED");
  }
  if (scimConfig && !scimDatabaseUrl || !scimConfig && scimDatabaseUrl) throw new Error("SCIM_DATABASE_CONFIGURATION_REQUIRED");
  if (scimDatabaseUrl) {
    let scimDatabase: URL;
    try { scimDatabase = new URL(scimDatabaseUrl); } catch { throw new Error("SCIM_DATABASE_URL_INVALID"); }
    if (!(scimDatabase.protocol === "postgres:" || scimDatabase.protocol === "postgresql:") || scimDatabase.hostname.length === 0 || scimDatabaseUrl === databaseUrl
      || decodeURIComponent(scimDatabase.username) !== "vrx_control_scim_admin") throw new Error("SCIM_DATABASE_URL_INVALID");
    if (!databaseTls && !["localhost", "127.0.0.1", "::1"].includes(scimDatabase.hostname.replace(/^\[|\]$/g, ""))) throw new Error("DATABASE_TLS_REQUIRED");
  }
  return Object.freeze({ databaseUrl, databaseTls, ...(env.VERAXIV_CONTROL_DATABASE_CA_FILE ? { databaseCaFile: env.VERAXIV_CONTROL_DATABASE_CA_FILE } : {}), bindHost, port, opaBinary, opaVersion, signerBinary, signerConfig,
    ...(evaluationVerifierBinary ? { evaluationVerifierBinary } : {}), ...(evaluationTrustDirectory ? { evaluationTrustDirectory } : {}), ...(scimDatabaseUrl ? { scimDatabaseUrl } : {}),
    ...(sessionDatabaseUrl ? { sessionDatabaseUrl, sessionEncryptionKeyFile: sessionEncryptionKeyFile! } : {}) });
}

function sessionEncryptionKey(path: string): Buffer {
  const file = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const metadata = fstatSync(file);
    if (!metadata.isFile() || metadata.size !== 32 || !process.geteuid || metadata.uid !== process.geteuid() || (metadata.mode & 0o777) !== 0o600) throw new Error("PRIVATE_SESSION_KEY_REQUIRED");
    const bytes = readFileSync(file);
    if (bytes.length !== 32) throw new Error("PRIVATE_SESSION_KEY_REQUIRED");
    return bytes;
  } finally { closeSync(file); }
}

export async function startLocalControlRuntime(env: NodeJS.ProcessEnv = process.env) {
  if (env.VERAXIV_CONTROL_RUNTIME_MODE !== "LOCAL_SANDBOX") throw new Error("LOCAL_SANDBOX_MODE_REQUIRED");
  return startControlRuntime(env);
}

export async function startControlRuntime(env: NodeJS.ProcessEnv = process.env) {
  const config = localControlRuntimeConfig(env);
  const signer = new RustLocalPolicySigner(config.signerBinary,config.signerConfig);
  const pool = new Pool({
    connectionString: config.databaseUrl,
    ssl: config.databaseTls ? { rejectUnauthorized: true, ...(config.databaseCaFile ? { ca: readFileSync(config.databaseCaFile, "utf8") } : {}) } : false,
    max: 20,
    connectionTimeoutMillis: 3_000,
    idleTimeoutMillis: 30_000,
    application_name: "veraxiv-control-local-sandbox",
  });
  try {
    await pool.query("SELECT 1");
  }
  catch { await pool.end(); throw new Error("CONTROL_DATABASE_UNAVAILABLE"); }
  const lifecycle = new PolicyLifecycle(new PostgresPolicyStore(pool), new OpaCompiler(config.opaBinary, config.opaVersion), signer);
  if(env.VERAXIV_CONSOLE_ACCESS_ENABLED!==undefined&&!['true','false'].includes(env.VERAXIV_CONSOLE_ACCESS_ENABLED))throw new Error("CONSOLE_ACCESS_CONFIGURATION_INVALID");
  const accessEnabled=env.VERAXIV_CONSOLE_ACCESS_ENABLED==="true";
  if(accessEnabled&&(!env.VERAXIV_CONSOLE_ACCESS_CHECK_BIN?.startsWith('/')||!env.VERAXIV_CONSOLE_ACCESS_REQUEST_BIN?.startsWith('/')
    ||(!env.VERAXIV_CONSOLE_ACCESS_TRUST_CONFIG&&!env.VERAXIV_CONSOLE_ACCESS_TRUST_DIRECTORY)
    ||(env.VERAXIV_CONSOLE_ACCESS_TRUST_CONFIG&&env.VERAXIV_CONSOLE_ACCESS_TRUST_DIRECTORY)))throw new Error("CONSOLE_ACCESS_CONFIGURATION_INVALID");
  const epochVerifier=accessEnabled?verifyConsoleEpochs:undefined;
  if(env.VERAXIV_CONSOLE_ROOT_ENABLED!==undefined&&!['true','false'].includes(env.VERAXIV_CONSOLE_ROOT_ENABLED))throw new Error("CONSOLE_ROOT_CONFIGURATION_INVALID");
  const rootEnabled=env.VERAXIV_CONSOLE_ROOT_ENABLED==="true";
  if(rootEnabled&&(!accessEnabled||(!env.VERAXIV_CONSOLE_ROOT_TRUST_CONFIG&&!env.VERAXIV_CONSOLE_ROOT_TRUST_DIRECTORY)
    ||(env.VERAXIV_CONSOLE_ROOT_TRUST_CONFIG&&env.VERAXIV_CONSOLE_ROOT_TRUST_DIRECTORY)))throw new Error("CONSOLE_ROOT_CONFIGURATION_INVALID");
  const consoleAccess=accessEnabled?new ConsoleAccessAdministration(pool,rootEnabled?verifyConsoleRoot:undefined):undefined;
  if(env.VERAXIV_WORKSPACE_PROVISIONING_ENABLED!==undefined&&!['true','false'].includes(env.VERAXIV_WORKSPACE_PROVISIONING_ENABLED))throw new Error("WORKSPACE_PROVISIONING_CONFIGURATION_INVALID");
  if(env.VERAXIV_ORGANIZATION_RETIREMENT_ENABLED!==undefined&&!['true','false'].includes(env.VERAXIV_ORGANIZATION_RETIREMENT_ENABLED))throw Error('ORGANIZATION_RETIREMENT_CONFIGURATION_INVALID');
  const retirementEnabled=env.VERAXIV_ORGANIZATION_RETIREMENT_ENABLED==='true';
  if(retirementEnabled&&(!env.VERAXIV_IDENTITY_WORKLOAD_SOCKET?.startsWith('/')||!env.VERAXIV_REGISTRY_QUERY_BIN?.startsWith('/')||!env.VERAXIV_REGISTRY_PEER_UID||!/^[1-9][0-9]{0,9}$/.test(env.VERAXIV_REGISTRY_PEER_UID)||!env.VERAXIV_REGISTRY_SOCKET_GID||(env.VERAXIV_REGISTRY_SOCKET_GID!=='private'&&!/^[1-9][0-9]{0,9}$/.test(env.VERAXIV_REGISTRY_SOCKET_GID))||!env.VERAXIV_ORGANIZATION_RETIREMENT_REQUEST_BIN?.startsWith('/')||!env.VERAXIV_ORGANIZATION_RETIREMENT_CHECK_BIN?.startsWith('/')||Boolean(env.VERAXIV_ORGANIZATION_RETIREMENT_TRUST_CONFIG)===Boolean(env.VERAXIV_ORGANIZATION_RETIREMENT_TRUST_DIRECTORY)))throw Error('ORGANIZATION_RETIREMENT_CONFIGURATION_INVALID');
  const organizationRetirement=retirementEnabled?new OrganizationRetirementAdministration(pool):undefined;
  const provisioningEnabled=env.VERAXIV_WORKSPACE_PROVISIONING_ENABLED==="true";
  if(provisioningEnabled&&(!rootEnabled||[env.VERAXIV_WORKSPACE_PROVISIONING_SOCKET,env.VERAXIV_WORKSPACE_PROVISIONING_CATALOG,env.VERAXIV_WORKSPACE_CATALOG_BIN,env.VERAXIV_CONSOLE_ROOT_REQUEST_BIN,env.VERAXIV_PROVISIONING_QUERY_BIN].some(value=>!value?.startsWith('/'))
    ||!env.VERAXIV_PROVISIONING_PEER_UID||!/^[1-9][0-9]{0,9}$/.test(env.VERAXIV_PROVISIONING_PEER_UID)||!env.VERAXIV_PROVISIONING_SOCKET_GID||(env.VERAXIV_PROVISIONING_SOCKET_GID!=="private"&&!/^[1-9][0-9]{0,9}$/.test(env.VERAXIV_PROVISIONING_SOCKET_GID))))throw new Error("WORKSPACE_PROVISIONING_CONFIGURATION_INVALID");
  const provisioning=provisioningEnabled?new WorkspaceProvisioning(pool,env.VERAXIV_WORKSPACE_PROVISIONING_SOCKET!):undefined;
  if(env.VERAXIV_FLEET_INSTALLATION_ENABLED!==undefined&&!['true','false'].includes(env.VERAXIV_FLEET_INSTALLATION_ENABLED))throw new Error("FLEET_INSTALLATION_CONFIGURATION_INVALID");
  const fleetInstallationEnabled=env.VERAXIV_FLEET_INSTALLATION_ENABLED==="true";
  if(fleetInstallationEnabled&&(!env.VERAXIV_FLEET_INSTALLATION_QUERY_BIN?.startsWith('/')||!env.VERAXIV_FLEET_INSTALLATION_PEER_UID||!/^[1-9][0-9]{0,9}$/.test(env.VERAXIV_FLEET_INSTALLATION_PEER_UID)
    ||!env.VERAXIV_FLEET_INSTALLATION_SOCKET_GID||(env.VERAXIV_FLEET_INSTALLATION_SOCKET_GID!=="private"&&!/^[1-9][0-9]{0,9}$/.test(env.VERAXIV_FLEET_INSTALLATION_SOCKET_GID))||!env.VERAXIV_IDENTITY_WORKLOAD_SOCKET?.startsWith('/')))throw new Error("FLEET_INSTALLATION_CONFIGURATION_INVALID");
  if(fleetInstallationEnabled&&(!env.VERAXIV_FLEET_INSTALLATION_CHECK_BIN?.startsWith('/')||!env.VERAXIV_FLEET_POLICY_QUERY_BIN?.startsWith('/')||!env.VERAXIV_FLEET_POLICY_PEER_UID||!/^[1-9][0-9]{0,9}$/.test(env.VERAXIV_FLEET_POLICY_PEER_UID)
    ||!env.VERAXIV_FLEET_POLICY_SOCKET_GID||(env.VERAXIV_FLEET_POLICY_SOCKET_GID!=="private"&&!/^[1-9][0-9]{0,9}$/.test(env.VERAXIV_FLEET_POLICY_SOCKET_GID))||(!env.VERAXIV_FLEET_INSTALLATION_TRUST_CONFIG&&!env.VERAXIV_FLEET_INSTALLATION_TRUST_DIRECTORY)
    ||(env.VERAXIV_FLEET_INSTALLATION_TRUST_CONFIG&&env.VERAXIV_FLEET_INSTALLATION_TRUST_DIRECTORY)))throw new Error("FLEET_INSTALLATION_CONFIGURATION_INVALID");
  const fleetRollout=fleetInstallationEnabled?new FleetRolloutInventory(pool):undefined;
  const fleetInstallations=fleetInstallationEnabled?new FleetInstallationInventory(pool):undefined;
  const fleetInstallationSubmission=fleetInstallationEnabled?new FleetInstallationSubmission(env.VERAXIV_IDENTITY_WORKLOAD_SOCKET!):undefined;
  if(env.VERAXIV_MEMBERSHIP_INVITATIONS_ENABLED!==undefined&&!['true','false'].includes(env.VERAXIV_MEMBERSHIP_INVITATIONS_ENABLED))throw new Error("MEMBERSHIP_INVITATION_CONFIGURATION_INVALID");
  const invitationsEnabled=env.VERAXIV_MEMBERSHIP_INVITATIONS_ENABLED==="true";
  if(invitationsEnabled&&(!rootEnabled||!env.VERAXIV_MEMBERSHIP_INVITATION_REQUEST_BIN?.startsWith('/')||!env.VERAXIV_MEMBERSHIP_INVITATION_CHECK_BIN?.startsWith('/')
    ||(!env.VERAXIV_MEMBERSHIP_INVITATION_TRUST_CONFIG&&!env.VERAXIV_MEMBERSHIP_INVITATION_TRUST_DIRECTORY)
    ||(env.VERAXIV_MEMBERSHIP_INVITATION_TRUST_CONFIG&&env.VERAXIV_MEMBERSHIP_INVITATION_TRUST_DIRECTORY)))throw new Error("MEMBERSHIP_INVITATION_CONFIGURATION_INVALID");
  const invitations=invitationsEnabled?new MembershipInvitationAdministration(pool,env.VERAXIV_OIDC_ISSUER??"",env.VERAXIV_CONTROL_WEB_ORIGIN):undefined;
  if(env.VERAXIV_CONSOLE_OWNERSHIP_ENABLED!==undefined&&!['true','false'].includes(env.VERAXIV_CONSOLE_OWNERSHIP_ENABLED))throw new Error("CONSOLE_OWNERSHIP_CONFIGURATION_INVALID");
  const ownershipEnabled=env.VERAXIV_CONSOLE_OWNERSHIP_ENABLED==="true";
  if(ownershipEnabled&&(!rootEnabled||!env.VERAXIV_CONSOLE_OWNERSHIP_REQUEST_BIN?.startsWith('/')||!env.VERAXIV_CONSOLE_OWNERSHIP_CHECK_BIN?.startsWith('/')
    ||(!env.VERAXIV_CONSOLE_OWNERSHIP_TRUST_CONFIG&&!env.VERAXIV_CONSOLE_OWNERSHIP_TRUST_DIRECTORY)
    ||(env.VERAXIV_CONSOLE_OWNERSHIP_TRUST_CONFIG&&env.VERAXIV_CONSOLE_OWNERSHIP_TRUST_DIRECTORY)))throw new Error("CONSOLE_OWNERSHIP_CONFIGURATION_INVALID");
  const ownership=ownershipEnabled?new ConsoleOwnershipAdministration(pool,env.VERAXIV_OIDC_ISSUER??"",env.VERAXIV_CONTROL_WEB_ORIGIN):undefined;
  if(env.VERAXIV_RUNTIME_CONFIGURATION_ENABLED!==undefined&&!['true','false'].includes(env.VERAXIV_RUNTIME_CONFIGURATION_ENABLED))throw new Error("RUNTIME_CONFIGURATION_INVALID");
  const runtimeEnabled=env.VERAXIV_RUNTIME_CONFIGURATION_ENABLED==="true";
  if(runtimeEnabled&&(!env.VERAXIV_RUNTIME_CONFIGURATION_CHECK_BIN?.startsWith('/')||!env.VERAXIV_RUNTIME_CONFIGURATION_REQUEST_BIN?.startsWith('/')
    ||(!env.VERAXIV_RUNTIME_CONFIGURATION_TRUST_CONFIG&&!env.VERAXIV_RUNTIME_CONFIGURATION_TRUST_DIRECTORY)
    ||(env.VERAXIV_RUNTIME_CONFIGURATION_TRUST_CONFIG&&env.VERAXIV_RUNTIME_CONFIGURATION_TRUST_DIRECTORY)
    ||(!env.VERAXIV_RUNTIME_PROFILE_CONFIG&&!env.VERAXIV_RUNTIME_PROFILE_DIRECTORY)
    ||(env.VERAXIV_RUNTIME_PROFILE_CONFIG&&env.VERAXIV_RUNTIME_PROFILE_DIRECTORY)))throw new Error("RUNTIME_CONFIGURATION_INVALID");
  const runtimeConfiguration=runtimeEnabled?new RuntimeConfigurationAdministration(pool):undefined;
  const channelReviewersEnabled=env.VERAXIV_CHANNEL_REVIEWERS_ENABLED==='true';
  if(channelReviewersEnabled&&(!env.VERAXIV_CHANNEL_REVIEWER_CHECK_BIN?.startsWith('/')||!env.VERAXIV_CHANNEL_REVIEWER_REQUEST_BIN?.startsWith('/')
    ||(!env.VERAXIV_CHANNEL_REVIEWER_TRUST_CONFIG&&!env.VERAXIV_CHANNEL_REVIEWER_TRUST_DIRECTORY)
    ||(env.VERAXIV_CHANNEL_REVIEWER_TRUST_CONFIG&&env.VERAXIV_CHANNEL_REVIEWER_TRUST_DIRECTORY)))throw Error('CHANNEL_REVIEWER_CONFIGURATION_INVALID');
  const channelReviewers=channelReviewersEnabled?new ChannelReviewerAdministration(pool):undefined;
  const operations = new OperationalConsoleService(new PostgresOperationalStore(pool,epochVerifier,rootEnabled?verifyConsoleRoot:undefined));
  if(env.VERAXIV_ADVISORY_ENABLED!==undefined&&!['true','false'].includes(env.VERAXIV_ADVISORY_ENABLED))throw new Error("ADVISORY_CONFIGURATION_INVALID");
  const advisoryEnabled=env.VERAXIV_ADVISORY_ENABLED==="true";
  if(advisoryEnabled&&(!runtimeConfiguration||!env.VERAXIV_ADVISORY_QUERY_BIN?.startsWith('/')
    ||(!env.VERAXIV_ADVISORY_CONFIG&&!env.VERAXIV_ADVISORY_DIRECTORY)||(env.VERAXIV_ADVISORY_CONFIG&&env.VERAXIV_ADVISORY_DIRECTORY)))throw new Error("ADVISORY_CONFIGURATION_INVALID");
  const advisory=advisoryEnabled&&runtimeConfiguration?new AdvisorySummaryService(operations,runtimeConfiguration):undefined;
  if(env.VERAXIV_EVIDENCE_REVIEW_ENABLED!==undefined&&!['true','false'].includes(env.VERAXIV_EVIDENCE_REVIEW_ENABLED))throw new Error('ADVISORY_CONFIGURATION_INVALID');
  const evidenceEnabled=env.VERAXIV_EVIDENCE_REVIEW_ENABLED==='true';
  if(evidenceEnabled&&(!runtimeConfiguration||!env.VERAXIV_ADVISORY_QUERY_BIN?.startsWith('/')||(!env.VERAXIV_EVIDENCE_REVIEW_CONFIG&&!env.VERAXIV_EVIDENCE_REVIEW_DIRECTORY)||(env.VERAXIV_EVIDENCE_REVIEW_CONFIG&&env.VERAXIV_EVIDENCE_REVIEW_DIRECTORY)))throw new Error('ADVISORY_CONFIGURATION_INVALID');
  const proposals =
 actionProposalServiceFromEnvironment(pool, env);
  const evaluationVerifier = config.evaluationVerifierBinary && config.evaluationTrustDirectory
    ? new RustDecisionEvaluationVerifier(config.evaluationVerifierBinary, config.evaluationTrustDirectory) : undefined;
  const models = new DecisionInventoryService(new PostgresDecisionInventoryStore(pool), evaluationVerifier);
  const privacy = new PrivacySettingsService(new PostgresPrivacySettingsStore(pool,epochVerifier), undefined, env.VERAXIV_DEFAULT_PROCESSING_MODE ?? "FULL_CLOUD");
  const evidenceReview=evidenceEnabled&&runtimeConfiguration?new AdvisoryEvidenceService(operations,runtimeConfiguration,privacy):undefined;
  const approvalIntegrationConfig = approvalIntegrationConfigFromEnvironment(env);
  let approvalWebhooks:ApprovalChannelWebhookService|undefined;
  try{approvalWebhooks = approvalIntegrationConfig ? new ApprovalChannelWebhookService(approvalIntegrationConfig, pool) : undefined;}
  finally{if(approvalIntegrationConfig)clearApprovalChannelKeys(approvalIntegrationConfig);}
  const telemetry = controlTelemetryFromEnvironment(env);
  const fleetOffers = new PostgresFleetOfferStore(pool);
  const fleetPolicy = fleetPolicyDistributionFromEnvironment(lifecycle, env, (tenantId) => privacy.getForTenant(tenantId), (value) => fleetOffers.record(value),fleetInstallationEnabled);
  const membership = new PostgresConsoleMembershipResolver(pool,epochVerifier,rootEnabled?verifyConsoleRoot:undefined);
  const samlConfigs = samlConsoleConfigsFromEnvironment(env);
  const oidcConfig = oidcBrowserConfigFromEnvironment(env);
  let sessionPool: Pool | undefined;
  let sessionStore: PostgresBrowserSessionStore | undefined;
  if (config.sessionDatabaseUrl && config.sessionEncryptionKeyFile) {
    sessionPool = new Pool({ connectionString: config.sessionDatabaseUrl,
      ssl: config.databaseTls ? { rejectUnauthorized: true, ...(config.databaseCaFile ? { ca: readFileSync(config.databaseCaFile,"utf8") } : {}) } : false,
      max: 5, connectionTimeoutMillis: 3000, idleTimeoutMillis: 30000, application_name: "veraxiv-browser-sessions" });
    try {
      const key = sessionEncryptionKey(config.sessionEncryptionKeyFile);
      try { sessionStore = new PostgresBrowserSessionStore(sessionPool,JSON.stringify([oidcConfig.issuer,oidcConfig.audience,oidcConfig.clientId,oidcConfig.redirectUri]),key); }
      finally { key.fill(0); }
      await sessionStore.ready();
    } catch { await sessionPool.end(); await pool.end(); throw new Error("SESSION_STORE_UNAVAILABLE"); }
  }
  const approvalSubmitter = env.VERAXIV_APPROVAL_BROWSER_ENABLED === "true" && proposals
    ? async (token: string, intent: import("./browser-session-store.js").BrowserApprovalIntent) => {
      const result = await proposals.approveAuthenticatedToken(token,intent.actionId,intent.disposition,intent.idempotencyKey,{actionDigest:intent.actionDigest,decisionDigest:intent.decisionDigest});
      requireRecordedApproval(result.status);
    } : undefined;
  if(accessEnabled&&(!sessionStore||env.VERAXIV_REGISTRY_BROWSER_ENABLED!=="true"))throw new Error("CONSOLE_ACCESS_DURABLE_STEP_UP_REQUIRED");
  if(runtimeEnabled&&(!sessionStore||env.VERAXIV_REGISTRY_BROWSER_ENABLED!=="true"))throw new Error("RUNTIME_CONFIGURATION_DURABLE_STEP_UP_REQUIRED");
  if(channelReviewersEnabled&&(!sessionStore||env.VERAXIV_REGISTRY_BROWSER_ENABLED!=='true'))throw Error('CHANNEL_REVIEWER_DURABLE_STEP_UP_REQUIRED');
  if(retirementEnabled&&(!sessionStore||env.VERAXIV_REGISTRY_BROWSER_ENABLED!=='true'))throw Error('ORGANIZATION_RETIREMENT_DURABLE_STEP_UP_REQUIRED');
  const registrySubmitter=env.VERAXIV_REGISTRY_BROWSER_ENABLED==="true" && sessionStore ? async(token:string,intent:BrowserRegistryIntent,actor:TrustedControlContext)=>{
    if(intent.operation==='change-channel-reviewer'&&!channelReviewers)throw Error('CHANNEL_REVIEWER_UNAVAILABLE');
    return submitRegistryChange(token,intent);
  } : undefined;
  if(provisioningEnabled&&!sessionStore)throw new Error("WORKSPACE_PROVISIONING_DURABLE_SESSION_REQUIRED");
  const sqlReviewEnabled=env.VERAXIV_SQL_REVIEW_BROWSER_ENABLED==="true";
  if(sqlReviewEnabled && (!sessionStore || !proposals))throw Error("SQL_REVIEW_DURABLE_NATIVE_PROFILE_REQUIRED");
  const sqlReviewRetriever=sqlReviewEnabled && proposals ? async(token:string,intent:import("./browser-session-store.js").BrowserSqlReviewIntent)=>
    proposals.reviewOriginalSqlAuthenticatedToken(token,intent.actionId,{tenantId:intent.tenantId,actionDigest:intent.actionDigest,decisionDigest:intent.decisionDigest}) : undefined;
  const oidcAuth = new OidcBrowserAuthenticator({ ...oidcConfig, samlEnabled: samlConfigs.length>0,samlProviderDigests:samlConfigs.map(samlProviderDigest),samlLogoutProviders:samlConfigs.filter(config=>config.idpLogoutUrl!==undefined).map(config=>({providerDigest:samlProviderDigest(config),issuer:config.idpIssuer,path:config.id?`/auth/saml/${config.id}/logout`:"/auth/saml/logout"})),samlProviders:samlConfigs.filter(value=>value.id!==undefined).map(value=>({id:value.id!,label:value.label!,startPath:`/auth/saml/${value.id}/start`})) }, membership, undefined, fetch, sessionStore, approvalSubmitter,registrySubmitter,accessEnabled,runtimeEnabled,invitationsEnabled,
    invitations?{context:(tenant,invitation)=>invitations.recipientContext(tenant,invitation),submit:submitInvitationAcceptance}:undefined,ownershipEnabled,ownership?{context:(tenant,transfer)=>ownership.recipientContext(tenant,transfer),submit:submitOwnershipAcceptance}:undefined,provisioning,retirementEnabled,sqlReviewRetriever,channelReviewersEnabled);
  if(samlConfigs.length&&sessionStore){try{await sessionStore.readySamlSessions();}catch{await sessionPool?.end();await pool.end();throw Error('SAML_SESSION_INDEX_UNAVAILABLE');}}
  const samlAuthenticators:SamlConsoleAuthenticator[]=[];
  for(const config of samlConfigs){
    const scope=samlProviderDigest(config);
    const protocolStore=sessionStore?.samlProtocolStore(scope);
    if(config.idpInitiatedLogout&&sessionStore){try{await sessionStore.readySamlLogoutEvidence();}catch{await sessionPool?.end();await pool.end();throw Error('SAML_LOGOUT_EVIDENCE_UNAVAILABLE');}}
    if(protocolStore){try{await protocolStore.ready(Boolean(config.idpLogoutUrl));}catch{await sessionPool?.end();await pool.end();throw Error('SAML_PROTOCOL_STATE_UNAVAILABLE');}}
    samlAuthenticators.push(new SamlConsoleAuthenticator(config,oidcAuth,undefined,protocolStore));
  }
  const auth = {
    authenticate: (request: Parameters<typeof oidcAuth.authenticate>[0]) => oidcAuth.authenticate(request),
    handlePublic: async (request: Parameters<NonNullable<typeof oidcAuth.handlePublic>>[0], response: Parameters<NonNullable<typeof oidcAuth.handlePublic>>[1]) => {
      for(const samlAuth of samlAuthenticators)if(await samlAuth.handlePublic(request,response))return true;
      return oidcAuth.handlePublic(request, response);
    },
  };
  const scimConfig = scimConnectorConfigFromEnvironment(env);
  let scimPool: Pool | undefined;
  let scim: ScimProvisioningService | undefined;
  if (scimConfig) {
    scimPool = new Pool({
      connectionString: config.scimDatabaseUrl,
      ssl: config.databaseTls ? { rejectUnauthorized: true, ...(config.databaseCaFile ? { ca: readFileSync(config.databaseCaFile, "utf8") } : {}) } : false,
      max: 5,
      connectionTimeoutMillis: 3_000,
      idleTimeoutMillis: 30_000,
      application_name: "veraxiv-scim-provisioner",
    });
    try { await scimPool.query("SELECT 1"); }
    catch { await scimPool.end(); if (sessionPool) await sessionPool.end(); await pool.end(); throw new Error("SCIM_DATABASE_UNAVAILABLE"); }
    const scimDirectory=new PostgresScimDirectory(scimPool);if(scimConfig.groupsEnabled){try{await scimDirectory.groups.ready();}catch{await scimPool.end();await sessionPool?.end();await pool.end();throw Error("SCIM_GROUPS_UNAVAILABLE");}}
    scim = new ScimProvisioningService(scimConfig,scimDirectory);
  }
  const server = createControlServer(lifecycle, auth, operations, models, scim, proposals, fleetPolicy, privacy, approvalWebhooks, telemetry, consoleAccess, runtimeConfiguration, advisory, evidenceReview, invitations, ownership, fleetInstallations, fleetInstallationSubmission, organizationRetirement, fleetRollout, channelReviewers);
  server.listen(config.port, config.bindHost);
  const shutdown = () => { server.close(() => { void telemetry?.flush(); void pool.end(); if (scimPool) void scimPool.end(); if (sessionPool) void sessionPool.end(); }); };
  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);
  return Object.freeze({ server, pool });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  void startControlRuntime().catch((error: unknown) => {
    const code = error instanceof Error ? error.message : "CONTROL_START_FAILED";
    process.stderr.write(`${code.replace(/[^A-Z0-9_]/g, "").slice(0, 64) || "CONTROL_START_FAILED"}\n`);
    process.exitCode = 1;
  });
}
