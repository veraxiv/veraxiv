import type { DeliveryCapture } from "./delivery-store-transaction.js";
import {BrowserClientAttachments} from './browser-client-attachments.js';
import {durableTelemetryConfig,createDurableTelemetryRuntime} from './telemetry-runtime.js';
import {BrowserClientRoutes} from './browser-client-routes.js';
import {GenericRuntimeService} from './generic-runtime-native.js';
import {TaskCapabilityRoutes} from './task-capability-routes.js';
import {IsolatedTaskRoutes} from './isolated-task-routes.js';
import {TaskRunnerClient} from './task-runner-client.js';
import {CommunityCliService} from "./community-cli.js";
import {AgentConfigurationService} from "./agent-configuration.js";
import {GenericAgentConfigurationService} from "./generic-agent-configuration.js";
import {GenericPolicyAuthoring} from "./generic-policy-authoring.js";
import {inspectGenericOperation} from "./generic-connections-native.js";
import {humanGrantConfigured} from "./community-grant-native.js";
import {samlProviderDigest} from './saml-session-binding.js';
import {BillingFinancialQualificationInventory} from './billing-financial-qualification-inventory.js';
import {BillingCheckoutResolutionAdministration} from './billing-checkout-resolution-administration.js';
import {BillingCheckoutInspection} from './billing-checkout-inspection.js';
import {BillingCollectorClient} from './billing-collector-client.js';
import {PostgresBillingObservationCandidates} from './billing-observation-candidates.js';
import {BillingCheckoutAdministration} from './billing-checkout-administration.js';
import {BillingCheckoutDispatcher} from './billing-checkout-dispatch.js';
import {BillingCheckoutSecretCodec} from './billing-checkout-secret.js';
import {PostgresBillingCheckoutOutcomes} from './billing-checkout-outcomes.js';
import {BillingCheckoutBindingAdministration} from "./billing-checkout-binding-administration.js";
import {FleetRolloutInventory} from './fleet-rollout-inventory.js';
import {OrganizationRetirementAdministration} from './organization-retirement-administration.js';
import { closeSync, constants, fstatSync, openSync, readFileSync } from "node:fs";
import { isIP } from "node:net";
import { isAbsolute } from "node:path";
import { isEntrypoint } from "./entrypoint.js";
import { Pool } from "pg";
import { PostgresConsoleMembershipResolver } from "./oidc-authenticator.js";
import {verifyConsoleEpochs,verifyConsoleRoot} from "./console-access-verification.js";
import {BillingAccountAdministration} from "./billing-account-administration.js";
import type {BrowserRegistryIntent} from './browser-session-store.js';
import type {TrustedControlContext} from './policy-lifecycle.js';
import {BillingPortalDispatcher} from './billing-portal-dispatch.js';
import {BillingPortalSecretCodec} from './billing-portal-secret.js';
import {PostgresBillingPortalOutcomes} from './billing-portal-outcomes.js';
import {loadBillingRuntime,loadBillingPortalSecretKey,loadBillingCheckoutSecretKey} from "./billing-configuration.js";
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
import { postgresScimCapture, type ScimWitness } from "./postgres-scim-capture.js";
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
import { RustManagedPolicySigner } from "./managed-policy-signer.js";
import {submitRegistryChange,submitInvitationAcceptance,submitOwnershipAcceptance} from "./registry-administration.js";
import {ConsoleOwnershipAdministration} from "./console-ownership-administration.js";
import {WorkspaceProvisioning} from "./workspace-provisioning.js";
import {FleetInstallationInventory} from "./fleet-installation-inventory.js";
import {FleetInstallationSubmission} from "./fleet-installation-submission.js";
import {MembershipInvitationAdministration} from "./membership-invitation-administration.js";
import {PostgresOperationImportDraftStore} from "./operation-import-drafts.js";
import {submitOperationPackActivation} from "./operation-import-activation.js";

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
  scimContinuityInstallation?: string;
  sessionDatabaseUrl?: string;
  sessionEncryptionKeyFile?: string;
}>;

/** Local composition; hosted signing custody remains an explicit deployment dependency. */
export function localControlRuntimeConfig(env: NodeJS.ProcessEnv = process.env): LocalControlRuntimeConfig {
  return controlRuntimeConfig(env,false);
}

export function hostedControlRuntimeConfig(env: NodeJS.ProcessEnv = process.env): LocalControlRuntimeConfig {
  return controlRuntimeConfig(env,true);
}

function controlRuntimeConfig(env: NodeJS.ProcessEnv, hosted: boolean): LocalControlRuntimeConfig {
  if (hosted) {
    if (env.VERAXIV_CONTROL_RUNTIME_MODE !== "HOSTED_MANAGED" || env.NODE_ENV !== "production"
      || !process.geteuid || process.geteuid() === 0) throw new Error("HOSTED_MANAGED_MODE_REQUIRED");
    if (env.VERAXIV_LOCAL_BOOTSTRAP || env.VERAXIV_CONTROL_SIGNER_CONFIG) throw new Error("LOCAL_AUTHORITY_FORBIDDEN");
    for (const name of ["VERAXIV_CONTROL_PUBLIC_ORIGIN","VERAXIV_CONTROL_WEB_ORIGIN","VERAXIV_OIDC_ISSUER",
      "VERAXIV_OIDC_JWKS_URI","VERAXIV_OIDC_AUTHORIZATION_ENDPOINT","VERAXIV_OIDC_TOKEN_ENDPOINT","VERAXIV_OIDC_REDIRECT_URI"]) {
      const raw=env[name];
      if (!raw) throw new Error("HOSTED_HTTPS_CONFIGURATION_REQUIRED");
      const url=new URL(raw);
      const host=url.hostname.toLowerCase().replace(/^\[|\]$/g,"");
      if (url.protocol!=="https:" || url.username || url.password || url.hash || url.search
        || ["localhost","127.0.0.1","::1"].includes(host) || host.endsWith(".localhost") || host.endsWith(".invalid")) throw new Error("HOSTED_HTTPS_CONFIGURATION_REQUIRED");
    }
    for (const name of ["VERAXIV_IDENTITY_WORKLOAD_SOCKET","VERAXIV_EVALUATION_GATEWAY_SOCKET","VERAXIV_CONTRACT_VALIDATOR_BIN",
      "VERAXIV_RECEIPT_VERIFY_BIN","VERAXIV_RECEIPT_TRUST_DIRECTORY","VERAXIV_CRYPTO_VERIFY_BIN","VERAXIV_APPROVAL_TRUST_DIRECTORY",
      "VERAXIV_SESSION_ENCRYPTION_KEY_FILE","VERAXIV_CONTROL_SIGNER_DIRECTORY"]) {
      if (!env[name] || !isAbsolute(env[name]!)) throw new Error("HOSTED_DEPENDENCY_CONFIGURATION_REQUIRED");
    }
    if (env.VERAXIV_RECEIPT_TRUST_CONFIG || env.VERAXIV_APPROVAL_TRUST_CONFIG) throw new Error("HOSTED_TENANT_TRUST_DIRECTORY_REQUIRED");
    if (!env.VERAXIV_SESSION_DATABASE_URL || env.VERAXIV_CONTROL_DATABASE_TLS === "disable") throw new Error("HOSTED_DURABLE_TLS_STORAGE_REQUIRED");
    if (env.VERAXIV_CONTROL_SIGNER_BINARY?.split("/").at(-1) !== "veraxiv-kms-policy-signer") throw new Error("MANAGED_SIGNER_REQUIRED");
  } else if (env.VERAXIV_CONTROL_RUNTIME_MODE !== "LOCAL_SANDBOX" || env.NODE_ENV === "production") throw new Error("LOCAL_SANDBOX_MODE_REQUIRED");
  const databaseUrl = env.VERAXIV_CONTROL_DATABASE_URL;
  const bindHost = env.VERAXIV_CONTROL_BIND_HOST ?? "127.0.0.1";
  const port = Number(env.VERAXIV_CONTROL_PORT ?? 8080);
  const opaBinary = env.VERAXIV_CONTROL_OPA_BINARY;
  const opaVersion = env.VERAXIV_CONTROL_OPA_VERSION;
  const signerBinary = env.VERAXIV_CONTROL_SIGNER_BINARY;
  const signerConfig = hosted ? env.VERAXIV_CONTROL_SIGNER_DIRECTORY : env.VERAXIV_CONTROL_SIGNER_CONFIG;
  const evaluationVerifierBinary = env.VERAXIV_CONTROL_EVALUATION_VERIFIER_BINARY;
  const evaluationTrustDirectory = env.VERAXIV_CONTROL_EVALUATION_TRUST_DIRECTORY;
  if (!databaseUrl || !opaBinary || !opaVersion || !signerBinary || !signerConfig) throw new Error("CONTROL_RUNTIME_CONFIGURATION_REQUIRED");
  if (![opaBinary,signerBinary,signerConfig].every(isAbsolute)) throw new Error("CONTROL_RUNTIME_CONFIGURATION_REQUIRED");
  if (Boolean(evaluationVerifierBinary) !== Boolean(evaluationTrustDirectory)
    || evaluationVerifierBinary && !isAbsolute(evaluationVerifierBinary)
    || evaluationTrustDirectory && !isAbsolute(evaluationTrustDirectory)) throw new Error("EVALUATION_VERIFIER_CONFIGURATION_INVALID");
  let database: URL;
  try { database = new URL(databaseUrl); } catch { throw new Error("CONTROL_DATABASE_URL_INVALID"); }
  if (!(["postgres:", "postgresql:"].includes(database.protocol)) || database.hostname.length === 0) throw new Error("CONTROL_DATABASE_URL_INVALID");
  const databaseTls = env.VERAXIV_CONTROL_DATABASE_TLS !== "disable";
  const databaseHost = database.hostname.replace(/^\[|\]$/g, "");
  const loopbackDatabase = ["localhost", "127.0.0.1", "::1"].includes(databaseHost);
  const privateContainerNetwork = !hosted && env.VERAXIV_CONTROL_CONTAINER_NETWORK_MODE === "isolated-bridge"
    && env.VERAXIV_CONTROL_HOST_PUBLISHED_LOOPBACK === "true";
  if (!databaseTls && !loopbackDatabase && !privateContainerNetwork) throw new Error("DATABASE_TLS_REQUIRED");
  const containerBridgeBind = bindHost === "0.0.0.0" && (hosted || privateContainerNetwork);
  if (!isIP(bindHost) || !["127.0.0.1", "::1"].includes(bindHost) && !containerBridgeBind) throw new Error("LOCAL_BIND_ADDRESS_REQUIRED");
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535) throw new Error("CONTROL_PORT_INVALID");
  if (!/^\d+\.\d+\.\d+$/.test(opaVersion)) throw new Error("OPA_CONFIGURATION_INVALID");
  const scimConfig = scimConnectorConfigFromEnvironment(env);
  const scimDatabaseUrl = env.VERAXIV_SCIM_DATABASE_URL;
  const scimContinuityInstallation = env.VERAXIV_SCIM_CONTINUITY_INSTALLATION;
  if (scimContinuityInstallation !== undefined &&
      (!scimConfig || !/^[A-Za-z0-9._:-]{1,128}$/.test(scimContinuityInstallation))) {
    throw new Error("SCIM_CONTINUITY_CONFIGURATION_INVALID");
  }
  const sessionDatabaseUrl = env.VERAXIV_SESSION_DATABASE_URL;
  const sessionEncryptionKeyFile = env.VERAXIV_SESSION_ENCRYPTION_KEY_FILE;
  if (Boolean(sessionDatabaseUrl) !== Boolean(sessionEncryptionKeyFile)) throw new Error("SESSION_STORE_CONFIGURATION_REQUIRED");
  if (sessionDatabaseUrl) {
    const sessionDatabase = new URL(sessionDatabaseUrl);
    if (!["postgres:", "postgresql:"].includes(sessionDatabase.protocol) || !sessionDatabase.hostname
      || decodeURIComponent(sessionDatabase.username) !== "vrx_control_session_runtime" || sessionDatabaseUrl === databaseUrl
      || !isAbsolute(sessionEncryptionKeyFile!)) throw new Error("SESSION_STORE_CONFIGURATION_INVALID");
    if (!databaseTls && !privateContainerNetwork && !["localhost","127.0.0.1","::1"].includes(sessionDatabase.hostname.replace(/^\[|\]$/g,""))) throw new Error("DATABASE_TLS_REQUIRED");
    if (hosted && sessionDatabase.search) throw new Error("HOSTED_DATABASE_URL_INVALID");
  }
  if (hosted && (database.search || decodeURIComponent(database.username) !== "vrx_control_runtime")) throw new Error("HOSTED_DATABASE_URL_INVALID");
  if (scimConfig && !scimDatabaseUrl || !scimConfig && scimDatabaseUrl) throw new Error("SCIM_DATABASE_CONFIGURATION_REQUIRED");
  if (scimDatabaseUrl) {
    let scimDatabase: URL;
    try { scimDatabase = new URL(scimDatabaseUrl); } catch { throw new Error("SCIM_DATABASE_URL_INVALID"); }
    if (!(scimDatabase.protocol === "postgres:" || scimDatabase.protocol === "postgresql:") || scimDatabase.hostname.length === 0 || scimDatabaseUrl === databaseUrl
      || decodeURIComponent(scimDatabase.username) !== "vrx_control_scim_admin") throw new Error("SCIM_DATABASE_URL_INVALID");
    if (hosted && scimDatabase.search) throw new Error("HOSTED_DATABASE_URL_INVALID");
    const scimHost = scimDatabase.hostname.replace(/^\[|\]$/g, "");
    if (!databaseTls && !["localhost", "127.0.0.1", "::1"].includes(scimHost)) throw new Error("DATABASE_TLS_REQUIRED");
  }
  return Object.freeze({ databaseUrl, databaseTls, ...(env.VERAXIV_CONTROL_DATABASE_CA_FILE ? { databaseCaFile: env.VERAXIV_CONTROL_DATABASE_CA_FILE } : {}), bindHost, port, opaBinary, opaVersion, signerBinary, signerConfig,
    ...(evaluationVerifierBinary ? { evaluationVerifierBinary } : {}), ...(evaluationTrustDirectory ? { evaluationTrustDirectory } : {}), ...(scimDatabaseUrl ? { scimDatabaseUrl } : {}),
    ...(scimContinuityInstallation ? { scimContinuityInstallation } : {}),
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

type ControlRuntimeWitnesses = Readonly<{ scimWitness?: ScimWitness; actionProposalCapture?: DeliveryCapture }>;

export async function startLocalControlRuntime(env: NodeJS.ProcessEnv = process.env, witnesses?: ControlRuntimeWitnesses) {
  if (env.VERAXIV_CONTROL_RUNTIME_MODE !== "LOCAL_SANDBOX") throw new Error("LOCAL_SANDBOX_MODE_REQUIRED");
  return startControlRuntime(env, witnesses);
}

export async function startControlRuntime(env: NodeJS.ProcessEnv = process.env, witnesses: ControlRuntimeWitnesses = {}) {
  const hosted=env.VERAXIV_CONTROL_RUNTIME_MODE === "HOSTED_MANAGED";
  const config = hosted ? hostedControlRuntimeConfig(env) : localControlRuntimeConfig(env);
  if (Boolean(config.scimContinuityInstallation) !== Boolean(witnesses.scimWitness)) {
    throw new Error("SCIM_CONTINUITY_WITNESS_CONFIGURATION_REQUIRED");
  }
  const scimCapture = config.scimContinuityInstallation && witnesses.scimWitness
    ? postgresScimCapture(config.scimContinuityInstallation, witnesses.scimWitness)
    : undefined;
  const durableConfig=durableTelemetryConfig(env,!hosted);
  const signer = hosted ? new RustManagedPolicySigner(config.signerBinary,config.signerConfig,env)
    : new RustLocalPolicySigner(config.signerBinary,config.signerConfig);
  const pool = new Pool({
    connectionString: config.databaseUrl,
    ssl: config.databaseTls ? { rejectUnauthorized: true, ...(config.databaseCaFile ? { ca: readFileSync(config.databaseCaFile, "utf8") } : {}) } : false,
    max: 20,
    connectionTimeoutMillis: 3_000,
    idleTimeoutMillis: 30_000,
    application_name: hosted ? "veraxiv-control-hosted" : "veraxiv-control-local-sandbox",
  });
  try {
    await pool.query("SELECT 1");
    if (hosted) {
      const role=await pool.query("SELECT current_user AS name,rolsuper,rolbypassrls FROM pg_roles WHERE rolname=current_user");
      if (role.rows.length!==1 || role.rows[0].name!=="vrx_control_runtime" || role.rows[0].rolsuper || role.rows[0].rolbypassrls) throw new Error("CONTROL_DATABASE_ROLE_INVALID");
    }
  }
  catch { await pool.end(); throw new Error("CONTROL_DATABASE_UNAVAILABLE"); }
  if(env.VERAXIV_GENERIC_AGENT_CONFIGURATION_ENABLED!==undefined&&!['true','false'].includes(env.VERAXIV_GENERIC_AGENT_CONFIGURATION_ENABLED))throw new Error('GENERIC_CONFIGURATION_INVALID');
  const genericEnabled=env.VERAXIV_GENERIC_AGENT_CONFIGURATION_ENABLED==='true';
  if(env.VERAXIV_CONNECTIONS_CURRENT_ADMINISTRATION!==undefined&&!['true','false'].includes(env.VERAXIV_CONNECTIONS_CURRENT_ADMINISTRATION))throw new Error('CONNECTIONS_ADMINISTRATION_CONFIGURATION_INVALID');
  if((env.VERAXIV_MCP_ADMIN_BIN!==undefined||env.VERAXIV_MCP_ADMIN_PROFILE_DIRECTORY!==undefined)
    &&(!env.VERAXIV_MCP_ADMIN_BIN||!isAbsolute(env.VERAXIV_MCP_ADMIN_BIN)
      ||!env.VERAXIV_MCP_ADMIN_PROFILE_DIRECTORY||!isAbsolute(env.VERAXIV_MCP_ADMIN_PROFILE_DIRECTORY)))
    throw new Error('MCP_ADMIN_CONFIGURATION_INVALID');
  if(genericEnabled&&(!env.VERAXIV_GENERIC_POLICY_COMPILER||!isAbsolute(env.VERAXIV_GENERIC_POLICY_COMPILER)||!env.VERAXIV_CONNECTIONS_BIN||!isAbsolute(env.VERAXIV_CONNECTIONS_BIN)||!env.VERAXIV_CONNECTIONS_PROFILE_DIRECTORY||!isAbsolute(env.VERAXIV_CONNECTIONS_PROFILE_DIRECTORY)))throw new Error('GENERIC_CONFIGURATION_INVALID');
  const genericAuthoring=genericEnabled?new GenericPolicyAuthoring(env.VERAXIV_GENERIC_POLICY_COMPILER!):undefined;
  const lifecycle = new PolicyLifecycle(new PostgresPolicyStore(pool), new OpaCompiler(config.opaBinary, config.opaVersion), signer,genericAuthoring);
  const genericAgentConfiguration=genericAuthoring?new GenericAgentConfigurationService(pool,lifecycle,genericAuthoring,inspectGenericOperation):undefined;
  if(env.VERAXIV_GENERIC_RUNTIME_ENABLED!==undefined&&!['true','false'].includes(env.VERAXIV_GENERIC_RUNTIME_ENABLED))throw new Error('GENERIC_RUNTIME_CONFIGURATION_INVALID');
  if(env.VERAXIV_ISOLATED_TASK_RUNNER_ENABLED!==undefined&&!['true','false'].includes(env.VERAXIV_ISOLATED_TASK_RUNNER_ENABLED))throw new Error('TASK_RUNNER_CONFIGURATION_INVALID');
  const isolatedRunnerEnabled=env.VERAXIV_ISOLATED_TASK_RUNNER_ENABLED==='true';
  if(isolatedRunnerEnabled&&env.VERAXIV_GENERIC_RUNTIME_ENABLED!=='true')throw new Error('TASK_RUNNER_CONFIGURATION_INVALID');
  const runnerNumber=(name:string,fallback:number,min:number,max:number)=>{
    const raw=env[name];const value=raw===undefined?fallback:Number(raw);
    if(!Number.isSafeInteger(value)||value<min||value>max)throw Error('TASK_RUNNER_CONFIGURATION_INVALID');return value;
  };
  const taskRunner=isolatedRunnerEnabled?new TaskRunnerClient(env.VERAXIV_TASK_RUNNER_SOCKET??'',runnerNumber('VERAXIV_TASK_RUNNER_UID',20001,1,0x7fffffff),
    runnerNumber('VERAXIV_TASK_RUNNER_SOCKET_GID',1000,1,0x7fffffff),runnerNumber('VERAXIV_TASK_RUNNER_REQUEST_BYTES',64<<20,1024,64<<20),runnerNumber('VERAXIV_TASK_RUNNER_OUTPUT_BYTES',16<<20,1024,16<<20)):undefined;
  if(isolatedRunnerEnabled&&(!env.VERAXIV_TASK_CHANNELS_DIRECTORY||!env.VERAXIV_TASK_RUNNER_INSTALLATION_ID||!/^\d+$/.test(env.VERAXIV_TASK_RUNNER_RUN_MAX_SECONDS??'300')))throw new Error('TASK_RUNNER_CONFIGURATION_INVALID');
  const genericRuntime=env.VERAXIV_GENERIC_RUNTIME_ENABLED==='true'
    ?new GenericRuntimeService(env.VERAXIV_GENERIC_RUNTIME_BIN??'',env.VERAXIV_GENERIC_RUNTIME_PROFILE??'',undefined,taskRunner,isolatedRunnerEnabled?env.VERAXIV_TASK_CHANNELS_DIRECTORY:undefined):undefined;
  const taskCapabilityRoutes=genericRuntime?new TaskCapabilityRoutes(genericRuntime):undefined;
  const isolatedTaskRoutes=isolatedRunnerEnabled&&genericRuntime?new IsolatedTaskRoutes(genericRuntime,env.VERAXIV_TASK_RUNNER_INSTALLATION_ID!,
    runnerNumber('VERAXIV_TASK_RUNNER_RUN_MAX_SECONDS',300,1,300),runnerNumber('VERAXIV_TASK_RUNNER_WORKSPACE_BYTES',32<<20,1<<20,256<<20)):undefined;
  const operationImportDrafts = new PostgresOperationImportDraftStore(pool);
  const humanGrants=humanGrantConfigured(env);
  if(hosted&&humanGrants)throw new Error('HUMAN_GRANT_CONFIGURATION_INVALID');
  const agentConfiguration=!hosted&&env.VERAXIV_AGENT_CONFIGURATION_PROFILE
    ? new AgentConfigurationService(pool,lifecycle,readFileSync("/app/templates/base.rego","utf8"),env.VERAXIV_AGENT_CONFIGURATION_PROFILE,humanGrants):undefined;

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
  if(env.VERAXIV_BILLING_ACCOUNT_ENABLED!==undefined&&!['true','false'].includes(env.VERAXIV_BILLING_ACCOUNT_ENABLED))throw Error('BILLING_ACCOUNT_CONFIGURATION_INVALID');
  const billingAccountsEnabled=env.VERAXIV_BILLING_ACCOUNT_ENABLED==='true';
  if(billingAccountsEnabled&&(!accessEnabled||[env.VERAXIV_BILLING_ACCOUNT_PROFILE_DIRECTORY,env.VERAXIV_BILLING_ACCOUNT_REQUEST_BIN,env.VERAXIV_BILLING_ACCOUNT_CHECK_BIN,env.VERAXIV_IDENTITY_WORKLOAD_SOCKET,env.VERAXIV_REGISTRY_QUERY_BIN].some(value=>!value?.startsWith('/'))||Boolean(env.VERAXIV_BILLING_ACCOUNT_TRUST_CONFIG)===Boolean(env.VERAXIV_BILLING_ACCOUNT_TRUST_DIRECTORY)||!env.VERAXIV_REGISTRY_PEER_UID||!/^[1-9][0-9]{0,9}$/.test(env.VERAXIV_REGISTRY_PEER_UID)||!env.VERAXIV_REGISTRY_SOCKET_GID||(env.VERAXIV_REGISTRY_SOCKET_GID!=='private'&&!/^[1-9][0-9]{0,9}$/.test(env.VERAXIV_REGISTRY_SOCKET_GID))))throw Error('BILLING_ACCOUNT_CONFIGURATION_INVALID');
  if(env.VERAXIV_BILLING_STATUS_RUNTIME_CONFIG!==undefined&&(!billingAccountsEnabled||!env.VERAXIV_BILLING_STATUS_RUNTIME_CONFIG.startsWith('/')))throw Error('BILLING_ACCOUNT_CONFIGURATION_INVALID');
  const billingStatusRuntime=env.VERAXIV_BILLING_STATUS_RUNTIME_CONFIG?loadBillingRuntime(env.VERAXIV_BILLING_STATUS_RUNTIME_CONFIG):undefined;
  if(env.VERAXIV_BILLING_PORTAL_AUTHORIZATION_ENABLED!==undefined&&!['true','false'].includes(env.VERAXIV_BILLING_PORTAL_AUTHORIZATION_ENABLED))throw Error('BILLING_PORTAL_CONFIGURATION_INVALID');
  const billingPortalAuthorizationEnabled=env.VERAXIV_BILLING_PORTAL_AUTHORIZATION_ENABLED==='true';
  if(billingPortalAuthorizationEnabled&&(!billingAccountsEnabled||!billingStatusRuntime?.reader.portalPolicyDigest()||[env.VERAXIV_BILLING_PORTAL_REQUEST_BIN,env.VERAXIV_BILLING_PORTAL_CHECK_BIN].some(value=>!value?.startsWith('/'))||Boolean(env.VERAXIV_BILLING_PORTAL_TRUST_CONFIG)===Boolean(env.VERAXIV_BILLING_PORTAL_TRUST_DIRECTORY)))throw Error('BILLING_PORTAL_CONFIGURATION_INVALID');
  if(env.VERAXIV_BILLING_PORTAL_DISPATCH_ENABLED!==undefined&&!['true','false'].includes(env.VERAXIV_BILLING_PORTAL_DISPATCH_ENABLED))throw Error('BILLING_PORTAL_CONFIGURATION_INVALID');
  const billingPortalDispatchEnabled=env.VERAXIV_BILLING_PORTAL_DISPATCH_ENABLED==='true';
  if(billingPortalDispatchEnabled&&(!billingPortalAuthorizationEnabled||!env.VERAXIV_BILLING_PORTAL_DATABASE_URL||!/^postgres(?:ql)?:\/\//.test(env.VERAXIV_BILLING_PORTAL_DATABASE_URL)||!env.VERAXIV_BILLING_PORTAL_SECRET_KEY_FILE?.startsWith('/')))throw Error('BILLING_PORTAL_CONFIGURATION_INVALID');
  if(env.VERAXIV_BILLING_FINANCIAL_QUALIFICATION_ENABLED!==undefined&&!['true','false'].includes(env.VERAXIV_BILLING_FINANCIAL_QUALIFICATION_ENABLED))throw Error('BILLING_FINANCIAL_QUALIFICATION_CONFIGURATION_INVALID');
  const qualifiedBillingEnabled=env.VERAXIV_BILLING_FINANCIAL_QUALIFICATION_ENABLED==='true';
  if(qualifiedBillingEnabled&&(!billingAccountsEnabled||!billingStatusRuntime||!env.VERAXIV_BILLING_FINANCIAL_QUALIFICATION_CHECK_BIN?.startsWith('/')||!env.VERAXIV_BILLING_FINANCIAL_QUALIFICATION_CONFIG_DIRECTORY?.startsWith('/')))throw Error('BILLING_FINANCIAL_QUALIFICATION_CONFIGURATION_INVALID');
  const billingQualificationInventory=qualifiedBillingEnabled?new BillingFinancialQualificationInventory(pool,env.VERAXIV_BILLING_FINANCIAL_QUALIFICATION_CHECK_BIN!,env.VERAXIV_BILLING_FINANCIAL_QUALIFICATION_CONFIG_DIRECTORY!):undefined;
  if(billingQualificationInventory)await billingQualificationInventory.ready();
  const billingAccounts=billingAccountsEnabled?new BillingAccountAdministration(pool,env.VERAXIV_BILLING_ACCOUNT_PROFILE_DIRECTORY!,billingStatusRuntime,billingPortalAuthorizationEnabled,billingPortalDispatchEnabled,billingQualificationInventory):undefined;
  if(env.VERAXIV_BILLING_CHECKOUT_BINDING_ENABLED!==undefined&&!['true','false'].includes(env.VERAXIV_BILLING_CHECKOUT_BINDING_ENABLED))throw Error('BILLING_CHECKOUT_BINDING_CONFIGURATION_INVALID');
  const billingCheckoutBindingEnabled=env.VERAXIV_BILLING_CHECKOUT_BINDING_ENABLED==='true';
  if(billingCheckoutBindingEnabled&&(!billingAccountsEnabled||[env.VERAXIV_BILLING_CHECKOUT_BINDING_REQUEST_BIN,env.VERAXIV_BILLING_CHECKOUT_BINDING_CHECK_BIN,env.VERAXIV_BILLING_OBSERVATION_CHECK_BIN].some(value=>!value?.startsWith('/'))||Boolean(env.VERAXIV_BILLING_CHECKOUT_BINDING_TRUST_CONFIG)===Boolean(env.VERAXIV_BILLING_CHECKOUT_BINDING_TRUST_DIRECTORY)||Boolean(env.VERAXIV_BILLING_OBSERVATION_TRUST_CONFIG)===Boolean(env.VERAXIV_BILLING_OBSERVATION_TRUST_DIRECTORY)||Boolean(env.VERAXIV_BILLING_CHECKOUT_READ_TRUST_CONFIG)===Boolean(env.VERAXIV_BILLING_CHECKOUT_READ_TRUST_DIRECTORY)))throw Error('BILLING_CHECKOUT_BINDING_CONFIGURATION_INVALID');
  const billingCheckoutBinding=billingCheckoutBindingEnabled?new BillingCheckoutBindingAdministration(pool):undefined;
  if(billingCheckoutBinding)await billingCheckoutBinding.ready();
  let billingPortalPool:Pool|undefined,billingPortalDispatcher:BillingPortalDispatcher|undefined;
  if(billingPortalDispatchEnabled){
    const database=new URL(env.VERAXIV_BILLING_PORTAL_DATABASE_URL!),host=database.hostname.replace(/^\[|\]$/g,''),controlDatabase=new URL(config.databaseUrl);
    if(!['postgres:','postgresql:'].includes(database.protocol)||!database.hostname||decodeURIComponent(database.username)!=='vrx_billing_portal_runtime'||database.search||database.hash||env.VERAXIV_BILLING_PORTAL_SECRET_KEY_FILE===config.sessionEncryptionKeyFile)throw Error('BILLING_PORTAL_CONFIGURATION_INVALID');
    const privateBridge=!hosted&&env.VERAXIV_CONTROL_CONTAINER_NETWORK_MODE==='isolated-bridge'&&database.hostname===controlDatabase.hostname&&database.port===controlDatabase.port;
    if(!config.databaseTls&&!['localhost','127.0.0.1','::1'].includes(host)&&!privateBridge)throw Error('DATABASE_TLS_REQUIRED');
    billingPortalPool=new Pool({connectionString:env.VERAXIV_BILLING_PORTAL_DATABASE_URL,ssl:config.databaseTls?{rejectUnauthorized:true,...(config.databaseCaFile?{ca:readFileSync(config.databaseCaFile,'utf8')}:{})}:false,max:4,connectionTimeoutMillis:3000,application_name:'veraxiv-billing-portal'});
    const outcomes=new PostgresBillingPortalOutcomes(billingPortalPool),key=loadBillingPortalSecretKey(env.VERAXIV_BILLING_PORTAL_SECRET_KEY_FILE!);
    try{
      if(config.sessionEncryptionKeyFile){const sessionKey=sessionEncryptionKey(config.sessionEncryptionKeyFile);try{if(key.equals(sessionKey))throw Error('BILLING_PORTAL_CONFIGURATION_INVALID');}finally{sessionKey.fill(0);}}
      await outcomes.ready();billingPortalDispatcher=new BillingPortalDispatcher(pool,billingAccounts!,billingStatusRuntime!,outcomes,new BillingPortalSecretCodec(key));
    }catch{await billingPortalPool.end();throw Error('BILLING_PORTAL_DATABASE_UNAVAILABLE');}finally{key.fill(0);}
  }

  if(env.VERAXIV_BILLING_CHECKOUT_ENABLED!==undefined&&!['true','false'].includes(env.VERAXIV_BILLING_CHECKOUT_ENABLED))throw Error('BILLING_CHECKOUT_CONFIGURATION_INVALID');
  const billingCheckoutEnabled=env.VERAXIV_BILLING_CHECKOUT_ENABLED==='true';
  let billingCheckoutPool:Pool|undefined,billingCheckoutDispatcher:BillingCheckoutDispatcher|undefined,billingCheckouts:BillingCheckoutAdministration|undefined;
  if(billingCheckoutEnabled){
    if(!billingAccountsEnabled||!billingStatusRuntime||[env.VERAXIV_BILLING_CHECKOUT_PROFILE_DIRECTORY,env.VERAXIV_BILLING_CHECKOUT_REQUEST_BIN,env.VERAXIV_BILLING_CHECKOUT_CHECK_BIN,env.VERAXIV_BILLING_CHECKOUT_SECRET_KEY_FILE].some(value=>!value?.startsWith('/'))||Boolean(env.VERAXIV_BILLING_CHECKOUT_TRUST_CONFIG)===Boolean(env.VERAXIV_BILLING_CHECKOUT_TRUST_DIRECTORY)||!env.VERAXIV_BILLING_CHECKOUT_DATABASE_URL)throw Error('BILLING_CHECKOUT_CONFIGURATION_INVALID');
    let database:URL;try{database=new URL(env.VERAXIV_BILLING_CHECKOUT_DATABASE_URL);}catch{throw Error('BILLING_CHECKOUT_CONFIGURATION_INVALID');}
    const host=database.hostname.replace(/^\[|\]$/g,''),controlDatabase=new URL(config.databaseUrl);
    if(!['postgres:','postgresql:'].includes(database.protocol)||!database.hostname||decodeURIComponent(database.username)!=='vrx_billing_checkout_runtime'||database.search||database.hash||env.VERAXIV_BILLING_CHECKOUT_SECRET_KEY_FILE===config.sessionEncryptionKeyFile||env.VERAXIV_BILLING_CHECKOUT_SECRET_KEY_FILE===env.VERAXIV_BILLING_PORTAL_SECRET_KEY_FILE)throw Error('BILLING_CHECKOUT_CONFIGURATION_INVALID');
    const privateBridge=!hosted&&env.VERAXIV_CONTROL_CONTAINER_NETWORK_MODE==='isolated-bridge'&&database.hostname===controlDatabase.hostname&&database.port===controlDatabase.port;
    if(!config.databaseTls&&!['localhost','127.0.0.1','::1'].includes(host)&&!privateBridge)throw Error('DATABASE_TLS_REQUIRED');
    billingCheckoutPool=new Pool({connectionString:env.VERAXIV_BILLING_CHECKOUT_DATABASE_URL,ssl:config.databaseTls?{rejectUnauthorized:true,...(config.databaseCaFile?{ca:readFileSync(config.databaseCaFile,'utf8')}:{})}:false,max:4,connectionTimeoutMillis:3000,application_name:'veraxiv-billing-checkout'});
    const outcomes=new PostgresBillingCheckoutOutcomes(billingCheckoutPool),key=loadBillingCheckoutSecretKey(env.VERAXIV_BILLING_CHECKOUT_SECRET_KEY_FILE!);
    try{
      for(const otherFile of [config.sessionEncryptionKeyFile,env.VERAXIV_BILLING_PORTAL_SECRET_KEY_FILE])if(otherFile){const other=loadBillingCheckoutSecretKey(otherFile);try{if(key.equals(other))throw Error('BILLING_CHECKOUT_CONFIGURATION_INVALID');}finally{other.fill(0);}}
      await outcomes.ready();billingCheckouts=new BillingCheckoutAdministration(pool,env.VERAXIV_BILLING_CHECKOUT_PROFILE_DIRECTORY!,billingStatusRuntime);billingCheckoutDispatcher=new BillingCheckoutDispatcher(pool,billingCheckouts,billingStatusRuntime,outcomes,new BillingCheckoutSecretCodec(key));
    }catch{await billingCheckoutPool.end();throw Error('BILLING_CHECKOUT_DATABASE_UNAVAILABLE');}finally{key.fill(0);}
  }

  if(env.VERAXIV_BILLING_CHECKOUT_INSPECTION_ENABLED!==undefined&&!['true','false'].includes(env.VERAXIV_BILLING_CHECKOUT_INSPECTION_ENABLED))throw Error('BILLING_CHECKOUT_INSPECTION_CONFIGURATION_INVALID');
  const billingCheckoutInspectionEnabled=env.VERAXIV_BILLING_CHECKOUT_INSPECTION_ENABLED==='true';
  let billingObserverPool:Pool|undefined,billingCheckoutInspection:BillingCheckoutInspection|undefined;
  if(billingCheckoutInspectionEnabled){
    if(!billingCheckoutEnabled||!billingCheckouts||[env.VERAXIV_BILLING_COLLECTOR_TLS_CONFIG,env.VERAXIV_BILLING_CHECKOUT_READ_REQUEST_BIN,env.VERAXIV_BILLING_CHECKOUT_READ_CHECK_BIN,env.VERAXIV_BILLING_OBSERVATION_CHECK_BIN].some(value=>!value?.startsWith('/'))||!env.VERAXIV_BILLING_OBSERVER_DATABASE_URL||Boolean(env.VERAXIV_BILLING_OBSERVATION_TRUST_CONFIG)===Boolean(env.VERAXIV_BILLING_OBSERVATION_TRUST_DIRECTORY)||Boolean(env.VERAXIV_BILLING_CHECKOUT_READ_TRUST_CONFIG)===Boolean(env.VERAXIV_BILLING_CHECKOUT_READ_TRUST_DIRECTORY))throw Error('BILLING_CHECKOUT_INSPECTION_CONFIGURATION_INVALID');
    let database:URL;try{database=new URL(env.VERAXIV_BILLING_OBSERVER_DATABASE_URL);}catch{throw Error('BILLING_CHECKOUT_INSPECTION_CONFIGURATION_INVALID');}
    const host=database.hostname.replace(/^\[|\]$/g,''),controlDatabase=new URL(config.databaseUrl);
    if(!['postgres:','postgresql:'].includes(database.protocol)||!database.hostname||decodeURIComponent(database.username)!=='vrx_billing_observer_runtime'||database.search||database.hash)throw Error('BILLING_CHECKOUT_INSPECTION_CONFIGURATION_INVALID');
    const privateBridge=!hosted&&env.VERAXIV_CONTROL_CONTAINER_NETWORK_MODE==='isolated-bridge'&&database.hostname===controlDatabase.hostname&&database.port===controlDatabase.port;
    if(!config.databaseTls&&!['localhost','127.0.0.1','::1'].includes(host)&&!privateBridge)throw Error('DATABASE_TLS_REQUIRED');
    billingObserverPool=new Pool({connectionString:env.VERAXIV_BILLING_OBSERVER_DATABASE_URL,ssl:config.databaseTls?{rejectUnauthorized:true,...(config.databaseCaFile?{ca:readFileSync(config.databaseCaFile,'utf8')}:{})}:false,max:4,connectionTimeoutMillis:3000,application_name:'veraxiv-billing-observer'});
    let collector:BillingCollectorClient|undefined;try{const candidates=new PostgresBillingObservationCandidates(billingObserverPool,pool);await candidates.ready();collector=new BillingCollectorClient(env.VERAXIV_BILLING_COLLECTOR_TLS_CONFIG!);billingCheckoutInspection=new BillingCheckoutInspection(pool,billingCheckouts,collector,candidates);}catch{collector?.dispose();await billingObserverPool.end();throw Error('BILLING_CHECKOUT_INSPECTION_UNAVAILABLE');}
  }

  if(env.VERAXIV_BILLING_CHECKOUT_RESOLUTION_ENABLED!==undefined&&!['true','false'].includes(env.VERAXIV_BILLING_CHECKOUT_RESOLUTION_ENABLED))throw Error('BILLING_CHECKOUT_RESOLUTION_CONFIGURATION_INVALID');
  const billingCheckoutResolutionEnabled=env.VERAXIV_BILLING_CHECKOUT_RESOLUTION_ENABLED==='true';
  if(billingCheckoutResolutionEnabled&&(!billingAccountsEnabled||[env.VERAXIV_BILLING_CHECKOUT_RESOLUTION_REQUEST_BIN,env.VERAXIV_BILLING_CHECKOUT_RESOLUTION_CHECK_BIN,env.VERAXIV_BILLING_OBSERVATION_CHECK_BIN].some(value=>!value?.startsWith('/'))||Boolean(env.VERAXIV_BILLING_CHECKOUT_RESOLUTION_TRUST_CONFIG)===Boolean(env.VERAXIV_BILLING_CHECKOUT_RESOLUTION_TRUST_DIRECTORY)||Boolean(env.VERAXIV_BILLING_OBSERVATION_TRUST_CONFIG)===Boolean(env.VERAXIV_BILLING_OBSERVATION_TRUST_DIRECTORY)||Boolean(env.VERAXIV_BILLING_CHECKOUT_READ_TRUST_CONFIG)===Boolean(env.VERAXIV_BILLING_CHECKOUT_READ_TRUST_DIRECTORY)))throw Error('BILLING_CHECKOUT_RESOLUTION_CONFIGURATION_INVALID');
  const billingCheckoutResolution=billingCheckoutResolutionEnabled?new BillingCheckoutResolutionAdministration(pool):undefined;if(billingCheckoutResolution)await billingCheckoutResolution.ready();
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
  const operationImportActivationEnabled=env.VERAXIV_OPERATION_IMPORT_ACTIVATION_ENABLED==="true";
  if(operationImportActivationEnabled&&(env.VERAXIV_CONTROL_RUNTIME_MODE==="HOSTED_MANAGED"
    ||!env.VERAXIV_CONNECTIONS_BIN?.startsWith("/")||!env.VERAXIV_CONNECTIONS_PROFILE_DIRECTORY?.startsWith("/")))
    throw new Error("OPERATION_IMPORT_NATIVE_ACTIVATION_CONFIGURATION_REQUIRED");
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
 actionProposalServiceFromEnvironment(pool, env, witnesses.actionProposalCapture);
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
  if(operationImportActivationEnabled&&(!sessionStore||env.VERAXIV_REGISTRY_BROWSER_ENABLED!=="true"))throw new Error("OPERATION_IMPORT_DURABLE_STEP_UP_REQUIRED");
  if(channelReviewersEnabled&&(!sessionStore||env.VERAXIV_REGISTRY_BROWSER_ENABLED!=='true'))throw Error('CHANNEL_REVIEWER_DURABLE_STEP_UP_REQUIRED');
  if(retirementEnabled&&(!sessionStore||env.VERAXIV_REGISTRY_BROWSER_ENABLED!=='true'))throw Error('ORGANIZATION_RETIREMENT_DURABLE_STEP_UP_REQUIRED');
  if(billingAccountsEnabled&&(!sessionStore||env.VERAXIV_REGISTRY_BROWSER_ENABLED!=="true"))throw Error("BILLING_ACCOUNT_DURABLE_STEP_UP_REQUIRED");
  const registrySubmitter=env.VERAXIV_REGISTRY_BROWSER_ENABLED==="true" && sessionStore ? async(token:string,intent:BrowserRegistryIntent,actor:TrustedControlContext)=>{
    if(intent.operation==='configure-operation-pack'){
      if(!operationImportActivationEnabled||!operationImportDrafts)throw Error('OPERATION_IMPORT_ACTIVATION_UNAVAILABLE');
      return submitOperationPackActivation(actor,token,intent.draft,intent.digest,operationImportDrafts);
    }
    if(intent.operation==='change-channel-reviewer'&&!channelReviewers)throw Error('CHANNEL_REVIEWER_UNAVAILABLE');
    if(intent.operation==='inspect-billing-checkout'){if(!billingCheckoutInspection)throw Error('BILLING_CHECKOUT_INSPECTION_UNAVAILABLE');await billingCheckoutInspection.inspect(actor,token,intent as import('./billing-checkout-read-consumption.js').CheckoutReadIntent);return;}
    if(intent.operation==='authorize-billing-checkout'){if(!billingCheckoutDispatcher)throw Error('BILLING_CHECKOUT_DISPATCH_UNAVAILABLE');await billingCheckoutDispatcher.dispatch(actor,token,intent as import('./billing-checkout-consumption.js').CheckoutIntent);return;}
    if(intent.operation==='authorize-billing-portal'&&billingPortalDispatcher){await billingPortalDispatcher.dispatch(actor,token,intent);return;}
    return submitRegistryChange(token,intent);
  } : undefined;
  if(provisioningEnabled&&!sessionStore)throw new Error("WORKSPACE_PROVISIONING_DURABLE_SESSION_REQUIRED");
  const sqlReviewEnabled=env.VERAXIV_SQL_REVIEW_BROWSER_ENABLED==="true";
  if(sqlReviewEnabled && (!sessionStore || !proposals))throw Error("SQL_REVIEW_DURABLE_NATIVE_PROFILE_REQUIRED");
  const sqlReviewRetriever=sqlReviewEnabled && proposals ? async(token:string,intent:import("./browser-session-store.js").BrowserSqlReviewIntent)=>
    proposals.reviewOriginalSqlAuthenticatedToken(token,intent.actionId,{tenantId:intent.tenantId,actionDigest:intent.actionDigest,decisionDigest:intent.decisionDigest}) : undefined;
  const oidcAuth = new OidcBrowserAuthenticator({ ...oidcConfig, samlEnabled: samlConfigs.length>0,samlProviderDigests:samlConfigs.map(samlProviderDigest),samlLogoutProviders:samlConfigs.filter(config=>config.idpLogoutUrl!==undefined).map(config=>({providerDigest:samlProviderDigest(config),issuer:config.idpIssuer,path:config.id?`/auth/saml/${config.id}/logout`:"/auth/saml/logout"})),samlProviders:samlConfigs.filter(value=>value.id!==undefined).map(value=>({id:value.id!,label:value.label!,startPath:`/auth/saml/${value.id}/start`})) }, membership, undefined, fetch, sessionStore, approvalSubmitter,registrySubmitter,accessEnabled,runtimeEnabled,invitationsEnabled,
    invitations?{context:(tenant,invitation)=>invitations.recipientContext(tenant,invitation),submit:submitInvitationAcceptance}:undefined,ownershipEnabled,ownership?{context:(tenant,transfer)=>ownership.recipientContext(tenant,transfer),submit:submitOwnershipAcceptance}:undefined,provisioning,retirementEnabled,billingAccountsEnabled,billingPortalAuthorizationEnabled,billingCheckoutBindingEnabled,billingCheckoutEnabled,billingCheckoutInspectionEnabled,billingCheckoutResolutionEnabled,sqlReviewRetriever,channelReviewersEnabled,operationImportActivationEnabled);
  const communityCli=agentConfiguration||genericAgentConfiguration||genericRuntime?new CommunityCliService(pool,agentConfiguration,lifecycle,oidcAuth,oidcConfig.publicOrigin,genericAgentConfiguration,genericRuntime):undefined;
  if(communityCli)oidcAuth.setCommunityCli(communityCli);
  const browserClients=genericAgentConfiguration&&genericRuntime?new BrowserClientRoutes(new BrowserClientAttachments(oidcAuth,genericAgentConfiguration,genericRuntime)):undefined;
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
    const scimDirectory=new PostgresScimDirectory(scimPool, scimCapture);if(scimConfig.groupsEnabled){try{await scimDirectory.groups.ready();}catch{await scimPool.end();await sessionPool?.end();await pool.end();throw Error("SCIM_GROUPS_UNAVAILABLE");}}
    scim = new ScimProvisioningService(scimConfig,scimDirectory);
  }
  let durableRuntime:Awaited<ReturnType<typeof createDurableTelemetryRuntime>>|undefined;
  try {if(durableConfig)durableRuntime=await createDurableTelemetryRuntime(durableConfig,config.databaseTls ? {rejectUnauthorized:true,...(config.databaseCaFile?{ca:readFileSync(config.databaseCaFile,'utf8')}:{})}:false);}
  catch(error){browserClients?.dispose();communityCli?.dispose();genericRuntime?.dispose();billingStatusRuntime?.dispose();billingPortalDispatcher?.dispose();billingCheckoutDispatcher?.dispose();billingCheckoutInspection?.dispose();await Promise.allSettled([pool.end(),scimPool?.end(),sessionPool?.end(),billingPortalPool?.end(),billingCheckoutPool?.end(),billingObserverPool?.end()]);throw error;}
  const server = createControlServer(lifecycle, auth, operations, models, scim, proposals, fleetPolicy, privacy, approvalWebhooks, telemetry,consoleAccess,runtimeConfiguration,advisory,evidenceReview,invitations,ownership,fleetInstallations,fleetInstallationSubmission,organizationRetirement,fleetRollout,billingAccounts,billingPortalDispatcher,billingCheckouts,billingCheckoutDispatcher,billingCheckoutBinding,billingCheckoutInspection,billingCheckoutResolution,channelReviewers,agentConfiguration,operationImportDrafts,genericAgentConfiguration,genericRuntime,browserClients,taskCapabilityRoutes,isolatedTaskRoutes);
  let shuttingDown=false;
  let closing:Promise<void>|undefined;
  let telemetryClosing:Promise<void>|undefined;
  const stopTelemetry=()=>telemetryClosing??=(durableRuntime?.close()??Promise.resolve());
  const closeResources=():Promise<void> => {
    if(closing)return closing;
    shuttingDown=true;
    process.removeListener('SIGINT',shutdown);process.removeListener('SIGTERM',shutdown);
    browserClients?.dispose();communityCli?.dispose();genericRuntime?.dispose();billingStatusRuntime?.dispose();billingPortalDispatcher?.dispose();billingCheckoutDispatcher?.dispose();billingCheckoutInspection?.dispose();
    closing=Promise.allSettled([stopTelemetry(),telemetry?.flush(),pool.end(),scimPool?.end(),sessionPool?.end(),billingPortalPool?.end(),billingCheckoutPool?.end(),billingObserverPool?.end()]).then(results=>{if(results.some(result=>result.status==='rejected'))throw Error('CONTROL_SHUTDOWN_FAILED');});
    return closing;
  };
  const reportClose=()=>{void closeResources().catch(()=>process.stderr.write('CONTROL_SHUTDOWN_FAILED\n'));};
  server.once('listening',()=>{if(!shuttingDown)durableRuntime?.start();});
  server.once('close',reportClose);
  server.once('error',()=>{process.exitCode=1;reportClose();});
  server.listen(config.port, config.bindHost);
  let closeServer:Promise<void>|undefined;
  const close=():Promise<void> => {
    if(closeServer)return closeServer;
    shuttingDown=true;
    void stopTelemetry().catch(()=>{});
    closeServer=new Promise<void>((resolve,reject)=>server.close(error=>error&&(error as NodeJS.ErrnoException).code!=='ERR_SERVER_NOT_RUNNING'?reject(error):resolve()))
      .then(()=>closeResources());
    return closeServer;
  };
  const shutdown = () => {void close().catch(()=>process.stderr.write('CONTROL_SHUTDOWN_FAILED\n'));};
  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);
  return Object.freeze({ server, pool, close });
}

if (isEntrypoint(import.meta.url, process.argv[1])) {
  void startControlRuntime().catch((error: unknown) => {
    const code = error instanceof Error ? error.message : "CONTROL_START_FAILED";
    process.stderr.write(`${code.replace(/[^A-Z0-9_]/g, "").slice(0, 64) || "CONTROL_START_FAILED"}\n`);
    process.exitCode = 1;
  });
}
