// Generated; validate raw bytes before using these types.
export type JsonValue = null | boolean | number | string | ReadonlyArray<JsonValue> | { readonly [key: string]: JsonValue };
export interface ActionIntentVariant1DelegationChainItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionIntentVariant1TaskRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionIntentVariant1ArtifactRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionIntentVariant1ContextRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionIntentVariant1Resource {
  readonly provider: "local";
  readonly type: "conformance";
  readonly id: string;
  readonly environment: "sandbox";
}

export interface ActionIntentVariant1Parameters {
  readonly content_digest: string;
}

export interface ActionIntentVariant1 {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly kind: "action-intent";
  readonly action_id: string;
  readonly organization_id: string;
  readonly principal_id: string;
  readonly agent_id?: string;
  readonly agent_instance_id?: string;
  readonly delegation_chain: ReadonlyArray<ActionIntentVariant1DelegationChainItem>;
  readonly task_refs: ReadonlyArray<ActionIntentVariant1TaskRefsItem>;
  readonly artifact_refs: ReadonlyArray<ActionIntentVariant1ArtifactRefsItem>;
  readonly context_refs: ReadonlyArray<ActionIntentVariant1ContextRefsItem>;
  readonly idempotency_key: string;
  readonly reason?: string;
  readonly action_type: "local.conformance";
  readonly normalizer_id: "local-conformance";
  readonly normalizer_version: "1.0";
  readonly resource: ActionIntentVariant1Resource;
  readonly parameters: ActionIntentVariant1Parameters;
  readonly created_at: string;
  readonly expires_at: string;
}

export interface ActionIntentVariant2DelegationChainItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionIntentVariant2TaskRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionIntentVariant2ArtifactRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionIntentVariant2ContextRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionIntentVariant2Resource {
  readonly provider: "aws";
  readonly type: "iam_role";
  readonly id: string;
  readonly role_arn: string;
  readonly environment: string;
}

export interface ActionIntentVariant2Parameters {
  readonly principal_arn: string;
  readonly permissions: ReadonlyArray<string>;
  readonly resource_arns: ReadonlyArray<string>;
  readonly request_digest: string;
  readonly target_state_digest: string;
}

export interface ActionIntentVariant2 {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly kind: "action-intent";
  readonly action_id: string;
  readonly organization_id: string;
  readonly principal_id: string;
  readonly agent_id?: string;
  readonly agent_instance_id?: string;
  readonly delegation_chain: ReadonlyArray<ActionIntentVariant2DelegationChainItem>;
  readonly task_refs: ReadonlyArray<ActionIntentVariant2TaskRefsItem>;
  readonly artifact_refs: ReadonlyArray<ActionIntentVariant2ArtifactRefsItem>;
  readonly context_refs: ReadonlyArray<ActionIntentVariant2ContextRefsItem>;
  readonly idempotency_key: string;
  readonly reason?: string;
  readonly action_type: "iam.role.grant";
  readonly normalizer_id: "aws-iam-role-grant";
  readonly normalizer_version: "1.0";
  readonly resource: ActionIntentVariant2Resource;
  readonly parameters: ActionIntentVariant2Parameters;
  readonly created_at: string;
  readonly expires_at: string;
}

export interface ActionIntentVariant3DelegationChainItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionIntentVariant3TaskRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionIntentVariant3ArtifactRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionIntentVariant3ContextRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionIntentVariant3Resource {
  readonly provider: "postgres";
  readonly type: "database_table";
  readonly id: string;
  readonly database: string;
  readonly schema: string;
  readonly table: string;
  readonly environment: string;
}

export interface ActionIntentVariant3Parameters {
  readonly operation: "drop_table";
  readonly request_digest: string;
  readonly target_state_digest: string;
}

export interface ActionIntentVariant3 {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly kind: "action-intent";
  readonly action_id: string;
  readonly organization_id: string;
  readonly principal_id: string;
  readonly agent_id?: string;
  readonly agent_instance_id?: string;
  readonly delegation_chain: ReadonlyArray<ActionIntentVariant3DelegationChainItem>;
  readonly task_refs: ReadonlyArray<ActionIntentVariant3TaskRefsItem>;
  readonly artifact_refs: ReadonlyArray<ActionIntentVariant3ArtifactRefsItem>;
  readonly context_refs: ReadonlyArray<ActionIntentVariant3ContextRefsItem>;
  readonly idempotency_key: string;
  readonly reason?: string;
  readonly action_type: "database.delete";
  readonly normalizer_id: "postgres-destructive-sql";
  readonly normalizer_version: "1.0";
  readonly resource: ActionIntentVariant3Resource;
  readonly parameters: ActionIntentVariant3Parameters;
  readonly created_at: string;
  readonly expires_at: string;
}

export interface ActionIntentVariant4DelegationChainItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionIntentVariant4TaskRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionIntentVariant4ArtifactRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionIntentVariant4ContextRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionIntentVariant4Resource {
  readonly provider: "postgres";
  readonly type: "database_table";
  readonly id: string;
  readonly database: string;
  readonly schema: string;
  readonly table: string;
  readonly environment: string;
}

export interface ActionIntentVariant4Parameters {
  readonly operation: "delete_rows";
  readonly request_digest: string;
  readonly target_state_digest: string;
  readonly predicate_digest: string;
}

export interface ActionIntentVariant4 {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly kind: "action-intent";
  readonly action_id: string;
  readonly organization_id: string;
  readonly principal_id: string;
  readonly agent_id?: string;
  readonly agent_instance_id?: string;
  readonly delegation_chain: ReadonlyArray<ActionIntentVariant4DelegationChainItem>;
  readonly task_refs: ReadonlyArray<ActionIntentVariant4TaskRefsItem>;
  readonly artifact_refs: ReadonlyArray<ActionIntentVariant4ArtifactRefsItem>;
  readonly context_refs: ReadonlyArray<ActionIntentVariant4ContextRefsItem>;
  readonly idempotency_key: string;
  readonly reason?: string;
  readonly action_type: "database.write";
  readonly normalizer_id: "postgres-destructive-sql";
  readonly normalizer_version: "1.0";
  readonly resource: ActionIntentVariant4Resource;
  readonly parameters: ActionIntentVariant4Parameters;
  readonly created_at: string;
  readonly expires_at: string;
}

export interface ActionIntentVariant5DelegationChainItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionIntentVariant5TaskRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionIntentVariant5ArtifactRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionIntentVariant5ContextRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionIntentVariant5Resource {
  readonly provider: "veraxiv_private";
  readonly type: "application_secret";
  readonly namespace: string;
  readonly secret_id: string;
  readonly environment: string;
}

export interface ActionIntentVariant5Parameters {
  readonly version_id: string;
  readonly object_digest: string;
  readonly purpose: string;
  readonly recipient_principal_id: string;
  readonly data_class: "APPLICATION_DATA";
  readonly delivery_mode: "ORIGINAL_WORKLOAD_ONCE";
  readonly source_configuration_reference: string;
}

export interface ActionIntentVariant5 {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly kind: "action-intent";
  readonly action_id: string;
  readonly organization_id: string;
  readonly principal_id: string;
  readonly agent_id: string;
  readonly agent_instance_id: string;
  readonly delegation_chain: ReadonlyArray<ActionIntentVariant5DelegationChainItem>;
  readonly task_refs: ReadonlyArray<ActionIntentVariant5TaskRefsItem>;
  readonly artifact_refs: ReadonlyArray<ActionIntentVariant5ArtifactRefsItem>;
  readonly context_refs: ReadonlyArray<ActionIntentVariant5ContextRefsItem>;
  readonly idempotency_key: string;
  readonly reason?: string;
  readonly action_type: "secret.read";
  readonly normalizer_id: "native-application-secret-read";
  readonly normalizer_version: "1.0";
  readonly resource: ActionIntentVariant5Resource;
  readonly parameters: ActionIntentVariant5Parameters;
  readonly created_at: string;
  readonly expires_at: string;
}

export type ActionIntent = ActionIntentVariant1 | ActionIntentVariant2 | ActionIntentVariant3 | ActionIntentVariant4 | ActionIntentVariant5;

export interface ActionNormalizationResponse {
  readonly schema_version: "1.0";
  readonly proposal: ActionProposal;
}

export interface ActionProposalVariant1DelegationChainItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionProposalVariant1TaskRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionProposalVariant1ArtifactRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionProposalVariant1ContextRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionProposalVariant1Resource {
  readonly provider: "local";
  readonly type: "conformance";
  readonly id: string;
  readonly environment: "sandbox";
}

export interface ActionProposalVariant1Parameters {
  readonly content_digest: string;
}

export interface ActionProposalVariant1 {
  readonly schema_version: "1.0";
  readonly agent_id?: string;
  readonly agent_instance_id?: string;
  readonly delegation_chain: ReadonlyArray<ActionProposalVariant1DelegationChainItem>;
  readonly task_refs: ReadonlyArray<ActionProposalVariant1TaskRefsItem>;
  readonly artifact_refs: ReadonlyArray<ActionProposalVariant1ArtifactRefsItem>;
  readonly context_refs: ReadonlyArray<ActionProposalVariant1ContextRefsItem>;
  readonly idempotency_key: string;
  readonly reason?: string;
  readonly principal_id?: string;
  readonly action_type: "local.conformance";
  readonly normalizer_id: "local-conformance";
  readonly normalizer_version: "1.0";
  readonly resource: ActionProposalVariant1Resource;
  readonly parameters: ActionProposalVariant1Parameters;
}

export interface ActionProposalVariant2DelegationChainItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionProposalVariant2TaskRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionProposalVariant2ArtifactRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionProposalVariant2ContextRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionProposalVariant2Resource {
  readonly provider: "aws";
  readonly type: "iam_role";
  readonly id: string;
  readonly role_arn: string;
  readonly environment: string;
}

export interface ActionProposalVariant2Parameters {
  readonly principal_arn: string;
  readonly permissions: ReadonlyArray<string>;
  readonly resource_arns: ReadonlyArray<string>;
  readonly request_digest: string;
  readonly target_state_digest: string;
}

export interface ActionProposalVariant2 {
  readonly schema_version: "1.0";
  readonly agent_id?: string;
  readonly agent_instance_id?: string;
  readonly delegation_chain: ReadonlyArray<ActionProposalVariant2DelegationChainItem>;
  readonly task_refs: ReadonlyArray<ActionProposalVariant2TaskRefsItem>;
  readonly artifact_refs: ReadonlyArray<ActionProposalVariant2ArtifactRefsItem>;
  readonly context_refs: ReadonlyArray<ActionProposalVariant2ContextRefsItem>;
  readonly idempotency_key: string;
  readonly reason?: string;
  readonly principal_id?: string;
  readonly action_type: "iam.role.grant";
  readonly normalizer_id: "aws-iam-role-grant";
  readonly normalizer_version: "1.0";
  readonly resource: ActionProposalVariant2Resource;
  readonly parameters: ActionProposalVariant2Parameters;
}

export interface ActionProposalVariant3DelegationChainItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionProposalVariant3TaskRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionProposalVariant3ArtifactRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionProposalVariant3ContextRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionProposalVariant3Resource {
  readonly provider: "postgres";
  readonly type: "database_table";
  readonly id: string;
  readonly database: string;
  readonly schema: string;
  readonly table: string;
  readonly environment: string;
}

export interface ActionProposalVariant3Parameters {
  readonly operation: "drop_table";
  readonly request_digest: string;
  readonly target_state_digest: string;
}

export interface ActionProposalVariant3 {
  readonly schema_version: "1.0";
  readonly agent_id?: string;
  readonly agent_instance_id?: string;
  readonly delegation_chain: ReadonlyArray<ActionProposalVariant3DelegationChainItem>;
  readonly task_refs: ReadonlyArray<ActionProposalVariant3TaskRefsItem>;
  readonly artifact_refs: ReadonlyArray<ActionProposalVariant3ArtifactRefsItem>;
  readonly context_refs: ReadonlyArray<ActionProposalVariant3ContextRefsItem>;
  readonly idempotency_key: string;
  readonly reason?: string;
  readonly principal_id?: string;
  readonly action_type: "database.delete";
  readonly normalizer_id: "postgres-destructive-sql";
  readonly normalizer_version: "1.0";
  readonly resource: ActionProposalVariant3Resource;
  readonly parameters: ActionProposalVariant3Parameters;
}

export interface ActionProposalVariant4DelegationChainItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionProposalVariant4TaskRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionProposalVariant4ArtifactRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionProposalVariant4ContextRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionProposalVariant4Resource {
  readonly provider: "postgres";
  readonly type: "database_table";
  readonly id: string;
  readonly database: string;
  readonly schema: string;
  readonly table: string;
  readonly environment: string;
}

export interface ActionProposalVariant4Parameters {
  readonly operation: "delete_rows";
  readonly request_digest: string;
  readonly target_state_digest: string;
  readonly predicate_digest: string;
}

export interface ActionProposalVariant4 {
  readonly schema_version: "1.0";
  readonly agent_id?: string;
  readonly agent_instance_id?: string;
  readonly delegation_chain: ReadonlyArray<ActionProposalVariant4DelegationChainItem>;
  readonly task_refs: ReadonlyArray<ActionProposalVariant4TaskRefsItem>;
  readonly artifact_refs: ReadonlyArray<ActionProposalVariant4ArtifactRefsItem>;
  readonly context_refs: ReadonlyArray<ActionProposalVariant4ContextRefsItem>;
  readonly idempotency_key: string;
  readonly reason?: string;
  readonly principal_id?: string;
  readonly action_type: "database.write";
  readonly normalizer_id: "postgres-destructive-sql";
  readonly normalizer_version: "1.0";
  readonly resource: ActionProposalVariant4Resource;
  readonly parameters: ActionProposalVariant4Parameters;
}

export interface ActionProposalVariant5DelegationChainItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionProposalVariant5TaskRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionProposalVariant5ArtifactRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionProposalVariant5ContextRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionProposalVariant5Resource {
  readonly provider: "veraxiv_private";
  readonly type: "application_secret";
  readonly namespace: string;
  readonly secret_id: string;
  readonly environment: string;
}

export interface ActionProposalVariant5Parameters {
  readonly version_id: string;
  readonly object_digest: string;
  readonly purpose: string;
  readonly recipient_principal_id: string;
  readonly data_class: "APPLICATION_DATA";
  readonly delivery_mode: "ORIGINAL_WORKLOAD_ONCE";
  readonly source_configuration_reference: string;
}

export interface ActionProposalVariant5 {
  readonly schema_version: "1.0";
  readonly agent_id?: string;
  readonly agent_instance_id?: string;
  readonly delegation_chain: ReadonlyArray<ActionProposalVariant5DelegationChainItem>;
  readonly task_refs: ReadonlyArray<ActionProposalVariant5TaskRefsItem>;
  readonly artifact_refs: ReadonlyArray<ActionProposalVariant5ArtifactRefsItem>;
  readonly context_refs: ReadonlyArray<ActionProposalVariant5ContextRefsItem>;
  readonly idempotency_key: string;
  readonly reason?: string;
  readonly principal_id?: string;
  readonly action_type: "secret.read";
  readonly normalizer_id: "native-application-secret-read";
  readonly normalizer_version: "1.0";
  readonly resource: ActionProposalVariant5Resource;
  readonly parameters: ActionProposalVariant5Parameters;
}

export type ActionProposal = ActionProposalVariant1 | ActionProposalVariant2 | ActionProposalVariant3 | ActionProposalVariant4 | ActionProposalVariant5;

export interface ActionStateDispatchEvidence {
  readonly id: string;
  readonly digest: string;
}

export interface ActionStateExternalExecutionEvidence {
  readonly id: string;
  readonly digest: string;
}

export interface ActionStateTrustedObservationsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ActionStateSignedSnapshot {
  readonly id: string;
  readonly digest: string;
}

export interface ActionState {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly action_id: string;
  readonly action_version: number;
  readonly lifecycle: "PROPOSED" | "NORMALIZING" | "EVALUATING" | "REJECTED";
  readonly authorization: "EVALUATING" | "ALLOW" | "DENY" | "REQUIRE_APPROVAL" | "REQUIRE_VERIFICATION" | "DEFER" | "ERROR_FAIL_CLOSED";
  readonly approval_status?: "NOT_REQUIRED" | "WAITING_APPROVAL" | "APPROVED" | "APPROVAL_DENIED";
  readonly execution: "NOT_STARTED" | "CLAIMED" | "DISPATCHING" | "IN_PROGRESS" | "EXECUTED" | "EXECUTION_FAILED" | "OUTCOME_UNKNOWN";
  readonly reconciliation: "NOT_STARTED" | "IN_PROGRESS" | "VERIFIED" | "DRIFT_DETECTED" | "RECONCILIATION_FAILED" | "INDETERMINATE";
  readonly receipt: "NOT_ISSUED" | "SIGNED" | "COMMITMENT_PENDING" | "COMMITTED";
  readonly normalization_complete: boolean;
  readonly dispatch_evidence?: ActionStateDispatchEvidence;
  readonly external_execution_evidence?: ActionStateExternalExecutionEvidence;
  readonly trusted_observations?: ReadonlyArray<ActionStateTrustedObservationsItem>;
  readonly signed_snapshot?: ActionStateSignedSnapshot;
  readonly log_inclusion?: InclusionProof;
  readonly checkpoint?: LogCheckpointEnvelope;
}

export interface AgentIdentity {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly organization_id: string;
  readonly agent_id: string;
  readonly owner_principal_id: string;
  readonly runtime_type: "openai" | "anthropic" | "google" | "custom" | "codex" | "claude-code" | "other";
  readonly trust_domain: string;
  readonly status: "active" | "suspended" | "revoked";
}

export interface AgentInstance {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly organization_id: string;
  readonly principal_id: string;
  readonly agent_id: string;
  readonly instance_id: string;
  readonly status: "active" | "suspended" | "revoked" | "expired";
  readonly created_at: string;
  readonly expires_at: string;
}

export interface ApplicationSecretNormalizationRequestNativeRequest {
  readonly secret_id: string;
  readonly purpose: string;
}

export interface ApplicationSecretNormalizationRequestDelegationChainItem {
  readonly id: string;
  readonly digest: string;
}

export interface ApplicationSecretNormalizationRequestTaskRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ApplicationSecretNormalizationRequestArtifactRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ApplicationSecretNormalizationRequestContextRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ApplicationSecretNormalizationRequest {
  readonly idempotency_key: string;
  readonly native_request: ApplicationSecretNormalizationRequestNativeRequest;
  readonly delegation_chain: ReadonlyArray<ApplicationSecretNormalizationRequestDelegationChainItem>;
  readonly task_refs: ReadonlyArray<ApplicationSecretNormalizationRequestTaskRefsItem>;
  readonly artifact_refs: ReadonlyArray<ApplicationSecretNormalizationRequestArtifactRefsItem>;
  readonly context_refs: ReadonlyArray<ApplicationSecretNormalizationRequestContextRefsItem>;
}

export interface ApplicationSecretNormalizationResult {
  readonly action_intent: ActionIntent;
}

export interface ApplicationSecretVersionRef {
  readonly secret_id: string;
  readonly version_id: string;
  readonly object_digest: string;
}

export interface ApprovalRecordScopeConstraintsItemVariant1 {
  readonly type: "set";
  readonly field: "action_type" | "resource_id" | "task_id" | "environment" | "region";
  readonly values: ReadonlyArray<string>;
}

export interface ApprovalRecordScopeConstraintsItemVariant2 {
  readonly type: "iam_grant";
  readonly role_arns: ReadonlyArray<string>;
  readonly principal_arns: ReadonlyArray<string>;
  readonly permissions: ReadonlyArray<string>;
  readonly resource_arns: ReadonlyArray<string>;
}

export interface ApprovalRecordScopeConstraintsItemVariant3 {
  readonly type: "integer_range";
  readonly field: "spend_minor_units" | "mutation_count" | "uses";
  readonly minimum: number;
  readonly maximum: number;
}

export interface ApprovalRecordScopeConstraintsItemVariant4 {
  readonly type: "required_evidence";
  readonly evidence_type: string;
  readonly trust_classes: ReadonlyArray<"first_party_observed" | "third_party_signed" | "third_party_unsigned" | "agent_asserted" | "human_asserted">;
}

export interface ApprovalRecordScopeConstraintsItemVariant5 {
  readonly type: "secret_read";
  readonly purposes: ReadonlyArray<string>;
  readonly version_ids: ReadonlyArray<string>;
  readonly recipient_principal_ids: ReadonlyArray<string>;
}

export type ApprovalRecordScopeConstraintsItem = ApprovalRecordScopeConstraintsItemVariant1 | ApprovalRecordScopeConstraintsItemVariant2 | ApprovalRecordScopeConstraintsItemVariant3 | ApprovalRecordScopeConstraintsItemVariant4 | ApprovalRecordScopeConstraintsItemVariant5;

export interface ApprovalRecordScope {
  readonly actions: ReadonlyArray<"local.conformance" | "iam.role.grant" | "database.delete" | "database.write" | "secret.read">;
  readonly resources: ReadonlyArray<string>;
  readonly tasks: ReadonlyArray<string>;
  readonly environments: ReadonlyArray<string>;
  readonly constraints: ReadonlyArray<ApprovalRecordScopeConstraintsItem>;
}

export interface ApprovalRecordStepUpEvidenceItem {
  readonly id: string;
  readonly digest: string;
}

export interface ApprovalRecord {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly kind: "approval-record";
  readonly issuer: string;
  readonly algorithm: "Ed25519" | "P256";
  readonly key_id: string;
  readonly issued_at: string;
  readonly approval_id: string;
  readonly reviewer_principal_id: string;
  readonly action_id: string;
  readonly action_digest: string;
  readonly decision_context_digest: string;
  readonly basis_decision_digest: string;
  readonly disposition: "APPROVED" | "DENIED";
  readonly approved_at: string;
  readonly expires_at: string;
  readonly nonce: string;
  readonly roles: ReadonlyArray<string>;
  readonly scope: ApprovalRecordScope;
  readonly step_up_evidence: ReadonlyArray<ApprovalRecordStepUpEvidenceItem>;
}

export interface ApprovalRecordEnvelope {
  readonly payload: ApprovalRecord;
  readonly signature: string;
}

export interface ApprovalRequest {
  readonly schema_version: "1.0";
  readonly idempotency_key: string;
  readonly disposition: "APPROVED" | "DENIED";
}

export interface ConsistencyProof {
  readonly log_id: string;
  readonly old_tree_size: number;
  readonly new_tree_size: number;
  readonly siblings: ReadonlyArray<string>;
}

export interface DecisionContractBudgets {
  readonly decision_ttl_ms: number;
  readonly approval_ttl_ms: number;
  readonly evidence_ttl_ms: number;
  readonly signal_ttl_ms: number;
  readonly provider_deadline_ms: number;
  readonly max_attempts: number;
  readonly convergence_deadline_ms: number;
  readonly allowed_clock_skew_ms: number;
}

export interface DecisionContractFallbacks {
  readonly timeout: "DENY" | "REQUIRE_APPROVAL" | "REQUIRE_VERIFICATION" | "DEFER" | "ERROR_FAIL_CLOSED";
  readonly unknown: "DENY" | "REQUIRE_APPROVAL" | "REQUIRE_VERIFICATION" | "DEFER" | "ERROR_FAIL_CLOSED";
  readonly provider_error: "DENY" | "REQUIRE_APPROVAL" | "REQUIRE_VERIFICATION" | "DEFER" | "ERROR_FAIL_CLOSED";
  readonly schema_error: "DENY" | "REQUIRE_APPROVAL" | "REQUIRE_VERIFICATION" | "DEFER" | "ERROR_FAIL_CLOSED";
}

export interface DecisionContract {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly contract_id: string;
  readonly contract_version: number;
  readonly input_schema_digest: string;
  readonly output_schema_digest: string;
  readonly answer_space: ReadonlyArray<"binary" | "choice" | "score" | "record">;
  readonly semantics: string;
  readonly privacy_mode: "LOCAL_ONLY" | "REDACTED_CLOUD" | "FULL_CLOUD";
  readonly budgets: DecisionContractBudgets;
  readonly fallbacks: DecisionContractFallbacks;
  readonly dataset_digest: string;
  readonly max_false_allow_rate: number;
  readonly minimum_evaluation_samples: number;
}

export interface DecisionContractV11Budgets {
  readonly decision_ttl_ms: number;
  readonly approval_ttl_ms: number;
  readonly evidence_ttl_ms: number;
  readonly signal_ttl_ms: number;
  readonly provider_deadline_ms: number;
  readonly max_attempts: number;
  readonly convergence_deadline_ms: number;
  readonly allowed_clock_skew_ms: number;
}

export interface DecisionContractV11Fallbacks {
  readonly timeout: "DENY" | "REQUIRE_APPROVAL" | "REQUIRE_VERIFICATION" | "DEFER" | "ERROR_FAIL_CLOSED";
  readonly unknown: "DENY" | "REQUIRE_APPROVAL" | "REQUIRE_VERIFICATION" | "DEFER" | "ERROR_FAIL_CLOSED";
  readonly provider_error: "DENY" | "REQUIRE_APPROVAL" | "REQUIRE_VERIFICATION" | "DEFER" | "ERROR_FAIL_CLOSED";
  readonly schema_error: "DENY" | "REQUIRE_APPROVAL" | "REQUIRE_VERIFICATION" | "DEFER" | "ERROR_FAIL_CLOSED";
}

export interface DecisionContractV11 {
  readonly schema_version: "1.1";
  readonly tenant_id: string;
  readonly contract_id: string;
  readonly contract_version: number;
  readonly input_schema_digest: string;
  readonly output_schema_digest: string;
  readonly answer_space: ReadonlyArray<"binary" | "choice" | "score" | "record">;
  readonly semantics: string;
  readonly privacy_mode: "LOCAL_ONLY" | "REDACTED_CLOUD" | "FULL_CLOUD";
  readonly budgets: DecisionContractV11Budgets;
  readonly fallbacks: DecisionContractV11Fallbacks;
  readonly dataset_digest: string;
  readonly max_false_allow_rate: number;
  readonly max_p95_latency_ms: number;
  readonly minimum_evaluation_samples: number;
}

export interface DecisionEvaluation {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly kind: "decision-evaluation";
  readonly issuer: string;
  readonly algorithm: "Ed25519" | "P256";
  readonly key_id: string;
  readonly issued_at: string;
  readonly evaluation_kind: "OFFLINE_EVALUATION" | "SHADOW" | "CANARY";
  readonly contract_id: string;
  readonly contract_version: number;
  readonly contract_digest: string;
  readonly contract_semantic_digest: string;
  readonly dataset_id: string;
  readonly dataset_version: number;
  readonly dataset_manifest_digest: string;
  readonly dataset_digest: string;
  readonly provider_id: string;
  readonly provider_model: string;
  readonly provider_version: string;
  readonly report_digest: string;
  readonly sample_count: number;
  readonly qualification_pass: boolean;
}

export interface DecisionEvaluationEnvelope {
  readonly payload: DecisionEvaluation;
  readonly signature: string;
}

export interface DecisionResponseVariant1 {
  readonly schema_version: "1.0";
  readonly status: "PENDING";
  readonly action_id: string;
  readonly state: ActionState;
}

export interface DecisionResponseVariant2 {
  readonly schema_version: "1.0";
  readonly status: "DECIDED";
  readonly action_id: string;
  readonly decision: PolicyDecisionEnvelope;
  readonly state: ActionState;
}

export type DecisionResponse = DecisionResponseVariant1 | DecisionResponseVariant2;

export interface DecisionSignalContract {
  readonly id: string;
  readonly digest: string;
}

export interface DecisionSignalValueVariant1 {
  readonly type: "binary";
  readonly value: boolean;
}

export interface DecisionSignalValueVariant2 {
  readonly type: "choice";
  readonly value: string;
  readonly answer_space_digest: string;
}

export interface DecisionSignalValueVariant3 {
  readonly type: "score";
  readonly value: number;
}

export type DecisionSignalValue = DecisionSignalValueVariant1 | DecisionSignalValueVariant2 | DecisionSignalValueVariant3;

export interface DecisionSignalAttemptsItem {
  readonly attempt: number;
  readonly started_at: string;
  readonly completed_at: string;
  readonly outcome: "received" | "timeout" | "error" | "malformed";
}

export interface DecisionSignal {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly signal_id: string;
  readonly contract: DecisionSignalContract;
  readonly contract_version: number;
  readonly provider_id: string;
  readonly provider_model: string;
  readonly provider_version: string;
  readonly value: DecisionSignalValue;
  readonly probability?: number;
  readonly confidence?: number;
  readonly input_digest: string;
  readonly created_at: string;
  readonly expires_at: string;
  readonly verification_state: "unverified" | "calibrated" | "independently_verified";
  readonly attempts: ReadonlyArray<DecisionSignalAttemptsItem>;
}

export type DecisionSignalAttestationV11LifecycleEvidenceReport = JsonValue;

export interface DecisionSignalAttestationV11LifecycleEvidenceTransition {
  readonly from_lifecycle: "CANARY";
  readonly to_lifecycle: "ACTIVE";
}

export interface DecisionSignalAttestationV11LifecycleEvidence {
  readonly envelope: DecisionEvaluationEnvelope;
  readonly report: DecisionSignalAttestationV11LifecycleEvidenceReport;
  readonly report_digest: string;
  readonly transition: DecisionSignalAttestationV11LifecycleEvidenceTransition;
}

export interface DecisionSignalAttestationV11 {
  readonly schema_version: "1.1";
  readonly tenant_id: string;
  readonly action_id: string;
  readonly action_digest: string;
  readonly signal_id: string;
  readonly signal_digest: string;
  readonly contract_id: string;
  readonly contract_package_digest: string;
  readonly provider_id: string;
  readonly provider_model: string;
  readonly provider_version: string;
  readonly lifecycle_evidence_digest: string;
  readonly input_digest: string;
  readonly issued_at: string;
  readonly expires_at: string;
  readonly lifecycle_evidence: DecisionSignalAttestationV11LifecycleEvidence;
  readonly signal: DecisionSignalV11;
}

export interface DecisionSignalV11Contract {
  readonly id: string;
  readonly digest: string;
}

export interface DecisionSignalV11ValueVariant1 {
  readonly type: "binary";
  readonly value: boolean;
}

export interface DecisionSignalV11ValueVariant2 {
  readonly type: "choice";
  readonly value: string;
  readonly answer_space_digest: string;
}

export interface DecisionSignalV11ValueVariant3 {
  readonly type: "score";
  readonly value: number;
}

export type DecisionSignalV11ValueVariant4Value = JsonValue;

export interface DecisionSignalV11ValueVariant4 {
  readonly type: "record";
  readonly value: DecisionSignalV11ValueVariant4Value;
}

export type DecisionSignalV11Value = DecisionSignalV11ValueVariant1 | DecisionSignalV11ValueVariant2 | DecisionSignalV11ValueVariant3 | DecisionSignalV11ValueVariant4;

export interface DecisionSignalV11AttemptsItem {
  readonly attempt: number;
  readonly started_at: string;
  readonly completed_at: string;
  readonly outcome: "received" | "timeout" | "error" | "malformed";
}

export interface DecisionSignalV11 {
  readonly schema_version: "1.1";
  readonly tenant_id: string;
  readonly signal_id: string;
  readonly contract: DecisionSignalV11Contract;
  readonly contract_version: number;
  readonly provider_id: string;
  readonly provider_model: string;
  readonly provider_version: string;
  readonly value: DecisionSignalV11Value;
  readonly probability?: number;
  readonly confidence?: number;
  readonly input_digest: string;
  readonly created_at: string;
  readonly expires_at: string;
  readonly verification_state: "unverified" | "calibrated" | "independently_verified";
  readonly attempts: ReadonlyArray<DecisionSignalV11AttemptsItem>;
}

export interface DelegationActionFacts {
  readonly schema_version: "1.0";
  readonly action_id: string;
  readonly action_digest: string;
  readonly action_type: "local.conformance" | "deploy.promote" | "deploy.rollback" | "cloud.resource.delete" | "deploy.create" | "code.merge" | "artifact.publish" | "iam.role.grant" | "database.delete" | "database.write" | "kubernetes.deployment.image.update" | "secret.read" | "code.release";
  readonly resource_id: string;
  readonly environment: string;
  readonly task_ids: ReadonlyArray<string>;
  readonly region?: string;
  readonly mutation_count?: number;
  readonly iam_role_arn?: string;
  readonly iam_principal_arn?: string;
  readonly iam_permissions?: ReadonlyArray<string>;
  readonly iam_resource_arns?: ReadonlyArray<string>;
  readonly secret_purpose?: string;
  readonly secret_version?: string;
  readonly secret_recipient?: string;
  readonly release_tag?: string;
  readonly release_commit_sha?: string;
  readonly release_artifact_digest?: string;
}

export interface DelegationAdminRevokeRequest {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly target_kind: "root" | "grant" | "ceiling";
  readonly target_id: string;
  readonly expected_version: number;
  readonly idempotency_key: string;
}

export interface DelegationAgentCeilingScopeConstraintsItemVariant1 {
  readonly type: "set";
  readonly field: "action_type" | "resource_id" | "task_id" | "environment" | "region";
  readonly values: ReadonlyArray<string>;
}

export interface DelegationAgentCeilingScopeConstraintsItemVariant2 {
  readonly type: "iam_grant";
  readonly role_arns: ReadonlyArray<string>;
  readonly principal_arns: ReadonlyArray<string>;
  readonly permissions: ReadonlyArray<string>;
  readonly resource_arns: ReadonlyArray<string>;
}

export interface DelegationAgentCeilingScopeConstraintsItemVariant3 {
  readonly type: "integer_range";
  readonly field: "spend_minor_units" | "mutation_count" | "uses";
  readonly minimum: number;
  readonly maximum: number;
}

export interface DelegationAgentCeilingScopeConstraintsItemVariant4 {
  readonly type: "required_evidence";
  readonly evidence_type: string;
  readonly trust_classes: ReadonlyArray<"first_party_observed" | "third_party_signed" | "third_party_unsigned" | "agent_asserted" | "human_asserted">;
}

export interface DelegationAgentCeilingScopeConstraintsItemVariant5 {
  readonly type: "secret_read";
  readonly purposes: ReadonlyArray<string>;
  readonly version_ids: ReadonlyArray<string>;
  readonly recipient_principal_ids: ReadonlyArray<string>;
}

export type DelegationAgentCeilingScopeConstraintsItem = DelegationAgentCeilingScopeConstraintsItemVariant1 | DelegationAgentCeilingScopeConstraintsItemVariant2 | DelegationAgentCeilingScopeConstraintsItemVariant3 | DelegationAgentCeilingScopeConstraintsItemVariant4 | DelegationAgentCeilingScopeConstraintsItemVariant5;

export interface DelegationAgentCeilingScope {
  readonly actions: ReadonlyArray<"local.conformance" | "iam.role.grant" | "database.delete" | "database.write" | "secret.read">;
  readonly resources: ReadonlyArray<string>;
  readonly tasks: ReadonlyArray<string>;
  readonly environments: ReadonlyArray<string>;
  readonly constraints: ReadonlyArray<DelegationAgentCeilingScopeConstraintsItem>;
}

export interface DelegationAgentCeiling {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly ceiling_id: string;
  readonly organization_id: string;
  readonly agent_id: string;
  readonly scope: DelegationAgentCeilingScope;
  readonly not_before: string;
  readonly expires_at: string;
}

export interface DelegationCreateRequestAncestryVariant1Grant {
  readonly id: string;
  readonly digest: string;
}

export interface DelegationCreateRequestAncestryVariant1 {
  readonly type: "parent";
  readonly grant: DelegationCreateRequestAncestryVariant1Grant;
}

export interface DelegationCreateRequestAncestryVariant2RootAuthority {
  readonly id: string;
  readonly digest: string;
}

export interface DelegationCreateRequestAncestryVariant2 {
  readonly type: "root";
  readonly root_authority: DelegationCreateRequestAncestryVariant2RootAuthority;
}

export type DelegationCreateRequestAncestry = DelegationCreateRequestAncestryVariant1 | DelegationCreateRequestAncestryVariant2;

export interface DelegationCreateRequestScopeConstraintsItemVariant1 {
  readonly type: "set";
  readonly field: "action_type" | "resource_id" | "task_id" | "environment" | "region";
  readonly values: ReadonlyArray<string>;
}

export interface DelegationCreateRequestScopeConstraintsItemVariant2 {
  readonly type: "iam_grant";
  readonly role_arns: ReadonlyArray<string>;
  readonly principal_arns: ReadonlyArray<string>;
  readonly permissions: ReadonlyArray<string>;
  readonly resource_arns: ReadonlyArray<string>;
}

export interface DelegationCreateRequestScopeConstraintsItemVariant3 {
  readonly type: "integer_range";
  readonly field: "spend_minor_units" | "mutation_count" | "uses";
  readonly minimum: number;
  readonly maximum: number;
}

export interface DelegationCreateRequestScopeConstraintsItemVariant4 {
  readonly type: "required_evidence";
  readonly evidence_type: string;
  readonly trust_classes: ReadonlyArray<"first_party_observed" | "third_party_signed" | "third_party_unsigned" | "agent_asserted" | "human_asserted">;
}

export interface DelegationCreateRequestScopeConstraintsItemVariant5 {
  readonly type: "secret_read";
  readonly purposes: ReadonlyArray<string>;
  readonly version_ids: ReadonlyArray<string>;
  readonly recipient_principal_ids: ReadonlyArray<string>;
}

export type DelegationCreateRequestScopeConstraintsItem = DelegationCreateRequestScopeConstraintsItemVariant1 | DelegationCreateRequestScopeConstraintsItemVariant2 | DelegationCreateRequestScopeConstraintsItemVariant3 | DelegationCreateRequestScopeConstraintsItemVariant4 | DelegationCreateRequestScopeConstraintsItemVariant5;

export interface DelegationCreateRequestScope {
  readonly actions: ReadonlyArray<"local.conformance" | "iam.role.grant" | "database.delete" | "database.write" | "secret.read">;
  readonly resources: ReadonlyArray<string>;
  readonly tasks: ReadonlyArray<string>;
  readonly environments: ReadonlyArray<string>;
  readonly constraints: ReadonlyArray<DelegationCreateRequestScopeConstraintsItem>;
}

export interface DelegationCreateRequest {
  readonly schema_version: "1.0";
  readonly subject_principal_id: string;
  readonly ancestry: DelegationCreateRequestAncestry;
  readonly scope: DelegationCreateRequestScope;
  readonly not_before: string;
  readonly expires_at: string;
  readonly max_uses: number;
  readonly max_depth: number;
  readonly allow_redelegation: boolean;
  readonly idempotency_key: string;
}

export interface DelegationEvent {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly event_id: string;
  readonly principal_id: string;
  readonly operation: "install" | "import" | "revoke" | "inspect" | "validate" | "reserve" | "consume" | "release" | "trust";
  readonly object_id: string;
  readonly version: number;
  readonly delegation_generation: number;
  readonly occurred_at: string;
  readonly action_id?: string;
}

export interface DelegationGrantAncestryVariant1Grant {
  readonly id: string;
  readonly digest: string;
}

export interface DelegationGrantAncestryVariant1 {
  readonly type: "parent";
  readonly grant: DelegationGrantAncestryVariant1Grant;
}

export interface DelegationGrantAncestryVariant2RootAuthority {
  readonly id: string;
  readonly digest: string;
}

export interface DelegationGrantAncestryVariant2 {
  readonly type: "root";
  readonly root_authority: DelegationGrantAncestryVariant2RootAuthority;
}

export type DelegationGrantAncestry = DelegationGrantAncestryVariant1 | DelegationGrantAncestryVariant2;

export interface DelegationGrantScopeConstraintsItemVariant1 {
  readonly type: "set";
  readonly field: "action_type" | "resource_id" | "task_id" | "environment" | "region";
  readonly values: ReadonlyArray<string>;
}

export interface DelegationGrantScopeConstraintsItemVariant2 {
  readonly type: "iam_grant";
  readonly role_arns: ReadonlyArray<string>;
  readonly principal_arns: ReadonlyArray<string>;
  readonly permissions: ReadonlyArray<string>;
  readonly resource_arns: ReadonlyArray<string>;
}

export interface DelegationGrantScopeConstraintsItemVariant3 {
  readonly type: "integer_range";
  readonly field: "spend_minor_units" | "mutation_count" | "uses";
  readonly minimum: number;
  readonly maximum: number;
}

export interface DelegationGrantScopeConstraintsItemVariant4 {
  readonly type: "required_evidence";
  readonly evidence_type: string;
  readonly trust_classes: ReadonlyArray<"first_party_observed" | "third_party_signed" | "third_party_unsigned" | "agent_asserted" | "human_asserted">;
}

export interface DelegationGrantScopeConstraintsItemVariant5 {
  readonly type: "secret_read";
  readonly purposes: ReadonlyArray<string>;
  readonly version_ids: ReadonlyArray<string>;
  readonly recipient_principal_ids: ReadonlyArray<string>;
}

export type DelegationGrantScopeConstraintsItem = DelegationGrantScopeConstraintsItemVariant1 | DelegationGrantScopeConstraintsItemVariant2 | DelegationGrantScopeConstraintsItemVariant3 | DelegationGrantScopeConstraintsItemVariant4 | DelegationGrantScopeConstraintsItemVariant5;

export interface DelegationGrantScope {
  readonly actions: ReadonlyArray<"local.conformance" | "iam.role.grant" | "database.delete" | "database.write" | "secret.read">;
  readonly resources: ReadonlyArray<string>;
  readonly tasks: ReadonlyArray<string>;
  readonly environments: ReadonlyArray<string>;
  readonly constraints: ReadonlyArray<DelegationGrantScopeConstraintsItem>;
}

export interface DelegationGrant {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly kind: "delegation-grant";
  readonly issuer: string;
  readonly algorithm: "Ed25519" | "P256";
  readonly key_id: string;
  readonly issued_at: string;
  readonly grant_id: string;
  readonly issuer_principal_id: string;
  readonly subject_principal_id: string;
  readonly ancestry: DelegationGrantAncestry;
  readonly scope: DelegationGrantScope;
  readonly not_before: string;
  readonly expires_at: string;
  readonly max_uses: number;
  readonly max_depth: number;
  readonly allow_redelegation: boolean;
  readonly nonce: string;
}

export interface DelegationGrantEnvelope {
  readonly payload: DelegationGrant;
  readonly signature: string;
}

export interface DelegationImportRequest {
  readonly schema_version: "1.0";
  readonly envelope: DelegationGrantEnvelope;
  readonly idempotency_key: string;
}

export interface DelegationInspectRequest {
  readonly schema_version: "1.0";
  readonly leaf_id: string;
}

export type DelegationInstallRequestObjectVariant1 = DelegationRootAuthority;

export type DelegationInstallRequestObjectVariant2 = DelegationAgentCeiling;

export type DelegationInstallRequestObject = DelegationInstallRequestObjectVariant1 | DelegationInstallRequestObjectVariant2;

export interface DelegationInstallRequest {
  readonly schema_version: "1.0";
  readonly object: DelegationInstallRequestObject;
  readonly idempotency_key: string;
}

export interface DelegationMutationResult {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly object_id: string;
  readonly digest: string;
  readonly status: "active" | "revoked";
  readonly version: number;
  readonly delegation_generation: number;
  readonly event_id: string;
  readonly envelope?: DelegationGrantEnvelope;
}

export interface DelegationRevokeRequest {
  readonly schema_version: "1.0";
  readonly grant_id: string;
  readonly expected_version: number;
  readonly idempotency_key: string;
}

export interface DelegationRootAuthorityScopeConstraintsItemVariant1 {
  readonly type: "set";
  readonly field: "action_type" | "resource_id" | "task_id" | "environment" | "region";
  readonly values: ReadonlyArray<string>;
}

export interface DelegationRootAuthorityScopeConstraintsItemVariant2 {
  readonly type: "iam_grant";
  readonly role_arns: ReadonlyArray<string>;
  readonly principal_arns: ReadonlyArray<string>;
  readonly permissions: ReadonlyArray<string>;
  readonly resource_arns: ReadonlyArray<string>;
}

export interface DelegationRootAuthorityScopeConstraintsItemVariant3 {
  readonly type: "integer_range";
  readonly field: "spend_minor_units" | "mutation_count" | "uses";
  readonly minimum: number;
  readonly maximum: number;
}

export interface DelegationRootAuthorityScopeConstraintsItemVariant4 {
  readonly type: "required_evidence";
  readonly evidence_type: string;
  readonly trust_classes: ReadonlyArray<"first_party_observed" | "third_party_signed" | "third_party_unsigned" | "agent_asserted" | "human_asserted">;
}

export interface DelegationRootAuthorityScopeConstraintsItemVariant5 {
  readonly type: "secret_read";
  readonly purposes: ReadonlyArray<string>;
  readonly version_ids: ReadonlyArray<string>;
  readonly recipient_principal_ids: ReadonlyArray<string>;
}

export type DelegationRootAuthorityScopeConstraintsItem = DelegationRootAuthorityScopeConstraintsItemVariant1 | DelegationRootAuthorityScopeConstraintsItemVariant2 | DelegationRootAuthorityScopeConstraintsItemVariant3 | DelegationRootAuthorityScopeConstraintsItemVariant4 | DelegationRootAuthorityScopeConstraintsItemVariant5;

export interface DelegationRootAuthorityScope {
  readonly actions: ReadonlyArray<"local.conformance" | "iam.role.grant" | "database.delete" | "database.write" | "secret.read">;
  readonly resources: ReadonlyArray<string>;
  readonly tasks: ReadonlyArray<string>;
  readonly environments: ReadonlyArray<string>;
  readonly constraints: ReadonlyArray<DelegationRootAuthorityScopeConstraintsItem>;
}

export interface DelegationRootAuthority {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly authority_id: string;
  readonly organization_id: string;
  readonly issuer_principal_id: string;
  readonly scope: DelegationRootAuthorityScope;
  readonly not_before: string;
  readonly expires_at: string;
  readonly max_uses: number;
  readonly max_depth: number;
  readonly allow_redelegation: boolean;
  readonly installed_at: string;
}

export interface DelegationServiceRequestVariant1 {
  readonly schema_version: "1.0";
  readonly operation: "create";
  readonly body: DelegationCreateRequest;
}

export interface DelegationServiceRequestVariant2 {
  readonly schema_version: "1.0";
  readonly operation: "import";
  readonly body: DelegationImportRequest;
}

export interface DelegationServiceRequestVariant3 {
  readonly schema_version: "1.0";
  readonly operation: "revoke";
  readonly body: DelegationRevokeRequest;
}

export interface DelegationServiceRequestVariant4 {
  readonly schema_version: "1.0";
  readonly operation: "inspect";
  readonly body: DelegationInspectRequest;
}

export interface DelegationServiceRequestVariant5 {
  readonly schema_version: "1.0";
  readonly operation: "validate";
  readonly body: DelegationValidationRequest;
}

export interface DelegationServiceRequestVariant6 {
  readonly schema_version: "1.0";
  readonly operation: "install";
  readonly body: DelegationInstallRequest;
}

export interface DelegationServiceRequestVariant7 {
  readonly schema_version: "1.0";
  readonly operation: "admin-revoke";
  readonly body: DelegationAdminRevokeRequest;
}

export interface DelegationServiceRequestVariant8 {
  readonly schema_version: "1.0";
  readonly operation: "refresh-trust";
  readonly body: DelegationTrustRequest;
}

export type DelegationServiceRequest = DelegationServiceRequestVariant1 | DelegationServiceRequestVariant2 | DelegationServiceRequestVariant3 | DelegationServiceRequestVariant4 | DelegationServiceRequestVariant5 | DelegationServiceRequestVariant6 | DelegationServiceRequestVariant7 | DelegationServiceRequestVariant8;

export interface DelegationStateTrustRefsItem {
  readonly profile_kind: "identity" | "delegation";
  readonly profile_id: string;
  readonly revision: number;
  readonly key_digest: string;
}

export interface DelegationStateRootRef {
  readonly id: string;
  readonly digest: string;
  readonly version: number;
}

export interface DelegationStateCeilingRef {
  readonly id: string;
  readonly digest: string;
  readonly version: number;
}

export interface DelegationStateChainItem {
  readonly id: string;
  readonly digest: string;
  readonly version: number;
}

export interface DelegationStateEffectiveScopeConstraintsItemVariant1 {
  readonly type: "set";
  readonly field: "action_type" | "resource_id" | "task_id" | "environment" | "region";
  readonly values: ReadonlyArray<string>;
}

export interface DelegationStateEffectiveScopeConstraintsItemVariant2 {
  readonly type: "iam_grant";
  readonly role_arns: ReadonlyArray<string>;
  readonly principal_arns: ReadonlyArray<string>;
  readonly permissions: ReadonlyArray<string>;
  readonly resource_arns: ReadonlyArray<string>;
}

export interface DelegationStateEffectiveScopeConstraintsItemVariant3 {
  readonly type: "integer_range";
  readonly field: "spend_minor_units" | "mutation_count" | "uses";
  readonly minimum: number;
  readonly maximum: number;
}

export interface DelegationStateEffectiveScopeConstraintsItemVariant4 {
  readonly type: "required_evidence";
  readonly evidence_type: string;
  readonly trust_classes: ReadonlyArray<"first_party_observed" | "third_party_signed" | "third_party_unsigned" | "agent_asserted" | "human_asserted">;
}

export interface DelegationStateEffectiveScopeConstraintsItemVariant5 {
  readonly type: "secret_read";
  readonly purposes: ReadonlyArray<string>;
  readonly version_ids: ReadonlyArray<string>;
  readonly recipient_principal_ids: ReadonlyArray<string>;
}

export type DelegationStateEffectiveScopeConstraintsItem = DelegationStateEffectiveScopeConstraintsItemVariant1 | DelegationStateEffectiveScopeConstraintsItemVariant2 | DelegationStateEffectiveScopeConstraintsItemVariant3 | DelegationStateEffectiveScopeConstraintsItemVariant4 | DelegationStateEffectiveScopeConstraintsItemVariant5;

export interface DelegationStateEffectiveScope {
  readonly actions: ReadonlyArray<"local.conformance" | "iam.role.grant" | "database.delete" | "database.write" | "secret.read">;
  readonly resources: ReadonlyArray<string>;
  readonly tasks: ReadonlyArray<string>;
  readonly environments: ReadonlyArray<string>;
  readonly constraints: ReadonlyArray<DelegationStateEffectiveScopeConstraintsItem>;
}

export interface DelegationStateObligationsItemVariant1 {
  readonly type: "set";
  readonly field: "action_type" | "resource_id" | "task_id" | "environment" | "region";
  readonly values: ReadonlyArray<string>;
}

export interface DelegationStateObligationsItemVariant2 {
  readonly type: "iam_grant";
  readonly role_arns: ReadonlyArray<string>;
  readonly principal_arns: ReadonlyArray<string>;
  readonly permissions: ReadonlyArray<string>;
  readonly resource_arns: ReadonlyArray<string>;
}

export interface DelegationStateObligationsItemVariant3 {
  readonly type: "integer_range";
  readonly field: "spend_minor_units" | "mutation_count" | "uses";
  readonly minimum: number;
  readonly maximum: number;
}

export interface DelegationStateObligationsItemVariant4 {
  readonly type: "required_evidence";
  readonly evidence_type: string;
  readonly trust_classes: ReadonlyArray<"first_party_observed" | "third_party_signed" | "third_party_unsigned" | "agent_asserted" | "human_asserted">;
}

export interface DelegationStateObligationsItemVariant5 {
  readonly type: "secret_read";
  readonly purposes: ReadonlyArray<string>;
  readonly version_ids: ReadonlyArray<string>;
  readonly recipient_principal_ids: ReadonlyArray<string>;
}

export type DelegationStateObligationsItem = DelegationStateObligationsItemVariant1 | DelegationStateObligationsItemVariant2 | DelegationStateObligationsItemVariant3 | DelegationStateObligationsItemVariant4 | DelegationStateObligationsItemVariant5;

export interface DelegationState {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly organization_id: string;
  readonly principal_id: string;
  readonly agent_id: string;
  readonly instance_id: string;
  readonly identity_generation: number;
  readonly delegation_generation: number;
  readonly trust_refs: ReadonlyArray<DelegationStateTrustRefsItem>;
  readonly root_ref: DelegationStateRootRef;
  readonly ceiling_ref: DelegationStateCeilingRef;
  readonly chain: ReadonlyArray<DelegationStateChainItem>;
  readonly effective_scope: DelegationStateEffectiveScope;
  readonly valid_until: string;
  readonly obligations: ReadonlyArray<DelegationStateObligationsItem>;
}

export interface DelegationTrustRequest {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly expected_revision: number;
}

export interface DelegationValidationRequest {
  readonly schema_version: "1.0";
  readonly leaf_id: string;
  readonly facts: DelegationActionFacts;
  readonly expected_state_digest?: string;
}

export interface DelegationValidationResult {
  readonly schema_version: "1.0";
  readonly status: "VALID";
  readonly tenant_id: string;
  readonly action_id: string;
  readonly state_digest: string;
  readonly snapshot: DelegationState;
}

export interface ErrorError {
  readonly code: string;
  readonly message: string;
  readonly request_id: string;
  readonly retryable: boolean;
}

export interface Error {
  readonly error: ErrorError;
}

export interface EvaluateRequest {
  readonly schema_version: "1.0";
  readonly idempotency_key: string;
}

export interface EventRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface Event {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly event_id: string;
  readonly action_id: string;
  readonly action_version: number;
  readonly event_type: "action.proposed" | "action.normalizing" | "action.evaluating" | "action.rejected" | "action.decided" | "action.reevaluated" | "action.normalized" | "action.evaluated" | "execution.claimed" | "execution.admitted" | "execution.completed" | "reconciliation.completed" | "receipt.signed" | "receipt.committed";
  readonly occurred_at: string;
  readonly refs: ReadonlyArray<EventRefsItem>;
}

export interface EventsResponse {
  readonly schema_version: "1.0";
  readonly events: ReadonlyArray<Event>;
  readonly next_cursor?: string;
}

export interface EvidenceRecordRelatedArtifactsItem {
  readonly id: string;
  readonly digest: string;
}

export interface EvidenceRecord {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly kind: "evidence-record";
  readonly issuer: string;
  readonly algorithm: "Ed25519" | "P256";
  readonly key_id: string;
  readonly issued_at: string;
  readonly evidence_id: string;
  readonly type: string;
  readonly source_id: string;
  readonly collector_identity: string;
  readonly trust_class: "first_party_observed" | "third_party_signed" | "third_party_unsigned" | "agent_asserted" | "human_asserted";
  readonly observed_at: string;
  readonly collected_at: string;
  readonly expires_at: string;
  readonly content_digest: string;
  readonly object_ref: string;
  readonly related_actions: ReadonlyArray<string>;
  readonly related_tasks: ReadonlyArray<string>;
  readonly related_artifacts: ReadonlyArray<EvidenceRecordRelatedArtifactsItem>;
}

export interface EvidenceRecordEnvelope {
  readonly payload: EvidenceRecord;
  readonly signature: string;
}

export interface ExecuteRequest {
  readonly schema_version: "1.0";
  readonly idempotency_key: string;
}

export interface ExecutionAdmission {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly kind: "execution-admission";
  readonly issuer: string;
  readonly algorithm: "Ed25519" | "P256";
  readonly key_id: string;
  readonly issued_at: string;
  readonly authorization_id: string;
  readonly action_id: string;
  readonly action_digest: string;
  readonly decision_id: string;
  readonly decision_digest: string;
  readonly adapter_id: string;
  readonly adapter_version: string;
  readonly allowed_target_digest: string;
  readonly precondition_digest: string;
  readonly dispatch_generation: number;
  readonly fence: number;
  readonly allowed_uses: 1;
  readonly audience: string;
  readonly expires_at: string;
  readonly nonce: string;
  readonly admission_id: string;
  readonly request_id: string;
  readonly admitted_at: string;
  readonly admitted_generation: number;
  readonly consumed_permit: true;
}

export interface ExecutionAdmissionEnvelope {
  readonly payload: ExecutionAdmission;
  readonly signature: string;
}

export interface ExecutionAuthorization {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly kind: "execution-authorization";
  readonly issuer: string;
  readonly algorithm: "Ed25519" | "P256";
  readonly key_id: string;
  readonly issued_at: string;
  readonly authorization_id: string;
  readonly action_id: string;
  readonly action_digest: string;
  readonly decision_id: string;
  readonly decision_digest: string;
  readonly adapter_id: string;
  readonly adapter_version: string;
  readonly allowed_target_digest: string;
  readonly precondition_digest: string;
  readonly dispatch_generation: number;
  readonly fence: number;
  readonly allowed_uses: 1;
  readonly audience: string;
  readonly expires_at: string;
  readonly nonce: string;
}

export interface ExecutionAuthorizationEnvelope {
  readonly payload: ExecutionAuthorization;
  readonly signature: string;
}

export interface ExecutionReceiptPreState {
  readonly id: string;
  readonly digest: string;
}

export interface ExecutionReceiptPostState {
  readonly id: string;
  readonly digest: string;
}

export interface ExecutionReceiptRawResultEvidence {
  readonly id: string;
  readonly digest: string;
}

export interface ExecutionReceiptDelegationRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ExecutionReceiptApprovalRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ExecutionReceiptPreviousReceipt {
  readonly id: string;
  readonly digest: string;
}

export interface ExecutionReceipt {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly kind: "execution-receipt";
  readonly issuer: string;
  readonly algorithm: "Ed25519" | "P256";
  readonly key_id: string;
  readonly issued_at: string;
  readonly receipt_id: string;
  readonly action_id: string;
  readonly action_digest: string;
  readonly decision_id: string;
  readonly decision_digest: string;
  readonly adapter_id: string;
  readonly adapter_version: string;
  readonly actual_capability: "L0" | "L1" | "L2" | "L3" | "L4";
  readonly execution_status: "NOT_STARTED" | "CLAIMED" | "DISPATCHING" | "IN_PROGRESS" | "EXECUTED" | "EXECUTION_FAILED" | "OUTCOME_UNKNOWN";
  readonly reconciliation_status: "NOT_STARTED" | "IN_PROGRESS" | "VERIFIED" | "DRIFT_DETECTED" | "RECONCILIATION_FAILED" | "INDETERMINATE";
  readonly pre_state?: ExecutionReceiptPreState;
  readonly post_state?: ExecutionReceiptPostState;
  readonly raw_result_evidence?: ExecutionReceiptRawResultEvidence;
  readonly reason_codes: ReadonlyArray<"IDENTITY_UNVERIFIED" | "AGENT_REVOKED" | "DELEGATION_MISSING" | "DELEGATION_EXPIRED" | "DELEGATION_SCOPE_VIOLATION" | "DELEGATION_DEPTH_EXCEEDED" | "POLICY_DENIED" | "POLICY_UNAVAILABLE" | "POLICY_INVALID" | "EVIDENCE_MISSING" | "EVIDENCE_STALE" | "SIGNAL_REQUIRED" | "SIGNAL_UNAVAILABLE" | "SIGNAL_DISAGREEMENT" | "APPROVAL_REQUIRED" | "APPROVAL_EXPIRED" | "APPROVAL_DENIED" | "ACTION_CHANGED" | "ARTIFACT_MISMATCH" | "RESOURCE_CHANGED" | "EXECUTION_FAILED" | "RECONCILIATION_FAILED" | "DRIFT_DETECTED" | "SIGNATURE_INVALID" | "REPLAY_DETECTED" | "SECRET_SOURCE_ACCESSED" | "SECRET_RELEASE_CLAIMED" | "SECRET_DELIVERY_NOT_ATTESTED">;
  readonly principal_id: string;
  readonly agent_id?: string;
  readonly agent_instance_id?: string;
  readonly delegation_refs: ReadonlyArray<ExecutionReceiptDelegationRefsItem>;
  readonly delegation_digest: string;
  readonly policy_bundle_digest: string;
  readonly approval_refs: ReadonlyArray<ExecutionReceiptApprovalRefsItem>;
  readonly evidence_root: string;
  readonly assurance: "OBSERVE_ONLY" | "ADVISORY" | "PRE_EXECUTION_GATE" | "SDK_GATED" | "MANAGED_EXECUTION" | "MANAGED_EXECUTION_WITH_RECONCILIATION";
  readonly previous_receipt?: ExecutionReceiptPreviousReceipt;
}

export interface ExecutionReceiptEnvelope {
  readonly payload: ExecutionReceipt;
  readonly signature: string;
}

export interface ExecutionRecordPreState {
  readonly id: string;
  readonly digest: string;
}

export interface ExecutionRecordPostState {
  readonly id: string;
  readonly digest: string;
}

export interface ExecutionRecordRawResultEvidence {
  readonly id: string;
  readonly digest: string;
}

export interface ExecutionRecord {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly execution_id: string;
  readonly action_id: string;
  readonly action_digest: string;
  readonly decision_id: string;
  readonly decision_digest: string;
  readonly adapter_id: string;
  readonly adapter_version: string;
  readonly actual_capability: "L0" | "L1" | "L2" | "L3" | "L4";
  readonly execution_status: "NOT_STARTED" | "CLAIMED" | "DISPATCHING" | "IN_PROGRESS" | "EXECUTED" | "EXECUTION_FAILED" | "OUTCOME_UNKNOWN";
  readonly reconciliation_status: "NOT_STARTED" | "IN_PROGRESS" | "VERIFIED" | "DRIFT_DETECTED" | "RECONCILIATION_FAILED" | "INDETERMINATE";
  readonly pre_state?: ExecutionRecordPreState;
  readonly post_state?: ExecutionRecordPostState;
  readonly raw_result_evidence?: ExecutionRecordRawResultEvidence;
  readonly reason_codes: ReadonlyArray<"IDENTITY_UNVERIFIED" | "AGENT_REVOKED" | "DELEGATION_MISSING" | "DELEGATION_EXPIRED" | "DELEGATION_SCOPE_VIOLATION" | "DELEGATION_DEPTH_EXCEEDED" | "POLICY_DENIED" | "POLICY_UNAVAILABLE" | "POLICY_INVALID" | "EVIDENCE_MISSING" | "EVIDENCE_STALE" | "SIGNAL_REQUIRED" | "SIGNAL_UNAVAILABLE" | "SIGNAL_DISAGREEMENT" | "APPROVAL_REQUIRED" | "APPROVAL_EXPIRED" | "APPROVAL_DENIED" | "ACTION_CHANGED" | "ARTIFACT_MISMATCH" | "RESOURCE_CHANGED" | "EXECUTION_FAILED" | "RECONCILIATION_FAILED" | "DRIFT_DETECTED" | "SIGNATURE_INVALID" | "REPLAY_DETECTED" | "SECRET_SOURCE_ACCESSED" | "SECRET_RELEASE_CLAIMED" | "SECRET_DELIVERY_NOT_ATTESTED">;
  readonly claim_id: string;
  readonly idempotency_key: string;
  readonly target_operation_id?: string;
  readonly started_at?: string;
  readonly completed_at?: string;
}

export interface ExternalExecutionRequestEvidenceRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface ExternalExecutionRequest {
  readonly schema_version: "1.0";
  readonly idempotency_key: string;
  readonly result: "SUCCEEDED" | "FAILED" | "PARTIAL" | "CANCELLED" | "UNKNOWN";
  readonly evidence_refs: ReadonlyArray<ExternalExecutionRequestEvidenceRefsItem>;
  readonly assurance: "SDK_GATED";
}

export interface IdentityCredential {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly credential_id: string;
  readonly binding_id: string;
  readonly expires_at: string;
  readonly status: "active" | "revoked";
  readonly version: number;
}

export interface IdentityCredentialRevocation {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly expected_version: number;
  readonly idempotency_key: string;
  readonly organization_id?: string;
  readonly principal_id?: string;
  readonly agent_id?: string;
  readonly agent_instance_id?: string;
}

export interface IdentityEnrollment {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly expected_generation: number;
  readonly organization: Organization;
  readonly owner: Principal;
  readonly principal: Principal;
  readonly agent: AgentIdentity;
  readonly instance: AgentInstance;
  readonly binding: WorkloadBinding;
  readonly idempotency_key: string;
}

export interface IdentityEnrollmentResult {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly event_id: string;
  readonly identity_generation: number;
  readonly binding_id: string;
  readonly instance_id: string;
}

export interface IdentityEvent {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly event_id: string;
  readonly actor_id: string;
  readonly object_id: string;
  readonly version: number;
  readonly identity_generation: number;
  readonly operation: "enroll" | "authenticate" | "read" | "revoke";
  readonly occurred_at: string;
  readonly request_id: string;
}

export interface IdentityHints {
  readonly schema_version: "1.0";
  readonly tenant_id?: string;
  readonly organization_id?: string;
  readonly principal_id?: string;
  readonly agent_id?: string;
  readonly agent_instance_id?: string;
}

export interface IdentityProjection {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly organization_id: string;
  readonly principal_id: string;
  readonly agent_id: string;
  readonly instance_id: string;
  readonly owner_principal_id: string;
  readonly credential_id: string;
  readonly valid_until: string;
}

export interface IdentityRevocationRequest {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly target_kind: "tenant" | "principal" | "agent" | "instance" | "binding" | "credential";
  readonly target_id: string;
  readonly expected_version: number;
  readonly idempotency_key: string;
}

export interface IdentityRevocationResult {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly event_id: string;
  readonly target_kind: "tenant" | "principal" | "agent" | "instance" | "binding" | "credential";
  readonly target_id: string;
  readonly version: number;
  readonly identity_generation: number;
}

export interface IdentityServiceRequestVariant1 {
  readonly schema_version: "1.0";
  readonly operation: "identity";
  readonly body: IdentityHints;
}

export interface IdentityServiceRequestVariant2 {
  readonly schema_version: "1.0";
  readonly operation: "enroll";
  readonly body: IdentityEnrollment;
}

export interface IdentityServiceRequestVariant3 {
  readonly schema_version: "1.0";
  readonly operation: "revoke";
  readonly body: IdentityRevocationRequest;
}

export interface IdentityServiceRequestVariant4Body {
  readonly expected_revision: number;
}

export interface IdentityServiceRequestVariant4 {
  readonly schema_version: "1.0";
  readonly operation: "refresh-trust";
  readonly body: IdentityServiceRequestVariant4Body;
}

export interface IdentityServiceRequestVariant5 {
  readonly schema_version: "1.0";
  readonly operation: "revoke-assertion";
  readonly body: IdentityCredentialRevocation;
}

export type IdentityServiceRequest = IdentityServiceRequestVariant1 | IdentityServiceRequestVariant2 | IdentityServiceRequestVariant3 | IdentityServiceRequestVariant4 | IdentityServiceRequestVariant5;

export interface IdentityTrustResult {
  readonly revision: number;
}

export interface InclusionProof {
  readonly log_id: string;
  readonly tree_size: number;
  readonly leaf_index: number;
  readonly siblings: ReadonlyArray<string>;
}

export interface KeyHistoryKeysItem {
  readonly key_id: string;
  readonly algorithm: "Ed25519" | "P256";
  readonly public_key: string;
  readonly not_before: string;
  readonly not_after: string;
  readonly retired_at?: string;
  readonly invalid_from?: string;
  readonly entire_history_invalid: boolean;
}

export interface KeyHistory {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly issuer: string;
  readonly purpose: "action-intent" | "delegation-grant" | "policy-bundle" | "policy-activation" | "policy-decision" | "decision-evaluation" | "approval-record" | "execution-authorization" | "execution-admission" | "evidence-record" | "execution-receipt" | "log-checkpoint";
  readonly keys: ReadonlyArray<KeyHistoryKeysItem>;
}

export interface LogCheckpoint {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly kind: "log-checkpoint";
  readonly issuer: string;
  readonly algorithm: "Ed25519" | "P256";
  readonly key_id: string;
  readonly issued_at: string;
  readonly log_id: string;
  readonly tree_size: number;
  readonly root_hash: string;
  readonly timestamp: string;
}

export interface LogCheckpointEnvelope {
  readonly payload: LogCheckpoint;
  readonly signature: string;
}

export interface ObservedStateEvidenceRef {
  readonly id: string;
  readonly digest: string;
}

export interface ObservedState {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly observation_id: string;
  readonly action_id: string;
  readonly desired_state_digest: string;
  readonly observed_state_digest: string;
  readonly observer_identity: string;
  readonly trust_class: "first_party_observed" | "third_party_signed" | "third_party_unsigned" | "agent_asserted" | "human_asserted";
  readonly observed_at: string;
  readonly collected_at: string;
  readonly evidence_ref: ObservedStateEvidenceRef;
  readonly resource_version?: string;
}

export interface OperationResponse {
  readonly schema_version: "1.0";
  readonly action_id: string;
  readonly operation_id: string;
  readonly state: ActionState;
}

export interface Organization {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly organization_id: string;
  readonly status: "active" | "suspended" | "revoked";
  readonly version: number;
}

export interface PolicyActivationReviewEvidenceItem {
  readonly id: string;
  readonly digest: string;
}

export interface PolicyActivation {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly kind: "policy-activation";
  readonly issuer: string;
  readonly algorithm: "Ed25519" | "P256";
  readonly key_id: string;
  readonly issued_at: string;
  readonly activation_id: string;
  readonly bundle_digest: string;
  readonly generation: number;
  readonly actor_principal_id: string;
  readonly review_evidence: ReadonlyArray<PolicyActivationReviewEvidenceItem>;
}

export interface PolicyActivationEnvelope {
  readonly payload: PolicyActivation;
  readonly signature: string;
}

export interface PolicyBundleRulesItem {
  readonly path: string;
  readonly content_digest: string;
}

export interface PolicyBundleRequiredSignalsItem {
  readonly id: string;
  readonly digest: string;
}

export interface PolicyBundleBudgets {
  readonly decision_ttl_ms: number;
  readonly approval_ttl_ms: number;
  readonly evidence_ttl_ms: number;
  readonly signal_ttl_ms: number;
  readonly provider_deadline_ms: number;
  readonly max_attempts: number;
  readonly convergence_deadline_ms: number;
  readonly allowed_clock_skew_ms: number;
}

export interface PolicyBundle {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly kind: "policy-bundle";
  readonly issuer: string;
  readonly algorithm: "Ed25519" | "P256";
  readonly key_id: string;
  readonly issued_at: string;
  readonly bundle_id: string;
  readonly bundle_version: number;
  readonly engine: "OPA" | "Cedar";
  readonly engine_version: string;
  readonly language_version: string;
  readonly schema_versions: ReadonlyArray<"1.0">;
  readonly rules: ReadonlyArray<PolicyBundleRulesItem>;
  readonly required_facts: ReadonlyArray<string>;
  readonly required_signals: ReadonlyArray<PolicyBundleRequiredSignalsItem>;
  readonly required_approvals: ReadonlyArray<string>;
  readonly budgets: PolicyBundleBudgets;
}

export interface PolicyBundleEnvelope {
  readonly payload: PolicyBundle;
  readonly signature: string;
}

export interface PolicyDecisionSignalRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface PolicyDecisionRequiredObligationsItemVariant1 {
  readonly type: "set";
  readonly field: "action_type" | "resource_id" | "task_id" | "environment" | "region";
  readonly values: ReadonlyArray<string>;
}

export interface PolicyDecisionRequiredObligationsItemVariant2 {
  readonly type: "iam_grant";
  readonly role_arns: ReadonlyArray<string>;
  readonly principal_arns: ReadonlyArray<string>;
  readonly permissions: ReadonlyArray<string>;
  readonly resource_arns: ReadonlyArray<string>;
}

export interface PolicyDecisionRequiredObligationsItemVariant3 {
  readonly type: "integer_range";
  readonly field: "spend_minor_units" | "mutation_count" | "uses";
  readonly minimum: number;
  readonly maximum: number;
}

export interface PolicyDecisionRequiredObligationsItemVariant4 {
  readonly type: "required_evidence";
  readonly evidence_type: string;
  readonly trust_classes: ReadonlyArray<"first_party_observed" | "third_party_signed" | "third_party_unsigned" | "agent_asserted" | "human_asserted">;
}

export interface PolicyDecisionRequiredObligationsItemVariant5 {
  readonly type: "secret_read";
  readonly purposes: ReadonlyArray<string>;
  readonly version_ids: ReadonlyArray<string>;
  readonly recipient_principal_ids: ReadonlyArray<string>;
}

export type PolicyDecisionRequiredObligationsItem = PolicyDecisionRequiredObligationsItemVariant1 | PolicyDecisionRequiredObligationsItemVariant2 | PolicyDecisionRequiredObligationsItemVariant3 | PolicyDecisionRequiredObligationsItemVariant4 | PolicyDecisionRequiredObligationsItemVariant5;

export interface PolicyDecision {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly kind: "policy-decision";
  readonly issuer: string;
  readonly algorithm: "Ed25519" | "P256";
  readonly key_id: string;
  readonly issued_at: string;
  readonly decision_id: string;
  readonly action_id: string;
  readonly action_digest: string;
  readonly principal_id: string;
  readonly agent_id?: string;
  readonly agent_instance_id?: string;
  readonly policy_bundle_digest: string;
  readonly activation_generation: number;
  readonly delegation_state_digest: string;
  readonly delegation_generation: number;
  readonly evidence_root: string;
  readonly signal_refs: ReadonlyArray<PolicyDecisionSignalRefsItem>;
  readonly outcome: "ALLOW" | "DENY" | "REQUIRE_APPROVAL" | "REQUIRE_VERIFICATION" | "DEFER" | "ERROR_FAIL_CLOSED";
  readonly reason_codes: ReadonlyArray<"IDENTITY_UNVERIFIED" | "AGENT_REVOKED" | "DELEGATION_MISSING" | "DELEGATION_EXPIRED" | "DELEGATION_SCOPE_VIOLATION" | "DELEGATION_DEPTH_EXCEEDED" | "POLICY_DENIED" | "POLICY_UNAVAILABLE" | "POLICY_INVALID" | "EVIDENCE_MISSING" | "EVIDENCE_STALE" | "SIGNAL_REQUIRED" | "SIGNAL_UNAVAILABLE" | "SIGNAL_DISAGREEMENT" | "APPROVAL_REQUIRED" | "APPROVAL_EXPIRED" | "APPROVAL_DENIED" | "ACTION_CHANGED" | "ARTIFACT_MISMATCH" | "RESOURCE_CHANGED" | "EXECUTION_FAILED" | "RECONCILIATION_FAILED" | "DRIFT_DETECTED" | "SIGNATURE_INVALID" | "REPLAY_DETECTED" | "SECRET_SOURCE_ACCESSED" | "SECRET_RELEASE_CLAIMED" | "SECRET_DELIVERY_NOT_ATTESTED">;
  readonly matched_rules: ReadonlyArray<string>;
  readonly required_obligations: ReadonlyArray<PolicyDecisionRequiredObligationsItem>;
  readonly risk_tier: "R0" | "R1" | "R2" | "R3" | "R4";
  readonly expires_at: string;
  readonly nonce: string;
}

export interface PolicyDecisionEnvelope {
  readonly payload: PolicyDecision;
  readonly signature: string;
}

export interface PostgresNormalizationRequestNativeRequest {
  readonly sql: string;
}

export interface PostgresNormalizationRequestDelegationChainItem {
  readonly id: string;
  readonly digest: string;
}

export interface PostgresNormalizationRequestTaskRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface PostgresNormalizationRequestArtifactRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface PostgresNormalizationRequestContextRefsItem {
  readonly id: string;
  readonly digest: string;
}

export interface PostgresNormalizationRequest {
  readonly idempotency_key: string;
  readonly native_request: PostgresNormalizationRequestNativeRequest;
  readonly delegation_chain: ReadonlyArray<PostgresNormalizationRequestDelegationChainItem>;
  readonly task_refs: ReadonlyArray<PostgresNormalizationRequestTaskRefsItem>;
  readonly artifact_refs: ReadonlyArray<PostgresNormalizationRequestArtifactRefsItem>;
  readonly context_refs: ReadonlyArray<PostgresNormalizationRequestContextRefsItem>;
}

export interface Principal {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly organization_id: string;
  readonly principal_id: string;
  readonly principal_type: "human" | "service" | "agent";
  readonly status: "active" | "suspended" | "revoked";
  readonly display_name?: string;
}

export interface ReceiptBundle {
  readonly schema_version: "1.0";
  readonly receipt: ExecutionReceiptEnvelope;
  readonly action?: ActionIntent;
  readonly decision?: PolicyDecisionEnvelope;
  readonly policy?: PolicyBundleEnvelope;
  readonly evidence?: ReadonlyArray<EvidenceRecordEnvelope>;
  readonly delegations?: ReadonlyArray<DelegationGrantEnvelope>;
  readonly approvals?: ReadonlyArray<ApprovalRecordEnvelope>;
  readonly checkpoint?: LogCheckpointEnvelope;
  readonly inclusion?: InclusionProof;
  readonly consistency?: ConsistencyProof;
  readonly key_history?: ReadonlyArray<KeyHistory>;
}

export interface ReceiptBundleV11 {
  readonly schema_version: "1.1";
  readonly receipt: ExecutionReceiptEnvelope;
  readonly action?: ActionIntent;
  readonly decision?: PolicyDecisionEnvelope;
  readonly policy?: PolicyBundleEnvelope;
  readonly signal_evidence?: ReadonlyArray<DecisionSignalAttestationV11>;
  readonly evidence?: ReadonlyArray<EvidenceRecordEnvelope>;
  readonly delegations?: ReadonlyArray<DelegationGrantEnvelope>;
  readonly approvals?: ReadonlyArray<ApprovalRecordEnvelope>;
  readonly checkpoint?: LogCheckpointEnvelope;
  readonly inclusion?: InclusionProof;
  readonly consistency?: ConsistencyProof;
  readonly key_history?: ReadonlyArray<KeyHistory>;
}

export interface ReceiptResponseVariant1 {
  readonly schema_version: "1.0";
  readonly status: "PENDING";
  readonly action_id: string;
  readonly state: ActionState;
}

export interface ReceiptResponseVariant2 {
  readonly schema_version: "1.0";
  readonly status: "AVAILABLE";
  readonly action_id: string;
  readonly bundle: ReceiptBundle;
}

export type ReceiptResponse = ReceiptResponseVariant1 | ReceiptResponseVariant2;

export interface ReconciliationResultBefore {
  readonly id: string;
  readonly digest: string;
}

export interface ReconciliationResultAfter {
  readonly id: string;
  readonly digest: string;
}

export interface ReconciliationResult {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly reconciliation_id: string;
  readonly action_id: string;
  readonly desired_state_digest: string;
  readonly observed_state_digest?: string;
  readonly status: "VERIFIED" | "DRIFT_DETECTED" | "RECONCILIATION_FAILED" | "INDETERMINATE";
  readonly before?: ReconciliationResultBefore;
  readonly after?: ReconciliationResultAfter;
  readonly observer_identity: string;
  readonly reason_codes: ReadonlyArray<"IDENTITY_UNVERIFIED" | "AGENT_REVOKED" | "DELEGATION_MISSING" | "DELEGATION_EXPIRED" | "DELEGATION_SCOPE_VIOLATION" | "DELEGATION_DEPTH_EXCEEDED" | "POLICY_DENIED" | "POLICY_UNAVAILABLE" | "POLICY_INVALID" | "EVIDENCE_MISSING" | "EVIDENCE_STALE" | "SIGNAL_REQUIRED" | "SIGNAL_UNAVAILABLE" | "SIGNAL_DISAGREEMENT" | "APPROVAL_REQUIRED" | "APPROVAL_EXPIRED" | "APPROVAL_DENIED" | "ACTION_CHANGED" | "ARTIFACT_MISMATCH" | "RESOURCE_CHANGED" | "EXECUTION_FAILED" | "RECONCILIATION_FAILED" | "DRIFT_DETECTED" | "SIGNATURE_INVALID" | "REPLAY_DETECTED" | "SECRET_SOURCE_ACCESSED" | "SECRET_RELEASE_CLAIMED" | "SECRET_DELIVERY_NOT_ATTESTED">;
  readonly completed_at: string;
}

export type TaskReferenceRequestDocument = JsonValue;

export interface TaskReferenceRequest {
  readonly schema_version: "1.0";
  readonly task_id: string;
  readonly document: TaskReferenceRequestDocument;
}

export interface TaskReferenceResult {
  readonly content_digest: string;
  readonly evidence_id: string;
  readonly trust_class: "agent_asserted";
}

export interface Tenant {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly status: "active" | "suspended" | "revoked";
  readonly identity_generation: number;
  readonly version: number;
}

export interface VerificationResultChecks {
  readonly schema: "PASS" | "FAIL" | "NOT_PROVIDED" | "NOT_REQUIRED" | "UNAVAILABLE";
  readonly signature: "PASS" | "FAIL" | "NOT_PROVIDED" | "NOT_REQUIRED" | "UNAVAILABLE";
  readonly issuer_at_issuance: "PASS" | "FAIL" | "NOT_PROVIDED" | "NOT_REQUIRED" | "UNAVAILABLE";
  readonly transparency: "PASS" | "FAIL" | "NOT_PROVIDED" | "NOT_REQUIRED" | "UNAVAILABLE";
  readonly policy_digest: "PASS" | "FAIL" | "NOT_PROVIDED" | "NOT_REQUIRED" | "UNAVAILABLE";
  readonly action_digest: "PASS" | "FAIL" | "NOT_PROVIDED" | "NOT_REQUIRED" | "UNAVAILABLE";
  readonly evidence_root: "PASS" | "FAIL" | "NOT_PROVIDED" | "NOT_REQUIRED" | "UNAVAILABLE";
}

export interface VerificationResult {
  readonly schema_version: "1.0";
  readonly status: "VERIFIED_UNDER_POLICY" | "INVALID" | "INCOMPLETE" | "UNSUPPORTED";
  readonly checks: VerificationResultChecks;
  readonly assurance?: "OBSERVE_ONLY" | "ADVISORY" | "PRE_EXECUTION_GATE" | "SDK_GATED" | "MANAGED_EXECUTION" | "MANAGED_EXECUTION_WITH_RECONCILIATION";
  readonly execution_status?: "NOT_STARTED" | "CLAIMED" | "DISPATCHING" | "IN_PROGRESS" | "EXECUTED" | "EXECUTION_FAILED" | "OUTCOME_UNKNOWN";
  readonly reconciliation_status?: "NOT_STARTED" | "IN_PROGRESS" | "VERIFIED" | "DRIFT_DETECTED" | "RECONCILIATION_FAILED" | "INDETERMINATE";
  readonly diagnostic_codes: ReadonlyArray<string>;
}

export type VerificationResultUnionVariant1 = VerificationResult;

export type VerificationResultUnionVariant2 = VerificationResultV11;

export type VerificationResultUnion = VerificationResultUnionVariant1 | VerificationResultUnionVariant2;

export interface VerificationResultV11Checks {
  readonly schema: "PASS" | "FAIL" | "NOT_PROVIDED" | "NOT_REQUIRED" | "UNAVAILABLE";
  readonly signature: "PASS" | "FAIL" | "NOT_PROVIDED" | "NOT_REQUIRED" | "UNAVAILABLE";
  readonly issuer_at_issuance: "PASS" | "FAIL" | "NOT_PROVIDED" | "NOT_REQUIRED" | "UNAVAILABLE";
  readonly transparency: "PASS" | "FAIL" | "NOT_PROVIDED" | "NOT_REQUIRED" | "UNAVAILABLE";
  readonly policy_digest: "PASS" | "FAIL" | "NOT_PROVIDED" | "NOT_REQUIRED" | "UNAVAILABLE";
  readonly action_digest: "PASS" | "FAIL" | "NOT_PROVIDED" | "NOT_REQUIRED" | "UNAVAILABLE";
  readonly evidence_root: "PASS" | "FAIL" | "NOT_PROVIDED" | "NOT_REQUIRED" | "UNAVAILABLE";
  readonly signals: "PASS" | "FAIL" | "NOT_PROVIDED" | "NOT_REQUIRED" | "UNAVAILABLE";
}

export interface VerificationResultV11 {
  readonly schema_version: "1.1";
  readonly status: "VERIFIED_UNDER_POLICY" | "INVALID" | "INCOMPLETE" | "UNSUPPORTED";
  readonly checks: VerificationResultV11Checks;
  readonly assurance?: "OBSERVE_ONLY" | "ADVISORY" | "PRE_EXECUTION_GATE" | "SDK_GATED" | "MANAGED_EXECUTION" | "MANAGED_EXECUTION_WITH_RECONCILIATION";
  readonly execution_status?: "NOT_STARTED" | "CLAIMED" | "DISPATCHING" | "IN_PROGRESS" | "EXECUTED" | "EXECUTION_FAILED" | "OUTCOME_UNKNOWN";
  readonly reconciliation_status?: "NOT_STARTED" | "IN_PROGRESS" | "VERIFIED" | "DRIFT_DETECTED" | "RECONCILIATION_FAILED" | "INDETERMINATE";
  readonly diagnostic_codes: ReadonlyArray<string>;
}

export interface WorkloadBinding {
  readonly schema_version: "1.0";
  readonly tenant_id: string;
  readonly organization_id: string;
  readonly principal_id: string;
  readonly agent_id: string;
  readonly instance_id: string;
  readonly binding_id: string;
  readonly issuer: string;
  readonly subject: string;
  readonly external_run_id: string;
  readonly audience: string;
  readonly purpose: "workload";
  readonly not_before: string;
  readonly expires_at: string;
  readonly status: "active" | "suspended" | "revoked";
  readonly version: number;
}
