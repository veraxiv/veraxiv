# Generated; static wire models, not validation or authorization.
from __future__ import annotations
from typing import Any, Literal, NotRequired, TypedDict, TypeAlias

class ActionIntentVariant1DelegationChainItem(TypedDict):
    id: str
    digest: str

class ActionIntentVariant1TaskRefsItem(TypedDict):
    id: str
    digest: str

class ActionIntentVariant1ArtifactRefsItem(TypedDict):
    id: str
    digest: str

class ActionIntentVariant1ContextRefsItem(TypedDict):
    id: str
    digest: str

class ActionIntentVariant1Resource(TypedDict):
    provider: Literal['local']
    type: Literal['conformance']
    id: str
    environment: Literal['sandbox']

class ActionIntentVariant1Parameters(TypedDict):
    content_digest: str

class ActionIntentVariant1(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    kind: Literal['action-intent']
    action_id: str
    organization_id: str
    principal_id: str
    agent_id: NotRequired[str]
    agent_instance_id: NotRequired[str]
    delegation_chain: list[ActionIntentVariant1DelegationChainItem]
    task_refs: list[ActionIntentVariant1TaskRefsItem]
    artifact_refs: list[ActionIntentVariant1ArtifactRefsItem]
    context_refs: list[ActionIntentVariant1ContextRefsItem]
    idempotency_key: str
    reason: NotRequired[str]
    action_type: Literal['local.conformance']
    normalizer_id: Literal['local-conformance']
    normalizer_version: Literal['1.0']
    resource: ActionIntentVariant1Resource
    parameters: ActionIntentVariant1Parameters
    created_at: str
    expires_at: str

class ActionIntentVariant2DelegationChainItem(TypedDict):
    id: str
    digest: str

class ActionIntentVariant2TaskRefsItem(TypedDict):
    id: str
    digest: str

class ActionIntentVariant2ArtifactRefsItem(TypedDict):
    id: str
    digest: str

class ActionIntentVariant2ContextRefsItem(TypedDict):
    id: str
    digest: str

class ActionIntentVariant2Resource(TypedDict):
    provider: Literal['aws']
    type: Literal['iam_role']
    id: str
    role_arn: str
    environment: str

class ActionIntentVariant2Parameters(TypedDict):
    principal_arn: str
    permissions: list[str]
    resource_arns: list[str]
    request_digest: str
    target_state_digest: str

class ActionIntentVariant2(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    kind: Literal['action-intent']
    action_id: str
    organization_id: str
    principal_id: str
    agent_id: NotRequired[str]
    agent_instance_id: NotRequired[str]
    delegation_chain: list[ActionIntentVariant2DelegationChainItem]
    task_refs: list[ActionIntentVariant2TaskRefsItem]
    artifact_refs: list[ActionIntentVariant2ArtifactRefsItem]
    context_refs: list[ActionIntentVariant2ContextRefsItem]
    idempotency_key: str
    reason: NotRequired[str]
    action_type: Literal['iam.role.grant']
    normalizer_id: Literal['aws-iam-role-grant']
    normalizer_version: Literal['1.0']
    resource: ActionIntentVariant2Resource
    parameters: ActionIntentVariant2Parameters
    created_at: str
    expires_at: str

class ActionIntentVariant3DelegationChainItem(TypedDict):
    id: str
    digest: str

class ActionIntentVariant3TaskRefsItem(TypedDict):
    id: str
    digest: str

class ActionIntentVariant3ArtifactRefsItem(TypedDict):
    id: str
    digest: str

class ActionIntentVariant3ContextRefsItem(TypedDict):
    id: str
    digest: str

class ActionIntentVariant3Resource(TypedDict):
    provider: Literal['postgres']
    type: Literal['database_table']
    id: str
    database: str
    schema: str
    table: str
    environment: str

class ActionIntentVariant3Parameters(TypedDict):
    operation: Literal['drop_table']
    request_digest: str
    target_state_digest: str

class ActionIntentVariant3(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    kind: Literal['action-intent']
    action_id: str
    organization_id: str
    principal_id: str
    agent_id: NotRequired[str]
    agent_instance_id: NotRequired[str]
    delegation_chain: list[ActionIntentVariant3DelegationChainItem]
    task_refs: list[ActionIntentVariant3TaskRefsItem]
    artifact_refs: list[ActionIntentVariant3ArtifactRefsItem]
    context_refs: list[ActionIntentVariant3ContextRefsItem]
    idempotency_key: str
    reason: NotRequired[str]
    action_type: Literal['database.delete']
    normalizer_id: Literal['postgres-destructive-sql']
    normalizer_version: Literal['1.0']
    resource: ActionIntentVariant3Resource
    parameters: ActionIntentVariant3Parameters
    created_at: str
    expires_at: str

class ActionIntentVariant4DelegationChainItem(TypedDict):
    id: str
    digest: str

class ActionIntentVariant4TaskRefsItem(TypedDict):
    id: str
    digest: str

class ActionIntentVariant4ArtifactRefsItem(TypedDict):
    id: str
    digest: str

class ActionIntentVariant4ContextRefsItem(TypedDict):
    id: str
    digest: str

class ActionIntentVariant4Resource(TypedDict):
    provider: Literal['postgres']
    type: Literal['database_table']
    id: str
    database: str
    schema: str
    table: str
    environment: str

class ActionIntentVariant4Parameters(TypedDict):
    operation: Literal['delete_rows']
    request_digest: str
    target_state_digest: str
    predicate_digest: str

class ActionIntentVariant4(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    kind: Literal['action-intent']
    action_id: str
    organization_id: str
    principal_id: str
    agent_id: NotRequired[str]
    agent_instance_id: NotRequired[str]
    delegation_chain: list[ActionIntentVariant4DelegationChainItem]
    task_refs: list[ActionIntentVariant4TaskRefsItem]
    artifact_refs: list[ActionIntentVariant4ArtifactRefsItem]
    context_refs: list[ActionIntentVariant4ContextRefsItem]
    idempotency_key: str
    reason: NotRequired[str]
    action_type: Literal['database.write']
    normalizer_id: Literal['postgres-destructive-sql']
    normalizer_version: Literal['1.0']
    resource: ActionIntentVariant4Resource
    parameters: ActionIntentVariant4Parameters
    created_at: str
    expires_at: str

class ActionIntentVariant5DelegationChainItem(TypedDict):
    id: str
    digest: str

class ActionIntentVariant5TaskRefsItem(TypedDict):
    id: str
    digest: str

class ActionIntentVariant5ArtifactRefsItem(TypedDict):
    id: str
    digest: str

class ActionIntentVariant5ContextRefsItem(TypedDict):
    id: str
    digest: str

class ActionIntentVariant5Resource(TypedDict):
    provider: Literal['veraxiv_private']
    type: Literal['application_secret']
    namespace: str
    secret_id: str
    environment: str

class ActionIntentVariant5Parameters(TypedDict):
    version_id: str
    object_digest: str
    purpose: str
    recipient_principal_id: str
    data_class: Literal['APPLICATION_DATA']
    delivery_mode: Literal['ORIGINAL_WORKLOAD_ONCE']
    source_configuration_reference: str

class ActionIntentVariant5(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    kind: Literal['action-intent']
    action_id: str
    organization_id: str
    principal_id: str
    agent_id: str
    agent_instance_id: str
    delegation_chain: list[ActionIntentVariant5DelegationChainItem]
    task_refs: list[ActionIntentVariant5TaskRefsItem]
    artifact_refs: list[ActionIntentVariant5ArtifactRefsItem]
    context_refs: list[ActionIntentVariant5ContextRefsItem]
    idempotency_key: str
    reason: NotRequired[str]
    action_type: Literal['secret.read']
    normalizer_id: Literal['native-application-secret-read']
    normalizer_version: Literal['1.0']
    resource: ActionIntentVariant5Resource
    parameters: ActionIntentVariant5Parameters
    created_at: str
    expires_at: str

class ActionNormalizationResponse(TypedDict):
    schema_version: Literal['1.0']
    proposal: ActionProposal

class ActionProposalVariant1DelegationChainItem(TypedDict):
    id: str
    digest: str

class ActionProposalVariant1TaskRefsItem(TypedDict):
    id: str
    digest: str

class ActionProposalVariant1ArtifactRefsItem(TypedDict):
    id: str
    digest: str

class ActionProposalVariant1ContextRefsItem(TypedDict):
    id: str
    digest: str

class ActionProposalVariant1Resource(TypedDict):
    provider: Literal['local']
    type: Literal['conformance']
    id: str
    environment: Literal['sandbox']

class ActionProposalVariant1Parameters(TypedDict):
    content_digest: str

class ActionProposalVariant1(TypedDict):
    schema_version: Literal['1.0']
    agent_id: NotRequired[str]
    agent_instance_id: NotRequired[str]
    delegation_chain: list[ActionProposalVariant1DelegationChainItem]
    task_refs: list[ActionProposalVariant1TaskRefsItem]
    artifact_refs: list[ActionProposalVariant1ArtifactRefsItem]
    context_refs: list[ActionProposalVariant1ContextRefsItem]
    idempotency_key: str
    reason: NotRequired[str]
    principal_id: NotRequired[str]
    action_type: Literal['local.conformance']
    normalizer_id: Literal['local-conformance']
    normalizer_version: Literal['1.0']
    resource: ActionProposalVariant1Resource
    parameters: ActionProposalVariant1Parameters

class ActionProposalVariant2DelegationChainItem(TypedDict):
    id: str
    digest: str

class ActionProposalVariant2TaskRefsItem(TypedDict):
    id: str
    digest: str

class ActionProposalVariant2ArtifactRefsItem(TypedDict):
    id: str
    digest: str

class ActionProposalVariant2ContextRefsItem(TypedDict):
    id: str
    digest: str

class ActionProposalVariant2Resource(TypedDict):
    provider: Literal['aws']
    type: Literal['iam_role']
    id: str
    role_arn: str
    environment: str

class ActionProposalVariant2Parameters(TypedDict):
    principal_arn: str
    permissions: list[str]
    resource_arns: list[str]
    request_digest: str
    target_state_digest: str

class ActionProposalVariant2(TypedDict):
    schema_version: Literal['1.0']
    agent_id: NotRequired[str]
    agent_instance_id: NotRequired[str]
    delegation_chain: list[ActionProposalVariant2DelegationChainItem]
    task_refs: list[ActionProposalVariant2TaskRefsItem]
    artifact_refs: list[ActionProposalVariant2ArtifactRefsItem]
    context_refs: list[ActionProposalVariant2ContextRefsItem]
    idempotency_key: str
    reason: NotRequired[str]
    principal_id: NotRequired[str]
    action_type: Literal['iam.role.grant']
    normalizer_id: Literal['aws-iam-role-grant']
    normalizer_version: Literal['1.0']
    resource: ActionProposalVariant2Resource
    parameters: ActionProposalVariant2Parameters

class ActionProposalVariant3DelegationChainItem(TypedDict):
    id: str
    digest: str

class ActionProposalVariant3TaskRefsItem(TypedDict):
    id: str
    digest: str

class ActionProposalVariant3ArtifactRefsItem(TypedDict):
    id: str
    digest: str

class ActionProposalVariant3ContextRefsItem(TypedDict):
    id: str
    digest: str

class ActionProposalVariant3Resource(TypedDict):
    provider: Literal['postgres']
    type: Literal['database_table']
    id: str
    database: str
    schema: str
    table: str
    environment: str

class ActionProposalVariant3Parameters(TypedDict):
    operation: Literal['drop_table']
    request_digest: str
    target_state_digest: str

class ActionProposalVariant3(TypedDict):
    schema_version: Literal['1.0']
    agent_id: NotRequired[str]
    agent_instance_id: NotRequired[str]
    delegation_chain: list[ActionProposalVariant3DelegationChainItem]
    task_refs: list[ActionProposalVariant3TaskRefsItem]
    artifact_refs: list[ActionProposalVariant3ArtifactRefsItem]
    context_refs: list[ActionProposalVariant3ContextRefsItem]
    idempotency_key: str
    reason: NotRequired[str]
    principal_id: NotRequired[str]
    action_type: Literal['database.delete']
    normalizer_id: Literal['postgres-destructive-sql']
    normalizer_version: Literal['1.0']
    resource: ActionProposalVariant3Resource
    parameters: ActionProposalVariant3Parameters

class ActionProposalVariant4DelegationChainItem(TypedDict):
    id: str
    digest: str

class ActionProposalVariant4TaskRefsItem(TypedDict):
    id: str
    digest: str

class ActionProposalVariant4ArtifactRefsItem(TypedDict):
    id: str
    digest: str

class ActionProposalVariant4ContextRefsItem(TypedDict):
    id: str
    digest: str

class ActionProposalVariant4Resource(TypedDict):
    provider: Literal['postgres']
    type: Literal['database_table']
    id: str
    database: str
    schema: str
    table: str
    environment: str

class ActionProposalVariant4Parameters(TypedDict):
    operation: Literal['delete_rows']
    request_digest: str
    target_state_digest: str
    predicate_digest: str

class ActionProposalVariant4(TypedDict):
    schema_version: Literal['1.0']
    agent_id: NotRequired[str]
    agent_instance_id: NotRequired[str]
    delegation_chain: list[ActionProposalVariant4DelegationChainItem]
    task_refs: list[ActionProposalVariant4TaskRefsItem]
    artifact_refs: list[ActionProposalVariant4ArtifactRefsItem]
    context_refs: list[ActionProposalVariant4ContextRefsItem]
    idempotency_key: str
    reason: NotRequired[str]
    principal_id: NotRequired[str]
    action_type: Literal['database.write']
    normalizer_id: Literal['postgres-destructive-sql']
    normalizer_version: Literal['1.0']
    resource: ActionProposalVariant4Resource
    parameters: ActionProposalVariant4Parameters

class ActionProposalVariant5DelegationChainItem(TypedDict):
    id: str
    digest: str

class ActionProposalVariant5TaskRefsItem(TypedDict):
    id: str
    digest: str

class ActionProposalVariant5ArtifactRefsItem(TypedDict):
    id: str
    digest: str

class ActionProposalVariant5ContextRefsItem(TypedDict):
    id: str
    digest: str

class ActionProposalVariant5Resource(TypedDict):
    provider: Literal['veraxiv_private']
    type: Literal['application_secret']
    namespace: str
    secret_id: str
    environment: str

class ActionProposalVariant5Parameters(TypedDict):
    version_id: str
    object_digest: str
    purpose: str
    recipient_principal_id: str
    data_class: Literal['APPLICATION_DATA']
    delivery_mode: Literal['ORIGINAL_WORKLOAD_ONCE']
    source_configuration_reference: str

class ActionProposalVariant5(TypedDict):
    schema_version: Literal['1.0']
    agent_id: NotRequired[str]
    agent_instance_id: NotRequired[str]
    delegation_chain: list[ActionProposalVariant5DelegationChainItem]
    task_refs: list[ActionProposalVariant5TaskRefsItem]
    artifact_refs: list[ActionProposalVariant5ArtifactRefsItem]
    context_refs: list[ActionProposalVariant5ContextRefsItem]
    idempotency_key: str
    reason: NotRequired[str]
    principal_id: NotRequired[str]
    action_type: Literal['secret.read']
    normalizer_id: Literal['native-application-secret-read']
    normalizer_version: Literal['1.0']
    resource: ActionProposalVariant5Resource
    parameters: ActionProposalVariant5Parameters

class ActionStateDispatchEvidence(TypedDict):
    id: str
    digest: str

class ActionStateExternalExecutionEvidence(TypedDict):
    id: str
    digest: str

class ActionStateTrustedObservationsItem(TypedDict):
    id: str
    digest: str

class ActionStateSignedSnapshot(TypedDict):
    id: str
    digest: str

class ActionState(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    action_id: str
    action_version: float
    lifecycle: Literal['PROPOSED', 'NORMALIZING', 'EVALUATING', 'REJECTED']
    authorization: Literal['EVALUATING', 'ALLOW', 'DENY', 'REQUIRE_APPROVAL', 'REQUIRE_VERIFICATION', 'DEFER', 'ERROR_FAIL_CLOSED']
    approval_status: NotRequired[Literal['NOT_REQUIRED', 'WAITING_APPROVAL', 'APPROVED', 'APPROVAL_DENIED']]
    execution: Literal['NOT_STARTED', 'CLAIMED', 'DISPATCHING', 'IN_PROGRESS', 'EXECUTED', 'EXECUTION_FAILED', 'OUTCOME_UNKNOWN']
    reconciliation: Literal['NOT_STARTED', 'IN_PROGRESS', 'VERIFIED', 'DRIFT_DETECTED', 'RECONCILIATION_FAILED', 'INDETERMINATE']
    receipt: Literal['NOT_ISSUED', 'SIGNED', 'COMMITMENT_PENDING', 'COMMITTED']
    normalization_complete: bool
    dispatch_evidence: NotRequired[ActionStateDispatchEvidence]
    external_execution_evidence: NotRequired[ActionStateExternalExecutionEvidence]
    trusted_observations: NotRequired[list[ActionStateTrustedObservationsItem]]
    signed_snapshot: NotRequired[ActionStateSignedSnapshot]
    log_inclusion: NotRequired[InclusionProof]
    checkpoint: NotRequired[LogCheckpointEnvelope]

class AgentIdentity(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    organization_id: str
    agent_id: str
    owner_principal_id: str
    runtime_type: Literal['openai', 'anthropic', 'google', 'custom', 'codex', 'claude-code', 'other']
    trust_domain: str
    status: Literal['active', 'suspended', 'revoked']

class AgentInstance(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    organization_id: str
    principal_id: str
    agent_id: str
    instance_id: str
    status: Literal['active', 'suspended', 'revoked', 'expired']
    created_at: str
    expires_at: str

class ApplicationSecretNormalizationRequestNativeRequest(TypedDict):
    secret_id: str
    purpose: str

class ApplicationSecretNormalizationRequestDelegationChainItem(TypedDict):
    id: str
    digest: str

class ApplicationSecretNormalizationRequestTaskRefsItem(TypedDict):
    id: str
    digest: str

class ApplicationSecretNormalizationRequestArtifactRefsItem(TypedDict):
    id: str
    digest: str

class ApplicationSecretNormalizationRequestContextRefsItem(TypedDict):
    id: str
    digest: str

class ApplicationSecretNormalizationRequest(TypedDict):
    idempotency_key: str
    native_request: ApplicationSecretNormalizationRequestNativeRequest
    delegation_chain: list[ApplicationSecretNormalizationRequestDelegationChainItem]
    task_refs: list[ApplicationSecretNormalizationRequestTaskRefsItem]
    artifact_refs: list[ApplicationSecretNormalizationRequestArtifactRefsItem]
    context_refs: list[ApplicationSecretNormalizationRequestContextRefsItem]

class ApplicationSecretNormalizationResult(TypedDict):
    action_intent: ActionIntent

class ApplicationSecretVersionRef(TypedDict):
    secret_id: str
    version_id: str
    object_digest: str

class ApprovalRecordScopeConstraintsItemVariant1(TypedDict):
    type: Literal['set']
    field: Literal['action_type', 'resource_id', 'task_id', 'environment', 'region']
    values: list[str]

class ApprovalRecordScopeConstraintsItemVariant2(TypedDict):
    type: Literal['iam_grant']
    role_arns: list[str]
    principal_arns: list[str]
    permissions: list[str]
    resource_arns: list[str]

class ApprovalRecordScopeConstraintsItemVariant3(TypedDict):
    type: Literal['integer_range']
    field: Literal['spend_minor_units', 'mutation_count', 'uses']
    minimum: float
    maximum: float

class ApprovalRecordScopeConstraintsItemVariant4(TypedDict):
    type: Literal['required_evidence']
    evidence_type: str
    trust_classes: list[Literal['first_party_observed', 'third_party_signed', 'third_party_unsigned', 'agent_asserted', 'human_asserted']]

class ApprovalRecordScopeConstraintsItemVariant5(TypedDict):
    type: Literal['secret_read']
    purposes: list[str]
    version_ids: list[str]
    recipient_principal_ids: list[str]

class ApprovalRecordScope(TypedDict):
    actions: list[Literal['local.conformance', 'iam.role.grant', 'database.delete', 'database.write', 'secret.read']]
    resources: list[str]
    tasks: list[str]
    environments: list[str]
    constraints: list[ApprovalRecordScopeConstraintsItem]

class ApprovalRecordStepUpEvidenceItem(TypedDict):
    id: str
    digest: str

class ApprovalRecord(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    kind: Literal['approval-record']
    issuer: str
    algorithm: Literal['Ed25519', 'P256']
    key_id: str
    issued_at: str
    approval_id: str
    reviewer_principal_id: str
    action_id: str
    action_digest: str
    decision_context_digest: str
    basis_decision_digest: str
    disposition: Literal['APPROVED', 'DENIED']
    approved_at: str
    expires_at: str
    nonce: str
    roles: list[str]
    scope: ApprovalRecordScope
    step_up_evidence: list[ApprovalRecordStepUpEvidenceItem]

class ApprovalRecordEnvelope(TypedDict):
    payload: ApprovalRecord
    signature: str

class ApprovalRequest(TypedDict):
    schema_version: Literal['1.0']
    idempotency_key: str
    disposition: Literal['APPROVED', 'DENIED']

class ConsistencyProof(TypedDict):
    log_id: str
    old_tree_size: float
    new_tree_size: float
    siblings: list[str]

class DecisionContractBudgets(TypedDict):
    decision_ttl_ms: float
    approval_ttl_ms: float
    evidence_ttl_ms: float
    signal_ttl_ms: float
    provider_deadline_ms: float
    max_attempts: float
    convergence_deadline_ms: float
    allowed_clock_skew_ms: float

class DecisionContractFallbacks(TypedDict):
    timeout: Literal['DENY', 'REQUIRE_APPROVAL', 'REQUIRE_VERIFICATION', 'DEFER', 'ERROR_FAIL_CLOSED']
    unknown: Literal['DENY', 'REQUIRE_APPROVAL', 'REQUIRE_VERIFICATION', 'DEFER', 'ERROR_FAIL_CLOSED']
    provider_error: Literal['DENY', 'REQUIRE_APPROVAL', 'REQUIRE_VERIFICATION', 'DEFER', 'ERROR_FAIL_CLOSED']
    schema_error: Literal['DENY', 'REQUIRE_APPROVAL', 'REQUIRE_VERIFICATION', 'DEFER', 'ERROR_FAIL_CLOSED']

class DecisionContract(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    contract_id: str
    contract_version: float
    input_schema_digest: str
    output_schema_digest: str
    answer_space: list[Literal['binary', 'choice', 'score', 'record']]
    semantics: str
    privacy_mode: Literal['LOCAL_ONLY', 'REDACTED_CLOUD', 'FULL_CLOUD']
    budgets: DecisionContractBudgets
    fallbacks: DecisionContractFallbacks
    dataset_digest: str
    max_false_allow_rate: float
    minimum_evaluation_samples: float

class DecisionContractV11Budgets(TypedDict):
    decision_ttl_ms: float
    approval_ttl_ms: float
    evidence_ttl_ms: float
    signal_ttl_ms: float
    provider_deadline_ms: float
    max_attempts: float
    convergence_deadline_ms: float
    allowed_clock_skew_ms: float

class DecisionContractV11Fallbacks(TypedDict):
    timeout: Literal['DENY', 'REQUIRE_APPROVAL', 'REQUIRE_VERIFICATION', 'DEFER', 'ERROR_FAIL_CLOSED']
    unknown: Literal['DENY', 'REQUIRE_APPROVAL', 'REQUIRE_VERIFICATION', 'DEFER', 'ERROR_FAIL_CLOSED']
    provider_error: Literal['DENY', 'REQUIRE_APPROVAL', 'REQUIRE_VERIFICATION', 'DEFER', 'ERROR_FAIL_CLOSED']
    schema_error: Literal['DENY', 'REQUIRE_APPROVAL', 'REQUIRE_VERIFICATION', 'DEFER', 'ERROR_FAIL_CLOSED']

class DecisionContractV11(TypedDict):
    schema_version: Literal['1.1']
    tenant_id: str
    contract_id: str
    contract_version: float
    input_schema_digest: str
    output_schema_digest: str
    answer_space: list[Literal['binary', 'choice', 'score', 'record']]
    semantics: str
    privacy_mode: Literal['LOCAL_ONLY', 'REDACTED_CLOUD', 'FULL_CLOUD']
    budgets: DecisionContractV11Budgets
    fallbacks: DecisionContractV11Fallbacks
    dataset_digest: str
    max_false_allow_rate: float
    max_p95_latency_ms: float
    minimum_evaluation_samples: float

class DecisionEvaluation(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    kind: Literal['decision-evaluation']
    issuer: str
    algorithm: Literal['Ed25519', 'P256']
    key_id: str
    issued_at: str
    evaluation_kind: Literal['OFFLINE_EVALUATION', 'SHADOW', 'CANARY']
    contract_id: str
    contract_version: float
    contract_digest: str
    contract_semantic_digest: str
    dataset_id: str
    dataset_version: float
    dataset_manifest_digest: str
    dataset_digest: str
    provider_id: str
    provider_model: str
    provider_version: str
    report_digest: str
    sample_count: float
    qualification_pass: bool

class DecisionEvaluationEnvelope(TypedDict):
    payload: DecisionEvaluation
    signature: str

class DecisionResponseVariant1(TypedDict):
    schema_version: Literal['1.0']
    status: Literal['PENDING']
    action_id: str
    state: ActionState

class DecisionResponseVariant2(TypedDict):
    schema_version: Literal['1.0']
    status: Literal['DECIDED']
    action_id: str
    decision: PolicyDecisionEnvelope
    state: ActionState

class DecisionSignalContract(TypedDict):
    id: str
    digest: str

class DecisionSignalValueVariant1(TypedDict):
    type: Literal['binary']
    value: bool

class DecisionSignalValueVariant2(TypedDict):
    type: Literal['choice']
    value: str
    answer_space_digest: str

class DecisionSignalValueVariant3(TypedDict):
    type: Literal['score']
    value: float

class DecisionSignalAttemptsItem(TypedDict):
    attempt: float
    started_at: str
    completed_at: str
    outcome: Literal['received', 'timeout', 'error', 'malformed']

class DecisionSignal(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    signal_id: str
    contract: DecisionSignalContract
    contract_version: float
    provider_id: str
    provider_model: str
    provider_version: str
    value: DecisionSignalValue
    probability: NotRequired[float]
    confidence: NotRequired[float]
    input_digest: str
    created_at: str
    expires_at: str
    verification_state: Literal['unverified', 'calibrated', 'independently_verified']
    attempts: list[DecisionSignalAttemptsItem]

class DecisionSignalAttestationV11LifecycleEvidenceTransition(TypedDict):
    from_lifecycle: Literal['CANARY']
    to_lifecycle: Literal['ACTIVE']

class DecisionSignalAttestationV11LifecycleEvidence(TypedDict):
    envelope: DecisionEvaluationEnvelope
    report: DecisionSignalAttestationV11LifecycleEvidenceReport
    report_digest: str
    transition: DecisionSignalAttestationV11LifecycleEvidenceTransition

class DecisionSignalAttestationV11(TypedDict):
    schema_version: Literal['1.1']
    tenant_id: str
    action_id: str
    action_digest: str
    signal_id: str
    signal_digest: str
    contract_id: str
    contract_package_digest: str
    provider_id: str
    provider_model: str
    provider_version: str
    lifecycle_evidence_digest: str
    input_digest: str
    issued_at: str
    expires_at: str
    lifecycle_evidence: DecisionSignalAttestationV11LifecycleEvidence
    signal: DecisionSignalV11

class DecisionSignalV11Contract(TypedDict):
    id: str
    digest: str

class DecisionSignalV11ValueVariant1(TypedDict):
    type: Literal['binary']
    value: bool

class DecisionSignalV11ValueVariant2(TypedDict):
    type: Literal['choice']
    value: str
    answer_space_digest: str

class DecisionSignalV11ValueVariant3(TypedDict):
    type: Literal['score']
    value: float

class DecisionSignalV11ValueVariant4(TypedDict):
    type: Literal['record']
    value: DecisionSignalV11ValueVariant4Value

class DecisionSignalV11AttemptsItem(TypedDict):
    attempt: float
    started_at: str
    completed_at: str
    outcome: Literal['received', 'timeout', 'error', 'malformed']

class DecisionSignalV11(TypedDict):
    schema_version: Literal['1.1']
    tenant_id: str
    signal_id: str
    contract: DecisionSignalV11Contract
    contract_version: float
    provider_id: str
    provider_model: str
    provider_version: str
    value: DecisionSignalV11Value
    probability: NotRequired[float]
    confidence: NotRequired[float]
    input_digest: str
    created_at: str
    expires_at: str
    verification_state: Literal['unverified', 'calibrated', 'independently_verified']
    attempts: list[DecisionSignalV11AttemptsItem]

class DelegationActionFacts(TypedDict):
    schema_version: Literal['1.0']
    action_id: str
    action_digest: str
    action_type: Literal['local.conformance', 'deploy.promote', 'deploy.rollback', 'cloud.resource.delete', 'deploy.create', 'code.merge', 'artifact.publish', 'iam.role.grant', 'database.delete', 'database.write', 'kubernetes.deployment.image.update', 'secret.read', 'code.release']
    resource_id: str
    environment: str
    task_ids: list[str]
    region: NotRequired[str]
    mutation_count: NotRequired[float]
    iam_role_arn: NotRequired[str]
    iam_principal_arn: NotRequired[str]
    iam_permissions: NotRequired[list[str]]
    iam_resource_arns: NotRequired[list[str]]
    secret_purpose: NotRequired[str]
    secret_version: NotRequired[str]
    secret_recipient: NotRequired[str]
    release_tag: NotRequired[str]
    release_commit_sha: NotRequired[str]
    release_artifact_digest: NotRequired[str]

class DelegationAdminRevokeRequest(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    target_kind: Literal['root', 'grant', 'ceiling']
    target_id: str
    expected_version: float
    idempotency_key: str

class DelegationAgentCeilingScopeConstraintsItemVariant1(TypedDict):
    type: Literal['set']
    field: Literal['action_type', 'resource_id', 'task_id', 'environment', 'region']
    values: list[str]

class DelegationAgentCeilingScopeConstraintsItemVariant2(TypedDict):
    type: Literal['iam_grant']
    role_arns: list[str]
    principal_arns: list[str]
    permissions: list[str]
    resource_arns: list[str]

class DelegationAgentCeilingScopeConstraintsItemVariant3(TypedDict):
    type: Literal['integer_range']
    field: Literal['spend_minor_units', 'mutation_count', 'uses']
    minimum: float
    maximum: float

class DelegationAgentCeilingScopeConstraintsItemVariant4(TypedDict):
    type: Literal['required_evidence']
    evidence_type: str
    trust_classes: list[Literal['first_party_observed', 'third_party_signed', 'third_party_unsigned', 'agent_asserted', 'human_asserted']]

class DelegationAgentCeilingScopeConstraintsItemVariant5(TypedDict):
    type: Literal['secret_read']
    purposes: list[str]
    version_ids: list[str]
    recipient_principal_ids: list[str]

class DelegationAgentCeilingScope(TypedDict):
    actions: list[Literal['local.conformance', 'iam.role.grant', 'database.delete', 'database.write', 'secret.read']]
    resources: list[str]
    tasks: list[str]
    environments: list[str]
    constraints: list[DelegationAgentCeilingScopeConstraintsItem]

class DelegationAgentCeiling(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    ceiling_id: str
    organization_id: str
    agent_id: str
    scope: DelegationAgentCeilingScope
    not_before: str
    expires_at: str

class DelegationCreateRequestAncestryVariant1Grant(TypedDict):
    id: str
    digest: str

class DelegationCreateRequestAncestryVariant1(TypedDict):
    type: Literal['parent']
    grant: DelegationCreateRequestAncestryVariant1Grant

class DelegationCreateRequestAncestryVariant2RootAuthority(TypedDict):
    id: str
    digest: str

class DelegationCreateRequestAncestryVariant2(TypedDict):
    type: Literal['root']
    root_authority: DelegationCreateRequestAncestryVariant2RootAuthority

class DelegationCreateRequestScopeConstraintsItemVariant1(TypedDict):
    type: Literal['set']
    field: Literal['action_type', 'resource_id', 'task_id', 'environment', 'region']
    values: list[str]

class DelegationCreateRequestScopeConstraintsItemVariant2(TypedDict):
    type: Literal['iam_grant']
    role_arns: list[str]
    principal_arns: list[str]
    permissions: list[str]
    resource_arns: list[str]

class DelegationCreateRequestScopeConstraintsItemVariant3(TypedDict):
    type: Literal['integer_range']
    field: Literal['spend_minor_units', 'mutation_count', 'uses']
    minimum: float
    maximum: float

class DelegationCreateRequestScopeConstraintsItemVariant4(TypedDict):
    type: Literal['required_evidence']
    evidence_type: str
    trust_classes: list[Literal['first_party_observed', 'third_party_signed', 'third_party_unsigned', 'agent_asserted', 'human_asserted']]

class DelegationCreateRequestScopeConstraintsItemVariant5(TypedDict):
    type: Literal['secret_read']
    purposes: list[str]
    version_ids: list[str]
    recipient_principal_ids: list[str]

class DelegationCreateRequestScope(TypedDict):
    actions: list[Literal['local.conformance', 'iam.role.grant', 'database.delete', 'database.write', 'secret.read']]
    resources: list[str]
    tasks: list[str]
    environments: list[str]
    constraints: list[DelegationCreateRequestScopeConstraintsItem]

class DelegationCreateRequest(TypedDict):
    schema_version: Literal['1.0']
    subject_principal_id: str
    ancestry: DelegationCreateRequestAncestry
    scope: DelegationCreateRequestScope
    not_before: str
    expires_at: str
    max_uses: float
    max_depth: float
    allow_redelegation: bool
    idempotency_key: str

class DelegationEvent(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    event_id: str
    principal_id: str
    operation: Literal['install', 'import', 'revoke', 'inspect', 'validate', 'reserve', 'consume', 'release', 'trust']
    object_id: str
    version: float
    delegation_generation: float
    occurred_at: str
    action_id: NotRequired[str]

class DelegationGrantAncestryVariant1Grant(TypedDict):
    id: str
    digest: str

class DelegationGrantAncestryVariant1(TypedDict):
    type: Literal['parent']
    grant: DelegationGrantAncestryVariant1Grant

class DelegationGrantAncestryVariant2RootAuthority(TypedDict):
    id: str
    digest: str

class DelegationGrantAncestryVariant2(TypedDict):
    type: Literal['root']
    root_authority: DelegationGrantAncestryVariant2RootAuthority

class DelegationGrantScopeConstraintsItemVariant1(TypedDict):
    type: Literal['set']
    field: Literal['action_type', 'resource_id', 'task_id', 'environment', 'region']
    values: list[str]

class DelegationGrantScopeConstraintsItemVariant2(TypedDict):
    type: Literal['iam_grant']
    role_arns: list[str]
    principal_arns: list[str]
    permissions: list[str]
    resource_arns: list[str]

class DelegationGrantScopeConstraintsItemVariant3(TypedDict):
    type: Literal['integer_range']
    field: Literal['spend_minor_units', 'mutation_count', 'uses']
    minimum: float
    maximum: float

class DelegationGrantScopeConstraintsItemVariant4(TypedDict):
    type: Literal['required_evidence']
    evidence_type: str
    trust_classes: list[Literal['first_party_observed', 'third_party_signed', 'third_party_unsigned', 'agent_asserted', 'human_asserted']]

class DelegationGrantScopeConstraintsItemVariant5(TypedDict):
    type: Literal['secret_read']
    purposes: list[str]
    version_ids: list[str]
    recipient_principal_ids: list[str]

class DelegationGrantScope(TypedDict):
    actions: list[Literal['local.conformance', 'iam.role.grant', 'database.delete', 'database.write', 'secret.read']]
    resources: list[str]
    tasks: list[str]
    environments: list[str]
    constraints: list[DelegationGrantScopeConstraintsItem]

class DelegationGrant(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    kind: Literal['delegation-grant']
    issuer: str
    algorithm: Literal['Ed25519', 'P256']
    key_id: str
    issued_at: str
    grant_id: str
    issuer_principal_id: str
    subject_principal_id: str
    ancestry: DelegationGrantAncestry
    scope: DelegationGrantScope
    not_before: str
    expires_at: str
    max_uses: float
    max_depth: float
    allow_redelegation: bool
    nonce: str

class DelegationGrantEnvelope(TypedDict):
    payload: DelegationGrant
    signature: str

class DelegationImportRequest(TypedDict):
    schema_version: Literal['1.0']
    envelope: DelegationGrantEnvelope
    idempotency_key: str

class DelegationInspectRequest(TypedDict):
    schema_version: Literal['1.0']
    leaf_id: str

class DelegationInstallRequest(TypedDict):
    schema_version: Literal['1.0']
    object: DelegationInstallRequestObject
    idempotency_key: str

class DelegationMutationResult(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    object_id: str
    digest: str
    status: Literal['active', 'revoked']
    version: float
    delegation_generation: float
    event_id: str
    envelope: NotRequired[DelegationGrantEnvelope]

class DelegationRevokeRequest(TypedDict):
    schema_version: Literal['1.0']
    grant_id: str
    expected_version: float
    idempotency_key: str

class DelegationRootAuthorityScopeConstraintsItemVariant1(TypedDict):
    type: Literal['set']
    field: Literal['action_type', 'resource_id', 'task_id', 'environment', 'region']
    values: list[str]

class DelegationRootAuthorityScopeConstraintsItemVariant2(TypedDict):
    type: Literal['iam_grant']
    role_arns: list[str]
    principal_arns: list[str]
    permissions: list[str]
    resource_arns: list[str]

class DelegationRootAuthorityScopeConstraintsItemVariant3(TypedDict):
    type: Literal['integer_range']
    field: Literal['spend_minor_units', 'mutation_count', 'uses']
    minimum: float
    maximum: float

class DelegationRootAuthorityScopeConstraintsItemVariant4(TypedDict):
    type: Literal['required_evidence']
    evidence_type: str
    trust_classes: list[Literal['first_party_observed', 'third_party_signed', 'third_party_unsigned', 'agent_asserted', 'human_asserted']]

class DelegationRootAuthorityScopeConstraintsItemVariant5(TypedDict):
    type: Literal['secret_read']
    purposes: list[str]
    version_ids: list[str]
    recipient_principal_ids: list[str]

class DelegationRootAuthorityScope(TypedDict):
    actions: list[Literal['local.conformance', 'iam.role.grant', 'database.delete', 'database.write', 'secret.read']]
    resources: list[str]
    tasks: list[str]
    environments: list[str]
    constraints: list[DelegationRootAuthorityScopeConstraintsItem]

class DelegationRootAuthority(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    authority_id: str
    organization_id: str
    issuer_principal_id: str
    scope: DelegationRootAuthorityScope
    not_before: str
    expires_at: str
    max_uses: float
    max_depth: float
    allow_redelegation: bool
    installed_at: str

class DelegationServiceRequestVariant1(TypedDict):
    schema_version: Literal['1.0']
    operation: Literal['create']
    body: DelegationCreateRequest

class DelegationServiceRequestVariant2(TypedDict):
    schema_version: Literal['1.0']
    operation: Literal['import']
    body: DelegationImportRequest

class DelegationServiceRequestVariant3(TypedDict):
    schema_version: Literal['1.0']
    operation: Literal['revoke']
    body: DelegationRevokeRequest

class DelegationServiceRequestVariant4(TypedDict):
    schema_version: Literal['1.0']
    operation: Literal['inspect']
    body: DelegationInspectRequest

class DelegationServiceRequestVariant5(TypedDict):
    schema_version: Literal['1.0']
    operation: Literal['validate']
    body: DelegationValidationRequest

class DelegationServiceRequestVariant6(TypedDict):
    schema_version: Literal['1.0']
    operation: Literal['install']
    body: DelegationInstallRequest

class DelegationServiceRequestVariant7(TypedDict):
    schema_version: Literal['1.0']
    operation: Literal['admin-revoke']
    body: DelegationAdminRevokeRequest

class DelegationServiceRequestVariant8(TypedDict):
    schema_version: Literal['1.0']
    operation: Literal['refresh-trust']
    body: DelegationTrustRequest

class DelegationStateTrustRefsItem(TypedDict):
    profile_kind: Literal['identity', 'delegation']
    profile_id: str
    revision: float
    key_digest: str

class DelegationStateRootRef(TypedDict):
    id: str
    digest: str
    version: float

class DelegationStateCeilingRef(TypedDict):
    id: str
    digest: str
    version: float

class DelegationStateChainItem(TypedDict):
    id: str
    digest: str
    version: float

class DelegationStateEffectiveScopeConstraintsItemVariant1(TypedDict):
    type: Literal['set']
    field: Literal['action_type', 'resource_id', 'task_id', 'environment', 'region']
    values: list[str]

class DelegationStateEffectiveScopeConstraintsItemVariant2(TypedDict):
    type: Literal['iam_grant']
    role_arns: list[str]
    principal_arns: list[str]
    permissions: list[str]
    resource_arns: list[str]

class DelegationStateEffectiveScopeConstraintsItemVariant3(TypedDict):
    type: Literal['integer_range']
    field: Literal['spend_minor_units', 'mutation_count', 'uses']
    minimum: float
    maximum: float

class DelegationStateEffectiveScopeConstraintsItemVariant4(TypedDict):
    type: Literal['required_evidence']
    evidence_type: str
    trust_classes: list[Literal['first_party_observed', 'third_party_signed', 'third_party_unsigned', 'agent_asserted', 'human_asserted']]

class DelegationStateEffectiveScopeConstraintsItemVariant5(TypedDict):
    type: Literal['secret_read']
    purposes: list[str]
    version_ids: list[str]
    recipient_principal_ids: list[str]

class DelegationStateEffectiveScope(TypedDict):
    actions: list[Literal['local.conformance', 'iam.role.grant', 'database.delete', 'database.write', 'secret.read']]
    resources: list[str]
    tasks: list[str]
    environments: list[str]
    constraints: list[DelegationStateEffectiveScopeConstraintsItem]

class DelegationStateObligationsItemVariant1(TypedDict):
    type: Literal['set']
    field: Literal['action_type', 'resource_id', 'task_id', 'environment', 'region']
    values: list[str]

class DelegationStateObligationsItemVariant2(TypedDict):
    type: Literal['iam_grant']
    role_arns: list[str]
    principal_arns: list[str]
    permissions: list[str]
    resource_arns: list[str]

class DelegationStateObligationsItemVariant3(TypedDict):
    type: Literal['integer_range']
    field: Literal['spend_minor_units', 'mutation_count', 'uses']
    minimum: float
    maximum: float

class DelegationStateObligationsItemVariant4(TypedDict):
    type: Literal['required_evidence']
    evidence_type: str
    trust_classes: list[Literal['first_party_observed', 'third_party_signed', 'third_party_unsigned', 'agent_asserted', 'human_asserted']]

class DelegationStateObligationsItemVariant5(TypedDict):
    type: Literal['secret_read']
    purposes: list[str]
    version_ids: list[str]
    recipient_principal_ids: list[str]

class DelegationState(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    organization_id: str
    principal_id: str
    agent_id: str
    instance_id: str
    identity_generation: float
    delegation_generation: float
    trust_refs: list[DelegationStateTrustRefsItem]
    root_ref: DelegationStateRootRef
    ceiling_ref: DelegationStateCeilingRef
    chain: list[DelegationStateChainItem]
    effective_scope: DelegationStateEffectiveScope
    valid_until: str
    obligations: list[DelegationStateObligationsItem]

class DelegationTrustRequest(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    expected_revision: float

class DelegationValidationRequest(TypedDict):
    schema_version: Literal['1.0']
    leaf_id: str
    facts: DelegationActionFacts
    expected_state_digest: NotRequired[str]

class DelegationValidationResult(TypedDict):
    schema_version: Literal['1.0']
    status: Literal['VALID']
    tenant_id: str
    action_id: str
    state_digest: str
    snapshot: DelegationState

class ErrorError(TypedDict):
    code: str
    message: str
    request_id: str
    retryable: bool

class Error(TypedDict):
    error: ErrorError

class EvaluateRequest(TypedDict):
    schema_version: Literal['1.0']
    idempotency_key: str

class EventRefsItem(TypedDict):
    id: str
    digest: str

class Event(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    event_id: str
    action_id: str
    action_version: float
    event_type: Literal['action.proposed', 'action.normalizing', 'action.evaluating', 'action.rejected', 'action.decided', 'action.reevaluated', 'action.normalized', 'action.evaluated', 'execution.claimed', 'execution.admitted', 'execution.completed', 'reconciliation.completed', 'receipt.signed', 'receipt.committed']
    occurred_at: str
    refs: list[EventRefsItem]

class EventsResponse(TypedDict):
    schema_version: Literal['1.0']
    events: list[Event]
    next_cursor: NotRequired[str]

class EvidenceRecordRelatedArtifactsItem(TypedDict):
    id: str
    digest: str

class EvidenceRecord(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    kind: Literal['evidence-record']
    issuer: str
    algorithm: Literal['Ed25519', 'P256']
    key_id: str
    issued_at: str
    evidence_id: str
    type: str
    source_id: str
    collector_identity: str
    trust_class: Literal['first_party_observed', 'third_party_signed', 'third_party_unsigned', 'agent_asserted', 'human_asserted']
    observed_at: str
    collected_at: str
    expires_at: str
    content_digest: str
    object_ref: str
    related_actions: list[str]
    related_tasks: list[str]
    related_artifacts: list[EvidenceRecordRelatedArtifactsItem]

class EvidenceRecordEnvelope(TypedDict):
    payload: EvidenceRecord
    signature: str

class ExecuteRequest(TypedDict):
    schema_version: Literal['1.0']
    idempotency_key: str

class ExecutionAdmission(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    kind: Literal['execution-admission']
    issuer: str
    algorithm: Literal['Ed25519', 'P256']
    key_id: str
    issued_at: str
    authorization_id: str
    action_id: str
    action_digest: str
    decision_id: str
    decision_digest: str
    adapter_id: str
    adapter_version: str
    allowed_target_digest: str
    precondition_digest: str
    dispatch_generation: float
    fence: float
    allowed_uses: Literal[1]
    audience: str
    expires_at: str
    nonce: str
    admission_id: str
    request_id: str
    admitted_at: str
    admitted_generation: float
    consumed_permit: Literal[True]

class ExecutionAdmissionEnvelope(TypedDict):
    payload: ExecutionAdmission
    signature: str

class ExecutionAuthorization(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    kind: Literal['execution-authorization']
    issuer: str
    algorithm: Literal['Ed25519', 'P256']
    key_id: str
    issued_at: str
    authorization_id: str
    action_id: str
    action_digest: str
    decision_id: str
    decision_digest: str
    adapter_id: str
    adapter_version: str
    allowed_target_digest: str
    precondition_digest: str
    dispatch_generation: float
    fence: float
    allowed_uses: Literal[1]
    audience: str
    expires_at: str
    nonce: str

class ExecutionAuthorizationEnvelope(TypedDict):
    payload: ExecutionAuthorization
    signature: str

class ExecutionReceiptPreState(TypedDict):
    id: str
    digest: str

class ExecutionReceiptPostState(TypedDict):
    id: str
    digest: str

class ExecutionReceiptRawResultEvidence(TypedDict):
    id: str
    digest: str

class ExecutionReceiptDelegationRefsItem(TypedDict):
    id: str
    digest: str

class ExecutionReceiptApprovalRefsItem(TypedDict):
    id: str
    digest: str

class ExecutionReceiptPreviousReceipt(TypedDict):
    id: str
    digest: str

class ExecutionReceipt(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    kind: Literal['execution-receipt']
    issuer: str
    algorithm: Literal['Ed25519', 'P256']
    key_id: str
    issued_at: str
    receipt_id: str
    action_id: str
    action_digest: str
    decision_id: str
    decision_digest: str
    adapter_id: str
    adapter_version: str
    actual_capability: Literal['L0', 'L1', 'L2', 'L3', 'L4']
    execution_status: Literal['NOT_STARTED', 'CLAIMED', 'DISPATCHING', 'IN_PROGRESS', 'EXECUTED', 'EXECUTION_FAILED', 'OUTCOME_UNKNOWN']
    reconciliation_status: Literal['NOT_STARTED', 'IN_PROGRESS', 'VERIFIED', 'DRIFT_DETECTED', 'RECONCILIATION_FAILED', 'INDETERMINATE']
    pre_state: NotRequired[ExecutionReceiptPreState]
    post_state: NotRequired[ExecutionReceiptPostState]
    raw_result_evidence: NotRequired[ExecutionReceiptRawResultEvidence]
    reason_codes: list[Literal['IDENTITY_UNVERIFIED', 'AGENT_REVOKED', 'DELEGATION_MISSING', 'DELEGATION_EXPIRED', 'DELEGATION_SCOPE_VIOLATION', 'DELEGATION_DEPTH_EXCEEDED', 'POLICY_DENIED', 'POLICY_UNAVAILABLE', 'POLICY_INVALID', 'EVIDENCE_MISSING', 'EVIDENCE_STALE', 'SIGNAL_REQUIRED', 'SIGNAL_UNAVAILABLE', 'SIGNAL_DISAGREEMENT', 'APPROVAL_REQUIRED', 'APPROVAL_EXPIRED', 'APPROVAL_DENIED', 'ACTION_CHANGED', 'ARTIFACT_MISMATCH', 'RESOURCE_CHANGED', 'EXECUTION_FAILED', 'RECONCILIATION_FAILED', 'DRIFT_DETECTED', 'SIGNATURE_INVALID', 'REPLAY_DETECTED', 'SECRET_SOURCE_ACCESSED', 'SECRET_RELEASE_CLAIMED', 'SECRET_DELIVERY_NOT_ATTESTED']]
    principal_id: str
    agent_id: NotRequired[str]
    agent_instance_id: NotRequired[str]
    delegation_refs: list[ExecutionReceiptDelegationRefsItem]
    delegation_digest: str
    policy_bundle_digest: str
    approval_refs: list[ExecutionReceiptApprovalRefsItem]
    evidence_root: str
    assurance: Literal['OBSERVE_ONLY', 'ADVISORY', 'PRE_EXECUTION_GATE', 'SDK_GATED', 'MANAGED_EXECUTION', 'MANAGED_EXECUTION_WITH_RECONCILIATION']
    previous_receipt: NotRequired[ExecutionReceiptPreviousReceipt]

class ExecutionReceiptEnvelope(TypedDict):
    payload: ExecutionReceipt
    signature: str

class ExecutionRecordPreState(TypedDict):
    id: str
    digest: str

class ExecutionRecordPostState(TypedDict):
    id: str
    digest: str

class ExecutionRecordRawResultEvidence(TypedDict):
    id: str
    digest: str

class ExecutionRecord(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    execution_id: str
    action_id: str
    action_digest: str
    decision_id: str
    decision_digest: str
    adapter_id: str
    adapter_version: str
    actual_capability: Literal['L0', 'L1', 'L2', 'L3', 'L4']
    execution_status: Literal['NOT_STARTED', 'CLAIMED', 'DISPATCHING', 'IN_PROGRESS', 'EXECUTED', 'EXECUTION_FAILED', 'OUTCOME_UNKNOWN']
    reconciliation_status: Literal['NOT_STARTED', 'IN_PROGRESS', 'VERIFIED', 'DRIFT_DETECTED', 'RECONCILIATION_FAILED', 'INDETERMINATE']
    pre_state: NotRequired[ExecutionRecordPreState]
    post_state: NotRequired[ExecutionRecordPostState]
    raw_result_evidence: NotRequired[ExecutionRecordRawResultEvidence]
    reason_codes: list[Literal['IDENTITY_UNVERIFIED', 'AGENT_REVOKED', 'DELEGATION_MISSING', 'DELEGATION_EXPIRED', 'DELEGATION_SCOPE_VIOLATION', 'DELEGATION_DEPTH_EXCEEDED', 'POLICY_DENIED', 'POLICY_UNAVAILABLE', 'POLICY_INVALID', 'EVIDENCE_MISSING', 'EVIDENCE_STALE', 'SIGNAL_REQUIRED', 'SIGNAL_UNAVAILABLE', 'SIGNAL_DISAGREEMENT', 'APPROVAL_REQUIRED', 'APPROVAL_EXPIRED', 'APPROVAL_DENIED', 'ACTION_CHANGED', 'ARTIFACT_MISMATCH', 'RESOURCE_CHANGED', 'EXECUTION_FAILED', 'RECONCILIATION_FAILED', 'DRIFT_DETECTED', 'SIGNATURE_INVALID', 'REPLAY_DETECTED', 'SECRET_SOURCE_ACCESSED', 'SECRET_RELEASE_CLAIMED', 'SECRET_DELIVERY_NOT_ATTESTED']]
    claim_id: str
    idempotency_key: str
    target_operation_id: NotRequired[str]
    started_at: NotRequired[str]
    completed_at: NotRequired[str]

class ExternalExecutionRequestEvidenceRefsItem(TypedDict):
    id: str
    digest: str

class ExternalExecutionRequest(TypedDict):
    schema_version: Literal['1.0']
    idempotency_key: str
    result: Literal['SUCCEEDED', 'FAILED', 'PARTIAL', 'CANCELLED', 'UNKNOWN']
    evidence_refs: list[ExternalExecutionRequestEvidenceRefsItem]
    assurance: Literal['SDK_GATED']

class IdentityCredential(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    credential_id: str
    binding_id: str
    expires_at: str
    status: Literal['active', 'revoked']
    version: float

class IdentityCredentialRevocation(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    expected_version: float
    idempotency_key: str
    organization_id: NotRequired[str]
    principal_id: NotRequired[str]
    agent_id: NotRequired[str]
    agent_instance_id: NotRequired[str]

class IdentityEnrollment(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    expected_generation: float
    organization: Organization
    owner: Principal
    principal: Principal
    agent: AgentIdentity
    instance: AgentInstance
    binding: WorkloadBinding
    idempotency_key: str

class IdentityEnrollmentResult(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    event_id: str
    identity_generation: float
    binding_id: str
    instance_id: str

class IdentityEvent(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    event_id: str
    actor_id: str
    object_id: str
    version: float
    identity_generation: float
    operation: Literal['enroll', 'authenticate', 'read', 'revoke']
    occurred_at: str
    request_id: str

class IdentityHints(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: NotRequired[str]
    organization_id: NotRequired[str]
    principal_id: NotRequired[str]
    agent_id: NotRequired[str]
    agent_instance_id: NotRequired[str]

class IdentityProjection(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    organization_id: str
    principal_id: str
    agent_id: str
    instance_id: str
    owner_principal_id: str
    credential_id: str
    valid_until: str

class IdentityRevocationRequest(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    target_kind: Literal['tenant', 'principal', 'agent', 'instance', 'binding', 'credential']
    target_id: str
    expected_version: float
    idempotency_key: str

class IdentityRevocationResult(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    event_id: str
    target_kind: Literal['tenant', 'principal', 'agent', 'instance', 'binding', 'credential']
    target_id: str
    version: float
    identity_generation: float

class IdentityServiceRequestVariant1(TypedDict):
    schema_version: Literal['1.0']
    operation: Literal['identity']
    body: IdentityHints

class IdentityServiceRequestVariant2(TypedDict):
    schema_version: Literal['1.0']
    operation: Literal['enroll']
    body: IdentityEnrollment

class IdentityServiceRequestVariant3(TypedDict):
    schema_version: Literal['1.0']
    operation: Literal['revoke']
    body: IdentityRevocationRequest

class IdentityServiceRequestVariant4Body(TypedDict):
    expected_revision: float

class IdentityServiceRequestVariant4(TypedDict):
    schema_version: Literal['1.0']
    operation: Literal['refresh-trust']
    body: IdentityServiceRequestVariant4Body

class IdentityServiceRequestVariant5(TypedDict):
    schema_version: Literal['1.0']
    operation: Literal['revoke-assertion']
    body: IdentityCredentialRevocation

class IdentityTrustResult(TypedDict):
    revision: float

class InclusionProof(TypedDict):
    log_id: str
    tree_size: float
    leaf_index: float
    siblings: list[str]

class KeyHistoryKeysItem(TypedDict):
    key_id: str
    algorithm: Literal['Ed25519', 'P256']
    public_key: str
    not_before: str
    not_after: str
    retired_at: NotRequired[str]
    invalid_from: NotRequired[str]
    entire_history_invalid: bool

class KeyHistory(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    issuer: str
    purpose: Literal['action-intent', 'delegation-grant', 'policy-bundle', 'policy-activation', 'policy-decision', 'decision-evaluation', 'approval-record', 'execution-authorization', 'execution-admission', 'evidence-record', 'execution-receipt', 'log-checkpoint']
    keys: list[KeyHistoryKeysItem]

class LogCheckpoint(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    kind: Literal['log-checkpoint']
    issuer: str
    algorithm: Literal['Ed25519', 'P256']
    key_id: str
    issued_at: str
    log_id: str
    tree_size: float
    root_hash: str
    timestamp: str

class LogCheckpointEnvelope(TypedDict):
    payload: LogCheckpoint
    signature: str

class ObservedStateEvidenceRef(TypedDict):
    id: str
    digest: str

class ObservedState(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    observation_id: str
    action_id: str
    desired_state_digest: str
    observed_state_digest: str
    observer_identity: str
    trust_class: Literal['first_party_observed', 'third_party_signed', 'third_party_unsigned', 'agent_asserted', 'human_asserted']
    observed_at: str
    collected_at: str
    evidence_ref: ObservedStateEvidenceRef
    resource_version: NotRequired[str]

class OperationResponse(TypedDict):
    schema_version: Literal['1.0']
    action_id: str
    operation_id: str
    state: ActionState

class Organization(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    organization_id: str
    status: Literal['active', 'suspended', 'revoked']
    version: float

class PolicyActivationReviewEvidenceItem(TypedDict):
    id: str
    digest: str

class PolicyActivation(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    kind: Literal['policy-activation']
    issuer: str
    algorithm: Literal['Ed25519', 'P256']
    key_id: str
    issued_at: str
    activation_id: str
    bundle_digest: str
    generation: float
    actor_principal_id: str
    review_evidence: list[PolicyActivationReviewEvidenceItem]

class PolicyActivationEnvelope(TypedDict):
    payload: PolicyActivation
    signature: str

class PolicyBundleRulesItem(TypedDict):
    path: str
    content_digest: str

class PolicyBundleRequiredSignalsItem(TypedDict):
    id: str
    digest: str

class PolicyBundleBudgets(TypedDict):
    decision_ttl_ms: float
    approval_ttl_ms: float
    evidence_ttl_ms: float
    signal_ttl_ms: float
    provider_deadline_ms: float
    max_attempts: float
    convergence_deadline_ms: float
    allowed_clock_skew_ms: float

class PolicyBundle(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    kind: Literal['policy-bundle']
    issuer: str
    algorithm: Literal['Ed25519', 'P256']
    key_id: str
    issued_at: str
    bundle_id: str
    bundle_version: float
    engine: Literal['OPA', 'Cedar']
    engine_version: str
    language_version: str
    schema_versions: list[Literal['1.0']]
    rules: list[PolicyBundleRulesItem]
    required_facts: list[str]
    required_signals: list[PolicyBundleRequiredSignalsItem]
    required_approvals: list[str]
    budgets: PolicyBundleBudgets

class PolicyBundleEnvelope(TypedDict):
    payload: PolicyBundle
    signature: str

class PolicyDecisionSignalRefsItem(TypedDict):
    id: str
    digest: str

class PolicyDecisionRequiredObligationsItemVariant1(TypedDict):
    type: Literal['set']
    field: Literal['action_type', 'resource_id', 'task_id', 'environment', 'region']
    values: list[str]

class PolicyDecisionRequiredObligationsItemVariant2(TypedDict):
    type: Literal['iam_grant']
    role_arns: list[str]
    principal_arns: list[str]
    permissions: list[str]
    resource_arns: list[str]

class PolicyDecisionRequiredObligationsItemVariant3(TypedDict):
    type: Literal['integer_range']
    field: Literal['spend_minor_units', 'mutation_count', 'uses']
    minimum: float
    maximum: float

class PolicyDecisionRequiredObligationsItemVariant4(TypedDict):
    type: Literal['required_evidence']
    evidence_type: str
    trust_classes: list[Literal['first_party_observed', 'third_party_signed', 'third_party_unsigned', 'agent_asserted', 'human_asserted']]

class PolicyDecisionRequiredObligationsItemVariant5(TypedDict):
    type: Literal['secret_read']
    purposes: list[str]
    version_ids: list[str]
    recipient_principal_ids: list[str]

class PolicyDecision(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    kind: Literal['policy-decision']
    issuer: str
    algorithm: Literal['Ed25519', 'P256']
    key_id: str
    issued_at: str
    decision_id: str
    action_id: str
    action_digest: str
    principal_id: str
    agent_id: NotRequired[str]
    agent_instance_id: NotRequired[str]
    policy_bundle_digest: str
    activation_generation: float
    delegation_state_digest: str
    delegation_generation: float
    evidence_root: str
    signal_refs: list[PolicyDecisionSignalRefsItem]
    outcome: Literal['ALLOW', 'DENY', 'REQUIRE_APPROVAL', 'REQUIRE_VERIFICATION', 'DEFER', 'ERROR_FAIL_CLOSED']
    reason_codes: list[Literal['IDENTITY_UNVERIFIED', 'AGENT_REVOKED', 'DELEGATION_MISSING', 'DELEGATION_EXPIRED', 'DELEGATION_SCOPE_VIOLATION', 'DELEGATION_DEPTH_EXCEEDED', 'POLICY_DENIED', 'POLICY_UNAVAILABLE', 'POLICY_INVALID', 'EVIDENCE_MISSING', 'EVIDENCE_STALE', 'SIGNAL_REQUIRED', 'SIGNAL_UNAVAILABLE', 'SIGNAL_DISAGREEMENT', 'APPROVAL_REQUIRED', 'APPROVAL_EXPIRED', 'APPROVAL_DENIED', 'ACTION_CHANGED', 'ARTIFACT_MISMATCH', 'RESOURCE_CHANGED', 'EXECUTION_FAILED', 'RECONCILIATION_FAILED', 'DRIFT_DETECTED', 'SIGNATURE_INVALID', 'REPLAY_DETECTED', 'SECRET_SOURCE_ACCESSED', 'SECRET_RELEASE_CLAIMED', 'SECRET_DELIVERY_NOT_ATTESTED']]
    matched_rules: list[str]
    required_obligations: list[PolicyDecisionRequiredObligationsItem]
    risk_tier: Literal['R0', 'R1', 'R2', 'R3', 'R4']
    expires_at: str
    nonce: str

class PolicyDecisionEnvelope(TypedDict):
    payload: PolicyDecision
    signature: str

class PostgresNormalizationRequestNativeRequest(TypedDict):
    sql: str

class PostgresNormalizationRequestDelegationChainItem(TypedDict):
    id: str
    digest: str

class PostgresNormalizationRequestTaskRefsItem(TypedDict):
    id: str
    digest: str

class PostgresNormalizationRequestArtifactRefsItem(TypedDict):
    id: str
    digest: str

class PostgresNormalizationRequestContextRefsItem(TypedDict):
    id: str
    digest: str

class PostgresNormalizationRequest(TypedDict):
    idempotency_key: str
    native_request: PostgresNormalizationRequestNativeRequest
    delegation_chain: list[PostgresNormalizationRequestDelegationChainItem]
    task_refs: list[PostgresNormalizationRequestTaskRefsItem]
    artifact_refs: list[PostgresNormalizationRequestArtifactRefsItem]
    context_refs: list[PostgresNormalizationRequestContextRefsItem]

class Principal(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    organization_id: str
    principal_id: str
    principal_type: Literal['human', 'service', 'agent']
    status: Literal['active', 'suspended', 'revoked']
    display_name: NotRequired[str]

class ReceiptBundle(TypedDict):
    schema_version: Literal['1.0']
    receipt: ExecutionReceiptEnvelope
    action: NotRequired[ActionIntent]
    decision: NotRequired[PolicyDecisionEnvelope]
    policy: NotRequired[PolicyBundleEnvelope]
    evidence: NotRequired[list[EvidenceRecordEnvelope]]
    delegations: NotRequired[list[DelegationGrantEnvelope]]
    approvals: NotRequired[list[ApprovalRecordEnvelope]]
    checkpoint: NotRequired[LogCheckpointEnvelope]
    inclusion: NotRequired[InclusionProof]
    consistency: NotRequired[ConsistencyProof]
    key_history: NotRequired[list[KeyHistory]]

class ReceiptBundleV11(TypedDict):
    schema_version: Literal['1.1']
    receipt: ExecutionReceiptEnvelope
    action: NotRequired[ActionIntent]
    decision: NotRequired[PolicyDecisionEnvelope]
    policy: NotRequired[PolicyBundleEnvelope]
    signal_evidence: NotRequired[list[DecisionSignalAttestationV11]]
    evidence: NotRequired[list[EvidenceRecordEnvelope]]
    delegations: NotRequired[list[DelegationGrantEnvelope]]
    approvals: NotRequired[list[ApprovalRecordEnvelope]]
    checkpoint: NotRequired[LogCheckpointEnvelope]
    inclusion: NotRequired[InclusionProof]
    consistency: NotRequired[ConsistencyProof]
    key_history: NotRequired[list[KeyHistory]]

class ReceiptResponseVariant1(TypedDict):
    schema_version: Literal['1.0']
    status: Literal['PENDING']
    action_id: str
    state: ActionState

class ReceiptResponseVariant2(TypedDict):
    schema_version: Literal['1.0']
    status: Literal['AVAILABLE']
    action_id: str
    bundle: ReceiptBundle

class ReconciliationResultBefore(TypedDict):
    id: str
    digest: str

class ReconciliationResultAfter(TypedDict):
    id: str
    digest: str

class ReconciliationResult(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    reconciliation_id: str
    action_id: str
    desired_state_digest: str
    observed_state_digest: NotRequired[str]
    status: Literal['VERIFIED', 'DRIFT_DETECTED', 'RECONCILIATION_FAILED', 'INDETERMINATE']
    before: NotRequired[ReconciliationResultBefore]
    after: NotRequired[ReconciliationResultAfter]
    observer_identity: str
    reason_codes: list[Literal['IDENTITY_UNVERIFIED', 'AGENT_REVOKED', 'DELEGATION_MISSING', 'DELEGATION_EXPIRED', 'DELEGATION_SCOPE_VIOLATION', 'DELEGATION_DEPTH_EXCEEDED', 'POLICY_DENIED', 'POLICY_UNAVAILABLE', 'POLICY_INVALID', 'EVIDENCE_MISSING', 'EVIDENCE_STALE', 'SIGNAL_REQUIRED', 'SIGNAL_UNAVAILABLE', 'SIGNAL_DISAGREEMENT', 'APPROVAL_REQUIRED', 'APPROVAL_EXPIRED', 'APPROVAL_DENIED', 'ACTION_CHANGED', 'ARTIFACT_MISMATCH', 'RESOURCE_CHANGED', 'EXECUTION_FAILED', 'RECONCILIATION_FAILED', 'DRIFT_DETECTED', 'SIGNATURE_INVALID', 'REPLAY_DETECTED', 'SECRET_SOURCE_ACCESSED', 'SECRET_RELEASE_CLAIMED', 'SECRET_DELIVERY_NOT_ATTESTED']]
    completed_at: str

class TaskReferenceRequest(TypedDict):
    schema_version: Literal['1.0']
    task_id: str
    document: TaskReferenceRequestDocument

class TaskReferenceResult(TypedDict):
    content_digest: str
    evidence_id: str
    trust_class: Literal['agent_asserted']

class Tenant(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    status: Literal['active', 'suspended', 'revoked']
    identity_generation: float
    version: float

class VerificationResultChecks(TypedDict):
    schema: Literal['PASS', 'FAIL', 'NOT_PROVIDED', 'NOT_REQUIRED', 'UNAVAILABLE']
    signature: Literal['PASS', 'FAIL', 'NOT_PROVIDED', 'NOT_REQUIRED', 'UNAVAILABLE']
    issuer_at_issuance: Literal['PASS', 'FAIL', 'NOT_PROVIDED', 'NOT_REQUIRED', 'UNAVAILABLE']
    transparency: Literal['PASS', 'FAIL', 'NOT_PROVIDED', 'NOT_REQUIRED', 'UNAVAILABLE']
    policy_digest: Literal['PASS', 'FAIL', 'NOT_PROVIDED', 'NOT_REQUIRED', 'UNAVAILABLE']
    action_digest: Literal['PASS', 'FAIL', 'NOT_PROVIDED', 'NOT_REQUIRED', 'UNAVAILABLE']
    evidence_root: Literal['PASS', 'FAIL', 'NOT_PROVIDED', 'NOT_REQUIRED', 'UNAVAILABLE']

class VerificationResult(TypedDict):
    schema_version: Literal['1.0']
    status: Literal['VERIFIED_UNDER_POLICY', 'INVALID', 'INCOMPLETE', 'UNSUPPORTED']
    checks: VerificationResultChecks
    assurance: NotRequired[Literal['OBSERVE_ONLY', 'ADVISORY', 'PRE_EXECUTION_GATE', 'SDK_GATED', 'MANAGED_EXECUTION', 'MANAGED_EXECUTION_WITH_RECONCILIATION']]
    execution_status: NotRequired[Literal['NOT_STARTED', 'CLAIMED', 'DISPATCHING', 'IN_PROGRESS', 'EXECUTED', 'EXECUTION_FAILED', 'OUTCOME_UNKNOWN']]
    reconciliation_status: NotRequired[Literal['NOT_STARTED', 'IN_PROGRESS', 'VERIFIED', 'DRIFT_DETECTED', 'RECONCILIATION_FAILED', 'INDETERMINATE']]
    diagnostic_codes: list[str]

class VerificationResultV11Checks(TypedDict):
    schema: Literal['PASS', 'FAIL', 'NOT_PROVIDED', 'NOT_REQUIRED', 'UNAVAILABLE']
    signature: Literal['PASS', 'FAIL', 'NOT_PROVIDED', 'NOT_REQUIRED', 'UNAVAILABLE']
    issuer_at_issuance: Literal['PASS', 'FAIL', 'NOT_PROVIDED', 'NOT_REQUIRED', 'UNAVAILABLE']
    transparency: Literal['PASS', 'FAIL', 'NOT_PROVIDED', 'NOT_REQUIRED', 'UNAVAILABLE']
    policy_digest: Literal['PASS', 'FAIL', 'NOT_PROVIDED', 'NOT_REQUIRED', 'UNAVAILABLE']
    action_digest: Literal['PASS', 'FAIL', 'NOT_PROVIDED', 'NOT_REQUIRED', 'UNAVAILABLE']
    evidence_root: Literal['PASS', 'FAIL', 'NOT_PROVIDED', 'NOT_REQUIRED', 'UNAVAILABLE']
    signals: Literal['PASS', 'FAIL', 'NOT_PROVIDED', 'NOT_REQUIRED', 'UNAVAILABLE']

class VerificationResultV11(TypedDict):
    schema_version: Literal['1.1']
    status: Literal['VERIFIED_UNDER_POLICY', 'INVALID', 'INCOMPLETE', 'UNSUPPORTED']
    checks: VerificationResultV11Checks
    assurance: NotRequired[Literal['OBSERVE_ONLY', 'ADVISORY', 'PRE_EXECUTION_GATE', 'SDK_GATED', 'MANAGED_EXECUTION', 'MANAGED_EXECUTION_WITH_RECONCILIATION']]
    execution_status: NotRequired[Literal['NOT_STARTED', 'CLAIMED', 'DISPATCHING', 'IN_PROGRESS', 'EXECUTED', 'EXECUTION_FAILED', 'OUTCOME_UNKNOWN']]
    reconciliation_status: NotRequired[Literal['NOT_STARTED', 'IN_PROGRESS', 'VERIFIED', 'DRIFT_DETECTED', 'RECONCILIATION_FAILED', 'INDETERMINATE']]
    diagnostic_codes: list[str]

class WorkloadBinding(TypedDict):
    schema_version: Literal['1.0']
    tenant_id: str
    organization_id: str
    principal_id: str
    agent_id: str
    instance_id: str
    binding_id: str
    issuer: str
    subject: str
    external_run_id: str
    audience: str
    purpose: Literal['workload']
    not_before: str
    expires_at: str
    status: Literal['active', 'suspended', 'revoked']
    version: float

ActionIntent: TypeAlias = ActionIntentVariant1 | ActionIntentVariant2 | ActionIntentVariant3 | ActionIntentVariant4 | ActionIntentVariant5

ActionProposal: TypeAlias = ActionProposalVariant1 | ActionProposalVariant2 | ActionProposalVariant3 | ActionProposalVariant4 | ActionProposalVariant5

ApprovalRecordScopeConstraintsItem: TypeAlias = ApprovalRecordScopeConstraintsItemVariant1 | ApprovalRecordScopeConstraintsItemVariant2 | ApprovalRecordScopeConstraintsItemVariant3 | ApprovalRecordScopeConstraintsItemVariant4 | ApprovalRecordScopeConstraintsItemVariant5

DecisionResponse: TypeAlias = DecisionResponseVariant1 | DecisionResponseVariant2

DecisionSignalValue: TypeAlias = DecisionSignalValueVariant1 | DecisionSignalValueVariant2 | DecisionSignalValueVariant3

DecisionSignalAttestationV11LifecycleEvidenceReport: TypeAlias = dict[str, Any]

DecisionSignalV11ValueVariant4Value: TypeAlias = dict[str, Any]

DecisionSignalV11Value: TypeAlias = DecisionSignalV11ValueVariant1 | DecisionSignalV11ValueVariant2 | DecisionSignalV11ValueVariant3 | DecisionSignalV11ValueVariant4

DelegationAgentCeilingScopeConstraintsItem: TypeAlias = DelegationAgentCeilingScopeConstraintsItemVariant1 | DelegationAgentCeilingScopeConstraintsItemVariant2 | DelegationAgentCeilingScopeConstraintsItemVariant3 | DelegationAgentCeilingScopeConstraintsItemVariant4 | DelegationAgentCeilingScopeConstraintsItemVariant5

DelegationCreateRequestAncestry: TypeAlias = DelegationCreateRequestAncestryVariant1 | DelegationCreateRequestAncestryVariant2

DelegationCreateRequestScopeConstraintsItem: TypeAlias = DelegationCreateRequestScopeConstraintsItemVariant1 | DelegationCreateRequestScopeConstraintsItemVariant2 | DelegationCreateRequestScopeConstraintsItemVariant3 | DelegationCreateRequestScopeConstraintsItemVariant4 | DelegationCreateRequestScopeConstraintsItemVariant5

DelegationGrantAncestry: TypeAlias = DelegationGrantAncestryVariant1 | DelegationGrantAncestryVariant2

DelegationGrantScopeConstraintsItem: TypeAlias = DelegationGrantScopeConstraintsItemVariant1 | DelegationGrantScopeConstraintsItemVariant2 | DelegationGrantScopeConstraintsItemVariant3 | DelegationGrantScopeConstraintsItemVariant4 | DelegationGrantScopeConstraintsItemVariant5

DelegationInstallRequestObjectVariant1: TypeAlias = DelegationRootAuthority

DelegationInstallRequestObjectVariant2: TypeAlias = DelegationAgentCeiling

DelegationInstallRequestObject: TypeAlias = DelegationInstallRequestObjectVariant1 | DelegationInstallRequestObjectVariant2

DelegationRootAuthorityScopeConstraintsItem: TypeAlias = DelegationRootAuthorityScopeConstraintsItemVariant1 | DelegationRootAuthorityScopeConstraintsItemVariant2 | DelegationRootAuthorityScopeConstraintsItemVariant3 | DelegationRootAuthorityScopeConstraintsItemVariant4 | DelegationRootAuthorityScopeConstraintsItemVariant5

DelegationServiceRequest: TypeAlias = DelegationServiceRequestVariant1 | DelegationServiceRequestVariant2 | DelegationServiceRequestVariant3 | DelegationServiceRequestVariant4 | DelegationServiceRequestVariant5 | DelegationServiceRequestVariant6 | DelegationServiceRequestVariant7 | DelegationServiceRequestVariant8

DelegationStateEffectiveScopeConstraintsItem: TypeAlias = DelegationStateEffectiveScopeConstraintsItemVariant1 | DelegationStateEffectiveScopeConstraintsItemVariant2 | DelegationStateEffectiveScopeConstraintsItemVariant3 | DelegationStateEffectiveScopeConstraintsItemVariant4 | DelegationStateEffectiveScopeConstraintsItemVariant5

DelegationStateObligationsItem: TypeAlias = DelegationStateObligationsItemVariant1 | DelegationStateObligationsItemVariant2 | DelegationStateObligationsItemVariant3 | DelegationStateObligationsItemVariant4 | DelegationStateObligationsItemVariant5

IdentityServiceRequest: TypeAlias = IdentityServiceRequestVariant1 | IdentityServiceRequestVariant2 | IdentityServiceRequestVariant3 | IdentityServiceRequestVariant4 | IdentityServiceRequestVariant5

PolicyDecisionRequiredObligationsItem: TypeAlias = PolicyDecisionRequiredObligationsItemVariant1 | PolicyDecisionRequiredObligationsItemVariant2 | PolicyDecisionRequiredObligationsItemVariant3 | PolicyDecisionRequiredObligationsItemVariant4 | PolicyDecisionRequiredObligationsItemVariant5

ReceiptResponse: TypeAlias = ReceiptResponseVariant1 | ReceiptResponseVariant2

TaskReferenceRequestDocument: TypeAlias = dict[str, Any]

VerificationResultUnionVariant1: TypeAlias = VerificationResult

VerificationResultUnionVariant2: TypeAlias = VerificationResultV11

VerificationResultUnion: TypeAlias = VerificationResultUnionVariant1 | VerificationResultUnionVariant2
