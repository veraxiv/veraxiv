// Generated; catalog validation must precede deserialization.
pub type JsonValue = serde_json::Value;
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant1DelegationChainItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant1TaskRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant1ArtifactRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant1ContextRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant1Resource {
    pub provider: String,
    pub r#type: String,
    pub id: String,
    pub environment: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant1Parameters {
    pub content_digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant1 {
    pub schema_version: String,
    pub tenant_id: String,
    pub kind: String,
    pub action_id: String,
    pub organization_id: String,
    pub principal_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_instance_id: Option<String>,
    pub delegation_chain: Vec<ActionIntentVariant1DelegationChainItem>,
    pub task_refs: Vec<ActionIntentVariant1TaskRefsItem>,
    pub artifact_refs: Vec<ActionIntentVariant1ArtifactRefsItem>,
    pub context_refs: Vec<ActionIntentVariant1ContextRefsItem>,
    pub idempotency_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub action_type: String,
    pub normalizer_id: String,
    pub normalizer_version: String,
    pub resource: ActionIntentVariant1Resource,
    pub parameters: ActionIntentVariant1Parameters,
    pub created_at: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant2DelegationChainItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant2TaskRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant2ArtifactRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant2ContextRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant2Resource {
    pub provider: String,
    pub r#type: String,
    pub id: String,
    pub role_arn: String,
    pub environment: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant2Parameters {
    pub principal_arn: String,
    pub permissions: Vec<String>,
    pub resource_arns: Vec<String>,
    pub request_digest: String,
    pub target_state_digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant2 {
    pub schema_version: String,
    pub tenant_id: String,
    pub kind: String,
    pub action_id: String,
    pub organization_id: String,
    pub principal_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_instance_id: Option<String>,
    pub delegation_chain: Vec<ActionIntentVariant2DelegationChainItem>,
    pub task_refs: Vec<ActionIntentVariant2TaskRefsItem>,
    pub artifact_refs: Vec<ActionIntentVariant2ArtifactRefsItem>,
    pub context_refs: Vec<ActionIntentVariant2ContextRefsItem>,
    pub idempotency_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub action_type: String,
    pub normalizer_id: String,
    pub normalizer_version: String,
    pub resource: ActionIntentVariant2Resource,
    pub parameters: ActionIntentVariant2Parameters,
    pub created_at: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant3DelegationChainItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant3TaskRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant3ArtifactRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant3ContextRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant3Resource {
    pub provider: String,
    pub r#type: String,
    pub id: String,
    pub database: String,
    pub schema: String,
    pub table: String,
    pub environment: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant3Parameters {
    pub operation: String,
    pub request_digest: String,
    pub target_state_digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant3 {
    pub schema_version: String,
    pub tenant_id: String,
    pub kind: String,
    pub action_id: String,
    pub organization_id: String,
    pub principal_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_instance_id: Option<String>,
    pub delegation_chain: Vec<ActionIntentVariant3DelegationChainItem>,
    pub task_refs: Vec<ActionIntentVariant3TaskRefsItem>,
    pub artifact_refs: Vec<ActionIntentVariant3ArtifactRefsItem>,
    pub context_refs: Vec<ActionIntentVariant3ContextRefsItem>,
    pub idempotency_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub action_type: String,
    pub normalizer_id: String,
    pub normalizer_version: String,
    pub resource: ActionIntentVariant3Resource,
    pub parameters: ActionIntentVariant3Parameters,
    pub created_at: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant4DelegationChainItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant4TaskRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant4ArtifactRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant4ContextRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant4Resource {
    pub provider: String,
    pub r#type: String,
    pub id: String,
    pub database: String,
    pub schema: String,
    pub table: String,
    pub environment: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant4Parameters {
    pub operation: String,
    pub request_digest: String,
    pub target_state_digest: String,
    pub predicate_digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant4 {
    pub schema_version: String,
    pub tenant_id: String,
    pub kind: String,
    pub action_id: String,
    pub organization_id: String,
    pub principal_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_instance_id: Option<String>,
    pub delegation_chain: Vec<ActionIntentVariant4DelegationChainItem>,
    pub task_refs: Vec<ActionIntentVariant4TaskRefsItem>,
    pub artifact_refs: Vec<ActionIntentVariant4ArtifactRefsItem>,
    pub context_refs: Vec<ActionIntentVariant4ContextRefsItem>,
    pub idempotency_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub action_type: String,
    pub normalizer_id: String,
    pub normalizer_version: String,
    pub resource: ActionIntentVariant4Resource,
    pub parameters: ActionIntentVariant4Parameters,
    pub created_at: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant5DelegationChainItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant5TaskRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant5ArtifactRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant5ContextRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant5Resource {
    pub provider: String,
    pub r#type: String,
    pub namespace: String,
    pub secret_id: String,
    pub environment: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant5Parameters {
    pub version_id: String,
    pub object_digest: String,
    pub purpose: String,
    pub recipient_principal_id: String,
    pub data_class: String,
    pub delivery_mode: String,
    pub source_configuration_reference: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionIntentVariant5 {
    pub schema_version: String,
    pub tenant_id: String,
    pub kind: String,
    pub action_id: String,
    pub organization_id: String,
    pub principal_id: String,
    pub agent_id: String,
    pub agent_instance_id: String,
    pub delegation_chain: Vec<ActionIntentVariant5DelegationChainItem>,
    pub task_refs: Vec<ActionIntentVariant5TaskRefsItem>,
    pub artifact_refs: Vec<ActionIntentVariant5ArtifactRefsItem>,
    pub context_refs: Vec<ActionIntentVariant5ContextRefsItem>,
    pub idempotency_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub action_type: String,
    pub normalizer_id: String,
    pub normalizer_version: String,
    pub resource: ActionIntentVariant5Resource,
    pub parameters: ActionIntentVariant5Parameters,
    pub created_at: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum ActionIntent {
    Variant1(Box<ActionIntentVariant1>),
    Variant2(Box<ActionIntentVariant2>),
    Variant3(Box<ActionIntentVariant3>),
    Variant4(Box<ActionIntentVariant4>),
    Variant5(Box<ActionIntentVariant5>),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionNormalizationResponse {
    pub schema_version: String,
    pub proposal: ActionProposal,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant1DelegationChainItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant1TaskRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant1ArtifactRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant1ContextRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant1Resource {
    pub provider: String,
    pub r#type: String,
    pub id: String,
    pub environment: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant1Parameters {
    pub content_digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant1 {
    pub schema_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_instance_id: Option<String>,
    pub delegation_chain: Vec<ActionProposalVariant1DelegationChainItem>,
    pub task_refs: Vec<ActionProposalVariant1TaskRefsItem>,
    pub artifact_refs: Vec<ActionProposalVariant1ArtifactRefsItem>,
    pub context_refs: Vec<ActionProposalVariant1ContextRefsItem>,
    pub idempotency_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<String>,
    pub action_type: String,
    pub normalizer_id: String,
    pub normalizer_version: String,
    pub resource: ActionProposalVariant1Resource,
    pub parameters: ActionProposalVariant1Parameters,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant2DelegationChainItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant2TaskRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant2ArtifactRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant2ContextRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant2Resource {
    pub provider: String,
    pub r#type: String,
    pub id: String,
    pub role_arn: String,
    pub environment: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant2Parameters {
    pub principal_arn: String,
    pub permissions: Vec<String>,
    pub resource_arns: Vec<String>,
    pub request_digest: String,
    pub target_state_digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant2 {
    pub schema_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_instance_id: Option<String>,
    pub delegation_chain: Vec<ActionProposalVariant2DelegationChainItem>,
    pub task_refs: Vec<ActionProposalVariant2TaskRefsItem>,
    pub artifact_refs: Vec<ActionProposalVariant2ArtifactRefsItem>,
    pub context_refs: Vec<ActionProposalVariant2ContextRefsItem>,
    pub idempotency_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<String>,
    pub action_type: String,
    pub normalizer_id: String,
    pub normalizer_version: String,
    pub resource: ActionProposalVariant2Resource,
    pub parameters: ActionProposalVariant2Parameters,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant3DelegationChainItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant3TaskRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant3ArtifactRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant3ContextRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant3Resource {
    pub provider: String,
    pub r#type: String,
    pub id: String,
    pub database: String,
    pub schema: String,
    pub table: String,
    pub environment: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant3Parameters {
    pub operation: String,
    pub request_digest: String,
    pub target_state_digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant3 {
    pub schema_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_instance_id: Option<String>,
    pub delegation_chain: Vec<ActionProposalVariant3DelegationChainItem>,
    pub task_refs: Vec<ActionProposalVariant3TaskRefsItem>,
    pub artifact_refs: Vec<ActionProposalVariant3ArtifactRefsItem>,
    pub context_refs: Vec<ActionProposalVariant3ContextRefsItem>,
    pub idempotency_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<String>,
    pub action_type: String,
    pub normalizer_id: String,
    pub normalizer_version: String,
    pub resource: ActionProposalVariant3Resource,
    pub parameters: ActionProposalVariant3Parameters,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant4DelegationChainItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant4TaskRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant4ArtifactRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant4ContextRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant4Resource {
    pub provider: String,
    pub r#type: String,
    pub id: String,
    pub database: String,
    pub schema: String,
    pub table: String,
    pub environment: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant4Parameters {
    pub operation: String,
    pub request_digest: String,
    pub target_state_digest: String,
    pub predicate_digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant4 {
    pub schema_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_instance_id: Option<String>,
    pub delegation_chain: Vec<ActionProposalVariant4DelegationChainItem>,
    pub task_refs: Vec<ActionProposalVariant4TaskRefsItem>,
    pub artifact_refs: Vec<ActionProposalVariant4ArtifactRefsItem>,
    pub context_refs: Vec<ActionProposalVariant4ContextRefsItem>,
    pub idempotency_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<String>,
    pub action_type: String,
    pub normalizer_id: String,
    pub normalizer_version: String,
    pub resource: ActionProposalVariant4Resource,
    pub parameters: ActionProposalVariant4Parameters,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant5DelegationChainItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant5TaskRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant5ArtifactRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant5ContextRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant5Resource {
    pub provider: String,
    pub r#type: String,
    pub namespace: String,
    pub secret_id: String,
    pub environment: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant5Parameters {
    pub version_id: String,
    pub object_digest: String,
    pub purpose: String,
    pub recipient_principal_id: String,
    pub data_class: String,
    pub delivery_mode: String,
    pub source_configuration_reference: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposalVariant5 {
    pub schema_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_instance_id: Option<String>,
    pub delegation_chain: Vec<ActionProposalVariant5DelegationChainItem>,
    pub task_refs: Vec<ActionProposalVariant5TaskRefsItem>,
    pub artifact_refs: Vec<ActionProposalVariant5ArtifactRefsItem>,
    pub context_refs: Vec<ActionProposalVariant5ContextRefsItem>,
    pub idempotency_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<String>,
    pub action_type: String,
    pub normalizer_id: String,
    pub normalizer_version: String,
    pub resource: ActionProposalVariant5Resource,
    pub parameters: ActionProposalVariant5Parameters,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum ActionProposal {
    Variant1(Box<ActionProposalVariant1>),
    Variant2(Box<ActionProposalVariant2>),
    Variant3(Box<ActionProposalVariant3>),
    Variant4(Box<ActionProposalVariant4>),
    Variant5(Box<ActionProposalVariant5>),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionStateDispatchEvidence {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionStateExternalExecutionEvidence {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionStateTrustedObservationsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionStateSignedSnapshot {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionState {
    pub schema_version: String,
    pub tenant_id: String,
    pub action_id: String,
    pub action_version: f64,
    pub lifecycle: String,
    pub authorization: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_status: Option<String>,
    pub execution: String,
    pub reconciliation: String,
    pub receipt: String,
    pub normalization_complete: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispatch_evidence: Option<ActionStateDispatchEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_execution_evidence: Option<ActionStateExternalExecutionEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_observations: Option<Vec<ActionStateTrustedObservationsItem>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_snapshot: Option<ActionStateSignedSnapshot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_inclusion: Option<InclusionProof>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<LogCheckpointEnvelope>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentIdentity {
    pub schema_version: String,
    pub tenant_id: String,
    pub organization_id: String,
    pub agent_id: String,
    pub owner_principal_id: String,
    pub runtime_type: String,
    pub trust_domain: String,
    pub status: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentInstance {
    pub schema_version: String,
    pub tenant_id: String,
    pub organization_id: String,
    pub principal_id: String,
    pub agent_id: String,
    pub instance_id: String,
    pub status: String,
    pub created_at: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationSecretNormalizationRequestNativeRequest {
    pub secret_id: String,
    pub purpose: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationSecretNormalizationRequestDelegationChainItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationSecretNormalizationRequestTaskRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationSecretNormalizationRequestArtifactRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationSecretNormalizationRequestContextRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationSecretNormalizationRequest {
    pub idempotency_key: String,
    pub native_request: ApplicationSecretNormalizationRequestNativeRequest,
    pub delegation_chain: Vec<ApplicationSecretNormalizationRequestDelegationChainItem>,
    pub task_refs: Vec<ApplicationSecretNormalizationRequestTaskRefsItem>,
    pub artifact_refs: Vec<ApplicationSecretNormalizationRequestArtifactRefsItem>,
    pub context_refs: Vec<ApplicationSecretNormalizationRequestContextRefsItem>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationSecretNormalizationResult {
    pub action_intent: ActionIntent,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationSecretVersionRef {
    pub secret_id: String,
    pub version_id: String,
    pub object_digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRecordScopeConstraintsItemVariant1 {
    pub r#type: String,
    pub field: String,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRecordScopeConstraintsItemVariant2 {
    pub r#type: String,
    pub role_arns: Vec<String>,
    pub principal_arns: Vec<String>,
    pub permissions: Vec<String>,
    pub resource_arns: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRecordScopeConstraintsItemVariant3 {
    pub r#type: String,
    pub field: String,
    pub minimum: f64,
    pub maximum: f64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRecordScopeConstraintsItemVariant4 {
    pub r#type: String,
    pub evidence_type: String,
    pub trust_classes: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRecordScopeConstraintsItemVariant5 {
    pub r#type: String,
    pub purposes: Vec<String>,
    pub version_ids: Vec<String>,
    pub recipient_principal_ids: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum ApprovalRecordScopeConstraintsItem {
    Variant1(Box<ApprovalRecordScopeConstraintsItemVariant1>),
    Variant2(Box<ApprovalRecordScopeConstraintsItemVariant2>),
    Variant3(Box<ApprovalRecordScopeConstraintsItemVariant3>),
    Variant4(Box<ApprovalRecordScopeConstraintsItemVariant4>),
    Variant5(Box<ApprovalRecordScopeConstraintsItemVariant5>),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRecordScope {
    pub actions: Vec<String>,
    pub resources: Vec<String>,
    pub tasks: Vec<String>,
    pub environments: Vec<String>,
    pub constraints: Vec<ApprovalRecordScopeConstraintsItem>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRecordStepUpEvidenceItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRecord {
    pub schema_version: String,
    pub tenant_id: String,
    pub kind: String,
    pub issuer: String,
    pub algorithm: String,
    pub key_id: String,
    pub issued_at: String,
    pub approval_id: String,
    pub reviewer_principal_id: String,
    pub action_id: String,
    pub action_digest: String,
    pub decision_context_digest: String,
    pub basis_decision_digest: String,
    pub disposition: String,
    pub approved_at: String,
    pub expires_at: String,
    pub nonce: String,
    pub roles: Vec<String>,
    pub scope: ApprovalRecordScope,
    pub step_up_evidence: Vec<ApprovalRecordStepUpEvidenceItem>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRecordEnvelope {
    pub payload: ApprovalRecord,
    pub signature: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRequest {
    pub schema_version: String,
    pub idempotency_key: String,
    pub disposition: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsistencyProof {
    pub log_id: String,
    pub old_tree_size: f64,
    pub new_tree_size: f64,
    pub siblings: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionContractBudgets {
    pub decision_ttl_ms: f64,
    pub approval_ttl_ms: f64,
    pub evidence_ttl_ms: f64,
    pub signal_ttl_ms: f64,
    pub provider_deadline_ms: f64,
    pub max_attempts: f64,
    pub convergence_deadline_ms: f64,
    pub allowed_clock_skew_ms: f64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionContractFallbacks {
    pub timeout: String,
    pub unknown: String,
    pub provider_error: String,
    pub schema_error: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionContract {
    pub schema_version: String,
    pub tenant_id: String,
    pub contract_id: String,
    pub contract_version: f64,
    pub input_schema_digest: String,
    pub output_schema_digest: String,
    pub answer_space: Vec<String>,
    pub semantics: String,
    pub privacy_mode: String,
    pub budgets: DecisionContractBudgets,
    pub fallbacks: DecisionContractFallbacks,
    pub dataset_digest: String,
    pub max_false_allow_rate: f64,
    pub minimum_evaluation_samples: f64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionContractV11Budgets {
    pub decision_ttl_ms: f64,
    pub approval_ttl_ms: f64,
    pub evidence_ttl_ms: f64,
    pub signal_ttl_ms: f64,
    pub provider_deadline_ms: f64,
    pub max_attempts: f64,
    pub convergence_deadline_ms: f64,
    pub allowed_clock_skew_ms: f64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionContractV11Fallbacks {
    pub timeout: String,
    pub unknown: String,
    pub provider_error: String,
    pub schema_error: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionContractV11 {
    pub schema_version: String,
    pub tenant_id: String,
    pub contract_id: String,
    pub contract_version: f64,
    pub input_schema_digest: String,
    pub output_schema_digest: String,
    pub answer_space: Vec<String>,
    pub semantics: String,
    pub privacy_mode: String,
    pub budgets: DecisionContractV11Budgets,
    pub fallbacks: DecisionContractV11Fallbacks,
    pub dataset_digest: String,
    pub max_false_allow_rate: f64,
    pub max_p95_latency_ms: f64,
    pub minimum_evaluation_samples: f64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionEvaluation {
    pub schema_version: String,
    pub tenant_id: String,
    pub kind: String,
    pub issuer: String,
    pub algorithm: String,
    pub key_id: String,
    pub issued_at: String,
    pub evaluation_kind: String,
    pub contract_id: String,
    pub contract_version: f64,
    pub contract_digest: String,
    pub contract_semantic_digest: String,
    pub dataset_id: String,
    pub dataset_version: f64,
    pub dataset_manifest_digest: String,
    pub dataset_digest: String,
    pub provider_id: String,
    pub provider_model: String,
    pub provider_version: String,
    pub report_digest: String,
    pub sample_count: f64,
    pub qualification_pass: bool,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionEvaluationEnvelope {
    pub payload: DecisionEvaluation,
    pub signature: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionResponseVariant1 {
    pub schema_version: String,
    pub status: String,
    pub action_id: String,
    pub state: ActionState,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionResponseVariant2 {
    pub schema_version: String,
    pub status: String,
    pub action_id: String,
    pub decision: PolicyDecisionEnvelope,
    pub state: ActionState,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum DecisionResponse {
    Variant1(Box<DecisionResponseVariant1>),
    Variant2(Box<DecisionResponseVariant2>),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionSignalContract {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionSignalValueVariant1 {
    pub r#type: String,
    pub value: bool,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionSignalValueVariant2 {
    pub r#type: String,
    pub value: String,
    pub answer_space_digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionSignalValueVariant3 {
    pub r#type: String,
    pub value: f64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum DecisionSignalValue {
    Variant1(Box<DecisionSignalValueVariant1>),
    Variant2(Box<DecisionSignalValueVariant2>),
    Variant3(Box<DecisionSignalValueVariant3>),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionSignalAttemptsItem {
    pub attempt: f64,
    pub started_at: String,
    pub completed_at: String,
    pub outcome: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionSignal {
    pub schema_version: String,
    pub tenant_id: String,
    pub signal_id: String,
    pub contract: DecisionSignalContract,
    pub contract_version: f64,
    pub provider_id: String,
    pub provider_model: String,
    pub provider_version: String,
    pub value: DecisionSignalValue,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probability: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    pub input_digest: String,
    pub created_at: String,
    pub expires_at: String,
    pub verification_state: String,
    pub attempts: Vec<DecisionSignalAttemptsItem>,
}

pub type DecisionSignalAttestationV11LifecycleEvidenceReport = serde_json::Value;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionSignalAttestationV11LifecycleEvidenceTransition {
    pub from_lifecycle: String,
    pub to_lifecycle: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionSignalAttestationV11LifecycleEvidence {
    pub envelope: DecisionEvaluationEnvelope,
    pub report: DecisionSignalAttestationV11LifecycleEvidenceReport,
    pub report_digest: String,
    pub transition: DecisionSignalAttestationV11LifecycleEvidenceTransition,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionSignalAttestationV11 {
    pub schema_version: String,
    pub tenant_id: String,
    pub action_id: String,
    pub action_digest: String,
    pub signal_id: String,
    pub signal_digest: String,
    pub contract_id: String,
    pub contract_package_digest: String,
    pub provider_id: String,
    pub provider_model: String,
    pub provider_version: String,
    pub lifecycle_evidence_digest: String,
    pub input_digest: String,
    pub issued_at: String,
    pub expires_at: String,
    pub lifecycle_evidence: DecisionSignalAttestationV11LifecycleEvidence,
    pub signal: DecisionSignalV11,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionSignalV11Contract {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionSignalV11ValueVariant1 {
    pub r#type: String,
    pub value: bool,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionSignalV11ValueVariant2 {
    pub r#type: String,
    pub value: String,
    pub answer_space_digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionSignalV11ValueVariant3 {
    pub r#type: String,
    pub value: f64,
}

pub type DecisionSignalV11ValueVariant4Value = serde_json::Value;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionSignalV11ValueVariant4 {
    pub r#type: String,
    pub value: DecisionSignalV11ValueVariant4Value,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum DecisionSignalV11Value {
    Variant1(Box<DecisionSignalV11ValueVariant1>),
    Variant2(Box<DecisionSignalV11ValueVariant2>),
    Variant3(Box<DecisionSignalV11ValueVariant3>),
    Variant4(Box<DecisionSignalV11ValueVariant4>),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionSignalV11AttemptsItem {
    pub attempt: f64,
    pub started_at: String,
    pub completed_at: String,
    pub outcome: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionSignalV11 {
    pub schema_version: String,
    pub tenant_id: String,
    pub signal_id: String,
    pub contract: DecisionSignalV11Contract,
    pub contract_version: f64,
    pub provider_id: String,
    pub provider_model: String,
    pub provider_version: String,
    pub value: DecisionSignalV11Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probability: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    pub input_digest: String,
    pub created_at: String,
    pub expires_at: String,
    pub verification_state: String,
    pub attempts: Vec<DecisionSignalV11AttemptsItem>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationActionFacts {
    pub schema_version: String,
    pub action_id: String,
    pub action_digest: String,
    pub action_type: String,
    pub resource_id: String,
    pub environment: String,
    pub task_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mutation_count: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iam_role_arn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iam_principal_arn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iam_permissions: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iam_resource_arns: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_purpose: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_recipient: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_commit_sha: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_artifact_digest: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationAdminRevokeRequest {
    pub schema_version: String,
    pub tenant_id: String,
    pub target_kind: String,
    pub target_id: String,
    pub expected_version: f64,
    pub idempotency_key: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationAgentCeilingScopeConstraintsItemVariant1 {
    pub r#type: String,
    pub field: String,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationAgentCeilingScopeConstraintsItemVariant2 {
    pub r#type: String,
    pub role_arns: Vec<String>,
    pub principal_arns: Vec<String>,
    pub permissions: Vec<String>,
    pub resource_arns: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationAgentCeilingScopeConstraintsItemVariant3 {
    pub r#type: String,
    pub field: String,
    pub minimum: f64,
    pub maximum: f64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationAgentCeilingScopeConstraintsItemVariant4 {
    pub r#type: String,
    pub evidence_type: String,
    pub trust_classes: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationAgentCeilingScopeConstraintsItemVariant5 {
    pub r#type: String,
    pub purposes: Vec<String>,
    pub version_ids: Vec<String>,
    pub recipient_principal_ids: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum DelegationAgentCeilingScopeConstraintsItem {
    Variant1(Box<DelegationAgentCeilingScopeConstraintsItemVariant1>),
    Variant2(Box<DelegationAgentCeilingScopeConstraintsItemVariant2>),
    Variant3(Box<DelegationAgentCeilingScopeConstraintsItemVariant3>),
    Variant4(Box<DelegationAgentCeilingScopeConstraintsItemVariant4>),
    Variant5(Box<DelegationAgentCeilingScopeConstraintsItemVariant5>),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationAgentCeilingScope {
    pub actions: Vec<String>,
    pub resources: Vec<String>,
    pub tasks: Vec<String>,
    pub environments: Vec<String>,
    pub constraints: Vec<DelegationAgentCeilingScopeConstraintsItem>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationAgentCeiling {
    pub schema_version: String,
    pub tenant_id: String,
    pub ceiling_id: String,
    pub organization_id: String,
    pub agent_id: String,
    pub scope: DelegationAgentCeilingScope,
    pub not_before: String,
    pub expires_at: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationCreateRequestAncestryVariant1Grant {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationCreateRequestAncestryVariant1 {
    pub r#type: String,
    pub grant: DelegationCreateRequestAncestryVariant1Grant,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationCreateRequestAncestryVariant2RootAuthority {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationCreateRequestAncestryVariant2 {
    pub r#type: String,
    pub root_authority: DelegationCreateRequestAncestryVariant2RootAuthority,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum DelegationCreateRequestAncestry {
    Variant1(Box<DelegationCreateRequestAncestryVariant1>),
    Variant2(Box<DelegationCreateRequestAncestryVariant2>),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationCreateRequestScopeConstraintsItemVariant1 {
    pub r#type: String,
    pub field: String,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationCreateRequestScopeConstraintsItemVariant2 {
    pub r#type: String,
    pub role_arns: Vec<String>,
    pub principal_arns: Vec<String>,
    pub permissions: Vec<String>,
    pub resource_arns: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationCreateRequestScopeConstraintsItemVariant3 {
    pub r#type: String,
    pub field: String,
    pub minimum: f64,
    pub maximum: f64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationCreateRequestScopeConstraintsItemVariant4 {
    pub r#type: String,
    pub evidence_type: String,
    pub trust_classes: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationCreateRequestScopeConstraintsItemVariant5 {
    pub r#type: String,
    pub purposes: Vec<String>,
    pub version_ids: Vec<String>,
    pub recipient_principal_ids: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum DelegationCreateRequestScopeConstraintsItem {
    Variant1(Box<DelegationCreateRequestScopeConstraintsItemVariant1>),
    Variant2(Box<DelegationCreateRequestScopeConstraintsItemVariant2>),
    Variant3(Box<DelegationCreateRequestScopeConstraintsItemVariant3>),
    Variant4(Box<DelegationCreateRequestScopeConstraintsItemVariant4>),
    Variant5(Box<DelegationCreateRequestScopeConstraintsItemVariant5>),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationCreateRequestScope {
    pub actions: Vec<String>,
    pub resources: Vec<String>,
    pub tasks: Vec<String>,
    pub environments: Vec<String>,
    pub constraints: Vec<DelegationCreateRequestScopeConstraintsItem>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationCreateRequest {
    pub schema_version: String,
    pub subject_principal_id: String,
    pub ancestry: DelegationCreateRequestAncestry,
    pub scope: DelegationCreateRequestScope,
    pub not_before: String,
    pub expires_at: String,
    pub max_uses: f64,
    pub max_depth: f64,
    pub allow_redelegation: bool,
    pub idempotency_key: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationEvent {
    pub schema_version: String,
    pub tenant_id: String,
    pub event_id: String,
    pub principal_id: String,
    pub operation: String,
    pub object_id: String,
    pub version: f64,
    pub delegation_generation: f64,
    pub occurred_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_id: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationGrantAncestryVariant1Grant {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationGrantAncestryVariant1 {
    pub r#type: String,
    pub grant: DelegationGrantAncestryVariant1Grant,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationGrantAncestryVariant2RootAuthority {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationGrantAncestryVariant2 {
    pub r#type: String,
    pub root_authority: DelegationGrantAncestryVariant2RootAuthority,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum DelegationGrantAncestry {
    Variant1(Box<DelegationGrantAncestryVariant1>),
    Variant2(Box<DelegationGrantAncestryVariant2>),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationGrantScopeConstraintsItemVariant1 {
    pub r#type: String,
    pub field: String,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationGrantScopeConstraintsItemVariant2 {
    pub r#type: String,
    pub role_arns: Vec<String>,
    pub principal_arns: Vec<String>,
    pub permissions: Vec<String>,
    pub resource_arns: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationGrantScopeConstraintsItemVariant3 {
    pub r#type: String,
    pub field: String,
    pub minimum: f64,
    pub maximum: f64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationGrantScopeConstraintsItemVariant4 {
    pub r#type: String,
    pub evidence_type: String,
    pub trust_classes: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationGrantScopeConstraintsItemVariant5 {
    pub r#type: String,
    pub purposes: Vec<String>,
    pub version_ids: Vec<String>,
    pub recipient_principal_ids: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum DelegationGrantScopeConstraintsItem {
    Variant1(Box<DelegationGrantScopeConstraintsItemVariant1>),
    Variant2(Box<DelegationGrantScopeConstraintsItemVariant2>),
    Variant3(Box<DelegationGrantScopeConstraintsItemVariant3>),
    Variant4(Box<DelegationGrantScopeConstraintsItemVariant4>),
    Variant5(Box<DelegationGrantScopeConstraintsItemVariant5>),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationGrantScope {
    pub actions: Vec<String>,
    pub resources: Vec<String>,
    pub tasks: Vec<String>,
    pub environments: Vec<String>,
    pub constraints: Vec<DelegationGrantScopeConstraintsItem>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationGrant {
    pub schema_version: String,
    pub tenant_id: String,
    pub kind: String,
    pub issuer: String,
    pub algorithm: String,
    pub key_id: String,
    pub issued_at: String,
    pub grant_id: String,
    pub issuer_principal_id: String,
    pub subject_principal_id: String,
    pub ancestry: DelegationGrantAncestry,
    pub scope: DelegationGrantScope,
    pub not_before: String,
    pub expires_at: String,
    pub max_uses: f64,
    pub max_depth: f64,
    pub allow_redelegation: bool,
    pub nonce: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationGrantEnvelope {
    pub payload: DelegationGrant,
    pub signature: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationImportRequest {
    pub schema_version: String,
    pub envelope: DelegationGrantEnvelope,
    pub idempotency_key: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationInspectRequest {
    pub schema_version: String,
    pub leaf_id: String,
}

pub type DelegationInstallRequestObjectVariant1 = DelegationRootAuthority;

pub type DelegationInstallRequestObjectVariant2 = DelegationAgentCeiling;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum DelegationInstallRequestObject {
    Variant1(Box<DelegationInstallRequestObjectVariant1>),
    Variant2(Box<DelegationInstallRequestObjectVariant2>),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationInstallRequest {
    pub schema_version: String,
    pub object: DelegationInstallRequestObject,
    pub idempotency_key: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationMutationResult {
    pub schema_version: String,
    pub tenant_id: String,
    pub object_id: String,
    pub digest: String,
    pub status: String,
    pub version: f64,
    pub delegation_generation: f64,
    pub event_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope: Option<DelegationGrantEnvelope>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationRevokeRequest {
    pub schema_version: String,
    pub grant_id: String,
    pub expected_version: f64,
    pub idempotency_key: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationRootAuthorityScopeConstraintsItemVariant1 {
    pub r#type: String,
    pub field: String,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationRootAuthorityScopeConstraintsItemVariant2 {
    pub r#type: String,
    pub role_arns: Vec<String>,
    pub principal_arns: Vec<String>,
    pub permissions: Vec<String>,
    pub resource_arns: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationRootAuthorityScopeConstraintsItemVariant3 {
    pub r#type: String,
    pub field: String,
    pub minimum: f64,
    pub maximum: f64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationRootAuthorityScopeConstraintsItemVariant4 {
    pub r#type: String,
    pub evidence_type: String,
    pub trust_classes: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationRootAuthorityScopeConstraintsItemVariant5 {
    pub r#type: String,
    pub purposes: Vec<String>,
    pub version_ids: Vec<String>,
    pub recipient_principal_ids: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum DelegationRootAuthorityScopeConstraintsItem {
    Variant1(Box<DelegationRootAuthorityScopeConstraintsItemVariant1>),
    Variant2(Box<DelegationRootAuthorityScopeConstraintsItemVariant2>),
    Variant3(Box<DelegationRootAuthorityScopeConstraintsItemVariant3>),
    Variant4(Box<DelegationRootAuthorityScopeConstraintsItemVariant4>),
    Variant5(Box<DelegationRootAuthorityScopeConstraintsItemVariant5>),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationRootAuthorityScope {
    pub actions: Vec<String>,
    pub resources: Vec<String>,
    pub tasks: Vec<String>,
    pub environments: Vec<String>,
    pub constraints: Vec<DelegationRootAuthorityScopeConstraintsItem>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationRootAuthority {
    pub schema_version: String,
    pub tenant_id: String,
    pub authority_id: String,
    pub organization_id: String,
    pub issuer_principal_id: String,
    pub scope: DelegationRootAuthorityScope,
    pub not_before: String,
    pub expires_at: String,
    pub max_uses: f64,
    pub max_depth: f64,
    pub allow_redelegation: bool,
    pub installed_at: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationServiceRequestVariant1 {
    pub schema_version: String,
    pub operation: String,
    pub body: DelegationCreateRequest,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationServiceRequestVariant2 {
    pub schema_version: String,
    pub operation: String,
    pub body: DelegationImportRequest,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationServiceRequestVariant3 {
    pub schema_version: String,
    pub operation: String,
    pub body: DelegationRevokeRequest,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationServiceRequestVariant4 {
    pub schema_version: String,
    pub operation: String,
    pub body: DelegationInspectRequest,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationServiceRequestVariant5 {
    pub schema_version: String,
    pub operation: String,
    pub body: DelegationValidationRequest,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationServiceRequestVariant6 {
    pub schema_version: String,
    pub operation: String,
    pub body: DelegationInstallRequest,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationServiceRequestVariant7 {
    pub schema_version: String,
    pub operation: String,
    pub body: DelegationAdminRevokeRequest,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationServiceRequestVariant8 {
    pub schema_version: String,
    pub operation: String,
    pub body: DelegationTrustRequest,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum DelegationServiceRequest {
    Variant1(Box<DelegationServiceRequestVariant1>),
    Variant2(Box<DelegationServiceRequestVariant2>),
    Variant3(Box<DelegationServiceRequestVariant3>),
    Variant4(Box<DelegationServiceRequestVariant4>),
    Variant5(Box<DelegationServiceRequestVariant5>),
    Variant6(Box<DelegationServiceRequestVariant6>),
    Variant7(Box<DelegationServiceRequestVariant7>),
    Variant8(Box<DelegationServiceRequestVariant8>),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationStateTrustRefsItem {
    pub profile_kind: String,
    pub profile_id: String,
    pub revision: f64,
    pub key_digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationStateRootRef {
    pub id: String,
    pub digest: String,
    pub version: f64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationStateCeilingRef {
    pub id: String,
    pub digest: String,
    pub version: f64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationStateChainItem {
    pub id: String,
    pub digest: String,
    pub version: f64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationStateEffectiveScopeConstraintsItemVariant1 {
    pub r#type: String,
    pub field: String,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationStateEffectiveScopeConstraintsItemVariant2 {
    pub r#type: String,
    pub role_arns: Vec<String>,
    pub principal_arns: Vec<String>,
    pub permissions: Vec<String>,
    pub resource_arns: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationStateEffectiveScopeConstraintsItemVariant3 {
    pub r#type: String,
    pub field: String,
    pub minimum: f64,
    pub maximum: f64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationStateEffectiveScopeConstraintsItemVariant4 {
    pub r#type: String,
    pub evidence_type: String,
    pub trust_classes: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationStateEffectiveScopeConstraintsItemVariant5 {
    pub r#type: String,
    pub purposes: Vec<String>,
    pub version_ids: Vec<String>,
    pub recipient_principal_ids: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum DelegationStateEffectiveScopeConstraintsItem {
    Variant1(Box<DelegationStateEffectiveScopeConstraintsItemVariant1>),
    Variant2(Box<DelegationStateEffectiveScopeConstraintsItemVariant2>),
    Variant3(Box<DelegationStateEffectiveScopeConstraintsItemVariant3>),
    Variant4(Box<DelegationStateEffectiveScopeConstraintsItemVariant4>),
    Variant5(Box<DelegationStateEffectiveScopeConstraintsItemVariant5>),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationStateEffectiveScope {
    pub actions: Vec<String>,
    pub resources: Vec<String>,
    pub tasks: Vec<String>,
    pub environments: Vec<String>,
    pub constraints: Vec<DelegationStateEffectiveScopeConstraintsItem>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationStateObligationsItemVariant1 {
    pub r#type: String,
    pub field: String,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationStateObligationsItemVariant2 {
    pub r#type: String,
    pub role_arns: Vec<String>,
    pub principal_arns: Vec<String>,
    pub permissions: Vec<String>,
    pub resource_arns: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationStateObligationsItemVariant3 {
    pub r#type: String,
    pub field: String,
    pub minimum: f64,
    pub maximum: f64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationStateObligationsItemVariant4 {
    pub r#type: String,
    pub evidence_type: String,
    pub trust_classes: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationStateObligationsItemVariant5 {
    pub r#type: String,
    pub purposes: Vec<String>,
    pub version_ids: Vec<String>,
    pub recipient_principal_ids: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum DelegationStateObligationsItem {
    Variant1(Box<DelegationStateObligationsItemVariant1>),
    Variant2(Box<DelegationStateObligationsItemVariant2>),
    Variant3(Box<DelegationStateObligationsItemVariant3>),
    Variant4(Box<DelegationStateObligationsItemVariant4>),
    Variant5(Box<DelegationStateObligationsItemVariant5>),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationState {
    pub schema_version: String,
    pub tenant_id: String,
    pub organization_id: String,
    pub principal_id: String,
    pub agent_id: String,
    pub instance_id: String,
    pub identity_generation: f64,
    pub delegation_generation: f64,
    pub trust_refs: Vec<DelegationStateTrustRefsItem>,
    pub root_ref: DelegationStateRootRef,
    pub ceiling_ref: DelegationStateCeilingRef,
    pub chain: Vec<DelegationStateChainItem>,
    pub effective_scope: DelegationStateEffectiveScope,
    pub valid_until: String,
    pub obligations: Vec<DelegationStateObligationsItem>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationTrustRequest {
    pub schema_version: String,
    pub tenant_id: String,
    pub expected_revision: f64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationValidationRequest {
    pub schema_version: String,
    pub leaf_id: String,
    pub facts: DelegationActionFacts,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_state_digest: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelegationValidationResult {
    pub schema_version: String,
    pub status: String,
    pub tenant_id: String,
    pub action_id: String,
    pub state_digest: String,
    pub snapshot: DelegationState,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorError {
    pub code: String,
    pub message: String,
    pub request_id: String,
    pub retryable: bool,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Error {
    pub error: ErrorError,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvaluateRequest {
    pub schema_version: String,
    pub idempotency_key: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub schema_version: String,
    pub tenant_id: String,
    pub event_id: String,
    pub action_id: String,
    pub action_version: f64,
    pub event_type: String,
    pub occurred_at: String,
    pub refs: Vec<EventRefsItem>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventsResponse {
    pub schema_version: String,
    pub events: Vec<Event>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRecordRelatedArtifactsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRecord {
    pub schema_version: String,
    pub tenant_id: String,
    pub kind: String,
    pub issuer: String,
    pub algorithm: String,
    pub key_id: String,
    pub issued_at: String,
    pub evidence_id: String,
    pub r#type: String,
    pub source_id: String,
    pub collector_identity: String,
    pub trust_class: String,
    pub observed_at: String,
    pub collected_at: String,
    pub expires_at: String,
    pub content_digest: String,
    pub object_ref: String,
    pub related_actions: Vec<String>,
    pub related_tasks: Vec<String>,
    pub related_artifacts: Vec<EvidenceRecordRelatedArtifactsItem>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRecordEnvelope {
    pub payload: EvidenceRecord,
    pub signature: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecuteRequest {
    pub schema_version: String,
    pub idempotency_key: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionAdmission {
    pub schema_version: String,
    pub tenant_id: String,
    pub kind: String,
    pub issuer: String,
    pub algorithm: String,
    pub key_id: String,
    pub issued_at: String,
    pub authorization_id: String,
    pub action_id: String,
    pub action_digest: String,
    pub decision_id: String,
    pub decision_digest: String,
    pub adapter_id: String,
    pub adapter_version: String,
    pub allowed_target_digest: String,
    pub precondition_digest: String,
    pub dispatch_generation: f64,
    pub fence: f64,
    pub allowed_uses: u64,
    pub audience: String,
    pub expires_at: String,
    pub nonce: String,
    pub admission_id: String,
    pub request_id: String,
    pub admitted_at: String,
    pub admitted_generation: f64,
    pub consumed_permit: bool,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionAdmissionEnvelope {
    pub payload: ExecutionAdmission,
    pub signature: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionAuthorization {
    pub schema_version: String,
    pub tenant_id: String,
    pub kind: String,
    pub issuer: String,
    pub algorithm: String,
    pub key_id: String,
    pub issued_at: String,
    pub authorization_id: String,
    pub action_id: String,
    pub action_digest: String,
    pub decision_id: String,
    pub decision_digest: String,
    pub adapter_id: String,
    pub adapter_version: String,
    pub allowed_target_digest: String,
    pub precondition_digest: String,
    pub dispatch_generation: f64,
    pub fence: f64,
    pub allowed_uses: u64,
    pub audience: String,
    pub expires_at: String,
    pub nonce: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionAuthorizationEnvelope {
    pub payload: ExecutionAuthorization,
    pub signature: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionReceiptPreState {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionReceiptPostState {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionReceiptRawResultEvidence {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionReceiptDelegationRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionReceiptApprovalRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionReceiptPreviousReceipt {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionReceipt {
    pub schema_version: String,
    pub tenant_id: String,
    pub kind: String,
    pub issuer: String,
    pub algorithm: String,
    pub key_id: String,
    pub issued_at: String,
    pub receipt_id: String,
    pub action_id: String,
    pub action_digest: String,
    pub decision_id: String,
    pub decision_digest: String,
    pub adapter_id: String,
    pub adapter_version: String,
    pub actual_capability: String,
    pub execution_status: String,
    pub reconciliation_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_state: Option<ExecutionReceiptPreState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_state: Option<ExecutionReceiptPostState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_result_evidence: Option<ExecutionReceiptRawResultEvidence>,
    pub reason_codes: Vec<String>,
    pub principal_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_instance_id: Option<String>,
    pub delegation_refs: Vec<ExecutionReceiptDelegationRefsItem>,
    pub delegation_digest: String,
    pub policy_bundle_digest: String,
    pub approval_refs: Vec<ExecutionReceiptApprovalRefsItem>,
    pub evidence_root: String,
    pub assurance: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_receipt: Option<ExecutionReceiptPreviousReceipt>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionReceiptEnvelope {
    pub payload: ExecutionReceipt,
    pub signature: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionRecordPreState {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionRecordPostState {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionRecordRawResultEvidence {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionRecord {
    pub schema_version: String,
    pub tenant_id: String,
    pub execution_id: String,
    pub action_id: String,
    pub action_digest: String,
    pub decision_id: String,
    pub decision_digest: String,
    pub adapter_id: String,
    pub adapter_version: String,
    pub actual_capability: String,
    pub execution_status: String,
    pub reconciliation_status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_state: Option<ExecutionRecordPreState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_state: Option<ExecutionRecordPostState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_result_evidence: Option<ExecutionRecordRawResultEvidence>,
    pub reason_codes: Vec<String>,
    pub claim_id: String,
    pub idempotency_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_operation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalExecutionRequestEvidenceRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalExecutionRequest {
    pub schema_version: String,
    pub idempotency_key: String,
    pub result: String,
    pub evidence_refs: Vec<ExternalExecutionRequestEvidenceRefsItem>,
    pub assurance: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityCredential {
    pub schema_version: String,
    pub tenant_id: String,
    pub credential_id: String,
    pub binding_id: String,
    pub expires_at: String,
    pub status: String,
    pub version: f64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityCredentialRevocation {
    pub schema_version: String,
    pub tenant_id: String,
    pub expected_version: f64,
    pub idempotency_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_instance_id: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityEnrollment {
    pub schema_version: String,
    pub tenant_id: String,
    pub expected_generation: f64,
    pub organization: Organization,
    pub owner: Principal,
    pub principal: Principal,
    pub agent: AgentIdentity,
    pub instance: AgentInstance,
    pub binding: WorkloadBinding,
    pub idempotency_key: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityEnrollmentResult {
    pub schema_version: String,
    pub tenant_id: String,
    pub event_id: String,
    pub identity_generation: f64,
    pub binding_id: String,
    pub instance_id: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityEvent {
    pub schema_version: String,
    pub tenant_id: String,
    pub event_id: String,
    pub actor_id: String,
    pub object_id: String,
    pub version: f64,
    pub identity_generation: f64,
    pub operation: String,
    pub occurred_at: String,
    pub request_id: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityHints {
    pub schema_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_instance_id: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityProjection {
    pub schema_version: String,
    pub tenant_id: String,
    pub organization_id: String,
    pub principal_id: String,
    pub agent_id: String,
    pub instance_id: String,
    pub owner_principal_id: String,
    pub credential_id: String,
    pub valid_until: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityRevocationRequest {
    pub schema_version: String,
    pub tenant_id: String,
    pub target_kind: String,
    pub target_id: String,
    pub expected_version: f64,
    pub idempotency_key: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityRevocationResult {
    pub schema_version: String,
    pub tenant_id: String,
    pub event_id: String,
    pub target_kind: String,
    pub target_id: String,
    pub version: f64,
    pub identity_generation: f64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityServiceRequestVariant1 {
    pub schema_version: String,
    pub operation: String,
    pub body: IdentityHints,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityServiceRequestVariant2 {
    pub schema_version: String,
    pub operation: String,
    pub body: IdentityEnrollment,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityServiceRequestVariant3 {
    pub schema_version: String,
    pub operation: String,
    pub body: IdentityRevocationRequest,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityServiceRequestVariant4Body {
    pub expected_revision: f64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityServiceRequestVariant4 {
    pub schema_version: String,
    pub operation: String,
    pub body: IdentityServiceRequestVariant4Body,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityServiceRequestVariant5 {
    pub schema_version: String,
    pub operation: String,
    pub body: IdentityCredentialRevocation,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum IdentityServiceRequest {
    Variant1(Box<IdentityServiceRequestVariant1>),
    Variant2(Box<IdentityServiceRequestVariant2>),
    Variant3(Box<IdentityServiceRequestVariant3>),
    Variant4(Box<IdentityServiceRequestVariant4>),
    Variant5(Box<IdentityServiceRequestVariant5>),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityTrustResult {
    pub revision: f64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InclusionProof {
    pub log_id: String,
    pub tree_size: f64,
    pub leaf_index: f64,
    pub siblings: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyHistoryKeysItem {
    pub key_id: String,
    pub algorithm: String,
    pub public_key: String,
    pub not_before: String,
    pub not_after: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retired_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invalid_from: Option<String>,
    pub entire_history_invalid: bool,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyHistory {
    pub schema_version: String,
    pub tenant_id: String,
    pub issuer: String,
    pub purpose: String,
    pub keys: Vec<KeyHistoryKeysItem>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogCheckpoint {
    pub schema_version: String,
    pub tenant_id: String,
    pub kind: String,
    pub issuer: String,
    pub algorithm: String,
    pub key_id: String,
    pub issued_at: String,
    pub log_id: String,
    pub tree_size: f64,
    pub root_hash: String,
    pub timestamp: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogCheckpointEnvelope {
    pub payload: LogCheckpoint,
    pub signature: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedStateEvidenceRef {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedState {
    pub schema_version: String,
    pub tenant_id: String,
    pub observation_id: String,
    pub action_id: String,
    pub desired_state_digest: String,
    pub observed_state_digest: String,
    pub observer_identity: String,
    pub trust_class: String,
    pub observed_at: String,
    pub collected_at: String,
    pub evidence_ref: ObservedStateEvidenceRef,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_version: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationResponse {
    pub schema_version: String,
    pub action_id: String,
    pub operation_id: String,
    pub state: ActionState,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Organization {
    pub schema_version: String,
    pub tenant_id: String,
    pub organization_id: String,
    pub status: String,
    pub version: f64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyActivationReviewEvidenceItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyActivation {
    pub schema_version: String,
    pub tenant_id: String,
    pub kind: String,
    pub issuer: String,
    pub algorithm: String,
    pub key_id: String,
    pub issued_at: String,
    pub activation_id: String,
    pub bundle_digest: String,
    pub generation: f64,
    pub actor_principal_id: String,
    pub review_evidence: Vec<PolicyActivationReviewEvidenceItem>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyActivationEnvelope {
    pub payload: PolicyActivation,
    pub signature: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyBundleRulesItem {
    pub path: String,
    pub content_digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyBundleRequiredSignalsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyBundleBudgets {
    pub decision_ttl_ms: f64,
    pub approval_ttl_ms: f64,
    pub evidence_ttl_ms: f64,
    pub signal_ttl_ms: f64,
    pub provider_deadline_ms: f64,
    pub max_attempts: f64,
    pub convergence_deadline_ms: f64,
    pub allowed_clock_skew_ms: f64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyBundle {
    pub schema_version: String,
    pub tenant_id: String,
    pub kind: String,
    pub issuer: String,
    pub algorithm: String,
    pub key_id: String,
    pub issued_at: String,
    pub bundle_id: String,
    pub bundle_version: f64,
    pub engine: String,
    pub engine_version: String,
    pub language_version: String,
    pub schema_versions: Vec<String>,
    pub rules: Vec<PolicyBundleRulesItem>,
    pub required_facts: Vec<String>,
    pub required_signals: Vec<PolicyBundleRequiredSignalsItem>,
    pub required_approvals: Vec<String>,
    pub budgets: PolicyBundleBudgets,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyBundleEnvelope {
    pub payload: PolicyBundle,
    pub signature: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDecisionSignalRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDecisionRequiredObligationsItemVariant1 {
    pub r#type: String,
    pub field: String,
    pub values: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDecisionRequiredObligationsItemVariant2 {
    pub r#type: String,
    pub role_arns: Vec<String>,
    pub principal_arns: Vec<String>,
    pub permissions: Vec<String>,
    pub resource_arns: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDecisionRequiredObligationsItemVariant3 {
    pub r#type: String,
    pub field: String,
    pub minimum: f64,
    pub maximum: f64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDecisionRequiredObligationsItemVariant4 {
    pub r#type: String,
    pub evidence_type: String,
    pub trust_classes: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDecisionRequiredObligationsItemVariant5 {
    pub r#type: String,
    pub purposes: Vec<String>,
    pub version_ids: Vec<String>,
    pub recipient_principal_ids: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum PolicyDecisionRequiredObligationsItem {
    Variant1(Box<PolicyDecisionRequiredObligationsItemVariant1>),
    Variant2(Box<PolicyDecisionRequiredObligationsItemVariant2>),
    Variant3(Box<PolicyDecisionRequiredObligationsItemVariant3>),
    Variant4(Box<PolicyDecisionRequiredObligationsItemVariant4>),
    Variant5(Box<PolicyDecisionRequiredObligationsItemVariant5>),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDecision {
    pub schema_version: String,
    pub tenant_id: String,
    pub kind: String,
    pub issuer: String,
    pub algorithm: String,
    pub key_id: String,
    pub issued_at: String,
    pub decision_id: String,
    pub action_id: String,
    pub action_digest: String,
    pub principal_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_instance_id: Option<String>,
    pub policy_bundle_digest: String,
    pub activation_generation: f64,
    pub delegation_state_digest: String,
    pub delegation_generation: f64,
    pub evidence_root: String,
    pub signal_refs: Vec<PolicyDecisionSignalRefsItem>,
    pub outcome: String,
    pub reason_codes: Vec<String>,
    pub matched_rules: Vec<String>,
    pub required_obligations: Vec<PolicyDecisionRequiredObligationsItem>,
    pub risk_tier: String,
    pub expires_at: String,
    pub nonce: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDecisionEnvelope {
    pub payload: PolicyDecision,
    pub signature: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostgresNormalizationRequestNativeRequest {
    pub sql: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostgresNormalizationRequestDelegationChainItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostgresNormalizationRequestTaskRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostgresNormalizationRequestArtifactRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostgresNormalizationRequestContextRefsItem {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostgresNormalizationRequest {
    pub idempotency_key: String,
    pub native_request: PostgresNormalizationRequestNativeRequest,
    pub delegation_chain: Vec<PostgresNormalizationRequestDelegationChainItem>,
    pub task_refs: Vec<PostgresNormalizationRequestTaskRefsItem>,
    pub artifact_refs: Vec<PostgresNormalizationRequestArtifactRefsItem>,
    pub context_refs: Vec<PostgresNormalizationRequestContextRefsItem>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Principal {
    pub schema_version: String,
    pub tenant_id: String,
    pub organization_id: String,
    pub principal_id: String,
    pub principal_type: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptBundle {
    pub schema_version: String,
    pub receipt: ExecutionReceiptEnvelope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<ActionIntent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<PolicyDecisionEnvelope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PolicyBundleEnvelope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Vec<EvidenceRecordEnvelope>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegations: Option<Vec<DelegationGrantEnvelope>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approvals: Option<Vec<ApprovalRecordEnvelope>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<LogCheckpointEnvelope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inclusion: Option<InclusionProof>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consistency: Option<ConsistencyProof>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_history: Option<Vec<KeyHistory>>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptBundleV11 {
    pub schema_version: String,
    pub receipt: ExecutionReceiptEnvelope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<ActionIntent>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<PolicyDecisionEnvelope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PolicyBundleEnvelope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal_evidence: Option<Vec<DecisionSignalAttestationV11>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Vec<EvidenceRecordEnvelope>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegations: Option<Vec<DelegationGrantEnvelope>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approvals: Option<Vec<ApprovalRecordEnvelope>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint: Option<LogCheckpointEnvelope>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inclusion: Option<InclusionProof>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consistency: Option<ConsistencyProof>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_history: Option<Vec<KeyHistory>>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptResponseVariant1 {
    pub schema_version: String,
    pub status: String,
    pub action_id: String,
    pub state: ActionState,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptResponseVariant2 {
    pub schema_version: String,
    pub status: String,
    pub action_id: String,
    pub bundle: ReceiptBundle,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum ReceiptResponse {
    Variant1(Box<ReceiptResponseVariant1>),
    Variant2(Box<ReceiptResponseVariant2>),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconciliationResultBefore {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconciliationResultAfter {
    pub id: String,
    pub digest: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReconciliationResult {
    pub schema_version: String,
    pub tenant_id: String,
    pub reconciliation_id: String,
    pub action_id: String,
    pub desired_state_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_state_digest: Option<String>,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<ReconciliationResultBefore>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<ReconciliationResultAfter>,
    pub observer_identity: String,
    pub reason_codes: Vec<String>,
    pub completed_at: String,
}

pub type TaskReferenceRequestDocument = serde_json::Value;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskReferenceRequest {
    pub schema_version: String,
    pub task_id: String,
    pub document: TaskReferenceRequestDocument,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskReferenceResult {
    pub content_digest: String,
    pub evidence_id: String,
    pub trust_class: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tenant {
    pub schema_version: String,
    pub tenant_id: String,
    pub status: String,
    pub identity_generation: f64,
    pub version: f64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationResultChecks {
    pub schema: String,
    pub signature: String,
    pub issuer_at_issuance: String,
    pub transparency: String,
    pub policy_digest: String,
    pub action_digest: String,
    pub evidence_root: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationResult {
    pub schema_version: String,
    pub status: String,
    pub checks: VerificationResultChecks,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assurance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconciliation_status: Option<String>,
    pub diagnostic_codes: Vec<String>,
}

pub type VerificationResultUnionVariant1 = VerificationResult;

pub type VerificationResultUnionVariant2 = VerificationResultV11;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
pub enum VerificationResultUnion {
    Variant1(Box<VerificationResultUnionVariant1>),
    Variant2(Box<VerificationResultUnionVariant2>),
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationResultV11Checks {
    pub schema: String,
    pub signature: String,
    pub issuer_at_issuance: String,
    pub transparency: String,
    pub policy_digest: String,
    pub action_digest: String,
    pub evidence_root: String,
    pub signals: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationResultV11 {
    pub schema_version: String,
    pub status: String,
    pub checks: VerificationResultV11Checks,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assurance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reconciliation_status: Option<String>,
    pub diagnostic_codes: Vec<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadBinding {
    pub schema_version: String,
    pub tenant_id: String,
    pub organization_id: String,
    pub principal_id: String,
    pub agent_id: String,
    pub instance_id: String,
    pub binding_id: String,
    pub issuer: String,
    pub subject: String,
    pub external_run_id: String,
    pub audience: String,
    pub purpose: String,
    pub not_before: String,
    pub expires_at: String,
    pub status: String,
    pub version: f64,
}
