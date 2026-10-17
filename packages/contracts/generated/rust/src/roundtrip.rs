// Generated catalog validation and model round-trips.
pub fn roundtrip(name: &str, value: &serde_json::Value) -> crate::Result<serde_json::Value> {
    crate::validate(name, value)?;
    let result = match name {
        "action-intent" => serde_json::to_value(
            serde_json::from_value::<crate::models::ActionIntent>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "action-normalization-response" => serde_json::to_value(
            serde_json::from_value::<crate::models::ActionNormalizationResponse>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "action-proposal" => serde_json::to_value(
            serde_json::from_value::<crate::models::ActionProposal>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "action-state" => serde_json::to_value(
            serde_json::from_value::<crate::models::ActionState>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "agent-identity" => serde_json::to_value(
            serde_json::from_value::<crate::models::AgentIdentity>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "agent-instance" => serde_json::to_value(
            serde_json::from_value::<crate::models::AgentInstance>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "application-secret-normalization-request" => serde_json::to_value(
            serde_json::from_value::<crate::models::ApplicationSecretNormalizationRequest>(
                value.clone(),
            )
            .map_err(|_| crate::Error::Schema)?,
        ),
        "application-secret-normalization-result" => serde_json::to_value(
            serde_json::from_value::<crate::models::ApplicationSecretNormalizationResult>(
                value.clone(),
            )
            .map_err(|_| crate::Error::Schema)?,
        ),
        "application-secret-version-ref" => serde_json::to_value(
            serde_json::from_value::<crate::models::ApplicationSecretVersionRef>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "approval-record" => serde_json::to_value(
            serde_json::from_value::<crate::models::ApprovalRecord>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "approval-record-envelope" => serde_json::to_value(
            serde_json::from_value::<crate::models::ApprovalRecordEnvelope>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "approval-request" => serde_json::to_value(
            serde_json::from_value::<crate::models::ApprovalRequest>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "consistency-proof" => serde_json::to_value(
            serde_json::from_value::<crate::models::ConsistencyProof>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "decision-contract" => serde_json::to_value(
            serde_json::from_value::<crate::models::DecisionContract>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "decision-contract-v1-1" => serde_json::to_value(
            serde_json::from_value::<crate::models::DecisionContractV11>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "decision-evaluation" => serde_json::to_value(
            serde_json::from_value::<crate::models::DecisionEvaluation>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "decision-evaluation-envelope" => serde_json::to_value(
            serde_json::from_value::<crate::models::DecisionEvaluationEnvelope>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "decision-response" => serde_json::to_value(
            serde_json::from_value::<crate::models::DecisionResponse>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "decision-signal" => serde_json::to_value(
            serde_json::from_value::<crate::models::DecisionSignal>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "decision-signal-attestation-v1-1" => serde_json::to_value(
            serde_json::from_value::<crate::models::DecisionSignalAttestationV11>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "decision-signal-v1-1" => serde_json::to_value(
            serde_json::from_value::<crate::models::DecisionSignalV11>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "delegation-action-facts" => serde_json::to_value(
            serde_json::from_value::<crate::models::DelegationActionFacts>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "delegation-admin-revoke-request" => serde_json::to_value(
            serde_json::from_value::<crate::models::DelegationAdminRevokeRequest>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "delegation-agent-ceiling" => serde_json::to_value(
            serde_json::from_value::<crate::models::DelegationAgentCeiling>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "delegation-create-request" => serde_json::to_value(
            serde_json::from_value::<crate::models::DelegationCreateRequest>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "delegation-event" => serde_json::to_value(
            serde_json::from_value::<crate::models::DelegationEvent>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "delegation-grant" => serde_json::to_value(
            serde_json::from_value::<crate::models::DelegationGrant>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "delegation-grant-envelope" => serde_json::to_value(
            serde_json::from_value::<crate::models::DelegationGrantEnvelope>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "delegation-import-request" => serde_json::to_value(
            serde_json::from_value::<crate::models::DelegationImportRequest>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "delegation-inspect-request" => serde_json::to_value(
            serde_json::from_value::<crate::models::DelegationInspectRequest>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "delegation-install-request" => serde_json::to_value(
            serde_json::from_value::<crate::models::DelegationInstallRequest>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "delegation-mutation-result" => serde_json::to_value(
            serde_json::from_value::<crate::models::DelegationMutationResult>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "delegation-revoke-request" => serde_json::to_value(
            serde_json::from_value::<crate::models::DelegationRevokeRequest>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "delegation-root-authority" => serde_json::to_value(
            serde_json::from_value::<crate::models::DelegationRootAuthority>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "delegation-service-request" => serde_json::to_value(
            serde_json::from_value::<crate::models::DelegationServiceRequest>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "delegation-state" => serde_json::to_value(
            serde_json::from_value::<crate::models::DelegationState>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "delegation-trust-request" => serde_json::to_value(
            serde_json::from_value::<crate::models::DelegationTrustRequest>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "delegation-validation-request" => serde_json::to_value(
            serde_json::from_value::<crate::models::DelegationValidationRequest>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "delegation-validation-result" => serde_json::to_value(
            serde_json::from_value::<crate::models::DelegationValidationResult>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "error" => serde_json::to_value(
            serde_json::from_value::<crate::models::Error>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "evaluate-request" => serde_json::to_value(
            serde_json::from_value::<crate::models::EvaluateRequest>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "event" => serde_json::to_value(
            serde_json::from_value::<crate::models::Event>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "events-response" => serde_json::to_value(
            serde_json::from_value::<crate::models::EventsResponse>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "evidence-record" => serde_json::to_value(
            serde_json::from_value::<crate::models::EvidenceRecord>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "evidence-record-envelope" => serde_json::to_value(
            serde_json::from_value::<crate::models::EvidenceRecordEnvelope>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "execute-request" => serde_json::to_value(
            serde_json::from_value::<crate::models::ExecuteRequest>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "execution-admission" => serde_json::to_value(
            serde_json::from_value::<crate::models::ExecutionAdmission>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "execution-admission-envelope" => serde_json::to_value(
            serde_json::from_value::<crate::models::ExecutionAdmissionEnvelope>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "execution-authorization" => serde_json::to_value(
            serde_json::from_value::<crate::models::ExecutionAuthorization>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "execution-authorization-envelope" => serde_json::to_value(
            serde_json::from_value::<crate::models::ExecutionAuthorizationEnvelope>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "execution-receipt" => serde_json::to_value(
            serde_json::from_value::<crate::models::ExecutionReceipt>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "execution-receipt-envelope" => serde_json::to_value(
            serde_json::from_value::<crate::models::ExecutionReceiptEnvelope>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "execution-record" => serde_json::to_value(
            serde_json::from_value::<crate::models::ExecutionRecord>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "external-execution-request" => serde_json::to_value(
            serde_json::from_value::<crate::models::ExternalExecutionRequest>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "identity-credential" => serde_json::to_value(
            serde_json::from_value::<crate::models::IdentityCredential>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "identity-credential-revocation" => serde_json::to_value(
            serde_json::from_value::<crate::models::IdentityCredentialRevocation>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "identity-enrollment" => serde_json::to_value(
            serde_json::from_value::<crate::models::IdentityEnrollment>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "identity-enrollment-result" => serde_json::to_value(
            serde_json::from_value::<crate::models::IdentityEnrollmentResult>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "identity-event" => serde_json::to_value(
            serde_json::from_value::<crate::models::IdentityEvent>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "identity-hints" => serde_json::to_value(
            serde_json::from_value::<crate::models::IdentityHints>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "identity-projection" => serde_json::to_value(
            serde_json::from_value::<crate::models::IdentityProjection>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "identity-revocation-request" => serde_json::to_value(
            serde_json::from_value::<crate::models::IdentityRevocationRequest>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "identity-revocation-result" => serde_json::to_value(
            serde_json::from_value::<crate::models::IdentityRevocationResult>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "identity-service-request" => serde_json::to_value(
            serde_json::from_value::<crate::models::IdentityServiceRequest>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "identity-trust-result" => serde_json::to_value(
            serde_json::from_value::<crate::models::IdentityTrustResult>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "inclusion-proof" => serde_json::to_value(
            serde_json::from_value::<crate::models::InclusionProof>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "key-history" => serde_json::to_value(
            serde_json::from_value::<crate::models::KeyHistory>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "log-checkpoint" => serde_json::to_value(
            serde_json::from_value::<crate::models::LogCheckpoint>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "log-checkpoint-envelope" => serde_json::to_value(
            serde_json::from_value::<crate::models::LogCheckpointEnvelope>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "observed-state" => serde_json::to_value(
            serde_json::from_value::<crate::models::ObservedState>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "operation-response" => serde_json::to_value(
            serde_json::from_value::<crate::models::OperationResponse>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "organization" => serde_json::to_value(
            serde_json::from_value::<crate::models::Organization>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "policy-activation" => serde_json::to_value(
            serde_json::from_value::<crate::models::PolicyActivation>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "policy-activation-envelope" => serde_json::to_value(
            serde_json::from_value::<crate::models::PolicyActivationEnvelope>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "policy-bundle" => serde_json::to_value(
            serde_json::from_value::<crate::models::PolicyBundle>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "policy-bundle-envelope" => serde_json::to_value(
            serde_json::from_value::<crate::models::PolicyBundleEnvelope>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "policy-decision" => serde_json::to_value(
            serde_json::from_value::<crate::models::PolicyDecision>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "policy-decision-envelope" => serde_json::to_value(
            serde_json::from_value::<crate::models::PolicyDecisionEnvelope>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "postgres-normalization-request" => serde_json::to_value(
            serde_json::from_value::<crate::models::PostgresNormalizationRequest>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "principal" => serde_json::to_value(
            serde_json::from_value::<crate::models::Principal>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "receipt-bundle" => serde_json::to_value(
            serde_json::from_value::<crate::models::ReceiptBundle>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "receipt-bundle-v1-1" => serde_json::to_value(
            serde_json::from_value::<crate::models::ReceiptBundleV11>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "receipt-response" => serde_json::to_value(
            serde_json::from_value::<crate::models::ReceiptResponse>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "reconciliation-result" => serde_json::to_value(
            serde_json::from_value::<crate::models::ReconciliationResult>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "task-reference-request" => serde_json::to_value(
            serde_json::from_value::<crate::models::TaskReferenceRequest>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "task-reference-result" => serde_json::to_value(
            serde_json::from_value::<crate::models::TaskReferenceResult>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "tenant" => serde_json::to_value(
            serde_json::from_value::<crate::models::Tenant>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "verification-result" => serde_json::to_value(
            serde_json::from_value::<crate::models::VerificationResult>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "verification-result-union" => serde_json::to_value(
            serde_json::from_value::<crate::models::VerificationResultUnion>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "verification-result-v1-1" => serde_json::to_value(
            serde_json::from_value::<crate::models::VerificationResultV11>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        "workload-binding" => serde_json::to_value(
            serde_json::from_value::<crate::models::WorkloadBinding>(value.clone())
                .map_err(|_| crate::Error::Schema)?,
        ),
        _ => return Err(crate::Error::Unsupported),
    }
    .map_err(|_| crate::Error::Schema)?;
    crate::validate(name, &result)?;
    Ok(result)
}
