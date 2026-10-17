#!/bin/sh
set -eu

cd /workspace
export PGHOST=/run/veraxiv-postgres

for migration in \
  enforcement/identity/migrations/001_identity.sql \
  enforcement/identity/migrations/002_runtime_configuration_read_locks.sql \
  enforcement/delegation/migrations/001_delegation.sql \
  enforcement/approval/migrations/001_approval.sql \
  enforcement/approval/migrations/002_reevaluation_authority_fence.sql \
  enforcement/approval/migrations/003_context_scoped_reviewer_snapshot.sql \
  enforcement/approval/migrations/004_sql_review_access.sql \
  enforcement/evidence/migrations/001_evidence.sql \
  enforcement/evidence/migrations/002_evidence_retention.sql \
  enforcement/evidence/migrations/003_tenant_retention_controls.sql \
  enforcement/evidence/migrations/004_retention_sweep_index.sql \
  enforcement/execution/migrations/001_execution.sql \
  enforcement/execution/migrations/002_dispatch_admission.sql \
  enforcement/execution/migrations/003_execution_receipt_outbox.sql \
  enforcement/execution/migrations/004_dispatch_policy_fence.sql \
  enforcement/execution/migrations/005_artifact_read_audit.sql \
  enforcement/execution/migrations/008_application_secret_custody.sql \
  enforcement/transparency-log/migrations/001_transparency_log.sql \
  enforcement/transparency-log/migrations/002_recovery_reader.sql \
  services/control/migrations/001_policy_lifecycle.sql \
  services/control/migrations/002_operational_console.sql \
  services/control/migrations/003_oidc_console_identity.sql \
  services/control/migrations/004_decision_inventory.sql \
  services/control/migrations/005_receipt_artifact_reads.sql \
  services/control/migrations/006_verified_receipt_imports.sql \
  services/control/migrations/007_policy_envelope_integrity.sql \
  services/control/migrations/008_scim_user_provisioning.sql \
  services/control/migrations/009_action_proposals.sql \
  services/control/migrations/010_execution_policy_activation.sql \
  services/control/migrations/011_action_evaluations.sql \
  services/control/migrations/012_incident_export_audit.sql \
  services/control/migrations/013_tenant_privacy_settings.sql \
  services/control/migrations/014_approval_channel_handoffs.sql \
  services/control/migrations/015_execution_receipt_status_projection.sql \
  services/control/migrations/016_decision_inventory_registration.sql \
  services/control/migrations/017_execution_state_projection.sql \
  services/control/migrations/018_approval_reevaluation.sql \
  services/control/migrations/019_decision_provider_evaluation_events.sql \
  services/control/migrations/020_context_scoped_approval_reviewers.sql \
  services/control/migrations/021_decision_provider_runtime_reads.sql \
  services/control/migrations/022_decision_signal_evidence.sql \
  services/control/migrations/023_receipt_signal_disclosure.sql \
  services/control/migrations/024_signal_lifecycle_disclosure.sql \
  services/control/migrations/025_policy_reference_case_provenance.sql \
  services/control/migrations/026_durable_browser_sessions.sql \
  services/control/migrations/027_immutable_policy_requirements.sql \
  services/control/migrations/028_action_evaluation_requests.sql \
  services/control/migrations/029_evaluation_evidence_manifests.sql \
  services/control/migrations/030_approval_disclosure_manifests.sql \
  services/control/migrations/031_operational_analytics_reads.sql \
  services/control/migrations/032_artifact_read_projection.sql \
  services/control/migrations/033_lifecycle_analytics_reads.sql \
  services/control/migrations/034_fleet_policy_offers.sql \
  services/control/migrations/035_identity_history_projection.sql \
  services/control/migrations/036_enrollment_draft_context.sql \
  services/control/migrations/037_action_review_context.sql \
  services/control/migrations/038_human_identity_administration.sql \
  services/control/migrations/039_workspace_human_directory.sql \
  services/control/migrations/040_console_access_epochs.sql \
  services/control/migrations/041_runtime_configuration.sql \
  services/control/migrations/042_runtime_health.sql \
  services/control/migrations/043_model_attempt_journal.sql \
  services/control/migrations/044_model_orchestration_journal.sql \
  services/control/migrations/045_runtime_health_scope.sql \
  services/control/migrations/046_receipt_state_projection.sql \
  services/control/migrations/048_approval_delivery.sql \
  services/control/migrations/049_console_inventory_read_indexes.sql \
  services/control/migrations/050_console_root_bootstrap.sql \
  services/control/migrations/051_console_root_membership_candidates.sql \
  services/control/migrations/052_console_root_role_context.sql \
  services/control/migrations/053_console_root_directory_candidates.sql \
  services/control/migrations/054_recipient_membership_invitations.sql \
  services/control/migrations/055_membership_invitation_read_candidates.sql \
  services/control/migrations/056_console_ownership_evidence.sql \
  services/control/migrations/057_current_console_ownership_candidates.sql \
  services/control/migrations/058_console_ownership_read_candidates.sql \
  services/control/migrations/059_workspace_provisioning_candidate.sql \
  services/control/migrations/060_fleet_policy_installation.sql \
  services/control/migrations/061_organization_retirement_statements.sql \
  services/control/migrations/062_fleet_rollout_visibility.sql \
  services/control/migrations/063_current_decision_operator.sql \
  services/control/migrations/064_typesafe_choice_configuration.sql \
  services/control/migrations/065_typesafe_score_configuration.sql \
  services/control/migrations/084_private_saml_protocol_state.sql \
  services/control/migrations/085_private_saml_logout_state.sql \
  services/control/migrations/086_private_saml_session_index.sql \
  services/control/migrations/087_private_saml_logout_evidence.sql \
  services/control/migrations/088_scoped_scim_groups.sql \
  services/control/migrations/089_private_saml_logout_replay.sql \
  services/control/migrations/090_application_secret_configuration.sql \
  services/control/migrations/093_approval_channel_activation.sql \
  services/control/migrations/094_approval_delivery_begin_lock.sql \
  services/control/migrations/095_protected_approval_delivery_admission.sql \
  services/control/migrations/096_local_slack_delivery_peer.sql \
  services/control/migrations/097_approval_delivery_discovery_indexes.sql \
  services/control/migrations/098_local_slack_installation.sql \
  services/control/migrations/099_approval_delivery_history.sql \
  services/control/migrations/100_channel_reviewer_administration.sql \
  services/control/migrations/101_channel_reviewer_generation_fences.sql \
  services/control/migrations/102_teams_channel_installation.sql \
  services/control/migrations/103_teams_delivery_ledger.sql \
  services/control/migrations/104_runtime_checker_existing_callers.sql \
  services/control/migrations/105_github_review_installation.sql \
  services/control/migrations/106_github_review_delivery_ledger.sql \
  services/control/migrations/107_github_review_managed_bindings.sql; do
  psql -X -v ON_ERROR_STOP=1 --username="$POSTGRES_USER" --dbname="$POSTGRES_DB" -f "$migration"
done

psql -X -v ON_ERROR_STOP=1 --username="$POSTGRES_USER" --dbname="$POSTGRES_DB" \
  -v control_password="$VERAXIV_CONTROL_DB_PASSWORD" -v session_password="$VERAXIV_SESSION_DB_PASSWORD" -f - <<'SQL'
ALTER ROLE vrx_control_runtime PASSWORD :'control_password';
ALTER ROLE vrx_control_session_runtime PASSWORD :'session_password';
SQL
