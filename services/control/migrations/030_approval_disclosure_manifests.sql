-- Preserve approval evidence from the exact fenced reevaluation, never current roles.
BEGIN;
SET LOCAL ROLE vrx_control_owner;
CREATE TABLE vrx_control.action_approval_manifests (
 tenant_id text NOT NULL,
 action_id text NOT NULL,
 decision_digest text NOT NULL CHECK(decision_digest ~ '^sha256:[0-9a-f]{64}$'),
 approval_evidence_digest text NOT NULL CHECK(approval_evidence_digest ~ '^sha256:[0-9a-f]{64}$'),
 snapshot jsonb NOT NULL CHECK(jsonb_typeof(snapshot)='object'
   AND snapshot ?& ARRAY['records','bundle_digest','generation','delegation_digest','evidence_root','context_digest']
   AND jsonb_typeof(snapshot->'records')='array'
   AND jsonb_array_length(snapshot->'records')<=1024
   AND octet_length(snapshot::text)<=1048576),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,action_id,decision_digest),
 FOREIGN KEY(tenant_id,action_id,decision_digest)
   REFERENCES vrx_control.action_reevaluation_runs(tenant_id,action_id,decision_digest)
);
ALTER TABLE vrx_control.action_approval_manifests ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.action_approval_manifests FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_control.action_approval_manifests
 USING(tenant_id=current_setting('veraxiv.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE FUNCTION vrx_control.guard_approval_manifest() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM vrx_control.action_reevaluation_runs r
   WHERE r.tenant_id=NEW.tenant_id AND r.action_id=NEW.action_id AND r.decision_digest=NEW.decision_digest
     AND r.approval_evidence_digest=NEW.approval_evidence_digest
     AND r.policy_bundle_digest=NEW.snapshot->>'bundle_digest'
     AND r.activation_generation=(NEW.snapshot->>'generation')::bigint)
   OR EXISTS(SELECT 1 FROM jsonb_array_elements(NEW.snapshot->'records') record(value)
     WHERE record.value #>> '{envelope,payload,tenant_id}' IS DISTINCT FROM NEW.tenant_id
       OR record.value #>> '{envelope,payload,action_id}' IS DISTINCT FROM NEW.action_id
       OR record.value #>> '{envelope,payload,kind}' IS DISTINCT FROM 'approval-record') THEN
   RAISE EXCEPTION 'approval manifest differs from reevaluation or tenant' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER approval_manifest_binding BEFORE INSERT ON vrx_control.action_approval_manifests
 FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_approval_manifest();
CREATE TRIGGER approval_manifest_immutable BEFORE UPDATE OR DELETE ON vrx_control.action_approval_manifests
 FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_action_proposal_mutation();
REVOKE ALL ON FUNCTION vrx_control.guard_approval_manifest() FROM PUBLIC;
REVOKE ALL ON vrx_control.action_approval_manifests FROM PUBLIC;
GRANT SELECT,INSERT ON vrx_control.action_approval_manifests TO vrx_evaluation_runtime;
GRANT USAGE ON SCHEMA vrx_control TO vrx_receipt_runtime;
GRANT SELECT ON vrx_control.action_approval_manifests,vrx_control.action_reevaluation_runs TO vrx_receipt_runtime;
GRANT SELECT ON vrx_control.action_approval_manifests TO vrx_control_runtime;
COMMIT;
