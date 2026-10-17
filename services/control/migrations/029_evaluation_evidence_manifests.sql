-- Immutable signed-envelope disclosure from the exact evaluation snapshot.
BEGIN;
SET LOCAL ROLE vrx_control_owner;
CREATE TABLE vrx_control.action_evidence_manifests (
 tenant_id text NOT NULL,
 action_id text NOT NULL,
 decision_digest text NOT NULL CHECK(decision_digest ~ '^sha256:[0-9a-f]{64}$'),
 evidence_root text NOT NULL CHECK(evidence_root ~ '^sha256:[0-9a-f]{64}$'),
 records jsonb NOT NULL CHECK(jsonb_typeof(records)='array' AND jsonb_array_length(records)<=64),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,action_id,decision_digest),
 FOREIGN KEY(tenant_id,action_id) REFERENCES vrx_control.action_proposals(tenant_id,action_id)
);
ALTER TABLE vrx_control.action_evidence_manifests ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.action_evidence_manifests FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_control.action_evidence_manifests
 USING(tenant_id=current_setting('veraxiv.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE FUNCTION vrx_control.guard_evidence_manifest() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE envelope bytea;
BEGIN
 SELECT e.decision_envelope INTO envelope FROM vrx_control.action_evaluations e
 WHERE e.tenant_id=NEW.tenant_id AND e.action_id=NEW.action_id AND e.decision_digest=NEW.decision_digest;
 IF envelope IS NULL THEN
   SELECT e.decision_envelope INTO envelope FROM vrx_control.action_reevaluation_runs e
   WHERE e.tenant_id=NEW.tenant_id AND e.action_id=NEW.action_id AND e.decision_digest=NEW.decision_digest;
 END IF;
 IF envelope IS NULL OR (convert_from(envelope,'UTF8')::jsonb #>> '{payload,evidence_root}') IS DISTINCT FROM NEW.evidence_root
   OR EXISTS(SELECT 1 FROM jsonb_array_elements(NEW.records) record(value)
     WHERE (record.value #>> '{payload,tenant_id}') IS DISTINCT FROM NEW.tenant_id
       OR (record.value #>> '{payload,kind}') IS DISTINCT FROM 'evidence-record') THEN
   RAISE EXCEPTION 'manifest differs from published decision or tenant' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER evidence_manifest_binding BEFORE INSERT ON vrx_control.action_evidence_manifests
 FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_evidence_manifest();
CREATE TRIGGER evidence_manifest_immutable BEFORE UPDATE OR DELETE ON vrx_control.action_evidence_manifests
 FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_action_proposal_mutation();
REVOKE ALL ON FUNCTION vrx_control.guard_evidence_manifest() FROM PUBLIC;
REVOKE ALL ON vrx_control.action_evidence_manifests FROM PUBLIC;
GRANT SELECT,INSERT ON vrx_control.action_evidence_manifests TO vrx_evaluation_runtime;
GRANT USAGE ON SCHEMA vrx_control TO vrx_receipt_runtime;
GRANT SELECT ON vrx_control.action_evidence_manifests TO vrx_receipt_runtime,vrx_control_runtime;
COMMIT;
