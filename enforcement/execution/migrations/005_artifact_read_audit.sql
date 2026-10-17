-- Immutable evidence-read audit, separate from target execution state.
BEGIN;
SET LOCAL ROLE vrx_execution_owner;
CREATE TABLE vrx_execution.artifact_reads (
 tenant_id text NOT NULL, authorization_id text NOT NULL, evidence_id text NOT NULL,
 content_digest text NOT NULL CHECK(content_digest ~ '^sha256:[0-9a-f]{64}$'),
 read_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,authorization_id),
 FOREIGN KEY(tenant_id,authorization_id) REFERENCES vrx_execution.dispatch_admissions(tenant_id,authorization_id)
);
ALTER TABLE vrx_execution.artifact_reads ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_execution.artifact_reads FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_execution.artifact_reads
 USING(tenant_id=current_setting('veraxiv.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE FUNCTION vrx_execution_private.guard_artifact_read_insert() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 IF NEW.tenant_id IS DISTINCT FROM current_setting('veraxiv.tenant_id',true) OR NOT EXISTS (
   SELECT 1 FROM vrx_execution.dispatch_admissions d JOIN vrx_execution.actions a USING(tenant_id,action_id)
   WHERE d.tenant_id=NEW.tenant_id AND d.authorization_id=NEW.authorization_id
    AND d.status='CONSUMED' AND d.expires_at>clock_timestamp()
    AND a.intent->>'action_type'='artifact.publish'
    AND jsonb_array_length(a.intent->'artifact_refs')=1
    AND a.intent #>> '{artifact_refs,0,id}'=NEW.evidence_id
    AND a.intent #>> '{artifact_refs,0,digest}'=NEW.content_digest
    AND a.intent #>> '{parameters,content_digest}'=NEW.content_digest
 ) THEN RAISE EXCEPTION 'artifact read requires exact consumed admission' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER artifact_read_binding BEFORE INSERT ON vrx_execution.artifact_reads
 FOR EACH ROW EXECUTE FUNCTION vrx_execution_private.guard_artifact_read_insert();
REVOKE ALL ON FUNCTION vrx_execution_private.guard_artifact_read_insert() FROM PUBLIC;
CREATE FUNCTION vrx_execution_private.reject_artifact_read_mutation() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN RAISE EXCEPTION 'artifact reads are immutable' USING ERRCODE='23514'; END $$;
CREATE TRIGGER artifact_read_immutable BEFORE UPDATE OR DELETE ON vrx_execution.artifact_reads
 FOR EACH ROW EXECUTE FUNCTION vrx_execution_private.reject_artifact_read_mutation();
REVOKE ALL ON FUNCTION vrx_execution_private.reject_artifact_read_mutation() FROM PUBLIC;
REVOKE ALL ON vrx_execution.artifact_reads FROM PUBLIC;
GRANT SELECT,INSERT ON vrx_execution.artifact_reads TO vrx_identity_runtime;
-- Locking a consumed admission is private; the runtime gets no table UPDATE.
CREATE FUNCTION vrx_execution_private.lock_artifact_admission(t text, auth text)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE d vrx_execution.dispatch_admissions%ROWTYPE; a vrx_execution.actions%ROWTYPE;
BEGIN
 IF t IS DISTINCT FROM current_setting('veraxiv.tenant_id',true) THEN
  RAISE EXCEPTION 'tenant scope mismatch' USING ERRCODE='42501';
 END IF;
 SELECT * INTO d FROM vrx_execution.dispatch_admissions
  WHERE tenant_id=t AND authorization_id=auth AND status='CONSUMED' AND expires_at>clock_timestamp() FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'consumed admission required' USING ERRCODE='23514'; END IF;
 SELECT * INTO STRICT a FROM vrx_execution.actions WHERE tenant_id=t AND action_id=d.action_id;
 RETURN to_jsonb(d)||jsonb_build_object('intent',a.intent,'decision_envelope',a.decision_envelope,
   'policy_bundle_digest',a.policy_bundle_digest,'activation_generation',a.activation_generation);
END $$;
REVOKE ALL ON FUNCTION vrx_execution_private.lock_artifact_admission(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_execution_private.lock_artifact_admission(text,text) TO vrx_identity_runtime;
COMMIT;
