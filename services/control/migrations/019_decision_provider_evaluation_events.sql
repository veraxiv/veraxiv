-- Signed evaluation evidence is recorded as an append-only lifecycle event.
-- Cryptographic verification and metric thresholds are enforced by the Control
-- boundary before this function is called; this function enforces tenant,
-- operator, provider existence, and compare-and-advance semantics in the DB.
BEGIN;
SET ROLE vrx_control_owner;

CREATE TABLE vrx_control.decision_provider_evaluation_events (
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants(tenant_id),
 event_id bigint GENERATED ALWAYS AS IDENTITY,
 provider_id text NOT NULL,
 model text NOT NULL,
 version text NOT NULL,
 from_lifecycle text NOT NULL CHECK(from_lifecycle IN ('UNQUALIFIED','OFFLINE_EVALUATION','ADVISORY_ONLY','SHADOW','CANARY','ACTIVE','DEPRECATED')),
 to_lifecycle text NOT NULL CHECK(to_lifecycle IN ('UNQUALIFIED','OFFLINE_EVALUATION','ADVISORY_ONLY','SHADOW','CANARY','ACTIVE','DEPRECATED')),
 evaluation_kind text NOT NULL CHECK(evaluation_kind IN ('OFFLINE_EVALUATION','SHADOW','CANARY')),
 envelope jsonb NOT NULL CHECK(jsonb_typeof(envelope)='object' AND octet_length(envelope::text)<=1048576),
 report jsonb NOT NULL CHECK(jsonb_typeof(report)='object' AND octet_length(report::text)<=1048576),
 report_digest text NOT NULL CHECK(report_digest ~ '^sha256:[0-9a-f]{64}$'),
 recorded_by text NOT NULL,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,event_id),
 FOREIGN KEY(tenant_id,provider_id,model,version) REFERENCES vrx_control.decision_provider_inventory(tenant_id,provider_id,model,version),
 FOREIGN KEY(tenant_id,recorded_by) REFERENCES vrx_identity.principals(tenant_id,principal_id),
 UNIQUE(tenant_id,provider_id,model,version,from_lifecycle,to_lifecycle,report_digest),
 CHECK(from_lifecycle <> to_lifecycle)
);
ALTER TABLE vrx_control.decision_provider_evaluation_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.decision_provider_evaluation_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_control.decision_provider_evaluation_events
 USING(tenant_id=current_setting('veraxiv.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE FUNCTION vrx_control.reject_decision_evaluation_event_mutation() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $immutable$
BEGIN RAISE EXCEPTION 'decision provider evaluation events are append-only' USING ERRCODE='23514'; END $immutable$;
CREATE TRIGGER decision_provider_evaluation_events_immutable BEFORE UPDATE OR DELETE
 ON vrx_control.decision_provider_evaluation_events FOR EACH ROW
 EXECUTE FUNCTION vrx_control.reject_decision_evaluation_event_mutation();
GRANT SELECT ON vrx_control.decision_provider_evaluation_events TO vrx_control_runtime;

GRANT USAGE,CREATE ON SCHEMA vrx_control TO vrx_control_auth_owner;
GRANT SELECT ON vrx_control.decision_provider_inventory,vrx_control.decision_provider_evaluation_events TO vrx_control_auth_owner;
GRANT INSERT ON vrx_control.decision_provider_evaluation_events TO vrx_control_auth_owner;
GRANT USAGE,SELECT ON SEQUENCE vrx_control.decision_provider_evaluation_events_event_id_seq TO vrx_control_auth_owner;
SET ROLE vrx_control_auth_owner;
CREATE FUNCTION vrx_control.record_decision_provider_evaluation(
 p_tenant text,p_principal text,p_provider_id text,p_model text,p_version text,
 p_from text,p_to text,p_kind text,p_envelope jsonb,p_report jsonb,p_report_digest text
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $record_evaluation$
DECLARE current_lifecycle text; inserted_id bigint; latest_id bigint; latest_from text; latest_to text; latest_digest text;
BEGIN
 IF p_tenant IS DISTINCT FROM current_setting('veraxiv.tenant_id',true)
    OR p_tenant !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
    OR p_principal !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
    OR p_provider_id !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
    OR length(p_model) NOT BETWEEN 1 AND 256 OR length(p_version) NOT BETWEEN 1 AND 256
    OR p_from NOT IN ('UNQUALIFIED','OFFLINE_EVALUATION','ADVISORY_ONLY','SHADOW','CANARY','ACTIVE','DEPRECATED')
    OR p_to NOT IN ('UNQUALIFIED','OFFLINE_EVALUATION','ADVISORY_ONLY','SHADOW','CANARY','ACTIVE','DEPRECATED')
    OR p_kind NOT IN ('OFFLINE_EVALUATION','SHADOW','CANARY')
    OR jsonb_typeof(p_envelope)<>'object' OR jsonb_typeof(p_report)<>'object'
    OR octet_length(p_envelope::text)>1048576 OR octet_length(p_report::text)>1048576
    OR p_envelope->'payload'->>'report_digest' IS DISTINCT FROM p_report_digest
    OR p_report_digest !~ '^sha256:[0-9a-f]{64}$' THEN
  RAISE EXCEPTION 'DECISION_EVALUATION_INVALID' USING ERRCODE='22023';
 END IF;
 IF NOT EXISTS (SELECT 1 FROM vrx_identity.tenants t JOIN vrx_identity.principals p ON p.tenant_id=t.tenant_id
   JOIN vrx_control.console_roles r ON r.tenant_id=p.tenant_id AND r.principal_id=p.principal_id
   WHERE t.tenant_id=p_tenant AND t.status='active' AND p.principal_id=p_principal
     AND p.principal_type='human' AND p.status='active' AND r.role='policy_operator' AND r.status='active') THEN
  RAISE EXCEPTION 'FORBIDDEN' USING ERRCODE='42501';
 END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_tenant||':'||p_provider_id||':'||p_model||':'||p_version,0));
 SELECT e.event_id,e.from_lifecycle,e.to_lifecycle,e.report_digest
 INTO latest_id,latest_from,latest_to,latest_digest
 FROM vrx_control.decision_provider_evaluation_events e
 WHERE e.tenant_id=p_tenant AND e.provider_id=p_provider_id AND e.model=p_model AND e.version=p_version
 ORDER BY e.event_id DESC LIMIT 1;
 IF latest_id IS NOT NULL AND latest_from=p_from AND latest_to=p_to AND latest_digest=p_report_digest THEN
  RETURN latest_id;
 END IF;
 SELECT COALESCE(latest_to,p.lifecycle) INTO current_lifecycle
 FROM vrx_control.decision_provider_inventory p
 WHERE p.tenant_id=p_tenant AND p.provider_id=p_provider_id AND p.model=p_model AND p.version=p_version;
 IF current_lifecycle IS NULL THEN RAISE EXCEPTION 'NOT_FOUND' USING ERRCODE='P0002'; END IF;
 IF current_lifecycle IS DISTINCT FROM p_from THEN RAISE EXCEPTION 'LIFECYCLE_CONFLICT' USING ERRCODE='23505'; END IF;
 IF NOT ((p_from='UNQUALIFIED' AND p_to='OFFLINE_EVALUATION' AND p_kind='OFFLINE_EVALUATION')
   OR (p_from='OFFLINE_EVALUATION' AND p_to='ADVISORY_ONLY' AND p_kind='OFFLINE_EVALUATION')
   OR (p_from='ADVISORY_ONLY' AND p_to='SHADOW' AND p_kind='SHADOW')
   OR (p_from='SHADOW' AND p_to='CANARY' AND p_kind='SHADOW')
   OR (p_from='CANARY' AND p_to='ACTIVE' AND p_kind='CANARY')
   OR (p_from='ACTIVE' AND p_to='DEPRECATED' AND p_kind IN ('OFFLINE_EVALUATION','SHADOW','CANARY'))) THEN
  RAISE EXCEPTION 'LIFECYCLE_TRANSITION_INVALID' USING ERRCODE='22023';
 END IF;
 INSERT INTO vrx_control.decision_provider_evaluation_events(tenant_id,provider_id,model,version,from_lifecycle,to_lifecycle,
   evaluation_kind,envelope,report,report_digest,recorded_by)
 VALUES(p_tenant,p_provider_id,p_model,p_version,p_from,p_to,p_kind,p_envelope,p_report,p_report_digest,p_principal)
 RETURNING event_id INTO inserted_id;
 RETURN inserted_id;
END $record_evaluation$;
REVOKE ALL ON FUNCTION vrx_control.record_decision_provider_evaluation(text,text,text,text,text,text,text,text,jsonb,jsonb,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.record_decision_provider_evaluation(text,text,text,text,text,text,text,text,jsonb,jsonb,text) TO vrx_control_runtime;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_control_auth_owner;
COMMIT;
