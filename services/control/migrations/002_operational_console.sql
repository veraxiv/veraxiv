-- Requires 001_policy_lifecycle.sql and identity/delegation/approval/transparency-log 001 migrations.
BEGIN;
GRANT USAGE ON SCHEMA vrx_identity,vrx_delegation,vrx_approval,vrx_log TO vrx_control_runtime;
GRANT SELECT ON vrx_identity.agents,vrx_identity.agent_principal_links,vrx_identity.agent_instances TO vrx_control_runtime;
GRANT SELECT ON vrx_delegation.roots,vrx_delegation.grants,vrx_delegation.ceilings TO vrx_control_runtime;
-- Approval is immutable source evidence. Control can read the tenant projection only; it
-- cannot issue, alter, or revoke approvals and does not claim to verify their signatures.
GRANT SELECT ON vrx_approval.approvals TO vrx_control_runtime;
GRANT SELECT ON vrx_log.logs,vrx_log.entries,vrx_log.checkpoints TO vrx_control_runtime;
SET ROLE vrx_control_owner;

CREATE TABLE vrx_control.action_snapshots (
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants(tenant_id),
 action_id text NOT NULL CHECK(action_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 version bigint NOT NULL CHECK(version>0),
 snapshot jsonb NOT NULL CHECK(jsonb_typeof(snapshot)='object'),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,action_id,version),
 CHECK(snapshot->>'tenantId'=tenant_id AND snapshot->>'actionId'=action_id AND (snapshot->>'version')::bigint=version)
);

CREATE TABLE vrx_control.policy_audit (
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants(tenant_id),
 event_id uuid NOT NULL,
 actor_principal_id text NOT NULL,
 object_id text NOT NULL,
 object_version bigint NOT NULL CHECK(object_version>0),
 operation text NOT NULL CHECK(operation IN ('CREATE_DRAFT','TEST_POLICY','SIMULATE_POLICY','REVIEW_POLICY','PUBLISH_POLICY','SET_CANARY','SET_ACTIVE')),
 previous_stage text CHECK(previous_stage IS NULL OR previous_stage IN ('DRAFT','TESTED','SIMULATED','REVIEWED','PUBLISHED','CANARY','ACTIVE')),
 next_stage text NOT NULL CHECK(next_stage IN ('DRAFT','TESTED','SIMULATED','REVIEWED','PUBLISHED','CANARY','ACTIVE')),
 occurred_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,event_id),
 FOREIGN KEY(tenant_id,actor_principal_id) REFERENCES vrx_identity.principals(tenant_id,principal_id),
 FOREIGN KEY(tenant_id,object_id) REFERENCES vrx_control.policy_records(tenant_id,policy_id),
 CHECK((operation='CREATE_DRAFT' AND previous_stage IS NULL AND next_stage='DRAFT') OR
       (operation='TEST_POLICY' AND previous_stage IN ('DRAFT','TESTED') AND next_stage='TESTED') OR
       (operation='SIMULATE_POLICY' AND previous_stage IN ('TESTED','SIMULATED') AND next_stage='SIMULATED') OR
       (operation='REVIEW_POLICY' AND previous_stage='SIMULATED' AND next_stage='REVIEWED') OR
       (operation='PUBLISH_POLICY' AND previous_stage='REVIEWED' AND next_stage='PUBLISHED') OR
       (operation='SET_CANARY' AND previous_stage='PUBLISHED' AND next_stage='CANARY') OR
       (operation='SET_ACTIVE' AND previous_stage='CANARY' AND next_stage='ACTIVE'))
);

CREATE TABLE vrx_control.incidents (
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants(tenant_id),
 incident_id text NOT NULL CHECK(incident_id ~ '^inc-[0-9a-f-]{36}$'),
 action_id text NOT NULL,
 action_version bigint NOT NULL CHECK(action_version>0),
 version bigint NOT NULL CHECK(version>0),
 status text NOT NULL CHECK(status IN ('OPEN','ACKNOWLEDGED','RESOLVED')),
 summary text NOT NULL CHECK(length(summary) BETWEEN 1 AND 512),
 expected_state jsonb NOT NULL,
 observed_state jsonb NOT NULL,
 opened_at timestamptz NOT NULL,
 updated_at timestamptz NOT NULL,
 disposition text CHECK(disposition IS NULL OR disposition ~ '^[A-Z][A-Z0-9_]{2,63}$'),
 PRIMARY KEY(tenant_id,incident_id),
 FOREIGN KEY(tenant_id,action_id,action_version) REFERENCES vrx_control.action_snapshots(tenant_id,action_id,version),
 CHECK((status='RESOLVED')=(disposition IS NOT NULL)),
 CHECK(updated_at>=opened_at)
);

CREATE TABLE vrx_control.operational_audit (
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants(tenant_id),
 event_id uuid NOT NULL,
 actor_principal_id text NOT NULL,
 object_type text NOT NULL CHECK(object_type='incident'),
 object_id text NOT NULL,
 object_version bigint NOT NULL CHECK(object_version>0),
 operation text NOT NULL CHECK(operation IN ('OPEN','ACKNOWLEDGE','RESOLVE')),
 occurred_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,event_id),
 UNIQUE(tenant_id,object_id,object_version),
 FOREIGN KEY(tenant_id,actor_principal_id) REFERENCES vrx_identity.principals(tenant_id,principal_id),
 FOREIGN KEY(tenant_id,object_id) REFERENCES vrx_control.incidents(tenant_id,incident_id)
);

CREATE FUNCTION vrx_control.reject_immutable_write() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN RAISE EXCEPTION 'operational evidence is append-only' USING ERRCODE='23514'; END $guard$;
CREATE TRIGGER action_snapshot_immutable BEFORE UPDATE OR DELETE ON vrx_control.action_snapshots
 FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_immutable_write();
CREATE TRIGGER policy_audit_immutable BEFORE UPDATE OR DELETE ON vrx_control.policy_audit
 FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_immutable_write();
CREATE TRIGGER operational_audit_immutable BEFORE UPDATE OR DELETE ON vrx_control.operational_audit
 FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_immutable_write();

CREATE FUNCTION vrx_control.guard_incident_update() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='DELETE' OR NEW.tenant_id<>OLD.tenant_id OR NEW.incident_id<>OLD.incident_id
   OR NEW.action_id<>OLD.action_id OR NEW.action_version<>OLD.action_version OR NEW.summary<>OLD.summary
   OR NEW.expected_state<>OLD.expected_state OR NEW.observed_state<>OLD.observed_state OR NEW.opened_at<>OLD.opened_at
   OR NEW.version<>OLD.version+1 OR NOT ((OLD.status='OPEN' AND NEW.status='ACKNOWLEDGED' AND NEW.disposition IS NULL)
     OR (OLD.status='ACKNOWLEDGED' AND NEW.status='RESOLVED' AND NEW.disposition IS NOT NULL)) THEN
  RAISE EXCEPTION 'invalid incident transition' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $guard$;
CREATE TRIGGER incident_transition_guard BEFORE UPDATE OR DELETE ON vrx_control.incidents
 FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_incident_update();

CREATE FUNCTION vrx_control.transition_incident(
 p_incident_id text,p_expected_version bigint,p_next_status text,p_disposition text,
 p_actor text,p_event uuid,p_occurred_at timestamptz
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,vrx_control,vrx_identity AS $transition$
DECLARE v_tenant text; v_status text; v_version bigint; v_operation text;
BEGIN
 v_tenant:=current_setting('veraxiv.tenant_id',true);
 IF v_tenant IS NULL OR length(v_tenant)=0 THEN RAISE EXCEPTION 'tenant context required' USING ERRCODE='42501'; END IF;
 IF p_next_status='ACKNOWLEDGED' THEN v_operation:='ACKNOWLEDGE';
 ELSIF p_next_status='RESOLVED' THEN v_operation:='RESOLVE';
 ELSE RAISE EXCEPTION 'invalid incident status' USING ERRCODE='23514'; END IF;
 UPDATE vrx_control.incidents
   SET status=p_next_status,disposition=p_disposition,version=version+1,updated_at=p_occurred_at
   WHERE tenant_id=v_tenant AND incident_id=p_incident_id AND version=p_expected_version
   RETURNING version,status INTO v_version,v_status;
 IF NOT FOUND THEN RAISE EXCEPTION 'incident version conflict or not found' USING ERRCODE='40001'; END IF;
 INSERT INTO vrx_control.operational_audit(tenant_id,event_id,actor_principal_id,object_type,object_id,object_version,operation,occurred_at)
 VALUES(v_tenant,p_event,p_actor,'incident',p_incident_id,v_version,v_operation,p_occurred_at);
 RETURN v_version;
END $transition$;

DO $rls$
DECLARE t text;
BEGIN
 FOREACH t IN ARRAY ARRAY['action_snapshots','incidents','operational_audit','policy_audit'] LOOP
  EXECUTE format('ALTER TABLE vrx_control.%I ENABLE ROW LEVEL SECURITY',t);
  EXECUTE format('ALTER TABLE vrx_control.%I FORCE ROW LEVEL SECURITY',t);
  EXECUTE format('CREATE POLICY tenant_isolation ON vrx_control.%I USING (tenant_id=current_setting(''veraxiv.tenant_id'',true)) WITH CHECK (tenant_id=current_setting(''veraxiv.tenant_id'',true))',t);
 END LOOP;
END $rls$;

GRANT SELECT,INSERT ON vrx_control.action_snapshots TO vrx_control_runtime;
GRANT SELECT,INSERT ON vrx_control.policy_audit TO vrx_control_runtime;
GRANT SELECT,INSERT ON vrx_control.incidents TO vrx_control_runtime;
GRANT SELECT,INSERT ON vrx_control.operational_audit TO vrx_control_runtime;
REVOKE UPDATE,DELETE,TRUNCATE ON vrx_control.action_snapshots,vrx_control.incidents,vrx_control.operational_audit FROM vrx_control_runtime;
REVOKE ALL ON FUNCTION vrx_control.transition_incident(text,bigint,text,text,text,uuid,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.transition_incident(text,bigint,text,text,text,uuid,timestamptz) TO vrx_control_runtime;
RESET ROLE;
COMMIT;
