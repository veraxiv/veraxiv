-- S07 final admission and runner replay fence. Run as migration owner after 001.
BEGIN;
GRANT USAGE ON SCHEMA vrx_delegation,vrx_identity TO vrx_execution_owner;
SET ROLE vrx_identity_owner;
CREATE FUNCTION vrx_identity.lock_execution_identity(
 t text, generation bigint, org_id text, bind_id text, principal text, agent text, instance text
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $identity_lock$
BEGIN
 IF t IS DISTINCT FROM current_setting('veraxiv.tenant_id',true) THEN
  RAISE EXCEPTION 'tenant scope mismatch' USING ERRCODE='42501';
 END IF;
 PERFORM 1 FROM vrx_identity.tenants ten
  JOIN vrx_identity.organizations org ON org.tenant_id=ten.tenant_id
  JOIN vrx_identity.principals p ON p.tenant_id=org.tenant_id AND p.organization_id=org.organization_id
  JOIN vrx_identity.agents ag ON ag.tenant_id=p.tenant_id AND ag.organization_id=p.organization_id
  JOIN vrx_identity.agent_instances i ON i.tenant_id=ag.tenant_id AND i.organization_id=ag.organization_id AND i.agent_id=ag.agent_id AND i.principal_id=p.principal_id
  JOIN vrx_identity.workload_bindings b ON b.tenant_id=i.tenant_id AND b.organization_id=i.organization_id AND b.agent_id=i.agent_id AND b.principal_id=i.principal_id AND b.instance_id=i.instance_id
  WHERE ten.tenant_id=t AND ten.identity_generation=generation AND ten.status='active'
   AND org.organization_id=org_id AND org.status='active' AND p.principal_id=principal AND p.status='active'
   AND ag.agent_id=agent AND ag.status='active' AND i.instance_id=instance AND i.status='active'
   AND i.expires_at>floor(extract(epoch FROM clock_timestamp()))::bigint
   AND b.binding_id=bind_id AND b.status='active'
   AND b.not_before<=floor(extract(epoch FROM clock_timestamp()))::bigint
   AND b.expires_at>floor(extract(epoch FROM clock_timestamp()))::bigint
  FOR SHARE OF ten,org,p,ag,i,b;
 RETURN FOUND;
END $identity_lock$;
REVOKE ALL ON FUNCTION vrx_identity.lock_execution_identity(text,bigint,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_identity.lock_execution_identity(text,bigint,text,text,text,text,text) TO vrx_identity_runtime,vrx_execution_owner;
RESET ROLE;
SET ROLE vrx_delegation_owner;
CREATE FUNCTION vrx_delegation.lock_generation(t text, p_action_id text, p_action_digest text, p_fence bigint) RETURNS bigint
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $delegation_lock$
DECLARE g bigint; l vrx_delegation.ledger%ROWTYPE;
BEGIN
 IF t IS DISTINCT FROM current_setting('veraxiv.tenant_id',true) THEN
  RAISE EXCEPTION 'tenant scope mismatch' USING ERRCODE='42501';
 END IF;
 SELECT generation INTO g FROM vrx_delegation.authority WHERE tenant_id=t FOR UPDATE;
 SELECT * INTO l FROM vrx_delegation.ledger WHERE tenant_id=t AND action_id=p_action_id;
 IF NOT FOUND OR l.status<>'CONSUMED' OR l.action_digest<>p_action_digest OR l.fence<>p_fence THEN
  RAISE EXCEPTION 'delegation permit is not consumed for this action' USING ERRCODE='23514';
 END IF;
 RETURN COALESCE(g,1);
END $delegation_lock$;
REVOKE ALL ON FUNCTION vrx_delegation.lock_generation(text,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_delegation.lock_generation(text,text,text,bigint) TO vrx_identity_runtime,vrx_execution_owner;
RESET ROLE;
SET ROLE vrx_execution_owner;

ALTER TABLE vrx_execution.events
  DROP CONSTRAINT events_event_type_check;
ALTER TABLE vrx_execution.events
  ADD CONSTRAINT events_event_type_check CHECK (event_type IN (
    'action.evaluated', 'execution.claimed', 'execution.admitted',
    'execution.started', 'execution.completed', 'execution.failed', 'execution.outcome_unknown'
  ));

CREATE TABLE vrx_execution.dispatch_admissions (
 tenant_id text NOT NULL,
 authorization_id text NOT NULL,
 claim_id text NOT NULL,
 action_id text NOT NULL,
 nonce text NOT NULL CHECK(nonce ~ '^[A-Za-z0-9_-]{43}$'),
 authorization_envelope jsonb NOT NULL,
 decision_id text NOT NULL,
 decision_digest text NOT NULL CHECK(decision_digest ~ '^sha256:[0-9a-f]{64}$'),
 identity_generation bigint NOT NULL CHECK(identity_generation>0),
 delegation_generation bigint NOT NULL CHECK(delegation_generation>0),
 binding_id text NOT NULL,
 principal_id text NOT NULL,
 agent_id text NOT NULL,
 instance_id text NOT NULL,
 action_digest text NOT NULL CHECK(action_digest ~ '^sha256:[0-9a-f]{64}$'),
 target_digest text NOT NULL CHECK(target_digest ~ '^sha256:[0-9a-f]{64}$'),
 precondition_digest text NOT NULL CHECK(precondition_digest ~ '^sha256:[0-9a-f]{64}$'),
 adapter_id text NOT NULL,
 adapter_version text NOT NULL,
 audience text NOT NULL,
 dispatch_generation bigint NOT NULL CHECK(dispatch_generation>0),
 fence bigint NOT NULL CHECK(fence>0),
 status text NOT NULL DEFAULT 'READY' CHECK(status IN ('READY','CONSUMED','COMPLETED','FAILED','OUTCOME_UNKNOWN','EXPIRED')),
 issued_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL CHECK(expires_at>issued_at),
 consumed_at timestamptz,
 completed_at timestamptz,
 result jsonb,
 PRIMARY KEY(tenant_id,authorization_id),
 UNIQUE(tenant_id,claim_id),
 UNIQUE(tenant_id,nonce),
 FOREIGN KEY(tenant_id,claim_id) REFERENCES vrx_execution.claims(tenant_id,claim_id),
 FOREIGN KEY(tenant_id,action_id) REFERENCES vrx_execution.actions(tenant_id,action_id),
 CHECK((status IN ('READY','EXPIRED') AND consumed_at IS NULL AND completed_at IS NULL)
    OR (status='CONSUMED' AND consumed_at IS NOT NULL AND completed_at IS NULL)
    OR (status IN ('COMPLETED','FAILED','OUTCOME_UNKNOWN') AND consumed_at IS NOT NULL AND completed_at IS NOT NULL))
);

-- First executable target: local conformance only, not GitHub/GCP qualification.
CREATE TABLE vrx_execution.local_conformance_state (
 tenant_id text NOT NULL,
 resource_id text NOT NULL,
 content_digest text NOT NULL CHECK(content_digest ~ '^sha256:[0-9a-f]{64}$'),
 last_action_id text NOT NULL,
 updated_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,resource_id),
 FOREIGN KEY(tenant_id,last_action_id) REFERENCES vrx_execution.actions(tenant_id,action_id)
);

CREATE FUNCTION vrx_execution.guard_dispatch_admission() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='DELETE' THEN
   RAISE EXCEPTION 'dispatch admissions are append-only' USING ERRCODE='23514';
 END IF;
 IF ROW(NEW.tenant_id,NEW.authorization_id,NEW.claim_id,NEW.action_id,NEW.nonce,
        NEW.authorization_envelope,NEW.decision_id,NEW.decision_digest,NEW.identity_generation,NEW.delegation_generation,NEW.binding_id,NEW.principal_id,NEW.agent_id,NEW.instance_id,NEW.action_digest,NEW.target_digest,NEW.precondition_digest,
        NEW.adapter_id,NEW.adapter_version,NEW.audience,NEW.dispatch_generation,NEW.fence,
        NEW.issued_at,NEW.expires_at)
    IS DISTINCT FROM
    ROW(OLD.tenant_id,OLD.authorization_id,OLD.claim_id,OLD.action_id,OLD.nonce,
        OLD.authorization_envelope,OLD.decision_id,OLD.decision_digest,OLD.identity_generation,OLD.delegation_generation,OLD.binding_id,OLD.principal_id,OLD.agent_id,OLD.instance_id,OLD.action_digest,OLD.target_digest,OLD.precondition_digest,
        OLD.adapter_id,OLD.adapter_version,OLD.audience,OLD.dispatch_generation,OLD.fence,
        OLD.issued_at,OLD.expires_at) THEN
   RAISE EXCEPTION 'dispatch authorization is immutable' USING ERRCODE='23514';
 END IF;
 IF NOT ((OLD.status='READY' AND NEW.status IN ('CONSUMED','EXPIRED'))
      OR (OLD.status='CONSUMED' AND NEW.status IN ('COMPLETED','FAILED','OUTCOME_UNKNOWN'))) THEN
   RAISE EXCEPTION 'invalid dispatch admission transition' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $guard$;
CREATE TRIGGER dispatch_admission_guard BEFORE UPDATE OR DELETE
 ON vrx_execution.dispatch_admissions FOR EACH ROW
 EXECUTE FUNCTION vrx_execution.guard_dispatch_admission();

ALTER TABLE vrx_execution.dispatch_admissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_execution.dispatch_admissions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_execution.dispatch_admissions
 USING(tenant_id=current_setting('veraxiv.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
ALTER TABLE vrx_execution.local_conformance_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_execution.local_conformance_state FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_execution.local_conformance_state
 USING(tenant_id=current_setting('veraxiv.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));

CREATE FUNCTION vrx_execution_private.consume_dispatch_admission(
 t text, auth_id text, expected_nonce text, expected_action_digest text,
 expected_decision_id text, expected_decision_digest text,
 expected_target_digest text, expected_precondition_digest text,
 expected_adapter_id text, expected_adapter_version text, expected_audience text,
 expected_generation bigint, expected_fence bigint
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $consume$
DECLARE d vrx_execution.dispatch_admissions%ROWTYPE;
        c vrx_execution.claims%ROWTYPE;
        a vrx_execution.actions%ROWTYPE;
BEGIN
 IF t IS DISTINCT FROM current_setting('veraxiv.tenant_id',true) THEN
   RAISE EXCEPTION 'tenant scope mismatch' USING ERRCODE='42501';
 END IF;
 SELECT * INTO d FROM vrx_execution.dispatch_admissions
  WHERE tenant_id=t AND authorization_id=auth_id FOR UPDATE;
 IF NOT FOUND OR d.status<>'READY' OR d.expires_at<=clock_timestamp()
    OR d.nonce<>expected_nonce OR d.action_digest<>expected_action_digest
    OR d.decision_id<>expected_decision_id OR d.decision_digest<>expected_decision_digest
    OR d.target_digest<>expected_target_digest
    OR d.precondition_digest<>expected_precondition_digest
    OR d.adapter_id<>expected_adapter_id OR d.adapter_version<>expected_adapter_version
    OR d.audience<>expected_audience OR d.dispatch_generation<>expected_generation
    OR d.fence<>expected_fence THEN
   RAISE EXCEPTION 'dispatch admission is invalid, expired, or already consumed' USING ERRCODE='23514';
 END IF;
 SELECT * INTO c FROM vrx_execution.claims
  WHERE tenant_id=t AND claim_id=d.claim_id AND action_id=d.action_id;
 IF c.claim_id IS NULL THEN
   RAISE EXCEPTION 'persisted claim is missing' USING ERRCODE='23514';
 END IF;
 SELECT * INTO a FROM vrx_execution.actions
  WHERE tenant_id=t AND action_id=d.action_id;
 IF NOT FOUND OR c.status<>'CLAIMED' OR c.expires_at<=clock_timestamp()
    OR c.action_digest<>d.action_digest OR c.dispatch_generation<>d.dispatch_generation
    OR c.fence<>d.fence OR a.action_digest<>d.action_digest
    OR c.decision_id<>d.decision_id OR c.decision_digest<>d.decision_digest
    OR a.target_digest<>d.target_digest OR a.precondition_digest<>d.precondition_digest
    OR a.adapter_id<>d.adapter_id OR a.adapter_version<>d.adapter_version
    OR a.audience<>d.audience THEN
   RAISE EXCEPTION 'persisted action or claim no longer matches admission' USING ERRCODE='23514';
 END IF;
 IF NOT vrx_identity.lock_execution_identity(d.tenant_id,d.identity_generation,a.intent->>'organization_id',d.binding_id,d.principal_id,d.agent_id,d.instance_id) THEN
   RAISE EXCEPTION 'identity authority changed after admission' USING ERRCODE='23514';
 END IF;
 IF vrx_delegation.lock_generation(t,d.action_id,d.action_digest,d.fence)<>d.delegation_generation THEN
   RAISE EXCEPTION 'delegation authority changed after admission' USING ERRCODE='23514';
 END IF;
 UPDATE vrx_execution.dispatch_admissions SET status='CONSUMED',consumed_at=clock_timestamp()
  WHERE tenant_id=t AND authorization_id=auth_id;
 INSERT INTO vrx_execution.events(tenant_id,event_id,action_id,claim_id,action_version,event_type,occurred_at,payload)
  VALUES(t,auth_id || ':started',d.action_id,d.claim_id,2,'execution.started',clock_timestamp(),
    jsonb_build_object('authorization_id',auth_id,'fence',d.fence));
 RETURN jsonb_build_object('tenant_id',t,'authorization_id',auth_id,'claim_id',d.claim_id,
   'action_id',d.action_id,'intent',a.intent,'action_digest',a.action_digest,
   'adapter_id',a.adapter_id,'adapter_version',a.adapter_version,'audience',a.audience,
   'target_digest',a.target_digest,'precondition_digest',a.precondition_digest,
   'dispatch_generation',c.dispatch_generation,'fence',c.fence);
END $consume$;

CREATE FUNCTION vrx_execution_private.complete_dispatch_admission(
 t text, auth_id text, expected_nonce text, completed_status text, result_value jsonb
) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $complete$
DECLARE d vrx_execution.dispatch_admissions%ROWTYPE;
DECLARE event_kind text;
BEGIN
 IF t IS DISTINCT FROM current_setting('veraxiv.tenant_id',true) THEN
   RAISE EXCEPTION 'tenant scope mismatch' USING ERRCODE='42501';
 END IF;
 IF completed_status NOT IN ('COMPLETED','FAILED','OUTCOME_UNKNOWN') THEN
   RAISE EXCEPTION 'invalid terminal status' USING ERRCODE='23514';
 END IF;
 SELECT * INTO d FROM vrx_execution.dispatch_admissions
  WHERE tenant_id=t AND authorization_id=auth_id FOR UPDATE;
 IF NOT FOUND OR d.status<>'CONSUMED' OR d.nonce<>expected_nonce THEN
   RAISE EXCEPTION 'dispatch admission is not consumable' USING ERRCODE='23514';
 END IF;
 UPDATE vrx_execution.dispatch_admissions SET status=completed_status,completed_at=clock_timestamp(),result=result_value
  WHERE tenant_id=t AND authorization_id=auth_id;
 event_kind := CASE
   WHEN completed_status='COMPLETED' THEN 'execution.completed'
   WHEN completed_status='FAILED' THEN 'execution.failed'
   ELSE 'execution.outcome_unknown'
 END;
 INSERT INTO vrx_execution.events(tenant_id,event_id,action_id,claim_id,action_version,event_type,occurred_at,payload)
  VALUES(t,auth_id || ':terminal',d.action_id,d.claim_id,3,event_kind,clock_timestamp(),
    jsonb_build_object('authorization_id',auth_id,'result',result_value));
END $complete$;

CREATE FUNCTION vrx_execution_private.expire_dispatch_admission(t text, auth_id text) RETURNS void
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $expire$
BEGIN
 IF t IS DISTINCT FROM current_setting('veraxiv.tenant_id',true) THEN
   RAISE EXCEPTION 'tenant scope mismatch' USING ERRCODE='42501';
 END IF;
 UPDATE vrx_execution.dispatch_admissions SET status='EXPIRED'
  WHERE tenant_id=t AND authorization_id=auth_id AND status='READY' AND expires_at<=clock_timestamp();
END $expire$;

-- A runner holds a tenant-scoped session advisory lock for its entire lifetime.
-- Only the successor that acquired that lock may terminalize admissions left
-- CONSUMED by the previous process. This records uncertainty, never permission
-- to replay an external mutation.
CREATE FUNCTION vrx_execution_private.recover_consumed_admissions(t text) RETURNS bigint
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $recover$
DECLARE d vrx_execution.dispatch_admissions%ROWTYPE;
        recovered bigint := 0;
        result_value jsonb := jsonb_build_object(
          'status','OUTCOME_UNKNOWN','reason_code','runner_restart_after_consumption');
BEGIN
 IF t IS DISTINCT FROM current_setting('veraxiv.tenant_id',true) THEN
   RAISE EXCEPTION 'tenant scope mismatch' USING ERRCODE='42501';
 END IF;
 FOR d IN SELECT * FROM vrx_execution.dispatch_admissions
   WHERE tenant_id=t AND status='CONSUMED' FOR UPDATE
 LOOP
   UPDATE vrx_execution.dispatch_admissions
     SET status='OUTCOME_UNKNOWN',completed_at=clock_timestamp(),result=result_value
     WHERE tenant_id=t AND authorization_id=d.authorization_id AND status='CONSUMED';
   IF FOUND THEN
     INSERT INTO vrx_execution.events(tenant_id,event_id,action_id,claim_id,action_version,event_type,occurred_at,payload)
       VALUES(t,d.authorization_id || ':terminal',d.action_id,d.claim_id,3,'execution.outcome_unknown',clock_timestamp(),
         jsonb_build_object('authorization_id',d.authorization_id,'result',result_value));
     recovered := recovered + 1;
   END IF;
 END LOOP;
 RETURN recovered;
END $recover$;

REVOKE ALL ON vrx_execution.dispatch_admissions FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA vrx_execution_private FROM PUBLIC;
GRANT SELECT,INSERT ON vrx_execution.dispatch_admissions TO vrx_identity_runtime;
GRANT SELECT,INSERT,UPDATE ON vrx_execution.local_conformance_state TO vrx_identity_runtime;
GRANT EXECUTE ON FUNCTION vrx_execution_private.consume_dispatch_admission(text,text,text,text,text,text,text,text,text,text,text,bigint,bigint) TO vrx_identity_runtime;
GRANT EXECUTE ON FUNCTION vrx_execution_private.complete_dispatch_admission(text,text,text,text,jsonb) TO vrx_identity_runtime;
GRANT EXECUTE ON FUNCTION vrx_execution_private.expire_dispatch_admission(text,text) TO vrx_identity_runtime;
GRANT EXECUTE ON FUNCTION vrx_execution_private.recover_consumed_admissions(text) TO vrx_identity_runtime;

RESET ROLE;
COMMIT;
