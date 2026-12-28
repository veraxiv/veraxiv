-- S11 durable handoff from terminal execution state to receipt issuance.
-- The runner records immutable result evidence here but cannot claim that a
-- receipt is signed or committed; a separately configured issuer/log worker
-- advances the lifecycle.
BEGIN;
CREATE ROLE vrx_receipt_runtime NOLOGIN NOSUPERUSER NOBYPASSRLS;
SET ROLE vrx_execution_owner;

CREATE TABLE vrx_execution.execution_receipt_outbox (
 tenant_id text NOT NULL,
 authorization_id text NOT NULL,
 action_id text NOT NULL,
 receipt_id text NOT NULL CHECK(receipt_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 result jsonb NOT NULL CHECK(jsonb_typeof(result)='object'),
 status text NOT NULL DEFAULT 'NOT_ISSUED'
   CHECK(status IN ('NOT_ISSUED','SIGNED','COMMITMENT_PENDING','COMMITTED')),
 receipt_envelope jsonb,
 commitment jsonb,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 signed_at timestamptz,
 committed_at timestamptz,
 PRIMARY KEY(tenant_id,authorization_id),
 UNIQUE(tenant_id,receipt_id),
 FOREIGN KEY(tenant_id,authorization_id)
   REFERENCES vrx_execution.dispatch_admissions(tenant_id,authorization_id),
 FOREIGN KEY(tenant_id,action_id)
   REFERENCES vrx_execution.actions(tenant_id,action_id),
 CHECK((status='NOT_ISSUED' AND receipt_envelope IS NULL AND commitment IS NULL AND signed_at IS NULL AND committed_at IS NULL)
    OR (status='SIGNED' AND receipt_envelope IS NOT NULL AND commitment IS NULL AND signed_at IS NOT NULL AND committed_at IS NULL)
    OR (status='COMMITMENT_PENDING' AND receipt_envelope IS NOT NULL AND commitment IS NULL AND signed_at IS NOT NULL AND committed_at IS NULL)
    OR (status='COMMITTED' AND receipt_envelope IS NOT NULL AND commitment IS NOT NULL AND signed_at IS NOT NULL AND committed_at IS NOT NULL))
);

CREATE FUNCTION vrx_execution.guard_receipt_outbox() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='DELETE' THEN
   RAISE EXCEPTION 'receipt outbox is append-only' USING ERRCODE='23514';
 END IF;
 IF ROW(NEW.tenant_id,NEW.authorization_id,NEW.action_id,NEW.receipt_id,NEW.result,NEW.created_at)
    IS DISTINCT FROM ROW(OLD.tenant_id,OLD.authorization_id,OLD.action_id,OLD.receipt_id,OLD.result,OLD.created_at) THEN
   RAISE EXCEPTION 'receipt source evidence is immutable' USING ERRCODE='23514';
 END IF;
 IF OLD.receipt_envelope IS NOT NULL AND NEW.receipt_envelope IS DISTINCT FROM OLD.receipt_envelope THEN
   RAISE EXCEPTION 'signed receipt envelope is immutable' USING ERRCODE='23514';
 END IF;
 IF OLD.signed_at IS NOT NULL AND NEW.signed_at IS DISTINCT FROM OLD.signed_at THEN
   RAISE EXCEPTION 'receipt signing time is immutable' USING ERRCODE='23514';
 END IF;
 IF OLD.commitment IS NOT NULL AND NEW.commitment IS DISTINCT FROM OLD.commitment THEN
   RAISE EXCEPTION 'receipt commitment is immutable' USING ERRCODE='23514';
 END IF;
 IF OLD.committed_at IS NOT NULL AND NEW.committed_at IS DISTINCT FROM OLD.committed_at THEN
   RAISE EXCEPTION 'receipt commitment time is immutable' USING ERRCODE='23514';
 END IF;
 IF NOT ((OLD.status='NOT_ISSUED' AND NEW.status='SIGNED' AND NEW.receipt_envelope IS NOT NULL AND NEW.signed_at IS NOT NULL)
      OR (OLD.status='SIGNED' AND NEW.status='COMMITMENT_PENDING' AND NEW.receipt_envelope=OLD.receipt_envelope AND NEW.signed_at=OLD.signed_at)
      OR (OLD.status='COMMITMENT_PENDING' AND NEW.status='COMMITTED' AND NEW.receipt_envelope=OLD.receipt_envelope AND NEW.signed_at=OLD.signed_at AND NEW.commitment IS NOT NULL AND NEW.committed_at IS NOT NULL)) THEN
   RAISE EXCEPTION 'invalid receipt lifecycle transition' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $guard$;
CREATE TRIGGER execution_receipt_outbox_guard BEFORE UPDATE OR DELETE
 ON vrx_execution.execution_receipt_outbox FOR EACH ROW EXECUTE FUNCTION vrx_execution.guard_receipt_outbox();
ALTER TABLE vrx_execution.execution_receipt_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_execution.execution_receipt_outbox FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_execution.execution_receipt_outbox
 USING(tenant_id=current_setting('veraxiv.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
REVOKE ALL ON vrx_execution.execution_receipt_outbox FROM PUBLIC;
REVOKE ALL ON FUNCTION vrx_execution.guard_receipt_outbox() FROM PUBLIC,vrx_identity_runtime;
GRANT USAGE ON SCHEMA vrx_execution TO vrx_receipt_runtime;
GRANT SELECT ON vrx_execution.execution_receipt_outbox TO vrx_receipt_runtime;
GRANT UPDATE(status,receipt_envelope,signed_at,commitment,committed_at)
 ON vrx_execution.execution_receipt_outbox TO vrx_receipt_runtime;
GRANT SELECT(tenant_id,action_id,intent,action_digest,decision_envelope,decision_digest,policy_bundle_digest,adapter_id,adapter_version)
 ON vrx_execution.actions TO vrx_receipt_runtime;
GRANT SELECT(tenant_id,authorization_id,status,principal_id,agent_id,instance_id)
 ON vrx_execution.dispatch_admissions TO vrx_receipt_runtime;

CREATE OR REPLACE FUNCTION vrx_execution_private.complete_dispatch_admission(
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
 INSERT INTO vrx_execution.execution_receipt_outbox(tenant_id,authorization_id,action_id,receipt_id,result)
  VALUES(t,auth_id,d.action_id,auth_id,result_value);
END $complete$;

CREATE OR REPLACE FUNCTION vrx_execution_private.recover_consumed_admissions(t text) RETURNS bigint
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
     INSERT INTO vrx_execution.execution_receipt_outbox(tenant_id,authorization_id,action_id,receipt_id,result)
       VALUES(t,d.authorization_id,d.action_id,d.authorization_id,result_value);
     recovered := recovered + 1;
   END IF;
 END LOOP;
 RETURN recovered;
END $recover$;

GRANT EXECUTE ON FUNCTION vrx_execution_private.complete_dispatch_admission(text,text,text,text,jsonb) TO vrx_identity_runtime;
GRANT EXECUTE ON FUNCTION vrx_execution_private.recover_consumed_admissions(text) TO vrx_identity_runtime;
RESET ROLE;
COMMIT;
