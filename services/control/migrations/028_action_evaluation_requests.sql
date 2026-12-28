-- Typed SDK evaluation operations record idempotency without granting execution.
BEGIN;
SET LOCAL ROLE vrx_control_owner;
CREATE TABLE vrx_control.action_evaluation_requests (
 tenant_id text NOT NULL,
 principal_id text NOT NULL,
 idempotency_key text NOT NULL CHECK(idempotency_key ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 action_id text NOT NULL,
 operation_id text NOT NULL CHECK(operation_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,principal_id,idempotency_key),
 UNIQUE(tenant_id,operation_id),
 FOREIGN KEY(tenant_id,action_id) REFERENCES vrx_control.action_proposals(tenant_id,action_id),
 FOREIGN KEY(tenant_id,principal_id) REFERENCES vrx_identity.principals(tenant_id,principal_id)
);
ALTER TABLE vrx_control.action_evaluation_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.action_evaluation_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_control.action_evaluation_requests
 USING(tenant_id=current_setting('veraxiv.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE FUNCTION vrx_control.guard_evaluation_request() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM vrx_control.action_proposals p WHERE p.tenant_id=NEW.tenant_id
   AND p.action_id=NEW.action_id AND p.principal_id=NEW.principal_id) THEN
   RAISE EXCEPTION 'evaluation request must belong to proposer' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER evaluation_request_owner BEFORE INSERT ON vrx_control.action_evaluation_requests
 FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_evaluation_request();
CREATE TRIGGER evaluation_request_immutable BEFORE UPDATE OR DELETE ON vrx_control.action_evaluation_requests
 FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_action_proposal_mutation();
REVOKE ALL ON FUNCTION vrx_control.guard_evaluation_request() FROM PUBLIC;
REVOKE ALL ON vrx_control.action_evaluation_requests FROM PUBLIC,vrx_control_runtime;
GRANT SELECT,INSERT ON vrx_control.action_evaluation_requests TO vrx_evaluation_runtime;
COMMIT;
