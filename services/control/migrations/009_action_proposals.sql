-- Action proposals are untrusted requests until the Rust enforcement path
-- normalizes and evaluates them. This ledger never creates an execution row.
BEGIN;
SET ROLE vrx_control_owner;

CREATE TABLE vrx_control.action_proposals (
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants(tenant_id),
 action_id text NOT NULL CHECK(action_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 principal_id text NOT NULL,
 idempotency_key text NOT NULL CHECK(length(idempotency_key) BETWEEN 1 AND 128),
 request_digest text NOT NULL CHECK(request_digest ~ '^sha256:[0-9a-f]{64}$'),
 intent jsonb NOT NULL CHECK(jsonb_typeof(intent)='object'),
 identity_projection jsonb NOT NULL CHECK(jsonb_typeof(identity_projection)='object'),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,action_id),
 UNIQUE(tenant_id,principal_id,idempotency_key),
 FOREIGN KEY(tenant_id,principal_id) REFERENCES vrx_identity.principals(tenant_id,principal_id)
);
CREATE TABLE vrx_control.action_proposal_state (
 tenant_id text NOT NULL,
 action_id text NOT NULL,
 version bigint NOT NULL DEFAULT 1 CHECK(version>0),
 lifecycle text NOT NULL CHECK(lifecycle IN ('PROPOSED','NORMALIZING','EVALUATING','REJECTED')),
 authorization_outcome text NOT NULL CHECK(authorization_outcome IN ('EVALUATING','ALLOW','DENY','REQUIRE_APPROVAL','REQUIRE_VERIFICATION','DEFER','ERROR_FAIL_CLOSED')),
 execution text NOT NULL CHECK(execution IN ('NOT_STARTED','CLAIMED','DISPATCHING','IN_PROGRESS','EXECUTED','EXECUTION_FAILED','OUTCOME_UNKNOWN')),
 reconciliation text NOT NULL CHECK(reconciliation IN ('NOT_STARTED','IN_PROGRESS','VERIFIED','DRIFT_DETECTED','RECONCILIATION_FAILED','INDETERMINATE')),
 normalization_complete boolean NOT NULL DEFAULT false,
 receipt text NOT NULL DEFAULT 'NOT_ISSUED' CHECK(receipt IN ('NOT_ISSUED','SIGNED','COMMITMENT_PENDING','COMMITTED')),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,action_id),
 FOREIGN KEY(tenant_id,action_id) REFERENCES vrx_control.action_proposals(tenant_id,action_id)
);
CREATE TABLE vrx_control.action_proposal_events (
 tenant_id text NOT NULL,
 event_id text NOT NULL CHECK(event_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 action_id text NOT NULL,
 action_version bigint NOT NULL CHECK(action_version>0),
 event_type text NOT NULL CHECK(event_type IN ('action.proposed','action.normalizing','action.evaluating','action.rejected','action.decided')),
 occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 payload jsonb NOT NULL CHECK(jsonb_typeof(payload)='object'),
 PRIMARY KEY(tenant_id,event_id),
 FOREIGN KEY(tenant_id,action_id) REFERENCES vrx_control.action_proposals(tenant_id,action_id)
);
CREATE TABLE vrx_control.action_proposal_outbox (
 tenant_id text NOT NULL,
 event_id text NOT NULL,
 action_id text NOT NULL,
 status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','leased','published','failed')),
 attempts integer NOT NULL DEFAULT 0 CHECK(attempts>=0),
 available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 lease_owner text,
 lease_until timestamptz,
 lease_token text CHECK(lease_token IS NULL OR lease_token ~ '^[0-9a-f-]{36}$'),
 published_at timestamptz,
 evaluation_result_digest text CHECK(evaluation_result_digest IS NULL OR evaluation_result_digest ~ '^sha256:[0-9a-f]{64}$'),
 PRIMARY KEY(tenant_id,event_id),
 UNIQUE(tenant_id,action_id),
 FOREIGN KEY(tenant_id,event_id) REFERENCES vrx_control.action_proposal_events(tenant_id,event_id),
 FOREIGN KEY(tenant_id,action_id) REFERENCES vrx_control.action_proposals(tenant_id,action_id),
 CHECK((status='leased')=(lease_owner IS NOT NULL AND lease_until IS NOT NULL AND lease_token IS NOT NULL)),
 CHECK((status='published')=(published_at IS NOT NULL)),
 CHECK((status='published')=(evaluation_result_digest IS NOT NULL))
);

CREATE FUNCTION vrx_control.reject_action_proposal_mutation() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $immutable$
BEGIN RAISE EXCEPTION 'action proposal input and events are immutable' USING ERRCODE='23514'; END $immutable$;
CREATE TRIGGER action_proposal_immutable BEFORE UPDATE OR DELETE ON vrx_control.action_proposals FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_action_proposal_mutation();
CREATE TRIGGER action_proposal_event_immutable BEFORE UPDATE OR DELETE ON vrx_control.action_proposal_events FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_action_proposal_mutation();

DO $rls$
DECLARE t text;
BEGIN
 FOREACH t IN ARRAY ARRAY['action_proposals','action_proposal_state','action_proposal_events','action_proposal_outbox'] LOOP
  EXECUTE format('ALTER TABLE vrx_control.%I ENABLE ROW LEVEL SECURITY',t);
  EXECUTE format('ALTER TABLE vrx_control.%I FORCE ROW LEVEL SECURITY',t);
  EXECUTE format('CREATE POLICY tenant_isolation ON vrx_control.%I USING (tenant_id=current_setting(''veraxiv.tenant_id'',true)) WITH CHECK (tenant_id=current_setting(''veraxiv.tenant_id'',true))',t);
 END LOOP;
END $rls$;
GRANT SELECT,INSERT ON vrx_control.action_proposals,vrx_control.action_proposal_events TO vrx_control_runtime;
GRANT SELECT,INSERT,UPDATE ON vrx_control.action_proposal_state,vrx_control.action_proposal_outbox TO vrx_control_runtime;
GRANT USAGE ON SCHEMA vrx_identity TO vrx_control_owner;
REVOKE ALL ON FUNCTION vrx_control.reject_action_proposal_mutation() FROM PUBLIC,vrx_control_runtime;
RESET ROLE;
COMMIT;
