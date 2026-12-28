-- Run after identity and delegation migrations as the migration owner.
BEGIN;
CREATE ROLE vrx_execution_owner NOLOGIN NOSUPERUSER NOBYPASSRLS;
CREATE SCHEMA vrx_execution AUTHORIZATION vrx_execution_owner;
CREATE SCHEMA vrx_execution_private AUTHORIZATION vrx_execution_owner;
REVOKE ALL ON SCHEMA vrx_execution,vrx_execution_private FROM PUBLIC;
GRANT USAGE ON SCHEMA vrx_execution TO vrx_identity_runtime;
GRANT USAGE ON SCHEMA vrx_execution_private TO vrx_identity_runtime;
GRANT USAGE ON SCHEMA vrx_identity TO vrx_execution_owner,vrx_identity_runtime;
GRANT REFERENCES ON vrx_identity.tenants,vrx_identity.principals TO vrx_execution_owner;

SET ROLE vrx_execution_owner;
CREATE TABLE vrx_execution.policy_activation (
 tenant_id text PRIMARY KEY REFERENCES vrx_identity.tenants(tenant_id),
 bundle_digest text NOT NULL CHECK(bundle_digest ~ '^sha256:[0-9a-f]{64}$'),
 generation bigint NOT NULL CHECK(generation>0),
 status text NOT NULL CHECK(status IN ('active','suspended')),
 activated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE vrx_execution.actions (
 tenant_id text NOT NULL, action_id text NOT NULL,
 principal_id text NOT NULL, intent jsonb NOT NULL,
 action_digest text NOT NULL CHECK(action_digest ~ '^sha256:[0-9a-f]{64}$'),
 decision_envelope jsonb NOT NULL,
 decision_digest text NOT NULL CHECK(decision_digest ~ '^sha256:[0-9a-f]{64}$'),
 policy_bundle_digest text NOT NULL CHECK(policy_bundle_digest ~ '^sha256:[0-9a-f]{64}$'),
 activation_generation bigint NOT NULL CHECK(activation_generation>0),
 adapter_id text NOT NULL, adapter_version text NOT NULL, audience text NOT NULL,
 target_digest text NOT NULL CHECK(target_digest ~ '^sha256:[0-9a-f]{64}$'),
 precondition_digest text NOT NULL CHECK(precondition_digest ~ '^sha256:[0-9a-f]{64}$'),
 required_task_ids text[] NOT NULL CHECK(cardinality(required_task_ids)>0),
 created_at timestamptz NOT NULL, expires_at timestamptz NOT NULL CHECK(expires_at>created_at),
 PRIMARY KEY(tenant_id,action_id),
 FOREIGN KEY(tenant_id,principal_id) REFERENCES vrx_identity.principals(tenant_id,principal_id)
);
CREATE UNIQUE INDEX action_idempotency
 ON vrx_execution.actions(tenant_id,principal_id,(intent->>'idempotency_key'));
CREATE TABLE vrx_execution.claims (
 tenant_id text NOT NULL, action_id text NOT NULL, claim_id text NOT NULL,
 action_digest text NOT NULL CHECK(action_digest ~ '^sha256:[0-9a-f]{64}$'),
 decision_id text NOT NULL, decision_digest text NOT NULL CHECK(decision_digest ~ '^sha256:[0-9a-f]{64}$'),
 dispatch_generation bigint NOT NULL CHECK(dispatch_generation>0), fence bigint NOT NULL CHECK(fence>0),
 principal_id text NOT NULL, idempotency_key text NOT NULL,
 request_digest text NOT NULL CHECK(request_digest ~ '^sha256:[0-9a-f]{64}$'),
 status text NOT NULL CHECK(status='CLAIMED'),
 created_at timestamptz NOT NULL, expires_at timestamptz NOT NULL CHECK(expires_at>created_at),
 PRIMARY KEY(tenant_id,claim_id),
 UNIQUE(tenant_id,action_id),
 UNIQUE(tenant_id,principal_id,idempotency_key),
 FOREIGN KEY(tenant_id,action_id) REFERENCES vrx_execution.actions(tenant_id,action_id),
 FOREIGN KEY(tenant_id,principal_id) REFERENCES vrx_identity.principals(tenant_id,principal_id)
);
CREATE TABLE vrx_execution.events (
 tenant_id text NOT NULL, event_id text NOT NULL, action_id text NOT NULL, claim_id text,
 action_version bigint NOT NULL CHECK(action_version>0), event_type text NOT NULL CHECK(event_type IN ('action.evaluated','execution.claimed')),
 occurred_at timestamptz NOT NULL, payload jsonb NOT NULL,
 PRIMARY KEY(tenant_id,event_id), UNIQUE(tenant_id,claim_id,event_type),
 FOREIGN KEY(tenant_id,action_id) REFERENCES vrx_execution.actions(tenant_id,action_id),
 FOREIGN KEY(tenant_id,claim_id) REFERENCES vrx_execution.claims(tenant_id,claim_id)
);
CREATE TABLE vrx_execution.outbox (
 tenant_id text NOT NULL, event_id text NOT NULL, claim_id text NOT NULL,
 status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','published')),
 attempts integer NOT NULL DEFAULT 0 CHECK(attempts>=0), published_at timestamptz,
 PRIMARY KEY(tenant_id,event_id), UNIQUE(tenant_id,claim_id),
 FOREIGN KEY(tenant_id,event_id) REFERENCES vrx_execution.events(tenant_id,event_id),
 FOREIGN KEY(tenant_id,claim_id) REFERENCES vrx_execution.claims(tenant_id,claim_id),
 CHECK((status='pending' AND published_at IS NULL) OR (status='published' AND published_at IS NOT NULL))
);
CREATE FUNCTION vrx_execution.guard_immutable() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN RAISE EXCEPTION 'execution history is append-only in S06' USING ERRCODE='23514'; END $guard$;
CREATE TRIGGER actions_immutable BEFORE UPDATE OR DELETE ON vrx_execution.actions
 FOR EACH ROW EXECUTE FUNCTION vrx_execution.guard_immutable();
CREATE TRIGGER claims_immutable BEFORE UPDATE OR DELETE ON vrx_execution.claims
 FOR EACH ROW EXECUTE FUNCTION vrx_execution.guard_immutable();
CREATE TRIGGER events_immutable BEFORE UPDATE OR DELETE ON vrx_execution.events
 FOR EACH ROW EXECUTE FUNCTION vrx_execution.guard_immutable();
DO $rls$
DECLARE t text;
BEGIN
 FOREACH t IN ARRAY ARRAY['policy_activation','actions','claims','events','outbox'] LOOP
  EXECUTE format('ALTER TABLE vrx_execution.%I ENABLE ROW LEVEL SECURITY',t);
  EXECUTE format('ALTER TABLE vrx_execution.%I FORCE ROW LEVEL SECURITY',t);
  EXECUTE format('CREATE POLICY tenant_isolation ON vrx_execution.%I USING (tenant_id=current_setting(''veraxiv.tenant_id'',true)) WITH CHECK (tenant_id=current_setting(''veraxiv.tenant_id'',true))',t);
 END LOOP;
END $rls$;
CREATE FUNCTION vrx_execution_private.lock_activation(t text)
 RETURNS TABLE(bundle_digest text,generation bigint,status text)
 LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $lock$
 SELECT a.bundle_digest,a.generation,a.status FROM vrx_execution.policy_activation a
  WHERE a.tenant_id=t AND t=current_setting('veraxiv.tenant_id',true) FOR SHARE
 $lock$;
REVOKE ALL ON ALL TABLES IN SCHEMA vrx_execution_private FROM PUBLIC,vrx_identity_runtime;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA vrx_execution_private FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_execution_private.lock_activation(text) TO vrx_identity_runtime;
GRANT SELECT ON vrx_execution.policy_activation,vrx_execution.actions,vrx_execution.claims TO vrx_identity_runtime;
GRANT INSERT ON vrx_execution.actions,vrx_execution.claims,vrx_execution.events,vrx_execution.outbox TO vrx_identity_runtime;
RESET ROLE;
COMMIT;
