-- Requires enforcement/identity/migrations/001_identity.sql; apply as an offline migrator.
BEGIN;
CREATE ROLE vrx_control_owner NOLOGIN NOSUPERUSER NOBYPASSRLS;
CREATE ROLE vrx_control_runtime LOGIN NOSUPERUSER NOBYPASSRLS;
CREATE SCHEMA vrx_control AUTHORIZATION vrx_control_owner;
REVOKE ALL ON SCHEMA vrx_control FROM PUBLIC;
GRANT USAGE ON SCHEMA vrx_control TO vrx_control_runtime;
GRANT USAGE ON SCHEMA vrx_identity TO vrx_control_owner;
GRANT REFERENCES ON vrx_identity.tenants,vrx_identity.principals TO vrx_control_owner;
SET ROLE vrx_control_owner;

CREATE TABLE vrx_control.policy_records (
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants(tenant_id),
 policy_id text NOT NULL CHECK(policy_id ~ '^[0-9a-f-]{36}$'),
 owner_principal_id text NOT NULL,
 reviewer_principal_id text,
 bundle_id text NOT NULL CHECK(bundle_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 engine_version text NOT NULL CHECK(engine_version ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 version bigint NOT NULL CHECK(version>0),
 files jsonb NOT NULL CHECK(jsonb_typeof(files)='array'),
 stage text NOT NULL CHECK(stage IN ('DRAFT','TESTED','SIMULATED','REVIEWED','PUBLISHED','CANARY','ACTIVE')),
 test_evidence jsonb,
 simulation jsonb,
 review_digest text CHECK(review_digest IS NULL OR review_digest ~ '^sha256:[0-9a-f]{64}$'),
 bundle_payload jsonb,
 bundle_bytes bytea,
 bundle_digest text CHECK(bundle_digest IS NULL OR bundle_digest ~ '^sha256:[0-9a-f]{64}$'),
 activation_bytes bytea,
 activation_digest text CHECK(activation_digest IS NULL OR activation_digest ~ '^sha256:[0-9a-f]{64}$'),
 activation_generation bigint CHECK(activation_generation IS NULL OR activation_generation>0),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,policy_id),
 UNIQUE(tenant_id,bundle_id,version),
 UNIQUE(tenant_id,bundle_digest),
 FOREIGN KEY(tenant_id,owner_principal_id) REFERENCES vrx_identity.principals(tenant_id,principal_id),
 FOREIGN KEY(tenant_id,reviewer_principal_id) REFERENCES vrx_identity.principals(tenant_id,principal_id),
 CHECK((stage IN ('PUBLISHED','CANARY','ACTIVE')) = (bundle_bytes IS NOT NULL AND bundle_digest IS NOT NULL AND activation_bytes IS NOT NULL AND activation_digest IS NOT NULL AND activation_generation IS NOT NULL))
);

CREATE TABLE vrx_control.historical_cases (
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants(tenant_id),
 case_id text NOT NULL CHECK(case_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 input jsonb NOT NULL,
 previous_outcome text NOT NULL CHECK(previous_outcome IN ('ALLOW','DENY','REQUIRE_APPROVAL','REQUIRE_VERIFICATION','DEFER','ERROR_FAIL_CLOSED')),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,case_id)
);

CREATE TABLE vrx_control.activation_heads (
 tenant_id text PRIMARY KEY REFERENCES vrx_identity.tenants(tenant_id),
 generation bigint NOT NULL CHECK(generation>=0)
);

CREATE FUNCTION vrx_control.guard_policy_record() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'policy revisions are append-only' USING ERRCODE='23514'; END IF;
 IF NEW.tenant_id<>OLD.tenant_id OR NEW.policy_id<>OLD.policy_id OR NEW.owner_principal_id<>OLD.owner_principal_id
   OR NEW.bundle_id<>OLD.bundle_id OR NEW.engine_version<>OLD.engine_version OR NEW.version<>OLD.version
   OR NEW.files<>OLD.files OR NEW.created_at<>OLD.created_at THEN
  RAISE EXCEPTION 'policy draft revision is immutable' USING ERRCODE='23514';
 END IF;
 IF OLD.bundle_bytes IS NOT NULL THEN
  IF (to_jsonb(NEW)-'stage')<>(to_jsonb(OLD)-'stage') OR
    NOT ((OLD.stage='PUBLISHED' AND NEW.stage='CANARY') OR (OLD.stage='CANARY' AND NEW.stage='ACTIVE')) THEN
   RAISE EXCEPTION 'published policy is immutable' USING ERRCODE='23514';
  END IF;
 ELSIF NOT (
    (OLD.stage='DRAFT' AND NEW.stage IN ('DRAFT','TESTED')) OR
    (OLD.stage='TESTED' AND NEW.stage IN ('TESTED','SIMULATED')) OR
    (OLD.stage='SIMULATED' AND NEW.stage IN ('SIMULATED','REVIEWED')) OR
    (OLD.stage='REVIEWED' AND NEW.stage='PUBLISHED')
  ) THEN
  RAISE EXCEPTION 'invalid policy lifecycle transition' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $guard$;
CREATE TRIGGER policy_record_guard BEFORE UPDATE OR DELETE ON vrx_control.policy_records
 FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_policy_record();

CREATE FUNCTION vrx_control.guard_historical_case() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN RAISE EXCEPTION 'historical simulation cases are immutable' USING ERRCODE='23514'; END $guard$;
CREATE TRIGGER historical_case_guard BEFORE UPDATE OR DELETE ON vrx_control.historical_cases
 FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_historical_case();

DO $rls$
DECLARE t text;
BEGIN
 FOREACH t IN ARRAY ARRAY['policy_records','historical_cases','activation_heads'] LOOP
  EXECUTE format('ALTER TABLE vrx_control.%I ENABLE ROW LEVEL SECURITY',t);
  EXECUTE format('ALTER TABLE vrx_control.%I FORCE ROW LEVEL SECURITY',t);
  EXECUTE format('CREATE POLICY tenant_isolation ON vrx_control.%I USING (tenant_id=current_setting(''veraxiv.tenant_id'',true)) WITH CHECK (tenant_id=current_setting(''veraxiv.tenant_id'',true))',t);
 END LOOP;
END $rls$;
GRANT SELECT,INSERT,UPDATE ON vrx_control.policy_records TO vrx_control_runtime;
GRANT SELECT,INSERT ON vrx_control.historical_cases TO vrx_control_runtime;
GRANT SELECT,INSERT,UPDATE ON vrx_control.activation_heads TO vrx_control_runtime;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA vrx_control FROM PUBLIC,vrx_control_runtime;
RESET ROLE;
COMMIT;
