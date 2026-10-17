-- Operator reference cases are simulation inputs, never observed action evidence.
BEGIN;
SET ROLE vrx_control_owner;
CREATE TABLE vrx_control.policy_case_provenance (
 tenant_id text NOT NULL,
 case_id text NOT NULL,
 source_kind text NOT NULL CHECK(source_kind='OPERATOR_REFERENCE'),
 registered_by text NOT NULL,
 input_bytes bytea NOT NULL CHECK(octet_length(input_bytes) BETWEEN 2 AND 98304),
 input_digest text NOT NULL CHECK(input_digest='sha256:'||encode(sha256(input_bytes),'hex')),
 registered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,case_id),
 FOREIGN KEY(tenant_id,case_id) REFERENCES vrx_control.historical_cases(tenant_id,case_id),
 FOREIGN KEY(tenant_id,registered_by) REFERENCES vrx_identity.principals(tenant_id,principal_id)
);
ALTER TABLE vrx_control.policy_case_provenance ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.policy_case_provenance FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_control.policy_case_provenance
 USING(tenant_id=current_setting('veraxiv.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE FUNCTION vrx_control.guard_reference_case_input() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM vrx_control.historical_cases c
   WHERE c.tenant_id=NEW.tenant_id AND c.case_id=NEW.case_id
     AND c.input=convert_from(NEW.input_bytes,'UTF8')::jsonb) THEN
   RAISE EXCEPTION 'reference input bytes differ from simulation input' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $guard$;
CREATE TRIGGER reference_case_input BEFORE INSERT ON vrx_control.policy_case_provenance
 FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_reference_case_input();
CREATE TRIGGER reference_case_immutable BEFORE UPDATE OR DELETE ON vrx_control.policy_case_provenance
 FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_historical_case();
GRANT SELECT,INSERT ON vrx_control.policy_case_provenance TO vrx_control_runtime;
REVOKE ALL ON FUNCTION vrx_control.guard_reference_case_input() FROM PUBLIC;
RESET ROLE;
COMMIT;
