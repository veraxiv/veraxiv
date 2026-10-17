-- Additive S03 evidence index. Run after the identity migration as an offline
-- migrator; runtime identity remains the only tenant-authenticated DB role.
BEGIN;
CREATE ROLE vrx_evidence_owner NOLOGIN NOSUPERUSER NOBYPASSRLS;
CREATE SCHEMA vrx_evidence AUTHORIZATION vrx_evidence_owner;
REVOKE ALL ON SCHEMA vrx_evidence FROM PUBLIC;
GRANT USAGE ON SCHEMA vrx_evidence TO vrx_identity_runtime,vrx_identity_admin;
GRANT USAGE ON SCHEMA vrx_identity TO vrx_evidence_owner;
GRANT REFERENCES ON vrx_identity.tenants TO vrx_evidence_owner;
SET ROLE vrx_evidence_owner;
CREATE TABLE vrx_evidence.records (
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants(tenant_id),
 evidence_id text NOT NULL CHECK(evidence_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 content_digest text NOT NULL CHECK(content_digest ~ '^sha256:[0-9a-f]{64}$'),
 record_digest text NOT NULL CHECK(record_digest ~ '^sha256:[0-9a-f]{64}$'),
 envelope text NOT NULL,
 availability text NOT NULL CHECK(availability IN ('AVAILABLE','UNAVAILABLE')),
 created_at bigint NOT NULL CHECK(created_at>0),
 PRIMARY KEY(tenant_id,evidence_id),
 UNIQUE(tenant_id,evidence_id,content_digest,record_digest)
);
ALTER TABLE vrx_evidence.records ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_evidence.records FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_evidence.records
 USING(tenant_id=current_setting('veraxiv.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE FUNCTION vrx_evidence.guard_record() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 IF NEW.tenant_id<>OLD.tenant_id OR NEW.evidence_id<>OLD.evidence_id OR
    NEW.content_digest<>OLD.content_digest OR NEW.record_digest<>OLD.record_digest OR
    NEW.envelope<>OLD.envelope OR NEW.created_at<>OLD.created_at OR
    NOT (OLD.availability='AVAILABLE' AND NEW.availability='UNAVAILABLE') THEN
  RAISE EXCEPTION 'immutable evidence record' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $guard$;
CREATE TRIGGER immutable_record BEFORE UPDATE ON vrx_evidence.records
 FOR EACH ROW EXECUTE FUNCTION vrx_evidence.guard_record();
GRANT SELECT,INSERT ON vrx_evidence.records TO vrx_identity_runtime;
GRANT SELECT ON vrx_evidence.records TO vrx_identity_admin;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA vrx_evidence FROM PUBLIC,vrx_identity_runtime,vrx_identity_admin;
RESET ROLE;
COMMIT;
