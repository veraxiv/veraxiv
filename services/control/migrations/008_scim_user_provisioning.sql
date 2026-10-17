-- Inbound SCIM user lifecycle uses a separate database login. Apply after 003.
BEGIN;
CREATE ROLE vrx_control_scim_admin LOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA vrx_identity,vrx_control TO vrx_control_scim_admin;
GRANT SELECT ON vrx_identity.principals TO vrx_control_scim_admin;
GRANT INSERT(tenant_id,principal_id,organization_id,principal_type,status,version) ON vrx_identity.principals TO vrx_control_scim_admin;
GRANT UPDATE(status,version) ON vrx_identity.principals TO vrx_control_scim_admin;
GRANT SELECT ON vrx_identity.tenants,vrx_identity.organizations TO vrx_control_scim_admin;

-- SCIM may provision people only. Keep this invariant in PostgreSQL so a
-- compromised connector cannot use its tenant-scoped login to mint agents.
CREATE FUNCTION vrx_control.guard_scim_principal_type() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 IF session_user='vrx_control_scim_admin' AND NEW.principal_type<>'human' THEN
  RAISE EXCEPTION 'SCIM may provision human principals only' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $guard$;
CREATE TRIGGER scim_principal_type_guard BEFORE INSERT OR UPDATE OF principal_type ON vrx_identity.principals FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_scim_principal_type();
REVOKE ALL ON FUNCTION vrx_control.guard_scim_principal_type() FROM PUBLIC,vrx_control_scim_admin,vrx_control_runtime;

GRANT SELECT ON vrx_control.oidc_memberships TO vrx_control_scim_admin;
GRANT INSERT(issuer,subject,tenant_id,principal_id,status) ON vrx_control.oidc_memberships TO vrx_control_scim_admin;
GRANT UPDATE(status) ON vrx_control.oidc_memberships TO vrx_control_scim_admin;
ALTER TABLE vrx_control.oidc_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.oidc_memberships FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_control.oidc_memberships USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));

-- Suspension is reversible on authenticated provisioning; revocation is terminal.
CREATE OR REPLACE FUNCTION vrx_control.guard_console_directory_update() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'console identity records are revoked, not deleted' USING ERRCODE='23514'; END IF;
 IF TG_TABLE_NAME='oidc_memberships' THEN
  IF NEW.issuer<>OLD.issuer OR NEW.subject<>OLD.subject OR NEW.tenant_id<>OLD.tenant_id OR NEW.principal_id<>OLD.principal_id OR NEW.created_at<>OLD.created_at
    OR OLD.status='revoked' THEN
   RAISE EXCEPTION 'OIDC membership identity is immutable or terminal' USING ERRCODE='23514';
  END IF;
 ELSE
  IF NEW.tenant_id<>OLD.tenant_id OR NEW.principal_id<>OLD.principal_id OR NEW.role<>OLD.role OR NEW.granted_by<>OLD.granted_by OR NEW.granted_at<>OLD.granted_at OR OLD.status='revoked' THEN
   RAISE EXCEPTION 'console role grant is immutable or terminal' USING ERRCODE='23514';
  END IF;
 END IF;
 RETURN NEW;
END $guard$;

SET ROLE vrx_control_owner;
CREATE TABLE vrx_control.scim_users(
 tenant_id text NOT NULL,
 resource_id text NOT NULL CHECK(resource_id ~ '^scim_[A-Za-z0-9_-]{43}$'),
 principal_id text NOT NULL,
 issuer text NOT NULL CHECK(issuer ~ '^https://[^[:space:]]+$'),
 external_id text NOT NULL CHECK(length(external_id) BETWEEN 1 AND 512),
 user_name text NOT NULL CHECK(length(user_name) BETWEEN 1 AND 256),
 display_name text CHECK(display_name IS NULL OR length(display_name)<=256),
 status text NOT NULL CHECK(status IN ('active','suspended','revoked')),
 version bigint NOT NULL CHECK(version>0),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 modified_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,resource_id),
 UNIQUE(tenant_id,issuer,external_id),
 FOREIGN KEY(tenant_id,principal_id) REFERENCES vrx_identity.principals(tenant_id,principal_id),
 FOREIGN KEY(issuer,external_id,tenant_id) REFERENCES vrx_control.oidc_memberships(issuer,subject,tenant_id)
);
CREATE UNIQUE INDEX scim_user_name_per_tenant ON vrx_control.scim_users(tenant_id,lower(user_name));
ALTER TABLE vrx_control.scim_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.scim_users FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_control.scim_users USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
GRANT SELECT ON vrx_control.scim_users TO vrx_control_scim_admin;
GRANT INSERT(tenant_id,resource_id,principal_id,issuer,external_id,user_name,display_name,status,version) ON vrx_control.scim_users TO vrx_control_scim_admin;
GRANT UPDATE(status,version) ON vrx_control.scim_users TO vrx_control_scim_admin;

CREATE TABLE vrx_control.scim_directory_audit(
 event_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 tenant_id text NOT NULL,
 resource_id text NOT NULL,
 issuer text NOT NULL,
 subject text NOT NULL,
 operation text NOT NULL CHECK(operation IN ('INSERT','UPDATE')),
 previous_status text,
 next_status text NOT NULL CHECK(next_status IN ('active','suspended','revoked')),
 version bigint NOT NULL,
 connector_id text NOT NULL,
 request_id text NOT NULL,
 actor_db_role text NOT NULL,
 occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON vrx_control.scim_directory_audit FROM PUBLIC,vrx_control_scim_admin,vrx_control_runtime;
CREATE FUNCTION vrx_control.audit_scim_user_change() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $audit$
BEGIN
 INSERT INTO vrx_control.scim_directory_audit(tenant_id,resource_id,issuer,subject,operation,previous_status,next_status,version,connector_id,request_id,actor_db_role)
 VALUES(NEW.tenant_id,NEW.resource_id,NEW.issuer,NEW.external_id,TG_OP,CASE WHEN TG_OP='INSERT' THEN NULL ELSE OLD.status END,NEW.status,NEW.version,
   COALESCE(NULLIF(current_setting('veraxiv.scim_connector_id',true),''),'unknown'),
   COALESCE(NULLIF(current_setting('veraxiv.scim_request_id',true),''),'unknown'),session_user);
 RETURN NEW;
END $audit$;
CREATE TRIGGER scim_user_audit AFTER INSERT OR UPDATE ON vrx_control.scim_users FOR EACH ROW EXECUTE FUNCTION vrx_control.audit_scim_user_change();
CREATE FUNCTION vrx_control.guard_scim_user_update() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'SCIM resources are revoked, not deleted' USING ERRCODE='23514'; END IF;
 IF NEW.tenant_id<>OLD.tenant_id OR NEW.resource_id<>OLD.resource_id OR NEW.principal_id<>OLD.principal_id OR NEW.issuer<>OLD.issuer OR NEW.external_id<>OLD.external_id
    OR NEW.created_at<>OLD.created_at OR OLD.status='revoked' OR NEW.version<>OLD.version+1 THEN
  RAISE EXCEPTION 'SCIM identity fields are immutable or terminal' USING ERRCODE='23514';
 END IF;
 NEW.modified_at:=clock_timestamp();
 RETURN NEW;
END $guard$;
CREATE TRIGGER scim_user_guard BEFORE UPDATE OR DELETE ON vrx_control.scim_users FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_scim_user_update();
CREATE FUNCTION vrx_control.reject_scim_audit_mutation() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $immutable$
BEGIN RAISE EXCEPTION 'SCIM audit is append-only' USING ERRCODE='23514'; END $immutable$;
CREATE TRIGGER scim_audit_immutable BEFORE UPDATE OR DELETE ON vrx_control.scim_directory_audit FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_scim_audit_mutation();
REVOKE ALL ON FUNCTION vrx_control.audit_scim_user_change(),vrx_control.guard_scim_user_update(),vrx_control.reject_scim_audit_mutation() FROM PUBLIC,vrx_control_scim_admin,vrx_control_runtime;
RESET ROLE;
COMMIT;
