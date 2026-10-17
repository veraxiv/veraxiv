-- Requires migrations 001_policy_lifecycle.sql and enforcement/identity/001_identity.sql.
-- Apply with the offline migration identity. The identity directory is deliberately
-- global: OIDC subject lookup has to happen before a tenant context exists.
BEGIN;
CREATE ROLE vrx_control_identity_admin NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA vrx_control TO vrx_control_identity_admin;
GRANT SELECT ON vrx_identity.tenants,vrx_identity.principals TO vrx_control_owner;
-- This narrow NOLOGIN definer can see identity rows before tenant selection, but
-- receives no write privileges and is not granted to any runtime login role.
CREATE ROLE vrx_control_auth_owner NOLOGIN NOSUPERUSER BYPASSRLS;
GRANT USAGE,CREATE ON SCHEMA vrx_control TO vrx_control_auth_owner;
GRANT USAGE ON SCHEMA vrx_identity TO vrx_control_auth_owner;
GRANT SELECT ON vrx_identity.tenants,vrx_identity.principals TO vrx_control_auth_owner;
SET ROLE vrx_control_owner;

CREATE TABLE vrx_control.oidc_memberships (
 issuer text NOT NULL CHECK(issuer ~ '^https://[^[:space:]]+$'),
 subject text NOT NULL CHECK(length(subject) BETWEEN 1 AND 512),
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants(tenant_id),
 principal_id text NOT NULL,
 status text NOT NULL DEFAULT 'active' CHECK(status IN ('active','suspended','revoked')),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(issuer,subject,tenant_id),
 UNIQUE(tenant_id,principal_id,issuer,subject),
 FOREIGN KEY(tenant_id,principal_id) REFERENCES vrx_identity.principals(tenant_id,principal_id)
);
CREATE TABLE vrx_control.console_roles (
 tenant_id text NOT NULL,
 principal_id text NOT NULL,
 role text NOT NULL CHECK(role IN ('policy_author','policy_reviewer','policy_publisher','policy_operator','console_reader','incident_responder','operational_ingestor')),
 status text NOT NULL DEFAULT 'active' CHECK(status IN ('active','revoked')),
 granted_by text NOT NULL,
 granted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,principal_id,role),
 FOREIGN KEY(tenant_id,principal_id) REFERENCES vrx_identity.principals(tenant_id,principal_id)
);
CREATE TABLE vrx_control.oidc_directory_audit (
 event_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 object_type text NOT NULL CHECK(object_type IN ('membership','console_role')),
 operation text NOT NULL CHECK(operation IN ('INSERT','UPDATE')),
 issuer text,
 subject text,
 tenant_id text NOT NULL,
 principal_id text NOT NULL,
 role text,
 previous_status text,
 next_status text NOT NULL,
 actor_db_role text NOT NULL,
 occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON vrx_control.oidc_memberships,vrx_control.console_roles FROM PUBLIC;
GRANT SELECT,INSERT,UPDATE ON vrx_control.oidc_memberships,vrx_control.console_roles TO vrx_control_identity_admin;
GRANT SELECT ON vrx_control.oidc_directory_audit TO vrx_control_identity_admin;
GRANT SELECT ON vrx_control.oidc_memberships,vrx_control.console_roles TO vrx_control_auth_owner;

CREATE FUNCTION vrx_control.guard_console_directory_update() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'console identity records are revoked, not deleted' USING ERRCODE='23514'; END IF;
 IF TG_TABLE_NAME='oidc_memberships' THEN
  IF NEW.issuer<>OLD.issuer OR NEW.subject<>OLD.subject OR NEW.tenant_id<>OLD.tenant_id OR NEW.principal_id<>OLD.principal_id OR NEW.created_at<>OLD.created_at
    OR OLD.status='revoked' OR (OLD.status='suspended' AND NEW.status NOT IN ('suspended','revoked')) THEN
   RAISE EXCEPTION 'OIDC membership identity is immutable or terminal' USING ERRCODE='23514';
  END IF;
 ELSE
  IF NEW.tenant_id<>OLD.tenant_id OR NEW.principal_id<>OLD.principal_id OR NEW.role<>OLD.role OR NEW.granted_by<>OLD.granted_by OR NEW.granted_at<>OLD.granted_at OR OLD.status='revoked' THEN
   RAISE EXCEPTION 'console role grant is immutable or terminal' USING ERRCODE='23514';
  END IF;
 END IF;
 RETURN NEW;
END $guard$;
CREATE TRIGGER oidc_membership_guard BEFORE UPDATE OR DELETE ON vrx_control.oidc_memberships FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_console_directory_update();
CREATE TRIGGER console_role_guard BEFORE UPDATE OR DELETE ON vrx_control.console_roles FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_console_directory_update();

CREATE FUNCTION vrx_control.audit_console_directory_change() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $audit$
BEGIN
 IF TG_TABLE_NAME='oidc_memberships' THEN
  INSERT INTO vrx_control.oidc_directory_audit(object_type,operation,issuer,subject,tenant_id,principal_id,previous_status,next_status,actor_db_role)
   VALUES('membership',TG_OP,NEW.issuer,NEW.subject,NEW.tenant_id,NEW.principal_id,CASE WHEN TG_OP='INSERT' THEN NULL ELSE OLD.status END,NEW.status,session_user);
 ELSE
  INSERT INTO vrx_control.oidc_directory_audit(object_type,operation,tenant_id,principal_id,role,previous_status,next_status,actor_db_role)
   VALUES('console_role',TG_OP,NEW.tenant_id,NEW.principal_id,NEW.role,CASE WHEN TG_OP='INSERT' THEN NULL ELSE OLD.status END,NEW.status,session_user);
 END IF;
 RETURN NEW;
END $audit$;
CREATE TRIGGER oidc_membership_audit AFTER INSERT OR UPDATE ON vrx_control.oidc_memberships FOR EACH ROW EXECUTE FUNCTION vrx_control.audit_console_directory_change();
CREATE TRIGGER console_role_audit AFTER INSERT OR UPDATE ON vrx_control.console_roles FOR EACH ROW EXECUTE FUNCTION vrx_control.audit_console_directory_change();
CREATE FUNCTION vrx_control.reject_directory_audit_mutation() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $immutable$
BEGIN RAISE EXCEPTION 'OIDC directory audit is append-only' USING ERRCODE='23514'; END $immutable$;
CREATE TRIGGER oidc_directory_audit_immutable BEFORE UPDATE OR DELETE ON vrx_control.oidc_directory_audit FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_directory_audit_mutation();
REVOKE ALL ON FUNCTION vrx_control.guard_console_directory_update(),vrx_control.audit_console_directory_change(),vrx_control.reject_directory_audit_mutation() FROM PUBLIC,vrx_control_runtime;

RESET ROLE;
SET ROLE vrx_control_auth_owner;
CREATE FUNCTION vrx_control.resolve_console_identity(p_issuer text,p_subject text,p_tenant text DEFAULT NULL)
RETURNS TABLE(tenant_id text,principal_id text,roles text[])
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $resolve$
 SELECT m.tenant_id,m.principal_id,COALESCE(array_agg(r.role ORDER BY r.role) FILTER(WHERE r.role IS NOT NULL),ARRAY[]::text[])
 FROM vrx_control.oidc_memberships m
 JOIN vrx_identity.tenants t ON t.tenant_id=m.tenant_id AND t.status='active'
 JOIN vrx_identity.principals p ON p.tenant_id=m.tenant_id AND p.principal_id=m.principal_id
      AND p.principal_type='human' AND p.status='active'
 LEFT JOIN vrx_control.console_roles r ON r.tenant_id=m.tenant_id AND r.principal_id=m.principal_id AND r.status='active'
 WHERE m.issuer=p_issuer AND m.subject=p_subject AND m.status='active'
   AND (p_tenant IS NULL OR m.tenant_id=p_tenant)
 GROUP BY m.tenant_id,m.principal_id
$resolve$;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_control_auth_owner;
REVOKE ALL ON FUNCTION vrx_control.resolve_console_identity(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.resolve_console_identity(text,text,text) TO vrx_control_runtime;
RESET ROLE;
COMMIT;
