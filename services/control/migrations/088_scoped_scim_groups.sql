-- Optional scoped human directory Groups. No role grant privileges.
BEGIN;
GRANT REFERENCES ON vrx_identity.organizations TO vrx_control_owner;
GRANT SELECT(tenant_id,organization_id,status) ON vrx_identity.organizations TO vrx_control_owner;
SET LOCAL ROLE vrx_control_owner;
CREATE TABLE vrx_control.scim_groups (
 tenant_id text NOT NULL,
 resource_id text NOT NULL CHECK(resource_id ~ '^scimg_[A-Za-z0-9_-]{43}$'),
 organization_id text NOT NULL,
 issuer text NOT NULL CHECK(issuer ~ '^https://[^[:space:]]+$'),
 external_id text NOT NULL CHECK(length(external_id) BETWEEN 1 AND 512),
 display_name text NOT NULL CHECK(length(display_name) BETWEEN 1 AND 256),
 members jsonb NOT NULL CHECK(jsonb_typeof(members)='array' AND jsonb_array_length(members)<=1000),
 status text NOT NULL CHECK(status IN ('active','revoked')),
 version bigint NOT NULL CHECK(version>0),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 modified_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,resource_id),
 UNIQUE(tenant_id,organization_id,issuer,external_id),
 FOREIGN KEY(tenant_id,organization_id) REFERENCES vrx_identity.organizations(tenant_id,organization_id)
);
ALTER TABLE vrx_control.scim_groups ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.scim_groups FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON vrx_control.scim_groups USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE FUNCTION vrx_control.guard_scim_group() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'SCIM groups are terminally revoked'; END IF;
 IF NEW.status='active' AND NOT EXISTS(SELECT 1 FROM vrx_identity.organizations o JOIN vrx_identity.tenants t USING(tenant_id) WHERE o.tenant_id=NEW.tenant_id AND o.organization_id=NEW.organization_id AND o.status='active' AND t.status='active') THEN RAISE EXCEPTION 'SCIM group organization is inactive' USING ERRCODE='23514'; END IF;
 IF TG_OP='UPDATE' AND (OLD.status='revoked' OR NEW.tenant_id<>OLD.tenant_id OR NEW.resource_id<>OLD.resource_id OR NEW.organization_id<>OLD.organization_id OR NEW.issuer<>OLD.issuer OR NEW.external_id<>OLD.external_id OR NEW.created_at<>OLD.created_at OR NEW.version<>OLD.version+1) THEN RAISE EXCEPTION 'SCIM group identity is immutable or terminal'; END IF;
 IF EXISTS(SELECT 1 FROM jsonb_array_elements(NEW.members) m(value) WHERE jsonb_typeof(m.value)<>'string') OR
   (SELECT count(*) FROM jsonb_array_elements_text(NEW.members))<>(SELECT count(DISTINCT value) FROM jsonb_array_elements_text(NEW.members)) OR
   EXISTS(SELECT 1 FROM jsonb_array_elements_text(NEW.members) m(value) WHERE NOT EXISTS(SELECT 1 FROM vrx_control.scim_users u JOIN vrx_identity.principals p USING(tenant_id,principal_id) WHERE u.tenant_id=NEW.tenant_id AND u.resource_id=m.value AND u.issuer=NEW.issuer AND p.organization_id=NEW.organization_id AND p.principal_type='human' AND u.status<>'revoked' AND p.status<>'revoked')) THEN RAISE EXCEPTION 'SCIM group member is outside the human connector scope' USING ERRCODE='23514'; END IF;
 NEW.modified_at:=clock_timestamp();RETURN NEW;
END $$;
CREATE TRIGGER scoped_group_guard BEFORE INSERT OR UPDATE OR DELETE ON vrx_control.scim_groups FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_scim_group();
CREATE TABLE vrx_control.scim_group_audit (
 event_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 tenant_id text NOT NULL,resource_id text NOT NULL,organization_id text NOT NULL,issuer text NOT NULL,
 connector_id text NOT NULL,request_id text NOT NULL,actor_db_role text NOT NULL,
 operation text NOT NULL CHECK(operation IN ('INSERT','UPDATE')),snapshot jsonb NOT NULL,
 occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE FUNCTION vrx_control.audit_scim_group() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 INSERT INTO vrx_control.scim_group_audit(tenant_id,resource_id,organization_id,issuer,connector_id,request_id,actor_db_role,operation,snapshot)
 VALUES(NEW.tenant_id,NEW.resource_id,NEW.organization_id,NEW.issuer,COALESCE(NULLIF(current_setting('veraxiv.scim_connector_id',true),''),'unknown'),COALESCE(NULLIF(current_setting('veraxiv.scim_request_id',true),''),'unknown'),session_user,TG_OP,to_jsonb(NEW));RETURN NEW;
END $$;
CREATE TRIGGER immutable_group_snapshot AFTER INSERT OR UPDATE ON vrx_control.scim_groups FOR EACH ROW EXECUTE FUNCTION vrx_control.audit_scim_group();
CREATE TRIGGER retain_group_audit BEFORE UPDATE OR DELETE ON vrx_control.scim_group_audit FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_scim_audit_mutation();
REVOKE ALL ON vrx_control.scim_groups,vrx_control.scim_group_audit FROM PUBLIC;
GRANT SELECT,INSERT ON vrx_control.scim_groups TO vrx_control_scim_admin;
GRANT UPDATE(display_name,members,status,version) ON vrx_control.scim_groups TO vrx_control_scim_admin;
REVOKE ALL ON vrx_control.scim_group_audit FROM vrx_control_scim_admin,vrx_control_runtime;
REVOKE ALL ON FUNCTION vrx_control.guard_scim_group(),vrx_control.audit_scim_group() FROM PUBLIC;
COMMIT;
