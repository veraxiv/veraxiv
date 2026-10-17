-- Native-only invitation state. Membership never inserts a console/workload role.
BEGIN;
SET ROLE vrx_identity_owner;
CREATE TABLE vrx_identity.membership_invitations (
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants(tenant_id),
 invitation_id text NOT NULL CHECK(invitation_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 organization_id text NOT NULL,
 principal_id text NOT NULL CHECK(principal_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 owner_principal_id text NOT NULL,
 owner_root_digest text NOT NULL CHECK(owner_root_digest ~ '^sha256:[0-9a-f]{64}$'),
 recipient_issuer text NOT NULL CHECK(recipient_issuer ~ '^https://[^[:space:]]+$'),
 recipient_subject text NOT NULL CHECK(length(recipient_subject) BETWEEN 1 AND 512),
 expires_at timestamptz NOT NULL,
 status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','accepted','revoked')),
 version bigint NOT NULL DEFAULT 1 CHECK(version IN (1,2)),
 origin_witness jsonb NOT NULL CHECK(jsonb_typeof(origin_witness)='object'),
 transition_witness jsonb,
 PRIMARY KEY(tenant_id,invitation_id),UNIQUE(tenant_id,principal_id),
 FOREIGN KEY(tenant_id,organization_id) REFERENCES vrx_identity.organizations(tenant_id,organization_id),
 FOREIGN KEY(tenant_id,owner_principal_id) REFERENCES vrx_identity.principals(tenant_id,principal_id),
 CHECK((status='pending' AND version=1 AND transition_witness IS NULL) OR (status IN ('accepted','revoked') AND version=2 AND transition_witness IS NOT NULL AND jsonb_typeof(transition_witness)='object'))
);
CREATE TABLE vrx_identity.membership_invitation_token_uses (
 token_tag text PRIMARY KEY CHECK(token_tag ~ '^sha256:[0-9a-f]{64}$'),
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants(tenant_id),
 actor_id text NOT NULL,operation text NOT NULL CHECK(operation IN ('create-membership-invitation','accept-membership-invitation','revoke-membership-invitation')),
 request_digest text NOT NULL CHECK(request_digest ~ '^sha256:[0-9a-f]{64}$'),
 idempotency_key text NOT NULL
);
ALTER TABLE vrx_identity.membership_invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_identity.membership_invitations FORCE ROW LEVEL SECURITY;
CREATE POLICY invitation_tenant ON vrx_identity.membership_invitations USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
ALTER TABLE vrx_identity.membership_invitation_token_uses ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_identity.membership_invitation_token_uses FORCE ROW LEVEL SECURITY;
CREATE POLICY invitation_token_tenant ON vrx_identity.membership_invitation_token_uses USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE FUNCTION vrx_identity.guard_membership_invitation() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'invitation evidence is retained' USING ERRCODE='23514'; END IF;
 IF NEW.tenant_id<>OLD.tenant_id OR NEW.invitation_id<>OLD.invitation_id OR NEW.organization_id<>OLD.organization_id
  OR NEW.principal_id<>OLD.principal_id OR NEW.owner_principal_id<>OLD.owner_principal_id OR NEW.owner_root_digest<>OLD.owner_root_digest
  OR NEW.recipient_issuer<>OLD.recipient_issuer OR NEW.recipient_subject<>OLD.recipient_subject OR NEW.expires_at<>OLD.expires_at
  OR NEW.origin_witness<>OLD.origin_witness OR OLD.status<>'pending' OR NEW.status NOT IN ('accepted','revoked')
  OR OLD.version<>1 OR NEW.version<>2 OR NEW.transition_witness IS NULL THEN
  RAISE EXCEPTION 'invitation identity is immutable and transitions are terminal' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $guard$;
CREATE TRIGGER invitation_guard BEFORE UPDATE OR DELETE ON vrx_identity.membership_invitations FOR EACH ROW EXECUTE FUNCTION vrx_identity.guard_membership_invitation();
CREATE FUNCTION vrx_identity.reject_invitation_token_mutation() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $immutable$
BEGIN RAISE EXCEPTION 'invitation token evidence is immutable' USING ERRCODE='23514'; END $immutable$;
CREATE TRIGGER invitation_token_immutable BEFORE UPDATE OR DELETE ON vrx_identity.membership_invitation_token_uses FOR EACH ROW EXECUTE FUNCTION vrx_identity.reject_invitation_token_mutation();
REVOKE ALL ON vrx_identity.membership_invitations,vrx_identity.membership_invitation_token_uses FROM PUBLIC,vrx_identity_runtime,vrx_control_runtime;
GRANT SELECT,INSERT,UPDATE(status,version,transition_witness) ON vrx_identity.membership_invitations TO vrx_identity_admin;
GRANT SELECT,INSERT ON vrx_identity.membership_invitation_token_uses TO vrx_identity_admin;
REVOKE ALL ON FUNCTION vrx_identity.guard_membership_invitation(),vrx_identity.reject_invitation_token_mutation() FROM PUBLIC;
RESET ROLE;
GRANT SELECT ON vrx_identity.membership_invitations TO vrx_console_root_owner;
GRANT CREATE ON SCHEMA vrx_control TO vrx_console_root_owner;
SET ROLE vrx_console_root_owner;
CREATE FUNCTION vrx_control.invitation_recipient_available(p_tenant text,p_issuer text,p_subject text,p_principal text)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $recipient$
 SELECT p_tenant=current_setting('veraxiv.tenant_id',true)
  AND NOT EXISTS(SELECT 1 FROM vrx_identity.principals WHERE tenant_id=p_tenant AND principal_id=p_principal)
  AND NOT EXISTS(SELECT 1 FROM vrx_control.oidc_memberships WHERE tenant_id=p_tenant AND issuer=p_issuer AND subject=p_subject)
$recipient$;
REVOKE ALL ON FUNCTION vrx_control.invitation_recipient_available(text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.invitation_recipient_available(text,text,text,text) TO vrx_identity_admin;
CREATE FUNCTION vrx_control.commit_invited_membership(p_tenant text,p_invitation text,p_issuer text,p_subject text,p_root text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $accept$
DECLARE invitation record;
BEGIN
 IF current_setting('veraxiv.tenant_id',true) IS DISTINCT FROM p_tenant THEN RAISE EXCEPTION 'invitation tenant mismatch' USING ERRCODE='42501'; END IF;
 SELECT * INTO invitation FROM vrx_identity.membership_invitations WHERE tenant_id=p_tenant AND invitation_id=p_invitation;
 IF NOT FOUND OR invitation.status<>'pending' OR invitation.expires_at<=clock_timestamp()
  OR invitation.recipient_issuer IS DISTINCT FROM p_issuer OR invitation.recipient_subject IS DISTINCT FROM p_subject
  OR NOT EXISTS(SELECT 1 FROM vrx_identity.tenants WHERE tenant_id=p_tenant AND status='active')
  OR NOT EXISTS(SELECT 1 FROM vrx_identity.organizations WHERE tenant_id=p_tenant AND organization_id=invitation.organization_id AND status='active')
  OR NOT EXISTS(SELECT 1 FROM vrx_identity.principals WHERE tenant_id=p_tenant AND organization_id=invitation.organization_id AND principal_id=invitation.principal_id AND status='active' AND principal_type='human')
  OR NOT EXISTS(SELECT 1 FROM vrx_control.console_bootstrap_roots WHERE tenant_id=p_tenant AND principal_id=invitation.owner_principal_id AND witness=p_root::jsonb)
  OR EXISTS(SELECT 1 FROM vrx_control.oidc_memberships WHERE tenant_id=p_tenant AND (principal_id=invitation.principal_id OR (issuer=p_issuer AND subject=p_subject))) THEN
  RAISE EXCEPTION 'invited membership unavailable' USING ERRCODE='42501'; END IF;
 INSERT INTO vrx_control.oidc_memberships(issuer,subject,tenant_id,principal_id) VALUES(p_issuer,p_subject,p_tenant,invitation.principal_id);
END $accept$;
REVOKE ALL ON FUNCTION vrx_control.commit_invited_membership(text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.commit_invited_membership(text,text,text,text,text) TO vrx_identity_admin;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_console_root_owner;
GRANT EXECUTE ON FUNCTION vrx_control.resolve_console_identity_v3(text,text,text) TO vrx_identity_admin;
COMMIT;
