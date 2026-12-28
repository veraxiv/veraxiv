-- Channel identities can initiate a review handoff, but they never create an approval.
-- Requires the identity, human-approval, and control-plane migrations through 013.
BEGIN;
GRANT USAGE ON SCHEMA vrx_approval TO vrx_control_owner;
GRANT SELECT,REFERENCES ON vrx_approval.reviewers TO vrx_control_owner;
GRANT USAGE ON SCHEMA vrx_approval TO vrx_control_auth_owner;
GRANT SELECT ON vrx_approval.reviewers TO vrx_control_auth_owner;
SET ROLE vrx_control_owner;

CREATE TABLE vrx_control.approval_channel_reviewer_bindings (
 provider text NOT NULL CHECK(provider IN ('github','slack','teams')),
 installation_id text NOT NULL CHECK(length(installation_id) BETWEEN 1 AND 256),
 external_user_id text NOT NULL CHECK(length(external_user_id) BETWEEN 1 AND 256),
 tenant_id text NOT NULL,
 principal_id text NOT NULL,
 status text NOT NULL DEFAULT 'active' CHECK(status IN ('active','revoked')),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(provider,installation_id,external_user_id,tenant_id),
 FOREIGN KEY(tenant_id,principal_id) REFERENCES vrx_identity.principals(tenant_id,principal_id)
);
ALTER TABLE vrx_control.approval_channel_reviewer_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.approval_channel_reviewer_bindings FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_control.approval_channel_reviewer_bindings
 USING(tenant_id=current_setting('veraxiv.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
REVOKE ALL ON vrx_control.approval_channel_reviewer_bindings FROM PUBLIC,vrx_control_runtime;
GRANT SELECT,INSERT,UPDATE ON vrx_control.approval_channel_reviewer_bindings TO vrx_control_identity_admin;

CREATE FUNCTION vrx_control.guard_approval_channel_reviewer_binding() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='DELETE' OR NEW.provider<>OLD.provider OR NEW.installation_id<>OLD.installation_id
    OR NEW.external_user_id<>OLD.external_user_id OR NEW.tenant_id<>OLD.tenant_id
    OR NEW.principal_id<>OLD.principal_id OR NEW.created_at<>OLD.created_at
    OR OLD.status='revoked' OR NEW.status NOT IN ('active','revoked') THEN
  RAISE EXCEPTION 'approval channel identity binding is immutable or revoked' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $guard$;
CREATE TRIGGER approval_channel_reviewer_binding_guard BEFORE UPDATE OR DELETE ON vrx_control.approval_channel_reviewer_bindings
 FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_approval_channel_reviewer_binding();
REVOKE ALL ON FUNCTION vrx_control.guard_approval_channel_reviewer_binding() FROM PUBLIC,vrx_control_runtime;

CREATE FUNCTION vrx_control.resolve_approval_channel_reviewer(
 p_provider text,p_installation_id text,p_external_user_id text,p_tenant_id text
) RETURNS TABLE(tenant_id text,principal_id text,roles text[],active boolean)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,vrx_control,vrx_identity,vrx_approval AS $resolve$
BEGIN
 IF p_provider NOT IN ('github','slack','teams') OR p_tenant_id IS NULL THEN RETURN; END IF;
 PERFORM set_config('veraxiv.tenant_id',p_tenant_id,true);
 RETURN QUERY SELECT b.tenant_id,b.principal_id,r.roles,
   (b.status='active' AND r.status='active' AND p.status='active' AND t.status='active') AS active
 FROM vrx_control.approval_channel_reviewer_bindings b
 JOIN vrx_approval.reviewers r ON r.tenant_id=b.tenant_id AND r.principal_id=b.principal_id
 JOIN vrx_identity.principals p ON p.tenant_id=b.tenant_id AND p.principal_id=b.principal_id
 JOIN vrx_identity.tenants t ON t.tenant_id=b.tenant_id
 WHERE b.provider=p_provider AND b.installation_id=p_installation_id
   AND b.external_user_id=p_external_user_id AND b.tenant_id=p_tenant_id
 LIMIT 1;
END $resolve$;
REVOKE ALL ON FUNCTION vrx_control.resolve_approval_channel_reviewer(text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.resolve_approval_channel_reviewer(text,text,text,text) TO vrx_control_runtime;

-- GitHub review context is operator/adapter provisioned from a persisted action binding.
-- A review event is accepted only for the exact stored PR head and unexpired action digest.
CREATE TABLE vrx_control.github_review_bindings (
 installation_id text NOT NULL CHECK(length(installation_id) BETWEEN 1 AND 256),
 repository text NOT NULL CHECK(repository ~ '^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$'),
 pull_number bigint NOT NULL CHECK(pull_number>0),
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants(tenant_id),
 action_id text NOT NULL CHECK(action_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 action_digest text NOT NULL CHECK(action_digest ~ '^sha256:[0-9a-f]{64}$'),
 decision_context_digest text NOT NULL CHECK(decision_context_digest ~ '^sha256:[0-9a-f]{64}$'),
 expected_head_sha text NOT NULL CHECK(expected_head_sha ~ '^[0-9a-f]{40,64}$'),
 expires_at timestamptz NOT NULL,
 nonce text NOT NULL CHECK(nonce ~ '^[A-Za-z0-9_-]{32,128}$'),
 status text NOT NULL DEFAULT 'active' CHECK(status IN ('active','revoked')),
 PRIMARY KEY(installation_id,repository,pull_number),
 UNIQUE(nonce)
);
ALTER TABLE vrx_control.github_review_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.github_review_bindings FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_control.github_review_bindings
 USING(tenant_id=current_setting('veraxiv.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
REVOKE ALL ON vrx_control.github_review_bindings FROM PUBLIC,vrx_control_runtime;
GRANT SELECT,INSERT,UPDATE ON vrx_control.github_review_bindings TO vrx_control_identity_admin;

CREATE FUNCTION vrx_control.guard_github_review_binding() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='DELETE' OR NEW.installation_id<>OLD.installation_id OR NEW.repository<>OLD.repository
    OR NEW.pull_number<>OLD.pull_number OR NEW.tenant_id<>OLD.tenant_id OR NEW.action_id<>OLD.action_id
    OR NEW.action_digest<>OLD.action_digest OR NEW.decision_context_digest<>OLD.decision_context_digest
    OR NEW.expected_head_sha<>OLD.expected_head_sha OR NEW.expires_at<>OLD.expires_at
    OR NEW.nonce<>OLD.nonce OR OLD.status='revoked' OR NEW.status NOT IN ('active','revoked') THEN
  RAISE EXCEPTION 'GitHub review action binding is immutable or revoked' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $guard$;
CREATE TRIGGER github_review_binding_guard BEFORE UPDATE OR DELETE ON vrx_control.github_review_bindings
 FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_github_review_binding();
REVOKE ALL ON FUNCTION vrx_control.guard_github_review_binding() FROM PUBLIC,vrx_control_runtime;

CREATE TABLE vrx_control.approval_channel_binding_events (
 event_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants(tenant_id),
 binding_type text NOT NULL CHECK(binding_type IN ('reviewer','github_action')),
 provider text NOT NULL CHECK(provider IN ('github','slack','teams')),
 installation_id text NOT NULL,
 subject text NOT NULL,
 operation text NOT NULL CHECK(operation IN ('BIND','REVOKE')),
 actor_db_role text NOT NULL,
 occurred_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE vrx_control.approval_channel_binding_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.approval_channel_binding_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_control.approval_channel_binding_events
 USING(tenant_id=current_setting('veraxiv.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
REVOKE ALL ON vrx_control.approval_channel_binding_events FROM PUBLIC,vrx_control_identity_admin,vrx_control_runtime;
CREATE FUNCTION vrx_control.audit_approval_channel_binding() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,vrx_control AS $audit$
DECLARE
 v_tenant text; v_provider text; v_installation text; v_subject text; v_operation text; v_type text;
BEGIN
 IF TG_TABLE_NAME='github_review_bindings' THEN
  v_type:='github_action'; v_provider:='github'; v_subject:=NEW.repository||'#'||NEW.pull_number::text;
 ELSE
  v_type:='reviewer'; v_provider:=NEW.provider; v_subject:=NEW.external_user_id;
 END IF;
 IF TG_OP='INSERT' THEN
  v_tenant:=NEW.tenant_id; v_installation:=NEW.installation_id;
  v_operation:='BIND';
 ELSE
  v_tenant:=NEW.tenant_id; v_installation:=NEW.installation_id;
  v_operation:='REVOKE';
 END IF;
 INSERT INTO vrx_control.approval_channel_binding_events(tenant_id,binding_type,provider,installation_id,subject,operation,actor_db_role)
 VALUES(v_tenant,v_type,v_provider,v_installation,v_subject,v_operation,session_user);
 RETURN NEW;
END $audit$;
CREATE TRIGGER approval_channel_reviewer_binding_insert_audit AFTER INSERT ON vrx_control.approval_channel_reviewer_bindings
 FOR EACH ROW EXECUTE FUNCTION vrx_control.audit_approval_channel_binding();
CREATE TRIGGER approval_channel_reviewer_binding_update_audit AFTER UPDATE ON vrx_control.approval_channel_reviewer_bindings
 FOR EACH ROW WHEN (OLD.status IS DISTINCT FROM NEW.status) EXECUTE FUNCTION vrx_control.audit_approval_channel_binding();
CREATE TRIGGER github_review_binding_insert_audit AFTER INSERT ON vrx_control.github_review_bindings
 FOR EACH ROW EXECUTE FUNCTION vrx_control.audit_approval_channel_binding();
CREATE TRIGGER github_review_binding_update_audit AFTER UPDATE ON vrx_control.github_review_bindings
 FOR EACH ROW WHEN (OLD.status IS DISTINCT FROM NEW.status) EXECUTE FUNCTION vrx_control.audit_approval_channel_binding();
CREATE FUNCTION vrx_control.reject_approval_channel_audit_mutation() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $immutable$
BEGIN RAISE EXCEPTION 'approval channel binding audit is append-only' USING ERRCODE='23514'; END $immutable$;
CREATE TRIGGER approval_channel_binding_audit_immutable BEFORE UPDATE OR DELETE ON vrx_control.approval_channel_binding_events
 FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_approval_channel_audit_mutation();
REVOKE ALL ON FUNCTION vrx_control.audit_approval_channel_binding(),vrx_control.reject_approval_channel_audit_mutation() FROM PUBLIC,vrx_control_identity_admin,vrx_control_runtime;

CREATE FUNCTION vrx_control.resolve_github_review_binding(p_installation_id text,p_repository text,p_pull_number bigint)
 RETURNS TABLE(tenant_id text,action_id text,action_digest text,decision_context_digest text,expected_head_sha text,expires_at timestamptz,nonce text)
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,vrx_control AS $resolve$
 SELECT b.tenant_id,b.action_id,b.action_digest,b.decision_context_digest,b.expected_head_sha,b.expires_at,b.nonce
 FROM vrx_control.github_review_bindings b
 WHERE b.installation_id=p_installation_id AND b.repository=p_repository AND b.pull_number=p_pull_number
   AND b.status='active' AND b.expires_at>clock_timestamp()
 LIMIT 1
$resolve$;
REVOKE ALL ON FUNCTION vrx_control.resolve_github_review_binding(text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.resolve_github_review_binding(text,text,bigint) TO vrx_control_runtime;
GRANT USAGE ON SCHEMA vrx_control TO vrx_control_auth_owner;
GRANT SELECT ON vrx_control.github_review_bindings TO vrx_control_auth_owner;
RESET ROLE;
ALTER FUNCTION vrx_control.resolve_github_review_binding(text,text,bigint) OWNER TO vrx_control_auth_owner;
SET ROLE vrx_control_owner;

CREATE TABLE vrx_control.approval_channel_handoffs (
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants(tenant_id),
 provider text NOT NULL CHECK(provider IN ('github','slack','teams')),
 installation_id text NOT NULL CHECK(length(installation_id) BETWEEN 1 AND 256),
 provider_event_id text NOT NULL CHECK(length(provider_event_id) BETWEEN 1 AND 256),
 nonce text NOT NULL CHECK(nonce ~ '^[A-Za-z0-9_-]{32,128}$'),
 reviewer_principal_id text NOT NULL,
 action_id text NOT NULL CHECK(action_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 action_digest text NOT NULL CHECK(action_digest ~ '^sha256:[0-9a-f]{64}$'),
 decision_context_digest text NOT NULL CHECK(decision_context_digest ~ '^sha256:[0-9a-f]{64}$'),
 disposition text NOT NULL CHECK(disposition IN ('APPROVED','DENIED')),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 expires_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,provider,installation_id,provider_event_id),
 UNIQUE(nonce),
 FOREIGN KEY(tenant_id,reviewer_principal_id) REFERENCES vrx_approval.reviewers(tenant_id,principal_id),
 CHECK(expires_at>created_at)
);
ALTER TABLE vrx_control.approval_channel_handoffs ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.approval_channel_handoffs FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_control.approval_channel_handoffs
 USING(tenant_id=current_setting('veraxiv.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
GRANT INSERT ON vrx_control.approval_channel_handoffs TO vrx_control_runtime;
REVOKE SELECT,UPDATE,DELETE,TRUNCATE ON vrx_control.approval_channel_handoffs FROM PUBLIC,vrx_control_runtime;

-- A reviewer may retrieve only their own still-current handoff for browser step-up.
-- The row deliberately remains non-authoritative: this function does not write S05 approvals.
CREATE FUNCTION vrx_control.read_approval_channel_handoff(p_tenant_id text,p_reviewer_principal_id text,p_provider_event_id text)
 RETURNS TABLE(provider text,installation_id text,provider_event_id text,tenant_id text,reviewer_principal_id text,
   action_id text,action_digest text,decision_context_digest text,disposition text,expires_at timestamptz)
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,vrx_control,vrx_identity,vrx_approval AS $read$
 SELECT h.provider,h.installation_id,h.provider_event_id,h.tenant_id,h.reviewer_principal_id,
   h.action_id,h.action_digest,h.decision_context_digest,h.disposition,h.expires_at
 FROM vrx_control.approval_channel_handoffs h
 JOIN vrx_approval.reviewers r ON r.tenant_id=h.tenant_id AND r.principal_id=h.reviewer_principal_id
 JOIN vrx_identity.principals p ON p.tenant_id=h.tenant_id AND p.principal_id=h.reviewer_principal_id
 JOIN vrx_identity.tenants t ON t.tenant_id=h.tenant_id
 WHERE h.tenant_id=p_tenant_id AND h.reviewer_principal_id=p_reviewer_principal_id
   AND h.provider_event_id=p_provider_event_id AND h.expires_at>clock_timestamp()
   AND r.status='active' AND p.status='active' AND t.status='active'
 LIMIT 1
$read$;
REVOKE ALL ON FUNCTION vrx_control.read_approval_channel_handoff(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.read_approval_channel_handoff(text,text,text) TO vrx_control_runtime;
GRANT SELECT ON vrx_control.approval_channel_handoffs TO vrx_control_auth_owner;
GRANT SELECT ON vrx_approval.reviewers TO vrx_control_auth_owner;
GRANT USAGE ON SCHEMA vrx_approval TO vrx_control_auth_owner;
RESET ROLE;
ALTER FUNCTION vrx_control.read_approval_channel_handoff(text,text,text) OWNER TO vrx_control_auth_owner;
SET ROLE vrx_control_owner;

CREATE FUNCTION vrx_control.reject_approval_channel_handoff_mutation() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $immutable$
BEGIN RAISE EXCEPTION 'approval channel handoffs are immutable' USING ERRCODE='23514'; END $immutable$;
CREATE TRIGGER approval_channel_handoff_immutable BEFORE UPDATE OR DELETE ON vrx_control.approval_channel_handoffs
 FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_approval_channel_handoff_mutation();
REVOKE ALL ON FUNCTION vrx_control.reject_approval_channel_handoff_mutation() FROM PUBLIC,vrx_control_runtime;
RESET ROLE;
COMMIT;
