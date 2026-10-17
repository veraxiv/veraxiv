-- Run after enforcement/identity/migrations/001_identity.sql as a migration owner.
BEGIN;
CREATE ROLE vrx_approval_owner NOLOGIN NOSUPERUSER NOBYPASSRLS;
CREATE ROLE vrx_approval_runtime LOGIN NOSUPERUSER NOBYPASSRLS;
CREATE ROLE vrx_approval_admin LOGIN NOSUPERUSER NOBYPASSRLS;
CREATE SCHEMA vrx_approval AUTHORIZATION vrx_approval_owner;
CREATE SCHEMA vrx_approval_private AUTHORIZATION vrx_approval_owner;
REVOKE ALL ON SCHEMA vrx_approval,vrx_approval_private FROM PUBLIC;
GRANT USAGE ON SCHEMA vrx_approval TO vrx_approval_runtime,vrx_approval_admin;
GRANT USAGE ON SCHEMA vrx_approval_private TO vrx_approval_runtime,vrx_approval_admin;
GRANT USAGE ON SCHEMA vrx_identity TO vrx_approval_owner,vrx_approval_runtime;
GRANT REFERENCES ON vrx_identity.principals TO vrx_approval_owner;
GRANT SELECT ON vrx_identity.principals,vrx_identity.tenants TO vrx_approval_owner,vrx_approval_runtime;
-- PostgreSQL requires UPDATE privilege to take FOR SHARE row locks. Grant only the
-- status columns to this NOLOGIN owner; approval code itself never updates identity.
GRANT UPDATE(status) ON vrx_identity.principals,vrx_identity.tenants TO vrx_approval_owner;

SET ROLE vrx_approval_owner;
CREATE TABLE vrx_approval.reviewers (
 tenant_id text NOT NULL, principal_id text NOT NULL,
 status text NOT NULL DEFAULT 'active' CHECK(status IN ('active','suspended','revoked')),
 roles text[] NOT NULL CHECK(cardinality(roles)>0), scope jsonb NOT NULL,
 version bigint NOT NULL DEFAULT 1 CHECK(version>0),
 PRIMARY KEY(tenant_id,principal_id),
 FOREIGN KEY(tenant_id,principal_id) REFERENCES vrx_identity.principals(tenant_id,principal_id)
);
CREATE TABLE vrx_approval.reviewer_events (
 tenant_id text NOT NULL, event_id text NOT NULL, principal_id text NOT NULL,
 database_actor text NOT NULL, operation text NOT NULL CHECK(operation IN ('enroll','revise','suspend','revoke','bind')),
 version bigint NOT NULL CHECK(version>0), occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,event_id),
 FOREIGN KEY(tenant_id,principal_id) REFERENCES vrx_approval.reviewers(tenant_id,principal_id) DEFERRABLE INITIALLY DEFERRED
);
CREATE SEQUENCE vrx_approval.reviewer_event_seq;
REVOKE ALL ON SEQUENCE vrx_approval.reviewer_event_seq FROM PUBLIC;
CREATE TABLE vrx_approval.approvals (
 tenant_id text NOT NULL, approval_id text NOT NULL, action_id text NOT NULL,
 action_digest text NOT NULL CHECK(action_digest ~ '^sha256:[0-9a-f]{64}$'),
 decision_context_digest text NOT NULL CHECK(decision_context_digest ~ '^sha256:[0-9a-f]{64}$'),
 reviewer_principal_id text NOT NULL, disposition text NOT NULL CHECK(disposition IN ('APPROVED','DENIED')),
 idempotency_key text NOT NULL, request_digest text NOT NULL CHECK(request_digest ~ '^sha256:[0-9a-f]{64}$'),
 nonce text NOT NULL, issued_at timestamptz NOT NULL, expires_at timestamptz NOT NULL CHECK(expires_at>issued_at),
 envelope jsonb NOT NULL,
 PRIMARY KEY(tenant_id,approval_id),
 UNIQUE(tenant_id,nonce),
 UNIQUE(tenant_id,reviewer_principal_id,idempotency_key),
 UNIQUE(tenant_id,action_id,decision_context_digest,reviewer_principal_id),
 FOREIGN KEY(tenant_id,reviewer_principal_id) REFERENCES vrx_approval.reviewers(tenant_id,principal_id)
);
CREATE FUNCTION vrx_approval.guard_immutable() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN RAISE EXCEPTION 'approval records are append-only' USING ERRCODE='23514'; END $guard$;
CREATE TRIGGER approvals_immutable BEFORE UPDATE OR DELETE ON vrx_approval.approvals
 FOR EACH ROW EXECUTE FUNCTION vrx_approval.guard_immutable();
CREATE FUNCTION vrx_approval.audit_reviewer_change() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $audit$
DECLARE actor text; op text; ver bigint; principal_kind text; principal_state text; tenant_state text;
BEGIN
 -- Custom GUCs are caller-writable and therefore cannot prove human identity.
 -- Record only PostgreSQL's authenticated login role as the database actor.
 actor := session_user;
 IF actor IS NULL OR actor='' THEN
  RAISE EXCEPTION 'authenticated database actor required' USING ERRCODE='42501';
 END IF;
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'reviewers are not deletable' USING ERRCODE='23514'; END IF;
 SELECT principal_type,status INTO principal_kind,principal_state FROM vrx_identity.principals
  WHERE tenant_id=NEW.tenant_id AND principal_id=NEW.principal_id;
 SELECT status INTO tenant_state FROM vrx_identity.tenants WHERE tenant_id=NEW.tenant_id;
 IF principal_kind<>'human' OR principal_state<>'active' OR tenant_state<>'active' THEN
  RAISE EXCEPTION 'active human principal required for reviewer' USING ERRCODE='23514';
 END IF;
 IF TG_OP='UPDATE' THEN
  IF NEW.tenant_id<>OLD.tenant_id OR NEW.principal_id<>OLD.principal_id OR NEW.version<>OLD.version+1
    OR OLD.status IN ('revoked','suspended') OR NEW.status NOT IN ('active','suspended','revoked') THEN
   RAISE EXCEPTION 'invalid reviewer revision' USING ERRCODE='23514';
  END IF;
  ver := NEW.version;
  op := CASE WHEN NEW.status='revoked' THEN 'revoke' WHEN NEW.status='suspended' THEN 'suspend' ELSE 'revise' END;
 ELSE
  IF NEW.version<>1 THEN RAISE EXCEPTION 'invalid initial reviewer version' USING ERRCODE='23514'; END IF;
  ver := 1; op := 'enroll';
 END IF;
 INSERT INTO vrx_approval.reviewer_events(tenant_id,event_id,principal_id,database_actor,operation,version)
  VALUES(NEW.tenant_id,'rev-'||nextval('vrx_approval.reviewer_event_seq')::text,NEW.principal_id,actor,op,ver);
 RETURN NEW;
END $audit$;
CREATE TRIGGER reviewer_audit BEFORE INSERT OR UPDATE OR DELETE ON vrx_approval.reviewers
 FOR EACH ROW EXECUTE FUNCTION vrx_approval.audit_reviewer_change();
DO $rls$
DECLARE t text;
BEGIN
 FOREACH t IN ARRAY ARRAY['reviewers','reviewer_events','approvals'] LOOP
  EXECUTE format('ALTER TABLE vrx_approval.%I ENABLE ROW LEVEL SECURITY',t);
  EXECUTE format('ALTER TABLE vrx_approval.%I FORCE ROW LEVEL SECURITY',t);
  EXECUTE format('CREATE POLICY tenant_isolation ON vrx_approval.%I USING (tenant_id=current_setting(''veraxiv.tenant_id'',true)) WITH CHECK (tenant_id=current_setting(''veraxiv.tenant_id'',true))',t);
 END LOOP;
 CREATE POLICY owner_event_write ON vrx_approval.reviewer_events TO vrx_approval_owner
  USING (tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK (tenant_id=current_setting('veraxiv.tenant_id',true));
END $rls$;
GRANT SELECT ON vrx_approval.reviewers,vrx_approval.approvals TO vrx_approval_runtime;
GRANT INSERT ON vrx_approval.approvals TO vrx_approval_runtime;
GRANT SELECT,INSERT,UPDATE ON vrx_approval.reviewers TO vrx_approval_admin;
GRANT SELECT ON vrx_approval.approvals,vrx_approval.reviewer_events TO vrx_approval_admin;
GRANT INSERT ON vrx_approval.reviewer_events TO vrx_approval_owner;
REVOKE UPDATE,DELETE ON vrx_approval.approvals FROM vrx_approval_runtime,vrx_approval_admin;
REVOKE DELETE ON vrx_approval.reviewers FROM vrx_approval_admin;
RESET ROLE;

SET ROLE vrx_approval_owner;
CREATE TABLE vrx_approval_private.reviewer_index (
 issuer text NOT NULL, subject text NOT NULL, audience text NOT NULL,
 tenant_id text NOT NULL, principal_id text NOT NULL,
 PRIMARY KEY(issuer,subject,audience), UNIQUE(tenant_id,principal_id,issuer,audience)
);
CREATE FUNCTION vrx_approval_private.resolve_reviewer(i text,s text,a text)
 RETURNS TABLE(tenant_id text,principal_id text) LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $resolve$
 SELECT tenant_id,principal_id FROM vrx_approval_private.reviewer_index WHERE issuer=i AND subject=s AND audience=a
 $resolve$;
CREATE FUNCTION vrx_approval_private.authorize_reviewer(i text,s text,a text)
 RETURNS TABLE(tenant_id text,principal_id text,roles text[],scope jsonb,principal_type text,
  principal_status text,tenant_status text,reviewer_status text)
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $authorize$
DECLARE v_tenant text; v_principal text;
BEGIN
 SELECT ri.tenant_id,ri.principal_id INTO v_tenant,v_principal
  FROM vrx_approval_private.reviewer_index ri WHERE ri.issuer=i AND ri.subject=s AND ri.audience=a;
 IF NOT FOUND THEN RETURN; END IF;
 PERFORM set_config('veraxiv.tenant_id',v_tenant,true);
 RETURN QUERY SELECT r.tenant_id,r.principal_id,r.roles,r.scope,p.principal_type,p.status,t.status,r.status
  FROM vrx_approval.reviewers r
  JOIN vrx_identity.principals p USING(tenant_id,principal_id)
  JOIN vrx_identity.tenants t USING(tenant_id)
  WHERE r.tenant_id=v_tenant AND r.principal_id=v_principal
  FOR SHARE OF r,p,t;
END $authorize$;
CREATE FUNCTION vrx_approval_private.enroll_reviewer(i text,s text,a text,t text,p text)
 RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $enroll$
DECLARE actor text;
BEGIN
 actor := session_user;
 IF actor IS NULL OR actor='' THEN
  RAISE EXCEPTION 'authenticated database actor required' USING ERRCODE='42501';
 END IF;
 INSERT INTO vrx_approval_private.reviewer_index VALUES(i,s,a,t,p);
 INSERT INTO vrx_approval.reviewer_events(tenant_id,event_id,principal_id,database_actor,operation,version)
  VALUES(t,'rev-'||nextval('vrx_approval.reviewer_event_seq')::text,p,actor,'bind',1);
END
 $enroll$;
REVOKE ALL ON ALL TABLES IN SCHEMA vrx_approval_private FROM PUBLIC,vrx_approval_runtime,vrx_approval_admin;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA vrx_approval_private FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_approval_private.resolve_reviewer(text,text,text) TO vrx_approval_runtime;
GRANT EXECUTE ON FUNCTION vrx_approval_private.authorize_reviewer(text,text,text) TO vrx_approval_runtime;
GRANT EXECUTE ON FUNCTION vrx_approval_private.enroll_reviewer(text,text,text,text,text) TO vrx_approval_admin;
RESET ROLE;
COMMIT;
