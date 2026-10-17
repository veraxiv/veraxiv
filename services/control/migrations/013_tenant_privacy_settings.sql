-- Requires 001_policy_lifecycle.sql, 002_operational_console.sql, and 003_oidc_console_identity.sql.
-- Tenant privacy settings use server-resolved actor/tenant context. FULL_CLOUD
-- always requires an explicit, auditable consent reference.
BEGIN;
SET ROLE vrx_control_owner;

ALTER TABLE vrx_control.console_roles DROP CONSTRAINT console_roles_role_check;
ALTER TABLE vrx_control.console_roles ADD CONSTRAINT console_roles_role_check
 CHECK(role IN ('policy_author','policy_reviewer','policy_publisher','policy_operator','console_reader','incident_responder','operational_ingestor','privacy_admin'));

CREATE TABLE vrx_control.tenant_privacy_settings (
 tenant_id text PRIMARY KEY REFERENCES vrx_identity.tenants(tenant_id),
 maximum_mode text NOT NULL CHECK(maximum_mode IN ('LOCAL_ONLY','REDACTED_CLOUD','FULL_CLOUD')),
 full_cloud_consent_id text,
 revision bigint NOT NULL CHECK(revision>0),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_by text NOT NULL,
 CHECK((maximum_mode='FULL_CLOUD' AND full_cloud_consent_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$')
    OR (maximum_mode<>'FULL_CLOUD' AND full_cloud_consent_id IS NULL)),
 FOREIGN KEY(tenant_id,updated_by) REFERENCES vrx_identity.principals(tenant_id,principal_id)
);
ALTER TABLE vrx_control.tenant_privacy_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.tenant_privacy_settings FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_control.tenant_privacy_settings
 USING(tenant_id=current_setting('veraxiv.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));

CREATE TABLE vrx_control.tenant_privacy_setting_events (
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants(tenant_id),
 event_id uuid NOT NULL,
 actor_principal_id text NOT NULL,
 previous_mode text CHECK(previous_mode IS NULL OR previous_mode IN ('LOCAL_ONLY','REDACTED_CLOUD','FULL_CLOUD')),
 next_mode text NOT NULL CHECK(next_mode IN ('LOCAL_ONLY','REDACTED_CLOUD','FULL_CLOUD')),
 previous_consent_id text,
 next_consent_id text,
 previous_revision bigint NOT NULL CHECK(previous_revision>=0),
 next_revision bigint NOT NULL CHECK(next_revision=previous_revision+1),
 occurred_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,event_id),
 FOREIGN KEY(tenant_id,actor_principal_id) REFERENCES vrx_identity.principals(tenant_id,principal_id),
 CHECK((next_mode='FULL_CLOUD' AND next_consent_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$')
    OR (next_mode<>'FULL_CLOUD' AND next_consent_id IS NULL))
);
ALTER TABLE vrx_control.tenant_privacy_setting_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.tenant_privacy_setting_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_control.tenant_privacy_setting_events
 USING(tenant_id=current_setting('veraxiv.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));

CREATE FUNCTION vrx_control.guard_tenant_privacy_update() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'tenant privacy settings are revisioned, not deleted' USING ERRCODE='23514'; END IF;
 IF NEW.tenant_id<>OLD.tenant_id OR NEW.revision<>OLD.revision+1 THEN
  RAISE EXCEPTION 'tenant privacy revision must advance exactly once' USING ERRCODE='23514';
 END IF;
 IF NEW.updated_at<=OLD.updated_at THEN NEW.updated_at:=GREATEST(clock_timestamp(),OLD.updated_at+interval '1 microsecond'); END IF;
 RETURN NEW;
END $guard$;
CREATE TRIGGER tenant_privacy_update_guard BEFORE UPDATE OR DELETE ON vrx_control.tenant_privacy_settings
 FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_tenant_privacy_update();

CREATE FUNCTION vrx_control.reject_tenant_privacy_event_mutation() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $immutable$
BEGIN RAISE EXCEPTION 'tenant privacy history is append-only' USING ERRCODE='23514'; END $immutable$;
CREATE TRIGGER tenant_privacy_event_immutable BEFORE UPDATE OR DELETE ON vrx_control.tenant_privacy_setting_events
 FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_tenant_privacy_event_mutation();

-- The runtime cannot write either table directly. This narrowly scoped
-- SECURITY DEFINER function validates tenant context, current DB membership,
-- revision CAS, consent, settings update, and audit append in one transaction.
CREATE FUNCTION vrx_control.set_tenant_privacy_settings(
 p_tenant_id text,p_actor_principal_id text,p_event_id uuid,p_maximum_mode text,
 p_full_cloud_consent_id text,p_expected_revision bigint
) RETURNS SETOF vrx_control.tenant_privacy_settings
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,vrx_control AS $set_privacy$
DECLARE
 prior vrx_control.tenant_privacy_settings%ROWTYPE;
 actual_revision bigint;
 next_revision bigint;
BEGIN
 IF p_tenant_id IS DISTINCT FROM current_setting('veraxiv.tenant_id',true) THEN
  RAISE EXCEPTION 'PRIVACY_TENANT_CONTEXT_MISMATCH' USING ERRCODE='42501';
 END IF;
 IF NOT EXISTS(SELECT 1 FROM vrx_control.console_roles r
   WHERE r.tenant_id=p_tenant_id AND r.principal_id=p_actor_principal_id
     AND r.role='privacy_admin' AND r.status='active') THEN
  RAISE EXCEPTION 'PRIVACY_ADMIN_REQUIRED' USING ERRCODE='42501';
 END IF;
 IF p_maximum_mode NOT IN ('LOCAL_ONLY','REDACTED_CLOUD','FULL_CLOUD') THEN
  RAISE EXCEPTION 'INVALID_PRIVACY_MODE' USING ERRCODE='23514';
 END IF;
 IF p_expected_revision IS NULL OR p_expected_revision<0 THEN
  RAISE EXCEPTION 'INVALID_PRIVACY_REVISION' USING ERRCODE='23514';
 END IF;
 IF p_maximum_mode='FULL_CLOUD' AND (p_full_cloud_consent_id IS NULL OR p_full_cloud_consent_id !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$') THEN
  RAISE EXCEPTION 'FULL_CLOUD_CONSENT_REQUIRED' USING ERRCODE='23514';
 ELSIF p_maximum_mode<>'FULL_CLOUD' AND p_full_cloud_consent_id IS NOT NULL THEN
  RAISE EXCEPTION 'CONSENT_ONLY_VALID_FOR_FULL_CLOUD' USING ERRCODE='23514';
 END IF;
 SELECT * INTO prior FROM vrx_control.tenant_privacy_settings s WHERE s.tenant_id=p_tenant_id FOR UPDATE;
 actual_revision:=CASE WHEN FOUND THEN prior.revision ELSE 0 END;
 IF actual_revision<>p_expected_revision THEN
  RAISE EXCEPTION 'PRIVACY_SETTINGS_REVISION_CONFLICT' USING ERRCODE='40001';
 END IF;
 next_revision:=p_expected_revision+1;
 IF prior.tenant_id IS NULL THEN
  INSERT INTO vrx_control.tenant_privacy_settings(tenant_id,maximum_mode,full_cloud_consent_id,revision,updated_at,updated_by)
   VALUES(p_tenant_id,p_maximum_mode,p_full_cloud_consent_id,next_revision,clock_timestamp(),p_actor_principal_id);
 ELSE
  UPDATE vrx_control.tenant_privacy_settings
   SET maximum_mode=p_maximum_mode,full_cloud_consent_id=p_full_cloud_consent_id,
       revision=next_revision,updated_at=clock_timestamp(),updated_by=p_actor_principal_id
   WHERE tenant_id=p_tenant_id;
 END IF;
 INSERT INTO vrx_control.tenant_privacy_setting_events
  (tenant_id,event_id,actor_principal_id,previous_mode,next_mode,previous_consent_id,next_consent_id,previous_revision,next_revision,occurred_at)
 VALUES(p_tenant_id,p_event_id,p_actor_principal_id,prior.maximum_mode,p_maximum_mode,
        prior.full_cloud_consent_id,p_full_cloud_consent_id,p_expected_revision,next_revision,clock_timestamp());
 RETURN QUERY SELECT * FROM vrx_control.tenant_privacy_settings s WHERE s.tenant_id=p_tenant_id;
END $set_privacy$;

REVOKE ALL ON vrx_control.tenant_privacy_settings,vrx_control.tenant_privacy_setting_events FROM PUBLIC;
GRANT SELECT ON vrx_control.tenant_privacy_settings,vrx_control.tenant_privacy_setting_events TO vrx_control_runtime;
REVOKE ALL ON FUNCTION vrx_control.guard_tenant_privacy_update(),vrx_control.reject_tenant_privacy_event_mutation(),
 vrx_control.set_tenant_privacy_settings(text,text,uuid,text,text,bigint)
 FROM PUBLIC,vrx_control_runtime;
GRANT EXECUTE ON FUNCTION vrx_control.set_tenant_privacy_settings(text,text,uuid,text,text,bigint) TO vrx_control_runtime;

RESET ROLE;
COMMIT;
