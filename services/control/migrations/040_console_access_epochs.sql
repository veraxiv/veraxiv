-- S25-42 native role epochs and candidate projections. Apply offline with the
-- corresponding native/control/browser source and independently configured
-- administrative roots. This file has not been applied by the implementation session.
BEGIN;
SET ROLE vrx_control_owner;
ALTER TABLE vrx_control.console_roles DROP CONSTRAINT console_roles_role_check;
ALTER TABLE vrx_control.console_roles ADD CONSTRAINT console_roles_role_check CHECK(role IN
 ('policy_author','policy_reviewer','policy_publisher','policy_operator','console_reader',
  'incident_responder','operational_ingestor','privacy_admin','identity_admin','access_admin'));
CREATE TABLE vrx_control.console_role_epochs (
 tenant_id text NOT NULL,
 grant_id uuid NOT NULL,
 principal_id text NOT NULL,
 role text NOT NULL CHECK(role IN ('policy_author','policy_reviewer','policy_publisher','policy_operator',
  'console_reader','incident_responder','operational_ingestor','privacy_admin','identity_admin')),
 ordinal bigint NOT NULL CHECK(ordinal BETWEEN 1 AND 9007199254740991),
 status text NOT NULL CHECK(status IN ('active','revoked','expired')),
 grantor_principal_id text NOT NULL,
 issued_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL,
 request_digest text NOT NULL CHECK(request_digest ~ '^sha256:[0-9a-f]{64}$'),
 origin_witness jsonb NOT NULL CHECK(jsonb_typeof(origin_witness)='object'),
 PRIMARY KEY(tenant_id,grant_id),
 UNIQUE(tenant_id,principal_id,role,ordinal),
 FOREIGN KEY(tenant_id,principal_id) REFERENCES vrx_identity.principals(tenant_id,principal_id),
 FOREIGN KEY(tenant_id,grantor_principal_id) REFERENCES vrx_identity.principals(tenant_id,principal_id),
 CHECK(extract(epoch FROM expires_at)-extract(epoch FROM issued_at) BETWEEN 30 AND 7776000)
);
CREATE UNIQUE INDEX console_role_one_active_epoch ON vrx_control.console_role_epochs(tenant_id,principal_id,role) WHERE status='active';
CREATE TABLE vrx_control.console_access_events (
 tenant_id text NOT NULL,
 event_id uuid NOT NULL,
 actor_principal_id text NOT NULL,
 target_principal_id text NOT NULL,
 role text NOT NULL CHECK(role IN ('policy_author','policy_reviewer','policy_publisher','policy_operator',
  'console_reader','incident_responder','operational_ingestor','privacy_admin','identity_admin')),
 operation text NOT NULL CHECK(operation IN ('GRANT','REVOKE','EXPIRE')),
 previous_grant text NOT NULL CHECK(previous_grant IN ('NONE','LEGACY') OR previous_grant ~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'),
 next_grant text NOT NULL CHECK(next_grant='NONE' OR next_grant ~ '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'),
 occurred_at timestamptz NOT NULL,
 request_digest text NOT NULL CHECK(request_digest ~ '^sha256:[0-9a-f]{64}$'),
 witness jsonb NOT NULL CHECK(jsonb_typeof(witness)='object'),
 PRIMARY KEY(tenant_id,event_id),
 FOREIGN KEY(tenant_id,actor_principal_id) REFERENCES vrx_identity.principals(tenant_id,principal_id),
 FOREIGN KEY(tenant_id,target_principal_id) REFERENCES vrx_identity.principals(tenant_id,principal_id)
);
ALTER TABLE vrx_control.console_role_epochs ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.console_role_epochs FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_control.console_role_epochs
 USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
ALTER TABLE vrx_control.console_access_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.console_access_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_control.console_access_events
 USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE FUNCTION vrx_control.guard_console_role_epoch() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'role epochs are retained, not deleted' USING ERRCODE='23514'; END IF;
 IF NEW.tenant_id<>OLD.tenant_id OR NEW.grant_id<>OLD.grant_id OR NEW.principal_id<>OLD.principal_id
   OR NEW.role<>OLD.role OR NEW.ordinal<>OLD.ordinal OR NEW.grantor_principal_id<>OLD.grantor_principal_id
   OR NEW.issued_at<>OLD.issued_at OR NEW.expires_at<>OLD.expires_at OR NEW.request_digest<>OLD.request_digest
   OR NEW.origin_witness<>OLD.origin_witness OR OLD.status<>'active' OR NEW.status NOT IN ('revoked','expired') THEN
  RAISE EXCEPTION 'role epoch identity/origin is immutable and terminal' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $guard$;
CREATE TRIGGER console_role_epoch_guard BEFORE UPDATE OR DELETE ON vrx_control.console_role_epochs FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_console_role_epoch();
CREATE FUNCTION vrx_control.reject_console_access_event_mutation() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $immutable$
BEGIN RAISE EXCEPTION 'console access events are append-only' USING ERRCODE='23514'; END $immutable$;
CREATE TRIGGER console_access_events_immutable BEFORE UPDATE OR DELETE ON vrx_control.console_access_events FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_console_access_event_mutation();
REVOKE ALL ON vrx_control.console_role_epochs,vrx_control.console_access_events FROM PUBLIC,vrx_control_runtime,vrx_identity_admin;
REVOKE ALL ON FUNCTION vrx_control.guard_console_role_epoch(),vrx_control.reject_console_access_event_mutation() FROM PUBLIC;
-- The control runtime never receives direct epoch/event mutation privileges.
RESET ROLE;
CREATE ROLE vrx_console_access_owner NOLOGIN NOSUPERUSER BYPASSRLS;
GRANT USAGE,CREATE ON SCHEMA vrx_control TO vrx_console_access_owner;
GRANT USAGE ON SCHEMA vrx_identity TO vrx_console_access_owner;
GRANT SELECT ON vrx_identity.tenants,vrx_identity.principals,vrx_control.oidc_memberships,
 vrx_control.console_roles,vrx_control.console_role_epochs,vrx_control.console_access_events TO vrx_console_access_owner;
GRANT UPDATE(status) ON vrx_identity.principals,vrx_control.oidc_memberships,
 vrx_control.console_roles,vrx_control.console_role_epochs TO vrx_console_access_owner;
GRANT INSERT ON vrx_control.console_role_epochs,vrx_control.console_access_events TO vrx_console_access_owner;
SET ROLE vrx_console_access_owner;
CREATE TABLE vrx_control.console_access_request_uses (
 tenant_id text NOT NULL, idempotency_key text NOT NULL, token_tag text NOT NULL UNIQUE CHECK(token_tag ~ '^[0-9a-f]{64}$'),
 actor_principal_id text NOT NULL, request_digest text NOT NULL CHECK(request_digest ~ '^sha256:[0-9a-f]{64}$'),
 event_id uuid NOT NULL, result jsonb NOT NULL, recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(), PRIMARY KEY(tenant_id,idempotency_key)
);
CREATE TABLE vrx_control.console_access_token_uses (
 token_tag text PRIMARY KEY CHECK(token_tag ~ '^[0-9a-f]{64}$'), tenant_id text NOT NULL,
 actor_principal_id text NOT NULL, idempotency_key text NOT NULL, request_digest text NOT NULL,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON vrx_control.console_access_request_uses FROM PUBLIC,vrx_control_runtime,vrx_identity_admin;
REVOKE ALL ON vrx_control.console_access_token_uses FROM PUBLIC,vrx_control_runtime,vrx_identity_admin;
CREATE FUNCTION vrx_control.lock_console_access_context(p_issuer text,p_subject text,p_tenant text,p_target text,p_role text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $context$
DECLARE v_actor text; v_legacy boolean; v_epoch record; v_ordinal bigint;
BEGIN
 IF current_setting('veraxiv.tenant_id',true) IS DISTINCT FROM p_tenant
  OR p_role NOT IN ('policy_author','policy_reviewer','policy_publisher','policy_operator','console_reader',
    'incident_responder','operational_ingestor','privacy_admin','identity_admin')
  OR NOT EXISTS(SELECT 1 FROM vrx_identity.tenants WHERE tenant_id=p_tenant AND status='active') THEN
  RAISE EXCEPTION 'console access unavailable' USING ERRCODE='42501'; END IF;
 SELECT principal_id INTO v_actor FROM vrx_control.oidc_memberships
  WHERE issuer=p_issuer AND subject=p_subject AND tenant_id=p_tenant;
 IF v_actor IS NULL THEN RAISE EXCEPTION 'console access unavailable' USING ERRCODE='42501'; END IF;
 -- Principal -> membership -> roles, matching deprovisioning lock order.
 PERFORM 1 FROM vrx_identity.principals WHERE tenant_id=p_tenant AND principal_id IN(v_actor,p_target)
  ORDER BY principal_id FOR SHARE;
 IF NOT EXISTS(SELECT 1 FROM vrx_identity.principals WHERE tenant_id=p_tenant AND principal_id=v_actor AND principal_type='human' AND status='active')
  OR NOT EXISTS(SELECT 1 FROM vrx_identity.principals WHERE tenant_id=p_tenant AND principal_id=p_target AND principal_type='human' AND status='active') THEN
  RAISE EXCEPTION 'console access unavailable' USING ERRCODE='42501'; END IF;
 PERFORM 1 FROM vrx_control.oidc_memberships WHERE tenant_id=p_tenant AND principal_id IN(v_actor,p_target)
  ORDER BY principal_id,issuer,subject FOR SHARE;
 IF NOT EXISTS(SELECT 1 FROM vrx_control.oidc_memberships WHERE tenant_id=p_tenant AND principal_id=v_actor AND issuer=p_issuer AND subject=p_subject AND status='active')
  OR NOT EXISTS(SELECT 1 FROM vrx_control.oidc_memberships WHERE tenant_id=p_tenant AND principal_id=p_target AND status='active') THEN
  RAISE EXCEPTION 'console access unavailable' USING ERRCODE='42501'; END IF;
 PERFORM 1 FROM vrx_control.console_roles WHERE tenant_id=p_tenant AND principal_id IN(v_actor,p_target)
  ORDER BY principal_id,role FOR SHARE;
 -- access_admin is exclusively an offline/operator bootstrap grant. It is
 -- deliberately excluded from epoch/request roles and cannot self-propagate.
 IF NOT EXISTS(SELECT 1 FROM vrx_control.console_roles WHERE tenant_id=p_tenant AND principal_id=v_actor AND role='access_admin' AND status='active') THEN
  RAISE EXCEPTION 'console access unavailable' USING ERRCODE='42501'; END IF;
 SELECT EXISTS(SELECT 1 FROM vrx_control.console_roles WHERE tenant_id=p_tenant AND principal_id=p_target AND role=p_role AND status='active') INTO v_legacy;
 SELECT * INTO v_epoch FROM vrx_control.console_role_epochs WHERE tenant_id=p_tenant AND principal_id=p_target AND role=p_role AND status='active' FOR UPDATE;
 IF v_legacy AND v_epoch.grant_id IS NOT NULL THEN RAISE EXCEPTION 'ambiguous current grant' USING ERRCODE='23514'; END IF;
 SELECT coalesce(max(ordinal),0) INTO v_ordinal FROM vrx_control.console_role_epochs WHERE tenant_id=p_tenant AND principal_id=p_target AND role=p_role;
 RETURN jsonb_build_object('actor',v_actor,'current_grant',CASE WHEN v_legacy THEN 'LEGACY' ELSE coalesce(v_epoch.grant_id::text,'NONE') END,
  'ordinal',CASE WHEN v_legacy THEN 0 ELSE coalesce(v_epoch.ordinal,v_ordinal) END,
  'expires_at',CASE WHEN v_epoch.grant_id IS NULL THEN NULL ELSE to_char(v_epoch.expires_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') END,
  'issued_at',CASE WHEN v_epoch.grant_id IS NULL THEN NULL ELSE to_char(v_epoch.issued_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') END,
  'grantor',v_epoch.grantor_principal_id,'request_digest',v_epoch.request_digest,'origin_witness',v_epoch.origin_witness);
END $context$;
CREATE FUNCTION vrx_control.console_access_prior_result(p_tenant text,p_actor text,p_key text,p_digest text,p_tag text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $prior$
DECLARE v_prior record;
BEGIN
 IF current_setting('veraxiv.tenant_id',true) IS DISTINCT FROM p_tenant THEN
  RAISE EXCEPTION 'console access unavailable' USING ERRCODE='42501'; END IF;
 SELECT * INTO v_prior FROM vrx_control.console_access_request_uses WHERE tenant_id=p_tenant AND idempotency_key=p_key;
 IF NOT FOUND THEN RETURN NULL; END IF;
 IF v_prior.actor_principal_id IS DISTINCT FROM p_actor OR v_prior.request_digest IS DISTINCT FROM p_digest THEN
  RAISE EXCEPTION 'console access idempotency conflict' USING ERRCODE='23514'; END IF;
 INSERT INTO vrx_control.console_access_token_uses(token_tag,tenant_id,actor_principal_id,idempotency_key,request_digest)
  VALUES(p_tag,p_tenant,p_actor,p_key,p_digest) ON CONFLICT DO NOTHING;
 IF NOT EXISTS(SELECT 1 FROM vrx_control.console_access_token_uses WHERE token_tag=p_tag AND tenant_id=p_tenant
  AND actor_principal_id=p_actor AND idempotency_key=p_key AND request_digest=p_digest) THEN
  RAISE EXCEPTION 'console access token replay' USING ERRCODE='23514'; END IF;
 RETURN v_prior.result;
END $prior$;
CREATE FUNCTION vrx_control.commit_console_access(p_issuer text,p_subject text,p_tenant text,p_target text,p_role text,
 p_expected text,p_key text,p_digest text,p_tag text,p_envelopes text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $commit$
DECLARE v_context jsonb; v_array jsonb; v_envelope jsonb; v_payload jsonb; v_count integer; v_index integer:=0;
 v_actor text; v_grant text; v_ordinal bigint; v_expiry timestamptz; v_last uuid; v_operation text; v_retired boolean:=false; v_result jsonb;
BEGIN
 v_context:=vrx_control.lock_console_access_context(p_issuer,p_subject,p_tenant,p_target,p_role);
 v_actor:=v_context->>'actor'; v_grant:=v_context->>'current_grant'; v_ordinal:=(v_context->>'ordinal')::bigint;
 IF v_grant IS DISTINCT FROM p_expected OR length(p_key) NOT BETWEEN 1 AND 128 OR p_key !~ '^[A-Za-z0-9][A-Za-z0-9._:-]*$'
  OR p_digest !~ '^sha256:[0-9a-f]{64}$' OR p_tag !~ '^[0-9a-f]{64}$' OR octet_length(p_envelopes)>32768 THEN
  RAISE EXCEPTION 'console access conflict' USING ERRCODE='23514'; END IF;
 v_array:=p_envelopes::jsonb;
 IF jsonb_typeof(v_array)<>'array' THEN RAISE EXCEPTION 'invalid witness batch' USING ERRCODE='23514'; END IF;
 v_count:=jsonb_array_length(v_array);
 IF v_count NOT IN(1,2) THEN RAISE EXCEPTION 'invalid witness batch' USING ERRCODE='23514'; END IF;
 FOR v_envelope IN SELECT value FROM jsonb_array_elements(v_array) LOOP
  v_index:=v_index+1; v_payload:=v_envelope->'payload'; v_operation:=v_payload->>'operation';
  IF jsonb_typeof(v_envelope)<>'object' OR (SELECT count(*) FROM jsonb_object_keys(v_envelope))<>2
   OR jsonb_typeof(v_payload)<>'object' OR (SELECT count(*) FROM jsonb_object_keys(v_payload))<>21
   OR v_envelope->>'signature' !~ '^[A-Za-z0-9_-]{86}$' OR v_payload->>'schema_version'<>'1.0'
   OR v_payload->>'kind'<>'console-access-change' OR v_payload->>'tenant_id' IS DISTINCT FROM p_tenant
   OR v_payload->>'actor_principal_id' IS DISTINCT FROM v_actor OR v_payload->>'target_principal_id' IS DISTINCT FROM p_target
   OR v_payload->>'role' IS DISTINCT FROM p_role OR v_payload->>'request_digest' IS DISTINCT FROM p_digest
   OR v_payload->>'authentication_issuer' IS DISTINCT FROM p_issuer
   OR v_payload->>'authentication_tag' IS DISTINCT FROM 'sha256:'||p_tag
   OR (v_payload->>'issued_at')::timestamptz>clock_timestamp()
   OR (v_payload->>'issued_at')::timestamptz<clock_timestamp()-interval '10 seconds'
   OR (v_payload->>'authentication_valid_until')::timestamptz<=clock_timestamp()
   OR v_payload->>'previous_grant' IS DISTINCT FROM p_expected THEN
   RAISE EXCEPTION 'invalid console access witness' USING ERRCODE='23514'; END IF;
  v_last:=(v_payload->>'event_id')::uuid;
  IF v_operation='EXPIRE' THEN
   IF v_count<>2 OR v_index<>1 OR v_grant IN('NONE','LEGACY') OR v_payload->>'next_grant'<>'NONE'
    OR (v_payload->>'grant_ordinal')::bigint<>v_ordinal
    OR (v_context->>'expires_at')::timestamptz>clock_timestamp()
    OR (v_payload->>'grant_expires_at')::timestamptz IS DISTINCT FROM (v_context->>'expires_at')::timestamptz THEN
    RAISE EXCEPTION 'invalid expiry transition' USING ERRCODE='23514'; END IF;
   UPDATE vrx_control.console_role_epochs SET status='expired' WHERE tenant_id=p_tenant AND grant_id=v_grant::uuid AND status='active';
   IF NOT FOUND THEN RAISE EXCEPTION 'stale role epoch' USING ERRCODE='23514'; END IF;
   v_retired:=true;
  ELSIF v_operation='GRANT' THEN
   IF v_index<>v_count OR (v_grant<>'NONE' AND NOT v_retired) OR (v_count=2 AND NOT v_retired)
    OR (v_payload->>'grant_ordinal')::bigint<>v_ordinal+1 THEN
    RAISE EXCEPTION 'invalid grant transition' USING ERRCODE='23514'; END IF;
   v_expiry:=(v_payload->>'grant_expires_at')::timestamptz;
   INSERT INTO vrx_control.console_role_epochs(tenant_id,grant_id,principal_id,role,ordinal,status,grantor_principal_id,issued_at,expires_at,request_digest,origin_witness)
    VALUES(p_tenant,(v_payload->>'next_grant')::uuid,p_target,p_role,v_ordinal+1,'active',v_actor,(v_payload->>'issued_at')::timestamptz,v_expiry,p_digest,v_envelope);
  ELSIF v_operation='REVOKE' THEN
   IF v_count<>1 OR v_grant='NONE' OR v_payload->>'next_grant'<>'NONE' OR (v_payload->>'grant_ordinal')::bigint<>v_ordinal THEN
    RAISE EXCEPTION 'invalid revocation transition' USING ERRCODE='23514'; END IF;
   IF v_grant='LEGACY' THEN
    IF v_payload->'grant_expires_at'<>'null'::jsonb THEN RAISE EXCEPTION 'invalid legacy expiry' USING ERRCODE='23514'; END IF;
    UPDATE vrx_control.console_roles SET status='revoked' WHERE tenant_id=p_tenant AND principal_id=p_target AND role=p_role AND status='active';
   ELSE
    IF (v_payload->>'grant_expires_at')::timestamptz IS DISTINCT FROM (v_context->>'expires_at')::timestamptz THEN
     RAISE EXCEPTION 'invalid epoch expiry' USING ERRCODE='23514'; END IF;
    UPDATE vrx_control.console_role_epochs SET status='revoked' WHERE tenant_id=p_tenant AND grant_id=v_grant::uuid AND status='active';
   END IF;
   IF NOT FOUND THEN RAISE EXCEPTION 'stale role grant' USING ERRCODE='23514'; END IF;
  ELSE RAISE EXCEPTION 'invalid console access operation' USING ERRCODE='23514'; END IF;
  INSERT INTO vrx_control.console_access_events(tenant_id,event_id,actor_principal_id,target_principal_id,role,operation,previous_grant,next_grant,occurred_at,request_digest,witness)
   VALUES(p_tenant,v_last,v_actor,p_target,p_role,v_operation,p_expected,v_payload->>'next_grant',(v_payload->>'issued_at')::timestamptz,p_digest,v_envelope);
 END LOOP;
 v_result:=jsonb_build_object('schema_version','1.0','tenant_id',p_tenant,'event_id',v_last,'principal_id',p_target,
  'role',p_role,'operation',v_operation,'witnesses',v_array);
 INSERT INTO vrx_control.console_access_token_uses(token_tag,tenant_id,actor_principal_id,idempotency_key,request_digest)
  VALUES(p_tag,p_tenant,v_actor,p_key,p_digest);
 INSERT INTO vrx_control.console_access_request_uses(tenant_id,idempotency_key,token_tag,actor_principal_id,request_digest,event_id,result)
  VALUES(p_tenant,p_key,p_tag,v_actor,p_digest,v_last,v_result);
 RETURN v_result;
END $commit$;
REVOKE ALL ON FUNCTION vrx_control.lock_console_access_context(text,text,text,text,text),
 vrx_control.console_access_prior_result(text,text,text,text,text),
 vrx_control.commit_console_access(text,text,text,text,text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.lock_console_access_context(text,text,text,text,text),
 vrx_control.console_access_prior_result(text,text,text,text,text),
 vrx_control.commit_console_access(text,text,text,text,text,text,text,text,text,text) TO vrx_identity_admin;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_console_access_owner;
GRANT CREATE ON SCHEMA vrx_control TO vrx_control_auth_owner;
GRANT SELECT ON vrx_control.console_role_epochs,vrx_control.console_access_events TO vrx_control_auth_owner;
SET ROLE vrx_control_auth_owner;
-- These are candidate rows, never cryptographically established permissions.
-- Native origin verification is required by each consuming application.
CREATE FUNCTION vrx_control.console_role_epoch_candidates(p_tenant text,p_principal text)
RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $epochs$
 SELECT coalesce(jsonb_agg(jsonb_build_object('tenant_id',e.tenant_id,'grant_id',e.grant_id,'principal_id',e.principal_id,
  'role',e.role,'ordinal',e.ordinal,'status',e.status,'grantor_principal_id',e.grantor_principal_id,
  'issued_at',to_char(e.issued_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
  'expires_at',to_char(e.expires_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
  'request_digest',e.request_digest,'origin_witness',e.origin_witness) ORDER BY e.role),'[]'::jsonb)
 FROM vrx_control.console_role_epochs e WHERE e.tenant_id=p_tenant AND e.principal_id=p_principal
  AND e.status='active' AND e.issued_at<=statement_timestamp() AND e.expires_at>statement_timestamp()
$epochs$;
CREATE FUNCTION vrx_control.resolve_console_identity_v2(p_issuer text,p_subject text,p_tenant text DEFAULT NULL)
RETURNS TABLE(tenant_id text,principal_id text,roles text[],epochs jsonb)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $resolve$
 SELECT r.tenant_id,r.principal_id,r.roles,vrx_control.console_role_epoch_candidates(r.tenant_id,r.principal_id)
 FROM vrx_control.resolve_console_identity(p_issuer,p_subject,p_tenant) r
$resolve$;
CREATE FUNCTION vrx_control.workspace_human_directory_v2(p_tenant text,p_after text DEFAULT NULL)
RETURNS TABLE(principal_id text,organization_id text,status text,assigned_roles text[],directory_eligible boolean,epochs jsonb)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $directory$
 SELECT p.principal_id,p.organization_id,p.status,
  ARRAY(SELECT r.role FROM vrx_control.console_roles r WHERE r.tenant_id=p.tenant_id AND r.principal_id=p.principal_id AND r.status='active' ORDER BY r.role),
  p.status='active' AND t.status='active' AND EXISTS(SELECT 1 FROM vrx_control.oidc_memberships m WHERE m.tenant_id=p.tenant_id AND m.principal_id=p.principal_id AND m.status='active'),
  vrx_control.console_role_epoch_candidates(p.tenant_id,p.principal_id)
 FROM vrx_identity.principals p JOIN vrx_identity.tenants t USING(tenant_id)
 WHERE p.tenant_id=p_tenant AND p.principal_type='human' AND p_tenant=current_setting('veraxiv.tenant_id',true)
  AND (p_after IS NULL OR p.principal_id>p_after) ORDER BY p.principal_id LIMIT 101
$directory$;
CREATE FUNCTION vrx_control.console_access_role_inventory(p_tenant text,p_principal text)
RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $inventory$
 SELECT jsonb_build_object('tenant_id',p.tenant_id,'principal_id',p.principal_id,
  'eligible',p.status='active' AND t.status='active' AND EXISTS(SELECT 1 FROM vrx_control.oidc_memberships m WHERE m.tenant_id=p.tenant_id AND m.principal_id=p.principal_id AND m.status='active'),
  'grants',(SELECT jsonb_agg(jsonb_build_object('role',roles.role,
   'expected_ordinal',CASE WHEN r.role IS NOT NULL THEN 0 ELSE coalesce(e.ordinal,
    (SELECT max(prior.ordinal) FROM vrx_control.console_role_epochs prior WHERE prior.tenant_id=p.tenant_id AND prior.principal_id=p.principal_id AND prior.role=roles.role),0) END,
   'expected_grant',CASE WHEN r.role IS NOT NULL THEN 'LEGACY' ELSE coalesce(e.grant_id::text,'NONE') END,
   'epoch',CASE WHEN e.grant_id IS NULL THEN NULL ELSE jsonb_build_object('tenant_id',e.tenant_id,'grant_id',e.grant_id,'principal_id',e.principal_id,
    'role',e.role,'ordinal',e.ordinal,'status',e.status,'grantor_principal_id',e.grantor_principal_id,
    'issued_at',to_char(e.issued_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
    'expires_at',to_char(e.expires_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
    'request_digest',e.request_digest,'origin_witness',e.origin_witness) END) ORDER BY roles.role)
   FROM (VALUES('policy_author'),('policy_reviewer'),('policy_publisher'),('policy_operator'),('console_reader'),
    ('incident_responder'),('operational_ingestor'),('privacy_admin'),('identity_admin')) roles(role)
   LEFT JOIN vrx_control.console_roles r ON r.tenant_id=p.tenant_id AND r.principal_id=p.principal_id AND r.role=roles.role AND r.status='active'
   LEFT JOIN vrx_control.console_role_epochs e ON e.tenant_id=p.tenant_id AND e.principal_id=p.principal_id AND e.role=roles.role AND e.status='active'),
  'history',coalesce((SELECT jsonb_agg(history.witness ORDER BY history.occurred_at DESC,history.event_id DESC)
   FROM (SELECT witness,occurred_at,event_id FROM vrx_control.console_access_events WHERE tenant_id=p_tenant AND target_principal_id=p_principal ORDER BY occurred_at DESC,event_id DESC LIMIT 32) history),'[]'::jsonb))
 FROM vrx_identity.principals p JOIN vrx_identity.tenants t USING(tenant_id)
 WHERE p.tenant_id=p_tenant AND p.principal_id=p_principal AND p.principal_type='human'
  AND p_tenant=current_setting('veraxiv.tenant_id',true)
$inventory$;
REVOKE ALL ON FUNCTION vrx_control.console_role_epoch_candidates(text,text),vrx_control.resolve_console_identity_v2(text,text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION vrx_control.workspace_human_directory_v2(text,text) FROM PUBLIC;
REVOKE ALL ON FUNCTION vrx_control.console_access_role_inventory(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.resolve_console_identity_v2(text,text,text) TO vrx_control_runtime;
GRANT EXECUTE ON FUNCTION vrx_control.workspace_human_directory_v2(text,text) TO vrx_control_runtime;
GRANT EXECUTE ON FUNCTION vrx_control.console_access_role_inventory(text,text) TO vrx_control_runtime;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_control_auth_owner;
GRANT CREATE ON SCHEMA vrx_control TO vrx_identity_human_auth_owner;
GRANT SELECT,UPDATE(status) ON vrx_control.console_role_epochs TO vrx_identity_human_auth_owner;
GRANT EXECUTE ON FUNCTION vrx_control.console_role_epoch_candidates(text,text) TO vrx_identity_human_auth_owner;
SET ROLE vrx_identity_human_auth_owner;
CREATE FUNCTION vrx_control.lock_identity_administrator_v2(p_issuer text,p_subject text,p_tenant text)
RETURNS TABLE(principal_id text,legacy boolean,epoch jsonb)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $identity$
DECLARE v_principal text; v_legacy boolean; v_epoch jsonb;
BEGIN
 SELECT m.principal_id INTO v_principal FROM vrx_control.oidc_memberships m
  WHERE m.issuer=p_issuer AND m.subject=p_subject AND m.tenant_id=p_tenant;
 IF v_principal IS NULL THEN RETURN; END IF;
 PERFORM 1 FROM vrx_identity.principals p JOIN vrx_identity.tenants t USING(tenant_id)
  WHERE p.tenant_id=p_tenant AND p.principal_id=v_principal AND p.principal_type='human'
   AND p.status='active' AND t.status='active' FOR SHARE OF p;
 IF NOT FOUND THEN RETURN; END IF;
 PERFORM 1 FROM vrx_control.oidc_memberships m WHERE m.issuer=p_issuer AND m.subject=p_subject
  AND m.tenant_id=p_tenant AND m.principal_id=v_principal AND m.status='active' FOR SHARE OF m;
 IF NOT FOUND THEN RETURN; END IF;
 PERFORM 1 FROM vrx_control.console_roles r WHERE r.tenant_id=p_tenant AND r.principal_id=v_principal
  AND r.role='identity_admin' AND r.status='active' FOR SHARE OF r;
 v_legacy:=FOUND;
 PERFORM 1 FROM vrx_control.console_role_epochs e WHERE e.tenant_id=p_tenant AND e.principal_id=v_principal
  AND e.role='identity_admin' AND e.status='active' AND e.issued_at<=clock_timestamp() AND e.expires_at>clock_timestamp() FOR SHARE OF e;
 IF FOUND THEN
  SELECT value INTO v_epoch FROM jsonb_array_elements(vrx_control.console_role_epoch_candidates(p_tenant,v_principal)) WHERE value->>'role'='identity_admin';
 END IF;
 IF NOT v_legacy AND v_epoch IS NULL THEN RETURN; END IF;
 -- Epoch remains candidate evidence. The native caller must independently
 -- verify the origin and exact row binding before constructing any Operator.
 RETURN QUERY SELECT v_principal,v_legacy,v_epoch;
END $identity$;
REVOKE ALL ON FUNCTION vrx_control.lock_identity_administrator_v2(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.lock_identity_administrator_v2(text,text,text) TO vrx_identity_admin;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_identity_human_auth_owner;
GRANT CREATE ON SCHEMA vrx_control TO vrx_identity_human_auth_owner;
SET ROLE vrx_identity_human_auth_owner;
CREATE FUNCTION vrx_control.lock_privacy_role_context(p_tenant text,p_principal text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $privacy_context$
DECLARE v_legacy boolean; v_epoch jsonb;
BEGIN
 IF current_setting('veraxiv.tenant_id',true) IS DISTINCT FROM p_tenant THEN
  RAISE EXCEPTION 'privacy tenant context mismatch' USING ERRCODE='42501'; END IF;
 PERFORM 1 FROM vrx_identity.principals p JOIN vrx_identity.tenants t USING(tenant_id)
  WHERE p.tenant_id=p_tenant AND p.principal_id=p_principal AND p.principal_type='human'
   AND p.status='active' AND t.status='active' FOR SHARE OF p;
 IF NOT FOUND THEN RAISE EXCEPTION 'privacy administrator unavailable' USING ERRCODE='42501'; END IF;
 PERFORM 1 FROM vrx_control.oidc_memberships m WHERE m.tenant_id=p_tenant AND m.principal_id=p_principal AND m.status='active'
  ORDER BY m.issuer,m.subject FOR SHARE OF m;
 IF NOT FOUND THEN RAISE EXCEPTION 'privacy administrator unavailable' USING ERRCODE='42501'; END IF;
 PERFORM 1 FROM vrx_control.console_roles r WHERE r.tenant_id=p_tenant AND r.principal_id=p_principal AND r.role='privacy_admin' AND r.status='active' FOR SHARE OF r;
 v_legacy:=FOUND;
 PERFORM 1 FROM vrx_control.console_role_epochs e WHERE e.tenant_id=p_tenant AND e.principal_id=p_principal
  AND e.role='privacy_admin' AND e.status='active' AND e.issued_at<=clock_timestamp() AND e.expires_at>clock_timestamp() FOR SHARE OF e;
 IF FOUND THEN
  SELECT value INTO v_epoch FROM jsonb_array_elements(vrx_control.console_role_epoch_candidates(p_tenant,p_principal)) WHERE value->>'role'='privacy_admin';
 END IF;
 IF (NOT v_legacy AND v_epoch IS NULL) OR (v_legacy AND v_epoch IS NOT NULL) THEN
  RAISE EXCEPTION 'privacy administrator unavailable' USING ERRCODE='42501'; END IF;
 RETURN jsonb_build_object('legacy',v_legacy,'epoch',v_epoch);
END $privacy_context$;
REVOKE ALL ON FUNCTION vrx_control.lock_privacy_role_context(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.lock_privacy_role_context(text,text) TO vrx_control_runtime,vrx_control_owner;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_identity_human_auth_owner;
SET ROLE vrx_control_owner;
CREATE FUNCTION vrx_control.set_tenant_privacy_settings_v2(
 p_tenant_id text,p_actor_principal_id text,p_event_id uuid,p_maximum_mode text,
 p_full_cloud_consent_id text,p_expected_revision bigint,p_verified_epoch text
) RETURNS SETOF vrx_control.tenant_privacy_settings
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $privacy$
DECLARE v_context jsonb; prior vrx_control.tenant_privacy_settings%ROWTYPE; actual_revision bigint;
BEGIN
 v_context:=vrx_control.lock_privacy_role_context(p_tenant_id,p_actor_principal_id);
 IF (v_context->>'legacy')::boolean THEN
  IF p_verified_epoch IS NOT NULL THEN RAISE EXCEPTION 'privacy authority changed' USING ERRCODE='42501'; END IF;
  RETURN QUERY SELECT * FROM vrx_control.set_tenant_privacy_settings(p_tenant_id,p_actor_principal_id,p_event_id,p_maximum_mode,p_full_cloud_consent_id,p_expected_revision);
  RETURN;
 END IF;
 -- The trusted control runtime verifies this exact immutable row's origin via
 -- Rust before invoking this function. DB locks/expiry fence current authority.
 IF p_verified_epoch IS NULL OR v_context->'epoch' IS DISTINCT FROM p_verified_epoch::jsonb
  OR (v_context->'epoch'->>'expires_at')::timestamptz<=clock_timestamp() THEN
  RAISE EXCEPTION 'privacy authority changed' USING ERRCODE='42501'; END IF;
 IF p_maximum_mode IS NULL OR p_maximum_mode NOT IN('LOCAL_ONLY','REDACTED_CLOUD','FULL_CLOUD')
  OR p_expected_revision IS NULL OR p_expected_revision<0 THEN
  RAISE EXCEPTION 'invalid privacy revision or mode' USING ERRCODE='23514'; END IF;
 IF p_maximum_mode='FULL_CLOUD' AND (p_full_cloud_consent_id IS NULL OR p_full_cloud_consent_id !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$')
  OR p_maximum_mode<>'FULL_CLOUD' AND p_full_cloud_consent_id IS NOT NULL THEN
  RAISE EXCEPTION 'invalid privacy consent' USING ERRCODE='23514'; END IF;
 SELECT * INTO prior FROM vrx_control.tenant_privacy_settings s WHERE s.tenant_id=p_tenant_id FOR UPDATE;
 actual_revision:=CASE WHEN FOUND THEN prior.revision ELSE 0 END;
 IF actual_revision<>p_expected_revision THEN RAISE EXCEPTION 'PRIVACY_SETTINGS_REVISION_CONFLICT' USING ERRCODE='40001'; END IF;
 IF prior.tenant_id IS NULL THEN
  INSERT INTO vrx_control.tenant_privacy_settings(tenant_id,maximum_mode,full_cloud_consent_id,revision,updated_at,updated_by)
   VALUES(p_tenant_id,p_maximum_mode,p_full_cloud_consent_id,p_expected_revision+1,clock_timestamp(),p_actor_principal_id);
 ELSE
  UPDATE vrx_control.tenant_privacy_settings SET maximum_mode=p_maximum_mode,full_cloud_consent_id=p_full_cloud_consent_id,
   revision=p_expected_revision+1,updated_at=clock_timestamp(),updated_by=p_actor_principal_id WHERE tenant_id=p_tenant_id;
 END IF;
 INSERT INTO vrx_control.tenant_privacy_setting_events
  (tenant_id,event_id,actor_principal_id,previous_mode,next_mode,previous_consent_id,next_consent_id,previous_revision,next_revision,occurred_at)
  VALUES(p_tenant_id,p_event_id,p_actor_principal_id,prior.maximum_mode,p_maximum_mode,prior.full_cloud_consent_id,p_full_cloud_consent_id,p_expected_revision,p_expected_revision+1,clock_timestamp());
 IF (v_context->'epoch'->>'expires_at')::timestamptz<=clock_timestamp() THEN RAISE EXCEPTION 'privacy authority expired' USING ERRCODE='42501'; END IF;
 RETURN QUERY SELECT * FROM vrx_control.tenant_privacy_settings s WHERE s.tenant_id=p_tenant_id;
END $privacy$;
REVOKE ALL ON FUNCTION vrx_control.set_tenant_privacy_settings_v2(text,text,uuid,text,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.set_tenant_privacy_settings_v2(text,text,uuid,text,text,bigint,text) TO vrx_control_runtime;
RESET ROLE;
COMMIT;
