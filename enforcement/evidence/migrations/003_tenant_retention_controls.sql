-- Tenant-owned retention floor and append-only legal-hold lifecycle.
-- The identity admin service is the only caller allowed to change controls;
-- it establishes tenant scope only after validating kernel peer credentials.
BEGIN;
SET ROLE vrx_evidence_owner;

CREATE TABLE vrx_evidence.retention_policies (
 tenant_id text PRIMARY KEY REFERENCES vrx_identity.tenants(tenant_id),
 revision bigint NOT NULL CHECK(revision>0),
 minimum_retention_seconds bigint NOT NULL CHECK(minimum_retention_seconds BETWEEN 0 AND 315360000),
 operator_id text NOT NULL,
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE vrx_evidence.retention_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_evidence.retention_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_evidence.retention_policies
 USING(tenant_id=current_setting('veraxiv.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE FUNCTION vrx_evidence.guard_retention_policy() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='DELETE' THEN
  RAISE EXCEPTION 'retention policy cannot be deleted' USING ERRCODE='23514';
 END IF;
 IF NEW.tenant_id<>OLD.tenant_id OR NEW.revision<>OLD.revision+1 THEN
  RAISE EXCEPTION 'retention policy must advance by one revision' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $guard$;
CREATE TRIGGER retention_policy_revision BEFORE UPDATE OR DELETE ON vrx_evidence.retention_policies
 FOR EACH ROW EXECUTE FUNCTION vrx_evidence.guard_retention_policy();

CREATE TABLE vrx_evidence.retention_policy_events (
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants(tenant_id),
 revision bigint NOT NULL CHECK(revision>0),
 minimum_retention_seconds bigint NOT NULL CHECK(minimum_retention_seconds BETWEEN 0 AND 315360000),
 operator_id text NOT NULL,
 occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,revision)
);
ALTER TABLE vrx_evidence.retention_policy_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_evidence.retention_policy_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_evidence.retention_policy_events
 USING(tenant_id=current_setting('veraxiv.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE FUNCTION vrx_evidence.reject_retention_policy_event_mutation() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $immutable$
BEGIN RAISE EXCEPTION 'retention policy history is append-only' USING ERRCODE='23514'; END $immutable$;
CREATE TRIGGER retention_policy_event_immutable BEFORE UPDATE OR DELETE ON vrx_evidence.retention_policy_events
 FOR EACH ROW EXECUTE FUNCTION vrx_evidence.reject_retention_policy_event_mutation();

CREATE TABLE vrx_evidence.legal_hold_events (
 tenant_id text NOT NULL,
 hold_id text NOT NULL CHECK(hold_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 evidence_id text NOT NULL,
 revision bigint NOT NULL CHECK(revision>0),
 operation text NOT NULL CHECK(operation IN ('PLACED','RELEASED')),
 reason_digest text NOT NULL CHECK(reason_digest ~ '^sha256:[0-9a-f]{64}$'),
 operator_id text NOT NULL,
 occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,hold_id,revision),
 FOREIGN KEY(tenant_id,evidence_id) REFERENCES vrx_evidence.records(tenant_id,evidence_id)
);
CREATE INDEX legal_hold_evidence_history ON vrx_evidence.legal_hold_events(tenant_id,evidence_id,hold_id,revision DESC);
ALTER TABLE vrx_evidence.legal_hold_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_evidence.legal_hold_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_evidence.legal_hold_events
 USING(tenant_id=current_setting('veraxiv.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE FUNCTION vrx_evidence.reject_legal_hold_mutation() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $immutable$
BEGIN RAISE EXCEPTION 'legal hold history is append-only' USING ERRCODE='23514'; END $immutable$;
CREATE TRIGGER legal_hold_event_immutable BEFORE UPDATE OR DELETE ON vrx_evidence.legal_hold_events
 FOR EACH ROW EXECUTE FUNCTION vrx_evidence.reject_legal_hold_mutation();

CREATE FUNCTION vrx_evidence.set_retention_policy(
 p_expected_revision bigint,p_minimum_seconds bigint,p_operator_id text
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
 SET search_path=pg_catalog,vrx_evidence AS $policy$
DECLARE v_tenant text; v_revision bigint; v_next bigint;
BEGIN
 v_tenant:=current_setting('veraxiv.tenant_id',true);
 IF v_tenant IS NULL OR length(v_tenant)=0 THEN RAISE EXCEPTION 'tenant context required' USING ERRCODE='42501'; END IF;
 IF p_expected_revision<0 OR p_minimum_seconds<0 OR p_minimum_seconds>315360000
    OR p_operator_id !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' THEN
  RAISE EXCEPTION 'retention policy input invalid' USING ERRCODE='23514';
 END IF;
 SELECT revision INTO v_revision FROM vrx_evidence.retention_policies WHERE tenant_id=v_tenant FOR UPDATE;
 v_revision:=COALESCE(v_revision,0);
 IF v_revision<>p_expected_revision THEN RAISE EXCEPTION 'retention policy revision conflict' USING ERRCODE='23505'; END IF;
 v_next:=v_revision+1;
 INSERT INTO vrx_evidence.retention_policies(tenant_id,revision,minimum_retention_seconds,operator_id)
  VALUES(v_tenant,v_next,p_minimum_seconds,p_operator_id)
  ON CONFLICT(tenant_id) DO UPDATE SET revision=excluded.revision,
   minimum_retention_seconds=excluded.minimum_retention_seconds,operator_id=excluded.operator_id,updated_at=clock_timestamp();
 INSERT INTO vrx_evidence.retention_policy_events(tenant_id,revision,minimum_retention_seconds,operator_id)
  VALUES(v_tenant,v_next,p_minimum_seconds,p_operator_id);
 RETURN v_next;
END $policy$;

CREATE FUNCTION vrx_evidence.place_legal_hold(
 p_hold_id text,p_evidence_id text,p_reason_digest text,p_operator_id text
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
 SET search_path=pg_catalog,vrx_evidence AS $hold$
DECLARE v_tenant text; v_digest text; v_availability text; v_revision bigint; v_operation text;
BEGIN
 v_tenant:=current_setting('veraxiv.tenant_id',true);
 IF v_tenant IS NULL OR length(v_tenant)=0 THEN RAISE EXCEPTION 'tenant context required' USING ERRCODE='42501'; END IF;
 IF p_hold_id !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
    OR p_reason_digest !~ '^sha256:[0-9a-f]{64}$'
    OR p_operator_id !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' THEN
  RAISE EXCEPTION 'legal hold input invalid' USING ERRCODE='23514';
 END IF;
 SELECT content_digest,availability INTO v_digest,v_availability FROM vrx_evidence.records
  WHERE tenant_id=v_tenant AND evidence_id=p_evidence_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'evidence not found' USING ERRCODE='P0002'; END IF;
 IF v_availability<>'AVAILABLE' THEN RAISE EXCEPTION 'unavailable evidence cannot be held' USING ERRCODE='23514'; END IF;
 SELECT revision,operation INTO v_revision,v_operation FROM vrx_evidence.legal_hold_events
  WHERE tenant_id=v_tenant AND hold_id=p_hold_id ORDER BY revision DESC LIMIT 1 FOR UPDATE;
 IF FOUND THEN
  IF v_operation='PLACED' THEN RAISE EXCEPTION 'legal hold already active' USING ERRCODE='23505'; END IF;
  IF NOT EXISTS (SELECT 1 FROM vrx_evidence.legal_hold_events WHERE tenant_id=v_tenant AND hold_id=p_hold_id AND evidence_id=p_evidence_id) THEN
   RAISE EXCEPTION 'legal hold cannot change evidence binding' USING ERRCODE='23514';
  END IF;
  v_revision:=v_revision+1;
 ELSE v_revision:=1;
 END IF;
 INSERT INTO vrx_evidence.legal_hold_events(tenant_id,hold_id,evidence_id,revision,operation,reason_digest,operator_id)
  VALUES(v_tenant,p_hold_id,p_evidence_id,v_revision,'PLACED',p_reason_digest,p_operator_id);
 RETURN v_revision;
END $hold$;

CREATE FUNCTION vrx_evidence.release_legal_hold(
 p_hold_id text,p_evidence_id text,p_reason_digest text,p_operator_id text
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER
 SET search_path=pg_catalog,vrx_evidence AS $release$
DECLARE v_tenant text; v_revision bigint; v_operation text;
BEGIN
 v_tenant:=current_setting('veraxiv.tenant_id',true);
 IF v_tenant IS NULL OR length(v_tenant)=0 THEN RAISE EXCEPTION 'tenant context required' USING ERRCODE='42501'; END IF;
 IF p_hold_id !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
    OR p_reason_digest !~ '^sha256:[0-9a-f]{64}$'
    OR p_operator_id !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' THEN
  RAISE EXCEPTION 'legal hold input invalid' USING ERRCODE='23514';
 END IF;
 SELECT revision,operation INTO v_revision,v_operation FROM vrx_evidence.legal_hold_events
  WHERE tenant_id=v_tenant AND hold_id=p_hold_id AND evidence_id=p_evidence_id ORDER BY revision DESC LIMIT 1 FOR UPDATE;
 IF NOT FOUND OR v_operation<>'PLACED' THEN RAISE EXCEPTION 'active legal hold not found' USING ERRCODE='P0002'; END IF;
 v_revision:=v_revision+1;
 INSERT INTO vrx_evidence.legal_hold_events(tenant_id,hold_id,evidence_id,revision,operation,reason_digest,operator_id)
  VALUES(v_tenant,p_hold_id,p_evidence_id,v_revision,'RELEASED',p_reason_digest,p_operator_id);
 RETURN v_revision;
END $release$;

CREATE OR REPLACE FUNCTION vrx_evidence.retire_expired_record(
 p_evidence_id text,p_content_digest text,p_record_digest text
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
 SET search_path=pg_catalog,vrx_evidence AS $retention$
DECLARE v_tenant text; v_content text; v_record text; v_availability text; v_envelope text;
 v_created bigint; v_delete_object boolean; v_minimum bigint; v_expires timestamptz; v_payload jsonb;
BEGIN
 v_tenant:=current_setting('veraxiv.tenant_id',true);
 IF v_tenant IS NULL OR length(v_tenant)=0 THEN RAISE EXCEPTION 'tenant context required' USING ERRCODE='42501'; END IF;
 SELECT content_digest,record_digest,availability,envelope,created_at
  INTO v_content,v_record,v_availability,v_envelope,v_created
  FROM vrx_evidence.records WHERE tenant_id=v_tenant AND evidence_id=p_evidence_id FOR UPDATE;
 IF NOT FOUND OR v_content<>p_content_digest OR v_record<>p_record_digest THEN
  RAISE EXCEPTION 'evidence retention binding mismatch' USING ERRCODE='23514';
 END IF;
 v_payload:=v_envelope::jsonb->'payload';
 v_expires:=(v_payload->>'expires_at')::timestamptz;
 IF v_expires IS NULL OR (v_payload->>'tenant_id') IS DISTINCT FROM v_tenant
    OR (v_payload->>'evidence_id') IS DISTINCT FROM p_evidence_id
    OR (v_payload->>'content_digest') IS DISTINCT FROM p_content_digest THEN
  RAISE EXCEPTION 'signed evidence retention bindings invalid' USING ERRCODE='23514';
 END IF;
 IF v_expires>clock_timestamp() THEN RAISE EXCEPTION 'signed evidence is not expired' USING ERRCODE='23514'; END IF;
 SELECT minimum_retention_seconds INTO v_minimum FROM vrx_evidence.retention_policies WHERE tenant_id=v_tenant;
 IF to_timestamp(v_created/1000.0)+make_interval(secs=>COALESCE(v_minimum,0))>clock_timestamp() THEN
  RAISE EXCEPTION 'tenant retention period has not elapsed' USING ERRCODE='23514';
 END IF;
 IF EXISTS (
  SELECT 1 FROM vrx_evidence.legal_hold_events h
   WHERE h.tenant_id=v_tenant AND h.evidence_id=p_evidence_id AND h.operation='PLACED'
     AND NOT EXISTS (SELECT 1 FROM vrx_evidence.legal_hold_events r
       WHERE r.tenant_id=h.tenant_id AND r.hold_id=h.hold_id AND r.evidence_id=h.evidence_id
         AND r.operation='RELEASED' AND r.revision>h.revision)
 ) THEN RAISE EXCEPTION 'evidence is under legal hold' USING ERRCODE='23514'; END IF;
 IF v_availability='AVAILABLE' THEN
  UPDATE vrx_evidence.records SET availability='UNAVAILABLE' WHERE tenant_id=v_tenant AND evidence_id=p_evidence_id;
 END IF;
 INSERT INTO vrx_evidence.retention_events(tenant_id,evidence_id,content_digest,record_digest,operation)
  VALUES(v_tenant,p_evidence_id,p_content_digest,p_record_digest,'EXPIRED_RECORD_RETIRED') ON CONFLICT(tenant_id,evidence_id) DO NOTHING;
 IF NOT EXISTS (SELECT 1 FROM vrx_evidence.retention_events WHERE tenant_id=v_tenant AND evidence_id=p_evidence_id
  AND content_digest=p_content_digest AND record_digest=p_record_digest) THEN
  RAISE EXCEPTION 'evidence retention audit binding mismatch' USING ERRCODE='23514';
 END IF;
 SELECT NOT EXISTS (SELECT 1 FROM vrx_evidence.records WHERE tenant_id=v_tenant AND content_digest=p_content_digest
  AND availability='AVAILABLE' AND evidence_id<>p_evidence_id) INTO v_delete_object;
 RETURN v_delete_object;
END $retention$;

GRANT SELECT ON vrx_evidence.retention_policies,vrx_evidence.retention_policy_events,vrx_evidence.legal_hold_events TO vrx_identity_runtime,vrx_identity_admin;
REVOKE ALL ON FUNCTION vrx_evidence.set_retention_policy(bigint,bigint,text),
 vrx_evidence.place_legal_hold(text,text,text,text),vrx_evidence.release_legal_hold(text,text,text,text)
 FROM PUBLIC,vrx_identity_runtime;
GRANT EXECUTE ON FUNCTION vrx_evidence.set_retention_policy(bigint,bigint,text),
 vrx_evidence.place_legal_hold(text,text,text,text),vrx_evidence.release_legal_hold(text,text,text,text)
 TO vrx_identity_admin;
REVOKE ALL ON FUNCTION vrx_evidence.guard_retention_policy(),
 vrx_evidence.reject_retention_policy_event_mutation(),vrx_evidence.reject_legal_hold_mutation()
 FROM PUBLIC,vrx_identity_runtime,vrx_identity_admin;
GRANT EXECUTE ON FUNCTION vrx_evidence.retire_expired_record(text,text,text) TO vrx_identity_runtime;
RESET ROLE;
COMMIT;
