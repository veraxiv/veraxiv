-- Evidence bytes are deleted only after the signed record expires. The caller
-- records the one-way retirement under the authenticated tenant context. The
-- returned flag allows physical deletion only after no other AVAILABLE row
-- references the same tenant-bound content digest.
BEGIN;
SET ROLE vrx_evidence_owner;

CREATE TABLE vrx_evidence.retention_events (
 tenant_id text NOT NULL,
 evidence_id text NOT NULL,
 content_digest text NOT NULL CHECK(content_digest ~ '^sha256:[0-9a-f]{64}$'),
 record_digest text NOT NULL CHECK(record_digest ~ '^sha256:[0-9a-f]{64}$'),
 operation text NOT NULL CHECK(operation='EXPIRED_RECORD_RETIRED'),
 occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,evidence_id),
 FOREIGN KEY(tenant_id,evidence_id,content_digest,record_digest)
   REFERENCES vrx_evidence.records(tenant_id,evidence_id,content_digest,record_digest)
);
ALTER TABLE vrx_evidence.retention_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_evidence.retention_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_evidence.retention_events
 USING(tenant_id=current_setting('veraxiv.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE FUNCTION vrx_evidence.reject_retention_event_mutation() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $immutable$
BEGIN RAISE EXCEPTION 'retention evidence is append-only' USING ERRCODE='23514'; END $immutable$;
CREATE TRIGGER retention_event_immutable BEFORE UPDATE OR DELETE ON vrx_evidence.retention_events
 FOR EACH ROW EXECUTE FUNCTION vrx_evidence.reject_retention_event_mutation();

CREATE FUNCTION vrx_evidence.retire_expired_record(
 p_evidence_id text,p_content_digest text,p_record_digest text
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
 SET search_path=pg_catalog,vrx_evidence AS $retention$
DECLARE v_tenant text; v_content text; v_record text; v_availability text; v_delete_object boolean;
BEGIN
 v_tenant:=current_setting('veraxiv.tenant_id',true);
 IF v_tenant IS NULL OR length(v_tenant)=0 THEN
  RAISE EXCEPTION 'tenant context required' USING ERRCODE='42501';
 END IF;
 SELECT content_digest,record_digest,availability INTO v_content,v_record,v_availability
  FROM vrx_evidence.records WHERE tenant_id=v_tenant AND evidence_id=p_evidence_id FOR UPDATE;
 IF NOT FOUND OR v_content<>p_content_digest OR v_record<>p_record_digest THEN
  RAISE EXCEPTION 'evidence retention binding mismatch' USING ERRCODE='23514';
 END IF;
 IF v_availability='AVAILABLE' THEN
  UPDATE vrx_evidence.records SET availability='UNAVAILABLE'
   WHERE tenant_id=v_tenant AND evidence_id=p_evidence_id;
 END IF;
 INSERT INTO vrx_evidence.retention_events(tenant_id,evidence_id,content_digest,record_digest,operation)
  VALUES(v_tenant,p_evidence_id,p_content_digest,p_record_digest,'EXPIRED_RECORD_RETIRED')
  ON CONFLICT(tenant_id,evidence_id) DO NOTHING;
 IF NOT EXISTS (SELECT 1 FROM vrx_evidence.retention_events
    WHERE tenant_id=v_tenant AND evidence_id=p_evidence_id
      AND content_digest=p_content_digest AND record_digest=p_record_digest) THEN
  RAISE EXCEPTION 'evidence retention audit binding mismatch' USING ERRCODE='23514';
 END IF;
 SELECT NOT EXISTS (
   SELECT 1 FROM vrx_evidence.records
   WHERE tenant_id=v_tenant AND content_digest=p_content_digest
     AND availability='AVAILABLE' AND evidence_id<>p_evidence_id
 ) INTO v_delete_object;
 RETURN v_delete_object;
END $retention$;

GRANT SELECT ON vrx_evidence.retention_events TO vrx_identity_runtime,vrx_identity_admin;
REVOKE ALL ON FUNCTION vrx_evidence.retire_expired_record(text,text,text)
 FROM PUBLIC,vrx_identity_runtime,vrx_identity_admin;
REVOKE ALL ON FUNCTION vrx_evidence.reject_retention_event_mutation()
 FROM PUBLIC,vrx_identity_runtime,vrx_identity_admin;
GRANT EXECUTE ON FUNCTION vrx_evidence.retire_expired_record(text,text,text)
 TO vrx_identity_runtime;
RESET ROLE;
COMMIT;
