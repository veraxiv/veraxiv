-- Explicit local public-metadata installation; never desired-state activation.
BEGIN;
CREATE ROLE vrx_slack_installation_provisioner LOGIN PASSWORD NULL CONNECTION LIMIT 2
 NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
GRANT USAGE ON SCHEMA vrx_control TO vrx_slack_installation_provisioner;
SET LOCAL ROLE vrx_control_owner;
CREATE TABLE vrx_control.approval_delivery_installation_events (
 tenant_id text NOT NULL,installation_id text NOT NULL,
 installed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 actor_login text NOT NULL CHECK(actor_login='vrx_slack_installation_provisioner'),
 metadata jsonb NOT NULL,profile_digest text NOT NULL,managed_target_reference text NOT NULL,
 PRIMARY KEY(tenant_id,installation_id),
 FOREIGN KEY(tenant_id,installation_id) REFERENCES vrx_control.approval_delivery_installations(tenant_id,installation_id)
);
ALTER TABLE vrx_control.approval_delivery_installation_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.approval_delivery_installation_events FORCE ROW LEVEL SECURITY;
CREATE POLICY installation_event_tenant ON vrx_control.approval_delivery_installation_events
 USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE TRIGGER installation_event_immutable BEFORE UPDATE OR DELETE ON vrx_control.approval_delivery_installation_events
 FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_delivery_event_mutation();
REVOKE ALL ON vrx_control.approval_delivery_installation_events FROM PUBLIC,vrx_slack_installation_provisioner,vrx_approval_delivery_runtime;
CREATE FUNCTION vrx_control.install_local_slack_metadata(m jsonb,d text,target text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER STRICT SET search_path=pg_catalog AS $$
DECLARE i record;l record;keys text[];expected text;
BEGIN
 IF session_user<>'vrx_slack_installation_provisioner' THEN
  RAISE EXCEPTION 'local installation peer required' USING ERRCODE='42501'; END IF;
 IF jsonb_typeof(m)<>'object' OR octet_length(m::text)>8192 THEN
  RAISE EXCEPTION 'invalid local installation metadata' USING ERRCODE='23514'; END IF;
 SELECT array_agg(k ORDER BY k) INTO keys FROM jsonb_object_keys(m) k;
 IF keys IS DISTINCT FROM ARRAY['bot_id','channel_id','console_url','installation_id','schema_version','team_id']::text[]
  OR EXISTS(SELECT 1 FROM jsonb_each(m) x WHERE jsonb_typeof(x.value)<>'string')
  OR m->>'schema_version'<>'1.0'
  OR m->>'installation_id' !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
  OR m->>'team_id' !~ '^T[A-Z0-9]{2,127}$' OR m->>'channel_id' !~ '^C[A-Z0-9]{2,127}$' OR m->>'bot_id' !~ '^B[A-Z0-9]{2,127}$'
  OR length(m->>'console_url')>2048 OR m->>'console_url' !~ '^https://[A-Za-z0-9][A-Za-z0-9.-]*(:[0-9]{1,5})?(/[-A-Za-z0-9._~:@%/]*)?$'
  OR d !~ '^sha256:[0-9a-f]{64}$' OR target !~ '^slack-review-[0-9a-f]{64}$'
 THEN RAISE EXCEPTION 'invalid local installation metadata' USING ERRCODE='23514'; END IF;
 expected:='slack-review-'||encode(sha256(convert_to('{"bot_id":'||to_jsonb(m->>'bot_id')::text||',"channel_id":'||to_jsonb(m->>'channel_id')::text||',"console_url":'||to_jsonb(m->>'console_url')::text||',"provider":"slack","schema_version":"1.0","team_id":'||to_jsonb(m->>'team_id')::text||',"tenant_id":"tenant-local"}','UTF8')),'hex');
 IF target IS DISTINCT FROM expected THEN RAISE EXCEPTION 'local installation destination mismatch' USING ERRCODE='23514'; END IF;
 PERFORM set_config('veraxiv.tenant_id','tenant-local',true);
 PERFORM vrx_control.lock_approval_delivery_profile('tenant-local','local-slack-review');
 SELECT * INTO i FROM vrx_control.approval_delivery_installations
  WHERE tenant_id='tenant-local' AND installation_id=m->>'installation_id' FOR SHARE;
 IF FOUND THEN
  SELECT * INTO l FROM vrx_control.approval_delivery_runtime_links
   WHERE tenant_id='tenant-local' AND installation_id=i.installation_id;
  IF NOT FOUND OR ROW(i.provider,i.team_id,i.channel_id,i.bot_id,l.runtime_profile_id,l.profile_digest,l.managed_target_reference,l.console_url)
   IS DISTINCT FROM ROW('slack',m->>'team_id',m->>'channel_id',m->>'bot_id','local-slack-review',d,target,m->>'console_url')
   OR NOT EXISTS(SELECT 1 FROM vrx_control.approval_delivery_installation_events e
    WHERE e.tenant_id='tenant-local' AND e.installation_id=i.installation_id AND e.metadata=m AND e.profile_digest=d AND e.managed_target_reference=target)
  THEN RAISE EXCEPTION 'local installation conflict' USING ERRCODE='23514'; END IF;
  RETURN i.status||':'||i.generation;
 END IF;
 -- The existing immutable-link trigger refuses any prior desired head. Its
 -- profile uniqueness also rolls back a second installation atomically.
 INSERT INTO vrx_control.approval_delivery_installations VALUES
  ('tenant-local',m->>'installation_id','slack',m->>'team_id',m->>'channel_id',m->>'bot_id',1,'DISCONNECTED');
 INSERT INTO vrx_control.approval_delivery_runtime_links VALUES
  ('tenant-local',m->>'installation_id','local-slack-review',d,target,m->>'console_url');
 INSERT INTO vrx_control.approval_delivery_installation_events(tenant_id,installation_id,actor_login,metadata,profile_digest,managed_target_reference)
  VALUES('tenant-local',m->>'installation_id',session_user,m,d,target);
 RETURN 'DISCONNECTED:1';
END $$;
REVOKE ALL ON FUNCTION vrx_control.install_local_slack_metadata(jsonb,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.install_local_slack_metadata(jsonb,text,text) TO vrx_slack_installation_provisioner;
RESET ROLE;
COMMIT;
