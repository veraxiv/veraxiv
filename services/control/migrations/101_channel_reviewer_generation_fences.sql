-- Signed managed mappings never accept legacy buttons or stale handoffs.
BEGIN;
GRANT CREATE ON SCHEMA vrx_control TO vrx_channel_binding_owner;
GRANT SELECT ON vrx_control.channel_reviewer_heads,vrx_control.channel_reviewer_mappings TO vrx_control_auth_owner;
GRANT SELECT ON vrx_control.approval_channel_reviewer_bindings TO vrx_control_auth_owner;
SET LOCAL ROLE vrx_channel_binding_owner;
CREATE FUNCTION vrx_control.read_channel_reviewer_generation(t text,p text,i text,reviewer text) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER STRICT SET search_path=pg_catalog AS $$
DECLARE h jsonb;available boolean;
BEGIN
 IF current_setting('veraxiv.tenant_id',true) IS DISTINCT FROM t OR (session_user='vrx_slack_delivery' AND t IS DISTINCT FROM 'tenant-local')
 THEN RAISE EXCEPTION 'tenant context required' USING ERRCODE='42501'; END IF;
 SELECT to_jsonb(x) INTO h FROM vrx_control.channel_reviewer_heads x WHERE tenant_id=t AND provider=p AND installation_id=i;
 SELECT EXISTS(SELECT 1 FROM vrx_control.channel_reviewer_mappings m WHERE m.tenant_id=t AND m.provider=p AND m.installation_id=i
  AND m.principal_id=reviewer AND m.status='active'
  AND NOT EXISTS(SELECT 1 FROM vrx_control.approval_channel_reviewer_bindings b WHERE b.tenant_id=t AND b.provider=p AND b.installation_id=i AND b.external_user_id=m.external_user_id AND b.status='revoked')) INTO available;
 RETURN jsonb_build_object('head',h,'mapped',available);
END $$;
CREATE FUNCTION vrx_control.resolve_managed_channel_reviewer(p text,i text,u text,t text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER STRICT SET search_path=pg_catalog AS $$
DECLARE h jsonb;m jsonb;r text[];available boolean;
BEGIN
 PERFORM set_config('veraxiv.tenant_id',t,true);
 SELECT to_jsonb(x) INTO m FROM vrx_control.channel_reviewer_mappings x WHERE tenant_id=t AND provider=p AND installation_id=i AND external_user_id=u;
 IF m IS NULL THEN RETURN NULL; END IF;
 SELECT to_jsonb(x) INTO h FROM vrx_control.channel_reviewer_heads x WHERE tenant_id=t AND provider=p AND installation_id=i;
 SELECT x.roles,(x.status='active' AND y.status='active' AND y.principal_type='human' AND z.status='active' AND m->>'status'='active') INTO r,available
  FROM vrx_approval.reviewers x JOIN vrx_identity.principals y USING(tenant_id,principal_id) JOIN vrx_identity.tenants z USING(tenant_id)
  WHERE x.tenant_id=t AND x.principal_id=m->>'principal_id';
 available:=coalesce(available,false) AND NOT EXISTS(SELECT 1 FROM vrx_control.approval_channel_reviewer_bindings b WHERE b.tenant_id=t AND b.provider=p AND b.installation_id=i AND b.external_user_id=u AND b.status='revoked');
 RETURN jsonb_build_object('head',h,'mapping',m,'roles',coalesce(r,ARRAY[]::text[]),'active',available);
END $$;
CREATE FUNCTION vrx_control.guard_managed_channel_handoff() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE generation bigint;m record;
BEGIN
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array('channel-reviewer',NEW.tenant_id,NEW.provider,NEW.installation_id)::text,0));
 SELECT revision INTO generation FROM vrx_control.channel_reviewer_heads h WHERE h.tenant_id=NEW.tenant_id AND h.provider=NEW.provider AND h.installation_id=NEW.installation_id FOR SHARE;
 IF NEW.binding_generation IS NULL THEN
  IF (NEW.external_user_id IS NULL AND generation IS NOT NULL) OR EXISTS(SELECT 1 FROM vrx_control.channel_reviewer_mappings x WHERE x.tenant_id=NEW.tenant_id AND x.provider=NEW.provider AND x.installation_id=NEW.installation_id AND x.external_user_id=NEW.external_user_id)
  THEN RAISE EXCEPTION 'managed channel generation required' USING ERRCODE='23514'; END IF;
  RETURN NEW;
 END IF;
 IF NEW.binding_generation IS DISTINCT FROM generation OR NEW.external_user_id IS NULL THEN RAISE EXCEPTION 'stale channel generation' USING ERRCODE='23514'; END IF;
 SELECT principal_id,status INTO m FROM vrx_control.channel_reviewer_mappings x WHERE x.tenant_id=NEW.tenant_id AND x.provider=NEW.provider AND x.installation_id=NEW.installation_id AND x.external_user_id=NEW.external_user_id FOR SHARE;
 IF NOT FOUND OR m.principal_id IS DISTINCT FROM NEW.reviewer_principal_id OR m.status<>'active'
  OR NOT vrx_control.lock_channel_reviewer_target(NEW.tenant_id,NEW.reviewer_principal_id)
  OR EXISTS(SELECT 1 FROM vrx_control.approval_channel_reviewer_bindings b WHERE b.tenant_id=NEW.tenant_id AND b.provider=NEW.provider AND b.installation_id=NEW.installation_id AND b.external_user_id=NEW.external_user_id AND b.status='revoked')
 THEN RAISE EXCEPTION 'current channel reviewer required' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE FUNCTION vrx_control.guard_managed_channel_dispatch() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE generation bigint;
BEGIN
 IF NEW.state<>'DISPATCHING' OR OLD.state='DISPATCHING' THEN RETURN NEW; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array('channel-reviewer',NEW.tenant_id,NEW.claims->>'provider',NEW.claims->>'installation_id')::text,0));
 SELECT revision INTO generation FROM vrx_control.channel_reviewer_heads h WHERE h.tenant_id=NEW.tenant_id AND h.provider=NEW.claims->>'provider' AND h.installation_id=NEW.claims->>'installation_id' FOR SHARE;
 IF generation IS NULL THEN
  IF NEW.claims->>'schema_version'='1.2' THEN RAISE EXCEPTION 'managed channel generation unavailable' USING ERRCODE='23514'; END IF;
 ELSE
  IF NEW.claims->>'schema_version' IS DISTINCT FROM '1.2' OR jsonb_typeof(NEW.claims->'binding_generation') IS DISTINCT FROM 'number'
   OR NEW.claims->>'binding_generation' !~ '^[1-9][0-9]{0,15}$' OR (NEW.claims->>'binding_generation')::bigint IS DISTINCT FROM generation
  THEN RAISE EXCEPTION 'stale channel dispatch generation' USING ERRCODE='23514'; END IF;
 END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION vrx_control.read_channel_reviewer_generation(text,text,text,text),vrx_control.resolve_managed_channel_reviewer(text,text,text,text),
 vrx_control.guard_managed_channel_handoff(),vrx_control.guard_managed_channel_dispatch() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.read_channel_reviewer_generation(text,text,text,text) TO vrx_approval_delivery_runtime;
GRANT EXECUTE ON FUNCTION vrx_control.resolve_managed_channel_reviewer(text,text,text,text) TO vrx_control_runtime;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_channel_binding_owner;
ALTER TABLE vrx_control.approval_channel_handoffs ADD COLUMN binding_generation bigint CHECK(binding_generation BETWEEN 1 AND 9007199254740991),
 ADD COLUMN external_user_id text CHECK(length(external_user_id) BETWEEN 1 AND 256);
GRANT INSERT(binding_generation,external_user_id) ON vrx_control.approval_channel_handoffs TO vrx_control_runtime;
CREATE TRIGGER managed_channel_handoff_fence BEFORE INSERT ON vrx_control.approval_channel_handoffs FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_managed_channel_handoff();
CREATE TRIGGER managed_channel_dispatch_fence BEFORE UPDATE ON vrx_control.approval_delivery_jobs FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_managed_channel_dispatch();
GRANT CREATE ON SCHEMA vrx_control TO vrx_control_auth_owner;
SET LOCAL ROLE vrx_control_auth_owner;
CREATE OR REPLACE FUNCTION vrx_control.read_approval_channel_handoff(p_tenant_id text,p_reviewer_principal_id text,p_provider_event_id text)
 RETURNS TABLE(provider text,installation_id text,provider_event_id text,tenant_id text,reviewer_principal_id text,
   action_id text,action_digest text,decision_context_digest text,disposition text,expires_at timestamptz)
 LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT h.provider,h.installation_id,h.provider_event_id,h.tenant_id,h.reviewer_principal_id,h.action_id,h.action_digest,h.decision_context_digest,h.disposition,h.expires_at
 FROM vrx_control.approval_channel_handoffs h JOIN vrx_approval.reviewers r ON r.tenant_id=h.tenant_id AND r.principal_id=h.reviewer_principal_id
 JOIN vrx_identity.principals p ON p.tenant_id=h.tenant_id AND p.principal_id=h.reviewer_principal_id JOIN vrx_identity.tenants t ON t.tenant_id=h.tenant_id
 WHERE h.tenant_id=p_tenant_id AND h.reviewer_principal_id=p_reviewer_principal_id AND h.provider_event_id=p_provider_event_id AND h.expires_at>clock_timestamp()
 AND r.status='active' AND p.status='active' AND p.principal_type='human' AND t.status='active'
 AND ((h.binding_generation IS NULL
   AND NOT EXISTS(SELECT 1 FROM vrx_control.channel_reviewer_mappings m WHERE m.tenant_id=h.tenant_id AND m.provider=h.provider AND m.installation_id=h.installation_id AND m.external_user_id=h.external_user_id)
   AND (h.external_user_id IS NOT NULL OR NOT EXISTS(SELECT 1 FROM vrx_control.channel_reviewer_heads x WHERE x.tenant_id=h.tenant_id AND x.provider=h.provider AND x.installation_id=h.installation_id)))
  OR EXISTS(SELECT 1 FROM vrx_control.channel_reviewer_heads x JOIN vrx_control.channel_reviewer_mappings m USING(tenant_id,provider,installation_id)
   WHERE x.tenant_id=h.tenant_id AND x.provider=h.provider AND x.installation_id=h.installation_id AND x.revision=h.binding_generation
    AND m.external_user_id=h.external_user_id AND m.principal_id=h.reviewer_principal_id AND m.status='active'
    AND NOT EXISTS(SELECT 1 FROM vrx_control.approval_channel_reviewer_bindings b WHERE b.tenant_id=h.tenant_id AND b.provider=h.provider AND b.installation_id=h.installation_id AND b.external_user_id=h.external_user_id AND b.status='revoked')))
 LIMIT 1
$$;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_control_auth_owner;
COMMIT;
