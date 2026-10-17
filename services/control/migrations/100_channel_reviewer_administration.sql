-- Native signed reviewer administration. No public/control write capability.
BEGIN;
CREATE ROLE vrx_channel_binding_owner NOLOGIN NOSUPERUSER BYPASSRLS;
GRANT USAGE,CREATE ON SCHEMA vrx_control TO vrx_channel_binding_owner;
GRANT USAGE ON SCHEMA vrx_identity,vrx_approval TO vrx_channel_binding_owner;
GRANT SELECT,REFERENCES ON vrx_identity.tenants,vrx_identity.principals TO vrx_channel_binding_owner;
GRANT SELECT ON vrx_approval.reviewers,vrx_control.approval_channel_reviewer_bindings TO vrx_channel_binding_owner;
GRANT UPDATE(status) ON vrx_identity.principals,vrx_approval.reviewers TO vrx_channel_binding_owner;
GRANT UPDATE(status) ON vrx_control.approval_channel_reviewer_bindings TO vrx_channel_binding_owner;
GRANT EXECUTE ON FUNCTION vrx_control.lock_identity_administrator_v2(text,text,text) TO vrx_channel_binding_owner;
SET LOCAL ROLE vrx_channel_binding_owner;
CREATE TABLE vrx_control.channel_reviewer_heads (
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants(tenant_id),
 provider text NOT NULL CHECK(provider IN ('github','slack','teams')),
 installation_id text NOT NULL CHECK(length(installation_id) BETWEEN 1 AND 256 AND installation_id ~ '^[A-Za-z0-9._:@-]+$'),
 revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991),
 origin_witness jsonb NOT NULL CHECK(jsonb_typeof(origin_witness)='object'),
 PRIMARY KEY(tenant_id,provider,installation_id)
);
CREATE TABLE vrx_control.channel_reviewer_mappings (
 tenant_id text NOT NULL,provider text NOT NULL,installation_id text NOT NULL,
 external_user_id text NOT NULL CHECK(length(external_user_id) BETWEEN 1 AND 256 AND external_user_id ~ '^[A-Za-z0-9._:@-]+$'),
 principal_id text NOT NULL,status text NOT NULL CHECK(status IN ('active','revoked')),
 revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991),
 origin_witness jsonb NOT NULL CHECK(jsonb_typeof(origin_witness)='object'),
 PRIMARY KEY(tenant_id,provider,installation_id,external_user_id),
 FOREIGN KEY(tenant_id,provider,installation_id) REFERENCES vrx_control.channel_reviewer_heads,
 FOREIGN KEY(tenant_id,principal_id) REFERENCES vrx_identity.principals
);
CREATE TABLE vrx_control.channel_reviewer_events (
 tenant_id text NOT NULL,provider text NOT NULL,installation_id text NOT NULL,
 revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991),
 event_id uuid NOT NULL UNIQUE,actor_principal_id text NOT NULL,
 idempotency_key text NOT NULL,request_digest text NOT NULL CHECK(request_digest ~ '^sha256:[0-9a-f]{64}$'),
 origin_witness jsonb NOT NULL CHECK(jsonb_typeof(origin_witness)='object'),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,provider,installation_id,revision),
 UNIQUE(tenant_id,actor_principal_id,idempotency_key),
 FOREIGN KEY(tenant_id,actor_principal_id) REFERENCES vrx_identity.principals
);
CREATE TABLE vrx_control.channel_reviewer_token_uses (
 token_tag text PRIMARY KEY CHECK(token_tag ~ '^[0-9a-f]{64}$'),
 tenant_id text NOT NULL,actor_principal_id text NOT NULL,
 request_digest text NOT NULL CHECK(request_digest ~ '^sha256:[0-9a-f]{64}$'),
 event_id uuid NOT NULL UNIQUE REFERENCES vrx_control.channel_reviewer_events(event_id)
);
DO $$ DECLARE t text; BEGIN
 FOREACH t IN ARRAY ARRAY['channel_reviewer_heads','channel_reviewer_mappings','channel_reviewer_events','channel_reviewer_token_uses'] LOOP
  EXECUTE format('ALTER TABLE vrx_control.%I ENABLE ROW LEVEL SECURITY',t);
  EXECUTE format('ALTER TABLE vrx_control.%I FORCE ROW LEVEL SECURITY',t);
  EXECUTE format('CREATE POLICY tenant_isolation ON vrx_control.%I USING(tenant_id=current_setting(''veraxiv.tenant_id'',true)) WITH CHECK(tenant_id=current_setting(''veraxiv.tenant_id'',true))',t);
  EXECUTE format('REVOKE ALL ON vrx_control.%I FROM PUBLIC,vrx_control_runtime,vrx_control_identity_admin,vrx_identity_admin,vrx_approval_delivery_runtime',t);
 END LOOP;
END $$;
CREATE FUNCTION vrx_control.reject_channel_reviewer_event_mutation() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN RAISE EXCEPTION 'channel reviewer history is immutable' USING ERRCODE='23514'; END $$;
CREATE TRIGGER channel_reviewer_events_immutable BEFORE UPDATE OR DELETE ON vrx_control.channel_reviewer_events
 FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_channel_reviewer_event_mutation();
CREATE TRIGGER channel_reviewer_tokens_immutable BEFORE UPDATE OR DELETE ON vrx_control.channel_reviewer_token_uses
 FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_channel_reviewer_event_mutation();

-- Candidate evidence only; native callers independently verify its signatures.
CREATE FUNCTION vrx_control.lock_channel_reviewer_snapshot(t text,p text,i text,u text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER STRICT SET search_path=pg_catalog AS $$
DECLARE h jsonb;m jsonb;
BEGIN
 IF current_setting('veraxiv.tenant_id',true) IS DISTINCT FROM t THEN RAISE EXCEPTION 'tenant context required' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array('channel-reviewer',t,p,i)::text,0));
 SELECT to_jsonb(x) INTO h FROM vrx_control.channel_reviewer_heads x WHERE tenant_id=t AND provider=p AND installation_id=i FOR UPDATE;
 SELECT to_jsonb(x) INTO m FROM vrx_control.channel_reviewer_mappings x WHERE tenant_id=t AND provider=p AND installation_id=i AND external_user_id=u FOR UPDATE;
 RETURN jsonb_build_object('head',h,'mapping',m);
END $$;
CREATE FUNCTION vrx_control.prior_channel_reviewer_change(t text,a text,k text,d text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER STRICT SET search_path=pg_catalog AS $$
DECLARE e record;
BEGIN
 IF current_setting('veraxiv.tenant_id',true) IS DISTINCT FROM t THEN RAISE EXCEPTION 'tenant context required' USING ERRCODE='42501'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array('channel-reviewer-request',t,a,k)::text,0));
 SELECT request_digest,origin_witness INTO e FROM vrx_control.channel_reviewer_events WHERE tenant_id=t AND actor_principal_id=a AND idempotency_key=k;
 IF NOT FOUND THEN RETURN NULL; END IF;
 IF e.request_digest IS DISTINCT FROM d THEN RAISE EXCEPTION 'request conflict' USING ERRCODE='23514'; END IF;
 RETURN e.origin_witness;
END $$;
CREATE FUNCTION vrx_control.lock_channel_reviewer_target(t text,p text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER STRICT SET search_path=pg_catalog AS $$
BEGIN
 IF current_setting('veraxiv.tenant_id',true) IS DISTINCT FROM t THEN RAISE EXCEPTION 'tenant context required' USING ERRCODE='42501'; END IF;
 PERFORM 1 FROM vrx_identity.principals x JOIN vrx_identity.tenants y USING(tenant_id)
  JOIN vrx_approval.reviewers r USING(tenant_id,principal_id)
  WHERE x.tenant_id=t AND x.principal_id=p AND x.principal_type='human'
   AND x.status='active' AND y.status='active' AND r.status='active' FOR SHARE OF x,r;
 RETURN FOUND;
END $$;
CREATE FUNCTION vrx_control.commit_channel_reviewer_change(t text,iss text,sub text,tag text,deadline bigint,w text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER STRICT SET search_path=pg_catalog AS $$
DECLARE e jsonb:=w::jsonb;b jsonb:=e->'payload';c jsonb:=b->'change';a text;s jsonb;h bigint;v bigint;prior jsonb;legacy record;
BEGIN
 IF current_setting('veraxiv.tenant_id',true) IS DISTINCT FROM t OR octet_length(w)>16384
  OR b->>'kind' IS DISTINCT FROM 'approval-channel-reviewer-change' OR b->>'schema_version' IS DISTINCT FROM '1.0'
  OR b->>'tenant_id' IS DISTINCT FROM t OR c->>'tenant_id' IS DISTINCT FROM t
  OR b->>'authentication_issuer' IS DISTINCT FROM iss OR b->>'authentication_tag' IS DISTINCT FROM 'sha256:'||tag
  OR tag !~ '^[0-9a-f]{64}$' OR deadline<=extract(epoch FROM clock_timestamp())
  OR (b->>'authentication_valid_until')::timestamptz IS DISTINCT FROM to_timestamp(deadline)
  OR c->>'provider' NOT IN ('github','slack','teams') OR c->>'operation' NOT IN ('BIND','REVOKE')
 THEN RAISE EXCEPTION 'invalid native change' USING ERRCODE='23514'; END IF;
 SELECT principal_id INTO a FROM vrx_control.lock_identity_administrator_v2(iss,sub,t);
 IF a IS NULL OR b->>'actor_principal_id' IS DISTINCT FROM a THEN RAISE EXCEPTION 'identity administrator required' USING ERRCODE='42501'; END IF;
 prior:=vrx_control.prior_channel_reviewer_change(t,a,c->>'idempotency_key',b->>'request_digest');
 IF prior IS NOT NULL THEN RETURN prior; END IF;
 s:=vrx_control.lock_channel_reviewer_snapshot(t,c->>'provider',c->>'installation_id',c->>'external_user_id');
 h:=coalesce((s->'head'->>'revision')::bigint,0);v:=(b->>'revision')::bigint;
 IF h IS DISTINCT FROM (c->>'expected_revision')::bigint OR h IS DISTINCT FROM (b->>'previous_revision')::bigint
  OR v IS DISTINCT FROM h+1 OR h>=9007199254740991 THEN RAISE EXCEPTION 'stale reviewer generation' USING ERRCODE='23514'; END IF;
 SELECT principal_id,status INTO legacy FROM vrx_control.approval_channel_reviewer_bindings x WHERE x.tenant_id=t AND x.provider=c->>'provider' AND x.installation_id=c->>'installation_id' AND x.external_user_id=c->>'external_user_id' FOR SHARE;
 IF FOUND AND c->>'operation'='BIND' AND (legacy.status<>'active' OR (s->>'mapping' IS NULL AND legacy.principal_id IS DISTINCT FROM c->>'principal_id'))
 THEN RAISE EXCEPTION 'legacy mapping requires explicit migration' USING ERRCODE='23514'; END IF;
 IF c->>'operation'='BIND' THEN
  IF NOT vrx_control.lock_channel_reviewer_target(t,c->>'principal_id') THEN RAISE EXCEPTION 'active human reviewer required' USING ERRCODE='42501'; END IF;
 ELSE
  IF s->'mapping'->>'status' IS DISTINCT FROM 'active' OR s->'mapping'->>'principal_id' IS DISTINCT FROM c->>'principal_id'
   THEN RAISE EXCEPTION 'current reviewer mapping required' USING ERRCODE='23514'; END IF;
 END IF;
 INSERT INTO vrx_control.channel_reviewer_events(tenant_id,provider,installation_id,revision,event_id,actor_principal_id,idempotency_key,request_digest,origin_witness)
  VALUES(t,c->>'provider',c->>'installation_id',v,(b->>'event_id')::uuid,a,c->>'idempotency_key',b->>'request_digest',e);
 INSERT INTO vrx_control.channel_reviewer_token_uses VALUES(tag,t,a,b->>'request_digest',(b->>'event_id')::uuid);
 INSERT INTO vrx_control.channel_reviewer_heads VALUES(t,c->>'provider',c->>'installation_id',v,e)
  ON CONFLICT(tenant_id,provider,installation_id) DO UPDATE SET revision=excluded.revision,origin_witness=excluded.origin_witness;
 INSERT INTO vrx_control.channel_reviewer_mappings VALUES(t,c->>'provider',c->>'installation_id',c->>'external_user_id',c->>'principal_id',CASE WHEN c->>'operation'='BIND' THEN 'active' ELSE 'revoked' END,v,e)
  ON CONFLICT(tenant_id,provider,installation_id,external_user_id) DO UPDATE SET principal_id=excluded.principal_id,status=excluded.status,revision=excluded.revision,origin_witness=excluded.origin_witness;
 RETURN e;
END $$;
CREATE FUNCTION vrx_control.channel_reviewer_inventory(t text,p text,i text) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER STRICT SET search_path=pg_catalog AS $$
DECLARE h jsonb;m jsonb;
BEGIN
 IF current_setting('veraxiv.tenant_id',true) IS DISTINCT FROM t THEN RAISE EXCEPTION 'tenant context required' USING ERRCODE='42501'; END IF;
 SELECT to_jsonb(x) INTO h FROM vrx_control.channel_reviewer_heads x WHERE tenant_id=t AND provider=p AND installation_id=i;
 SELECT coalesce(jsonb_agg(to_jsonb(x) ORDER BY x.external_user_id COLLATE "C"),'[]'::jsonb) INTO m
  FROM (SELECT * FROM vrx_control.channel_reviewer_mappings WHERE tenant_id=t AND provider=p AND installation_id=i ORDER BY external_user_id COLLATE "C" LIMIT 51) x;
 RETURN jsonb_build_object('head',h,'mappings',m,'legacy_present',EXISTS(SELECT 1 FROM vrx_control.approval_channel_reviewer_bindings WHERE tenant_id=t AND provider=p AND installation_id=i));
END $$;
REVOKE ALL ON FUNCTION vrx_control.channel_reviewer_inventory(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.channel_reviewer_inventory(text,text,text) TO vrx_control_runtime;
REVOKE ALL ON FUNCTION vrx_control.reject_channel_reviewer_event_mutation(),
 vrx_control.lock_channel_reviewer_target(text,text),
 vrx_control.lock_channel_reviewer_snapshot(text,text,text,text),vrx_control.prior_channel_reviewer_change(text,text,text,text),
 vrx_control.commit_channel_reviewer_change(text,text,text,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.lock_channel_reviewer_snapshot(text,text,text,text),
 vrx_control.lock_channel_reviewer_target(text,text),
 vrx_control.prior_channel_reviewer_change(text,text,text,text),vrx_control.commit_channel_reviewer_change(text,text,text,text,bigint,text) TO vrx_identity_admin;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_channel_binding_owner;
COMMIT;
