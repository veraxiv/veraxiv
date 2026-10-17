-- Recheck the current policy and immutable decision at final consumption.
-- Earlier issuance checks cannot fence a later policy activation by themselves.
BEGIN;
SET LOCAL ROLE vrx_execution_owner;
CREATE FUNCTION vrx_execution_private.lock_current_action_policy(t text, aid text)
 RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 IF t IS DISTINCT FROM current_setting('veraxiv.tenant_id',true) THEN
   RAISE EXCEPTION 'tenant scope mismatch' USING ERRCODE='42501';
 END IF;
 PERFORM 1 FROM vrx_execution.actions a
 JOIN vrx_execution.policy_activation p ON p.tenant_id=a.tenant_id
 WHERE a.tenant_id=t AND a.action_id=aid AND p.status='active'
   AND p.bundle_digest=a.policy_bundle_digest AND p.generation=a.activation_generation
   AND a.expires_at>clock_timestamp()
   AND a.decision_envelope #>> '{payload,outcome}'='ALLOW'
   AND (a.decision_envelope #>> '{payload,expires_at}')::timestamptz>clock_timestamp()
 FOR SHARE OF a,p;
 RETURN FOUND;
END $$;
CREATE FUNCTION vrx_execution_private.guard_dispatch_policy() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 IF NOT vrx_execution_private.lock_current_action_policy(NEW.tenant_id,NEW.action_id) THEN
   RAISE EXCEPTION 'current policy or decision no longer permits dispatch' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER dispatch_current_policy BEFORE UPDATE OF status ON vrx_execution.dispatch_admissions
 FOR EACH ROW WHEN(OLD.status='READY' AND NEW.status='CONSUMED')
 EXECUTE FUNCTION vrx_execution_private.guard_dispatch_policy();
REVOKE ALL ON FUNCTION vrx_execution_private.lock_current_action_policy(text,text),vrx_execution_private.guard_dispatch_policy() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_execution_private.lock_current_action_policy(text,text) TO vrx_identity_runtime;
COMMIT;
