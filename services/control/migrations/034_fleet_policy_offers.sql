-- Non-authorizing distribution observations, never client installation claims.
BEGIN;
GRANT REFERENCES ON vrx_identity.agent_instances TO vrx_control_owner;
GRANT SELECT(tenant_id,status) ON vrx_identity.tenants TO vrx_control_runtime;
GRANT SELECT(tenant_id,organization_id,status) ON vrx_identity.organizations TO vrx_control_runtime;
GRANT SELECT(tenant_id,organization_id,principal_id,status) ON vrx_identity.principals TO vrx_control_runtime;
GRANT SELECT(tenant_id,organization_id,agent_id,principal_id,instance_id,binding_id,status,not_before,expires_at)
 ON vrx_identity.workload_bindings TO vrx_control_runtime;
GRANT SELECT(tenant_id,credential_id,binding_id,status,expires_at) ON vrx_identity.identity_credentials TO vrx_control_runtime;
SET LOCAL ROLE vrx_control_owner;
CREATE TABLE vrx_control.fleet_policy_offers (
 tenant_id text NOT NULL, organization_id text NOT NULL, principal_id text NOT NULL,
 agent_id text NOT NULL, instance_id text NOT NULL,
 policy_digest text NOT NULL CHECK(policy_digest ~ '^sha256:[0-9a-f]{64}$'),
 generation bigint NOT NULL CHECK(generation>0),
 first_offered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 last_offered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 offer_count bigint NOT NULL DEFAULT 1 CHECK(offer_count>0),
 PRIMARY KEY(tenant_id,instance_id,policy_digest,generation),
 FOREIGN KEY(tenant_id,organization_id,agent_id,principal_id,instance_id)
  REFERENCES vrx_identity.agent_instances(tenant_id,organization_id,agent_id,principal_id,instance_id),
 CHECK(last_offered_at>=first_offered_at)
);
ALTER TABLE vrx_control.fleet_policy_offers ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.fleet_policy_offers FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_control.fleet_policy_offers
 USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE FUNCTION vrx_control_private.guard_fleet_policy_offer() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'offer history cannot be deleted' USING ERRCODE='23514'; END IF;
 IF ROW(NEW.tenant_id,NEW.organization_id,NEW.principal_id,NEW.agent_id,NEW.instance_id,NEW.policy_digest,NEW.generation,NEW.first_offered_at)
  IS DISTINCT FROM ROW(OLD.tenant_id,OLD.organization_id,OLD.principal_id,OLD.agent_id,OLD.instance_id,OLD.policy_digest,OLD.generation,OLD.first_offered_at)
  OR NEW.last_offered_at<OLD.last_offered_at OR NEW.offer_count<>OLD.offer_count+1 THEN
  RAISE EXCEPTION 'offer binding is immutable' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER fleet_policy_offer_guard BEFORE UPDATE OR DELETE ON vrx_control.fleet_policy_offers
 FOR EACH ROW EXECUTE FUNCTION vrx_control_private.guard_fleet_policy_offer();
REVOKE ALL ON FUNCTION vrx_control_private.guard_fleet_policy_offer() FROM PUBLIC;
REVOKE ALL ON vrx_control.fleet_policy_offers FROM PUBLIC;
GRANT SELECT,INSERT ON vrx_control.fleet_policy_offers TO vrx_control_runtime;
GRANT UPDATE(last_offered_at,offer_count) ON vrx_control.fleet_policy_offers TO vrx_control_runtime;
COMMIT;
