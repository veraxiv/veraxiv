-- Private notification delivery only. No authoritative approval or dispatch grant.
BEGIN;
SET ROLE vrx_control_owner;
CREATE TABLE vrx_control.approval_delivery_installations (
 tenant_id text NOT NULL,installation_id text NOT NULL,provider text NOT NULL CHECK(provider='slack'),
 team_id text NOT NULL,channel_id text NOT NULL,bot_id text NOT NULL,generation bigint NOT NULL CHECK(generation>0),
 status text NOT NULL CHECK(status IN ('ACTIVE','DISCONNECTED')),
 PRIMARY KEY(tenant_id,installation_id)
);
CREATE TABLE vrx_control.approval_delivery_jobs (
 tenant_id text NOT NULL,job_id uuid NOT NULL,installation_id text NOT NULL,installation_generation bigint NOT NULL,
 action_id text NOT NULL,action_digest text NOT NULL CHECK(action_digest ~ '^sha256:[0-9a-f]{64}$'),
 decision_context_digest text NOT NULL CHECK(decision_context_digest ~ '^sha256:[0-9a-f]{64}$'),
 claims jsonb NOT NULL CHECK(jsonb_typeof(claims)='object'),expires_at timestamptz NOT NULL,
 state text NOT NULL DEFAULT 'PENDING' CHECK(state IN ('PENDING','CLAIMED','DISPATCHING','SENT','REJECTED','OUTCOME_UNKNOWN','EXPIRED')),
 lease_id uuid,lease_until timestamptz,channel_id text,message_id text,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,job_id),
 UNIQUE(tenant_id,installation_id,installation_generation,action_id,action_digest,decision_context_digest),
 FOREIGN KEY(tenant_id,installation_id) REFERENCES vrx_control.approval_delivery_installations(tenant_id,installation_id),
 FOREIGN KEY(tenant_id,action_id) REFERENCES vrx_control.action_proposals(tenant_id,action_id),
 CHECK((lease_id IS NULL)=(lease_until IS NULL)),
 CHECK((state IN ('CLAIMED','DISPATCHING'))=(lease_id IS NOT NULL)),
 CHECK((state='SENT')=(channel_id IS NOT NULL AND message_id IS NOT NULL))
);
CREATE TABLE vrx_control.approval_delivery_events (
 tenant_id text NOT NULL,job_id uuid NOT NULL,event_id uuid NOT NULL,state text NOT NULL,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,event_id),
 FOREIGN KEY(tenant_id,job_id) REFERENCES vrx_control.approval_delivery_jobs(tenant_id,job_id)
);
ALTER TABLE vrx_control.approval_delivery_installations ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.approval_delivery_installations FORCE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.approval_delivery_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.approval_delivery_jobs FORCE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.approval_delivery_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.approval_delivery_events FORCE ROW LEVEL SECURITY;
CREATE POLICY installation_tenant ON vrx_control.approval_delivery_installations USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE POLICY delivery_tenant ON vrx_control.approval_delivery_jobs USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE POLICY delivery_event_tenant ON vrx_control.approval_delivery_events USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE FUNCTION vrx_control.guard_approval_delivery() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF ROW(NEW.tenant_id,NEW.job_id,NEW.installation_id,NEW.installation_generation,NEW.action_id,NEW.action_digest,NEW.decision_context_digest,NEW.claims,NEW.expires_at,NEW.created_at)
 IS DISTINCT FROM ROW(OLD.tenant_id,OLD.job_id,OLD.installation_id,OLD.installation_generation,OLD.action_id,OLD.action_digest,OLD.decision_context_digest,OLD.claims,OLD.expires_at,OLD.created_at)
 THEN RAISE EXCEPTION 'approval delivery context is immutable' USING ERRCODE='23514'; END IF;
 IF NOT ((OLD.state='PENDING' AND NEW.state IN ('CLAIMED','EXPIRED')) OR
 (OLD.state='CLAIMED' AND NEW.state IN ('CLAIMED','DISPATCHING','EXPIRED','REJECTED')) OR
 (OLD.state='DISPATCHING' AND NEW.state IN ('SENT','REJECTED','OUTCOME_UNKNOWN')))
 THEN RAISE EXCEPTION 'approval delivery transition refused' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER delivery_guard BEFORE UPDATE ON vrx_control.approval_delivery_jobs FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_approval_delivery();
CREATE FUNCTION vrx_control.reject_delivery_event_mutation() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN RAISE EXCEPTION 'approval delivery history is append-only' USING ERRCODE='23514'; END $$;
CREATE TRIGGER delivery_event_immutable BEFORE UPDATE OR DELETE ON vrx_control.approval_delivery_events FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_delivery_event_mutation();
REVOKE ALL ON FUNCTION vrx_control.guard_approval_delivery(),vrx_control.reject_delivery_event_mutation() FROM PUBLIC;
RESET ROLE;
CREATE ROLE vrx_approval_delivery_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
GRANT USAGE ON SCHEMA vrx_control TO vrx_approval_delivery_runtime;
GRANT SELECT ON vrx_control.approval_delivery_installations,vrx_control.approval_delivery_jobs,vrx_control.approval_delivery_events,vrx_control.action_evaluations,vrx_control.action_proposal_state TO vrx_approval_delivery_runtime;
GRANT INSERT ON vrx_control.approval_delivery_jobs,vrx_control.approval_delivery_events TO vrx_approval_delivery_runtime;
GRANT UPDATE ON vrx_control.approval_delivery_jobs TO vrx_approval_delivery_runtime;
COMMIT;
