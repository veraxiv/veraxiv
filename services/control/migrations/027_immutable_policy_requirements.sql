BEGIN;
-- Existing signed rows remain untouched. NULL marks a legacy revision whose
-- effective requirements are read from its immutable signed bundle payload.
ALTER TABLE vrx_control.policy_records ADD COLUMN IF NOT EXISTS requirements jsonb;
ALTER TABLE vrx_control.policy_records ALTER COLUMN requirements SET DEFAULT
  '{"required_facts":[],"required_signals":[],"required_approvals":[]}'::jsonb;
ALTER TABLE vrx_control.policy_records ADD CONSTRAINT policy_requirements_shape CHECK(
  jsonb_typeof(requirements)='object' AND requirements-ARRAY['required_facts','required_signals','required_approvals']='{}'::jsonb
  AND jsonb_typeof(requirements->'required_facts')='array' AND jsonb_array_length(requirements->'required_facts')<=1024
  AND jsonb_typeof(requirements->'required_signals')='array' AND jsonb_array_length(requirements->'required_signals')<=1024
  AND jsonb_typeof(requirements->'required_approvals')='array' AND jsonb_array_length(requirements->'required_approvals')<=1024);
SET LOCAL ROLE vrx_control_owner;
CREATE FUNCTION vrx_control.guard_policy_requirements() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
  IF TG_OP='INSERT' AND NEW.requirements IS NULL THEN
    RAISE EXCEPTION 'new drafts require explicit requirements' USING ERRCODE='23514';
  END IF;
  IF TG_OP='UPDATE' AND NEW.requirements IS DISTINCT FROM OLD.requirements THEN
    RAISE EXCEPTION 'policy requirements are immutable' USING ERRCODE='23514';
  END IF;
  IF NEW.requirements IS NOT NULL AND NEW.bundle_payload IS NOT NULL AND (
    NEW.bundle_payload->'required_facts' IS DISTINCT FROM NEW.requirements->'required_facts'
    OR NEW.bundle_payload->'required_signals' IS DISTINCT FROM NEW.requirements->'required_signals'
    OR NEW.bundle_payload->'required_approvals' IS DISTINCT FROM NEW.requirements->'required_approvals') THEN
    RAISE EXCEPTION 'signed requirements differ from reviewed draft' USING ERRCODE='23514';
  END IF;
  RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION vrx_control.guard_policy_requirements() FROM PUBLIC;
CREATE TRIGGER policy_requirements_guard BEFORE INSERT OR UPDATE ON vrx_control.policy_records
  FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_policy_requirements();
COMMIT;
