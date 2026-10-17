-- Read-only public metadata for current tenant administration history.
BEGIN;
SET LOCAL ROLE vrx_identity_owner;
CREATE INDEX identity_change_history ON vrx_identity.identity_events(tenant_id,occurred_at DESC,event_id DESC)
 WHERE operation IN ('enroll','revoke');
RESET ROLE;
GRANT SELECT(tenant_id,event_id,actor_id,object_id,version,identity_generation,operation,occurred_at)
 ON vrx_identity.identity_events TO vrx_control_runtime;
-- Existing forced tenant RLS applies. No assertion, issuer/subject, request body,
-- credential bytes, private profile or administrative write privilege is exposed.
COMMIT;
