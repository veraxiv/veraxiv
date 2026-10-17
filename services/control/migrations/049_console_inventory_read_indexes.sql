-- Read traversal indexes only. Apply offline; no authority or data mutation.
BEGIN;
SET LOCAL ROLE vrx_identity_owner;
DROP INDEX vrx_identity.identity_change_history;
CREATE INDEX identity_change_history ON vrx_identity.identity_events(tenant_id,occurred_at DESC,event_id DESC)
 WHERE operation IN ('enroll','revoke','retire-organization','bootstrap-organization');
RESET ROLE;
SET LOCAL ROLE vrx_control_owner;
CREATE INDEX action_inventory_ids ON vrx_control.action_snapshots(tenant_id,action_id COLLATE "C",version DESC);
CREATE INDEX proposal_inventory_ids ON vrx_control.action_proposals(tenant_id,action_id COLLATE "C");
CREATE INDEX incident_inventory_ids ON vrx_control.incidents(tenant_id,incident_id COLLATE "C");
RESET ROLE;
COMMIT;
