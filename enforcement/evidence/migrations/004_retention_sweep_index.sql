-- Keep the bounded tenant-scoped retention worker's candidate scan indexed.
-- The immutable envelope remains the source of truth; this expression index
-- is only an expiry ordering/filter accelerator.
BEGIN;
SET ROLE vrx_evidence_owner;
CREATE INDEX evidence_available_expiry_candidates
 ON vrx_evidence.records(
   tenant_id,
   (envelope::jsonb #>> '{payload,expires_at}'),
   created_at,
   evidence_id
 )
 WHERE availability='AVAILABLE';
RESET ROLE;
COMMIT;
