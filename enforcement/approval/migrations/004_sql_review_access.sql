-- Non-plaintext SQL disclosure evidence, separate from approvals and dispatch.
BEGIN;
SET LOCAL ROLE vrx_approval_owner;
CREATE TABLE vrx_approval.sql_review_access (
 tenant_id text NOT NULL, access_id text NOT NULL, principal_id text NOT NULL,
 action_id text NOT NULL, action_digest text NOT NULL CHECK(action_digest ~ '^sha256:[0-9a-f]{64}$'),
 decision_digest text NOT NULL CHECK(decision_digest ~ '^sha256:[0-9a-f]{64}$'),
 request_digest text NOT NULL CHECK(request_digest ~ '^sha256:[0-9a-f]{64}$'),
 original_proof_digest text NOT NULL CHECK(original_proof_digest ~ '^sha256:[0-9a-f]{64}$'),
 reviewer_version bigint NOT NULL CHECK(reviewer_version>0),
 occurred_at timestamptz NOT NULL, envelope jsonb NOT NULL, content jsonb NOT NULL,
 PRIMARY KEY(tenant_id,access_id),
 CHECK(jsonb_typeof(content)='object'),
 CHECK(content ?& ARRAY['schema_version','kind','authorization','event','tenant_id','action_id','action_digest','decision_digest','decision_context_digest','reviewer_principal_id','reviewer_version','original_proof_digest','request_digest','occurred_at']),
 CHECK(content-ARRAY['schema_version','kind','authorization','event','tenant_id','action_id','action_digest','decision_digest','decision_context_digest','reviewer_principal_id','reviewer_version','original_proof_digest','request_digest','occurred_at']='{}'::jsonb),
 CHECK(jsonb_typeof(envelope)='object' AND envelope ?& ARRAY['payload','signature'] AND envelope-ARRAY['payload','signature']='{}'::jsonb),
 FOREIGN KEY(tenant_id,principal_id) REFERENCES vrx_approval.reviewers(tenant_id,principal_id),
 CHECK((envelope #>> '{payload,kind}') IS NOT DISTINCT FROM 'evidence-record'),
 CHECK((envelope #>> '{payload,type}') IS NOT DISTINCT FROM 'postgres.review-access'),
 CHECK((envelope #>> '{payload,tenant_id}') IS NOT DISTINCT FROM tenant_id),
 CHECK((envelope #>> '{payload,evidence_id}') IS NOT DISTINCT FROM access_id),
 CHECK((content->>'kind') IS NOT DISTINCT FROM 'postgres-review-access'),
 CHECK((content->>'authorization') IS NOT DISTINCT FROM 'NONE'),
 CHECK((content->>'tenant_id') IS NOT DISTINCT FROM tenant_id),
 CHECK((content->>'action_id') IS NOT DISTINCT FROM action_id),
 CHECK((content->>'action_digest') IS NOT DISTINCT FROM action_digest),
 CHECK((content->>'decision_digest') IS NOT DISTINCT FROM decision_digest),
 CHECK((content->>'request_digest') IS NOT DISTINCT FROM request_digest),
 CHECK((content->>'reviewer_principal_id') IS NOT DISTINCT FROM principal_id),
 CHECK((content->>'original_proof_digest') IS NOT DISTINCT FROM original_proof_digest),
 CHECK(((content->>'reviewer_version')::bigint) IS NOT DISTINCT FROM reviewer_version)
);
ALTER TABLE vrx_approval.sql_review_access ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_approval.sql_review_access FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_approval.sql_review_access
 USING(tenant_id=current_setting('veraxiv.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE TRIGGER immutable BEFORE UPDATE OR DELETE ON vrx_approval.sql_review_access
 FOR EACH ROW EXECUTE FUNCTION vrx_approval.guard_immutable();
REVOKE ALL ON vrx_approval.sql_review_access FROM PUBLIC;
GRANT SELECT,INSERT ON vrx_approval.sql_review_access TO vrx_approval_runtime;
COMMIT;
