-- Local-only seed. OIDC proves the subject; these database records alone assign
-- its tenant, human principal, and console roles. Conflicts are left untouched
-- so a suspended or revoked membership/grant cannot be reactivated on restart.
-- Dedicated receipt login cannot assume identity, evaluator or admin roles.


\if :{?local_target_profile}
\else
\set local_target_profile conformance
\endif
\if :{?local_target_resource_id}
\else
\set local_target_resource_id ''
\endif
\if :{?local_application_secret_resource_id}
\else
\set local_application_secret_resource_id ''
\endif
\if :{?local_application_secret_scope}
\else
\set local_application_secret_scope ''
\endif





SELECT set_config('veraxiv.local_application_secret_resource_id', :'local_application_secret_resource_id', false),
       set_config('veraxiv.local_application_secret_scope', :'local_application_secret_scope', false);
SELECT set_config('veraxiv.local_target_profile', :'local_target_profile', false),
       set_config('veraxiv.local_target_resource_id', :'local_target_resource_id', false);
DO $$ BEGIN
  IF current_setting('veraxiv.local_target_profile') NOT IN ('conformance','postgres-disposable','application-secret-disposable') THEN
    RAISE EXCEPTION 'unsupported local target profile' USING ERRCODE='23514';
  END IF;

END $$;



-- This initial local reviewer cut is finite, native-derived and cannot replace
-- an existing reviewer row or enable a protected source setting.

DO $$ DECLARE s jsonb;c jsonb;r text; BEGIN
 IF current_setting('veraxiv.local_target_profile')='application-secret-disposable' THEN
  r:=current_setting('veraxiv.local_application_secret_resource_id');
  IF r !~ '^application-secret:sha256:[a-f0-9]{64}$' THEN RAISE EXCEPTION 'exact native application secret resource required'; END IF;
  s:=current_setting('veraxiv.local_application_secret_scope')::jsonb;c:=s #> '{constraints,0}';
  IF s IS NULL OR c IS NULL OR s<>jsonb_build_object('actions',jsonb_build_array('secret.read'),'resources',jsonb_build_array(r),'tasks',jsonb_build_array('local-product-task'),'environments',jsonb_build_array('sandbox'),'constraints',jsonb_build_array(c))
   OR c<>jsonb_build_object('type','secret_read','purposes',c->'purposes','version_ids',c->'version_ids','recipient_principal_ids',jsonb_build_array('local-agent-principal'))
   OR jsonb_typeof(c->'purposes')<>'array' OR jsonb_array_length(c->'purposes') NOT BETWEEN 1 AND 32
   OR jsonb_typeof(c->'version_ids')<>'array' OR jsonb_array_length(c->'version_ids')<>1
   OR c #>> '{version_ids,0}' !~ '^sv-[a-f0-9]{32}$'
   OR EXISTS(SELECT 1 FROM jsonb_array_elements_text(c->'purposes') purpose WHERE purpose !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$')
  THEN RAISE EXCEPTION 'bounded application secret reviewer scope required'; END IF;
 END IF;
END $$;
DO $$ BEGIN
  IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='vrx_local_receipt_login') THEN
    CREATE ROLE vrx_local_receipt_login LOGIN NOINHERIT NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
  END IF;
  IF EXISTS(SELECT 1 FROM pg_roles WHERE rolname='vrx_local_receipt_login'
      AND (NOT rolcanlogin OR rolinherit OR rolsuper OR rolbypassrls OR rolcreatedb OR rolcreaterole OR rolreplication))
    OR EXISTS(SELECT 1 FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.member JOIN pg_roles granted ON granted.oid=m.roleid
      WHERE r.rolname='vrx_local_receipt_login' AND granted.rolname<>'vrx_receipt_runtime') THEN
    RAISE EXCEPTION 'LOCAL_RECEIPT_ROLE_CONFLICT';
  END IF;
END $$;
GRANT vrx_receipt_runtime TO vrx_local_receipt_login;
INSERT INTO vrx_identity.tenants(tenant_id)
  VALUES('tenant-local') ON CONFLICT DO NOTHING;
INSERT INTO vrx_identity.organizations(tenant_id,organization_id)
  VALUES('tenant-local','org-local') ON CONFLICT DO NOTHING;
INSERT INTO vrx_identity.principals(tenant_id,organization_id,principal_id,principal_type)
  VALUES('tenant-local','org-local','local-operator','human') ON CONFLICT DO NOTHING;
INSERT INTO vrx_control.oidc_memberships(issuer,subject,tenant_id,principal_id)
  VALUES(:'local_issuer','a818a25b-6cda-4e91-9071-7fa1d02a9f01','tenant-local','local-operator')
  ON CONFLICT DO NOTHING;

INSERT INTO vrx_control.console_roles(tenant_id,principal_id,role,granted_by)
  SELECT 'tenant-local','local-operator',r.role,'local-bootstrap'
  FROM unnest(ARRAY['policy_author','policy_operator','identity_admin','access_admin',
                    'console_reader','incident_responder','operational_ingestor']) AS r(role)
  ON CONFLICT DO NOTHING;

-- Distinct authenticated people are required by the existing policy lifecycle.
-- Bootstrap does not replace its independent review/publication requirements.
INSERT INTO vrx_identity.principals(tenant_id,organization_id,principal_id,principal_type)
  VALUES('tenant-local','org-local','local-reviewer','human'),
        ('tenant-local','org-local','local-publisher','human') ON CONFLICT DO NOTHING;
INSERT INTO vrx_control.oidc_memberships(issuer,subject,tenant_id,principal_id)
  VALUES(:'local_issuer','1c8349f7-9eb3-4c8c-a6c7-725340438343','tenant-local','local-reviewer'),
        (:'local_issuer','87d6b0a4-df6a-4b72-93b4-cc43816b6c20','tenant-local','local-publisher')
  ON CONFLICT DO NOTHING;
INSERT INTO vrx_control.console_roles(tenant_id,principal_id,role,granted_by)
  VALUES('tenant-local','local-reviewer','policy_reviewer','local-bootstrap'),
        ('tenant-local','local-reviewer','console_reader','local-bootstrap'),
        ('tenant-local','local-publisher','policy_publisher','local-bootstrap'),
        ('tenant-local','local-publisher','policy_operator','local-bootstrap'),
        ('tenant-local','local-publisher','console_reader','local-bootstrap')
  ON CONFLICT DO NOTHING;

-- Execution reviewers use a separate registry. Console roles do not grant this
-- authority. Preserve existing suspended/revoked rows and bindings on restart.
SELECT set_config('veraxiv.tenant_id','tenant-local',false);
INSERT INTO vrx_approval.reviewers(tenant_id,principal_id,roles,scope)
  SELECT 'tenant-local','local-reviewer',ARRAY['local-approver'],
    CASE WHEN :'local_target_profile'='postgres-disposable'
      THEN '{"actions":["database.write"],"resources":["app.sessions"],"tasks":["local-product-task"],"environments":["sandbox"],"constraints":[]}'::jsonb
      WHEN :'local_target_profile'='application-secret-disposable' THEN nullif(:'local_application_secret_scope','')::jsonb
      ELSE '{"actions":["local.conformance"],"resources":["local-conformance-target"],"tasks":["local-product-task"],"environments":["sandbox"],"constraints":[]}'::jsonb END
  WHERE EXISTS(SELECT 1 FROM vrx_identity.principals WHERE tenant_id='tenant-local' AND principal_id='local-reviewer' AND principal_type='human' AND status='active')
    AND NOT EXISTS(SELECT 1 FROM vrx_approval.reviewers WHERE tenant_id='tenant-local' AND principal_id='local-reviewer')
  ON CONFLICT DO NOTHING;
SELECT vrx_approval_private.enroll_reviewer(:'local_issuer','1c8349f7-9eb3-4c8c-a6c7-725340438343','veraxiv-console','tenant-local','local-reviewer')
  WHERE EXISTS(SELECT 1 FROM vrx_approval.reviewers WHERE tenant_id='tenant-local' AND principal_id='local-reviewer' AND status='active')
    AND NOT EXISTS(SELECT 1 FROM vrx_approval_private.reviewer_index WHERE issuer=:'local_issuer' AND subject='1c8349f7-9eb3-4c8c-a6c7-725340438343' AND audience='veraxiv-console');
