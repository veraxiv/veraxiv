-- Read-only original configuration checks must coexist with a native effect's
-- shared authority locks. Mutation/trust installation keeps exclusive locks.
BEGIN;
SET ROLE vrx_identity_owner;
CREATE FUNCTION vrx_identity.lock_runtime_read_profile(p text)
RETURNS SETOF vrx_identity.profiles LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $read$
 SELECT * FROM vrx_identity.profiles WHERE profile_id=p FOR SHARE
$read$;
CREATE FUNCTION vrx_identity.lock_runtime_read_tenant(t text)
RETURNS SETOF vrx_identity.tenants LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $read$
 SELECT * FROM vrx_identity.tenants
 WHERE tenant_id=t AND t=current_setting('veraxiv.tenant_id',true) FOR SHARE
$read$;
REVOKE ALL ON FUNCTION vrx_identity.lock_runtime_read_profile(text),vrx_identity.lock_runtime_read_tenant(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_identity.lock_runtime_read_profile(text),vrx_identity.lock_runtime_read_tenant(text) TO vrx_identity_runtime;
RESET ROLE;
COMMIT;
