-- Private native ownership evidence. No current-role projection changes here.
-- Consumers must verify complete signed ancestry before using an epoch.
BEGIN;
GRANT CREATE ON SCHEMA vrx_control TO vrx_console_root_owner;
SET ROLE vrx_console_root_owner;
CREATE TABLE vrx_control.console_ownership_transfers (
 tenant_id text NOT NULL REFERENCES vrx_control.console_bootstrap_roots(tenant_id),
 transfer_id text NOT NULL CHECK(transfer_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 owner_principal_id text NOT NULL,
 target_principal_id text NOT NULL,
 target_organization_id text NOT NULL,
 target_identity_issuer text NOT NULL CHECK(target_identity_issuer ~ '^https://[^[:space:]]+$'),
 target_identity_subject text NOT NULL CHECK(length(target_identity_subject) BETWEEN 1 AND 512),
 previous_ordinal bigint NOT NULL CHECK(previous_ordinal BETWEEN 0 AND 63),
 previous_root_digest text NOT NULL CHECK(previous_root_digest ~ '^sha256:[0-9a-f]{64}$'),
 previous_generation bigint NOT NULL CHECK(previous_generation BETWEEN 1 AND 9007199254740990),
 approval_valid_until timestamptz NOT NULL,
 status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','accepted')),
 version bigint NOT NULL DEFAULT 1 CHECK(version IN (1,2)),
 proposal_witness jsonb NOT NULL CHECK(jsonb_typeof(proposal_witness)='object'),
 acceptance_witness jsonb,
 PRIMARY KEY(tenant_id,transfer_id),
 FOREIGN KEY(tenant_id,owner_principal_id) REFERENCES vrx_identity.principals(tenant_id,principal_id),
 FOREIGN KEY(tenant_id,target_organization_id,target_principal_id) REFERENCES vrx_identity.principals(tenant_id,organization_id,principal_id),
 CHECK(owner_principal_id<>target_principal_id),
 CHECK((status='pending' AND version=1 AND acceptance_witness IS NULL) OR
  (status='accepted' AND version=2 AND acceptance_witness IS NOT NULL AND jsonb_typeof(acceptance_witness)='object'))
);
CREATE TABLE vrx_control.console_ownership_epochs (
 tenant_id text NOT NULL REFERENCES vrx_control.console_bootstrap_roots(tenant_id),
 ordinal bigint NOT NULL CHECK(ordinal BETWEEN 1 AND 64),
 transfer_id text NOT NULL,
 principal_id text NOT NULL,
 organization_id text NOT NULL,
 identity_issuer text NOT NULL CHECK(identity_issuer ~ '^https://[^[:space:]]+$'),
 identity_subject text NOT NULL CHECK(length(identity_subject) BETWEEN 1 AND 512),
 identity_generation bigint NOT NULL CHECK(identity_generation BETWEEN 2 AND 9007199254740991),
 witness jsonb NOT NULL CHECK(jsonb_typeof(witness)='object' AND octet_length(witness::text)<=278528),
 PRIMARY KEY(tenant_id,ordinal), UNIQUE(tenant_id,transfer_id),
 FOREIGN KEY(tenant_id,transfer_id) REFERENCES vrx_control.console_ownership_transfers(tenant_id,transfer_id),
 FOREIGN KEY(tenant_id,organization_id,principal_id) REFERENCES vrx_identity.principals(tenant_id,organization_id,principal_id)
);
CREATE TABLE vrx_control.console_ownership_token_uses (
 token_tag text PRIMARY KEY CHECK(token_tag ~ '^sha256:[0-9a-f]{64}$'),
 tenant_id text NOT NULL REFERENCES vrx_control.console_bootstrap_roots(tenant_id),
 actor_id text NOT NULL,
 operation text NOT NULL CHECK(operation IN ('propose-console-ownership','accept-console-ownership')),
 request_digest text NOT NULL CHECK(request_digest ~ '^sha256:[0-9a-f]{64}$'),
 idempotency_key text NOT NULL
);
ALTER TABLE vrx_control.console_ownership_transfers ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.console_ownership_transfers FORCE ROW LEVEL SECURITY;
CREATE POLICY ownership_transfer_tenant ON vrx_control.console_ownership_transfers USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
ALTER TABLE vrx_control.console_ownership_epochs ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.console_ownership_epochs FORCE ROW LEVEL SECURITY;
CREATE POLICY ownership_epoch_tenant ON vrx_control.console_ownership_epochs USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
ALTER TABLE vrx_control.console_ownership_token_uses ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.console_ownership_token_uses FORCE ROW LEVEL SECURITY;
CREATE POLICY ownership_token_tenant ON vrx_control.console_ownership_token_uses USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE FUNCTION vrx_control.guard_console_ownership_transfer() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'ownership evidence is retained' USING ERRCODE='23514'; END IF;
 IF (to_jsonb(NEW)-ARRAY['status','version','acceptance_witness']) IS DISTINCT FROM
    (to_jsonb(OLD)-ARRAY['status','version','acceptance_witness'])
  OR OLD.status<>'pending' OR OLD.version<>1 OR NEW.status<>'accepted' OR NEW.version<>2 OR NEW.acceptance_witness IS NULL THEN
  RAISE EXCEPTION 'ownership association is immutable and acceptance is terminal' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $guard$;
CREATE TRIGGER ownership_transfer_guard BEFORE UPDATE OR DELETE ON vrx_control.console_ownership_transfers FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_console_ownership_transfer();
CREATE TRIGGER ownership_epoch_immutable BEFORE UPDATE OR DELETE ON vrx_control.console_ownership_epochs FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_console_root_mutation();
CREATE TRIGGER ownership_token_immutable BEFORE UPDATE OR DELETE ON vrx_control.console_ownership_token_uses FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_console_root_mutation();
-- Native code holds the tenant lock and verifies signatures; this additional
-- storage guard serializes ordinal insertion even if that contract is violated.
CREATE FUNCTION vrx_control.guard_console_ownership_epoch() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $epoch$
DECLARE v_ordinal bigint; v_transfer record;
BEGIN
 PERFORM 1 FROM vrx_control.console_bootstrap_roots WHERE tenant_id=NEW.tenant_id FOR UPDATE;
 SELECT coalesce(max(ordinal),0) INTO v_ordinal FROM vrx_control.console_ownership_epochs WHERE tenant_id=NEW.tenant_id;
 SELECT * INTO v_transfer FROM vrx_control.console_ownership_transfers WHERE tenant_id=NEW.tenant_id AND transfer_id=NEW.transfer_id;
 IF NEW.tenant_id IS DISTINCT FROM current_setting('veraxiv.tenant_id',true) OR NEW.ordinal<>v_ordinal+1
  OR v_transfer.status IS DISTINCT FROM 'accepted' OR v_transfer.previous_ordinal IS DISTINCT FROM v_ordinal
  OR NEW.principal_id IS DISTINCT FROM v_transfer.target_principal_id OR NEW.organization_id IS DISTINCT FROM v_transfer.target_organization_id
  OR NEW.identity_issuer IS DISTINCT FROM v_transfer.target_identity_issuer OR NEW.identity_subject IS DISTINCT FROM v_transfer.target_identity_subject
  OR NEW.identity_generation IS DISTINCT FROM v_transfer.previous_generation+1
  OR NEW.witness->'bootstrap' IS DISTINCT FROM (SELECT witness FROM vrx_control.console_bootstrap_roots WHERE tenant_id=NEW.tenant_id)
  OR jsonb_typeof(NEW.witness->'transfers') IS DISTINCT FROM 'array'
  OR jsonb_array_length(NEW.witness->'transfers') IS DISTINCT FROM NEW.ordinal
  OR NEW.witness->'transfers'->(NEW.ordinal::integer-1) IS DISTINCT FROM v_transfer.acceptance_witness
  OR (v_ordinal>0 AND ((NEW.witness->'transfers') - (NEW.ordinal::integer-1)) IS DISTINCT FROM
      (SELECT witness->'transfers' FROM vrx_control.console_ownership_epochs WHERE tenant_id=NEW.tenant_id AND ordinal=v_ordinal)) THEN
  RAISE EXCEPTION 'ownership epoch must append complete current ancestry' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $epoch$;
CREATE TRIGGER ownership_epoch_append BEFORE INSERT ON vrx_control.console_ownership_epochs FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_console_ownership_epoch();
REVOKE ALL ON vrx_control.console_ownership_transfers,vrx_control.console_ownership_epochs,vrx_control.console_ownership_token_uses FROM PUBLIC,vrx_control_runtime,vrx_identity_runtime;
GRANT SELECT,INSERT,UPDATE(status,version,acceptance_witness) ON vrx_control.console_ownership_transfers TO vrx_identity_admin;
GRANT SELECT,INSERT ON vrx_control.console_ownership_epochs,vrx_control.console_ownership_token_uses TO vrx_identity_admin;
REVOKE ALL ON FUNCTION vrx_control.guard_console_ownership_transfer(),vrx_control.guard_console_ownership_epoch() FROM PUBLIC;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_console_root_owner;
GRANT SELECT ON vrx_control.console_ownership_epochs TO vrx_control_auth_owner,vrx_console_access_owner;
COMMIT;
