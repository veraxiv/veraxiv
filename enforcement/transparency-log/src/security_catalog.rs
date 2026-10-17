//! Read-only logical catalog comparison. This neither restores nor promotes
//! authority; the expected baseline must come from an independently trusted source.
use postgres::{GenericClient, fallible_iterator::FallibleIterator};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub const MAX_CATALOG_BYTES: usize = 8 * 1024 * 1024;
const MAX_SECTION_ROWS: usize = 10_000;
const MAX_TOTAL_ROWS: usize = 30_000;

// All SQL is fixed. Definitions/settings are hashed server-side so source SQL,
// credentials accidentally stored in GUCs, and policy literals are not returned.
// OIDs, password verifiers, role activity and table data are intentionally absent.
const SECTIONS: &[(&str, &str)] = &[
    (
        "roles",
        r#"SELECT r.rolname::text AS name,r.rolsuper AS superuser,r.rolinherit AS inherit,r.rolcreaterole AS create_role,r.rolcreatedb AS create_database,r.rolcanlogin AS login,r.rolreplication AS replication,r.rolbypassrls AS bypass_rls,r.rolconnlimit AS connection_limit,r.rolvaliduntil::text AS valid_until,ARRAY(SELECT encode(sha256(convert_to(setting,'UTF8')),'hex') FROM unnest(COALESCE(r.rolconfig,ARRAY[]::text[])) AS setting ORDER BY 1) AS setting_hashes FROM pg_catalog.pg_roles r"#,
    ),
    (
        "memberships",
        r#"SELECT role.rolname::text AS role,member.rolname::text AS member,grantor.rolname::text AS grantor,m.admin_option,m.inherit_option,m.set_option FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles role ON role.oid=m.roleid JOIN pg_catalog.pg_roles member ON member.oid=m.member JOIN pg_catalog.pg_roles grantor ON grantor.oid=m.grantor"#,
    ),
    (
        "database",
        r#"SELECT pg_get_userbyid(d.datdba) AS owner,d.datconnlimit AS connection_limit,d.datallowconn AS allow_connections,d.datistemplate AS template,pg_encoding_to_char(d.encoding) AS encoding,d.datcollate AS collation,d.datctype AS ctype,d.datlocprovider::text AS locale_provider,ARRAY(SELECT a::text FROM unnest(COALESCE(d.datacl,acldefault('d',d.datdba))) a ORDER BY a::text COLLATE "C") AS acl FROM pg_catalog.pg_database d WHERE d.datname=current_database()"#,
    ),
    (
        "database_role_settings",
        r#"SELECT CASE WHEN s.setrole=0 THEN 'ALL' ELSE pg_get_userbyid(s.setrole) END AS role,CASE WHEN s.setdatabase=0 THEN 'GLOBAL' ELSE 'CURRENT_DATABASE' END AS scope,ARRAY(SELECT encode(sha256(convert_to(setting,'UTF8')),'hex') FROM unnest(s.setconfig) setting ORDER BY 1) AS setting_hashes FROM pg_catalog.pg_db_role_setting s WHERE s.setdatabase=0 OR s.setdatabase=(SELECT oid FROM pg_catalog.pg_database WHERE datname=current_database())"#,
    ),
    (
        "schemas",
        r#"SELECT n.nspname::text AS schema,pg_get_userbyid(n.nspowner) AS owner,ARRAY(SELECT a::text FROM unnest(COALESCE(n.nspacl,acldefault('n',n.nspowner))) a ORDER BY a::text COLLATE "C") AS acl FROM pg_catalog.pg_namespace n WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND left(n.nspname,3)<>'pg_'"#,
    ),
    (
        "relations",
        r#"SELECT n.nspname::text AS schema,c.relname::text AS name,c.relkind::text AS kind,pg_get_userbyid(c.relowner) AS owner,c.relrowsecurity AS row_security,c.relforcerowsecurity AS force_row_security,c.relreplident::text AS replica_identity,ARRAY(SELECT a::text FROM unnest(COALESCE(c.relacl,acldefault(CASE WHEN c.relkind='S' THEN 's'::"char" ELSE 'r'::"char" END,c.relowner))) a ORDER BY a::text COLLATE "C") AS acl,ARRAY(SELECT option FROM unnest(COALESCE(c.reloptions,ARRAY[]::text[])) option ORDER BY option COLLATE "C") AS options,CASE WHEN c.relkind IN ('v','m') THEN encode(sha256(convert_to(pg_get_viewdef(c.oid,true),'UTF8')),'hex') ELSE NULL END AS view_hash FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind IN ('r','p','v','m','S','f') AND n.nspname NOT IN ('pg_catalog','information_schema') AND left(n.nspname,3)<>'pg_'"#,
    ),
    (
        "columns",
        r#"SELECT n.nspname::text AS schema,c.relname::text AS relation,a.attname::text AS name,row_number() OVER (PARTITION BY a.attrelid ORDER BY a.attnum) AS position,format_type(a.atttypid,a.atttypmod) AS type,a.attnotnull AS not_null,a.attidentity::text AS identity,a.attgenerated::text AS generated,CASE WHEN a.attcollation=0 THEN NULL ELSE a.attcollation::regcollation::text END AS collation,ARRAY(SELECT grant_item::text FROM unnest(COALESCE(a.attacl,ARRAY[]::aclitem[])) grant_item ORDER BY grant_item::text COLLATE "C") AS acl,CASE WHEN d.adbin IS NULL THEN NULL ELSE encode(sha256(convert_to(pg_get_expr(d.adbin,d.adrelid),'UTF8')),'hex') END AS default_hash FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid=a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid=c.oid AND d.adnum=a.attnum WHERE a.attnum>0 AND NOT a.attisdropped AND c.relkind IN ('r','p','v','m','S','f') AND n.nspname NOT IN ('pg_catalog','information_schema') AND left(n.nspname,3)<>'pg_'"#,
    ),
    (
        "functions",
        r#"SELECT n.nspname::text AS schema,p.proname::text AS name,pg_get_function_identity_arguments(p.oid) AS arguments,p.prokind::text AS kind,pg_get_userbyid(p.proowner) AS owner,p.prosecdef AS security_definer,p.proleakproof AS leakproof,p.provolatile::text AS volatility,p.proparallel::text AS parallel,ARRAY(SELECT a::text FROM unnest(COALESCE(p.proacl,acldefault('f',p.proowner))) a ORDER BY a::text COLLATE "C") AS acl,encode(sha256(convert_to(pg_get_functiondef(p.oid),'UTF8')),'hex') AS definition_hash FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace WHERE p.prokind IN ('f','p') AND n.nspname NOT IN ('pg_catalog','information_schema') AND left(n.nspname,3)<>'pg_'"#,
    ),
    (
        "policies",
        r#"SELECT n.nspname::text AS schema,c.relname::text AS relation,p.polname::text AS name,p.polcmd::text AS command,p.polpermissive AS permissive,ARRAY(SELECT CASE WHEN id=0 THEN 'PUBLIC' ELSE pg_get_userbyid(id) END FROM unnest(p.polroles) id ORDER BY 1) AS roles,encode(sha256(convert_to(COALESCE(pg_get_expr(p.polqual,p.polrelid),''),'UTF8')),'hex') AS using_hash,encode(sha256(convert_to(COALESCE(pg_get_expr(p.polwithcheck,p.polrelid),''),'UTF8')),'hex') AS check_hash FROM pg_catalog.pg_policy p JOIN pg_catalog.pg_class c ON c.oid=p.polrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND left(n.nspname,3)<>'pg_'"#,
    ),
    (
        "triggers",
        r#"SELECT n.nspname::text AS schema,c.relname::text AS relation,CASE WHEN t.tgisinternal THEN COALESCE(k.conname,'')::text || ':' || t.tgtype::text ELSE t.tgname::text END AS name,t.tgenabled::text AS enabled,t.tgisinternal AS internal,encode(sha256(convert_to(CASE WHEN t.tgisinternal THEN replace(pg_get_triggerdef(t.oid,true),quote_ident(t.tgname),'<INTERNAL_TRIGGER>') ELSE pg_get_triggerdef(t.oid,true) END,'UTF8')),'hex') AS definition_hash FROM pg_catalog.pg_trigger t LEFT JOIN pg_catalog.pg_constraint k ON k.oid=t.tgconstraint JOIN pg_catalog.pg_class c ON c.oid=t.tgrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND left(n.nspname,3)<>'pg_'"#,
    ),
    (
        "constraints",
        r#"SELECT n.nspname::text AS schema,c.relname::text AS relation,k.conname::text AS name,k.contype::text AS kind,k.convalidated AS validated,k.condeferrable AS deferrable,k.condeferred AS deferred,encode(sha256(convert_to(pg_get_constraintdef(k.oid,true),'UTF8')),'hex') AS definition_hash FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_class c ON c.oid=k.conrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND left(n.nspname,3)<>'pg_'"#,
    ),
    (
        "indexes",
        r#"SELECT n.nspname::text AS schema,c.relname::text AS relation,index.relname::text AS name,i.indisunique AS unique,i.indisprimary AS primary,i.indisvalid AS valid,i.indisready AS ready,encode(sha256(convert_to(pg_get_indexdef(i.indexrelid),'UTF8')),'hex') AS definition_hash FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid=i.indrelid JOIN pg_catalog.pg_class index ON index.oid=i.indexrelid JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname NOT IN ('pg_catalog','information_schema') AND left(n.nspname,3)<>'pg_'"#,
    ),
    (
        "default_privileges",
        r#"SELECT pg_get_userbyid(d.defaclrole) AS owner,CASE WHEN d.defaclnamespace=0 THEN 'GLOBAL' ELSE n.nspname::text END AS schema,d.defaclobjtype::text AS kind,ARRAY(SELECT a::text FROM unnest(d.defaclacl) a ORDER BY a::text COLLATE "C") AS acl FROM pg_catalog.pg_default_acl d LEFT JOIN pg_catalog.pg_namespace n ON n.oid=d.defaclnamespace WHERE d.defaclnamespace=0 OR (n.nspname NOT IN ('pg_catalog','information_schema') AND left(n.nspname,3)<>'pg_')"#,
    ),
];

/// Call inside a caller-owned read-only repeatable-read transaction. This
/// changes only transaction-local interpretation/timeouts, never catalog data.
pub fn snapshot(client: &mut impl GenericClient) -> Result<Vec<u8>, &'static str> {
    client.batch_execute("SET LOCAL search_path=pg_catalog; SET LOCAL TIME ZONE 'UTC'; SET LOCAL statement_timeout='10s'; SET LOCAL lock_timeout='500ms'; SET LOCAL standard_conforming_strings=on").map_err(|_| "SECURITY_CATALOG_UNAVAILABLE")?;
    let version: String = client
        .query_one("SELECT current_setting('server_version_num')", &[])
        .map_err(|_| "SECURITY_CATALOG_UNAVAILABLE")?
        .get(0);
    if version
        .parse::<u32>()
        .map_err(|_| "SECURITY_CATALOG_UNAVAILABLE")?
        / 10_000
        != 17
    {
        return Err("SECURITY_CATALOG_POSTGRES17_REQUIRED");
    }
    let mut sections = BTreeMap::new();
    let mut total = 0usize;
    let mut bytes = 0usize;
    for (name, query) in SECTIONS {
        let sql = format!(
            "SELECT CASE WHEN octet_length(raw)>65536 THEN NULL ELSE raw END FROM (SELECT row_to_json(record)::text AS raw FROM ({query} LIMIT {}) record) bounded",
            MAX_SECTION_ROWS + 1
        );
        let mut rows = client
            .query_raw(&sql, std::iter::empty::<&str>())
            .map_err(|_| "SECURITY_CATALOG_UNAVAILABLE")?;
        let mut section_rows = 0usize;
        let mut values = Vec::new();
        while let Some(row) = rows.next().map_err(|_| "SECURITY_CATALOG_UNAVAILABLE")? {
            section_rows += 1;
            total = total.checked_add(1).ok_or("SECURITY_CATALOG_LIMIT")?;
            if section_rows > MAX_SECTION_ROWS || total > MAX_TOTAL_ROWS {
                return Err("SECURITY_CATALOG_LIMIT");
            }
            let raw: String = row
                .get::<_, Option<String>>(0)
                .ok_or("SECURITY_CATALOG_LIMIT")?;
            bytes = bytes
                .checked_add(raw.len())
                .ok_or("SECURITY_CATALOG_LIMIT")?;
            if raw.len() > 65_536 || bytes > MAX_CATALOG_BYTES {
                return Err("SECURITY_CATALOG_LIMIT");
            }
            let value: Value =
                serde_json::from_str(&raw).map_err(|_| "SECURITY_CATALOG_UNAVAILABLE")?;
            let encoded = serde_json::to_vec(&value).map_err(|_| "SECURITY_CATALOG_UNAVAILABLE")?;
            values.push((encoded, value));
        }
        values.sort_by(|a, b| a.0.cmp(&b.0));
        sections.insert(
            *name,
            values
                .into_iter()
                .map(|(_, value)| value)
                .collect::<Vec<_>>(),
        );
    }
    let value =
        json!({"format":"veraxiv-security-catalog/v1","postgres_major":17,"sections":sections});
    let raw = serde_json::to_vec(&value).map_err(|_| "SECURITY_CATALOG_UNAVAILABLE")?;
    if raw.len() > MAX_CATALOG_BYTES {
        return Err("SECURITY_CATALOG_LIMIT");
    };
    Ok(raw)
}
pub fn check_pin(raw: &[u8], expected: &str) -> Result<(), &'static str> {
    if raw.is_empty()
        || raw.len() > MAX_CATALOG_BYTES
        || expected.len() != 71
        || !expected.starts_with("sha256:")
        || !expected[7..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || veraxiv_crypto::raw_digest(raw) != expected
    {
        return Err("SECURITY_BASELINE_PIN_INVALID");
    };
    Ok(())
}
pub fn compare(
    client: &mut impl GenericClient,
    baseline: &[u8],
    expected: &str,
) -> Result<(), &'static str> {
    check_pin(baseline, expected)?;
    if snapshot(client)? != baseline {
        return Err("SECURITY_CATALOG_MISMATCH");
    };
    Ok(())
}
