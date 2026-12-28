//! Delegation facts, never execution permissions. Current state and atomic use
//! ledgers share T02's PostgreSQL transaction and revocation ordering.
use chrono::{DateTime, Utc};
use serde_json::Value;
mod scope;
pub mod service;
pub mod store;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Configuration,
    Malformed,
    Signature,
    Missing,
    Scope,
    Depth,
    Expired,
    Revoked,
    Exhausted,
    Stale,
    Conflict,
    Replay,
    Unsupported,
    Storage,
    Identity,
    Forbidden,
    Clock,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;
impl From<veraxiv_identity::Error> for Error {
    fn from(e: veraxiv_identity::Error) -> Self {
        use veraxiv_identity::Error as I;
        match e {
            I::Storage => Self::Storage,
            I::Conflict => Self::Conflict,
            I::NotFound => Self::Missing,
            I::Forbidden => Self::Forbidden,
            I::Clock => Self::Clock,
            _ => Self::Identity,
        }
    }
}
impl From<postgres::Error> for Error {
    fn from(e: postgres::Error) -> Self {
        if e.code()
            .is_some_and(|c| ["23505", "23503", "23514"].contains(&c.code()))
        {
            Self::Conflict
        } else {
            Self::Storage
        }
    }
}
pub(crate) fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str().ok_or(Error::Malformed)
}
pub(crate) fn integer(v: &Value, k: &str) -> Result<i64> {
    v[k].as_i64().ok_or(Error::Malformed)
}
pub(crate) fn time(v: &Value, k: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(text(v, k)?)
        .map(|t| t.with_timezone(&Utc))
        .map_err(|_| Error::Malformed)
}
pub(crate) fn validate(schema: &str, v: &Value) -> Result<()> {
    let selected=if v["schema_version"]=="2.0" && schema.starts_with("delegation-"){
        format!("generic-{schema}")
    }else{schema.to_owned()};
    veraxiv_contracts::validate(&selected, v).map_err(|_| Error::Malformed)
}
pub(crate) fn digest(kind: &str, v: &Value) -> Result<String> {
    let raw=serde_json::to_vec(v).map_err(|_|Error::Malformed)?;
    (if v["schema_version"]=="2.0"{veraxiv_crypto::object_digest_v2(kind,&raw)}else{veraxiv_crypto::object_digest(kind,&raw)})
        .map_err(|_| Error::Malformed)
}
pub(crate) fn now() -> DateTime<Utc> {
    let n = Utc::now();
    DateTime::from_timestamp_millis(n.timestamp_millis()).expect("current timestamp")
}
pub(crate) fn instant(t: DateTime<Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}
pub(crate) fn active(v: &Value, n: DateTime<Utc>) -> Result<()> {
    if n < time(v, "not_before")? || n >= time(v, "expires_at")? {
        return Err(Error::Expired);
    }
    if v.get("issued_at").is_some() && time(v, "issued_at")? > n {
        return Err(Error::Expired);
    }
    Ok(())
}

pub(crate) fn narrows(child: &Value, parent: &Value) -> Result<()> {
    if !scope::Scope::parse(&child["scope"])?.narrows(&scope::Scope::parse(&parent["scope"])?) {
        return Err(Error::Scope);
    }
    if time(child, "not_before")? < time(parent, "not_before")?
        || time(child, "expires_at")? > time(parent, "expires_at")?
        || integer(child, "max_uses")?
            > scope::Scope::parse(&parent["scope"])?.cap(integer(parent, "max_uses")?)?
    {
        return Err(Error::Scope);
    }
    let depth = integer(parent, "max_depth")?;
    if parent["allow_redelegation"] != true || depth == 0 || integer(child, "max_depth")? >= depth {
        return Err(Error::Depth);
    }
    Ok(())
}

#[cfg(test)]
mod schema_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn iam_action_facts_require_the_full_normalized_grant_scope() {
        let mut facts = json!({
            "schema_version":"1.0", "action_id":"action-1",
            "action_digest":format!("sha256:{}", "a".repeat(64)),
            "action_type":"iam.role.grant", "resource_id":"deployer",
            "environment":"sandbox", "task_ids":["release-1"]
        });
        assert_eq!(
            validate("delegation-action-facts", &facts),
            Err(Error::Malformed)
        );
        facts["iam_role_arn"] = json!("arn:aws:iam::123456789012:role/deployer");
        facts["iam_principal_arn"] = json!("arn:aws:iam::123456789012:user/agent");
        facts["iam_permissions"] = json!(["s3:GetObject"]);
        facts["iam_resource_arns"] = json!(["arn:aws:s3:::releases/build?.tar"]);
        assert_eq!(validate("delegation-action-facts", &facts), Ok(()));
    }
}

#[cfg(test)]
mod custody_tests;

#[cfg(test)]
mod generic_scope_tests;

pub mod generic_scope;
#[cfg(test)]
mod generic_effect_limit_tests;
