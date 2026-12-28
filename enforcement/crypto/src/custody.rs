//! Hosted custody admits only an explicit workload federation profile.
use crate::{Error, Result};
use std::{
    collections::BTreeMap,
    path::{Component, Path},
};
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostedFederation {
    pub role_arn: String,
    pub token_file: String,
}
/// Record presence of ambient AWS settings without copying their secrets.
pub fn custody_environment() -> BTreeMap<String, String> {
    std::env::vars_os()
        .filter_map(|(name, value)| {
            let name = name.to_string_lossy();
            if !name.starts_with("AWS_") {
                return None;
            }
            let captured =
                if ["AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE"].contains(&name.as_ref()) {
                    value.to_str().unwrap_or_default().to_owned()
                } else {
                    String::new()
                };
            Some((name.into_owned(), captured))
        })
        .collect()
}
pub fn hosted_federation(
    hosted: bool,
    environment: &BTreeMap<String, String>,
) -> Result<Option<HostedFederation>> {
    if !hosted {
        return Ok(None);
    }
    const FORBIDDEN: &[&str] = &[
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_PROFILE",
        "AWS_DEFAULT_PROFILE",
        "AWS_CONFIG_FILE",
        "AWS_SHARED_CREDENTIALS_FILE",
        "AWS_CONTAINER_CREDENTIALS_FULL_URI",
        "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    ];
    if environment
        .keys()
        .any(|name| name.starts_with("AWS_ENDPOINT_URL") || FORBIDDEN.contains(&name.as_str()))
    {
        return Err(Error::Trust);
    }
    let role = environment.get("AWS_ROLE_ARN").ok_or(Error::Trust)?;
    let token = environment
        .get("AWS_WEB_IDENTITY_TOKEN_FILE")
        .ok_or(Error::Trust)?;
    let parts: Vec<_> = role.split(':').collect();
    if parts.len() != 6
        || parts[0] != "arn"
        || !["aws", "aws-us-gov", "aws-cn"].contains(&parts[1])
        || parts[2] != "iam"
        || !parts[3].is_empty()
        || parts[4].len() != 12
        || !parts[4].bytes().all(|b| b.is_ascii_digit())
        || !parts[5].starts_with("role/")
        || parts[5].len() <= 5
        || role.len() > 2048
        || !parts[5][5..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/+=,.@_-".contains(&b))
    {
        return Err(Error::Trust);
    }
    let path = Path::new(token);
    if !path.is_absolute()
        || !path.starts_with("/run/workload-identity")
        || path == Path::new("/run/workload-identity")
        || path
            .components()
            .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
    {
        return Err(Error::Trust);
    }
    Ok(Some(HostedFederation {
        role_arn: role.clone(),
        token_file: token.clone(),
    }))
}
#[cfg(test)]
mod tests {
    use super::*;
    fn env() -> BTreeMap<String, String> {
        BTreeMap::from([
            (
                "AWS_ROLE_ARN".into(),
                "arn:aws:iam::123456789012:role/veraxiv/custodian".into(),
            ),
            (
                "AWS_WEB_IDENTITY_TOKEN_FILE".into(),
                "/run/workload-identity/token".into(),
            ),
        ])
    }
    #[test]
    fn hosted_custody_accepts_only_explicit_projected_role_and_path() {
        let value = hosted_federation(true, &env()).unwrap().unwrap();
        assert_eq!(
            value.role_arn,
            "arn:aws:iam::123456789012:role/veraxiv/custodian"
        );
        assert_eq!(value.token_file, "/run/workload-identity/token");
    }
    #[test]
    fn hosted_custody_rejects_ambient_keys_profiles_and_container_credentials() {
        for name in [
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "AWS_PROFILE",
            "AWS_DEFAULT_PROFILE",
            "AWS_CONFIG_FILE",
            "AWS_SHARED_CREDENTIALS_FILE",
            "AWS_CONTAINER_CREDENTIALS_FULL_URI",
            "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
        ] {
            let mut values = env();
            values.insert(name.into(), "synthetic-sentinel".into());
            assert!(hosted_federation(true, &values).is_err());
        }
    }
    #[test]
    fn hosted_custody_rejects_every_endpoint_override_prefix() {
        for name in [
            "AWS_ENDPOINT_URL",
            "AWS_ENDPOINT_URL_KMS",
            "AWS_ENDPOINT_URL_STS",
            "AWS_ENDPOINT_URL_CUSTOM",
        ] {
            let mut values = env();
            values.insert(name.into(), "https://foreign.invalid".into());
            assert!(hosted_federation(true, &values).is_err());
        }
    }
    #[test]
    fn hosted_custody_missing_role_invalid_account_or_unprojected_token_refuses() {
        let mut missing = env();
        missing.remove("AWS_ROLE_ARN");
        assert!(hosted_federation(true, &missing).is_err());
        for role in [
            "arn:aws:iam::bad:role/admin",
            "arn:aws:iam::123456789012:user/admin",
            "arn:aws:iam::123456789012:role/",
            "arn:aws:iam::123456789012:role/a b",
        ] {
            let mut values = env();
            values.insert("AWS_ROLE_ARN".into(), role.into());
            assert!(hosted_federation(true, &values).is_err());
        }
        for token in [
            "token",
            "/tmp/token",
            "/run/workload-identity",
            "/run/workload-identity/../secret",
        ] {
            let mut values = env();
            values.insert("AWS_WEB_IDENTITY_TOKEN_FILE".into(), token.into());
            assert!(hosted_federation(true, &values).is_err());
        }
    }
    #[test]
    fn hosted_custody_partition_support_and_nonhosted_profile_are_explicit() {
        for partition in ["aws-us-gov", "aws-cn"] {
            let mut values = env();
            values.insert(
                "AWS_ROLE_ARN".into(),
                format!("arn:{partition}:iam::123456789012:role/custodian"),
            );
            assert!(hosted_federation(true, &values).is_ok());
        }
        assert_eq!(hosted_federation(false, &BTreeMap::new()).unwrap(), None);
    }
}
