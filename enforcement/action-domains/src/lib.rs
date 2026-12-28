//! Canonical, consequence-aware normalization for high-impact action domains.
//!
//! This crate does not authorize, execute, or observe target changes. It turns
//! an explicitly supported request into bounded policy facts; unsupported or
//! ambiguous input fails closed.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlparser::{
    ast::{
        Delete, Expr, FromTable, ObjectName, ObjectNamePart, ObjectType, Statement, TableFactor,
    },
    dialect::PostgreSqlDialect,
    parser::Parser,
};
use std::collections::BTreeMap;
use std::fmt;

pub mod kubernetes;
pub mod application_secret;
pub mod postgres_review;
pub mod github_release;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidIdentity,
    InvalidPermission,
    InvalidScope,
    InvalidSql,
    UnsupportedSql,
    UnboundedMutation,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RiskTier {
    R0,
    R1,
    R2,
    R3,
    R4,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IamRoleGrant {
    pub principal_arn: String,
    pub role_arn: String,
    pub permissions: Vec<String>,
    pub resource_arns: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NormalizedMutation {
    pub action_type: String,
    pub resource: String,
    pub operation: String,
    pub scope: Vec<String>,
    pub risk_tier: RiskTier,
    pub request_digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_state_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub predicate_digest: Option<String>,
    pub requires_target_readback: bool,
    pub requires_fresh_target_evidence: bool,
    pub requires_human_approval: bool,
}

fn digest(raw: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(raw)))
}

/// Returns the immutable delegation-scope identifier for the exact typed
/// target. Older/local action variants carry an explicit registry `id`;
/// Cloud Run and GitHub variants use typed resource objects without one, so
/// derive a stable, domain-separated ID from every target-identity field.
/// This binds grants to a specific service or pull request without treating
/// project/repository names as prefixes or accepting caller-selected aliases.
pub fn delegation_resource_id(action_type: &str, resource: &Value) -> Result<String> {
	if action_type == "code.release" {return github_release::ReleaseTagTarget::from_resource(resource)?.resource_id();}
	if action_type == "secret.read" {return application_secret::resource_id(resource);}
	if action_type == "kubernetes.deployment.image.update" {
		return kubernetes::resource_id(resource);
	}
    if let Some(id) = resource.get("id").and_then(Value::as_str) {
        if !id.is_empty()
            && id.len() <= 128
            && id.as_bytes()[0].is_ascii_alphanumeric()
            && id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
        {
            return Ok(id.to_owned());
        }
        return Err(Error::InvalidScope);
    }

    let (prefix, identity, domain) = match action_type {
        "deploy.promote" | "deploy.rollback" | "cloud.resource.delete" | "deploy.create"
            if resource["provider"] == "gcp" && resource["type"] == "cloud_run_service" =>
        {
            let project = resource["project"].as_str().ok_or(Error::InvalidScope)?;
            let region = resource["region"].as_str().ok_or(Error::InvalidScope)?;
            let service = resource["service"].as_str().ok_or(Error::InvalidScope)?;
            let environment = resource["environment"]
                .as_str()
                .ok_or(Error::InvalidScope)?;
            if [project, region, service, environment].contains(&"") {
                return Err(Error::InvalidScope);
            }
            let identity = BTreeMap::from([
                ("provider".to_owned(), json!("gcp")),
                ("type".to_owned(), json!("cloud_run_service")),
                ("project".to_owned(), json!(project)),
                ("region".to_owned(), json!(region)),
                ("service".to_owned(), json!(service)),
                ("environment".to_owned(), json!(environment)),
            ]);
            (
                "gcp-cloud-run",
                identity,
                b"veraxiv:delegation-resource:gcp-cloud-run:v1\0".as_slice(),
            )
        }
        "code.merge" if resource["provider"] == "github" && resource["type"] == "pull_request" => {
            let owner = resource["owner"].as_str().ok_or(Error::InvalidScope)?;
            let repository = resource["repository"].as_str().ok_or(Error::InvalidScope)?;
            let pr_number = resource["pr_number"].as_u64().ok_or(Error::InvalidScope)?;
            let base_branch = resource["base_branch"]
                .as_str()
                .ok_or(Error::InvalidScope)?;
            if owner.is_empty() || repository.is_empty() || base_branch.is_empty() || pr_number == 0
            {
                return Err(Error::InvalidScope);
            }
            let identity = BTreeMap::from([
                ("provider".to_owned(), json!("github")),
                ("type".to_owned(), json!("pull_request")),
                ("owner".to_owned(), json!(owner)),
                ("repository".to_owned(), json!(repository)),
                ("pr_number".to_owned(), json!(pr_number)),
                ("base_branch".to_owned(), json!(base_branch)),
            ]);
            (
                "github-pull-request",
                identity,
                b"veraxiv:delegation-resource:github-pull-request:v1\0".as_slice(),
            )
        }
        "artifact.publish"
            if resource["provider"] == "azure" && resource["type"] == "blob_container" =>
        {
            let account = resource["account"].as_str().ok_or(Error::InvalidScope)?;
            let container = resource["container"].as_str().ok_or(Error::InvalidScope)?;
            let environment = resource["environment"]
                .as_str()
                .ok_or(Error::InvalidScope)?;
            if account.is_empty() || container.is_empty() || environment.is_empty() {
                return Err(Error::InvalidScope);
            }
            let identity = BTreeMap::from([
                ("provider".to_owned(), json!("azure")),
                ("type".to_owned(), json!("blob_container")),
                ("account".to_owned(), json!(account)),
                ("container".to_owned(), json!(container)),
                ("environment".to_owned(), json!(environment)),
            ]);
            (
                "azure-blob-container",
                identity,
                b"veraxiv:delegation-resource:azure-blob-container:v1\0".as_slice(),
            )
        }
        _ => return Err(Error::InvalidScope),
    };
    let canonical = serde_json::to_vec(&identity).map_err(|_| Error::InvalidScope)?;
    let mut bytes = Vec::with_capacity(domain.len() + canonical.len());
    bytes.extend_from_slice(domain);
    bytes.extend_from_slice(&canonical);
    let digest = digest(&bytes);
    Ok(format!("{prefix}:{digest}"))
}

fn valid_digest(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
fn arn<'a>(value: &'a str, service: &str, resource_kind: &str) -> Option<&'a str> {
    let mut parts = value.splitn(6, ':');
    let (prefix, partition, actual_service, region, account, resource) = (
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
    );
    if prefix != "arn"
        || !matches!(partition, "aws" | "aws-us-gov" | "aws-cn")
        || actual_service != service
        || !region.is_empty()
        || account.len() != 12
        || !account.bytes().all(|c| c.is_ascii_digit())
        || !resource.starts_with(resource_kind)
    {
        return None;
    }
    Some(account)
}
fn valid_arn(value: &str) -> bool {
    let mut parts = value.splitn(6, ':');
    let (Some(prefix), Some(partition), Some(service), Some(region), Some(account), Some(resource)) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    prefix == "arn"
        && matches!(partition, "aws" | "aws-us-gov" | "aws-cn")
        && !service.is_empty()
        && service
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && account.len() == 12
        && account.bytes().all(|b| b.is_ascii_digit())
        && !resource.is_empty()
        && resource
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._:/*".contains(&b))
}

impl IamRoleGrant {
    pub fn normalize(&self, raw_request: &[u8]) -> Result<NormalizedMutation> {
        let principal_account = arn(&self.principal_arn, "iam", "user/")
            .or_else(|| arn(&self.principal_arn, "iam", "role/"))
            .or_else(|| arn(&self.principal_arn, "iam", "root"));
        let role_account = arn(&self.role_arn, "iam", "role/");
        if principal_account.is_none()
            || role_account.is_none()
            || self.principal_arn.contains(['*', '?'])
            || self.role_arn.contains(['*', '?'])
        {
            return Err(Error::InvalidIdentity);
        }
        if self.permissions.is_empty()
            || self.permissions.len() > 256
            || self.resource_arns.is_empty()
            || self.resource_arns.len() > 256
        {
            return Err(Error::InvalidPermission);
        }
        if self.permissions.iter().any(|p| !{
            let mut parts = p.split(':');
            match (parts.next(), parts.next(), parts.next()) {
                (Some(service), Some(action), None) => {
                    service.len() <= 64
                        && action.len() <= 128
                        && !service.is_empty()
                        && !action.is_empty()
                        && service
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                        && action
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || b"*?".contains(&c))
                }
                _ => false,
            }
        }) {
            return Err(Error::InvalidPermission);
        }
        if self
            .resource_arns
            .iter()
            .any(|r| r.len() > 2048 || !valid_arn(r))
        {
            return Err(Error::InvalidScope);
        }
        let broad = self.permissions.iter().any(|p| p.contains(['*', '?']))
            || self.resource_arns.iter().any(|r| r.contains(['*', '?']))
            || principal_account != role_account;
        let scope = std::iter::once(self.role_arn.clone())
            .chain(std::iter::once(self.principal_arn.clone()))
            .chain(self.permissions.iter().cloned())
            .chain(self.resource_arns.iter().cloned())
            .collect();
        Ok(NormalizedMutation {
            action_type: "iam.role.grant".into(),
            resource: self.role_arn.clone(),
            operation: "grant_role_permissions".into(),
            scope,
            risk_tier: if broad { RiskTier::R4 } else { RiskTier::R3 },
            request_digest: digest(raw_request),
            target_state_digest: None,
            predicate_digest: None,
            requires_target_readback: true,
            requires_fresh_target_evidence: true,
            requires_human_approval: broad,
        })
    }

    /// Bind an independently observed target state to the normalized grant. The digest is
    /// evidence for conditional execution, not authorization; policy and durable dispatch remain
    /// the authorities that decide whether the grant may execute.
    pub fn normalize_with_precondition(
        &self,
        raw_request: &[u8],
        target_state_digest: &str,
    ) -> Result<NormalizedMutation> {
        if !valid_digest(target_state_digest) {
            return Err(Error::InvalidScope);
        }
        let mut normalized = self.normalize(raw_request)?;
        normalized.target_state_digest = Some(target_state_digest.to_owned());
        Ok(normalized)
    }
}

fn object_name(name: &ObjectName) -> Result<String> {
    let parts: Vec<_> = name
        .0
        .iter()
        .map(|part| match part {
            ObjectNamePart::Identifier(id) => Ok(id.value.as_str()),
            _ => Err(Error::InvalidScope),
        })
        .collect::<Result<_>>()?;
    if parts.len() != 2
        || parts.iter().any(|part| {
            part.is_empty()
                || part.len() > 128
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'$')
        })
    {
        return Err(Error::InvalidScope);
    }
    Ok(parts.join("."))
}

fn simple_predicate(expr: &Expr, depth: usize) -> bool {
    if depth > 16 {
        return false;
    }
    match expr {
        Expr::BinaryOp { left, op, right } => {
            let operator = op.to_string();
            matches!(
                operator.as_str(),
                "=" | "<>" | "!=" | ">" | ">=" | "<" | "<="
            ) && scalar(left)
                && scalar(right)
                || (operator == "AND" || operator == "OR")
                    && simple_predicate(left, depth + 1)
                    && simple_predicate(right, depth + 1)
        }
        Expr::Nested(inner) => simple_predicate(inner, depth + 1),
        _ => false,
    }
}
fn scalar(expr: &Expr) -> bool {
    matches!(
        expr,
        Expr::Identifier(_) | Expr::CompoundIdentifier(_) | Expr::Value(_)
    )
}

fn delete_target(delete: &Delete) -> Result<(String, &Expr)> {
    let target = match &delete.from {
        FromTable::WithFromKeyword(tables) | FromTable::WithoutKeyword(tables)
            if tables.len() == 1 && tables[0].joins.is_empty() =>
        {
            match &tables[0].relation {
                TableFactor::Table {
                    name,
                    alias: None,
                    args: None,
                    with_hints,
                    version: None,
                    with_ordinality: false,
                    partitions,
                    json_path: None,
                    sample: None,
                    index_hints,
                    ..
                } if with_hints.is_empty() && partitions.is_empty() && index_hints.is_empty() => {
                    object_name(name)?
                }
                _ => return Err(Error::UnsupportedSql),
            }
        }
        _ => return Err(Error::UnsupportedSql),
    };
    if !delete.tables.is_empty()
        || delete.using.is_some()
        || delete.returning.is_some()
        || delete.output.is_some()
        || !delete.order_by.is_empty()
        || delete.limit.is_some()
        || !delete.optimizer_hints.is_empty()
    {
        return Err(Error::UnsupportedSql);
    }
    let predicate = delete.selection.as_ref().ok_or(Error::UnboundedMutation)?;
    if !simple_predicate(predicate, 0) {
        return Err(Error::UnsupportedSql);
    }
    Ok((target, predicate))
}

/// Parse exactly one PostgreSQL statement and recognize only direct table drop
/// and predicate-bounded delete. A digest binds the normalized action to the
/// exact original bytes; raw SQL is not included in the policy action.
pub fn normalize_postgres_sql(
    raw_sql: &str,
    database: &str,
    environment: &str,
    target_state_digest: &str,
) -> Result<NormalizedMutation> {
    if raw_sql.is_empty()
        || raw_sql.len() > 16_384
        || database.is_empty()
        || database.len() > 128
        || environment.is_empty()
        || environment.len() > 128
        || !valid_digest(target_state_digest)
    {
        return Err(Error::InvalidScope);
    }
    let statements =
        Parser::parse_sql(&PostgreSqlDialect {}, raw_sql).map_err(|_| Error::InvalidSql)?;
    if statements.len() != 1 {
        return Err(Error::UnsupportedSql);
    }
    let (operation, resource, scope, broad, predicate_digest) = match &statements[0] {
        Statement::Drop {
            object_type: ObjectType::Table,
            names,
            cascade: false,
            purge: false,
            temporary: false,
            ..
        } if names.len() == 1 => (
            "drop_table",
            object_name(&names[0])?,
            vec![object_name(&names[0])?],
            true,
            None,
        ),
        Statement::Delete(delete) => {
            let (table, predicate) = delete_target(delete)?;
            let predicate_text = predicate.to_string();
            if predicate_text.len() > 4096 {
                return Err(Error::InvalidSql);
            }
            (
                "delete_rows",
                table.clone(),
                vec![
                    table,
                    format!(
                        "predicate-sha256:{}",
                        hex::encode(Sha256::digest(predicate_text.as_bytes()))
                    ),
                ],
                true,
                Some(digest(predicate_text.as_bytes())),
            )
        }
        _ => return Err(Error::UnsupportedSql),
    };
    let action_type = if operation == "drop_table" {
        "database.delete"
    } else {
        "database.write"
    };
    let normalized_resource = format!("postgres/{database}/{resource}/{environment}");
    Ok(NormalizedMutation {
        action_type: action_type.into(),
        resource: normalized_resource,
        operation: operation.into(),
        scope,
        risk_tier: if broad { RiskTier::R4 } else { RiskTier::R3 },
        request_digest: digest(raw_sql.as_bytes()),
        target_state_digest: Some(target_state_digest.to_owned()),
        predicate_digest,
        requires_target_readback: true,
        requires_fresh_target_evidence: true,
        requires_human_approval: broad,
    })
}

/// A compiler output intended only for the credential-holding Postgres adapter. It is not
/// serializable, is excluded from policy facts, and is always reconstructed from a protected
/// request payload whose digest is bound by the signed action.
pub struct CompiledPostgresRequest {
    pub normalized: NormalizedMutation,
    pub command: String,
    pub table: String,
    pub predicate_sql: Option<String>,
}

pub fn compile_postgres_sql(
    raw_sql: &str,
    database: &str,
    environment: &str,
    target_state_digest: &str,
) -> Result<CompiledPostgresRequest> {
    let normalized = normalize_postgres_sql(raw_sql, database, environment, target_state_digest)?;
    let statements =
        Parser::parse_sql(&PostgreSqlDialect {}, raw_sql).map_err(|_| Error::InvalidSql)?;
    if statements.len() != 1 {
        return Err(Error::UnsupportedSql);
    }
    let (table, predicate_sql) = match &statements[0] {
        Statement::Drop { names, .. } if names.len() == 1 => (object_name(&names[0])?, None),
        Statement::Delete(delete) => {
            let (table, predicate) = delete_target(delete)?;
            (table, Some(predicate.to_string()))
        }
        _ => return Err(Error::UnsupportedSql),
    };
    let command = statements[0].to_string();
    if command.is_empty() || command.len() > 16_384 {
        return Err(Error::InvalidSql);
    }
    Ok(CompiledPostgresRequest {
        normalized,
        command,
        table,
        predicate_sql,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn delegation_resource_ids_are_stable_exact_and_domain_separated() {
        let cloudrun = json!({"provider":"gcp","type":"cloud_run_service","project":"veraxiv-test",
            "region":"us-central1","service":"api-staging","environment":"staging"});
        let cloudrun_id = delegation_resource_id("deploy.promote", &cloudrun).unwrap();
        assert_eq!(
            cloudrun_id,
            "gcp-cloud-run:sha256:2a69db33dfcd831061c44e83434383211afae49064851f425caf2d86d64fbee1"
        );
        assert!(cloudrun_id.starts_with("gcp-cloud-run:sha256:"));
        assert_eq!(cloudrun_id.len(), "gcp-cloud-run:sha256:".len() + 64);
        assert_eq!(
            delegation_resource_id("deploy.promote", &cloudrun).unwrap(),
            cloudrun_id
        );
        for (field, replacement) in [
            ("project", json!("other-project")),
            ("region", json!("us-east1")),
            ("service", json!("other-service")),
            ("environment", json!("production")),
        ] {
            let mut changed = cloudrun.clone();
            changed[field] = replacement;
            assert_ne!(
                delegation_resource_id("deploy.promote", &changed).unwrap(),
                cloudrun_id
            );
        }

        let github = json!({"provider":"github","type":"pull_request","owner":"veraxiv",
            "repository":"platform","pr_number":42,"base_branch":"main"});
        let github_id = delegation_resource_id("code.merge", &github).unwrap();
        assert!(github_id.starts_with("github-pull-request:sha256:"));
        assert_ne!(github_id, cloudrun_id);
        let mut changed_github = github.clone();
        changed_github["repository"] = json!("another-repo");
        assert_ne!(
            delegation_resource_id("code.merge", &changed_github).unwrap(),
            github_id
        );
        let azure = json!({"provider":"azure","type":"blob_container","account":"veraxivtest",
            "container":"releases","environment":"staging"});
        let azure_id = delegation_resource_id("artifact.publish", &azure).unwrap();
        assert!(azure_id.starts_with("azure-blob-container:sha256:"));
        for (field, replacement) in [
            ("account", json!("otheraccount")),
            ("container", json!("other-container")),
            ("environment", json!("production")),
        ] {
            let mut changed = azure.clone();
            changed[field] = replacement;
            assert_ne!(
                delegation_resource_id("artifact.publish", &changed).unwrap(),
                azure_id
            );
        }
        assert_eq!(
            delegation_resource_id("local.conformance", &json!({"id":"resource-a"})).unwrap(),
            "resource-a"
        );
        assert_eq!(
            delegation_resource_id(
                "deploy.promote",
                &json!({"provider":"gcp","type":"cloud_run_service"})
            ),
            Err(Error::InvalidScope)
        );
    }

    #[test]
    fn iam_grant_is_scoped_and_privilege_expansion_is_r4() {
        let request = IamRoleGrant {
            principal_arn: "arn:aws:iam::123456789012:user/agent".into(),
            role_arn: "arn:aws:iam::123456789012:role/deployer".into(),
            permissions: vec!["cloudrun:UpdateService".into()],
            resource_arns: vec!["arn:aws:cloudrun:us-central1:123456789012:service/prod".into()],
        };
        let narrow = request.normalize(b"request").unwrap();
        assert_eq!(narrow.action_type, "iam.role.grant");
        assert_eq!(narrow.risk_tier, RiskTier::R3);
        assert!(
            narrow
                .scope
                .contains(&"arn:aws:iam::123456789012:user/agent".to_string())
        );
        assert!(narrow.scope.contains(&request.role_arn));
        assert!(narrow.requires_target_readback);
        assert!(narrow.requires_fresh_target_evidence);
        assert!(!narrow.requires_human_approval);
        let broad = IamRoleGrant {
            permissions: vec!["iam:*".into()],
            ..request
        }
        .normalize(b"broad")
        .unwrap();
        assert_eq!(broad.risk_tier, RiskTier::R4);
        assert!(broad.requires_human_approval);
    }

    #[test]
    fn iam_grant_binds_fresh_target_precondition_and_exact_request_digest() {
        let request = IamRoleGrant {
            principal_arn: "arn:aws:iam::123456789012:user/agent".into(),
            role_arn: "arn:aws:iam::123456789012:role/deployer".into(),
            permissions: vec!["cloudrun:UpdateService".into()],
            resource_arns: vec!["arn:aws:cloudrun:us-central1:123456789012:service/prod".into()],
        };
        let raw = serde_json::to_vec(&request).unwrap();
        let observed = format!("sha256:{}", "e".repeat(64));
        let normalized = request
            .normalize_with_precondition(&raw, &observed)
            .unwrap();
        assert_eq!(
            normalized.target_state_digest.as_deref(),
            Some(observed.as_str())
        );
        assert_eq!(normalized.request_digest, digest(&raw));
        assert_eq!(
            request.normalize_with_precondition(&raw, "sha256:unverified"),
            Err(Error::InvalidScope)
        );
    }

    #[test]
    fn iam_grant_rejects_malformed_and_empty_scopes() {
        let request = IamRoleGrant {
            principal_arn: "arn:aws:iam::123456789012:user/agent".into(),
            role_arn: "arn:aws:iam::123456789012:role/deployer".into(),
            permissions: vec![],
            resource_arns: vec!["*".into()],
        };
        assert_eq!(request.normalize(b"x"), Err(Error::InvalidPermission));
    }

    #[test]
    fn iam_wildcard_resource_escalates_risk_and_wildcard_identity_fails_closed() {
        let request = IamRoleGrant {
            principal_arn: "arn:aws:iam::123456789012:user/agent".into(),
            role_arn: "arn:aws:iam::123456789012:role/deployer".into(),
            permissions: vec!["cloudrun:UpdateService".into()],
            resource_arns: vec!["arn:aws:cloudrun:us-central1:123456789012:service/*".into()],
        };
        let broad = request.normalize(b"wildcard-resource").unwrap();
        assert_eq!(broad.risk_tier, RiskTier::R4);
        assert!(broad.requires_human_approval);
        let forged = IamRoleGrant {
            principal_arn: "arn:aws:iam::123456789012:user/*".into(),
            ..request
        };
        assert_eq!(
            forged.normalize(b"wildcard-principal"),
            Err(Error::InvalidIdentity)
        );
    }

    #[test]
    fn postgres_drop_and_bounded_delete_normalize_without_retaining_sql() {
        let state_digest = format!("sha256:{}", "c".repeat(64));
        let drop = normalize_postgres_sql(
            "DROP TABLE app.sessions",
            "prod",
            "production",
            &state_digest,
        )
        .unwrap();
        assert_eq!(drop.action_type, "database.delete");
        assert_eq!(drop.risk_tier, RiskTier::R4);
        assert_eq!(
            drop.target_state_digest.as_deref(),
            Some(state_digest.as_str())
        );
        assert!(drop.predicate_digest.is_none());
        let delete = normalize_postgres_sql(
            "DELETE FROM app.sessions WHERE tenant_id = 't1'",
            "prod",
            "production",
            &state_digest,
        )
        .unwrap();
        assert_eq!(delete.operation, "delete_rows");
        assert_eq!(delete.risk_tier, RiskTier::R4);
        assert!(
            delete
                .predicate_digest
                .as_ref()
                .is_some_and(|value| valid_digest(value))
        );
        assert!(delete.requires_human_approval);
        assert!(!serde_json::to_string(&delete).unwrap().contains("t1"));
    }

    #[test]
    fn unsafe_ambiguous_and_unbounded_sql_fail_closed() {
        assert_eq!(
            normalize_postgres_sql(
                "DELETE FROM app.sessions",
                "prod",
                "production",
                &format!("sha256:{}", "c".repeat(64))
            ),
            Err(Error::UnboundedMutation)
        );
        assert_eq!(
            normalize_postgres_sql(
                "DELETE FROM app.sessions WHERE id = 1; DROP TABLE app.users",
                "prod",
                "production",
                &format!("sha256:{}", "c".repeat(64))
            ),
            Err(Error::UnsupportedSql)
        );
        assert_eq!(
            normalize_postgres_sql(
                "DELETE FROM app.sessions WHERE id IN (SELECT id FROM app.expired)",
                "prod",
                "production",
                &format!("sha256:{}", "c".repeat(64))
            ),
            Err(Error::UnsupportedSql)
        );
        assert_eq!(
            normalize_postgres_sql(
                "UPDATE app.users SET admin=true",
                "prod",
                "production",
                &format!("sha256:{}", "c".repeat(64))
            ),
            Err(Error::UnsupportedSql)
        );
    }

    #[test]
    fn action_catalog_accepts_typed_iam_and_destructive_database_variants() {
        let base = json!({
            "schema_version":"1.0", "kind":"action-intent", "tenant_id":"tenant-a", "organization_id":"org-a",
            "principal_id":"principal-a", "action_id":"action-a", "delegation_chain":[{"id":"grant-a","digest":format!("sha256:{}", "a".repeat(64))}],
            "task_refs":[], "artifact_refs":[], "context_refs":[], "idempotency_key":"key-a",
            "created_at":"2026-10-07T00:00:00.000Z", "expires_at":"2026-10-07T00:05:00.000Z"
        });
        let mut iam = base.clone();
        iam["action_type"] = json!("iam.role.grant");
        iam["normalizer_id"] = json!("aws-iam-role-grant");
        iam["normalizer_version"] = json!("1.0");
        iam["resource"] = json!({"provider":"aws","type":"iam_role","id":"role-deployer","role_arn":"arn:aws:iam::123456789012:role/deployer","environment":"production"});
        iam["parameters"] = json!({"principal_arn":"arn:aws:iam::123456789012:user/agent","permissions":["cloudrun:UpdateService"],"resource_arns":["arn:aws:cloudrun:us-central1:123456789012:service/prod"],"request_digest":format!("sha256:{}", "b".repeat(64)),"target_state_digest":format!("sha256:{}", "c".repeat(64))});
        assert!(
            veraxiv_contracts::validate("action-intent", &iam).is_ok(),
            "{:?}",
            veraxiv_contracts::validate("action-intent", &iam)
        );
        let mut drop = base;
        drop["action_type"] = json!("database.delete");
        drop["normalizer_id"] = json!("postgres-destructive-sql");
        drop["normalizer_version"] = json!("1.0");
        drop["resource"] = json!({"provider":"postgres","type":"database_table","id":"app.sessions","database":"prod","schema":"app","table":"sessions","environment":"production"});
        drop["parameters"] = json!({"operation":"drop_table","request_digest":format!("sha256:{}", "b".repeat(64)), "target_state_digest":format!("sha256:{}", "c".repeat(64))});
        assert!(veraxiv_contracts::validate("action-intent", &drop).is_ok());
        drop["parameters"]["raw_sql"] = json!("DROP TABLE app.sessions");
        assert!(veraxiv_contracts::validate("action-intent", &drop).is_err());
    }
}

pub mod generic;
