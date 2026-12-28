//! Closed local execution profiles. Authority never expands on restart.
use super::*;

pub fn postgres() -> Result<bool> {
    match env::var("VERAXIV_LOCAL_TARGET_PROFILE").as_deref() {
        Err(env::VarError::NotPresent)
        | Ok("conformance")
        | Ok("application-secret-disposable") => Ok(false),
        Ok("postgres-disposable") => Ok(true),
        _ => Err("UNSUPPORTED_LOCAL_TARGET_PROFILE".into()),
    }
}

pub fn scope(database: bool) -> Value {
    if database {
        json!({
            "actions": ["database.write"],
            "resources": ["app.sessions"],
            "tasks": ["local-product-task"],
            "environments": ["sandbox"],
            "constraints": []
        })
    } else {
        json!({
            "actions": ["local.conformance"],
            "resources": ["local-conformance-target"],
            "tasks": ["local-product-task"],
            "environments": ["sandbox"],
            "constraints": []
        })
    }
}

pub fn configured_scope() -> Result<Value> {
    if let Some(profile) = application_secret_profile::load()? {
        application_secret_profile::scope(&profile)
    } else {
        Ok(scope(postgres()?))
    }
}

pub fn same_scope(object: &Value, expected: &Value) -> Result<()> {
    if &object["scope"] != expected {
        return Err("LOCAL_TARGET_SCOPE_CONFLICT_USE_SEPARATE_PROJECT".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postgres_grant_excludes_drop() {
        assert_eq!(scope(true)["actions"], json!(["database.write"]));
    }

    #[test]
    fn postgres_grant_has_exact_table() {
        assert_eq!(scope(true)["resources"], json!(["app.sessions"]));
    }

    #[test]
    fn original_profile_retained() {
        assert_eq!(scope(false)["actions"], json!(["local.conformance"]));
    }

    #[test]
    fn existing_authority_cannot_expand() {
        assert!(same_scope(&json!({"scope": scope(false)}), &scope(true)).is_err());
    }

    #[test]
    fn same_scope_can_restart() {
        assert!(same_scope(&json!({"scope": scope(true)}), &scope(true)).is_ok());
    }

    #[test]
    fn altered_scope_is_refused() {
        let mut value = scope(true);
        value["resources"] = json!(["*"]);
        assert!(same_scope(&json!({"scope": value}), &scope(true)).is_err());
    }
}
