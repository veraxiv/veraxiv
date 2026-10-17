//! Exact original-SQL projection shared by read-only review and native custody.
//! This checks bytes/normalization only. It does not authenticate a reviewer,
//! select an action, read encrypted storage or grant execution authority.
use serde_json::{Value, json};

pub fn project_exact_sql(a: &Value, sql: &str) -> Result<Value, ()> {
    veraxiv_contracts::validate("action-intent", a).map_err(|_| ())?;
    if sql.is_empty()
        || sql.len() > 16_384
        || a["normalizer_id"] != "postgres-destructive-sql"
        || a["normalizer_version"] != "1.0"
        || a["resource"]["provider"] != "postgres"
        || a["resource"]["type"] != "database_table"
    {
        return Err(());
    }
    let r = &a["resource"];
    let p = &a["parameters"];
    let c = crate::compile_postgres_sql(
        &sql,
        r["database"].as_str().ok_or(())?,
        r["environment"].as_str().ok_or(())?,
        p["target_state_digest"].as_str().ok_or(())?,
    )
    .map_err(|_| ())?;
    let n = &c.normalized;
    if a["action_type"] != n.action_type
        || p["operation"] != n.operation
        || p["request_digest"] != n.request_digest
        || p["predicate_digest"].as_str() != n.predicate_digest.as_deref()
        || c.table
            != format!(
                "{}.{}",
                r["schema"].as_str().ok_or(())?,
                r["table"].as_str().ok_or(())?
            )
        || r["id"] != c.table
    {
        return Err(());
    }
    Ok(
        json!({"verification":"EXACT_SQL_AND_NORMALIZATION_VERIFIED","authorization":"NONE",
        "action_id":a["action_id"],"request_digest":n.request_digest,"predicate_digest":n.predicate_digest,
        "operation":n.operation,"database":r["database"],"environment":r["environment"],
        "table":c.table,"statement":c.command,"predicate":c.predicate_sql}),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    struct Input {
        intent: Value,
        sql: String,
    }
    fn project(input: Input) -> Result<Value, ()> {
        project_exact_sql(&input.intent, &input.sql)
    }
    fn input(sql: &str) -> Input {
        let n = crate::compile_postgres_sql(
            sql,
            "prod",
            "production",
            &format!("sha256:{}", "c".repeat(64)),
        )
        .unwrap()
        .normalized;
        let mut p = json!({"operation":n.operation,"request_digest":n.request_digest,"target_state_digest":n.target_state_digest});
        if let Some(d) = n.predicate_digest {
            p["predicate_digest"] = json!(d);
        }
        Input {
            sql: sql.into(),
            intent: json!({"schema_version":"1.0","kind":"action-intent","tenant_id":"tenant-a","organization_id":"org-a","principal_id":"principal-a","action_id":"action-a","delegation_chain":[{"id":"grant-a","digest":format!("sha256:{}","a".repeat(64))}],"task_refs":[],"artifact_refs":[],"context_refs":[],"idempotency_key":"key-a","created_at":"2026-10-07T00:00:00.000Z","expires_at":"2026-10-07T00:05:00.000Z","action_type":n.action_type,"normalizer_id":"postgres-destructive-sql","normalizer_version":"1.0","resource":{"provider":"postgres","type":"database_table","id":"app.sessions","database":"prod","schema":"app","table":"sessions","environment":"production"},"parameters":p}),
        }
    }
    #[test]
    fn exact_delete_displays_predicate_without_authority() {
        let p = project(input("DELETE FROM app.sessions WHERE id = 1")).unwrap();
        assert_eq!(p["predicate"], "id = 1");
        assert_eq!(p["authorization"], "NONE");
    }
    #[test]
    fn changed_sql_is_refused() {
        let mut i = input("DELETE FROM app.sessions WHERE id = 1");
        i.sql = "DELETE FROM app.sessions WHERE id = 2".into();
        assert!(project(i).is_err());
    }
    #[test]
    fn changed_table_is_refused() {
        let mut i = input("DELETE FROM app.sessions WHERE id = 1");
        i.intent["resource"]["table"] = json!("users");
        assert!(project(i).is_err());
    }
    #[test]
    fn changed_predicate_hash_is_refused() {
        let mut i = input("DELETE FROM app.sessions WHERE id = 1");
        i.intent["parameters"]["predicate_digest"] = json!(format!("sha256:{}", "a".repeat(64)));
        assert!(project(i).is_err());
    }
    #[test]
    fn drop_is_explicitly_whole_table() {
        let p = project(input("DROP TABLE app.sessions")).unwrap();
        assert!(p["predicate"].is_null());
        assert_eq!(p["operation"], "drop_table");
    }
    #[test]
    fn multiple_statements_are_refused() {
        let mut i = input("DELETE FROM app.sessions WHERE id = 1");
        i.sql.push_str("; DROP TABLE app.sessions");
        assert!(project(i).is_err());
    }
    #[test]
    fn changed_operation_is_refused() {
        let mut i = input("DELETE FROM app.sessions WHERE id = 1");
        i.intent["action_type"] = json!("database.delete");
        assert!(project(i).is_err());
    }
}
