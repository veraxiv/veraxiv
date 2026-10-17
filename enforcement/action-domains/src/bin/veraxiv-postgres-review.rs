//! Read-only, exact-payload projection. The caller must first verify the action packet.
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::{Read, Write};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    intent: Value,
    sql: String,
}
fn main() {
    let result = (|| {
        let mut bytes = Vec::new();
        std::io::stdin()
            .take(1_048_577)
            .read_to_end(&mut bytes)
            .map_err(|_| ())?;
        if bytes.len() > 1_048_576 {
            return Err(());
        }
        let input: Input = serde_json::from_slice(&bytes).map_err(|_| ())?;
        let result =
            veraxiv_action_domains::postgres_review::project_exact_sql(&input.intent, &input.sql)?;
        std::io::stdout()
            .write_all(result.to_string().as_bytes())
            .map_err(|_| ())
    })();
    if result.is_err() {
        eprintln!("POSTGRES_REVIEW_UNAVAILABLE");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unknown_input_fields_are_refused() {
        assert!(
            serde_json::from_value::<Input>(
                json!({"intent":{},"sql":"x","tenant_id":"tenant-other"})
            )
            .is_err()
        );
    }
}
