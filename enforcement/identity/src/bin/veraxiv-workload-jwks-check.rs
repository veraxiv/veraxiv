//! Public-key format admission only. This does not install trust, enroll a
//! principal, verify a workload assertion or grant execution permission.
use std::io::{Read, Write};
use veraxiv_identity::verification::KeySet;

const ACCEPTED: &[u8] = b"{\"schema_version\":\"1.0\",\"validated\":true,\"authority\":\"NONE\"}\n";
fn check(input: impl Read, mut output: impl Write) -> Result<(), ()> {
    let mut raw = Vec::new();
    input.take(65_537).read_to_end(&mut raw).map_err(|_| ())?;
    if raw.is_empty() || raw.len() > 65_536 {
        return Err(());
    }
    KeySet::from_jwks(&raw).map_err(|_| ())?;
    output.write_all(ACCEPTED).map_err(|_| ())
}
fn main() {
    if std::env::args_os().len() != 1
        || check(std::io::stdin().lock(), std::io::stdout().lock()).is_err()
    {
        eprintln!("WORKLOAD_JWKS_INVALID");
        std::process::exit(1);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde_json::{Value, json};
    fn key(kid: &str) -> Value {
        json!({"kty":"RSA","alg":"RS256","use":"sig","kid":kid,"n":URL_SAFE_NO_PAD.encode([0xabu8;256]),"e":"AQAB"})
    }
    fn refusal(raw: &[u8]) {
        let mut out = Vec::new();
        assert!(check(raw, &mut out).is_err());
        assert!(out.is_empty());
    }
    #[test]
    fn public_overlap_keys_are_admitted_without_identity_or_permission() {
        let raw = json!({"keys":[key("old-key"),key("new-key")]}).to_string();
        let mut out = Vec::new();
        check(raw.as_bytes(), &mut out).unwrap();
        assert_eq!(out, ACCEPTED);
    }
    #[test]
    fn private_fields_and_remote_key_indirections_refuse() {
        for field in ["d", "p", "q", "jku", "x5u", "x5c"] {
            let mut value = key("key-1");
            value[field] = json!("private-or-remote");
            refusal(json!({"keys":[value]}).to_string().as_bytes());
        }
    }
    #[test]
    fn duplicate_key_ids_empty_and_weak_keys_refuse() {
        refusal(
            json!({"keys":[key("key-1"),key("key-1")]})
                .to_string()
                .as_bytes(),
        );
        refusal(br#"{"keys":[]}"#);
        let mut weak = key("key-1");
        weak["n"] = json!(URL_SAFE_NO_PAD.encode([0xabu8; 128]));
        refusal(json!({"keys":[weak]}).to_string().as_bytes());
    }
    #[test]
    fn duplicate_json_and_trailing_values_refuse_without_output() {
        refusal(br#"{"keys":[],"keys":[]}"#);
        refusal(format!("{} {{}}", json!({"keys":[key("key-1")]})).as_bytes());
        refusal(b"not-json");
    }
    #[test]
    fn oversized_input_and_non_signing_algorithm_refuse() {
        refusal(&vec![b' '; 65_537]);
        let mut value = key("key-1");
        value["alg"] = json!("HS256");
        refusal(json!({"keys":[value]}).to_string().as_bytes());
    }
}
