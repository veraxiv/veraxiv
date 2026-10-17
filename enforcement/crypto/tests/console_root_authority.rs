use chrono::{SecondsFormat, TimeZone, Utc};
use serde_json::{Value, json};
use veraxiv_crypto::{
    Algorithm, TrustedKey,
    console_ownership::{Acceptance, Proposal},
    console_ownership_witness::{self as ownership, Change},
    console_root_authority as authority,
    console_root_witness::{self as bootstrap, Request},
};
fn now() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 10, 12, 0, 0, 0).unwrap()
}
fn date(offset: i64) -> String {
    (now() + chrono::Duration::seconds(offset)).to_rfc3339_opts(SecondsFormat::Millis, true)
}
fn raw(value: &Value) -> Vec<u8> {
    veraxiv_crypto::canonicalize_value(value).unwrap()
}
fn key(kind: &str, seed: &[u8; 32]) -> TrustedKey {
    TrustedKey {
        tenant_id: "tenant-a".into(),
        issuer: "private-roots".into(),
        kind: kind.into(),
        key_id: kind.into(),
        algorithm: Algorithm::Ed25519,
        public_key: ed25519_dalek::SigningKey::from_bytes(seed)
            .verifying_key()
            .as_bytes()
            .to_vec(),
        not_before: now() - chrono::Duration::days(1),
        not_after: now() + chrono::Duration::days(1),
        retired_at: None,
        invalid_from: None,
        entire_history_invalid: false,
    }
}
fn fixture() -> (Value, Vec<TrustedKey>, [u8; 32]) {
    let seed = [71; 32];
    let root_key = key(bootstrap::KIND, &seed);
    let transfer_seed = [72; 32];
    let transfer_key = key(ownership::KIND, &transfer_seed);
    let request = Request {
        schema_version: "1.0".into(),
        tenant_id: "tenant-a".into(),
        principal_id: "human-original".into(),
        expected_generation: 2,
        idempotency_key: "initial-root".into(),
    };
    let request_digest = veraxiv_crypto::raw_digest(&raw(&serde_json::to_value(&request).unwrap()));
    let witness = bootstrap::Witness {
        schema_version: "1.0".into(),
        kind: bootstrap::KIND.into(),
        tenant_id: "tenant-a".into(),
        issuer: root_key.issuer.clone(),
        key_id: root_key.key_id.clone(),
        algorithm: root_key.algorithm,
        issued_at: date(0),
        event_id: "bootstrap-event".into(),
        principal_id: "human-original".into(),
        organization_id: "org-original".into(),
        identity_issuer: "https://identity.example/realm".into(),
        identity_subject: "original-subject".into(),
        roles: bootstrap::ROLES
            .iter()
            .map(|role| role.to_string())
            .collect(),
        previous_generation: 2,
        identity_generation: 3,
        request_digest,
        authentication_time: date(-10),
        authentication_valid_until: date(120),
        authentication_tag: format!("sha256:{}", "a".repeat(64)),
        request,
    };
    let signed = bootstrap::WitnessSigner::from_secret_bytes(&seed, root_key.clone(), false)
        .unwrap()
        .sign(&witness, now())
        .unwrap();
    (
        serde_json::from_slice(&signed).unwrap(),
        vec![root_key, transfer_key],
        transfer_seed,
    )
}
fn transfer(
    prior: &Value,
    keys: &[TrustedKey],
    seed: &[u8; 32],
    target: &str,
    offset: i64,
) -> Value {
    let current = authority::verify(
        &raw(prior),
        "tenant-a",
        keys,
        false,
        now() + chrono::Duration::hours(1),
    )
    .unwrap();
    let signing = keys.iter().find(|key| key.kind == ownership::KIND).unwrap();
    let proposal = Proposal {
        schema_version: "1.0".into(),
        tenant_id: "tenant-a".into(),
        transfer_id: format!("transfer-{target}"),
        target_principal_id: target.into(),
        target_identity_issuer: "https://identity.example/realm".into(),
        target_identity_subject: format!("subject-{target}"),
        expected_root_ordinal: current.ordinal,
        expected_root_digest: current.digest,
        expected_generation: current.identity_generation + 2,
        idempotency_key: format!("propose-{target}"),
    };
    let digest = veraxiv_crypto::raw_digest(&raw(&serde_json::to_value(&proposal).unwrap()));
    let mut witness = ownership::Witness {
        schema_version: "1.0".into(),
        kind: ownership::KIND.into(),
        tenant_id: "tenant-a".into(),
        issuer: signing.issuer.clone(),
        key_id: signing.key_id.clone(),
        algorithm: signing.algorithm,
        issued_at: date(offset),
        event_id: format!("proposal-{target}"),
        operation: Change::Propose,
        owner_principal_id: current.principal_id,
        owner_identity_issuer: current.identity_issuer.clone(),
        owner_identity_subject: current.identity_subject.clone(),
        target_organization_id: format!("org-{target}"),
        previous_generation: proposal.expected_generation,
        identity_generation: proposal.expected_generation,
        previous_ordinal: proposal.expected_root_ordinal,
        ordinal: proposal.expected_root_ordinal,
        request_digest: digest,
        authentication_issuer: current.identity_issuer,
        authentication_subject: current.identity_subject,
        authentication_time: date(offset - 10),
        authentication_valid_until: date(offset + 120),
        authentication_tag: format!("sha256:{}", "b".repeat(64)),
        proposal,
        acceptance: None,
        approval: None,
    };
    let signer = ownership::WitnessSigner::from_secret_bytes(seed, signing.clone(), false).unwrap();
    let approval = signer
        .sign(&witness, now() + chrono::Duration::seconds(offset))
        .unwrap();
    witness.operation = Change::Accept;
    witness.ordinal += 1;
    witness.identity_generation += 1;
    witness.issued_at = date(offset + 30);
    witness.event_id = format!("accepted-{target}");
    witness.authentication_issuer = witness.proposal.target_identity_issuer.clone();
    witness.authentication_subject = witness.proposal.target_identity_subject.clone();
    witness.authentication_time = date(offset + 20);
    witness.authentication_valid_until = date(offset + 140);
    witness.approval = Some(serde_json::from_slice(&approval).unwrap());
    witness.acceptance = Some(Acceptance {
        schema_version: "1.0".into(),
        tenant_id: "tenant-a".into(),
        transfer_id: witness.proposal.transfer_id.clone(),
        expected_version: 1,
        idempotency_key: format!("accept-{target}"),
    });
    witness.request_digest = veraxiv_crypto::raw_digest(&raw(&serde_json::to_value(
        witness.acceptance.as_ref().unwrap(),
    )
    .unwrap()));
    serde_json::from_slice(
        &signer
            .sign(&witness, now() + chrono::Duration::seconds(offset + 30))
            .unwrap(),
    )
    .unwrap()
}
#[test]
fn bootstrap_and_two_signed_transitions_resolve_only_the_final_original_identity() {
    let (root, keys, seed) = fixture();
    let first = transfer(&root, &keys, &seed, "human-second", 60);
    let one = json!({"bootstrap":root,"transfers":[first]});
    let second = transfer(&one, &keys, &seed, "human-third", 180);
    let chain = json!({"bootstrap":one["bootstrap"],"transfers":[one["transfers"][0],second]});
    let current = authority::verify(
        &raw(&chain),
        "tenant-a",
        &keys,
        false,
        now() + chrono::Duration::hours(1),
    )
    .unwrap();
    assert_eq!(current.principal_id, "human-third");
    assert_eq!(current.identity_subject, "subject-human-third");
    assert_eq!(current.ordinal, 2);
    assert_eq!(current.identity_generation, 9);
    assert_eq!(current.digest, veraxiv_crypto::raw_digest(&raw(&chain)));
}
#[test]
fn a_valid_transfer_signature_for_another_predecessor_cannot_restore_an_old_root() {
    let (root, keys, seed) = fixture();
    let first = transfer(&root, &keys, &seed, "human-second", 60);
    let second = transfer(&root, &keys, &seed, "human-third", 180);
    let chain = json!({"bootstrap":root,"transfers":[first,second]});
    assert!(
        authority::verify(
            &raw(&chain),
            "tenant-a",
            &keys,
            false,
            now() + chrono::Duration::hours(1)
        )
        .is_err()
    );
}
#[test]
fn omission_reordering_duplicate_event_and_wrong_tenant_lineage_are_refused() {
    let (root, keys, seed) = fixture();
    let first = transfer(&root, &keys, &seed, "human-second", 60);
    let one = json!({"bootstrap":root,"transfers":[first]});
    let second = transfer(&one, &keys, &seed, "human-third", 180);
    for transfers in [
        json!([second.clone()]),
        json!([second.clone(), one["transfers"][0].clone()]),
        json!([one["transfers"][0].clone(), one["transfers"][0].clone()]),
    ] {
        let chain = json!({"bootstrap":one["bootstrap"],"transfers":transfers});
        assert!(
            authority::verify(
                &raw(&chain),
                "tenant-a",
                &keys,
                false,
                now() + chrono::Duration::hours(1)
            )
            .is_err()
        );
    }
    assert!(
        authority::verify(
            &raw(&one),
            "other-tenant",
            &keys,
            false,
            now() + chrono::Duration::hours(1)
        )
        .is_err()
    );
}
#[test]
fn missing_or_invalidated_ancestor_and_transfer_keys_never_fall_back_to_bootstrap() {
    let (root, keys, seed) = fixture();
    let transfer = transfer(&root, &keys, &seed, "human-second", 60);
    let chain = json!({"bootstrap":root,"transfers":[transfer]});
    assert!(
        authority::verify(
            &raw(&chain),
            "tenant-a",
            &keys[..1],
            false,
            now() + chrono::Duration::hours(1)
        )
        .is_err()
    );
    for index in [0, 1] {
        let mut bad = keys.clone();
        bad[index].entire_history_invalid = true;
        assert!(
            authority::verify(
                &raw(&chain),
                "tenant-a",
                &bad,
                false,
                now() + chrono::Duration::hours(1)
            )
            .is_err()
        );
    }
}
#[test]
fn future_transition_malformed_frame_and_excess_capacity_are_refused_without_truncation() {
    let (root, keys, seed) = fixture();
    let transfer = transfer(&root, &keys, &seed, "human-second", 60);
    let chain = json!({"bootstrap":root,"transfers":[transfer]});
    assert!(
        authority::verify(
            &raw(&chain),
            "tenant-a",
            &keys,
            false,
            now() + chrono::Duration::seconds(60)
        )
        .is_err()
    );
    let extra = json!({"bootstrap":chain["bootstrap"],"transfers":chain["transfers"],"selected_roles":["access_admin"]});
    assert!(
        authority::verify(
            &raw(&extra),
            "tenant-a",
            &keys,
            false,
            now() + chrono::Duration::hours(1)
        )
        .is_err()
    );
    let oversized =
        json!({"bootstrap":chain["bootstrap"],"transfers":vec![chain["transfers"][0].clone();65]});
    assert!(
        authority::verify(
            &raw(&oversized),
            "tenant-a",
            &keys,
            false,
            now() + chrono::Duration::hours(1)
        )
        .is_err()
    );
    assert!(authority::verify(&vec![b' '; 262145], "tenant-a", &keys, false, now()).is_err());
}
#[test]
fn operator_trust_explicitly_combines_only_bootstrap_and_ownership_public_histories() {
    let (_, keys, _) = fixture();
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let values:Vec<Value>=keys.iter().map(|key|json!({"tenant_id":key.tenant_id,"issuer":key.issuer,"kind":key.kind,"key_id":key.key_id,"algorithm":key.algorithm,"public_key":URL_SAFE_NO_PAD.encode(&key.public_key),"not_before":key.not_before,"not_after":key.not_after,"retired_at":null,"invalid_from":null,"entire_history_invalid":false})).collect();
    let config = json!({"tenant_id":"tenant-a","p256_enabled":false,"keys":values});
    assert_eq!(
        authority::parse_trust(&raw(&config), "tenant-a")
            .unwrap()
            .0
            .len(),
        2
    );
    let bootstrap_keys = authority::bootstrap_trust(&raw(&config), "tenant-a")
        .unwrap()
        .0;
    assert_eq!(bootstrap_keys.len(), 1);
    assert_eq!(bootstrap_keys[0].kind, bootstrap::KIND);
    assert_ne!(bootstrap_keys[0].public_key, keys[1].public_key);
    let mut untrusted = config.clone();
    untrusted["keys"][0]["kind"] = json!("console-access-change");
    assert!(authority::parse_trust(&raw(&untrusted), "tenant-a").is_err());
    let mut missing = config;
    missing["keys"].as_array_mut().unwrap().remove(0);
    assert!(authority::parse_trust(&raw(&missing), "tenant-a").is_err());
}

#[test]
fn append_preserves_full_ancestry_and_refuses_another_predecessor_or_proposal() {
    let (root, keys, seed) = fixture();
    let at = now() + chrono::Duration::hours(1);
    let first = transfer(&root, &keys, &seed, "human-second", 60);
    let one = authority::append(&raw(&root), &raw(&first), "tenant-a", &keys, false, at).unwrap();
    let one_value: Value = serde_json::from_slice(&one).unwrap();
    assert_eq!(one_value["bootstrap"], root);
    assert_eq!(one_value["transfers"][0], first);
    let second = transfer(&one_value, &keys, &seed, "human-third", 180);
    let two = authority::append(&one, &raw(&second), "tenant-a", &keys, false, at).unwrap();
    assert_eq!(
        authority::verify(&two, "tenant-a", &keys, false, at)
            .unwrap()
            .ordinal,
        2
    );
    let two_value: Value = serde_json::from_slice(&two).unwrap();
    assert_eq!(two_value["bootstrap"], root);
    assert_eq!(two_value["transfers"][0], first);
    assert!(authority::append(&raw(&root), &raw(&second), "tenant-a", &keys, false, at).is_err());
    assert!(authority::append(&one, &raw(&first), "tenant-a", &keys, false, at).is_err());
    assert!(
        authority::append(
            &raw(&root),
            &raw(&first["payload"]["approval"]),
            "tenant-a",
            &keys,
            false,
            at
        )
        .is_err()
    );
    assert!(
        authority::append(
            &raw(&root),
            &raw(&first),
            "another-tenant",
            &keys,
            false,
            at
        )
        .is_err()
    );
}
