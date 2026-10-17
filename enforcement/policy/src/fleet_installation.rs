//! An actual verified and started local policy engine may emit a bounded
//! installation observation. This is telemetry, never an execution permit.
use crate::{
    PolicyError, PolicyResult, PolicyRuntime, Result, VerifiedBundle, random_token,
    verify_policy_activation,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use std::path::Path;
use veraxiv_crypto::{
    TrustedKey,
    fleet_policy_installation::{Witness, WitnessSigner},
};
/// Original distribution identity facts. Native ingestion independently binds
/// them to current enrollment and a fresh one-use submission assertion.
pub struct InstallationSubject {
    pub tenant_id: String,
    pub organization_id: String,
    pub principal_id: String,
    pub agent_id: String,
    pub instance_id: String,
    pub credential_id: String,
    pub identity_generation: u64,
    pub valid_until: DateTime<Utc>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeSubjectPins {
    pub tenant_id: String,
    pub organization_id: String,
    pub principal_id: String,
    pub agent_id: String,
    pub instance_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallationContext {
    organization_id: String,
    credential_id: String,
    identity_generation: u64,
    valid_until: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleArtifact {
    path: String,
    source_base64url: String,
    content_digest: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Distribution {
    schema_version: String,
    tenant_id: String,
    principal_id: String,
    agent_id: String,
    agent_instance_id: String,
    bundle: String,
    digest: String,
    activation: String,
    generation: u64,
    rule_artifacts: Vec<RuleArtifact>,
    installation_context: InstallationContext,
}
fn decoded(value: &str, limit: usize) -> Result<Vec<u8>> {
    if value.len() > limit.saturating_mul(4) / 3 + 4 {
        return Err(PolicyError::Bundle);
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| PolicyError::Bundle)?;
    if bytes.len() > limit || URL_SAFE_NO_PAD.encode(&bytes) != value {
        return Err(PolicyError::Bundle);
    }
    Ok(bytes)
}
fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._:-".contains(&byte))
}
pub struct InstalledPolicyRuntime {
    bundle: VerifiedBundle,
    runtime: PolicyRuntime,
    activation_digest: String,
}
impl InstalledPolicyRuntime {
    /// No source URL, supplied trust key or claimed role is admitted. Exact
    /// signed artifact paths/hashes and activation precede actual engine start.
    pub fn from_distribution(
        raw: &[u8],
        pins: &RuntimeSubjectPins,
        bundle_keys: &[TrustedKey],
        activation_keys: &[TrustedKey],
        p256: bool,
        opa_binary: Option<&Path>,
        private_dir: Option<&Path>,
        now: DateTime<Utc>,
    ) -> Result<(Self, InstallationSubject)> {
        if raw.len() > 4_194_304 {
            return Err(PolicyError::Bundle);
        }
        let packet: Distribution =
            serde_json::from_value(veraxiv_crypto::parse(raw).map_err(|_| PolicyError::Bundle)?)
                .map_err(|_| PolicyError::Bundle)?;
        if packet.schema_version != "1.0"
            || packet.tenant_id != pins.tenant_id
            || packet.principal_id != pins.principal_id
            || packet.agent_id != pins.agent_id
            || packet.agent_instance_id != pins.instance_id
            || packet.installation_context.organization_id != pins.organization_id
            || packet.generation == 0
            || packet.installation_context.identity_generation == 0
            || packet.installation_context.identity_generation > 9_007_199_254_740_991
            || packet.rule_artifacts.is_empty()
            || packet.rule_artifacts.len() > 1024
        {
            return Err(PolicyError::Bundle);
        }
        if ![
            &packet.tenant_id,
            &packet.principal_id,
            &packet.agent_id,
            &packet.agent_instance_id,
            &packet.installation_context.organization_id,
            &packet.installation_context.credential_id,
        ]
        .iter()
        .all(|value| identifier(value))
        {
            return Err(PolicyError::Bundle);
        }
        let valid_until = DateTime::parse_from_rfc3339(&packet.installation_context.valid_until)
            .map_err(|_| PolicyError::Bundle)?
            .with_timezone(&Utc);
        if valid_until <= now {
            return Err(PolicyError::Bundle);
        }
        let envelope = decoded(&packet.bundle, 1_048_576)?;
        let activation = decoded(&packet.activation, 262_144)?;
        let mut sources = Vec::new();
        let mut length = 0usize;
        for artifact in packet.rule_artifacts {
            let bytes = decoded(&artifact.source_base64url, 1_048_576)?;
            length = length.checked_add(bytes.len()).ok_or(PolicyError::Rule)?;
            if length > 2_097_152 || veraxiv_crypto::raw_digest(&bytes) != artifact.content_digest {
                return Err(PolicyError::Rule);
            }
            sources.push((artifact.path, bytes));
        }
        let bundle = VerifiedBundle::load_from_sources(
            &envelope,
            &sources,
            &pins.tenant_id,
            bundle_keys,
            packet.generation,
            p256,
        )?;
        if bundle.digest() != packet.digest {
            return Err(PolicyError::Bundle);
        }
        let installed = Self::start(
            bundle,
            &activation,
            activation_keys,
            p256,
            opa_binary,
            private_dir,
        )?;
        let subject = InstallationSubject {
            tenant_id: packet.tenant_id,
            organization_id: packet.installation_context.organization_id,
            principal_id: packet.principal_id,
            agent_id: packet.agent_id,
            instance_id: packet.agent_instance_id,
            credential_id: packet.installation_context.credential_id,
            identity_generation: packet.installation_context.identity_generation,
            valid_until,
        };
        Ok((installed, subject))
    }
    pub fn start(
        bundle: VerifiedBundle,
        activation: &[u8],
        activation_keys: &[TrustedKey],
        p256: bool,
        opa_binary: Option<&Path>,
        private_dir: Option<&Path>,
    ) -> Result<Self> {
        verify_policy_activation(
            activation,
            bundle.tenant_id(),
            bundle.digest(),
            bundle.activation_generation(),
            activation_keys,
            p256,
        )?;
        let runtime = PolicyRuntime::start(&bundle, opa_binary, private_dir)?;
        Ok(Self {
            bundle,
            runtime,
            activation_digest: veraxiv_crypto::raw_digest(activation),
        })
    }
    pub fn evaluate(&self, input: &serde_json::Value) -> Result<PolicyResult> {
        self.runtime.evaluate(input)
    }
    pub fn signed_observation(
        &self,
        subject: &InstallationSubject,
        signer: &WitnessSigner,
        now: DateTime<Utc>,
    ) -> Result<Vec<u8>> {
        let key = signer.trusted_key();
        if subject.tenant_id != self.bundle.tenant_id()
            || key.tenant_id != subject.tenant_id
            || subject.valid_until <= now
            || now.timestamp_subsec_nanos() != 0
        {
            return Err(PolicyError::Bundle);
        }
        let deadline = subject.valid_until.min(
            now.checked_add_signed(chrono::Duration::seconds(300))
                .ok_or(PolicyError::Bundle)?,
        );
        let witness = Witness {
            schema_version: "1.0".into(),
            kind: veraxiv_crypto::fleet_policy_installation::KIND.into(),
            tenant_id: subject.tenant_id.clone(),
            issuer: key.issuer.clone(),
            key_id: key.key_id.clone(),
            algorithm: key.algorithm,
            issued_at: now.to_rfc3339_opts(SecondsFormat::Millis, true),
            event_id: format!("install-{}", random_token()?),
            organization_id: subject.organization_id.clone(),
            principal_id: subject.principal_id.clone(),
            agent_id: subject.agent_id.clone(),
            instance_id: subject.instance_id.clone(),
            credential_id: subject.credential_id.clone(),
            identity_generation: subject.identity_generation,
            policy_digest: self.bundle.digest().into(),
            policy_generation: self.bundle.activation_generation(),
            activation_digest: self.activation_digest.clone(),
            status: "INSTALLED".into(),
            reason_code: "NONE".into(),
            valid_until: deadline.to_rfc3339_opts(SecondsFormat::Millis, true),
        };
        signer.sign(&witness, now).map_err(|_| PolicyError::Bundle)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CEDAR_LANGUAGE_VERSION, CEDAR_VERSION};
    use veraxiv_crypto::LocalSigner;
    use ed25519_dalek::SigningKey;
    use serde_json::json;
    use veraxiv_crypto::{Algorithm, LocalSecret};
    fn now() -> DateTime<Utc> {
        DateTime::from_timestamp(Utc::now().timestamp(), 0).unwrap()
    }
    fn key(seed: u8, kind: &str, issuer: &str) -> TrustedKey {
        TrustedKey {
            tenant_id: "tenant-a".into(),
            issuer: issuer.into(),
            kind: kind.into(),
            key_id: format!("key-{seed}"),
            algorithm: Algorithm::Ed25519,
            public_key: SigningKey::from_bytes(&[seed; 32])
                .verifying_key()
                .to_bytes()
                .to_vec(),
            not_before: now() - chrono::Duration::days(1),
            not_after: now() + chrono::Duration::days(1),
            retired_at: None,
            invalid_from: None,
            entire_history_invalid: false,
        }
    }
    fn activation(bundle: &VerifiedBundle, generation: u64, digest: &str) -> (Vec<u8>, TrustedKey) {
        let key = key(81, "policy-activation", "policy-operator");
        let signer = LocalSigner::new(
            LocalSecret::Ed25519(SigningKey::from_bytes(&[81; 32])),
            key.clone(),
            false,
        )
        .unwrap();
        let payload = json!({"schema_version":"1.0","kind":"policy-activation","tenant_id":bundle.tenant_id(),"issuer":key.issuer,"key_id":key.key_id,"algorithm":"Ed25519","issued_at":now().to_rfc3339_opts(SecondsFormat::Millis,true),"activation_id":"actual-fixture-activation","bundle_digest":digest,"generation":generation,"actor_principal_id":"policy-operator","review_evidence":[{"id":"review-fixture","digest":format!("sha256:{}","a".repeat(64))}]});
        (
            signer
                .sign(&serde_json::to_vec(&payload).unwrap(), now())
                .unwrap(),
            key,
        )
    }
    fn producer() -> (WitnessSigner, TrustedKey) {
        let key = key(
            82,
            veraxiv_crypto::fleet_policy_installation::KIND,
            "runtime-producer",
        );
        (
            WitnessSigner::from_secret_bytes(&[82; 32], key.clone(), false).unwrap(),
            key,
        )
    }
    fn subject() -> InstallationSubject {
        InstallationSubject {
            tenant_id: "tenant-a".into(),
            organization_id: "org-a".into(),
            principal_id: "agent-principal".into(),
            agent_id: "agent-a".into(),
            instance_id: "instance-a".into(),
            credential_id: "original-credential".into(),
            identity_generation: 2,
            valid_until: now() + chrono::Duration::seconds(90),
        }
    }
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn installed() -> (InstalledPolicyRuntime, Cleanup) {
        let (bundle, directory) = crate::tests::setup_cedar();
        let cleanup = Cleanup(directory);
        let (activation, key) =
            activation(&bundle, bundle.activation_generation(), bundle.digest());
        (
            InstalledPolicyRuntime::start(bundle, &activation, &[key], false, None, None).unwrap(),
            cleanup,
        )
    }
    #[test]
    fn actual_cedar_engine_installation_signs_exact_bundle_activation_and_runtime_facts() {
        let (runtime, _cleanup) = installed();
        let (signer, key) = producer();
        let raw = runtime
            .signed_observation(&subject(), &signer, now())
            .unwrap();
        let facts =
            veraxiv_crypto::fleet_policy_installation::verify(&raw, "tenant-a", &[key], false)
                .unwrap();
        assert_eq!(facts.status, "INSTALLED");
        assert_eq!(facts.instance_id, "instance-a");
        assert_eq!(facts.credential_id, "original-credential");
        assert_eq!(facts.policy_digest, runtime.bundle.digest());
        assert_eq!(facts.activation_digest, runtime.activation_digest);
        let result=runtime.evaluate(&json!({"valid":true,"scope":{"allowed":true},"signals":{"mandatory_available":true},"evidence":{"ready":true},"approval":{"required":false,"satisfied":false,"denied":false},"pending":false})).unwrap();
        assert_eq!(result.outcome(), "ALLOW");
    }
    #[test]
    fn verified_signature_with_wrong_bundle_or_generation_cannot_start_installed_runtime() {
        for wrong in ["bundle", "generation"] {
            let (bundle, directory) = crate::tests::setup_cedar();
            let _cleanup = Cleanup(directory);
            let digest = if wrong == "bundle" {
                format!("sha256:{}", "d".repeat(64))
            } else {
                bundle.digest().to_owned()
            };
            let generation = if wrong == "generation" {
                bundle.activation_generation() + 1
            } else {
                bundle.activation_generation()
            };
            let (raw, key) = activation(&bundle, generation, &digest);
            assert!(
                InstalledPolicyRuntime::start(bundle, &raw, &[key], false, None, None).is_err()
            );
        }
    }
    #[test]
    fn unverified_or_invalidated_activation_cannot_claim_engine_installation() {
        for corrupt in [true, false] {
            let (bundle, directory) = crate::tests::setup_cedar();
            let _cleanup = Cleanup(directory);
            let (mut raw, mut key) =
                activation(&bundle, bundle.activation_generation(), bundle.digest());
            if corrupt {
                raw[20] ^= 1;
            } else {
                key.entire_history_invalid = true;
            }
            assert!(
                InstalledPolicyRuntime::start(bundle, &raw, &[key], false, None, None).is_err()
            );
        }
    }
    #[test]
    fn invalid_cedar_program_never_constructs_an_installed_runtime() {
        let (bundle, _signer, _key, directory, _envelope) = crate::tests::setup_with_policy(
            "Cedar",
            CEDAR_VERSION,
            CEDAR_LANGUAGE_VERSION,
            "invalid.cedar",
            b"this is not a valid cedar policy",
        );
        let _cleanup = Cleanup(directory);
        let (raw, key) = activation(&bundle, bundle.activation_generation(), bundle.digest());
        assert!(InstalledPolicyRuntime::start(bundle, &raw, &[key], false, None, None).is_err());
    }
    #[test]
    fn observation_deadline_narrows_to_original_credential_and_bounded_lifetime() {
        let (runtime, _cleanup) = installed();
        let (signer, key) = producer();
        for seconds in [30, 900] {
            let mut subject = subject();
            subject.valid_until = now() + chrono::Duration::seconds(seconds);
            let raw = runtime
                .signed_observation(&subject, &signer, now())
                .unwrap();
            let facts = veraxiv_crypto::fleet_policy_installation::verify(
                &raw,
                "tenant-a",
                std::slice::from_ref(&key),
                false,
            )
            .unwrap();
            assert_eq!(
                DateTime::parse_from_rfc3339(&facts.valid_until)
                    .unwrap()
                    .timestamp()
                    - now().timestamp(),
                seconds.min(300)
            );
        }
        let mut expired = subject();
        expired.valid_until = now();
        assert!(
            runtime
                .signed_observation(&expired, &signer, now())
                .is_err()
        );
        let mut other = subject();
        other.tenant_id = "other-tenant".into();
        assert!(runtime.signed_observation(&other, &signer, now()).is_err());
    }
    fn distribution_fixture() -> (
        serde_json::Value,
        RuntimeSubjectPins,
        TrustedKey,
        TrustedKey,
        Cleanup,
    ) {
        let policy = std::fs::read("policy/veraxiv.cedar").unwrap();
        let (bundle, _signer, bundle_key, directory, envelope) = crate::tests::setup_with_policy(
            "Cedar",
            CEDAR_VERSION,
            CEDAR_LANGUAGE_VERSION,
            "veraxiv.cedar",
            &policy,
        );
        let cleanup = Cleanup(directory);
        let (activation, activation_key) =
            activation(&bundle, bundle.activation_generation(), bundle.digest());
        let packet = json!({"schema_version":"1.0","tenant_id":"tenant-a","principal_id":"agent-principal","agent_id":"agent-a","agent_instance_id":"instance-a","bundle":URL_SAFE_NO_PAD.encode(envelope),"digest":bundle.digest(),"activation":URL_SAFE_NO_PAD.encode(activation),"generation":bundle.activation_generation(),"rule_artifacts":[{"path":"veraxiv.cedar","source_base64url":URL_SAFE_NO_PAD.encode(&policy),"content_digest":veraxiv_crypto::raw_digest(&policy)}],"installation_context":{"organization_id":"org-a","credential_id":"originating-policy-credential","identity_generation":2,"valid_until":(now()+chrono::Duration::seconds(90)).to_rfc3339_opts(SecondsFormat::Millis,true)}});
        (
            packet,
            RuntimeSubjectPins {
                tenant_id: "tenant-a".into(),
                organization_id: "org-a".into(),
                principal_id: "agent-principal".into(),
                agent_id: "agent-a".into(),
                instance_id: "instance-a".into(),
            },
            bundle_key,
            activation_key,
            cleanup,
        )
    }
    #[test]
    fn distribution_actual_signed_artifacts_start_engine_and_bind_original_pull_credential() {
        let (packet, pins, bundle_key, activation_key, _cleanup) = distribution_fixture();
        let (runtime, subject) = InstalledPolicyRuntime::from_distribution(
            &serde_json::to_vec(&packet).unwrap(),
            &pins,
            &[bundle_key],
            &[activation_key],
            false,
            None,
            None,
            now(),
        )
        .unwrap();
        let (signer, key) = producer();
        let report = runtime
            .signed_observation(&subject, &signer, now())
            .unwrap();
        let facts =
            veraxiv_crypto::fleet_policy_installation::verify(&report, "tenant-a", &[key], false)
                .unwrap();
        assert_eq!(facts.credential_id, "originating-policy-credential");
        assert_eq!(facts.policy_digest, packet["digest"].as_str().unwrap());
        assert_eq!(
            facts.policy_generation,
            packet["generation"].as_u64().unwrap()
        );
    }
    #[test]
    fn distribution_altered_rule_bytes_hash_extra_path_and_ambiguous_sources_cannot_install() {
        let (packet, pins, bundle_key, activation_key, _cleanup) = distribution_fixture();
        for mode in ["bytes", "hash", "path", "duplicate"] {
            let mut bad = packet.clone();
            match mode {
                "bytes" => {
                    bad["rule_artifacts"][0]["source_base64url"] =
                        json!(URL_SAFE_NO_PAD.encode(b"other policy bytes"))
                }
                "hash" => {
                    bad["rule_artifacts"][0]["content_digest"] =
                        json!(format!("sha256:{}", "e".repeat(64)))
                }
                "path" => bad["rule_artifacts"][0]["path"] = json!("../outside.cedar"),
                _ => {
                    let duplicate = bad["rule_artifacts"][0].clone();
                    bad["rule_artifacts"]
                        .as_array_mut()
                        .unwrap()
                        .push(duplicate);
                }
            }
            assert!(
                InstalledPolicyRuntime::from_distribution(
                    &serde_json::to_vec(&bad).unwrap(),
                    &pins,
                    std::slice::from_ref(&bundle_key),
                    std::slice::from_ref(&activation_key),
                    false,
                    None,
                    None,
                    now()
                )
                .is_err()
            );
        }
    }
    #[test]
    fn distribution_wrong_runtime_pins_unknown_authority_and_expired_context_are_rejected() {
        let (packet, pins, bundle_key, activation_key, _cleanup) = distribution_fixture();
        for mode in ["tenant", "instance", "role", "expiry"] {
            let mut bad = packet.clone();
            match mode {
                "tenant" => bad["tenant_id"] = json!("other-tenant"),
                "instance" => bad["agent_instance_id"] = json!("other-instance"),
                "role" => bad["installation_context"]["roles"] = json!(["policy_operator"]),
                _ => {
                    bad["installation_context"]["valid_until"] =
                        json!(now().to_rfc3339_opts(SecondsFormat::Millis, true))
                }
            };
            assert!(
                InstalledPolicyRuntime::from_distribution(
                    &serde_json::to_vec(&bad).unwrap(),
                    &pins,
                    std::slice::from_ref(&bundle_key),
                    std::slice::from_ref(&activation_key),
                    false,
                    None,
                    None,
                    now()
                )
                .is_err()
            );
        }
    }
    #[test]
    fn distribution_noncanonical_encoding_duplicate_json_and_oversized_packets_are_rejected() {
        let (packet, pins, bundle_key, activation_key, _cleanup) = distribution_fixture();
        let mut bad = packet.clone();
        bad["activation"] = json!(format!("{}=", packet["activation"].as_str().unwrap()));
        assert!(
            InstalledPolicyRuntime::from_distribution(
                &serde_json::to_vec(&bad).unwrap(),
                &pins,
                std::slice::from_ref(&bundle_key),
                std::slice::from_ref(&activation_key),
                false,
                None,
                None,
                now()
            )
            .is_err()
        );
        let duplicate = serde_json::to_string(&packet).unwrap().replacen(
            "\"generation\":",
            "\"generation\":2,\"generation\":",
            1,
        );
        assert!(
            InstalledPolicyRuntime::from_distribution(
                duplicate.as_bytes(),
                &pins,
                std::slice::from_ref(&bundle_key),
                std::slice::from_ref(&activation_key),
                false,
                None,
                None,
                now()
            )
            .is_err()
        );
        assert!(
            InstalledPolicyRuntime::from_distribution(
                &vec![b' '; 4_194_305],
                &pins,
                &[bundle_key],
                &[activation_key],
                false,
                None,
                None,
                now()
            )
            .is_err()
        );
    }
    #[test]
    fn distribution_activation_observation_keeps_exact_approved_original_bytes() {
        let (mut packet, pins, bundle_key, activation_key, _cleanup) = distribution_fixture();
        let original = URL_SAFE_NO_PAD
            .decode(packet["activation"].as_str().unwrap())
            .unwrap();
        let spaced = serde_json::to_vec_pretty(
            &serde_json::from_slice::<serde_json::Value>(&original).unwrap(),
        )
        .unwrap();
        packet["activation"] = json!(URL_SAFE_NO_PAD.encode(&spaced));
        let (runtime, subject) = InstalledPolicyRuntime::from_distribution(
            &serde_json::to_vec(&packet).unwrap(),
            &pins,
            &[bundle_key],
            &[activation_key],
            false,
            None,
            None,
            now(),
        )
        .unwrap();
        let (signer, key) = producer();
        let raw = runtime
            .signed_observation(&subject, &signer, now())
            .unwrap();
        let report =
            veraxiv_crypto::fleet_policy_installation::verify(&raw, "tenant-a", &[key], false)
                .unwrap();
        assert_eq!(
            report.activation_digest,
            veraxiv_crypto::raw_digest(&spaced)
        );
        assert_ne!(
            report.activation_digest,
            veraxiv_crypto::raw_digest(&original)
        );
    }
}
