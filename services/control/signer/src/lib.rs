//! Managed signing transport. Public trust roots are owned by veraxiv-crypto's checked signer.
#[cfg(feature = "aws-kms")]
pub mod aws_kms {
    use aws_sdk_kms::{
        Client,
        operation::sign::SignOutput,
        primitives::Blob,
        types::{MessageType, SigningAlgorithmSpec},
    };
    use veraxiv_crypto::{Error, Result, signing::P256SigningBackend};
    pub struct AwsKmsP256Backend {
        client: Client,
        key_arn: String,
    }
    impl AwsKmsP256Backend {
        /// The caller supplies an operator-configured client with explicit custody credentials,
        /// bounded timeouts and retries. Never construct this from a request's key or endpoint.
        pub fn new(client: Client, key_arn: String) -> Result<Self> {
            let fields: Vec<_> = key_arn.split(':').collect();
            if fields.len() != 6
                || fields[0] != "arn"
                || !["aws", "aws-cn", "aws-us-gov"].contains(&fields[1])
                || fields[2] != "kms"
                || fields[3].is_empty()
                || fields[3].len() > 32
                || !fields[3]
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                || fields[4].len() != 12
                || !fields[4].bytes().all(|b| b.is_ascii_digit())
            {
                return Err(Error::Key);
            }
            let id = fields[5].strip_prefix("key/").ok_or(Error::Key)?;
            if id.len() != 36
                || !id.bytes().enumerate().all(|(i, b)| {
                    if [8, 13, 18, 23].contains(&i) {
                        b == b'-'
                    } else {
                        b.is_ascii_hexdigit()
                    }
                })
            {
                return Err(Error::Key);
            }
            Ok(Self { client, key_arn })
        }
    }
    pub async fn configured_client(region: &str) -> std::result::Result<Client, &'static str> {
        use std::fs::OpenOptions;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        use std::time::Duration;
        // Endpoint overrides can redirect signed requests and credential material.
        if std::env::vars_os().any(|(key, _)| key.to_string_lossy().starts_with("AWS_ENDPOINT_URL"))
        {
            return Err("KMS_ENDPOINT_OVERRIDE_FORBIDDEN");
        }
        let environment = veraxiv_crypto::custody::custody_environment();
        let hosted = std::env::var("VERAXIV_RUNTIME_MODE").as_deref() == Ok("HOSTED_MANAGED");
        let federation = veraxiv_crypto::custody::hosted_federation(hosted, &environment)
            .map_err(|_| "KMS_FEDERATION_REQUIRED")?;
        Ok(if let Some(profile) = federation {
            let token = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open(&profile.token_file)
                .map_err(|_| "KMS_FEDERATION_REQUIRED")?;
            let metadata = token.metadata().map_err(|_| "KMS_FEDERATION_REQUIRED")?;
            if !metadata.is_file()
                || metadata.nlink() != 1
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.mode() & 0o077 != 0
                || metadata.len() == 0
                || metadata.len() > 16384
            {
                return Err("KMS_FEDERATION_REQUIRED");
            }
            let provider =
                aws_config::web_identity_token::WebIdentityTokenCredentialsProvider::builder()
                    .configure(
                        &aws_config::provider_config::ProviderConfig::without_region()
                            .with_region(Some(aws_config::Region::new(region.to_owned()))),
                    )
                    .static_configuration(aws_config::web_identity_token::StaticConfiguration {
                        web_identity_token_file: profile.token_file.into(),
                        role_arn: profile.role_arn,
                        session_name: "veraxiv-policy-custodian".into(),
                    })
                    .build();
            Client::from_conf(
                aws_sdk_kms::config::Builder::new()
                    .behavior_version(aws_config::BehaviorVersion::latest())
                    .region(aws_config::Region::new(region.to_owned()))
                    .credentials_provider(provider)
                    .retry_config(aws_config::retry::RetryConfig::standard().with_max_attempts(2))
                    .timeout_config(
                        aws_config::timeout::TimeoutConfig::builder()
                            .operation_timeout(Duration::from_secs(8))
                            .build(),
                    )
                    .build(),
            )
        } else {
            let sdk = aws_config::defaults(aws_config::BehaviorVersion::latest())
                .region(aws_config::Region::new(region.to_owned()))
                .retry_config(aws_config::retry::RetryConfig::standard().with_max_attempts(2))
                .timeout_config(
                    aws_config::timeout::TimeoutConfig::builder()
                        .operation_timeout(Duration::from_secs(8))
                        .build(),
                )
                .load()
                .await;
            Client::new(&sdk)
        })
    }
    fn reply(response: SignOutput, expected: &str) -> Result<Vec<u8>> {
        if response.key_id() != Some(expected)
            || response.signing_algorithm() != Some(&SigningAlgorithmSpec::EcdsaSha256)
        {
            return Err(Error::Trust);
        }
        let signature = response.signature().ok_or(Error::Signature)?.as_ref();
        if signature.is_empty() || signature.len() > 80 {
            return Err(Error::Signature);
        }
        Ok(signature.to_vec())
    }
    impl P256SigningBackend for AwsKmsP256Backend {
        fn sign_digest(&self, digest: [u8; 32]) -> Result<Vec<u8>> {
            // A synchronous trusted transaction can call this even inside a Tokio service.
            // Isolate the runtime instead of nesting block_on in the caller's runtime.
            std::thread::scope(|scope| {
                scope
                    .spawn(|| {
                        let runtime = tokio::runtime::Builder::new_current_thread()
                            .enable_all()
                            .build()
                            .map_err(|_| Error::Signature)?;
                        runtime.block_on(async {
                            let response = tokio::time::timeout(
                                std::time::Duration::from_secs(10),
                                self.client
                                    .sign()
                                    .key_id(&self.key_arn)
                                    .signing_algorithm(SigningAlgorithmSpec::EcdsaSha256)
                                    .message_type(MessageType::Digest)
                                    .message(Blob::new(digest.to_vec()))
                                    .send(),
                            )
                            .await
                            .map_err(|_| Error::Signature)?
                            .map_err(|_| Error::Signature)?;
                            reply(response, &self.key_arn)
                        })
                    })
                    .join()
                    .map_err(|_| Error::Signature)?
            })
        }
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        const ARN: &str =
            "arn:aws:kms:us-east-1:123456789012:key/00000000-0000-0000-0000-000000000001";
        fn response() -> SignOutput {
            SignOutput::builder()
                .key_id(ARN)
                .signing_algorithm(SigningAlgorithmSpec::EcdsaSha256)
                .signature(Blob::new(vec![1; 70]))
                .build()
        }
        #[test]
        fn exact_key_algorithm_returns_bounded_der_for_independent_verifier() {
            assert_eq!(reply(response(), ARN).unwrap(), vec![1; 70]);
        }
        #[test]
        fn wrong_returned_key_refuses() {
            assert_eq!(reply(response(), "different"), Err(Error::Trust));
        }
        #[test]
        fn missing_key_refuses() {
            assert_eq!(
                reply(
                    SignOutput::builder()
                        .signing_algorithm(SigningAlgorithmSpec::EcdsaSha256)
                        .signature(Blob::new(vec![1; 70]))
                        .build(),
                    ARN
                ),
                Err(Error::Trust)
            );
        }
        #[test]
        fn wrong_algorithm_refuses() {
            assert_eq!(
                reply(
                    SignOutput::builder()
                        .key_id(ARN)
                        .signing_algorithm(SigningAlgorithmSpec::RsassaPssSha256)
                        .signature(Blob::new(vec![1; 70]))
                        .build(),
                    ARN
                ),
                Err(Error::Trust)
            );
        }
        #[test]
        fn absent_empty_and_oversized_signatures_refuse() {
            let base = || {
                SignOutput::builder()
                    .key_id(ARN)
                    .signing_algorithm(SigningAlgorithmSpec::EcdsaSha256)
            };
            assert_eq!(reply(base().build(), ARN), Err(Error::Signature));
            for bytes in [vec![], vec![0; 81]] {
                assert_eq!(
                    reply(base().signature(Blob::new(bytes)).build(), ARN),
                    Err(Error::Signature)
                );
            }
        }
    }
}

#[cfg(feature = "aws-kms")]
pub mod managed_profile;

#[cfg(feature="aws-kms")]
pub mod billing_observation_custody;

#[cfg(feature="aws-kms")]
pub mod billing_financial_custody;
