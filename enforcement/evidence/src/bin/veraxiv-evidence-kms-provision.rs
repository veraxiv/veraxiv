use aws_sdk_kms::Client;
use serde::Serialize;
use std::{process::ExitCode, time::Duration};

#[derive(Serialize)]
struct ProvisionedKey {
    schema_version: &'static str,
    tenant_id: String,
    key_id: String,
    wrapping_key_arn: String,
    ciphertext_blob: String,
    active: bool,
}

fn run() -> Result<ProvisionedKey, ()> {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 5 {
        return Err(());
    }
    let region = args[1].clone();
    let wrapping_key_arn = args[2].clone();
    let tenant_id = args[3].clone();
    let key_id = args[4].clone();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| ())?;
    runtime.block_on(async move {
        let sdk = aws_config::defaults(aws_config::BehaviorVersion::latest())
            .region(aws_config::Region::new(region.clone()))
            .retry_config(aws_config::retry::RetryConfig::standard().with_max_attempts(2))
            .timeout_config(
                aws_config::timeout::TimeoutConfig::builder()
                    .operation_timeout(Duration::from_secs(8))
                    .build(),
            )
            .load()
            .await;
        let client = Client::new(&sdk);
        let ciphertext_blob = veraxiv_evidence::kms_keys::generate_wrapped_data_key(
            &client,
            &region,
            &wrapping_key_arn,
            &tenant_id,
            &key_id,
        )
        .await
        .map_err(|_| ())?;
        Ok(ProvisionedKey {
            schema_version: "1.0",
            tenant_id,
            key_id,
            wrapping_key_arn,
            ciphertext_blob,
            active: true,
        })
    })
}

fn main() -> ExitCode {
    match run().and_then(|key| serde_json::to_string(&key).map_err(|_| ())) {
        Ok(json) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Err(()) => {
            eprintln!("{{\"status\":\"ERROR\",\"code\":\"KMS_PROVISION_FAILED\"}}");
            ExitCode::FAILURE
        }
    }
}
