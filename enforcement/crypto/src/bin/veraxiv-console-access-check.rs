//! Read-only exact epoch checking against independently configured roots.
use std::{
    env,
    fs::OpenOptions,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
};
use veraxiv_crypto::console_access_witness::{Epoch, parse_trust};
fn run() -> Result<(), ()> {
    let args: Vec<String> = env::args().skip(1).collect();
    let (path, tenant, principal, mode) = match args.as_slice() {
        [path, tenant, principal] => (path, tenant, principal, "epochs"),
        [path, tenant, principal, mode] if mode == "witnesses" || mode == "root" => {
            (path, tenant, principal, mode.as_str())
        }
        _ => return Err(()),
    };
    let witnesses = mode == "witnesses";
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| ())?;
    let metadata = file.metadata().map_err(|_| ())?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
        || metadata.len() > 262_144
    {
        return Err(());
    }
    let mut raw = Vec::new();
    file.take(262_145).read_to_end(&mut raw).map_err(|_| ())?;
    let (keys, p256) = if mode == "root" {
        veraxiv_crypto::console_root_authority::parse_trust(&raw, tenant)
    } else {
        parse_trust(&raw, tenant)
    }
    .map_err(|_| ())?;
    raw.clear();
    let input_limit = if witnesses {
        524_288
    } else if mode == "root" {
        278_528
    } else {
        147_456
    };
    std::io::stdin()
        .take(input_limit + 1)
        .read_to_end(&mut raw)
        .map_err(|_| ())?;
    if raw.len() as u64 > input_limit {
        return Err(());
    }
    if mode == "root" {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Candidate {
            #[serde(default)]
            root_ordinal: Option<u64>,
            tenant_id: String,
            principal_id: String,
            organization_id: String,
            identity_issuer: String,
            identity_subject: String,
            identity_generation: u64,
            witness: serde_json::Value,
        }
        let candidate: Candidate =
            serde_json::from_value(veraxiv_crypto::parse(&raw).map_err(|_| ())?).map_err(|_| ())?;
        let bytes = veraxiv_crypto::canonicalize_value(&candidate.witness).map_err(|_| ())?;
        let root = veraxiv_crypto::console_root_authority::verify(
            &bytes,
            tenant,
            &keys,
            p256,
            chrono::Utc::now(),
        )
        .map_err(|_| ())?;
        if candidate.tenant_id != *tenant
            || candidate.principal_id != *principal
            || root.ordinal != candidate.root_ordinal.unwrap_or(0)
            || root.principal_id != *principal
            || root.organization_id != candidate.organization_id
            || root.identity_issuer != candidate.identity_issuer
            || root.identity_subject != candidate.identity_subject
            || candidate.identity_generation < root.identity_generation
            || candidate.identity_generation > 9_007_199_254_740_991
            || root.issued_at > chrono::Utc::now()
        {
            return Err(());
        }
        let result = veraxiv_crypto::canonicalize_value(&serde_json::json!({"tenant_id":tenant,"principal_id":principal,"roles":veraxiv_crypto::console_root_witness::ROLES,"root_digest":veraxiv_crypto::raw_digest(&bytes)})).map_err(|_| ())?;
        return std::io::stdout().write_all(&result).map_err(|_| ());
    }
    if witnesses {
        let envelopes: Vec<serde_json::Value> =
            serde_json::from_value(veraxiv_crypto::parse(&raw).map_err(|_| ())?).map_err(|_| ())?;
        if envelopes.is_empty() || envelopes.len() > 32 {
            return Err(());
        }
        let mut facts = Vec::new();
        let mut events = std::collections::HashSet::new();
        for envelope in envelopes {
            let bytes = veraxiv_crypto::canonicalize_value(&envelope).map_err(|_| ())?;
            let witness =
                veraxiv_crypto::console_access_witness::verify(&bytes, tenant, &keys, p256)
                    .map_err(|_| ())?;
            if witness.target_principal_id != *principal || !events.insert(witness.event_id.clone())
            {
                return Err(());
            }
            facts.push(witness);
        }
        let bytes = veraxiv_crypto::canonicalize_value(
            &serde_json::json!({"tenant_id":tenant,"principal_id":principal,"witnesses":facts}),
        )
        .map_err(|_| ())?;
        return std::io::stdout().write_all(&bytes).map_err(|_| ());
    }
    let epochs: Vec<Epoch> =
        serde_json::from_value(veraxiv_crypto::parse(&raw).map_err(|_| ())?).map_err(|_| ())?;
    if epochs.len() > 10 {
        return Err(());
    }
    let now = chrono::Utc::now();
    let mut roles = std::collections::BTreeSet::new();
    let mut seen = std::collections::HashSet::new();
    for epoch in epochs {
        if !seen.insert(epoch.role.as_str()) {
            return Err(());
        }
        if let Some(role) = epoch
            .current_role(tenant, principal, &keys, p256, now)
            .map_err(|_| ())?
        {
            roles.insert(role.as_str());
        }
    }
    let result = veraxiv_crypto::canonicalize_value(
        &serde_json::json!({"tenant_id":tenant,"principal_id":principal,"roles":roles}),
    )
    .map_err(|_| ())?;
    std::io::stdout().write_all(&result).map_err(|_| ())
}
fn main() {
    if run().is_err() {
        eprintln!("CONSOLE_ACCESS_CHECK_FAILED");
        std::process::exit(1);
    }
}
