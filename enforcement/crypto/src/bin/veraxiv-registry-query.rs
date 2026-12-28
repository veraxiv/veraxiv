//! Body-bound human registry transport over the workload socket, never admin IPC.
use std::{
    env,
    io::{Read, Write},
    path::Path,
    time::Duration,
};
struct Sensitive(Vec<u8>);
impl Drop for Sensitive {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}
fn query() -> Result<Vec<u8>, u8> {
    if unsafe { libc::geteuid() } == 0 {
        return Err(3);
    }
    let args: Vec<String> = env::args().skip(1).collect();
    let [path, owner, group] = args.as_slice() else {
        return Err(3);
    };
    let owner: u32 = owner.parse().map_err(|_| 3_u8)?;
    let group = if group == "private" {
        None
    } else {
        Some(group.parse::<u32>().map_err(|_| 3_u8)?)
    };
    if owner == 0 || group == Some(0) || !Path::new(path).is_absolute() || path.len() > 100 {
        return Err(3);
    }
    let mut input = Sensitive(Vec::new());
    std::io::stdin()
        .take(98_305)
        .read_to_end(&mut input.0)
        .map_err(|_| 3_u8)?;
    if input.0.is_empty() || input.0.len() > 98_304 {
        return Err(2);
    }
    let newline = input
        .0
        .iter()
        .position(|value| *value == b'\n')
        .ok_or(2_u8)?;
    let header = &input.0[..newline];
    let prefix = b"Human-Admin: Bearer ";
    if !header.starts_with(prefix)
        || header.len() <= prefix.len()
        || header.len() > prefix.len() + 16_384
        || !header[prefix.len()..].iter().all(|value| {
            value.is_ascii_alphanumeric() || matches!(*value, b'.' | b'_' | b'~' | b'-')
        })
    {
        return Err(2);
    }
    let request = veraxiv_crypto::parse(&input.0[newline + 1..]).map_err(|_| 2_u8)?;
    let role_operation = matches!(
        request["operation"].as_str(),
        Some("grant-role" | "revoke-role")
    );
    let configuration_operation = request["operation"] == "configure-runtime";
    let channel_reviewer_operation = request["operation"] == "change-channel-reviewer";
    let billing_operation = request["operation"] == "configure-billing-account";
    let checkout_resolution_operation = request["operation"] == "resolve-billing-checkout";
    let checkout_binding_operation = request["operation"] == "bind-billing-checkout";
    let checkout_read_operation = request["operation"] == "inspect-billing-checkout";
    let checkout_operation = matches!(
        request["operation"].as_str(),
        Some("authorize-billing-checkout" | "dispatch-billing-checkout")
    );
    let portal_operation = matches!(
        request["operation"].as_str(),
        Some("authorize-billing-portal" | "dispatch-billing-portal")
    );
    let invitation_operation = matches!(
        request["operation"].as_str(),
        Some(
            "create-membership-invitation"
                | "accept-membership-invitation"
                | "revoke-membership-invitation"
        )
    );
    let ownership_operation = matches!(
        request["operation"].as_str(),
        Some("propose-console-ownership" | "accept-console-ownership")
    );
    let retirement_operation = request["operation"] == "retire-organization";
    if channel_reviewer_operation {
        if request.as_object().is_none_or(|fields| fields.len() != 3)
            || request["schema_version"] != "1.0"
        {
            return Err(2);
        }
        let raw = veraxiv_crypto::canonicalize_value(&request["body"]).map_err(|_| 2u8)?;
        veraxiv_crypto::approval_channel_binding::parse_request(&raw).map_err(|_| 2u8)?;
    } else if checkout_resolution_operation {
        if request.as_object().is_none_or(|fields| fields.len() != 3)
            || request["schema_version"] != "1.0"
        {
            return Err(2);
        }
        veraxiv_crypto::billing_checkout_resolution::request(&request["body"]).map_err(|_| 2u8)?;
    } else if checkout_binding_operation {
        if request.as_object().is_none_or(|fields| fields.len() != 3)
            || request["schema_version"] != "1.0"
        {
            return Err(2);
        }
        veraxiv_crypto::billing_checkout_binding::request(&request["body"]).map_err(|_| 2u8)?;
    } else if checkout_read_operation {
        if request.as_object().is_none_or(|fields| fields.len() != 3)
            || request["schema_version"] != "1.0"
        {
            return Err(2);
        }
        veraxiv_crypto::billing_checkout_read::request(&request["body"]).map_err(|_| 2u8)?;
    } else if checkout_operation {
        if request.as_object().is_none_or(|fields| fields.len() != 3)
            || request["schema_version"] != "1.0"
        {
            return Err(2);
        }
        veraxiv_crypto::billing_checkout::request(&request["body"]).map_err(|_| 2u8)?;
    } else if portal_operation {
        if request.as_object().is_none_or(|fields| fields.len() != 3)
            || request["schema_version"] != "1.0"
        {
            return Err(2);
        }
        veraxiv_crypto::billing_portal::request(&request["body"]).map_err(|_| 2u8)?;
    } else if billing_operation {
        if request.as_object().is_none_or(|fields| fields.len() != 3)
            || request["schema_version"] != "1.0"
        {
            return Err(2);
        }
        veraxiv_crypto::billing_account::request(&request["body"]).map_err(|_| 2u8)?;
    } else if retirement_operation {
        if request.as_object().is_none_or(|fields| fields.len() != 3)
            || request["schema_version"] != "1.0"
        {
            return Err(2);
        }
        veraxiv_crypto::organization_lifecycle::request(&request["body"]).map_err(|_| 2u8)?;
    } else if ownership_operation {
        if request.as_object().is_none_or(|fields| fields.len() != 3)
            || request["schema_version"] != "1.0"
        {
            return Err(2);
        }
        let raw = veraxiv_crypto::canonicalize_value(&request["body"]).map_err(|_| 2_u8)?;
        if request["operation"] == "propose-console-ownership" {
            veraxiv_crypto::console_ownership::parse_proposal(&raw).map_err(|_| 2_u8)?;
        } else {
            veraxiv_crypto::console_ownership::parse_acceptance(&raw).map_err(|_| 2_u8)?;
        }
    } else if invitation_operation {
        if request.as_object().is_none_or(|fields| fields.len() != 3)
            || request["schema_version"] != "1.0"
        {
            return Err(2);
        }
        let raw = veraxiv_crypto::canonicalize_value(&request["body"]).map_err(|_| 2_u8)?;
        if request["operation"] == "create-membership-invitation" {
            veraxiv_crypto::membership_invitation::parse_create(&raw, chrono::Utc::now())
                .map_err(|_| 2_u8)?;
        } else {
            veraxiv_crypto::membership_invitation::parse_transition(&raw).map_err(|_| 2_u8)?;
        }
    } else if configuration_operation {
        if request.as_object().is_none_or(|fields| fields.len() != 3)
            || request["schema_version"] != "1.0"
        {
            return Err(2);
        }
        let raw = veraxiv_crypto::canonicalize_value(&request["body"]).map_err(|_| 2_u8)?;
        veraxiv_crypto::runtime_configuration::parse_request_shape(&raw).map_err(|_| 2_u8)?;
    } else if role_operation {
        if request.as_object().is_none_or(|fields| fields.len() != 3)
            || request["schema_version"] != "1.0"
        {
            return Err(2);
        }
        let operation = veraxiv_crypto::console_access::Operation::parse(
            request["operation"].as_str().ok_or(2_u8)?,
        )
        .map_err(|_| 2_u8)?;
        let raw = veraxiv_crypto::canonicalize_value(&request["body"]).map_err(|_| 2_u8)?;
        veraxiv_crypto::console_access::parse_request(&raw, operation, chrono::Utc::now())
            .map_err(|_| 2_u8)?;
    } else {
        veraxiv_contracts::validate("identity-service-request", &request).map_err(|_| 2_u8)?;
    }
    if !matches!(
        request["operation"].as_str(),
        Some(
            "enroll"
                | "revoke"
                | "grant-role"
                | "revoke-role"
                | "configure-runtime"
                | "change-channel-reviewer"
                | "create-membership-invitation"
                | "accept-membership-invitation"
                | "revoke-membership-invitation"
                | "propose-console-ownership"
                | "accept-console-ownership"
                | "retire-organization"
                | "configure-billing-account"
                | "authorize-billing-portal"
                | "dispatch-billing-portal"
                | "authorize-billing-checkout"
                | "dispatch-billing-checkout"
                | "inspect-billing-checkout"
                | "bind-billing-checkout"
                | "resolve-billing-checkout"
        )
    ) {
        return Err(2);
    }
    let mut stream =
        veraxiv_crypto::local_ipc::connect_verified(path, owner, group).map_err(|_| 3u8)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|_| 3_u8)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|_| 3_u8)?;
    stream.write_all(&input.0).map_err(|_| 3_u8)?;
    input.0.fill(0);
    stream
        .shutdown(std::net::Shutdown::Write)
        .map_err(|_| 3_u8)?;
    let mut raw = Vec::new();
    stream
        .take(98_305)
        .read_to_end(&mut raw)
        .map_err(|_| 3_u8)?;
    if raw.len() > 98_304 {
        return Err(3);
    }
    let response = veraxiv_crypto::parse(&raw).map_err(|_| 3_u8)?;
    if response["status"] == 401 || response["status"] == 403 {
        return Err(2);
    }
    if response["status"] != 200 || response.as_object().is_none_or(|object| object.len() != 2) {
        return Err(3);
    }
    if channel_reviewer_operation {
        let value = &response["data"];
        if value.as_object().is_none_or(|fields| fields.len() != 2) {
            return Err(3);
        }
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
        let encoded = value["signature"].as_str().ok_or(3u8)?;
        let signature = URL_SAFE_NO_PAD.decode(encoded).map_err(|_| 3u8)?;
        if signature.len() != 64 || URL_SAFE_NO_PAD.encode(&signature) != encoded {
            return Err(3);
        }
        let payload: veraxiv_crypto::approval_channel_binding_witness::Witness =
            serde_json::from_value(value["payload"].clone()).map_err(|_| 3u8)?;
        payload.validate().map_err(|_| 3u8)?;
        let expected = veraxiv_crypto::approval_channel_binding::parse_request(
            &veraxiv_crypto::canonicalize_value(&request["body"]).map_err(|_| 3u8)?,
        )
        .map_err(|_| 3u8)?;
        if payload.request_digest != expected.digest().map_err(|_| 3u8)?
            || payload.tenant_id != expected.tenant_id
        {
            return Err(3);
        }
        // This checked transport does not independently authenticate a signature.
        // Consumers must use separately pinned public trust before accepting it.
        return veraxiv_crypto::canonicalize_value(&response).map_err(|_| 3u8);
    }
    if checkout_resolution_operation {
        let data = &response["data"];
        if data.as_object().is_none_or(|fields| fields.len() != 6)
            || data["tenant_id"] != request["body"]["tenant_id"]
            || !data["account_id"].is_string()
            || !data["event_id"].is_string()
            || data["status"] != "CHECKOUT_RESOLVED_NO_PURCHASE"
            || data["commercial_authority"] != "NONE"
            || !data["witness"].is_object()
        {
            return Err(3);
        }
        return veraxiv_crypto::canonicalize_value(&response).map_err(|_| 3u8);
    }
    if checkout_read_operation {
        let data = &response["data"];
        if data.as_object().is_none_or(|fields| fields.len() != 6)
            || data["tenant_id"] != request["body"]["tenant_id"]
            || !data["account_id"].is_string()
            || !data["event_id"].is_string()
            || data["status"] != "CHECKOUT_READ_TICKET_ISSUED"
            || data["commercial_authority"] != "NONE"
            || !data["witness"].is_object()
        {
            return Err(3);
        }
        return veraxiv_crypto::canonicalize_value(&response).map_err(|_| 3u8);
    }
    if checkout_operation {
        let data = &response["data"];
        let body = &request["body"];
        if data.as_object().is_none_or(|fields| {
            fields.len()
                != if request["operation"] == "dispatch-billing-checkout" {
                    8
                } else {
                    6
                }
        }) || data["tenant_id"] != body["tenant_id"]
            || !data["account_id"].is_string()
            || !data["event_id"].is_string()
            || (if request["operation"] == "dispatch-billing-checkout" {
                (data["status"] != "DISPATCH_ADMITTED" && data["status"] != "ALREADY_DISPATCHED")
                    || !data["consumption_id"].is_string()
                    || !data["consumed_at"].is_string()
            } else {
                data["status"] != "CHECKOUT_RESERVED"
            })
            || data["commercial_authority"] != "NONE"
            || !data["witness"].is_object()
        {
            return Err(3);
        }
        return veraxiv_crypto::canonicalize_value(&response).map_err(|_| 3u8);
    }
    if portal_operation {
        let data = &response["data"];
        let body = &request["body"];
        if data.as_object().is_none_or(|fields| {
            fields.len()
                != if request["operation"] == "dispatch-billing-portal" {
                    8
                } else {
                    6
                }
        }) || data["tenant_id"] != body["tenant_id"]
            || data["account_id"] != body["account_id"]
            || !data["event_id"].is_string()
            || (if request["operation"] == "dispatch-billing-portal" {
                data["status"] != "DISPATCH_ADMITTED" && data["status"] != "ALREADY_DISPATCHED"
                    || !data["consumption_id"].is_string()
                    || !data["consumed_at"].is_string()
            } else {
                data["status"] != "PORTAL_AUTHORIZED"
            })
            || data["commercial_authority"] != "NONE"
            || !data["witness"].is_object()
        {
            return Err(3);
        }
        return veraxiv_crypto::canonicalize_value(&response).map_err(|_| 3u8);
    }
    if billing_operation || checkout_binding_operation {
        let data = &response["data"];
        let body = &request["body"];
        if data.as_object().is_none_or(|fields| fields.len() != 6)
            || data["tenant_id"] != body["tenant_id"]
            || !data["account_id"].is_string()
            || !data["event_id"].is_string()
            || data["status"] != "BOUND_PENDING_RECONCILIATION"
            || data["commercial_authority"] != "NONE"
            || !data["witness"].is_object()
        {
            return Err(3);
        }
        return veraxiv_crypto::canonicalize_value(&response).map_err(|_| 3u8);
    }
    if retirement_operation {
        let body = &request["body"];
        let data = &response["data"];
        if data.as_object().is_none_or(|fields| fields.len() != 10)
            || data["schema_version"] != "1.0"
            || data["tenant_id"] != body["tenant_id"]
            || data["organization_id"] != body["organization_id"]
            || data["status"] != "REVOKED"
            || data["version"].as_u64()
                != body["expected_version"]
                    .as_u64()
                    .and_then(|value| value.checked_add(1))
            || data["identity_generation"]
                .as_u64()
                .is_none_or(|value| value == 0 || value > 9_007_199_254_740_991)
            || data["revoked_principals"]
                .as_u64()
                .is_none_or(|value| value > 9_007_199_254_740_991)
            || !data["event_id"].is_string()
            || !data["witness"].is_object()
        {
            return Err(3);
        }
        let raw = veraxiv_crypto::canonicalize_value(&data["witness"]).map_err(|_| 3u8)?;
        if data["witness_digest"] != veraxiv_crypto::raw_digest(&raw) {
            return Err(3);
        }
        return veraxiv_crypto::canonicalize_value(&response).map_err(|_| 3u8);
    }
    if configuration_operation {
        let body = &request["body"];
        let data = &response["data"];
        if data.as_object().is_none_or(|fields| fields.len() != 7)
            || data["schema_version"] != "1.0"
            || data["tenant_id"] != body["tenant_id"]
            || data["profile_id"] != body["profile_id"]
            || data["revision"].as_u64()
                != body["expected_revision"]
                    .as_u64()
                    .and_then(|revision| revision.checked_add(1))
            || !data["event_id"]
                .as_str()
                .is_some_and(veraxiv_crypto::console_access::uuid)
            || data["applied_status"] != "NOT_CONFIRMED"
            || !data["desired_witness"].is_object()
        {
            return Err(3);
        }
        return veraxiv_crypto::canonicalize_value(&response).map_err(|_| 3_u8);
    }
    if ownership_operation {
        let body = &request["body"];
        let data = &response["data"];
        let accepted = request["operation"] == "accept-console-ownership";
        if data.as_object().is_none_or(|fields| fields.len() != 9)
            || data["schema_version"] != "1.0"
            || data["tenant_id"] != body["tenant_id"]
            || data["transfer_id"] != body["transfer_id"]
            || data["workload_authority"] != "NOT_GRANTED"
            || data["status"] != if accepted { "ACCEPTED" } else { "PENDING" }
            || !data["root_ordinal"]
                .as_u64()
                .is_some_and(|ordinal| ordinal <= 64 && (!accepted || ordinal > 0))
            || !data["principal_id"].is_string()
            || !data["event_id"].is_string()
            || !data["witness"].is_object()
            || (!accepted
                && (data["principal_id"] != body["target_principal_id"]
                    || data["root_ordinal"] != body["expected_root_ordinal"]))
        {
            return Err(3);
        }
        return veraxiv_crypto::canonicalize_value(&response).map_err(|_| 3_u8);
    }
    if invitation_operation {
        let body = &request["body"];
        let data = &response["data"];
        if data.as_object().is_none_or(|fields| fields.len() != 9)
            || data["schema_version"] != "1.0"
            || data["tenant_id"] != body["tenant_id"]
            || data["invitation_id"] != body["invitation_id"]
            || data["console_access"] != "NOT_GRANTED"
            || data["workload_authority"] != "NOT_GRANTED"
            || data["status"]
                != match request["operation"].as_str() {
                    Some("create-membership-invitation") => "PENDING",
                    Some("accept-membership-invitation") => "ACCEPTED",
                    _ => "REVOKED",
                }
            || !data["event_id"].is_string()
            || !data["witness"].is_object()
        {
            return Err(3);
        }
        return veraxiv_crypto::canonicalize_value(&response).map_err(|_| 3_u8);
    }
    if role_operation {
        let body = &request["body"];
        let data = &response["data"];
        if data.as_object().is_none_or(|fields| fields.len() != 7)
            || data["schema_version"] != "1.0"
            || data["tenant_id"] != body["tenant_id"]
            || data["principal_id"] != body["principal_id"]
            || data["role"] != body["role"]
            || !data["event_id"]
                .as_str()
                .is_some_and(veraxiv_crypto::console_access::uuid)
            || data["operation"]
                != if request["operation"] == "grant-role" {
                    "GRANT"
                } else {
                    "REVOKE"
                }
            || data["witnesses"]
                .as_array()
                .is_none_or(|values| values.is_empty() || values.len() > 2)
        {
            return Err(3);
        }
        return veraxiv_crypto::canonicalize_value(&response).map_err(|_| 3_u8);
    }
    let schema = if request["operation"] == "enroll" {
        "identity-enrollment-result"
    } else {
        "identity-revocation-result"
    };
    veraxiv_contracts::validate(schema, &response["data"]).map_err(|_| 3_u8)?;
    veraxiv_crypto::canonicalize_value(&response).map_err(|_| 3_u8)
}
fn main() {
    match query() {
        Ok(output) => {
            if std::io::stdout().write_all(&output).is_err() {
                std::process::exit(3);
            }
        }
        Err(code) => {
            eprintln!("REGISTRY_CHANGE_OUTCOME_UNCONFIRMED");
            std::process::exit(i32::from(code));
        }
    }
}
