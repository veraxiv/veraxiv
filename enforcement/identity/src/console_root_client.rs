//! Private first-owner provisioning client. Original body-bound MFA travels on
//! stdin to the verified native Admin peer. No credential or envelope is logged.
use serde::Deserialize;
use std::{fs::OpenOptions, io::{Read,Write}, os::unix::fs::{MetadataExt,OpenOptionsExt}, path::Path, time::Duration};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    socket_path:String,
    expected_peer_uid:u32,
    tenant_id:String,
    principal_id:String,
    trust_path:String,
    human_profile_path:String,
    identity_issuer:String,
    identity_subject:String,
}
struct Sensitive(Vec<u8>);
impl Drop for Sensitive { fn drop(&mut self) { self.0.fill(0); } }
fn private(path:&str,limit:u64,uid:u32)->Result<Vec<u8>, &'static str>{
    if !Path::new(path).is_absolute(){return Err("ROOT_ADMIN_CONFIG_REJECTED");}
    let file=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path).map_err(|_|"ROOT_ADMIN_CONFIG_UNAVAILABLE")?;
    let meta=file.metadata().map_err(|_|"ROOT_ADMIN_CONFIG_UNAVAILABLE")?;
    if !meta.is_file()||meta.uid()!=uid||meta.mode()&0o077!=0||meta.nlink()!=1||meta.len()>limit{return Err("ROOT_ADMIN_CONFIG_REJECTED");}
    let mut bytes=Vec::new();file.take(limit+1).read_to_end(&mut bytes).map_err(|_|"ROOT_ADMIN_CONFIG_UNAVAILABLE")?;
    if bytes.len() as u64>limit{return Err("ROOT_ADMIN_CONFIG_REJECTED");}Ok(bytes)
}
pub fn install_private_config(path:&str,frame:Vec<u8>)->Result<serde_json::Value, &'static str>{
    let uid=unsafe{libc::geteuid()};if uid==0{return Err("NON_ROOT_OPERATOR_REQUIRED");}
    let config:Config=serde_json::from_value(veraxiv_crypto::parse(&private(path,16384,uid)?).map_err(|_|"ROOT_ADMIN_CONFIG_REJECTED")?).map_err(|_|"ROOT_ADMIN_CONFIG_REJECTED")?;
    if config.expected_peer_uid!=uid||!Path::new(&config.socket_path).is_absolute()||config.socket_path.len()>100
        ||config.identity_subject.is_empty()||config.identity_subject.len()>512||config.identity_subject.chars().any(char::is_control){return Err("ROOT_ADMIN_CONFIG_REJECTED");}
    let (keys,p256)=veraxiv_crypto::console_root_authority::bootstrap_trust(&private(&config.trust_path,262144,uid)?,&config.tenant_id).map_err(|_|"ROOT_ADMIN_TRUST_REJECTED")?;
    let mut input=Sensitive(frame);
    if input.0.is_empty()||input.0.len()>24576{return Err("ROOT_ADMIN_INPUT_REJECTED");}
    let split=input.0.iter().position(|byte|*byte==b'\n').ok_or("ROOT_ADMIN_INPUT_REJECTED")?;
    let header=std::str::from_utf8(&input.0[..split]).map_err(|_|"ROOT_ADMIN_INPUT_REJECTED")?;
    let token=crate::bearer_assertion(&[header.strip_prefix("Human-Admin: ").ok_or("ROOT_ADMIN_INPUT_REJECTED")?]).map_err(|_|"ROOT_ADMIN_INPUT_REJECTED")?;
    if token.len()>16384{return Err("ROOT_ADMIN_INPUT_REJECTED");}
    let frame=veraxiv_crypto::parse(&input.0[split+1..]).map_err(|_|"ROOT_ADMIN_INPUT_REJECTED")?;
    if frame.as_object().is_none_or(|value|value.len()!=3)||frame["schema_version"]!="1.0"||frame["operation"]!="bootstrap-console-root"{return Err("ROOT_ADMIN_INPUT_REJECTED");}
    let raw=veraxiv_crypto::canonicalize_value(&frame["body"]).map_err(|_|"ROOT_ADMIN_INPUT_REJECTED")?;
    let request=veraxiv_crypto::console_root_witness::parse_request(&raw).map_err(|_|"ROOT_ADMIN_INPUT_REJECTED")?;
    if request.tenant_id!=config.tenant_id||request.principal_id!=config.principal_id{return Err("ROOT_ADMIN_TARGET_FORBIDDEN");}
    let human:crate::human_admin::Configuration=serde_json::from_value(veraxiv_crypto::parse(&private(&config.human_profile_path,65536,uid)?).map_err(|_|"ROOT_ADMIN_AUTHENTICATION_REJECTED")?).map_err(|_|"ROOT_ADMIN_AUTHENTICATION_REJECTED")?;
    let trust=private(&human.jwks_path,65536,uid)?;
    let now=crate::store::trusted_now().map_err(|_|"ROOT_ADMIN_AUTHENTICATION_REJECTED")?;
    let proof=human.verify_console_root(token,&frame["body"],&trust,now).map_err(|_|"ROOT_ADMIN_AUTHENTICATION_REJECTED")?;
    if proof.original_identity()!=(config.identity_issuer.as_str(),config.identity_subject.as_str())||!human.allowed_uids.contains(&uid){return Err("ROOT_ADMIN_AUTHENTICATION_REJECTED");}
    // No bytes, including the original assertion, leave this process before
    // path ownership/mode and the connected kernel peer have both been checked.
    let mut stream=veraxiv_crypto::local_ipc::connect_verified(&config.socket_path,config.expected_peer_uid,None).map_err(|_|"ROOT_ADMIN_PEER_REJECTED")?;
    stream.set_read_timeout(Some(Duration::from_secs(10))).map_err(|_|"ROOT_ADMIN_SERVICE_UNAVAILABLE")?;
    stream.set_write_timeout(Some(Duration::from_secs(5))).map_err(|_|"ROOT_ADMIN_SERVICE_UNAVAILABLE")?;
    stream.write_all(&input.0).map_err(|_|"ROOT_ADMIN_OUTCOME_UNKNOWN")?;
    input.0.fill(0);
    stream.shutdown(std::net::Shutdown::Write).map_err(|_|"ROOT_ADMIN_OUTCOME_UNKNOWN")?;
    let mut response=Vec::new();stream.take(16385).read_to_end(&mut response).map_err(|_|"ROOT_ADMIN_OUTCOME_UNKNOWN")?;
    if response.len()>16384{return Err("ROOT_ADMIN_OUTCOME_UNKNOWN");}
    let value=veraxiv_crypto::parse(&response).map_err(|_|"ROOT_ADMIN_OUTCOME_UNKNOWN")?;
    if value["status"]!=200{return Err("ROOT_ADMIN_SERVICE_REJECTED");}
    let data=&value["data"];
    if value.as_object().is_none_or(|fields|fields.len()!=2)||data.as_object().is_none_or(|fields|fields.len()!=6)
        ||data["schema_version"]!="1.0"||data["tenant_id"]!=config.tenant_id||data["principal_id"]!=config.principal_id||data["status"]!="ROOT_RECORDED"{return Err("ROOT_ADMIN_OUTCOME_UNKNOWN");}
    let bytes=veraxiv_crypto::canonicalize_value(&data["witness"]).map_err(|_|"ROOT_ADMIN_OUTCOME_UNKNOWN")?;
    let witness=veraxiv_crypto::console_root_witness::verify(&bytes,&config.tenant_id,&keys,p256).map_err(|_|"ROOT_ADMIN_OUTCOME_UNKNOWN")?;
    if witness.principal_id!=config.principal_id||witness.identity_issuer!=config.identity_issuer||witness.identity_subject!=config.identity_subject
        ||data["event_id"]!=witness.event_id||witness.request_digest!=veraxiv_crypto::raw_digest(&raw)
        ||veraxiv_crypto::canonicalize_value(&serde_json::to_value(&witness.request).map_err(|_|"ROOT_ADMIN_OUTCOME_UNKNOWN")?).map_err(|_|"ROOT_ADMIN_OUTCOME_UNKNOWN")?!=raw{return Err("ROOT_ADMIN_OUTCOME_UNKNOWN");}
    let mut result=data.clone();result["identity_generation"]=serde_json::json!(witness.identity_generation);result["root_digest"]=serde_json::json!(veraxiv_crypto::raw_digest(&bytes));result["workload_authority"]=serde_json::json!("NOT_GRANTED");Ok(result)
}
pub fn original_identity(profile_path:&str,token:&str,body:&serde_json::Value)->Result<(String,String), &'static str>{
    let uid=unsafe{libc::geteuid()};if uid==0{return Err("NON_ROOT_OPERATOR_REQUIRED");}
    let human:crate::human_admin::Configuration=serde_json::from_value(veraxiv_crypto::parse(&private(profile_path,65536,uid)?).map_err(|_|"ROOT_ADMIN_AUTHENTICATION_REJECTED")?).map_err(|_|"ROOT_ADMIN_AUTHENTICATION_REJECTED")?;
    let trust=private(&human.jwks_path,65536,uid)?;let now=crate::store::trusted_now().map_err(|_|"ROOT_ADMIN_AUTHENTICATION_REJECTED")?;
    let proof=human.verify_console_root(token,body,&trust,now).map_err(|_|"ROOT_ADMIN_AUTHENTICATION_REJECTED")?;
    if !human.allowed_uids.contains(&uid){return Err("ROOT_ADMIN_AUTHENTICATION_REJECTED");}
    let (issuer,subject)=proof.original_identity();Ok((issuer.to_owned(),subject.to_owned()))
}
