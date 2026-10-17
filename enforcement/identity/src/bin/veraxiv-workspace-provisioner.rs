//! Isolated first-owner worker. Public control peers receive this one bounded
//! endpoint, never the native Admin socket, signing seed or database login.
use serde::Deserialize;
use serde_json::{Value,json};
use std::{fs::{self,OpenOptions},io::{Read,Write},os::unix::{fs::{MetadataExt,OpenOptionsExt,PermissionsExt},net::UnixStream},path::{Path,PathBuf},sync::{Arc,atomic::{AtomicUsize,Ordering}},time::Duration};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {socket_path:String,socket_gid:Option<u32>,allowed_control_uids:Vec<u32>,catalog_path:String,maximum_connections:usize,io_timeout_seconds:u64}
#[derive(Clone,Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {tenant_id:String,principal_id:String,root_trust_path:String,human_profile_path:String,identity_admin_socket:String,expected_identity_peer_uid:u32}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateCatalog {catalog:veraxiv_crypto::workspace_provisioning::Catalog,profiles:Vec<Profile>}
struct Sensitive(Vec<u8>);
impl Drop for Sensitive {fn drop(&mut self){self.0.fill(0);}}
struct Temporary(PathBuf);
impl Drop for Temporary {fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
struct Permit(Arc<AtomicUsize>);
impl Drop for Permit {fn drop(&mut self){self.0.fetch_sub(1,Ordering::SeqCst);}}
fn private(path:&str,limit:u64)->Result<Vec<u8>, &'static str>{
    if !Path::new(path).is_absolute(){return Err("PROVISIONING_CONFIGURATION_INVALID");}
    let file=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path).map_err(|_|"PROVISIONING_CONFIGURATION_UNAVAILABLE")?;
    let meta=file.metadata().map_err(|_|"PROVISIONING_CONFIGURATION_UNAVAILABLE")?;
    if !meta.is_file()||meta.uid()!=unsafe{libc::geteuid()}||meta.mode()&0o077!=0||meta.nlink()!=1||meta.len()>limit{return Err("PROVISIONING_CONFIGURATION_INVALID");}
    let mut bytes=Vec::new();file.take(limit+1).read_to_end(&mut bytes).map_err(|_|"PROVISIONING_CONFIGURATION_UNAVAILABLE")?;
    if bytes.len() as u64>limit{return Err("PROVISIONING_CONFIGURATION_INVALID");}Ok(bytes)
}
fn process(stream:&mut UnixStream,config:&Config,catalog:&PrivateCatalog)->Result<Value, &'static str>{
    let peer=veraxiv_crypto::local_ipc::peer_uid(stream).map_err(|_|"PROVISIONING_PEER_REJECTED")?;
    if !config.allowed_control_uids.contains(&peer){return Err("PROVISIONING_PEER_REJECTED");}
    stream.set_read_timeout(Some(Duration::from_secs(config.io_timeout_seconds))).map_err(|_|"PROVISIONING_UNAVAILABLE")?;
    stream.set_write_timeout(Some(Duration::from_secs(config.io_timeout_seconds))).map_err(|_|"PROVISIONING_UNAVAILABLE")?;
    let mut input=Sensitive(Vec::new());stream.take(24577).read_to_end(&mut input.0).map_err(|_|"PROVISIONING_INPUT_REJECTED")?;
    if input.0.len()>24576{return Err("PROVISIONING_INPUT_REJECTED");}
    let split=input.0.iter().position(|byte|*byte==b'\n').ok_or("PROVISIONING_INPUT_REJECTED")?;
    let header=std::str::from_utf8(&input.0[..split]).map_err(|_|"PROVISIONING_INPUT_REJECTED")?;
    let token_text=veraxiv_identity::bearer_assertion(&[header.strip_prefix("Provisioning-Caller: ").ok_or("PROVISIONING_INPUT_REJECTED")?]).map_err(|_|"PROVISIONING_INPUT_REJECTED")?;
    let frame=veraxiv_crypto::parse(&input.0[split+1..]).map_err(|_|"PROVISIONING_INPUT_REJECTED")?;
    if frame.as_object().is_none_or(|fields|fields.len()!=3)||frame["schema_version"]!="1.0"||frame["operation"]!="provision-first-owner"{return Err("PROVISIONING_INPUT_REJECTED");}
    let body=&frame["body"];
    let raw=veraxiv_crypto::canonicalize_value(body).map_err(|_|"PROVISIONING_INPUT_REJECTED")?;
    let request=veraxiv_crypto::console_root_witness::parse_request(&raw).map_err(|_|"PROVISIONING_INPUT_REJECTED")?;
    catalog.catalog.admit(&request).map_err(|_|"PROVISIONING_TARGET_REJECTED")?;
    let profile=catalog.profiles.iter().find(|profile|profile.tenant_id==request.tenant_id&&profile.principal_id==request.principal_id).ok_or("PROVISIONING_TARGET_REJECTED")?;
    let (issuer,subject)=veraxiv_identity::console_root_client::original_identity(&profile.human_profile_path,token_text,body).map_err(|_|"PROVISIONING_AUTHENTICATION_REJECTED")?;
    // This private file contains pinned verified identity/configuration only,
    // never an assertion or signing seed; no body identity claim is accepted.
    let mut random=[0u8;16];getrandom::getrandom(&mut random).map_err(|_|"PROVISIONING_UNAVAILABLE")?;
    let parent=Path::new(&config.socket_path).parent().ok_or("PROVISIONING_CONFIGURATION_INVALID")?;
    let directory=parent.join(format!("provision-{}",random.iter().map(|byte|format!("{byte:02x}")).collect::<String>()));
    fs::create_dir(&directory).map_err(|_|"PROVISIONING_UNAVAILABLE")?;let temporary=Temporary(directory);
    fs::set_permissions(&temporary.0,fs::Permissions::from_mode(0o700)).map_err(|_|"PROVISIONING_UNAVAILABLE")?;
    let path=temporary.0.join("root-admin.json");
    let configuration=json!({"socket_path":profile.identity_admin_socket,"expected_peer_uid":profile.expected_identity_peer_uid,"tenant_id":profile.tenant_id,"principal_id":profile.principal_id,
        "trust_path":profile.root_trust_path,"human_profile_path":profile.human_profile_path,"identity_issuer":issuer,"identity_subject":subject});
    let mut file=OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW|libc::O_CLOEXEC).open(&path).map_err(|_|"PROVISIONING_UNAVAILABLE")?;
    file.write_all(&veraxiv_crypto::canonicalize_value(&configuration).map_err(|_|"PROVISIONING_CONFIGURATION_INVALID")?).map_err(|_|"PROVISIONING_UNAVAILABLE")?;drop(file);
    let native=json!({"schema_version":"1.0","operation":"bootstrap-console-root","body":body});
    let mut native_frame=Sensitive(b"Human-Admin: Bearer ".to_vec());native_frame.0.extend_from_slice(token_text.as_bytes());native_frame.0.push(b'\n');native_frame.0.extend(veraxiv_crypto::canonicalize_value(&native).map_err(|_|"PROVISIONING_INPUT_REJECTED")?);input.0.fill(0);
    veraxiv_identity::console_root_client::install_private_config(path.to_str().ok_or("PROVISIONING_CONFIGURATION_INVALID")?,std::mem::take(&mut native_frame.0))
}
fn run()->Result<(), &'static str>{
    let uid=unsafe{libc::geteuid()};if uid==0{return Err("NON_ROOT_OPERATOR_REQUIRED");}
    let args:Vec<String>=std::env::args().skip(1).collect();let [path]=args.as_slice() else{return Err("PRIVATE_PROVISIONING_CONFIG_REQUIRED");};
    let config:Config=serde_json::from_value(veraxiv_crypto::parse(&private(path,16384)?).map_err(|_|"PROVISIONING_CONFIGURATION_INVALID")?).map_err(|_|"PROVISIONING_CONFIGURATION_INVALID")?;
    if !Path::new(&config.socket_path).is_absolute()||config.socket_path.len()>100||config.socket_gid==Some(0)||config.allowed_control_uids.is_empty()||config.allowed_control_uids.len()>128
        ||config.allowed_control_uids.contains(&0)||config.allowed_control_uids.iter().collect::<std::collections::HashSet<_>>().len()!=config.allowed_control_uids.len()
        ||!(1..=64).contains(&config.maximum_connections)||!(1..=30).contains(&config.io_timeout_seconds){return Err("PROVISIONING_CONFIGURATION_INVALID");}
    let catalog:PrivateCatalog=serde_json::from_value(veraxiv_crypto::parse(&private(&config.catalog_path,131072)?).map_err(|_|"PROVISIONING_CONFIGURATION_INVALID")?).map_err(|_|"PROVISIONING_CONFIGURATION_INVALID")?;
    catalog.catalog.validate().map_err(|_|"PROVISIONING_CONFIGURATION_INVALID")?;
    if catalog.profiles.len()!=catalog.catalog.slots.len()||catalog.profiles.iter().map(|profile|&profile.tenant_id).collect::<std::collections::HashSet<_>>().len()!=catalog.profiles.len()
        ||catalog.profiles.iter().any(|profile|profile.expected_identity_peer_uid!=uid||!catalog.catalog.slots.iter().any(|slot|slot.tenant_id==profile.tenant_id&&slot.principal_id==profile.principal_id)
            ||[&profile.root_trust_path,&profile.human_profile_path,&profile.identity_admin_socket].iter().any(|path|!Path::new(path).is_absolute())){return Err("PROVISIONING_CONFIGURATION_INVALID");}
    let listener=veraxiv_crypto::local_ipc::bind(&config.socket_path,uid,config.socket_gid).map_err(|_|"PROVISIONING_LISTENER_REJECTED")?;
    let config=Arc::new(config);let catalog=Arc::new(catalog);let active=Arc::new(AtomicUsize::new(0));
    for incoming in listener.incoming(){
        let mut stream=incoming.map_err(|_|"PROVISIONING_UNAVAILABLE")?;
        if active.fetch_add(1,Ordering::SeqCst)>=config.maximum_connections {active.fetch_sub(1,Ordering::SeqCst);let _=stream.write_all(b"{\"status\":503,\"error\":\"PROVISIONING_CAPACITY\"}");continue;}
        let permit=Permit(active.clone());let config=config.clone();let catalog=catalog.clone();
        std::thread::spawn(move||{let _permit=permit;let result=process(&mut stream,&config,&catalog);let response=match result {Ok(data)=>json!({"status":200,"data":data}),Err(code)=>json!({"status":if code=="PROVISIONING_PEER_REJECTED"{403}else{503},"error":code,"retryable":false})};
            if let Ok(raw)=veraxiv_crypto::canonicalize_value(&response){let _=stream.write_all(&raw);}
        });
    }Ok(())
}
fn main(){if let Err(code)=run(){eprintln!("{code}");std::process::exit(1);}}
