//! Single-purpose private first-owner installer; credentials arrive on stdin.
use std::io::Read;
struct Sensitive(Vec<u8>);
impl Drop for Sensitive{fn drop(&mut self){self.0.fill(0);}}
fn run()->Result<(), &'static str>{
    let args:Vec<String>=std::env::args().skip(1).collect();let [path]=args.as_slice() else{return Err("PRIVATE_ROOT_CONFIG_REQUIRED");};
    let mut input=Sensitive(Vec::new());std::io::stdin().take(24577).read_to_end(&mut input.0).map_err(|_|"ROOT_ADMIN_INPUT_UNAVAILABLE")?;
    let result=veraxiv_identity::console_root_client::install_private_config(path,std::mem::take(&mut input.0))?;
    println!("First console owner recorded for tenant {}",result["tenant_id"].as_str().ok_or("ROOT_ADMIN_OUTCOME_UNKNOWN")?);
    for field in ["principal_id","event_id","identity_generation","root_digest","workload_authority"]{match &result[field]{serde_json::Value::String(value)=>println!("{field}: {value}"),serde_json::Value::Number(value)=>println!("{field}: {value}"),_=>return Err("ROOT_ADMIN_OUTCOME_UNKNOWN")}}
    Ok(())
}
fn main(){if let Err(code)=run(){eprintln!("{code}");if code=="ROOT_ADMIN_OUTCOME_UNKNOWN"{eprintln!("The request may have committed. Inspect stored state; no retry was performed.");}std::process::exit(1);}}
