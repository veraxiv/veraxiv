use std::{env, io::Write};
fn run() -> Result<(), ()> {
    let args: Vec<String> = env::args().skip(1).collect();
    let [path, owner, group] = args.as_slice() else {
        return Err(());
    };
    let owner = owner.parse().map_err(|_| ())?;
    let group = if group == "private" {
        None
    } else {
        Some(group.parse().map_err(|_| ())?)
    };
    let value = veraxiv_crypto::runtime_health_probe::probe(path, owner, group).map_err(|_| ())?;
    let raw = veraxiv_crypto::canonicalize_value(&value).map_err(|_| ())?;
    std::io::stdout().write_all(&raw).map_err(|_| ())
}
fn main() {
    if run().is_err() {
        eprintln!("RUNTIME_HEALTH_PROBE_UNCONFIRMED");
        std::process::exit(1);
    }
}
