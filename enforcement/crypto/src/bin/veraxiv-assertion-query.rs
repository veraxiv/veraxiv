//! Private original workload proof transport. Stdout is sensitive original JWT
//! bytes for a pipe to the native consumer, never a log or verification result.
use std::{env, io::Write};
fn run() -> Result<(), ()> {
    let args: Vec<String> = env::args().skip(1).collect();
    let [path, owner, group] = args.as_slice() else {
        return Err(());
    };
    let source = veraxiv_crypto::original_assertion::Source {
        socket_path: path.clone(),
        owner_uid: owner.parse().map_err(|_| ())?,
        socket_gid: group.parse().map_err(|_| ())?,
    };
    let token = source.fetch()?;
    std::io::stdout().write_all(&token.0).map_err(|_| ())
}
fn main() {
    if run().is_err() {
        eprintln!("ORIGINAL_ASSERTION_UNAVAILABLE");
        std::process::exit(1);
    }
}
