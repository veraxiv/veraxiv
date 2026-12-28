fn main() {
    if let Err(error) = veraxiv_delegation::service::run() {
        eprintln!("delegation startup: {error}");
        std::process::exit(1);
    }
}
