//! CI helper: `interop write <key> <value>` stores via the OS keyring exactly like isds-setup,
//! `interop read <key>` prints it, `interop delete <key>` removes it.
#[path = "../src/store.rs"]
#[allow(dead_code)]
mod store;

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    #[cfg(unix)]
    let s = match std::env::var("ISDS_SECRET_BACKEND").as_deref() {
        Ok("file") => {
            let dir = std::env::var("ISDS_STATE_DIR").expect("ISDS_STATE_DIR");
            store::Store::File(std::path::PathBuf::from(dir).join("secrets.json"))
        }
        _ => store::Store::Keyring,
    };
    #[cfg(not(unix))]
    let s = store::Store::Keyring;
    match a.first().map(String::as_str) {
        Some("write") => s.set(&a[1], &a[2]).expect("write failed"),
        Some("read") => println!("{}", s.get(&a[1]).unwrap_or_default()),
        Some("delete") => s.delete(&a[1]),
        _ => {
            eprintln!("usage: interop write|read|delete <key> [value]");
            std::process::exit(2)
        }
    }
}
