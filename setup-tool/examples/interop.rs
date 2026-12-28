//! CI helper. Write and compare test values via stdin without printing stored credentials.
use std::io::Read;
use zeroize::Zeroizing;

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
        Some("write" | "check") => {
            let mut value = Zeroizing::new(String::new());
            std::io::stdin().read_to_string(&mut value).expect("stdin");
            if a[0] == "write" {
                s.set(&a[1], &value).expect("write failed");
            } else if !s.check(&a[1], &value) {
                std::process::exit(1);
            }
        }
        Some("delete") => s.remove(&a[1]).expect("delete failed"),
        _ => {
            eprintln!("usage: interop write|check|delete <key>");
            std::process::exit(2)
        }
    }
}
