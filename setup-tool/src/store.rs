//! Secret store shared by the isds-setup wizard and the interop test.
//! Layout matches src/isds_mcp/secrets.py: service "isds-mcp:<key>", account "isds-mcp".

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::io::Write;
#[cfg(unix)]
use std::path::PathBuf;

#[cfg(unix)]
use serde_json::{Map, Value};
use zeroize::Zeroizing;

pub const SERVICE: &str = "isds-mcp";

pub enum Store {
    Keyring,
    #[cfg(unix)]
    File(PathBuf),
}

impl Store {
    pub fn label(&self) -> String {
        match self {
            Store::Keyring => {
                if cfg!(target_os = "macos") {
                    "macOS Klíčenka".into()
                } else if cfg!(target_os = "windows") {
                    "Windows Správce pověření".into()
                } else {
                    "Linux Secret Service (GNOME Keyring / KWallet / KeePassXC)".into()
                }
            }
            #[cfg(unix)]
            Store::File(p) => format!("soubor {} (práva 0600)", p.display()),
        }
    }

    pub fn entry(key: &str) -> keyring::Result<keyring::Entry> {
        let service = format!("{SERVICE}:{key}");
        // Windows: target name must equal the service so that Python keyring finds it.
        #[cfg(target_os = "windows")]
        {
            keyring::Entry::new_with_target(&service, &service, SERVICE)
        }
        #[cfg(not(target_os = "windows"))]
        {
            keyring::Entry::new(&service, SERVICE)
        }
    }

    pub fn set(&self, key: &str, value: &str) -> Result<(), String> {
        match self {
            Store::Keyring => Self::entry(key)
                .and_then(|e| e.set_password(value))
                .map_err(|e| format!("Uložení do klíčenky selhalo: {e}")),
            #[cfg(unix)]
            Store::File(p) => file_set(p, key, value),
        }
    }

    pub fn check(&self, key: &str, value: &str) -> bool {
        match self {
            Store::Keyring => Self::entry(key)
                .and_then(|e| e.get_password())
                .map(|v| Zeroizing::new(v).as_str() == value)
                .unwrap_or(false),
            #[cfg(unix)]
            Store::File(p) => file_load(p)
                .ok()
                .and_then(|m| m.get(key).and_then(|v| v.as_str()).map(|v| v == value))
                .unwrap_or(false),
        }
    }
}

#[cfg(unix)]
pub fn file_load(p: &PathBuf) -> Result<Map<String, Value>, String> {
    use std::os::unix::fs::MetadataExt;
    if !p.exists() {
        return Ok(Map::new());
    }
    let md = fs::metadata(p).map_err(|e| e.to_string())?;
    if md.mode() & 0o077 != 0 {
        return Err(format!(
            "{} je čitelný i pro jiné uživatele. Opravte: chmod 600 {}",
            p.display(),
            p.display()
        ));
    }
    let txt = fs::read_to_string(p).map_err(|e| e.to_string())?;
    serde_json::from_str(&txt).map_err(|e| e.to_string())
}

#[cfg(unix)]
pub fn file_set(p: &PathBuf, key: &str, value: &str) -> Result<(), String> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut m = file_load(p)?;
    m.insert(key.to_string(), Value::String(value.to_string()));
    let dir = p.parent().unwrap();
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    let tmp = p.with_extension("tmp");
    let data = Zeroizing::new(serde_json::to_vec(&m).map_err(|e| e.to_string())?);
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| e.to_string())?;
    f.write_all(&data).map_err(|e| e.to_string())?;
    f.sync_all().ok();
    fs::rename(&tmp, p).map_err(|e| e.to_string())
}

#[allow(dead_code)] // used by examples/interop.rs
impl Store {
    pub fn get(&self, key: &str) -> Option<String> {
        match self {
            Store::Keyring => Self::entry(key).and_then(|e| e.get_password()).ok(),
            #[cfg(unix)]
            Store::File(p) => file_load(p)
                .ok()
                .and_then(|m| m.get(key).and_then(|v| v.as_str().map(String::from))),
        }
    }

    pub fn delete(&self, key: &str) {
        #[allow(irrefutable_let_patterns)]
        if let Store::Keyring = self {
            if let Ok(e) = Self::entry(key) {
                let _ = e.delete_credential();
            }
        }
    }
}
