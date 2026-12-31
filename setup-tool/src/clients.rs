//! Připojení serveru isds-mcp ke klientům (Claude Desktop, Cursor, Codex) přímým zápisem konfigurace.
//!
//! Mění jen vlastní položku `isds`, ostatní obsah zachová (u TOML i komentáře). Před zápisem uloží zálohu,
//! těsně před přepsáním zkontroluje, že se soubor mezitím nezměnil, a zapisuje atomicky (dočasný soubor + rename)
//! se zachováním původních práv.

use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

pub const SERVER_NAME: &str = "isds";

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Client {
    ClaudeDesktop,
    Cursor,
    Codex,
}

impl Client {
    pub const ALL: [Client; 3] = [Client::ClaudeDesktop, Client::Cursor, Client::Codex];

    pub fn label(self) -> &'static str {
        match self {
            Client::ClaudeDesktop => "Claude Desktop",
            Client::Cursor => "Cursor",
            Client::Codex => "Codex",
        }
    }

    /// Config file, if the client looks installed (its configuration folder exists).
    pub fn config_path(self) -> Option<PathBuf> {
        let home = home()?;
        match self {
            Client::ClaudeDesktop => claude_dirs(&home).into_iter().find(|d| d.is_dir()).map(|d| d.join("claude_desktop_config.json")),
            Client::Cursor => Some(home.join(".cursor")).filter(|d| d.is_dir()).map(|d| d.join("mcp.json")),
            Client::Codex => Some(home.join(".codex")).filter(|d| d.is_dir()).map(|d| d.join("config.toml")),
        }
    }
}

fn home() -> Option<PathBuf> {
    env::var_os("HOME").or_else(|| env::var_os("USERPROFILE")).map(PathBuf::from)
}

fn claude_dirs(home: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    if cfg!(target_os = "macos") {
        v.push(home.join("Library/Application Support/Claude"));
    } else if cfg!(target_os = "windows") {
        // MSIX/Store build virtualises %APPDATA%; it reads the copy under Packages, so prefer it when present.
        if let Some(local) = env::var_os("LOCALAPPDATA").map(PathBuf::from) {
            v.push(local.join("Packages/Claude_pzs8sxrjxfjjc/LocalCache/Roaming/Claude"));
        }
        if let Some(roaming) = env::var_os("APPDATA").map(PathBuf::from) {
            v.push(roaming.join("Claude"));
        }
    } else {
        v.push(env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).unwrap_or_else(|| home.join(".config")).join("Claude"));
    }
    v
}

/// Absolute path to uvx in well-known install locations (never a bare name, never the current directory).
pub fn find_uvx() -> Option<PathBuf> {
    let home = home()?;
    let exe = if cfg!(windows) { "uvx.exe" } else { "uvx" };
    let mut c = vec![home.join(".local/bin").join(exe), home.join(".cargo/bin").join(exe)];
    if cfg!(target_os = "macos") {
        c.push("/opt/homebrew/bin/uvx".into());
        c.push("/usr/local/bin/uvx".into());
    } else if cfg!(windows) {
        if let Some(local) = env::var_os("LOCALAPPDATA").map(PathBuf::from) {
            c.push(local.join("Microsoft/WinGet/Links/uvx.exe"));
        }
    } else {
        c.push("/usr/local/bin/uvx".into());
        c.push("/usr/bin/uvx".into());
    }
    c.into_iter().find(|p| p.is_file())
}

/// Folder for attachments: must exist and must not be the home folder or a filesystem root.
pub fn check_folder(p: &Path) -> Result<PathBuf, String> {
    let real = fs::canonicalize(p).map_err(|_| "Složka neexistuje nebo není přístupná.".to_string())?;
    if !real.is_dir() {
        return Err("Zvolená cesta není složka.".into());
    }
    if real.parent().is_none() {
        return Err("Kořen disku nelze povolit, zvolte konkrétní složku s podáními.".into());
    }
    if let Some(h) = home().and_then(|h| fs::canonicalize(h).ok()) {
        if real == h {
            return Err("Celou domovskou složku nelze povolit, zvolte podsložku s podáními.".into());
        }
    }
    Ok(real)
}

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub uvx: PathBuf,
    pub file_root: Option<PathBuf>,
    pub allow_send: bool,
}

impl ServerConfig {
    fn args(&self) -> Vec<String> {
        vec![format!("isds-mcp@{}", env!("CARGO_PKG_VERSION"))]
    }
    fn env(&self) -> Vec<(&'static str, String)> {
        let mut e = Vec::new();
        if let Some(r) = &self.file_root {
            e.push(("ISDS_FILE_ROOTS", r.display().to_string()));
        }
        if self.allow_send {
            e.push(("ISDS_ALLOW_SEND", "true".into()));
        }
        e
    }
    fn json_entry(&self) -> Value {
        let env: serde_json::Map<String, Value> = self.env().into_iter().map(|(k, v)| (k.to_string(), json!(v))).collect();
        let mut v = json!({"command": self.uvx.display().to_string(), "args": self.args()});
        if !env.is_empty() {
            v["env"] = Value::Object(env);
        }
        v
    }
    /// JSON snippet for manual copying (Claude Desktop / Cursor format).
    pub fn snippet(&self) -> String {
        serde_json::to_string_pretty(&json!({"mcpServers": {SERVER_NAME: self.json_entry()}})).unwrap_or_default()
    }
}

/// New file content with our entry merged in.
pub fn merged(client: Client, old: Option<&str>, cfg: &ServerConfig) -> Result<String, String> {
    match client {
        Client::ClaudeDesktop | Client::Cursor => {
            let mut root: Value = match old.map(str::trim).filter(|s| !s.is_empty()) {
                Some(t) => serde_json::from_str(t).map_err(|e| format!("Stávající konfigurace není platný JSON ({e}). Nic jsem nezměnil."))?,
                None => json!({}),
            };
            if !root.is_object() {
                return Err("Stávající konfigurace nemá očekávaný tvar. Nic jsem nezměnil.".into());
            }
            if root.get("mcpServers").is_none() {
                root["mcpServers"] = json!({});
            }
            if !root["mcpServers"].is_object() {
                return Err("Položka mcpServers nemá očekávaný tvar. Nic jsem nezměnil.".into());
            }
            root["mcpServers"][SERVER_NAME] = cfg.json_entry();
            serde_json::to_string_pretty(&root).map(|s| s + "\n").map_err(|e| e.to_string())
        }
        Client::Codex => {
            use toml_edit::{value, Array, DocumentMut, Item, Table};
            let mut doc: DocumentMut = old.unwrap_or("").parse()
                .map_err(|e| format!("Stávající config.toml nelze přečíst ({e}). Nic jsem nezměnil."))?;
            if doc.get("mcp_servers").is_none() {
                let mut t = Table::new();
                t.set_implicit(true);
                doc["mcp_servers"] = Item::Table(t);
            }
            let servers = doc["mcp_servers"].as_table_mut()
                .ok_or("Položka mcp_servers nemá očekávaný tvar. Nic jsem nezměnil.")?;
            let mut t = Table::new();
            t["command"] = value(cfg.uvx.display().to_string());
            let mut args = Array::new();
            for a in cfg.args() {
                args.push(a);
            }
            t["args"] = value(args);
            let env = cfg.env();
            if !env.is_empty() {
                let mut e = Table::new();
                for (k, v) in env {
                    e[k] = value(v);
                }
                t["env"] = Item::Table(e);
            }
            servers[SERVER_NAME] = Item::Table(t);
            Ok(doc.to_string())
        }
    }
}

/// Write our entry into the client's config. Returns the backup path, if a previous file existed.
pub fn connect(client: Client, cfg: &ServerConfig) -> Result<Option<PathBuf>, String> {
    let path = client.config_path().ok_or_else(|| format!("{} na tomto počítači nenacházím.", client.label()))?;
    let old = match fs::read_to_string(&path) {
        Ok(t) => Some(t),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("Konfiguraci nelze přečíst: {e}")),
    };
    let new = merged(client, old.as_deref(), cfg)?;
    if old.as_deref() == Some(new.as_str()) {
        return Ok(None);
    }
    let backup = match &old {
        Some(text) => {
            let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let b = path.with_extension(format!("{}.isds-zaloha-{ts}", path.extension().and_then(|e| e.to_str()).unwrap_or("bak")));
            write_atomic(&b, text.as_bytes(), &path)?;
            Some(b)
        }
        None => None,
    };
    // The client may have rewritten the file meanwhile (Claude Desktop does so while running).
    let now = fs::read_to_string(&path).ok();
    if now != old {
        return Err(format!("{} konfiguraci mezitím změnil. Zavřete aplikaci a zkuste to znovu.", client.label()));
    }
    write_atomic(&path, new.as_bytes(), &path)?;
    Ok(backup)
}

/// Atomic write next to `target`, keeping the permissions of `perms_from` when it exists.
fn write_atomic(target: &Path, data: &[u8], perms_from: &Path) -> Result<(), String> {
    let dir = target.parent().ok_or("neplatná cesta")?;
    let mut rnd = [0u8; 8];
    getrandom::getrandom(&mut rnd).map_err(|e| e.to_string())?;
    let nonce: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = dir.join(format!(".isds-setup.{nonce}.tmp"));
    let res = (|| {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).open(&tmp).map_err(|e| e.to_string())?;
        f.write_all(data).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        if let Ok(md) = fs::metadata(perms_from) {
            fs::set_permissions(&tmp, md.permissions()).map_err(|e| e.to_string())?;
        }
        fs::rename(&tmp, target).map_err(|e| e.to_string())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res.map_err(|e| format!("Zápis konfigurace selhal: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> ServerConfig {
        ServerConfig { uvx: "/u/bin/uvx".into(), file_root: Some("/u/Podani".into()), allow_send: true }
    }

    #[test]
    fn json_merge_keeps_other_servers() {
        let old = r#"{"mcpServers":{"other":{"command":"x"}},"theme":"dark"}"#;
        let v: Value = serde_json::from_str(&merged(Client::Cursor, Some(old), &cfg()).unwrap()).unwrap();
        assert_eq!(v["theme"], "dark");
        assert_eq!(v["mcpServers"]["other"]["command"], "x");
        assert_eq!(v["mcpServers"]["isds"]["env"]["ISDS_ALLOW_SEND"], "true");
        assert!(merged(Client::Cursor, Some("{broken"), &cfg()).is_err());
    }

    #[test]
    fn toml_merge_keeps_comments() {
        let old = "# moje nastavení\nmodel = \"x\"\n\n[mcp_servers.jiny]\ncommand = \"y\"\n";
        let new = merged(Client::Codex, Some(old), &cfg()).unwrap();
        assert!(new.contains("# moje nastavení"));
        assert!(new.contains("[mcp_servers.jiny]"));
        assert!(new.contains("[mcp_servers.isds]"));
        assert!(new.contains("ISDS_FILE_ROOTS = \"/u/Podani\""));
    }

    #[test]
    fn folder_rules() {
        assert!(check_folder(Path::new("/")).is_err());
        if let Some(h) = home() {
            assert!(check_folder(&h).is_err());
        }
        assert!(check_folder(&env::temp_dir()).is_ok());
    }
}
