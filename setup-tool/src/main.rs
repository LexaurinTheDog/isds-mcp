//! isds-setup: průvodce, který bezpečně uloží přihlašovací údaje k datové schránce
//! do úložiště operačního systému pro server isds-mcp.
//!
//! - macOS: Klíčenka, Windows: Správce pověření, Linux: Secret Service (GNOME Keyring, KWallet, KeePassXC).
//! - Na Linuxu bez Secret Service lze výslovně zvolit soubor s právy 0600 (`--soubor`).
//! - Tajné údaje se zadávají bez zobrazení a po uložení se v paměti přepíší nulami.
//! - Rozložení položek je shodné se serverem (src/isds_mcp/secrets.py): služba
//!   `isds-mcp:<profil>:<revize>:<username|secret>`, účet `isds-mcp`; profily v `~/.isds-mcp/profiles.json`.

use std::env;
use std::io::{self, BufRead, IsTerminal, Write};
use std::process::ExitCode;

mod profile;
mod store;
#[cfg(feature = "gui")]
mod clients;
#[cfg(feature = "gui")]
mod gui;
#[cfg(feature = "gui")]
mod verify;

use serde_json::json;
use profile::{read_profiles, save_profile, state_dir, valid_profile};
use store::Store;
use zeroize::Zeroizing;

fn ask(prompt: &str, default: Option<&str>, choices: &[&str]) -> String {
    let stdin = io::stdin();
    loop {
        match default {
            Some(d) => print!("{prompt} [{d}]: "),
            None => print!("{prompt}: "),
        }
        io::stdout().flush().ok();
        let mut line = String::new();
        if stdin.lock().read_line(&mut line).unwrap_or(0) == 0 {
            eprintln!("\nPřerušeno.");
            std::process::exit(130);
        }
        let mut v = line.trim().to_string();
        if v.is_empty() {
            if let Some(d) = default {
                v = d.to_string();
            }
        }
        if !v.is_empty() && (choices.is_empty() || choices.contains(&v.as_str())) {
            return v;
        }
        if !choices.is_empty() {
            println!("  Zadejte jednu z možností: {}", choices.join(", "));
        }
    }
}

// ---------------------------------------------------------------- main

/// Windows: true when the program got its own fresh console, i.e. it was started by a double-click.
#[cfg(all(windows, feature = "gui"))]
fn own_console() -> bool {
    let mut ids = [0u32; 2];
    // SAFETY: the buffer is valid for two u32 values, as passed in the length argument.
    unsafe { windows_sys::Win32::System::Console::GetConsoleProcessList(ids.as_mut_ptr(), 2) == 1 }
}

#[cfg(feature = "gui")]
fn want_gui(args: &[String]) -> bool {
    if args.iter().any(|a| a == "--gui") {
        return true;
    }
    if args.iter().any(|a| a == "--cli" || a == "--soubor" || a == "--file") {
        return false;
    }
    #[cfg(windows)]
    if own_console() {
        return true;
    }
    !io::stdin().is_terminal()
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("isds-setup – uloží přihlašovací údaje k datové schránce do klíčenky systému.\n\n\
                  Použití: isds-setup [--gui | --cli] [--soubor]\n\n\
                  --gui      otevřít okno průvodce (výchozí při spuštění dvojklikem)\n\
                  --cli      průvodce v terminálu (výchozí při spuštění z terminálu)\n\
                  --soubor   jen Linux/macOS bez klíčenky: uložit do ~/.isds-mcp/secrets.json (práva 0600)");
        return ExitCode::SUCCESS;
    }
    #[cfg(feature = "gui")]
    if want_gui(&args) {
        #[cfg(windows)]
        if own_console() {
            // SAFETY: detaching from a console the process owns has no preconditions.
            unsafe { windows_sys::Win32::System::Console::FreeConsole() };
        }
        return gui::run();
    }
    run_cli(args)
}

fn run_cli(args: Vec<String>) -> ExitCode {
    if !io::stdin().is_terminal() {
        eprintln!("isds-setup je interaktivní a musí ho spustit člověk v terminálu.");
        return ExitCode::from(2);
    }

    let store = if args.iter().any(|a| a == "--soubor" || a == "--file") {
        #[cfg(unix)]
        {
            Store::File(state_dir().join("secrets.json"))
        }
        #[cfg(not(unix))]
        {
            eprintln!("Na Windows se údaje ukládají vždy do Správce pověření.");
            return ExitCode::from(2);
        }
    } else {
        Store::Keyring
    };

    println!("\n  Datové schránky – bezpečné uložení přihlašovacích údajů pro isds-mcp\n");
    println!("  Údaje se uloží jen do: {}", store.label());
    println!("  Nikam se neodesílají a agent je nikdy neuvidí.\n");

    let dir = state_dir();
    let data = match read_profiles(&dir.join("profiles.json")) {
        Ok(profiles) => profiles,
        Err(e) => {
            eprintln!("Chyba při čtení profilů: {e}");
            return ExitCode::FAILURE;
        }
    };
    let known = data["profiles"].as_object().expect("profiles");
    if !known.is_empty() {
        let list: Vec<String> = known.iter()
            .map(|(k, v)| format!("{k} ({})", v["method"].as_str().unwrap_or("?")))
            .collect();
        println!("  Stávající profily: {}\n", list.join(", "));
    }

    let name = loop {
        let n = ask(
            "1/6  Název profilu (malá písmena, číslice, _)",
            Some("osobni"),
            &[],
        )
        .to_lowercase();
        if valid_profile(&n) {
            break n;
        }
        println!("  Povolená jsou malá písmena bez diakritiky, číslice a podtržítko.");
    };
    let environment = ask(
        "2/6  Prostředí – prod (ostrá schránka) nebo test (czebox.cz)",
        Some("prod"),
        &["prod", "test"],
    );
    println!("\n     1 = Mobilní klíč eGovernmentu (doporučeno)\n     2 = jméno a heslo");
    let method = match ask("3/6  Způsob přihlášení", Some("1"), &["1", "2"]).as_str() {
        "1" => "mobile_key",
        _ => "password",
    };
    println!(
        "\n  1 = odesílání i příjem\n  2 = odesílání, odeslané zprávy a obálky nepřevzatých přijatých (neotevírá je)\n  3 = jen odesílání\n  \
         U voleb 2 a 3 použijte pověřenou osobu BEZ práva číst přijaté zprávy; přihlášení účtu s tímto právem\n  \
         doručuje dodané dokumenty (§ 17 odst. 3 zák. č. 300/2008 Sb.) a server takový účet odmítne."
    );
    let default_access = match data["profiles"][&name]["access"].as_str() {
        Some("send_sent") => "2",
        Some("send_only") => "3",
        _ => "1",
    };
    let access = match ask("4/6  Rozsah přístupu agenta", Some(default_access), &["1", "2", "3"]).as_str() {
        "2" => "send_sent",
        "3" => "send_only",
        _ => "full",
    };
    let username = Zeroizing::new(ask("5/6  Přihlašovací jméno do datové schránky", None, &[]));

    if method == "mobile_key" {
        println!(
            "\n     Komunikační kód získáte v portálu datové schránky:\n     \
                  Nastavení › Možnosti přihlášení › Přihlášení Mobilním klíčem ›\n     \
                  Přihlašování ostatních aplikací › Vygenerovat přístupové údaje\n"
        );
    }
    let what = if method == "mobile_key" {
        "Komunikační kód"
    } else {
        "Heslo"
    };
    let secret = loop {
        let a = Zeroizing::new(
            rpassword::prompt_password(format!("6/6  {what} (nezobrazuje se): "))
                .unwrap_or_default(),
        );
        if a.is_empty() {
            println!("     Údaj nesmí být prázdný.");
            continue;
        }
        let b = Zeroizing::new(
            rpassword::prompt_password("     Zadejte znovu pro kontrolu: ").unwrap_or_default(),
        );
        if *a == *b {
            break a;
        }
        println!("     Údaje se neshodují, zkuste to znovu.");
    };

    let make_default = known.is_empty()
        || ask(
            "     Nastavit jako výchozí profil? (a/n)",
            Some("a"),
            &["a", "n"],
        ) == "a";
    let profile = json!({"method": method, "environment": environment, "access": access});
    let result = save_profile(&dir, data, &name, profile, make_default, &store, (&username, &secret));
    drop(secret);
    match result {
        Ok(p) => println!(
            "\n  Hotovo. Profil '{name}' uložen ({}), údaje v úložišti: {}.",
            p.display(),
            store.label()
        ),
        Err(e) => {
            eprintln!("\n  Chyba při ukládání profilu: {e}");
            if cfg!(target_os = "linux") {
                eprintln!("  Zkontrolujte GNOME Keyring nebo KWallet, případně použijte: isds-setup --soubor");
            }
            return ExitCode::FAILURE;
        }
    }
    #[cfg(unix)]
    if let Store::File(_) = store {
        println!("  Serveru nastavte ISDS_SECRET_BACKEND=file.");
    }

    // No child process is started here: running `uvx` from the download folder could pick up a planted
    // binary (Windows searches the current directory first) right after the credentials were stored.
    let ver = env!("CARGO_PKG_VERSION");
    println!("\n  Přihlášení vyzkoušíte v terminálu příkazem: uvx isds-mcp@{ver} login {name}");
    if method == "mobile_key" {
        println!("  Poté potvrďte notifikaci v aplikaci Mobilní klíč eGovernmentu.");
    }
    println!("\n  Další krok: připojte server k agentovi, např. `claude mcp add isds -- uvx isds-mcp@{ver}`.\n");
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::fs;
    #[cfg(unix)]
    use store::{file_load, file_set};

    #[test]
    fn profile_names() {
        assert!(valid_profile("osobni"));
        assert!(valid_profile("firma_2"));
        assert!(!valid_profile("Osobní"));
        assert!(!valid_profile(""));
        assert!(!valid_profile(&"a".repeat(33)));
    }

    #[cfg(unix)]
    #[test]
    fn credential_rotation_preserves_current_profile() {
        let dir = env::temp_dir().join(format!("isds-rotate-test-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("profiles.json");
        let secrets = dir.join("secrets.json");
        let store = Store::File(secrets.clone());
        let profile = json!({"method": "password", "environment": "prod", "access": "send_only"});
        let legacy = json!({"default": "office", "profiles": {"office": profile}});
        store::write_private(&path, legacy.to_string().as_bytes()).unwrap();
        store.set("office:username", "old").unwrap();
        store.set("office:secret", "old-code").unwrap();
        let rotate = |snapshot| {
            save_profile(&dir, snapshot, "office", profile.clone(), true,
                         &store, ("new", "new-code"))
        };
        rotate(legacy.clone()).unwrap();
        let updated = read_profiles(&path).unwrap();
        let entry = &updated["profiles"]["office"];
        assert_eq!(entry["access"], "send_only");
        let revision = entry["revision"].as_str().unwrap();
        assert_eq!(revision.len(), 32);
        assert!(store.check(&format!("office:{revision}:secret"), "new-code"));
        assert!(rotate(legacy).is_err());
        rotate(updated.clone()).unwrap();
        assert_ne!(read_profiles(&path).unwrap(), updated);
        let keys = file_load(&secrets).unwrap();
        assert_eq!(keys.len(), 2);
        assert!(!keys.contains_key("office:secret"));
        assert!(!keys.contains_key(&format!("office:{revision}:secret")));
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn file_store_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = env::temp_dir().join(format!("isds-setup-test-{}", std::process::id()));
        let p = dir.join("secrets.json");
        file_set(&p, "osobni:secret", "tajne").unwrap();
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(file_load(&p).unwrap()["osobni:secret"], "tajne");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(file_load(&p).is_err());
        fs::remove_dir_all(dir).ok();
    }
}
