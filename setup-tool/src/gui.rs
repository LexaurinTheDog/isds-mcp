//! Okno průvodce (Slint, softwarové vykreslování). Síť a klíčenka běží mimo vlákno uživatelského rozhraní.
//!
//! Tajný údaj se z pole okna přečte jednou do `Zeroizing<String>` a pole se hned vyprázdní. Vnitřní kopie
//! řetězce v knihovně Slint (SharedString) nelze vynulovat; okno proto žije jen po dobu nastavení.

use std::cell::RefCell;
use std::process::ExitCode;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use serde_json::{json, Value};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use zeroize::Zeroizing;

use crate::clients::{self, Client, ServerConfig};
use crate::profile::{delete_profile, free_name, read_profiles, save_profile, state_dir, valid_profile};
use crate::store::Store;
use crate::verify::{self, Account, VerifyError};

slint::include_modules!();

#[derive(Default)]
struct Draft {
    username: Zeroizing<String>,
    secret: Zeroizing<String>,
}

fn profiles() -> Result<Value, String> {
    read_profiles(&state_dir().join("profiles.json"))
}

fn access_key(i: i32) -> &'static str {
    match i {
        1 => "send_sent",
        2 => "send_only",
        _ => "full",
    }
}

fn describe(v: &Value) -> String {
    let method = match v["method"].as_str() {
        Some("mobile_key") => "Mobilní klíč",
        Some("password") => "heslo",
        _ => "?",
    };
    let access = match v["access"].as_str() {
        Some("send_sent") => "odesílání a odeslané",
        Some("send_only") => "jen odesílání",
        _ => "plný přístup",
    };
    let env = if v["environment"] == "test" { ", test" } else { "" };
    format!("{method}, {access}{env}")
}

fn refresh_home(app: &App) {
    match profiles() {
        Ok(data) => {
            let rows: Vec<ProfileRow> = data["profiles"]
                .as_object()
                .map(|m| {
                    m.iter()
                        .map(|(k, v)| {
                            let def = if data["default"] == json!(k) { " · výchozí" } else { "" };
                            ProfileRow { name: k.into(), detail: format!("{}{def}", describe(v)).into() }
                        })
                        .collect()
                })
                .unwrap_or_default();
            app.set_has_profiles(!rows.is_empty());
            app.set_profiles(ModelRc::new(VecModel::from(rows)));
        }
        Err(e) => app.set_home_message(format!("Profily nelze načíst: {e}").into()),
    }
}

fn yesno(b: bool) -> &'static str {
    if b {
        "ano"
    } else {
        "ne"
    }
}

fn rights_text(a: &Account) -> String {
    let name = if a.box_name.is_empty() { "–".to_string() } else { a.box_name.clone() };
    format!(
        "Schránka: {name} ({})\nTyp uživatele: {}\nOdesílat zprávy: {}\nČíst přijaté zprávy: {}\nSeznamy zpráv a doručenky: {}\nVyhledávat schránky: {}",
        a.box_id,
        if a.user_type.is_empty() { "–" } else { &a.user_type },
        yesno(a.can_send()),
        yesno(a.can_read_received()),
        yesno(a.can_view_lists()),
        yesno(a.can_search()),
    )
}

fn open_url(url: &str) {
    use std::process::Command;
    // Absolute paths only: a bare program name could resolve to a planted binary in the download folder.
    let r = if cfg!(target_os = "macos") {
        Command::new("/usr/bin/open").arg(url).spawn()
    } else if cfg!(windows) {
        let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        Command::new(format!(r"{root}\explorer.exe")).arg(url).spawn()
    } else {
        Command::new("/usr/bin/xdg-open").arg(url).spawn()
    };
    let _ = r;
}

struct Ui {
    app: slint::Weak<App>,
    draft: RefCell<Draft>,
    cancel: RefCell<Arc<AtomicBool>>,
    countdown: slint::Timer,
}

impl Ui {
    fn app(&self) -> App {
        self.app.upgrade().expect("okno")
    }

    fn clear_draft(&self) {
        *self.draft.borrow_mut() = Draft::default();
        self.app().set_secret(SharedString::new());
    }

    fn server_config(&self) -> Result<Option<ServerConfig>, String> {
        let app = self.app();
        let Some(uvx) = clients::find_uvx() else { return Ok(None) };
        let folder = app.get_folder().trim().to_string();
        let file_root = if folder.is_empty() { None } else { Some(clients::check_folder(folder.as_ref())?) };
        Ok(Some(ServerConfig { uvx, file_root, allow_send: app.get_allow_send() }))
    }

    fn refresh_connect(&self) {
        let app = self.app();
        app.set_uvx_path(clients::find_uvx().map(|p| p.display().to_string()).unwrap_or_default().into());
        let rows: Vec<ClientRow> = Client::ALL
            .iter()
            .map(|c| match c.config_path() {
                Some(p) => ClientRow { label: c.label().into(), status: p.display().to_string().into(), available: true },
                None => ClientRow { label: c.label().into(), status: "na tomto počítači nenalezeno".into(), available: false },
            })
            .collect();
        app.set_clients(ModelRc::new(VecModel::from(rows)));
        match self.server_config() {
            Ok(Some(cfg)) => app.set_snippet(cfg.snippet().into()),
            Ok(None) => app.set_snippet(SharedString::new()),
            Err(e) => app.set_snippet(format!("({e})").into()),
        }
    }

    fn start_countdown(self: &Rc<Self>) {
        let deadline = Instant::now() + verify::MOBILE_KEY_TIMEOUT;
        let weak = self.app.clone();
        let tick = move || {
            if let Some(app) = weak.upgrade() {
                let left = deadline.saturating_duration_since(Instant::now()).as_secs();
                app.set_verify_status(format!("Potvrďte přihlášení v aplikaci Mobilní klíč eGovernmentu. Zbývá {left} s.").into());
            }
        };
        tick();
        self.countdown.start(slint::TimerMode::Repeated, std::time::Duration::from_secs(1), tick);
    }

    fn validate_add(&self) {
        let app = self.app();
        app.set_add_error(SharedString::new());
        let username = Zeroizing::new(app.get_username().trim().to_string());
        let secret = Zeroizing::new(app.get_secret().to_string());
        app.set_secret(SharedString::new());
        let name = app.get_profile_name().trim().to_lowercase();
        let err = if username.is_empty() {
            Some("Vyplňte přihlašovací jméno.")
        } else if secret.is_empty() && self.draft.borrow().secret.is_empty() {
            Some(if app.get_method() == 0 { "Vyplňte komunikační kód." } else { "Vyplňte heslo." })
        } else if !valid_profile(&name) {
            Some("Název profilu smí obsahovat jen malá písmena bez diakritiky, číslice a podtržítko (nejvýše 32 znaků).")
        } else {
            None
        };
        if let Some(e) = err {
            app.set_add_error(e.into());
            return;
        }
        let mut d = self.draft.borrow_mut();
        d.username = username;
        if !secret.is_empty() {
            d.secret = secret;
        }
        app.set_profile_name(name.into());
        app.set_verify_status(SharedString::new());
        app.set_verify_error(SharedString::new());
        app.set_rights(SharedString::new());
        app.set_can_retry_later(false);
        app.set_saved(false);
        app.set_page(2);
    }

    /// Profile JSON and the snapshot of profiles.json it will be saved against.
    fn prepare(&self) -> Result<(Value, Value, String, bool), String> {
        let app = self.app();
        let data = profiles()?;
        let name = app.get_profile_name().to_string();
        let mut p = json!({
            "method": if app.get_method() == 0 { "mobile_key" } else { "password" },
            "environment": if app.get_test_env() { "test" } else { "prod" },
            "access": access_key(app.get_access()),
        });
        if app.get_access() != 0 && app.get_allow_read() {
            p["allow_read_rights"] = json!(true);
        }
        let make_default = app.get_make_default() || !app.get_has_profiles();
        Ok((data, p, name, make_default))
    }

    fn save_unverified(&self) {
        let app = self.app();
        let (data, p, name, def) = match self.prepare() {
            Ok(v) => v,
            Err(e) => return app.set_verify_error(e.into()),
        };
        let d = self.draft.borrow();
        let r = save_profile(&state_dir(), data, &name, p, def, &Store::Keyring, (&d.username, &d.secret));
        drop(d);
        self.finish_save(r.map(|_| None));
    }

    fn finish_save(&self, r: Result<Option<Account>, String>) {
        let app = self.app();
        match r {
            Ok(acc) => {
                self.clear_draft();
                let name = app.get_profile_name();
                app.set_verify_status(match &acc {
                    Some(_) => format!("Přihlášení ověřeno. Profil „{name}“ je uložen v úložišti systému."),
                    None => format!("Profil „{name}“ je uložen bez ověření. Přihlášení proběhne při prvním použití agentem."),
                }.into());
                app.set_verify_error(SharedString::new());
                app.set_saved(true);
                refresh_home(&app);
            }
            Err(e) => app.set_verify_error(format!("Uložení selhalo: {e}").into()),
        }
    }

    fn verify_and_save(self: &Rc<Self>) {
        let app = self.app();
        let (data, p, name, def) = match self.prepare() {
            Ok(v) => v,
            Err(e) => return app.set_verify_error(e.into()),
        };
        let (username, secret) = {
            let d = self.draft.borrow();
            (d.username.clone(), d.secret.clone())
        };
        let mobile = app.get_method() == 0;
        let test = app.get_test_env();
        let limited = app.get_access() != 0;
        let allow_read = app.get_allow_read();
        let cancel = Arc::new(AtomicBool::new(false));
        *self.cancel.borrow_mut() = cancel.clone();
        app.set_busy(true);
        app.set_verify_error(SharedString::new());
        app.set_rights(SharedString::new());
        app.set_verify_status((if mobile { "Odesílám požadavek do ISDS…" } else { "Přihlašuji se do ISDS…" }).into());
        let weak = self.app.clone();
        std::thread::spawn(move || {
            let waiting = weak.clone();
            let result = if mobile {
                verify::mobile_key(&username, &secret, test, &cancel, move || {
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(a) = waiting.upgrade() {
                            a.invoke_mobile_waiting();
                        }
                    });
                })
            } else {
                verify::password(&username, &secret, test)
            };
            // Save in the worker too: the keyring may block (Secret Service prompt) and must not freeze the window.
            let outcome: Result<Account, (VerifyError, Option<Account>)> = match result {
                Ok(acc) if limited && acc.can_read_received() && !allow_read => Err((
                    VerifyError::Rejected(
                        "Účet má právo číst přijaté zprávy, ale zvolili jste omezený přístup. Profil jsem neuložil. \
                         Oprávněná osoba nebo administrátor ať v portálu ISDS (Nastavení › Uživatelé) založí pověřenou osobu \
                         jen s právy „Posílat zprávy a číst odeslané“ a „Vyhledávat schránky“ a zadejte její údaje."
                            .into(),
                    ),
                    Some(acc),
                )),
                Ok(acc) => match save_profile(&state_dir(), data, &name, p, def, &Store::Keyring, (&username, &secret)) {
                    Ok(_) => Ok(acc),
                    Err(e) => Err((VerifyError::Unavailable(format!("Přihlášení je v pořádku, ale uložení selhalo: {e}")), Some(acc))),
                },
                Err(e) => Err((e, None)),
            };
            drop(secret);
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(a) = weak.upgrade() {
                    a.set_busy(false);
                    a.invoke_verify_finished();
                    match outcome {
                        Ok(acc) => {
                            a.invoke_verified_ok();
                            a.set_rights(rights_text(&acc).into());
                            if !acc.can_send() {
                                a.set_verify_error("Pozor: účet nemá právo odesílat zprávy.".into());
                            }
                        }
                        Err((e, acc)) => {
                            if let Some(acc) = acc {
                                a.set_rights(rights_text(&acc).into());
                            }
                            a.set_verify_status(SharedString::new());
                            a.set_can_retry_later(matches!(e, VerifyError::Unavailable(_) | VerifyError::NotConfirmed(_)));
                            let hint = match e {
                                VerifyError::Rejected(_) => " Opravte údaje tlačítkem Zpět.",
                                VerifyError::Unavailable(_) => " Uložené údaje jsem neměnil.",
                                _ => "",
                            };
                            a.set_verify_error(format!("{}{hint}", e.message()).into());
                        }
                    }
                }
            });
        });
    }
}

pub fn run() -> ExitCode {
    let app = match App::new() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("Okno průvodce nelze otevřít ({e}). Spusťte: isds-setup --cli");
            return ExitCode::FAILURE;
        }
    };
    app.set_version(env!("CARGO_PKG_VERSION").into());
    app.set_store_label(Store::Keyring.label().into());
    refresh_home(&app);

    let ui = Rc::new(Ui {
        app: app.as_weak(),
        draft: RefCell::new(Draft::default()),
        cancel: RefCell::new(Arc::new(AtomicBool::new(false))),
        countdown: slint::Timer::default(),
    });

    let u = ui.clone();
    app.on_add_new(move || {
        let a = u.app();
        u.clear_draft();
        let data = profiles().unwrap_or_else(|_| json!({"profiles": {}}));
        a.set_profile_name(free_name(&data, "kancelar").into());
        a.set_username(SharedString::new());
        a.set_add_error(SharedString::new());
        a.set_advanced(false);
        a.set_allow_read(false);
        a.set_make_default(!a.get_has_profiles());
        a.set_page(1);
    });
    let u = ui.clone();
    app.on_delete_profile(move |name| {
        let a = u.app();
        let r = profiles().and_then(|d| delete_profile(&state_dir(), d, &name, &Store::Keyring));
        a.set_home_message(match r {
            Ok(()) => format!("Profil „{name}“ i jeho údaje jsou smazány.").into(),
            Err(e) => format!("Smazání selhalo: {e}").into(),
        });
        refresh_home(&a);
    });
    let u = ui.clone();
    app.on_validate_add(move || u.validate_add());
    let u = ui.clone();
    app.on_save_unverified(move || u.save_unverified());
    let u = ui.clone();
    app.on_verify_and_save(move || u.verify_and_save());
    let u = ui.clone();
    app.on_cancel_verify(move || {
        u.cancel.borrow().store(true, Ordering::Relaxed);
        u.countdown.stop();
    });
    let u = ui.clone();
    app.on_mobile_waiting(move || u.start_countdown());
    let u = ui.clone();
    app.on_verify_finished(move || u.countdown.stop());
    let u = ui.clone();
    app.on_verified_ok(move || u.finish_save(Ok(Some(Account {
        box_id: String::new(), box_name: String::new(), user_type: String::new(), privileges: 0,
    }))));
    let u = ui.clone();
    app.on_open_connect(move || {
        let a = u.app();
        a.set_connect_message(SharedString::new());
        u.refresh_connect();
        a.set_page(3);
    });
    let u = ui.clone();
    app.on_refresh_snippet(move || u.refresh_connect());
    let u = ui.clone();
    app.on_pick_folder(move || {
        if let Some(dir) = rfd::FileDialog::new().set_title("Složka s podáními").pick_folder() {
            u.app().set_folder(dir.display().to_string().into());
            u.refresh_connect();
        }
    });
    let u = ui.clone();
    app.on_connect_client(move |i| {
        let a = u.app();
        let Some(client) = Client::ALL.get(i as usize).copied() else { return };
        let msg = match u.server_config() {
            Ok(None) => "Nejdřív nainstalujte nástroj uv.".to_string(),
            Err(e) => e,
            Ok(Some(cfg)) => match clients::connect(client, &cfg) {
                Ok(backup) => {
                    let b = backup.map(|p| format!(" Záloha původního nastavení: {}.", p.display())).unwrap_or_default();
                    format!("{} je připojen. Aplikaci úplně ukončete a znovu spusťte, aby nastavení načetla.{b}", client.label())
                }
                Err(e) => e,
            },
        };
        a.set_connect_message(msg.into());
    });
    app.on_open_url(|url| open_url(&url));

    // Debug builds only: open a given page for visual checks (screenshots in CI and during development).
    #[cfg(debug_assertions)]
    if let Some(page) = std::env::var("ISDS_SETUP_DEBUG_PAGE").ok().and_then(|v| v.parse().ok()) {
        if page == 1 {
            app.invoke_add_new();
        } else if page == 3 {
            app.invoke_open_connect();
        } else {
            app.set_page(page);
        }
    }
    let r = app.run();
    ui.clear_draft();
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("Okno průvodce selhalo ({e}). Spusťte: isds-setup --cli");
            ExitCode::FAILURE
        }
    }
}
