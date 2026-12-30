"""Interactive terminal commands. Secrets are typed by the user here and go straight to the keychain.

These commands are deliberately not exposed as MCP tools: an agent never sees or handles credentials.
"""

from __future__ import annotations

import contextlib
import getpass
import os
import sys
import time
from secrets import token_hex

from isds_core import Environment, IsdsClient, IsdsError, mobile_key

from . import safety
from .config import (
    ACCESS_LABELS,
    NAME_RE,
    Settings,
    keychain_delete,
    keychain_get,
    keychain_set,
    load_profile_file,
    save_profile_file,
)


def _ask(prompt: str, default: str | None = None, choices: tuple[str, ...] | None = None) -> str:
    hint = f" [{default}]" if default else ""
    if default == "" and choices is None:
        return input(f"{prompt}: ").strip()
    while True:
        v = input(f"{prompt}{hint}: ").strip() or (default or "")
        if v and (not choices or v in choices):
            return v
        if choices:
            print(f"  Zadejte jednu z možností: {', '.join(choices)}")


def _require_tty() -> None:
    if not sys.stdin.isatty():
        print("Tento příkaz je interaktivní a musí ho spustit uživatel v terminálu.", file=sys.stderr)
        raise SystemExit(2)


@contextlib.contextmanager
def _edit_profiles(settings: Settings):
    """Serialize setup and removal with the Rust wizard, including updates to the POSIX secret file."""
    from .safety import private_dir

    path = private_dir(settings.state_dir) / "profiles.lock"
    if path.is_symlink():
        raise PermissionError(f"{path} je symbolický odkaz.")
    fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        safety.lock_fd(fd, time.monotonic() + 60, "Profily právě upravuje jiný proces (isds-mcp nebo isds-setup). "
                                                  "Zkuste to za chvíli znovu.")
        try:
            data = load_profile_file(settings.state_dir)
            if settings.refresh_profiles().profiles != settings.profiles:
                raise RuntimeError("Profily se mezitím změnily. Spusťte příkaz znovu.")
            yield data
        finally:
            safety.unlock_fd(fd)
    finally:
        os.close(fd)


def setup() -> int:
    _require_tty()
    s = Settings.from_env()
    from . import secrets

    print("Nastavení profilu datové schránky.")
    print(f"Údaje se uloží jen do úložiště: {secrets.describe()}\n")
    while True:
        name = _ask("Název profilu (malá písmena, číslice, _)", "osobni").lower()
        if NAME_RE.fullmatch(name):
            break
    env = _ask("Prostředí: prod (ostré) nebo test (czebox.cz)", "prod", ("prod", "test"))
    print("\nZpůsob přihlášení:\n  1 = Mobilní klíč eGovernmentu (doporučeno)\n  2 = jméno a heslo")
    method = {"1": "mobile_key", "2": "password"}[_ask("Volba", "1", ("1", "2"))]
    print("\nRozsah přístupu agenta k této schránce:\n"
          "  1 = odesílání i příjem (čtení a stahování přijatých zpráv)\n"
          "  2 = odesílání, odeslané zprávy (seznam, stažení, přílohy, doručenky) a obálky nepřevzatých přijatých\n"
          "      zpráv; přijaté zprávy nikdy neotevře\n"
          "  3 = jen odesílání")
    old = s.profiles.get(name)
    choices = {"1": "full", "2": "send_sent", "3": "send_only"}
    default_access = next((k for k, v in choices.items() if old and old.access == v), "1")
    access = choices[_ask("Volba", default_access, tuple(choices))]
    allow_read = False
    if access != "full":
        print("\nPro omezený přístup použijte účet pověřené osoby, která v ISDS NEMÁ právo číst přijaté zprávy\n"
              "(jen „Posílat zprávy a číst odeslané“, „Vyhledávat schránky“, případně „Zobrazovat seznamy a\n"
              "doručenky“). Výpis přijatých zpráv účtem s právem čtení doručuje dodané dokumenty (§ 17 odst. 3 zák. č.\n"
              "300/2008 Sb.) a server takový účet u omezeného profilu odmítne.")
        allow_read = _ask("Přesto povolit účet s právem čtení (jen odesílání a odeslané; přijaté nikdy nevypíše)? (a/n)", "n",
                          ("a", "n")) == "a"
    username = _ask("Přihlašovací jméno do datové schránky")
    if method == "mobile_key":
        print("\nKomunikační kód vygenerujete v portálu ISDS: Nastavení > Možnosti přihlášení >\n"
              "Přihlášení Mobilním klíčem > Vygenerovat přístupové údaje.")
        secret = getpass.getpass("Komunikační kód (nezobrazuje se): ")
    else:
        secret = getpass.getpass("Heslo (nezobrazuje se): ")
    if not secret:
        print("Prázdný údaj, nic neukládám.", file=sys.stderr)
        return 1
    make_default = not s.profiles or _ask("Nastavit jako výchozí profil? (a/n)", "a", ("a", "n")) == "a"
    revision = token_hex(16)
    key = f"{name}:{revision}"
    with _edit_profiles(s) as data:
        data["profiles"][name] = {"method": method, "environment": env, "access": access, "revision": revision}
        if allow_read:
            data["profiles"][name]["allow_read_rights"] = True
        if not data.get("default") or make_default:
            data["default"] = name
        try:
            for item, value in (("username", username), ("secret", secret)):
                keychain_set(key, item, value)
                if keychain_get(key, item) != value:
                    raise RuntimeError("Uložené údaje se nepodařilo ověřit.")
            save_profile_file(s.state_dir, data)
        except Exception:
            with contextlib.suppress(Exception):  # never replace the original error with a rollback error
                keychain_delete(key)
            raise
        if old and old.source == "keychain":
            keychain_delete(old.credential_key)

    print(f"\nProfil '{name}' uložen. Jméno i tajný údaj jsou v úložišti: {secrets.describe()}.")
    if _ask("Vyzkoušet přihlášení hned? (a/n)", "a", ("a", "n")) == "a":
        return login(name)
    return 0


def login(name: str) -> int:
    _require_tty()
    s = Settings.from_env()
    p = s.profile(name)
    try:
        with contextlib.ExitStack() as stack:
            if p.method == "mobile_key":
                sess = mobile_key.login(
                    p.username(), p.secret(), p.environment, timeout_s=s.mobile_key_timeout_s,
                    on_waiting=lambda: print("Potvrďte přihlášení v aplikaci Mobilní klíč eGovernmentu…"))
                stack.callback(sess.logout)
                c = stack.enter_context(IsdsClient.from_session(sess))
            else:
                c = stack.enter_context(IsdsClient(p.username(), p.secret(), p.environment))
            user = c.user_info()
            restricted = p.access != "full" and user.can_read_received
            box = None if restricted and not p.allow_read_rights else c.owner_info()
    except (IsdsError, RuntimeError) as e:
        print(f"Přihlášení selhalo: {e}", file=sys.stderr)
        return 1
    if box is not None:
        print(f"Přihlášení v pořádku: schránka {box.box_id} ({box.box_type}), {box.name}.")
    u = user.to_dict()
    yes = lambda b: "ano" if b else "ne"  # noqa: E731
    print(f"Účet: {u['user_type']}, práva: číst přijaté {yes(u['can_read_received'])}, do vlastních rukou "
          f"{yes(u['can_read_personal_delivery'])}, odesílat {yes(u['can_send'])}, seznamy a doručenky "
          f"{yes(u['can_view_lists'])}, vyhledávat {yes(u['can_search'])}.")
    print(f"Nastavený přístup agenta: {ACCESS_LABELS[p.access]}.")
    if restricted:
        print("POZOR: účet smí číst přijaté zprávy; výpis přijatých zpráv by doručil dodané dokumenty.\n"
              + ("Profil to výslovně povoluje." if p.allow_read_rights else
                 "Server tento účet pro omezený profil odmítne. Použijte pověřenou osobu bez práva čtení."))
        return 0 if p.allow_read_rights else 1
    if not u["can_send"] and p.allows("send"):
        print("POZOR: účet nemá právo odesílat zprávy.")
    return 0


def profiles() -> int:
    s = Settings.from_env()
    if not s.profiles:
        print("Žádný profil. Založte ho příkazem: isds-mcp setup")
    for p in s.profiles.values():
        mark = "*" if p.name == s.default_profile else " "
        print(f"{mark} {p.name:16} {p.environment.value:5} {p.method:11} {ACCESS_LABELS[p.access]:40} ({p.source})")
    return 0


def remove(name: str) -> int:
    _require_tty()
    s = Settings.from_env()
    if not NAME_RE.fullmatch(name) or name not in s.profiles or s.profiles[name].source != "keychain":
        print("Zadejte název existujícího uloženého profilu.", file=sys.stderr)
        return 1
    if _ask(f"Opravdu smazat profil '{name}' i jeho údaje z klíčenky? (a/n)", "n", ("a", "n")) != "a":
        return 1
    with _edit_profiles(s) as data:
        del data["profiles"][name]
        if data.get("default") == name:
            data["default"] = next(iter(data["profiles"]), None)
        save_profile_file(s.state_dir, data)
        keychain_delete(s.profiles[name].credential_key)
    print(f"Profil '{name}' i údaje v klíčence smazány.")
    return 0


def approve(draft_ids: list[str]) -> int:
    """Human approval of prepared drafts, typed by the user in a terminal (not an MCP tool)."""
    _require_tty()
    from . import server

    rc = 0
    for draft_id in draft_ids:
        try:
            d = server._load_draft(draft_id)
        except (ValueError, PermissionError, FileNotFoundError, RuntimeError) as e:
            print(f"{draft_id}: {e}", file=sys.stderr)
            rc = 1
            continue
        print(f"\nKoncept {draft_id}\n" + server.describe_draft(d))
        print("\nOdeslání datové zprávy je nevratný právní úkon.")
        if _ask("Pro schválení napište ODESLAT", "", None) == "ODESLAT":
            server.approve_draft(draft_id, d["fingerprint"])
            print("Schváleno. Agent teď může zprávu odeslat.")
        else:
            print("Neschváleno.")
            rc = 1
    return rc


def doctor() -> int:
    from . import secrets

    print(f"Úložiště tajných údajů: {secrets.describe()}")
    return profiles()


def run(argv: list[str]) -> int:
    cmd, args = argv[0], argv[1:]
    if cmd == "setup":
        return setup()
    if cmd == "doctor":
        return doctor()
    if cmd == "profiles":
        return profiles()
    if cmd == "login" and len(args) == 1:
        return login(args[0])
    if cmd == "approve" and args:
        return approve(args)
    if cmd == "remove" and len(args) == 1:
        return remove(args[0])
    if cmd == "set-password":
        print("Příkaz set-password nahradil 'isds-mcp setup'.")
        return setup()
    print("Neznámý příkaz. Viz isds-mcp --help", file=sys.stderr)
    return 2


__all__ = ["run", "Environment"]
