"""Interactive terminal commands. Secrets are typed by the user here and go straight to the keychain.

These commands are deliberately not exposed as MCP tools: an agent never sees or handles credentials.
"""

from __future__ import annotations

import getpass
import sys

from isds_core import Environment, IsdsClient, IsdsError, mobile_key

from .config import NAME_RE, Settings, keychain_delete, keychain_set, load_profile_file, save_profile_file


def _ask(prompt: str, default: str | None = None, choices: tuple[str, ...] | None = None) -> str:
    hint = f" [{default}]" if default else ""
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


def setup() -> int:
    _require_tty()
    s = Settings.from_env()
    data = load_profile_file(s.state_dir)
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
    keychain_set(name, "username", username)
    keychain_set(name, "secret", secret)
    data["profiles"][name] = {"method": method, "environment": env}
    if not data.get("default") or _ask("Nastavit jako výchozí profil? (a/n)", "a", ("a", "n")) == "a":
        data["default"] = name
    save_profile_file(s.state_dir, data)
    from . import secrets

    print(f"\nProfil '{name}' uložen. Jméno i tajný údaj jsou v úložišti: {secrets.describe()}.")
    if _ask("Vyzkoušet přihlášení hned? (a/n)", "a", ("a", "n")) == "a":
        return login(name)
    return 0


def login(name: str) -> int:
    s = Settings.from_env()
    p = s.profile(name)
    try:
        if p.method == "mobile_key":
            sess = mobile_key.login(p.username(), p.secret(), p.environment, timeout_s=s.mobile_key_timeout_s,
                                    on_waiting=lambda: print("Potvrďte přihlášení v aplikaci Mobilní klíč eGovernmentu…"))
            try:
                with IsdsClient.from_session(sess) as c:
                    box = c.owner_info()
            finally:
                sess.logout()
        else:
            with IsdsClient(p.username(), p.secret(), p.environment) as c:
                box = c.owner_info()
    except (IsdsError, RuntimeError) as e:
        print(f"Přihlášení selhalo: {e}", file=sys.stderr)
        return 1
    print(f"Přihlášení v pořádku: schránka {box.box_id} ({box.box_type}), {box.name}.")
    return 0


def profiles() -> int:
    s = Settings.from_env()
    if not s.profiles:
        print("Žádný profil. Založte ho příkazem: isds-mcp setup")
    for p in s.profiles.values():
        mark = "*" if p.name == s.default_profile else " "
        print(f"{mark} {p.name:16} {p.environment.value:5} {p.method:11} ({p.source})")
    return 0


def remove(name: str) -> int:
    s = Settings.from_env()
    data = load_profile_file(s.state_dir)
    data["profiles"].pop(name, None)
    if data.get("default") == name:
        data["default"] = next(iter(data["profiles"]), None)
    save_profile_file(s.state_dir, data)
    keychain_delete(name)
    print(f"Profil '{name}' i údaje v klíčence smazány.")
    return 0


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
    if cmd == "remove" and len(args) == 1:
        return remove(args[0])
    if cmd == "set-password":
        print("Příkaz set-password nahradil 'isds-mcp setup'.")
        return setup()
    print("Neznámý příkaz. Viz isds-mcp --help", file=sys.stderr)
    return 2


__all__ = ["run", "Environment"]
