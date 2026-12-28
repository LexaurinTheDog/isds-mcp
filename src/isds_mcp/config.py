"""Configuration. Secrets live only in the OS keychain and never pass through MCP tools.

Profiles file (``~/.isds-mcp/profiles.json``) holds only non-secret data::

    {"default": "osobni",
     "profiles": {"osobni": {"method": "mobile_key", "environment": "prod"}}}

Secret store entries (service ``isds-mcp``, see ``isds_mcp.secrets``): ``<profile>:username`` and ``<profile>:secret``
(password, or the Mobilní klíč communication code). They are written only by the interactive
``isds-mcp setup`` command run by the user in a terminal.

Legacy environment variables (``ISDS_USERNAME`` / ``ISDS_PASSWORD``, ``ISDS_PROFILES``) are accepted
only with ``ISDS_ALLOW_ENV_SECRETS=true``: MCP client config files are readable by agents. The values are
moved out of ``os.environ`` at startup so child processes do not inherit them.
"""

from __future__ import annotations

import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path

from isds_core import Environment

METHODS = ("password", "mobile_key")
# full      = odesílání i příjem (čtení a stahování přijatých zpráv)
# send_sent = odesílání + seznam, doručenky a stažení odeslaných zpráv; přijaté zprávy nikdy
# send_only = jen odesílání (příprava konceptu, vyhledání adresáta, odeslání)
ACCESS_LEVELS = ("full", "send_sent", "send_only")
ACCESS_LABELS = {"full": "odesílání i příjem", "send_sent": "odesílání a odeslané zprávy",
                 "send_only": "jen odesílání"}
NAME_RE = re.compile(r"[a-z0-9_]{1,32}")
_SENSITIVE_PARTS = {".ssh", ".gnupg", ".aws", ".azure", ".kube", ".docker", ".config", ".netrc", ".pgpass",
                    ".git-credentials", ".password-store", ".isds-mcp", "keychains", ".env", ".git", ".npmrc",
                    ".pypirc", ".claude", ".codex", ".gcloud", ".cursor", ".vscode"}
_CASE_INSENSITIVE = sys.platform in ("darwin", "win32")


def _key_parts(p: Path) -> tuple[str, ...]:
    return tuple(x.casefold() for x in p.parts) if _CASE_INSENSITIVE else p.parts


_SECRET_SUFFIXES = (".env", ".key", ".pem", ".p12", ".pfx", ".kdbx", ".keychain", ".keychain-db", ".gpg", ".asc",
                    ".ppk", ".jks", ".keystore")
_SECRET_WORDS = ("credential", "secret", "passw", "hesl", "token", "id_rsa", "id_ed25519", "id_ecdsa")


def _sensitive(p: Path) -> bool:
    """Hidden components (dot-files/-dirs) and secret-looking file names are never attachable."""
    for part in p.parts[1:]:
        c = part.casefold()
        if c.startswith(".") or c in _SENSITIVE_PARTS:
            return True
    name = p.name.casefold()
    return name.endswith(_SECRET_SUFFIXES) or any(w in name for w in _SECRET_WORDS) or \
        name in ("claude_desktop_config.json", "config.toml", "mcp.json", "profiles.json")


def _within(child: Path, parent: Path) -> bool:
    """child == parent or below it; case-insensitive on macOS/Windows file systems."""
    c, q = _key_parts(child), _key_parts(parent)
    return c[:len(q)] == q
_ENV_SECRETS: dict[str, str] = {}


def _capture_env_secrets() -> None:
    """Move legacy env passwords into process memory (not inherited by subprocesses)."""
    for k in [k for k in os.environ if k.startswith("ISDS_") and k.endswith("_PASSWORD")]:
        _ENV_SECRETS[k] = os.environ.pop(k)


def _env_secret(key: str) -> str | None:
    return _ENV_SECRETS.get(key) or os.environ.get(key)


def _flag(name: str, default: bool = False) -> bool:
    v = os.environ.get(name)
    return default if v is None else v.strip().lower() in ("1", "true", "yes", "on")


def keychain_get(profile: str, item: str) -> str | None:
    from . import secrets

    return secrets.store().get(f"{profile}:{item}")


def keychain_set(profile: str, item: str, value: str) -> None:
    from . import secrets

    secrets.store().set(f"{profile}:{item}", value)


def keychain_delete(profile: str) -> None:
    from . import secrets

    for item in ("username", "secret"):
        secrets.store().delete(f"{profile}:{item}")


@dataclass(frozen=True)
class Profile:
    name: str
    environment: Environment
    method: str = "password"
    source: str = "keychain"  # keychain | env
    access: str = "full"
    # send-limited profiles refuse accounts that can read received messages, because every login of such
    # an account delivers them (§ 17 odst. 3 zák. č. 300/2008 Sb.); set true to accept that knowingly
    allow_read_rights: bool = False

    def _env_prefix(self) -> str:
        return "ISDS" if self.name == "default" else f"ISDS_{self.name.upper()}"

    def username(self) -> str:
        if self.source == "env":
            u = os.environ.get(f"{self._env_prefix()}_USERNAME")
        else:
            u = keychain_get(self.name, "username")
        if not u:
            raise RuntimeError(f"Profil '{self.name}' nemá uložené přihlašovací jméno. Uživatel spustí v terminálu: "
                               f"isds-mcp setup")
        return u

    def secret(self) -> str:
        if self.source == "env":
            v = _env_secret(f"{self._env_prefix()}_PASSWORD") or keychain_get(self.name, "secret")
        else:
            v = keychain_get(self.name, "secret")
        if not v:
            what = "komunikační kód" if self.method == "mobile_key" else "heslo"
            raise RuntimeError(f"Profil '{self.name}' nemá v klíčence {what}. Uživatel spustí v terminálu: isds-mcp setup")
        return v

    def public(self) -> dict:
        return {"name": self.name, "environment": self.environment.value, "method": self.method,
                "access": self.access, "access_label": ACCESS_LABELS[self.access]}

    def allows(self, capability: str) -> bool:
        """capability: send | read_sent | read_received"""
        return {"full": True, "send_sent": capability in ("send", "read_sent"),
                "send_only": capability == "send"}[self.access]


def profiles_path(state_dir: Path) -> Path:
    return state_dir / "profiles.json"


def load_profile_file(state_dir: Path) -> dict:
    p = profiles_path(state_dir)
    if not p.exists():
        return {"default": None, "profiles": {}}
    from .safety import read_regular

    data = json.loads(read_regular(p, 1_000_000))
    data.setdefault("profiles", {})
    return data


def save_profile_file(state_dir: Path, data: dict) -> None:
    from .safety import write_private

    write_private(profiles_path(state_dir), json.dumps(data, ensure_ascii=False, indent=2).encode())


@dataclass(frozen=True)
class Settings:
    profiles: dict[str, Profile]
    default_profile: str
    allow_send: bool
    max_batch: int
    batch_delay_s: float
    file_roots: tuple[Path, ...]
    download_dir: Path
    state_dir: Path
    mobile_key_timeout_s: float
    require_terminal_approval: bool = False

    @classmethod
    def from_env(cls) -> Settings:
        state = Path(os.environ.get("ISDS_STATE_DIR") or Path.home() / ".isds-mcp").expanduser().resolve()
        default_env = Environment(os.environ.get("ISDS_ENV", "test").lower())
        profiles: dict[str, Profile] = {}

        data = load_profile_file(state)
        for name, p in data["profiles"].items():
            if not NAME_RE.fullmatch(name) or p.get("method") not in METHODS or \
                    p.get("access", "full") not in ACCESS_LEVELS:
                raise RuntimeError(f"Neplatný profil '{name}' v {profiles_path(state)}")
            profiles[name] = Profile(name, Environment(p.get("environment", "test")), p["method"], "keychain",
                                     p.get("access", "full"), bool(p.get("allow_read_rights", False)))

        env_ok = _flag("ISDS_ALLOW_ENV_SECRETS")
        _capture_env_secrets()
        if not env_ok and (os.environ.get("ISDS_USERNAME") or os.environ.get("ISDS_PROFILES") or _ENV_SECRETS):
            print("isds-mcp: přihlašovací údaje v proměnných prostředí ignoruji; uložte je do klíčenky příkazem "
                  "isds-mcp setup (nebo nastavte ISDS_ALLOW_ENV_SECRETS=true).", file=sys.stderr)
        if env_ok and os.environ.get("ISDS_USERNAME") and "default" not in profiles:
            access = os.environ.get("ISDS_ACCESS", "full").strip().lower()
            if access not in ACCESS_LEVELS:
                raise RuntimeError(f"ISDS_ACCESS musí být {', '.join(ACCESS_LEVELS)}")
            profiles["default"] = Profile("default", default_env, "password", "env", access)
        env_profiles = os.environ.get("ISDS_PROFILES", "") if env_ok else ""
        for name in filter(None, (x.strip().lower() for x in env_profiles.split(","))):
            if not NAME_RE.fullmatch(name):
                raise RuntimeError(f"Neplatný název profilu '{name}'")
            if name in profiles:
                continue
            if not os.environ.get(f"ISDS_{name.upper()}_USERNAME"):
                raise RuntimeError(f"Profil '{name}': chybí ISDS_{name.upper()}_USERNAME")
            env = Environment(os.environ.get(f"ISDS_{name.upper()}_ENV", default_env.value).lower())
            access = os.environ.get(f"ISDS_{name.upper()}_ACCESS", "full").strip().lower()
            if access not in ACCESS_LEVELS:
                raise RuntimeError(f"ISDS_{name.upper()}_ACCESS musí být {', '.join(ACCESS_LEVELS)}")
            profiles[name] = Profile(name, env, "password", "env", access)

        roots = tuple(Path(p).expanduser().resolve() for p in
                      os.environ.get("ISDS_FILE_ROOTS", "").split(os.pathsep) if p.strip())
        home = Path.home().resolve()
        for r in roots:
            if r.parent == r or _within(home, r) or _within(state, r):
                raise RuntimeError(f"ISDS_FILE_ROOTS nesmí být {r}: zvolte konkrétní pracovní složku s podáními.")
        default = os.environ.get("ISDS_DEFAULT_PROFILE") or data.get("default") or next(iter(profiles), "default")
        return cls(
            profiles=profiles,
            default_profile=default,
            allow_send=_flag("ISDS_ALLOW_SEND"),
            max_batch=max(1, min(int(os.environ.get("ISDS_MAX_BATCH", "25")), 500)),
            batch_delay_s=max(0.0, min(float(os.environ.get("ISDS_BATCH_DELAY", "1.0")), 60.0)),
            file_roots=roots,
            download_dir=Path(os.environ.get("ISDS_DOWNLOAD_DIR", state / "downloads")).expanduser().resolve(),
            state_dir=state,
            require_terminal_approval=_flag("ISDS_REQUIRE_TERMINAL_APPROVAL"),
            mobile_key_timeout_s=max(10.0, min(float(os.environ.get("ISDS_MOBILE_KEY_TIMEOUT", "120")), 600.0)),
        )

    def profile(self, name: str | None) -> Profile:
        key = (name or self.default_profile).lower()
        if key not in self.profiles:
            avail = ", ".join(self.profiles) or "žádný"
            raise RuntimeError(f"Profil '{key}' není nastaven (dostupné: {avail}). Uživatel ho založí v terminálu: "
                               "isds-mcp setup")
        return self.profiles[key]

    def check_path(self, path: str) -> Path:
        if not self.file_roots:
            raise PermissionError("Přílohy nelze číst: uživatel musí nastavit ISDS_FILE_ROOTS na složku s podáními.")
        p = Path(path).expanduser().resolve()
        if _within(p, self.state_dir) or _sensitive(p):
            raise PermissionError(f"Soubor {path} je skrytý, citlivý nebo leží v chráněné složce a nelze ho přiložit.")
        if not any(_within(p, r) for r in self.file_roots):
            raise PermissionError(
                f"Soubor {path} leží mimo povolené složky ({', '.join(map(str, self.file_roots))}). Rozšiřte ISDS_FILE_ROOTS."
            )
        if not p.is_file():
            raise FileNotFoundError(f"Soubor {path} neexistuje.")
        return p
