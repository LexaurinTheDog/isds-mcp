"""Configuration. Secrets live only in the OS keychain and never pass through MCP tools.

Profiles file (``~/.isds-mcp/profiles.json``) holds only non-secret data::

    {"default": "osobni",
     "profiles": {"osobni": {"method": "mobile_key", "environment": "prod"}}}

Secret store entries (service ``isds-mcp``, see ``isds_mcp.secrets``): ``<profile>:username`` and ``<profile>:secret``
(password, or the Mobilní klíč communication code). They are written only by the interactive
``isds-mcp setup`` command run by the user in a terminal.

Legacy environment variables (``ISDS_USERNAME`` / ``ISDS_PASSWORD``, ``ISDS_PROFILES``) are still
accepted for password profiles, but keychain profiles are recommended.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

from isds_core import Environment

METHODS = ("password", "mobile_key")
NAME_RE = re.compile(r"[a-z0-9_]{1,32}")


def _flag(name: str, default: bool = False) -> bool:
    v = os.environ.get(name)
    return default if v is None else v.strip().lower() in ("1", "true", "yes", "on")


def keychain_get(profile: str, item: str) -> str | None:
    from . import secrets

    try:
        return secrets.store().get(f"{profile}:{item}")
    except secrets.SecretStoreError:
        raise
    except Exception:  # noqa: BLE001 - backends raise various errors (locked keyring, D-Bus...)
        return None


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
            v = os.environ.get(f"{self._env_prefix()}_PASSWORD") or keychain_get(self.name, "secret")
        else:
            v = keychain_get(self.name, "secret")
        if not v:
            what = "komunikační kód" if self.method == "mobile_key" else "heslo"
            raise RuntimeError(f"Profil '{self.name}' nemá v klíčence {what}. Uživatel spustí v terminálu: isds-mcp setup")
        return v

    def public(self) -> dict:
        return {"name": self.name, "environment": self.environment.value, "method": self.method}


def profiles_path(state_dir: Path) -> Path:
    return state_dir / "profiles.json"


def load_profile_file(state_dir: Path) -> dict:
    p = profiles_path(state_dir)
    if not p.exists():
        return {"default": None, "profiles": {}}
    data = json.loads(p.read_text(encoding="utf-8"))
    data.setdefault("profiles", {})
    return data


def save_profile_file(state_dir: Path, data: dict) -> None:
    state_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(state_dir, 0o700)
    p = profiles_path(state_dir)
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(p)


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

    @classmethod
    def from_env(cls) -> Settings:
        state = Path(os.environ.get("ISDS_STATE_DIR", Path.home() / ".isds-mcp")).expanduser()
        default_env = Environment(os.environ.get("ISDS_ENV", "test").lower())
        profiles: dict[str, Profile] = {}

        data = load_profile_file(state)
        for name, p in data["profiles"].items():
            if not NAME_RE.fullmatch(name) or p.get("method") not in METHODS:
                raise RuntimeError(f"Neplatný profil '{name}' v {profiles_path(state)}")
            profiles[name] = Profile(name, Environment(p.get("environment", "test")), p["method"], "keychain")

        if os.environ.get("ISDS_USERNAME") and "default" not in profiles:
            profiles["default"] = Profile("default", default_env, "password", "env")
        for name in filter(None, (x.strip().lower() for x in os.environ.get("ISDS_PROFILES", "").split(","))):
            if not NAME_RE.fullmatch(name):
                raise RuntimeError(f"Neplatný název profilu '{name}'")
            if name in profiles:
                continue
            if not os.environ.get(f"ISDS_{name.upper()}_USERNAME"):
                raise RuntimeError(f"Profil '{name}': chybí ISDS_{name.upper()}_USERNAME")
            env = Environment(os.environ.get(f"ISDS_{name.upper()}_ENV", default_env.value).lower())
            profiles[name] = Profile(name, env, "password", "env")

        roots = tuple(Path(p).expanduser().resolve() for p in
                      os.environ.get("ISDS_FILE_ROOTS", os.getcwd()).split(os.pathsep) if p)
        default = os.environ.get("ISDS_DEFAULT_PROFILE") or data.get("default") or next(iter(profiles), "default")
        return cls(
            profiles=profiles,
            default_profile=default,
            allow_send=_flag("ISDS_ALLOW_SEND"),
            max_batch=int(os.environ.get("ISDS_MAX_BATCH", "25")),
            batch_delay_s=float(os.environ.get("ISDS_BATCH_DELAY", "1.0")),
            file_roots=roots,
            download_dir=Path(os.environ.get("ISDS_DOWNLOAD_DIR", state / "downloads")).expanduser().resolve(),
            state_dir=state,
            mobile_key_timeout_s=float(os.environ.get("ISDS_MOBILE_KEY_TIMEOUT", "120")),
        )

    def profile(self, name: str | None) -> Profile:
        key = (name or self.default_profile).lower()
        if key not in self.profiles:
            avail = ", ".join(self.profiles) or "žádný"
            raise RuntimeError(f"Profil '{key}' není nastaven (dostupné: {avail}). Uživatel ho založí v terminálu: "
                               "isds-mcp setup")
        return self.profiles[key]

    def check_path(self, path: str) -> Path:
        p = Path(path).expanduser().resolve()
        if not any(p == r or r in p.parents for r in self.file_roots):
            raise PermissionError(
                f"Soubor {p} leží mimo povolené složky ({', '.join(map(str, self.file_roots))}). Rozšiřte ISDS_FILE_ROOTS."
            )
        if not p.is_file():
            raise FileNotFoundError(f"Soubor {p} neexistuje.")
        return p
