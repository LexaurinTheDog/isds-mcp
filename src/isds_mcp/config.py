"""Configuration from environment variables. Secrets never leave this process."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from isds_core import Environment

KEYRING_SERVICE = "isds-mcp"


def _flag(name: str, default: bool = False) -> bool:
    v = os.environ.get(name)
    return default if v is None else v.strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Profile:
    name: str
    username: str
    environment: Environment

    def password(self) -> str:
        key = f"ISDS_{self.name.upper()}_PASSWORD" if self.name != "default" else "ISDS_PASSWORD"
        pw = os.environ.get(key)
        if pw:
            return pw
        try:
            import keyring  # optional extra

            pw = keyring.get_password(KEYRING_SERVICE, self.username)
        except Exception:  # noqa: BLE001 - keyring backends raise various errors
            pw = None
        if not pw:
            raise RuntimeError(
                f"Chybí heslo pro profil '{self.name}'. Nastavte {key} nebo uložte heslo do klíčenky: "
                f"isds-mcp set-password {self.username}"
            )
        return pw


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

    @classmethod
    def from_env(cls) -> Settings:
        profiles: dict[str, Profile] = {}
        default_env = Environment(os.environ.get("ISDS_ENV", "test").lower())
        if os.environ.get("ISDS_USERNAME"):
            profiles["default"] = Profile("default", os.environ["ISDS_USERNAME"], default_env)
        for name in filter(None, (x.strip().lower() for x in os.environ.get("ISDS_PROFILES", "").split(","))):
            if not re.fullmatch(r"[a-z0-9_]{1,32}", name):
                raise RuntimeError(f"Neplatný název profilu '{name}'")
            user = os.environ.get(f"ISDS_{name.upper()}_USERNAME")
            if not user:
                raise RuntimeError(f"Profil '{name}': chybí ISDS_{name.upper()}_USERNAME")
            env = Environment(os.environ.get(f"ISDS_{name.upper()}_ENV", default_env.value).lower())
            profiles[name] = Profile(name, user, env)
        state = Path(os.environ.get("ISDS_STATE_DIR", Path.home() / ".isds-mcp")).expanduser()
        roots = tuple(Path(p).expanduser().resolve() for p in
                      os.environ.get("ISDS_FILE_ROOTS", os.getcwd()).split(os.pathsep) if p)
        return cls(
            profiles=profiles,
            default_profile=os.environ.get("ISDS_DEFAULT_PROFILE", next(iter(profiles), "default")),
            allow_send=_flag("ISDS_ALLOW_SEND"),
            max_batch=int(os.environ.get("ISDS_MAX_BATCH", "25")),
            batch_delay_s=float(os.environ.get("ISDS_BATCH_DELAY", "1.0")),
            file_roots=roots,
            download_dir=Path(os.environ.get("ISDS_DOWNLOAD_DIR", state / "downloads")).expanduser().resolve(),
            state_dir=state,
        )

    def profile(self, name: str | None) -> Profile:
        key = (name or self.default_profile).lower()
        if key not in self.profiles:
            avail = ", ".join(self.profiles) or "žádný"
            raise RuntimeError(f"Profil '{key}' není nakonfigurován (dostupné: {avail}). Viz README, sekce Konfigurace.")
        return self.profiles[key]

    def check_path(self, path: str) -> Path:
        p = Path(path).expanduser().resolve()
        if not any(p == r or r in p.parents for r in self.file_roots):
            raise PermissionError(
                f"Soubor {p} leží mimo povolené složky ({', '.join(map(str, self.file_roots))}). "
                "Rozšiřte ISDS_FILE_ROOTS."
            )
        if not p.is_file():
            raise FileNotFoundError(f"Soubor {p} neexistuje.")
        return p
