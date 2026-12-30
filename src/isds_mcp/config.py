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
import stat
import sys
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, replace
from pathlib import Path, PureWindowsPath

from isds_core import Environment

METHODS = ("password", "mobile_key")
# full      = odesílání i příjem (čtení a stahování přijatých zpráv)
# send_sent = odesílání, odeslané zprávy a doručenky, obálky nepřevzatých jen u účtu bez práva čtení
# send_only = jen odesílání (příprava konceptu, vyhledání adresáta, odeslání)
ACCESS_LEVELS = ("full", "send_sent", "send_only")  # widest to narrowest, used by _narrowed
ACCESS_LABELS = {"full": "odesílání i příjem", "send_sent": "odesílání, odeslané a obálky nepřevzatých",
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


def _validate_windows_path(p: PureWindowsPath) -> None:
    """Only ordinary, fully qualified drive paths. This check must never touch the filesystem."""
    if not p.is_absolute() or not re.fullmatch(r"[a-zA-Z]:", p.drive):
        raise PermissionError("Přílohy vyžadují cestu k místnímu disku.")
    for part in p.parts[1:]:
        stem = part.partition(".")[0].rstrip(" ").upper()
        if (part.endswith((" ", ".")) or re.search(r'[<>:"|?*\x00-\x1f]', part) or
                re.fullmatch(r"CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³]", stem)):
            raise PermissionError("Zařízení, alternativní datové proudy a nejednoznačné cesty nelze přikládat.")


def _attachment_path(value: str) -> Path:
    p = Path(value).expanduser()
    if ".." in p.parts or "\0" in value:
        raise PermissionError("Neplatná cesta k příloze.")
    if os.name == "nt":
        if not p.anchor:
            p = Path.cwd() / p
        _validate_windows_path(p)
        return p
    return p.absolute()


def _require_local_volume(drive: str) -> None:
    # Query the local DOS device table, never the mapped filesystem.
    import ctypes

    buf = ctypes.create_unicode_buffer(32768)
    if not ctypes.windll.kernel32.QueryDosDeviceW(drive, buf, len(buf)) or not re.fullmatch(
            r"\\Device\\HarddiskVolume[0-9]+", buf.value, re.IGNORECASE):
        raise PermissionError("Přílohy musí být na místním disku bez síťového mapování.")


@contextmanager
def _windows_path(p: Path, root: Path, expected: tuple[int, int] | None = None):
    """Hold each component against deletion and reparse changes until the read finishes."""
    import pywintypes
    import win32con
    import win32file

    _require_local_volume(p.drive)
    with ExitStack() as stack:
        for i in range(1, len(p.parts) + 1):
            part = Path(*p.parts[:i])
            try:
                # FILE_READ_ATTRIBUTES, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS
                handle = win32file.CreateFile(str(part), 0x80, win32con.FILE_SHARE_READ, None,
                                              win32con.OPEN_EXISTING, 0x00200000 | 0x02000000, None)
                stack.callback(handle.Close)
                info = win32file.GetFileInformationByHandle(handle)
            except pywintypes.error as e:
                if e.winerror in (2, 3):
                    raise FileNotFoundError(f"Soubor {p} neexistuje.") from e
                raise PermissionError(f"Cestu {p} nelze bezpečně otevřít.") from e
            if info[0] & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise PermissionError("Cesta k příloze nesmí obsahovat odkaz ani přesměrování.")
            if i == len(root.parts):
                if not info[0] & stat.FILE_ATTRIBUTE_DIRECTORY:
                    raise PermissionError(f"{root} není složka.")
                identity = (info[4], (info[8] << 32) | info[9])
                if expected is not None and expected != identity:
                    raise PermissionError(f"Povolená složka {root} se změnila.")
        # All components, including the leaf, are now locked. Expand short names before
        # checking hidden and sensitive names, including aliases for the state directory.
        yield p.resolve(strict=True), identity


def _root_info(value: str) -> tuple[Path, tuple[int, int]]:
    p = _attachment_path(value)
    if os.name == "nt":
        with _windows_path(p, p) as info:
            return info
    p = p.resolve(strict=True)
    st = p.stat(follow_symlinks=False)
    if not stat.S_ISDIR(st.st_mode):
        raise PermissionError(f"{p} není složka.")
    return p, (st.st_dev, st.st_ino)


@contextmanager
def _posix_attachment(p: Path, root: Path, expected: tuple[int, int]):
    """A pinned directory descriptor anchors every lookup beneath the approved root."""
    import errno

    flags = getattr(os, "O_PATH", os.O_RDONLY) | os.O_DIRECTORY | os.O_NOFOLLOW
    with ExitStack() as stack:
        try:
            directory = os.open(p.anchor, flags)
            stack.callback(os.close, directory)
            for depth, name in enumerate(p.parts[1:-1], start=2):
                directory = os.open(name, flags, dir_fd=directory)
                stack.callback(os.close, directory)
                if depth == len(root.parts):
                    st = os.fstat(directory)
                    if (st.st_dev, st.st_ino) != expected:
                        raise PermissionError(f"Povolená složka {root} se změnila.")
            before = os.stat(p.name, dir_fd=directory, follow_symlinks=False)
            if not stat.S_ISREG(before.st_mode):
                raise PermissionError(f"{p} není běžný soubor.")
            fd = os.open(p.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
            stack.callback(os.close, fd)
            if not os.path.samestat(before, os.fstat(fd)):
                raise PermissionError(f"{p} se během otevírání změnil.")
        except OSError as e:
            if e.errno in (errno.ELOOP, errno.ENOTDIR, errno.EMLINK):
                raise PermissionError("Cesta k příloze nesmí obsahovat symbolický odkaz.") from e
            raise
        yield fd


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

    store = secrets.store()
    keys = [f"{profile}:{item}" for item in ("secret", "username")]
    for key in keys:
        store.delete(key)
    if any(store.get(key) is not None for key in keys):
        raise RuntimeError("Úložiště nesmazalo všechny údaje profilu. Zkontrolujte je ručně.")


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
    revision: str = ""  # Profiles created before credential versioning have no revision.

    @property
    def credential_key(self) -> str:
        return f"{self.name}:{self.revision}" if self.revision else self.name

    def _env_prefix(self) -> str:
        return "ISDS" if self.name == "default" else f"ISDS_{self.name.upper()}"

    def username(self) -> str:
        if self.source == "env":
            u = os.environ.get(f"{self._env_prefix()}_USERNAME")
        else:
            u = keychain_get(self.credential_key, "username")
        if not u:
            raise RuntimeError(f"Profil '{self.name}' nemá uložené přihlašovací jméno. Uživatel spustí v terminálu: "
                               f"isds-mcp setup")
        return u

    def secret(self) -> str:
        if self.source == "env":
            v = _env_secret(f"{self._env_prefix()}_PASSWORD") or keychain_get(self.name, "secret")
        else:
            v = keychain_get(self.credential_key, "secret")
        if not v:
            what = "komunikační kód" if self.method == "mobile_key" else "heslo"
            raise RuntimeError(f"Profil '{self.name}' nemá v klíčence {what}. Uživatel spustí v terminálu: isds-mcp setup")
        return v

    def public(self) -> dict:
        return {"name": self.name, "environment": self.environment.value, "method": self.method,
                "access": self.access, "access_label": ACCESS_LABELS[self.access]}

    def allows(self, capability: str) -> bool:
        """capability: send | read_sent | list_pending_received | read_received"""
        return {"full": True, "send_sent": capability in ("send", "read_sent", "list_pending_received"),
                "send_only": capability == "send"}[self.access]


def profiles_path(state_dir: Path) -> Path:
    return state_dir / "profiles.json"


def load_profile_file(state_dir: Path) -> dict:
    p = profiles_path(state_dir)
    if not p.exists():
        return {"default": None, "profiles": {}}
    from .safety import read_regular

    data = json.loads(read_regular(p, 1_000_000))
    if not isinstance(data, dict) or not isinstance(data.get("profiles", {}), dict):
        raise RuntimeError(f"Neplatná konfigurace v {p}.")
    data.setdefault("profiles", {})
    return data


def save_profile_file(state_dir: Path, data: dict) -> None:
    from .safety import write_private

    write_private(profiles_path(state_dir), json.dumps(data, ensure_ascii=False, indent=2).encode())


def _saved_profiles(data: dict, state: Path) -> dict[str, Profile]:
    profiles = {}
    for name, p in data["profiles"].items():
        if (not NAME_RE.fullmatch(name) or not isinstance(p, dict) or p.get("method") not in METHODS
                or p.get("access", "full") not in ACCESS_LEVELS
                or not isinstance(p.get("allow_read_rights", False), bool)
                or ("revision" in p and (not isinstance(p["revision"], str)
                                         or not re.fullmatch(r"[a-f0-9]{32}", p["revision"])))):
            raise RuntimeError(f"Neplatný profil '{name}' v {profiles_path(state)}")
        profiles[name] = Profile(name, Environment(p.get("environment", "test")), p["method"], "keychain",
                                 _narrowed(name, p.get("access", "full")), p.get("allow_read_rights", False),
                                 p.get("revision", ""))
    return profiles


def _narrowed(name: str, access: str) -> str:
    """ISDS_<PROFILE>_ACCESS may only narrow the access of a saved profile, never widen it."""
    env = os.environ.get(f"ISDS_{name.upper()}_ACCESS", "").strip().lower()
    if not env:
        return access
    if env not in ACCESS_LEVELS:
        raise RuntimeError(f"ISDS_{name.upper()}_ACCESS musí být {', '.join(ACCESS_LEVELS)}")
    return env if ACCESS_LEVELS.index(env) > ACCESS_LEVELS.index(access) else access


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
    file_root_ids: tuple[tuple[int, int], ...] = ()

    def refresh_profiles(self) -> Settings:
        """Refresh mutable policy without re-resolving trusted filesystem roots or enabling new env profiles."""
        data = load_profile_file(self.state_dir)
        profiles = _saved_profiles(data, self.state_dir)
        for name, old in self.profiles.items():
            if old.source == "env":
                profiles.setdefault(name, old)
            elif old.revision and name in profiles and not profiles[name].revision:
                raise RuntimeError(f"Profil '{name}' změnil starší průvodce. Spusťte znovu isds-mcp setup.")
        default = os.environ.get("ISDS_DEFAULT_PROFILE") or data.get("default") or next(iter(profiles), "default")
        return replace(self, profiles=profiles, default_profile=default)

    @classmethod
    def from_env(cls) -> Settings:
        state = Path(os.environ.get("ISDS_STATE_DIR") or Path.home() / ".isds-mcp").expanduser().resolve()
        default_env = Environment(os.environ.get("ISDS_ENV", "test").lower())
        data = load_profile_file(state)
        profiles = _saved_profiles(data, state)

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

        try:
            roots = tuple(_root_info(p) for p in os.environ.get("ISDS_FILE_ROOTS", "").split(os.pathsep) if p.strip())
        except OSError as e:
            raise RuntimeError(f"ISDS_FILE_ROOTS vyžaduje existující a přístupné místní složky. {e}") from e
        home = Path.home().resolve()
        for r, _ in roots:
            if r.parent == r or _within(home, r) or _within(state, r) or _within(r, state):
                raise RuntimeError(f"ISDS_FILE_ROOTS nesmí být {r}: zvolte konkrétní pracovní složku s podáními.")
        default = os.environ.get("ISDS_DEFAULT_PROFILE") or data.get("default") or next(iter(profiles), "default")
        return cls(
            profiles=profiles,
            default_profile=default,
            allow_send=_flag("ISDS_ALLOW_SEND"),
            max_batch=max(1, min(int(os.environ.get("ISDS_MAX_BATCH", "25")), 500)),
            batch_delay_s=max(0.0, min(float(os.environ.get("ISDS_BATCH_DELAY", "1.0")), 60.0)),
            file_roots=tuple(r for r, _ in roots),
            file_root_ids=tuple(identity for _, identity in roots),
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

    @contextmanager
    def _open_attachment(self, path: str):
        if not self.file_roots:
            raise PermissionError("Přílohy nelze číst: uživatel musí nastavit ISDS_FILE_ROOTS na složku s podáními.")
        p = _attachment_path(path)
        if _within(p, self.state_dir) or _sensitive(p):
            raise PermissionError(f"Soubor {path} je skrytý, citlivý nebo leží v chráněné složce a nelze ho přiložit.")
        match = next(((r, identity) for r, identity in zip(self.file_roots, self.file_root_ids, strict=True)
                      if len(p.parts) > len(r.parts) and _within(p, r)), None)
        if not match:
            raise PermissionError(
                f"Soubor {path} leží mimo povolené složky ({', '.join(map(str, self.file_roots))}). Rozšiřte ISDS_FILE_ROOTS."
            )
        root, expected = match
        with ExitStack() as stack:
            if os.name == "nt":
                p, _ = stack.enter_context(_windows_path(p, root, expected))
                if _sensitive(p) or _within(p, self.state_dir) or not _within(p, root):
                    raise PermissionError("Neplatná nebo citlivá cesta k příloze.")
                fd = os.open(p, os.O_RDONLY | os.O_BINARY)
                stack.callback(os.close, fd)
            else:
                fd = stack.enter_context(_posix_attachment(p, root, expected))
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise PermissionError(f"{p} není běžný soubor bez pevných odkazů.")
            yield p, fd, st.st_size

    def check_path(self, path: str) -> Path:
        """Check a name for display. Call read_attachment for the actual read."""
        with self._open_attachment(path) as (p, _, _size):
            return p

    def attachment_size(self, path: str) -> int:
        with self._open_attachment(path) as (_, _fd, size):
            return size

    def read_attachment(self, path: str, max_bytes: int) -> tuple[Path, bytes]:
        with self._open_attachment(path) as (p, fd, size):
            if size > max_bytes:
                raise ValueError(f"Soubor {p.name} překračuje limit.")
            with os.fdopen(fd, "rb", closefd=False) as f:
                data = f.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise ValueError(f"Soubor {p.name} překračuje limit.")
            return p, data
