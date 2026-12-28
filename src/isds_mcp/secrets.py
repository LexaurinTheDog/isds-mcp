"""Local secret storage for usernames, passwords and Mobilní klíč communication codes.

Backends (selected by ``ISDS_SECRET_BACKEND``: ``auto`` | ``keyring`` | ``file``):

* **macOS** - Keychain (``keyring.backends.macOS``).
* **Windows** - Credential Manager / Windows Vault (``keyring.backends.Windows``),
  encrypted with the user's Windows login (DPAPI).
* **Linux desktop** - Secret Service API: GNOME Keyring, KWallet or KeePassXC
  (``keyring.backends.SecretService`` / ``kwallet``), unlocked with the desktop session.
* **Linux headless** (server, WSL, container without D-Bus) - ``file`` backend:
  ``~/.isds-mcp/secrets.json`` with permissions 0600 in a 0700 directory. This protects the
  data only by file permissions; prefer a Secret Service daemon where possible.

``auto`` uses the OS keyring when a real one is available and otherwise refuses with a clear
message; the file backend is used only when the user selects it explicitly. Secrets are
written only by the interactive ``isds-mcp setup`` command and are never exposed to MCP tools.
"""

from __future__ import annotations

import json
import os
import stat
import sys
from pathlib import Path

SERVICE = "isds-mcp"
# Backends that encrypt with an OS service. Anything else (plaintext, null, fail, keyrings.alt ...) is refused.
_SECURE_KEYRING_MODULES = ("keyring.backends.macOS", "keyring.backends.Windows", "keyring.backends.SecretService",
                           "keyring.backends.libsecret", "keyring.backends.kwallet")


def _flatten(backend) -> list:
    chain = getattr(backend, "backends", None)
    if chain is None:
        return [backend]
    return [b for x in chain for b in _flatten(x)]


class SecretStoreError(RuntimeError):
    pass


def _state_dir() -> Path:
    return Path(os.environ.get("ISDS_STATE_DIR") or Path.home() / ".isds-mcp").expanduser()


class KeyringStore:
    name = "keyring"

    def __init__(self):
        import keyring

        self._k = keyring
        self.backend = keyring.get_keyring()
        label = f"{type(self.backend).__module__}.{type(self.backend).__name__}"
        active = _flatten(self.backend)
        if not active or any(not type(b).__module__.startswith(_SECURE_KEYRING_MODULES) for b in active):
            raise SecretStoreError(
                    "Nenalezena systémová klíčenka. Na Linuxu nainstalujte a spusťte GNOME Keyring, KWallet nebo "
                    "KeePassXC (Secret Service), případně zvolte ISDS_SECRET_BACKEND=file. Viz README, sekce "
                    "Uložení přihlašovacích údajů."
                )
        self.label = label

    # One keychain item per secret: service "isds-mcp:<profile>:<item>", account "isds-mcp".
    # The same layout is written by the Rust helper (setup-tool/), so both read each other's entries:
    # macOS generic password (service, account), Windows target name == service,
    # Secret Service attributes {service, username}.
    def get(self, key: str) -> str | None:
        try:
            return self._k.get_password(f"{SERVICE}:{key}", SERVICE)
        except self._k.errors.KeyringLocked as e:
            raise SecretStoreError("Klíčenka je zamčená. Odemkněte ji a zkuste to znovu.") from e
        except self._k.errors.KeyringError as e:
            if "-25308" in str(e) or "-128" in str(e):
                raise SecretStoreError(
                    "Klíčenka nepovolila přístup. Spusťte v terminálu `isds-mcp login <profil>` a v dialogu "
                    "Klíčenky zvolte Povolit."
                ) from e
            raise SecretStoreError(f"Čtení z klíčenky selhalo: {e}") from e

    def set(self, key: str, value: str) -> None:
        self._k.set_password(f"{SERVICE}:{key}", SERVICE, value)

    def delete(self, key: str) -> None:
        try:
            self._k.delete_password(f"{SERVICE}:{key}", SERVICE)
        except self._k.errors.PasswordDeleteError:
            pass


class FileStore:
    """Permission-protected JSON file for headless POSIX systems."""

    name = "file"

    def __init__(self, path: Path | None = None):
        if os.name == "nt":
            raise SecretStoreError("Souborové úložiště není na Windows podporováno. Použijte Správce pověření "
                                   "(ISDS_SECRET_BACKEND=keyring).")
        self.path = path or _state_dir() / "secrets.json"
        self.label = f"file:{self.path}"

    def _load(self) -> dict:
        try:
            fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return {}
        except OSError as e:
            raise SecretStoreError(f"{self.path} nelze bezpečně otevřít (symbolický odkaz?).") from e
        with os.fdopen(fd, "r", encoding="utf-8") as f:
            st = os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise SecretStoreError(f"{self.path} není běžný soubor.")
            if st.st_mode & 0o077:
                raise SecretStoreError(f"{self.path} je čitelný i pro jiné uživatele. Opravte: chmod 600 {self.path}")
            if st.st_uid != os.getuid():
                raise SecretStoreError(f"{self.path} nepatří aktuálnímu uživateli.")
            parent = os.stat(self.path.parent)
            if parent.st_mode & 0o077 or parent.st_uid != os.getuid():
                raise SecretStoreError(f"Složka {self.path.parent} musí patřit vám a mít práva 700.")
            return json.load(f)

    def _save(self, data: dict) -> None:
        from .safety import write_private

        write_private(self.path, json.dumps(data).encode())

    def get(self, key: str) -> str | None:
        return self._load().get(key)

    def set(self, key: str, value: str) -> None:
        d = self._load()
        d[key] = value
        self._save(d)

    def delete(self, key: str) -> None:
        d = self._load()
        if d.pop(key, None) is not None:
            self._save(d)


_store = None


def store():
    """Return the configured secret store (cached)."""
    global _store
    if _store is None:
        choice = os.environ.get("ISDS_SECRET_BACKEND", "auto").strip().lower()
        if choice == "file":
            _store = FileStore()
        elif choice in ("auto", "keyring"):
            _store = KeyringStore()
        else:
            raise SecretStoreError("ISDS_SECRET_BACKEND musí být auto, keyring nebo file.")
    return _store


def reset() -> None:
    global _store
    _store = None


def describe() -> str:
    try:
        s = store()
    except SecretStoreError as e:
        return f"nedostupné: {e}"
    return {
        "darwin": "macOS Klíčenka",
        "win32": "Windows Správce pověření",
    }.get(sys.platform, "Linux Secret Service") + f" ({s.label})" if s.name == "keyring" else s.label
