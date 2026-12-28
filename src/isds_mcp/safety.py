"""Local hardening helpers: private files, untrusted-text sanitising, signed drafts and approvals.

Threat model note: a coding agent usually runs as the same OS user as this server. These helpers stop
accidental or prompt-injected misuse through MCP tools and casual tampering with state files; they cannot
stop a process that already runs arbitrary code as that user (see SECURITY.md).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import unicodedata
from pathlib import Path

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_BINARY = getattr(os, "O_BINARY", 0)

# ------------------------------------------------------------------ private files
def private_dir(path: Path) -> Path:
    """Create *path* (and parents) and make it 0700 on POSIX. Refuses symlinks."""
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink():
        raise PermissionError(f"{path} je symbolický odkaz, odmítám ho použít.")
    if os.name != "nt":
        os.chmod(path, 0o700)
    return path


def write_private(path: Path, data: bytes) -> None:
    """Atomically write *data* to *path* with mode 0600 via an exclusive, random temp file."""
    private_dir(path.parent)
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(8)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | _BINARY, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        raise


def append_private(path: Path, line: str) -> None:
    private_dir(path.parent)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | _NOFOLLOW | _BINARY, 0o600)
    with os.fdopen(fd, "ab") as f:
        f.write(line.encode("utf-8"))


def create_exclusive(path: Path, data: bytes) -> None:
    """Create a new file (never overwrite, never follow symlinks), mode 0600."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | _BINARY, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def read_regular(path: Path, max_bytes: int) -> bytes:
    """Read a regular file without following a final symlink, bounded by *max_bytes*."""
    fd = os.open(path, os.O_RDONLY | _NOFOLLOW | _BINARY)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"{path} není běžný soubor.")
        if st.st_size > max_bytes:
            raise ValueError(f"Soubor {path.name} má {st.st_size / 1048576:.1f} MB, limit je "
                             f"{max_bytes / 1048576:.0f} MB.")
        data = f.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"Soubor {path.name} překračuje limit.")
    return data


# ------------------------------------------------------------------ filenames
_WIN_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}


def safe_filename(name: str, fallback: str = "soubor") -> str:
    base = clean_text(Path(name.replace("\\", "/")).name, 200)
    safe = "".join(ch if ch.isalnum() or ch in "._- " else "_" for ch in base)
    safe = safe.strip(" .").lstrip(".")[:150].rstrip(" .")
    if not safe or safe in (".", "..") or safe.split(".")[0].upper() in _WIN_RESERVED:
        safe = f"{fallback}_{safe}" if safe and safe not in (".", "..") else fallback
    return safe


# ------------------------------------------------------------------ untrusted text
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]")


def clean_text(value, limit: int = 1000):
    """Strip control / bidi characters from sender-controlled text and cap its length."""
    if not isinstance(value, str):
        return value
    v = _BIDI.sub("", value)
    v = "".join(ch for ch in v if ch in "\t\n" or unicodedata.category(ch) != "Cc")
    return v if len(v) <= limit else v[:limit] + "…"


def clean_tree(obj, limit: int = 1000):
    if isinstance(obj, dict):
        return {k: clean_tree(v, limit) for k, v in obj.items()}
    if isinstance(obj, list):
        return [clean_tree(v, limit) for v in obj]
    return clean_text(obj, limit)


# ------------------------------------------------------------------ signed drafts
def _key(state_dir: Path) -> bytes:
    p = state_dir / "draft.key"
    try:
        k = read_regular(p, 64)
        if len(k) == 32:
            return k
    except FileNotFoundError:
        pass
    k = secrets.token_bytes(32)
    write_private(p, k)
    return k


def canonical(draft: dict) -> bytes:
    core = {k: v for k, v in draft.items() if k not in ("fingerprint", "created", "signature")}
    return json.dumps(core, sort_keys=True, ensure_ascii=False).encode()


def fingerprint(draft: dict) -> str:
    return hashlib.sha256(canonical(draft)).hexdigest()


def sign(state_dir: Path, purpose: str, payload: bytes) -> str:
    return hmac.new(_key(state_dir), purpose.encode() + b"\0" + payload, hashlib.sha256).hexdigest()


def verify(state_dir: Path, purpose: str, payload: bytes, sig: str) -> bool:
    return hmac.compare_digest(sign(state_dir, purpose, payload), str(sig or ""))
