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
import sys
import threading
import time
import unicodedata
from pathlib import Path

_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_BINARY = getattr(os, "O_BINARY", 0)

# ------------------------------------------------------------------ private files
def private_dir(path: Path) -> Path:
    """Create *path* (and parents) and make it 0700 on POSIX. Refuses symlinks."""
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink() or getattr(path.lstat(), "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise PermissionError(f"{path} je symbolický odkaz, odmítám ho použít.")
    if os.name != "nt":
        os.chmod(path, 0o700)
    else:
        key = (os.path.normcase(str(path.resolve())), path.stat().st_ino)
        with _acl_lock:
            if key not in _acl_checked:
                _restrict_windows_acl(path)
                _acl_checked.add(key)
    return path


# Directories whose ACL this process already verified, keyed by (path, file id). Setting a protected,
# inheritable DACL makes Windows re-propagate it to every existing child, so it must not run on every call.
_acl_checked: set[tuple[str, int]] = set()
_acl_lock = threading.Lock()


def _restrict_windows_acl(path: Path) -> None:
    """Ensure a protected, inheritable user-only ACL; rewrite it only when it differs."""
    import ntsecuritycon
    import pywintypes
    import win32api
    import win32con
    import win32security as security

    flags = win32con.OBJECT_INHERIT_ACE | win32con.CONTAINER_INHERIT_ACE
    mask = ntsecuritycon.FILE_ALL_ACCESS
    info = security.DACL_SECURITY_INFORMATION
    # pywin32 parses SECURITY_INFORMATION as a signed 32-bit C long.
    protected = -0x80000000  # PROTECTED_DACL_SECURITY_INFORMATION

    def private(acl) -> bool:
        descriptor = security.GetNamedSecurityInfo(str(path), security.SE_FILE_OBJECT, info)
        actual = descriptor.GetSecurityDescriptorDacl()
        return bool(descriptor.GetSecurityDescriptorControl()[0] & 0x1000 and actual is not None
                    and actual.GetAceCount() == 1 and actual.GetAce(0) == acl.GetAce(0))

    try:
        token = security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
        try:
            sid = security.GetTokenInformation(token, security.TokenUser)[0]
        finally:
            token.Close()
        acl = security.ACL()
        acl.AddAccessAllowedAceEx(security.ACL_REVISION, flags, mask, sid)
        if private(acl):
            return
        security.SetNamedSecurityInfo(str(path), security.SE_FILE_OBJECT, info | protected, None, None, acl, None)
        if not private(acl):
            raise PermissionError(f"Složka {path} nemá soukromá oprávnění.")
    except pywintypes.error as e:
        raise PermissionError(f"Nelze zabezpečit oprávnění složky {path}.") from e


def lock_fd(fd: int, deadline: float, busy: str) -> None:
    """Exclusive cross-process lock on byte 0 of *fd*, polled until *deadline* (time.monotonic()).

    Windows: msvcrt.LK_LOCK gives up after ~10 s with a bare OSError, so poll LK_NBLCK instead. Release with
    unlock_fd(); on POSIX closing the descriptor releases the flock as well.
    """
    while True:
        try:
            if os.name == "nt":
                import msvcrt
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except OSError:
            if time.monotonic() > deadline:
                raise RuntimeError(busy) from None
            time.sleep(0.2)


def unlock_fd(fd: int) -> None:
    if os.name == "nt":
        import msvcrt
        try:
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        except OSError:
            pass


def mark_downloaded(path: Path, source: str = "isds-mcp") -> None:
    """Mark-of-the-Web / quarantine so Office macro blocking, SmartScreen and Gatekeeper apply."""
    try:
        if os.name == "nt":
            with open(f"{path}:Zone.Identifier", "w", encoding="ascii", newline="") as f:
                f.write("[ZoneTransfer]\r\nZoneId=3\r\n")
        elif sys.platform == "darwin":
            import ctypes
            import time as _t

            libc = ctypes.CDLL("libSystem.dylib", use_errno=True)
            val = f"0081;{int(_t.time()):x};{source};".encode()
            if libc.setxattr(os.fsencode(path), b"com.apple.quarantine", val, len(val), 0, 0) != 0:
                raise OSError(ctypes.get_errno(), "setxattr")
    except OSError as e:
        raise PermissionError(f"Soubor {path.name} nelze označit jako stažený z internetu.") from e


def create_download(path: Path, data: bytes) -> None:
    """Reserve a new file and apply the platform's download marker before exposing its contents."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | _BINARY, 0o600)
    created = None
    try:
        with os.fdopen(fd, "wb") as f:
            created = os.fstat(fd)
            mark_downloaded(path)
            if not os.path.samestat(created, os.stat(path, follow_symlinks=False)):
                raise PermissionError(f"{path} se během ukládání změnil.")
            f.write(data)
    except BaseException:
        try:
            if created is not None and os.path.samestat(created, os.stat(path, follow_symlinks=False)):
                path.unlink()
        except FileNotFoundError:
            pass
        raise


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
    if not _NOFOLLOW and path.is_symlink():
        raise PermissionError(f"{path} je symbolický odkaz.")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | _NOFOLLOW | _BINARY, 0o600)
    with os.fdopen(fd, "ab") as f:
        f.write(line.encode("utf-8"))
        f.flush()
        os.fsync(f.fileno())
    if os.name == "posix":
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | _NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)


def create_exclusive(path: Path, data: bytes) -> None:
    """Create a new file (never overwrite, never follow symlinks), mode 0600."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW | _BINARY, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def read_regular(path: Path, max_bytes: int) -> bytes:
    """Read a regular file without following a final symlink, bounded by *max_bytes*."""
    if not _NOFOLLOW and path.is_symlink():
        raise PermissionError(f"{path} je symbolický odkaz.")
    fd = os.open(path, os.O_RDONLY | _NOFOLLOW | _BINARY)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"{path} není běžný soubor.")
        try:
            now = os.stat(path, follow_symlinks=False)
        except OSError:
            now = None
        if now is None or (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino):
            raise PermissionError(f"{path} se během otevírání změnil.")
        if st.st_size > max_bytes:
            raise ValueError(f"Soubor {path.name} má {st.st_size / 1048576:.1f} MB, limit je "
                             f"{max_bytes / 1048576:.0f} MB.")
        data = f.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"Soubor {path.name} překračuje limit.")
    return data


def read_regular_from(path: Path, start: int, max_bytes: int) -> tuple[tuple[int, int], int, bytes]:
    """Like read_regular, but return ((st_dev, st_ino), size, bytes from *start*); *max_bytes* caps the file size."""
    if not _NOFOLLOW and path.is_symlink():
        raise PermissionError(f"{path} je symbolický odkaz.")
    fd = os.open(path, os.O_RDONLY | _NOFOLLOW | _BINARY)
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"{path} není běžný soubor.")
        try:
            now = os.stat(path, follow_symlinks=False)
        except OSError:
            now = None
        if now is None or (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino):
            raise PermissionError(f"{path} se během otevírání změnil.")
        if st.st_size > max_bytes:
            raise ValueError(f"Soubor {path.name} má {st.st_size / 1048576:.1f} MB, limit je "
                             f"{max_bytes / 1048576:.0f} MB.")
        start = max(0, min(start, st.st_size))
        f.seek(start)
        data = f.read(st.st_size - start)
    return (st.st_dev, st.st_ino), st.st_size, data


# ------------------------------------------------------------------ filenames
# Includes the superscript digits Windows also treats as device names (COM¹, LPT²...).
_WIN_RESERVED = re.compile(r"CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9¹²³]")


def safe_filename(name: str, fallback: str = "soubor") -> str:
    base = clean_text(Path(name.replace("\\", "/")).name, 200)
    safe = "".join(ch if ch.isalnum() or ch in "._- " else "_" for ch in base)
    safe = safe.strip(" .").lstrip(".")[:150].rstrip(" .")
    if not safe or safe in (".", "..") or _WIN_RESERVED.fullmatch(safe.split(".")[0].strip().upper()):
        safe = f"{fallback}_{safe}" if safe and safe not in (".", "..") else fallback
    return safe


# ------------------------------------------------------------------ untrusted text
def _invisible(ch: str) -> bool:
    """Control, format (ZWSP, BOM, soft hyphen, tag block), private-use, unassigned, line/para separators
    and variation selectors: used for ASCII smuggling and display spoofing."""
    o = ord(ch)
    return (unicodedata.category(ch) in ("Cc", "Cf", "Co", "Cn", "Zl", "Zp")
            or 0xFE00 <= o <= 0xFE0F or 0xE0100 <= o <= 0xE01EF)


_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069\u200e\u200f\u061c]")


def clean_text(value, limit: int = 1000):
    """Strip control / bidi characters from sender-controlled text and cap its length."""
    if not isinstance(value, str):
        return value
    v = _BIDI.sub("", value)
    v = "".join(ch for ch in v if ch in "\t\n" or not _invisible(ch))
    return v if len(v) <= limit else v[:limit] + "…"


_LINEBREAKS = re.compile("[\r\n\t\u0085\u2028\u2029]+")


def clean_line(value, limit: int = 300):
    """Single-line text for prompts: no control/format characters (ANSI ESC, bidi), no line breaks."""
    if not isinstance(value, str):
        return value
    v = _LINEBREAKS.sub(" ", value)
    v = "".join(ch for ch in v if not _invisible(ch))
    v = v.strip()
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
    for _ in range(2):
        try:
            k = read_regular(p, 64)
        except FileNotFoundError:
            private_dir(state_dir)
            try:
                create_exclusive(p, secrets.token_bytes(32))
            except FileExistsError:
                pass  # another process created it first; read theirs
            continue
        if len(k) != 32:
            raise PermissionError(f"{p} je poškozený. Smažte ho; rozpracované koncepty bude nutné připravit znovu.")
        return k
    raise PermissionError(f"{p} nelze vytvořit.")


_META = ("fingerprint", "created", "signature", "nonce", "draft_id")


def canonical(draft: dict) -> bytes:
    """Content of the legal act (used for duplicate detection); excludes per-draft metadata."""
    core = {k: v for k, v in draft.items() if k not in _META}
    return json.dumps(core, sort_keys=True, ensure_ascii=False).encode()


def fingerprint(draft: dict) -> str:
    return hashlib.sha256(canonical(draft)).hexdigest()


def sign(state_dir: Path, purpose: str, payload: bytes) -> str:
    return hmac.new(_key(state_dir), purpose.encode() + b"\0" + payload, hashlib.sha256).hexdigest()


def verify(state_dir: Path, purpose: str, payload: bytes, sig: str) -> bool:
    return hmac.compare_digest(sign(state_dir, purpose, payload), str(sig or ""))
