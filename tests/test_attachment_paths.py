import os
import stat
import sys
from pathlib import Path, PureWindowsPath
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from isds_mcp import config, safety


@pytest.fixture
def paths(tmp_path, monkeypatch):
    root = tmp_path / "outgoing"
    root.mkdir()
    monkeypatch.setenv("ISDS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("ISDS_FILE_ROOTS", str(root))
    return config.Settings.from_env(), root


def test_ordinary_attachment_and_size_limit(paths):
    settings, root = paths
    p = root / "spis 1" / "Žádost.pdf"
    p.parent.mkdir()
    p.write_bytes(b"test")
    assert settings.check_path(str(p)) == p
    assert settings.attachment_size(str(p)) == 4
    assert settings.read_attachment(str(p), 4) == (p, b"test")
    with pytest.raises(ValueError):
        settings.read_attachment(str(p), 3)


@pytest.mark.parametrize("name", ["//remote.invalid/files/report", r"\\remote.invalid\files\report"])
def test_unapproved_names_never_reach_filesystem(paths, name):
    settings, _ = paths
    with (patch.object(Path, "resolve", side_effect=AssertionError),
          patch.object(os, "stat", side_effect=AssertionError),
          patch.object(os, "open", side_effect=AssertionError),
          pytest.raises(PermissionError)):
        settings.read_attachment(name, 100)


def test_replaced_directory_rejected(paths):
    settings, root = paths
    root.rename(root.with_name("old"))
    root.mkdir()
    file = root / "report.pdf"
    file.write_bytes(b"changed")
    with pytest.raises(PermissionError):
        settings.read_attachment(str(file), 100)
    with pytest.raises(PermissionError):
        settings.attachment_size(str(file))


def test_case_variant_requires_the_same_directory(paths, monkeypatch):
    settings, root = paths
    monkeypatch.setattr(config, "_CASE_INSENSITIVE", True)
    alternate = root.with_name(root.name.upper())
    alternate.mkdir(exist_ok=True)
    (root / "file.pdf").write_bytes(b"allowed")
    file = alternate / "file.pdf"
    if alternate.samefile(root):
        assert settings.read_attachment(str(file), 100)[1] == b"allowed"
    else:
        file.write_bytes(b"outside")
        with pytest.raises(PermissionError):
            settings.read_attachment(str(file), 100)


def test_link_aliases_rejected(paths):
    settings, root = paths
    target = root / "ordinary"
    target.write_bytes(b"hello")
    (root / "alias").symlink_to(target)
    with pytest.raises(PermissionError):
        settings.check_path(str(root / "alias"))
    (root / "link").symlink_to(root, target_is_directory=True)
    with pytest.raises(PermissionError):
        settings.attachment_size(str(root / "link" / "ordinary"))
    (root / "hardlink").hardlink_to(target)
    with pytest.raises(PermissionError):
        settings.read_attachment(str(root / "hardlink"), 100)


@pytest.mark.skipif(os.name != "posix", reason="POSIX descriptor-relative traversal")
def test_parent_swap_cannot_redirect_a_read(paths, monkeypatch):
    settings, root = paths
    folder = root / "reports"
    folder.mkdir()
    (folder / "report").write_bytes(b"allowed")
    other = root.parent / "other"
    other.mkdir()
    (other / "report").write_bytes(b"outside")
    original = os.open

    def swap(name, *args, **kwargs):
        if name == "report":
            folder.rename(root / "previous")
            folder.symlink_to(other, target_is_directory=True)
        return original(name, *args, **kwargs)

    monkeypatch.setattr(os, "open", swap)
    assert settings.read_attachment(str(folder / "report"), 100)[1] == b"allowed"
    assert folder.is_symlink()
    with pytest.raises(PermissionError):
        settings.read_attachment(str(folder / "report"), 100)


@pytest.mark.parametrize("name", [
    r"\\remote.invalid\folder\file", "//remote.invalid/folder/file", r"\\?\UNC\remote.invalid\share\file",
    r"\\.\C:\folder\file", r"\\?\C:\folder\file", r"\folder\file", r"C:folder\file",
    r"C:\folder\file:stream", r"C:\folder\NUL.pdf", r"C:\folder\COM¹.txt", r"C:\folder\..\file",
    r"C:\folder.\file", r"C:\folder \file", r"C:\folder\file:Zone.Identifier",
])
def test_windows_names_checked_lexically(name):
    with pytest.raises(PermissionError):
        config._validate_windows_path(PureWindowsPath(name))
    config._validate_windows_path(PureWindowsPath(r"C:\Podání\Dopis č. 2.pdf"))


def test_windows_refuses_mapped_volume_before_open(monkeypatch):
    import ctypes

    def mapped(drive, buf, _size):
        buf.value = r"\Device\LanmanRedirector\example"
        return 1

    monkeypatch.setattr(ctypes, "windll", SimpleNamespace(kernel32=SimpleNamespace(QueryDosDeviceW=mapped)),
                        raising=False)
    with pytest.raises(PermissionError):
        config._require_local_volume("Z:")


def test_windows_stops_at_reparse_point(monkeypatch):
    handle = Mock()
    create = Mock(return_value=handle)
    attrs = [stat.FILE_ATTRIBUTE_DIRECTORY, stat.FILE_ATTRIBUTE_REPARSE_POINT]
    win32 = SimpleNamespace(CreateFile=create, GetFileInformationByHandle=lambda h: (attrs.pop(0),))
    monkeypatch.setitem(sys.modules, "win32file", win32)
    monkeypatch.setitem(sys.modules, "win32con", SimpleNamespace(OPEN_EXISTING=3, FILE_SHARE_READ=1))
    monkeypatch.setitem(sys.modules, "pywintypes", SimpleNamespace(error=OSError))
    monkeypatch.setattr(config, "_require_local_volume", lambda drive: None)
    monkeypatch.setattr(config, "Path", PureWindowsPath)
    root = PureWindowsPath(r"C:\work\outgoing")
    with pytest.raises(PermissionError), config._windows_path(root / "file.pdf", root):
        pytest.fail("A reparse point must stop traversal")
    assert create.call_count == handle.Close.call_count == 2
    assert all(call.args[5] & 0x00200000 for call in create.call_args_list)


def test_acl_failure_is_fatal_and_never_cached(monkeypatch, tmp_path):
    security = Mock()
    security.GetTokenInformation.return_value = ("current-user", 0)
    security.DACL_SECURITY_INFORMATION = 4
    security.SetNamedSecurityInfo.side_effect = OSError("ACL denied")
    security.GetNamedSecurityInfo.return_value.GetSecurityDescriptorControl.return_value = (0, 1)
    for name in ("ntsecuritycon", "win32api", "win32con"):
        monkeypatch.setitem(sys.modules, name, Mock(OBJECT_INHERIT_ACE=1, CONTAINER_INHERIT_ACE=2))
    monkeypatch.setitem(sys.modules, "win32security", security)
    monkeypatch.setitem(sys.modules, "pywintypes", SimpleNamespace(error=OSError))
    for _ in range(2):
        with pytest.raises(PermissionError):
            safety._restrict_windows_acl(tmp_path)
    assert security.SetNamedSecurityInfo.call_count == 2
    flags = security.SetNamedSecurityInfo.call_args.args[2]
    assert -(2**31) <= flags < 2**31
    assert flags & 0xFFFFFFFF == 0x80000004


def test_marker_failure_leaves_no_unmarked_download(monkeypatch, tmp_path):
    p = tmp_path / "report.pdf"

    def denied(path):
        assert path.stat().st_size == 0
        raise PermissionError("marker denied")

    monkeypatch.setattr(safety, "mark_downloaded", denied)
    with pytest.raises(PermissionError):
        safety.create_download(p, b"data")
    assert not p.exists()


def test_mac_quarantine_error_is_reported(monkeypatch, tmp_path):
    import ctypes

    monkeypatch.setattr(safety, "os", SimpleNamespace(name="posix", fsencode=os.fsencode))
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(ctypes, "CDLL", Mock(return_value=Mock(setxattr=Mock(return_value=-1))))
    with pytest.raises(PermissionError):
        safety.mark_downloaded(tmp_path / "report.pdf")


def test_windows_marker_error_is_reported(monkeypatch, tmp_path):
    monkeypatch.setattr(safety, "os", SimpleNamespace(name="nt"))
    with patch("builtins.open", side_effect=OSError("ADS denied")), pytest.raises(PermissionError):
        safety.mark_downloaded(tmp_path / "report.pdf")


def test_create_download_exclusive(tmp_path):
    p = tmp_path / "report.pdf"
    safety.create_download(p, b"original")
    with pytest.raises(FileExistsError):
        safety.create_download(p, b"other")
    assert p.read_bytes() == b"original"
    if os.name == "nt":
        assert "ZoneId=3" in Path(f"{p}:Zone.Identifier").read_text(encoding="ascii")


def _fake_win32(monkeypatch, private: bool):
    security = Mock()
    security.GetTokenInformation.return_value = ("current-user", 0)
    security.DACL_SECURITY_INFORMATION = 4
    ace = object()
    security.ACL.return_value.GetAce.return_value = ace
    desc = security.GetNamedSecurityInfo.return_value
    desc.GetSecurityDescriptorControl.return_value = (0x1000 if private else 0, 1)
    desc.GetSecurityDescriptorDacl.return_value.GetAceCount.return_value = 1
    desc.GetSecurityDescriptorDacl.return_value.GetAce.return_value = ace if private else object()
    for name in ("ntsecuritycon", "win32api", "win32con"):
        monkeypatch.setitem(sys.modules, name, Mock(OBJECT_INHERIT_ACE=1, CONTAINER_INHERIT_ACE=2))
    monkeypatch.setitem(sys.modules, "win32security", security)
    monkeypatch.setitem(sys.modules, "pywintypes", SimpleNamespace(error=OSError))
    return security


def test_private_acl_is_not_rewritten(monkeypatch, tmp_path):
    security = _fake_win32(monkeypatch, private=True)
    safety._restrict_windows_acl(tmp_path)
    assert security.SetNamedSecurityInfo.call_count == 0


def test_private_dir_checks_windows_acl_once_per_directory(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(safety.os, "name", "nt")
    monkeypatch.setattr(safety, "_restrict_windows_acl", lambda p: calls.append(p))
    monkeypatch.setattr(safety, "_acl_checked", set())
    for _ in range(5):
        safety.private_dir(tmp_path / "downloads")
    safety.private_dir(tmp_path / "drafts")
    assert len(calls) == 2


def test_failed_acl_check_is_retried(monkeypatch, tmp_path):
    monkeypatch.setattr(safety.os, "name", "nt")
    monkeypatch.setattr(safety, "_acl_checked", set())
    def deny(p):
        raise PermissionError("no")
    monkeypatch.setattr(safety, "_restrict_windows_acl", deny)
    for _ in range(2):
        with pytest.raises(PermissionError):
            safety.private_dir(tmp_path / "x")
    monkeypatch.setattr(safety, "_restrict_windows_acl", lambda p: None)
    safety.private_dir(tmp_path / "x")


@pytest.mark.parametrize("name", ["COM¹.pdf", "lpt².txt", "CON.pdf", "conin$.txt", "COM0.pdf", "nul"])
def test_safe_filename_avoids_windows_device_names(name):
    out = safety.safe_filename(name)
    assert not safety._WIN_RESERVED.fullmatch(out.split(".")[0].strip().upper())


def test_lock_fd_times_out_with_message(tmp_path):
    import os
    import time
    p = tmp_path / "x.lock"
    a = os.open(p, os.O_RDWR | os.O_CREAT, 0o600)
    b = os.open(p, os.O_RDWR)
    try:
        safety.lock_fd(a, time.monotonic() + 1, "busy")
        t = time.monotonic()
        with pytest.raises(RuntimeError, match="busy"):
            safety.lock_fd(b, time.monotonic() + 0.5, "busy")
        assert 0.4 < time.monotonic() - t < 3
        safety.unlock_fd(a)
    finally:
        os.close(a)
        os.close(b)
    c = os.open(p, os.O_RDWR)
    try:
        safety.lock_fd(c, time.monotonic() + 1, "busy")
    finally:
        os.close(c)
