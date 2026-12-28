import os
import stat

import pytest

from isds_mcp import secrets


@pytest.mark.skipif(os.name == "nt", reason="file backend is POSIX-only")
def test_file_store_roundtrip_and_permissions(tmp_path, monkeypatch):
    monkeypatch.setenv("ISDS_STATE_DIR", str(tmp_path / "st"))
    monkeypatch.setenv("ISDS_SECRET_BACKEND", "file")
    secrets.reset()
    s = secrets.store()
    s.set("osobni:secret", "tajne")
    assert s.get("osobni:secret") == "tajne"
    mode = stat.S_IMODE(os.stat(s.path).st_mode)
    assert mode == 0o600 and stat.S_IMODE(os.stat(s.path.parent).st_mode) == 0o700
    s.delete("osobni:secret")
    assert s.get("osobni:secret") is None
    os.chmod(s.path, 0o644)
    with pytest.raises(secrets.SecretStoreError, match="chmod 600"):
        s.get("x")
    secrets.reset()


def test_insecure_keyring_rejected(monkeypatch):
    import keyring
    from keyring.backends import fail

    monkeypatch.setenv("ISDS_SECRET_BACKEND", "auto")
    monkeypatch.setattr(keyring, "get_keyring", lambda: fail.Keyring())
    secrets.reset()
    with pytest.raises(secrets.SecretStoreError, match="Secret Service"):
        secrets.store()
    secrets.reset()


def test_bad_backend_name(monkeypatch):
    monkeypatch.setenv("ISDS_SECRET_BACKEND", "cloud")
    secrets.reset()
    with pytest.raises(secrets.SecretStoreError):
        secrets.store()
    secrets.reset()


@pytest.mark.skipif(os.name != "nt", reason="Windows only")
def test_file_store_refused_on_windows(monkeypatch):
    monkeypatch.setenv("ISDS_SECRET_BACKEND", "file")
    secrets.reset()
    with pytest.raises(secrets.SecretStoreError, match="Windows"):
        secrets.store()
    secrets.reset()
