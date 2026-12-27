import asyncio
import importlib

import pytest


@pytest.fixture
def srv(tmp_path, monkeypatch):
    monkeypatch.setenv("ISDS_USERNAME", "user")
    monkeypatch.setenv("ISDS_PASSWORD", "pw")
    monkeypatch.setenv("ISDS_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("ISDS_FILE_ROOTS", str(tmp_path / "files"))
    (tmp_path / "files").mkdir()
    (tmp_path / "files" / "podani.pdf").write_bytes(b"%PDF-1.7 test")
    import isds_mcp.server as s
    s = importlib.reload(s)
    monkeypatch.setattr(s.IsdsClient, "find_databox", lambda self, **k: [])
    return s, tmp_path

def test_all_tools_annotated():
    import isds_mcp.server as s
    tools = asyncio.run(s.mcp.list_tools())
    assert len(tools) >= 9
    for t in tools:
        a = t.annotations
        assert t.title and a and a.title and len(t.name) <= 64
        assert a.read_only_hint is not None and a.destructive_hint is not None
    names = {t.name: t.annotations for t in tools}
    assert names["isds_send_message"].destructive_hint and names["isds_send_batch"].destructive_hint
    assert names["isds_list_messages"].read_only_hint

def test_prepare_and_send_guarded(srv, monkeypatch):
    s, tmp = srv
    d = s.isds_prepare_message("abc1234", "Žaloba", [str(tmp / "files" / "podani.pdf")])
    assert d["status"] == "ok" and d["send_enabled"] is False
    r = s.isds_send_message(d["draft_id"], d["confirmation_code"])
    assert r["status"] == "error" and "ISDS_ALLOW_SEND" in r["message"]
    monkeypatch.setenv("ISDS_ALLOW_SEND", "true"); s._settings = None
    assert s.isds_send_message(d["draft_id"], "000000")["error_type"] == "PermissionError"
    monkeypatch.setattr(s.IsdsClient, "send_message", lambda self, m: "777")
    assert s.isds_send_message(d["draft_id"], d["confirmation_code"])["dm_id"] == "777"
    again = s.isds_send_message(d["draft_id"], d["confirmation_code"])
    assert again["result"] == "duplicate"

def test_file_outside_roots(srv, tmp_path):
    s, _ = srv
    other = tmp_path / "secret.txt"; other.write_text("x")
    r = s.isds_prepare_message("abc1234", "x", [str(other)])
    assert r["error_type"] == "PermissionError"

def test_changed_file_blocks_send(srv, monkeypatch):
    s, tmp = srv
    monkeypatch.setenv("ISDS_ALLOW_SEND", "true"); s._settings = None
    d = s.isds_prepare_message("abc1234", "x", [str(tmp / "files" / "podani.pdf")])
    (tmp / "files" / "podani.pdf").write_bytes(b"changed")
    assert "změnil" in s.isds_send_message(d["draft_id"], d["confirmation_code"])["message"]
