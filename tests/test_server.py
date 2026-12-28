import asyncio
import importlib
import json
import os

import pytest


@pytest.fixture
def srv(tmp_path, monkeypatch):
    monkeypatch.setenv("ISDS_ALLOW_ENV_SECRETS", "true")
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


def send(s, draft_id):
    return asyncio.run(s.isds_send_message(draft_id))


def prepare(s, tmp, subject="Žaloba"):
    d = s.isds_prepare_message("abc1234", subject, [str(tmp / "files" / "podani.pdf")])
    assert d["status"] == "ok", d
    return d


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
    # every tool that logs in to ISDS may deliver documents, so none of them is advertised as read-only
    for n in ("isds_list_messages", "isds_get_box_info", "isds_get_delivery_info", "isds_find_databox"):
        assert names[n].read_only_hint is False
    assert names["isds_list_profiles"].read_only_hint is True
    props = {t.name: set(t.input_schema.get("properties", {})) for t in tools}
    assert "confirmation_code" not in props["isds_send_message"]


def test_send_needs_human_approval(srv, monkeypatch):
    s, tmp = srv
    d = prepare(s, tmp)
    assert "confirmation_code" not in d
    r = send(s, d["draft_id"])
    assert r["status"] == "error" and "ISDS_ALLOW_SEND" in r["message"]
    monkeypatch.setenv("ISDS_ALLOW_SEND", "true"); s._settings = None
    monkeypatch.setattr(s.IsdsClient, "send_message", lambda self, m: "777")
    r = send(s, d["draft_id"])  # no elicitation capability, no terminal approval
    assert r["error_type"] == "PermissionError" and "isds-mcp approve" in r["message"]
    s.approve_draft(d["draft_id"])
    assert send(s, d["draft_id"])["dm_id"] == "777"
    # draft and approval are consumed after sending
    assert send(s, d["draft_id"])["error_type"] == "FileNotFoundError"
    d2 = prepare(s, tmp)
    s.approve_draft(d2["draft_id"])
    assert send(s, d2["draft_id"])["result"] == "duplicate"


def test_tampered_draft_refused(srv, monkeypatch):
    s, tmp = srv
    monkeypatch.setenv("ISDS_ALLOW_SEND", "true"); s._settings = None
    d = prepare(s, tmp)
    s.approve_draft(d["draft_id"])
    p = tmp / "state" / "drafts" / f"{d['draft_id']}.json"
    data = json.loads(p.read_text())
    data["recipient_box_id"] = "zzz9999"
    p.write_text(json.dumps(data))
    r = send(s, d["draft_id"])
    assert r["error_type"] == "PermissionError" and "změněn" in r["message"]


def test_approval_is_draft_specific(srv, monkeypatch):
    s, tmp = srv
    monkeypatch.setenv("ISDS_ALLOW_SEND", "true"); s._settings = None
    a, b = prepare(s, tmp, "A"), prepare(s, tmp, "B")
    s.approve_draft(a["draft_id"])
    ap = tmp / "state" / "drafts"
    (ap / f"{b['draft_id']}.approved").write_bytes((ap / f"{a['draft_id']}.approved").read_bytes())
    assert send(s, b["draft_id"])["error_type"] == "PermissionError"


def test_private_permissions(srv):
    s, tmp = srv
    prepare(s, tmp)
    if os.name != "nt":
        assert (tmp / "state").stat().st_mode & 0o077 == 0
        for f in (tmp / "state" / "drafts").iterdir():
            assert f.stat().st_mode & 0o077 == 0


def test_file_outside_roots(srv, tmp_path):
    s, _ = srv
    other = tmp_path / "secret.txt"; other.write_text("x")
    r = s.isds_prepare_message("abc1234", "x", [str(other)])
    assert r["error_type"] == "PermissionError"


def test_sensitive_and_state_paths_refused(srv, tmp_path, monkeypatch):
    s, _ = srv
    (tmp_path / "files" / ".ssh").mkdir()
    (tmp_path / "files" / ".ssh" / "id_ed25519").write_text("k")
    (tmp_path / "files" / ".env").write_text("A=1")
    for f in (".ssh/id_ed25519", ".env"):
        assert s.isds_prepare_message("abc1234", "x", [str(tmp_path / "files" / f)])["error_type"] == "PermissionError"


def test_no_default_file_root(monkeypatch, tmp_path):
    from isds_mcp.config import Settings
    monkeypatch.setenv("ISDS_STATE_DIR", str(tmp_path / "st"))
    monkeypatch.delenv("ISDS_FILE_ROOTS", raising=False)
    st = Settings.from_env()
    assert st.file_roots == ()
    with pytest.raises(PermissionError):
        st.check_path(str(tmp_path / "x"))
    for bad in (os.path.expanduser("~"), os.path.abspath(os.sep)):
        monkeypatch.setenv("ISDS_FILE_ROOTS", bad)
        with pytest.raises(RuntimeError):
            Settings.from_env()


def test_env_secrets_need_opt_in(monkeypatch, tmp_path):
    from isds_mcp import config
    monkeypatch.setenv("ISDS_STATE_DIR", str(tmp_path / "st"))
    monkeypatch.delenv("ISDS_ALLOW_ENV_SECRETS", raising=False)
    monkeypatch.setenv("ISDS_USERNAME", "u"); monkeypatch.setenv("ISDS_PASSWORD", "p")
    assert "default" not in config.Settings.from_env().profiles
    assert "ISDS_PASSWORD" not in os.environ  # not inherited by subprocesses


def test_changed_file_blocks_send(srv, monkeypatch):
    s, tmp = srv
    monkeypatch.setenv("ISDS_ALLOW_SEND", "true"); s._settings = None
    d = prepare(s, tmp, "x")
    s.approve_draft(d["draft_id"])
    (tmp / "files" / "podani.pdf").write_bytes(b"changed")
    assert "změnil" in send(s, d["draft_id"])["message"]


def test_download_does_not_follow_symlink(srv, tmp_path):
    s, _ = srv
    victim = tmp_path / "victim.txt"; victim.write_text("orig")
    folder = s.settings().download_dir / "123"
    folder.mkdir(parents=True)
    (folder / "a.pdf").symlink_to(victim)
    path = s._save("a.pdf", b"evil", "123")
    assert victim.read_text() == "orig" and path.endswith("a_1.pdf")
    assert s._save("..", b"x", "123").endswith("soubor")
    assert "/" not in os.path.basename(s._save("../../x\u202egpj.exe", b"x", "123"))


def test_untrusted_text_cleaned():
    from isds_mcp.safety import clean_text, safe_filename
    assert clean_text("a\u202eb\x00c") == "abc"
    assert safe_filename("CON.txt").startswith("soubor_")
