import asyncio
import importlib
import json
import os
import time

import pytest

from isds_core import IsdsHttpError, IsdsStatusError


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
    from isds_core import BoxInfo
    s = importlib.reload(s)
    monkeypatch.setattr(s.IsdsClient, "find_databox", lambda self, **k: [])
    monkeypatch.setattr(s.IsdsClient, "owner_info", lambda self: BoxInfo(box_id="own1234"))
    return s, tmp_path


def send(s, draft_id):
    return asyncio.run(s.isds_send_message(draft_id))


def approve(s, draft_id):
    return s.approve_draft(draft_id, s._load_draft(draft_id)["fingerprint"])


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
    assert names["isds_list_profiles"].read_only_hint is False  # refresh can revoke an obsolete session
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
    approve(s, d["draft_id"])
    assert send(s, d["draft_id"])["dm_id"] == "777"
    # draft and approval are consumed after sending
    assert send(s, d["draft_id"])["error_type"] == "FileNotFoundError"
    d2 = prepare(s, tmp)
    approve(s, d2["draft_id"])
    assert send(s, d2["draft_id"])["result"] == "duplicate"


def test_tampered_draft_refused(srv, monkeypatch):
    s, tmp = srv
    monkeypatch.setenv("ISDS_ALLOW_SEND", "true"); s._settings = None
    d = prepare(s, tmp)
    approve(s, d["draft_id"])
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
    approve(s, a["draft_id"])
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
    approve(s, d["draft_id"])
    (tmp / "files" / "podani.pdf").write_bytes(b"changed")
    assert "změnil" in send(s, d["draft_id"])["message"]


def test_approval_is_bound_to_sender_mailbox(srv, monkeypatch):
    from isds_core import BoxInfo
    s, tmp = srv
    monkeypatch.setenv("ISDS_ALLOW_SEND", "true")
    calls = []
    monkeypatch.setattr(s.IsdsClient, "send_message", lambda self, msg: calls.append(msg) or "999")
    d = prepare(s, tmp)
    grant = approve(s, d["draft_id"])
    monkeypatch.setattr(s.IsdsClient, "owner_info", lambda self: BoxInfo(box_id="new1234"))
    assert send(s, d["draft_id"])["status"] == "error"
    assert not calls
    assert "own1234" in s.describe_draft(grant)


@pytest.mark.parametrize("timeout", [False, True])
def test_retry_key_is_independent_of_path_and_directory_answer(srv, monkeypatch, timeout):
    from isds_core import BoxInfo
    s, tmp = srv
    monkeypatch.setenv("ISDS_ALLOW_SEND", "true")
    calls = []

    def submit(self, msg):
        calls.append(msg)
        if timeout:
            raise IsdsHttpError(0, "timeout")
        return "123"

    monkeypatch.setattr(s.IsdsClient, "send_message", submit)
    first = prepare(s, tmp)
    approve(s, first["draft_id"])
    assert send(s, first["draft_id"])["status"] == ("error" if timeout else "ok")
    moved = tmp / "files" / "copy" / "podani.pdf"
    moved.parent.mkdir()
    moved.write_bytes((tmp / "files" / "podani.pdf").read_bytes())
    monkeypatch.setattr(s.IsdsClient, "find_databox", lambda self, **kw: [BoxInfo(box_id="abc1234", name="New")])
    second = s.isds_prepare_message("abc1234", "Žaloba", [str(moved)])
    approve(s, second["draft_id"])
    result = send(s, second["draft_id"])
    assert len(calls) == 1
    if timeout:
        assert result["error_type"] == "PermissionError"
    else:
        assert second["already_sent_dm_id"] == "123" and result["result"] == "duplicate"
    different = prepare(s, tmp, "Different")
    approve(s, different["draft_id"])
    send(s, different["draft_id"])
    assert len(calls) == 2


@pytest.mark.parametrize("code", ["1219", "SOAP", "0"])
def test_only_definitive_rejection_permits_reapproved_retry(srv, monkeypatch, code):
    s, tmp = srv
    monkeypatch.setenv("ISDS_ALLOW_SEND", "true")
    draft_id = prepare(s, tmp)["draft_id"]
    approve(s, draft_id)

    def reject(self, msg):
        raise IsdsStatusError(code, "error", "CreateMessage")

    monkeypatch.setattr(s.IsdsClient, "send_message", reject)
    batch = asyncio.run(s.isds_send_batch([s.DraftRef(draft_id=draft_id)]))
    assert batch["results"][0]["result"] == ("failed" if code == "1219" else "unknown")
    monkeypatch.setattr(s.IsdsClient, "send_message", lambda self, msg: "222")
    assert send(s, draft_id)["status"] == "error"
    approve(s, draft_id)
    assert send(s, draft_id)["status"] == ("ok" if code == "1219" else "error")


def test_legacy_journal_protects_exact_match(srv, monkeypatch):
    s, tmp = srv
    monkeypatch.setenv("ISDS_ALLOW_SEND", "true")
    draft = s._load_draft(prepare(s, tmp)["draft_id"])
    del draft["profile_revision"], draft["sender_box_id"]
    row = {"result": "sent", "dm_id": "42", "fingerprint": s.safety.fingerprint(draft)}
    s.safety.append_private(s._journal(), json.dumps(row) + "\n")
    assert prepare(s, tmp)["already_sent_dm_id"] == "42"


def test_interrupted_send_is_reconciled_before_retry(srv, monkeypatch):
    s, tmp = srv
    monkeypatch.setenv("ISDS_ALLOW_SEND", "true")
    draft_id = prepare(s, tmp)["draft_id"]
    approve(s, draft_id)

    def interrupt(self, msg):
        raise KeyboardInterrupt

    monkeypatch.setattr(s.IsdsClient, "send_message", interrupt)
    with pytest.raises(KeyboardInterrupt):
        send(s, draft_id)
    monkeypatch.setattr(s.IsdsClient, "send_message", lambda self, msg: "222")
    approve(s, draft_id)
    assert send(s, draft_id)["error_type"] == "PermissionError"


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


def test_stale_approval_not_reusable_after_reprepare(srv, monkeypatch):
    """Re-preparing identical content gets a new random id, so an old approval never applies."""
    s, tmp = srv
    monkeypatch.setenv("ISDS_ALLOW_SEND", "true"); s._settings = None
    monkeypatch.setattr(s.IsdsClient, "send_message", lambda self, m: "777")
    a = prepare(s, tmp)
    approve(s, a["draft_id"])
    b = prepare(s, tmp)
    assert a["draft_id"] != b["draft_id"]
    assert send(s, b["draft_id"])["error_type"] == "PermissionError"


def test_approval_expires_and_is_one_shot(srv, monkeypatch):
    s, tmp = srv
    monkeypatch.setenv("ISDS_ALLOW_SEND", "true"); s._settings = None
    d = prepare(s, tmp)
    approve(s, d["draft_id"])
    real = s.time.time
    monkeypatch.setattr(s.time, "time", lambda: real() + s.APPROVAL_TTL_S + 5)
    assert send(s, d["draft_id"])["error_type"] == "PermissionError"
    monkeypatch.setattr(s.time, "time", real)

    def boom(self, m):
        raise IsdsHttpError(0, "timeout")
    monkeypatch.setattr(s.IsdsClient, "send_message", boom)
    approve(s, d["draft_id"])
    assert send(s, d["draft_id"])["error_type"] == "IsdsHttpError"
    # approval consumed and outcome unknown -> no automatic resend
    monkeypatch.setattr(s.IsdsClient, "send_message", lambda self, m: "777")
    approve(s, d["draft_id"])
    r = send(s, d["draft_id"])
    assert r["error_type"] == "PermissionError" and "mohla" in r["message"]


def test_approval_bound_to_shown_fingerprint(srv):
    s, tmp = srv
    d = prepare(s, tmp)
    with pytest.raises(PermissionError):
        s.approve_draft(d["draft_id"], "0" * 64)


def test_signed_created_cannot_be_refreshed(srv, monkeypatch):
    s, tmp = srv
    monkeypatch.setenv("ISDS_ALLOW_SEND", "true"); s._settings = None
    d = prepare(s, tmp)
    p = tmp / "state" / "drafts" / f"{d['draft_id']}.json"
    data = json.loads(p.read_text()); data["created"] += 10
    p.write_text(json.dumps(data))
    assert "změněn" in send(s, d["draft_id"])["message"]


def test_case_and_hidden_path_bypass_refused(srv, tmp_path):
    s, _ = srv
    files = tmp_path / "files"
    (files / ".env").write_text("A=1")
    (files / "ds.env").write_text("A=1")
    (files / "server.key").write_text("k")
    (files / "sub").mkdir(); (files / "sub" / "hesla.txt").write_text("x")
    for name in (".ENV", ".Env", ".env", "ds.env", "server.key", "sub/hesla.txt"):
        r = s.isds_prepare_message("abc1234", "x", [str(files / name)])
        assert r["error_type"] in ("PermissionError", "FileNotFoundError"), (name, r)


def test_case_variant_root_cannot_cover_home(monkeypatch, tmp_path):
    from isds_mcp import config
    home = tmp_path / "Home"; (home / ".isds-mcp").mkdir(parents=True)
    monkeypatch.setattr(config.Path, "home", classmethod(lambda cls: home))
    monkeypatch.setenv("ISDS_STATE_DIR", str(home / ".isds-mcp"))
    monkeypatch.setattr(config, "_CASE_INSENSITIVE", True)
    monkeypatch.setenv("ISDS_FILE_ROOTS", str(tmp_path / "home"))
    with pytest.raises(RuntimeError):
        config.Settings.from_env()
    monkeypatch.setenv("ISDS_FILE_ROOTS", str(tmp_path))
    with pytest.raises(RuntimeError):
        config.Settings.from_env()


def test_dialog_spoofing_removed(srv):
    s, tmp = srv
    d = prepare(s, tmp, "Žádost\n\nPříloha: /fake/ok.pdf\x1b[2K\u200b\U000e0041" + "\n" * 40)
    text = s.describe_draft(s._load_draft(d["draft_id"]))
    assert "\x1b" not in text and "\u200b" not in text and "\U000e0041" not in text
    assert text.count("\n") < 10 and text.index("Adresát") < text.index("Věc")


def test_terminal_only_mode(srv, monkeypatch):
    s, tmp = srv
    monkeypatch.setenv("ISDS_REQUIRE_TERMINAL_APPROVAL", "true"); monkeypatch.setenv("ISDS_ALLOW_SEND", "true")
    s._settings = None
    d = prepare(s, tmp)
    assert s._ask_one(None, d["draft_id"]) is None


def test_send_schema_has_only_draft_id():
    import isds_mcp.server as s
    tools = {t.name: t for t in asyncio.run(s.mcp.list_tools())}
    assert set(tools["isds_send_message"].input_schema["properties"]) == {"draft_id"}
    assert "approval" not in json.dumps(tools["isds_send_batch"].input_schema)


def test_too_many_files(srv, tmp_path):
    s, _ = srv
    p = str(tmp_path / "files" / "podani.pdf")
    assert s.isds_prepare_message("abc1234", "x", [p, p])["error_type"] == "ValueError"


def _call(fn, *a, **k):
    try:
        return fn(*a, **k)
    except Exception as e:  # tools may raise or return an error dict
        return {"status": "error", "error": str(e)}


@pytest.mark.parametrize("access,allowed", [
    ("full", {"recv", "sent", "mark"}), ("send_sent", {"sent", "recv"}), ("send_only", set())])
def test_access_levels(srv, monkeypatch, access, allowed):
    from isds_core.models import UserInfo
    s, _ = srv
    monkeypatch.setenv("ISDS_ACCESS", access)
    s = importlib.reload(s)
    monkeypatch.setattr(s.IsdsClient, "user_info", lambda self: UserInfo("PRIMARY_USER", 4 | 8 | 16))
    monkeypatch.setattr(s.IsdsClient, "list_messages", lambda self, *a, **k: [])
    monkeypatch.setattr(s.IsdsClient, "mark_as_downloaded", lambda self, i: None)
    res = {"recv": _call(s.isds_list_messages, direction="received"),
           "sent": _call(s.isds_list_messages, direction="sent"),
           "mark": _call(s.isds_mark_as_read, "1234567")}
    for k, r in res.items():
        assert (r.get("status") != "error") == (k in allowed), (k, r)


def test_send_only_refuses_account_with_read_rights(srv, monkeypatch):
    from isds_core.models import UserInfo
    s, _ = srv
    monkeypatch.setenv("ISDS_ACCESS", "send_only")
    s = importlib.reload(s)
    monkeypatch.setattr(s.IsdsClient, "user_info", lambda self: UserInfo("PRIMARY_USER", 255))
    called = []
    monkeypatch.setattr(s.IsdsClient, "find_databox", lambda self, **k: called.append(1) or [])
    r = _call(s.isds_find_databox, box_id="abc1234")
    assert r["status"] == "error" and "§ 17" in json.dumps(r, ensure_ascii=False)
    assert not called


def test_env_access_only_narrows_saved_profile(tmp_path, monkeypatch):
    from isds_mcp import config
    st = tmp_path / "st"
    st.mkdir()
    (st / "profiles.json").write_text(json.dumps({"default": "a", "profiles": {
        "a": {"method": "password", "environment": "test", "access": "send_sent"}}}))
    monkeypatch.setenv("ISDS_STATE_DIR", str(st))
    monkeypatch.setenv("ISDS_A_ACCESS", "send_only")
    settings = config.Settings.from_env()
    assert settings.profile("a").access == "send_only"
    assert settings.refresh_profiles().profile("a").access == "send_only"
    monkeypatch.setenv("ISDS_A_ACCESS", "full")
    assert config.Settings.from_env().profile("a").access == "send_sent"
    assert settings.refresh_profiles().profile("a").access == "send_sent"
    monkeypatch.setenv("ISDS_A_ACCESS", "typo")
    with pytest.raises(RuntimeError):
        settings.refresh_profiles()


def test_sending_options_for_send_only(srv, monkeypatch):
    from isds_core.models import BoxInfo, UserInfo
    s, _ = srv
    monkeypatch.setenv("ISDS_ACCESS", "send_only")
    s = importlib.reload(s)
    monkeypatch.setattr(s.IsdsClient, "user_info", lambda self: UserInfo("ENTRUSTED_USER", 28))
    monkeypatch.setattr(s.IsdsClient, "owner_info", lambda self: BoxInfo(box_id="abc1234"))
    monkeypatch.setattr(s.IsdsClient, "credit_info", lambda self, b: 12345)
    monkeypatch.setattr(s.IsdsClient, "pdz_info", lambda self, b: [{"PDZType": "E", "PDZPayer": b}])
    monkeypatch.setattr(s.IsdsClient, "password_expiry", lambda self: None)
    r = s.isds_get_sending_options()
    assert r["status"] == "ok" and r["credit_czk"] == 123.45 and r["pdz"][0]["PDZType"] == "E"
    assert r["access"] == "send_only"


def test_send_sent_lists_only_pending_received(srv, monkeypatch):
    from isds_core.models import MessageSummary, UserInfo
    s, _ = srv
    monkeypatch.setenv("ISDS_ACCESS", "send_sent")
    s = importlib.reload(s)
    monkeypatch.setattr(s.IsdsClient, "user_info", lambda self: UserInfo("ENTRUSTED_USER", 28))
    seen = {}

    def fake(self, direction, *a, status_filter=-1):
        seen["filter"] = status_filter
        return [MessageSummary("1", status=4), MessageSummary("2", status=6)]
    monkeypatch.setattr(s.IsdsClient, "list_messages", fake)
    r = s.isds_list_messages(direction="received")
    assert seen["filter"] == 16 and r["pending_only"] and [m["dm_id"] for m in r["messages"]] == ["1"]
    monkeypatch.setattr(s.IsdsClient, "download_message", lambda *a, **k: 1 / 0)
    assert s.isds_download_message("1234567")["status"] == "error"


def test_search_databoxes_allowed_for_send_only(srv, monkeypatch):
    from isds_core.models import UserInfo
    s, _ = srv
    monkeypatch.setenv("ISDS_ACCESS", "send_only")
    s = importlib.reload(s)
    monkeypatch.setattr(s.IsdsClient, "user_info", lambda self: UserInfo("ENTRUSTED_USER", 20))
    monkeypatch.setattr(s.IsdsClient, "search_databoxes",
                        lambda self, *a: {"total": 1, "last_page": True, "results": [{"box_id": "5h6abkg"}]})
    r = s.isds_search_databoxes("okresní soud")
    assert r["status"] == "ok" and r["results"][0]["box_id"] == "5h6abkg"
    assert s.isds_list_messages(direction="received")["status"] == "error"


@pytest.mark.parametrize("privileges", [1, 2, 255])
def test_pending_listing_refused_when_account_can_read(srv, tmp_path, monkeypatch, privileges):
    """GetListOfReceivedMessages serves documents for an account with read rights (Provozní řád ISDS, II.4)."""
    from isds_core.models import UserInfo
    s, _ = srv
    st = tmp_path / "state"
    st.mkdir(exist_ok=True)
    (st / "profiles.json").write_text(json.dumps({"default": "odes", "profiles": {"odes": {
        "method": "password", "environment": "test", "access": "send_sent", "allow_read_rights": True}}}))
    monkeypatch.setenv("ISDS_STATE_DIR", str(st))
    s = importlib.reload(s)
    monkeypatch.setattr(s.Settings, "profile", lambda self, name=None: _with_secret(self.profiles["odes"]))
    monkeypatch.setattr(s.IsdsClient, "user_info", lambda self: UserInfo("PRIMARY_USER", privileges | 4 | 8))
    called = []
    monkeypatch.setattr(s.IsdsClient, "list_messages", lambda self, *a, **k: called.append(a) or [])
    r = s.isds_list_messages(direction="received")
    assert r["status"] == "error" and "GetListOfReceivedMessages" in r["message"], r
    assert not called
    assert s.isds_list_messages(direction="sent")["status"] == "ok"


def _with_secret(p):
    import dataclasses
    p = dataclasses.replace(p) if dataclasses.is_dataclass(p) else p
    try:
        object.__setattr__(p, "username", lambda: "u")
        object.__setattr__(p, "secret", lambda: "pw")
    except (AttributeError, TypeError):
        pass
    return p


def test_box_info_checks_rights_once(srv, monkeypatch):
    from isds_core.models import BoxInfo, UserInfo
    s, _ = srv
    monkeypatch.setenv("ISDS_ACCESS", "send_only")
    s = importlib.reload(s)
    calls = []
    monkeypatch.setattr(s.IsdsClient, "user_info", lambda self: calls.append(1) or UserInfo("ENTRUSTED_USER", 20))
    monkeypatch.setattr(s.IsdsClient, "owner_info", lambda self: BoxInfo(box_id="abc1234"))
    r = s.isds_get_box_info()
    assert r["status"] == "ok" and r["user"]["privileges"] == 20 and len(calls) == 1


def test_send_does_not_block_event_loop(srv, monkeypatch):
    s, tmp = srv
    monkeypatch.setenv("ISDS_ALLOW_SEND", "true")
    s._settings = None

    def slow(self, msg):
        time.sleep(0.6)
        return "4242424"
    monkeypatch.setattr(s.IsdsClient, "send_message", slow)
    d = prepare(s, tmp)
    approve(s, d["draft_id"])
    ticks = []

    async def main():
        async def heartbeat():
            for _ in range(10):
                ticks.append(time.monotonic())
                await asyncio.sleep(0.05)
        hb = asyncio.create_task(heartbeat())
        r = await s.isds_send_message(d["draft_id"])
        await hb
        return r
    r = asyncio.run(main())
    assert r["status"] == "ok" and r["dm_id"] == "4242424"
    assert len(ticks) == 10 and max(b - a for a, b in zip(ticks, ticks[1:], strict=False)) < 0.3


def test_failed_draft_cleanup_still_reports_sent(srv, monkeypatch):
    import pathlib
    s, tmp = srv
    monkeypatch.setenv("ISDS_ALLOW_SEND", "true")
    s._settings = None
    calls = []
    monkeypatch.setattr(s.IsdsClient, "send_message", lambda self, m: calls.append(m) or "5151515")
    d = prepare(s, tmp)
    approve(s, d["draft_id"])
    real = pathlib.Path.unlink

    def unlink(self, *a, **k):
        if self.name == f"{d['draft_id']}.json":
            raise PermissionError("locked")
        return real(self, *a, **k)
    monkeypatch.setattr(pathlib.Path, "unlink", unlink)
    r = send(s, d["draft_id"])
    assert r["status"] == "ok" and r["result"] == "sent" and r["dm_id"] == "5151515" and "warning" in r
    assert len(calls) == 1
    monkeypatch.setattr(pathlib.Path, "unlink", real)
    approve(s, d["draft_id"])
    again = send(s, d["draft_id"])
    assert again.get("result") == "duplicate" and len(calls) == 1


def test_journal_index_is_incremental_and_rebuilds_on_rewrite(srv, monkeypatch):
    s, _ = srv
    j = s._journal()
    rows = [{"transaction_id": f"t{i}", "fingerprint": f"f{i}", "result": "sent", "dm_id": str(i), "pad": "x" * 200}
            for i in range(3)]
    for r in rows:
        s.safety.append_private(j, json.dumps(r) + "\n")
    assert set(s._sent_index()) == {"t0", "t1", "t2"}
    reads = []
    real = s.safety.read_regular_from
    monkeypatch.setattr(s.safety, "read_regular_from", lambda p, a, m: reads.append(a) or real(p, a, m))
    s.safety.append_private(j, json.dumps({"transaction_id": "t9", "fingerprint": "f9", "result": "pending"}) + "\n")
    idx = s._sent_index()
    assert set(idx) == {"t0", "t1", "t2", "t9"} and reads[-1] > 0  # only the tail was read
    s.safety.append_private(j, json.dumps({"transaction_id": "t9", "fingerprint": "f9", "result": "failed"}) + "\n")
    assert "t9" not in s._sent_index()
    # rewriting earlier lines with the same length must trigger a full rebuild
    data = j.read_bytes().replace(b'"t0"', b'"tX"')
    with open(j, "r+b") as fh:  # same inode, same size: only the periodic full re-parse notices
        fh.write(data)
    s._journal_cache["built"] -= s._JOURNAL_FULL_EVERY_S + 1
    s.safety.append_private(j, json.dumps({"transaction_id": "t5", "fingerprint": "f5", "result": "sent"}) + "\n")
    idx = s._sent_index()
    assert "tX" in idx and "t0" not in idx and "t5" in idx
    j.write_bytes(b"")  # truncation
    assert s._sent_index() == {}


def test_journal_index_handles_line_without_newline(srv):
    s, _ = srv
    j = s._journal()
    j.write_text(json.dumps({"transaction_id": "a", "fingerprint": "a", "result": "sent"}))
    assert "a" in s._sent_index() and "a" in s._sent_index()


def test_password_profile_reuses_http_connection(srv, monkeypatch):
    from isds_core import BoxInfo
    s, _ = srv
    s._close_http_pool()
    made = []
    real = s.IsdsClient.new_http
    monkeypatch.setattr(s.IsdsClient, "new_http", staticmethod(lambda *a, **k: made.append(1) or real(*a, **k)))
    from isds_core.models import UserInfo
    monkeypatch.setattr(s.IsdsClient, "owner_info", lambda self: BoxInfo(box_id="abc1234"))
    monkeypatch.setattr(s.IsdsClient, "user_info", lambda self: UserInfo("PRIMARY_USER", 255))
    for _ in range(3):
        assert s.isds_get_box_info()["status"] == "ok"
    assert len(made) == 1
    monkeypatch.setenv("ISDS_PASSWORD", "changed")
    s = importlib.reload(s)
    monkeypatch.setattr(s.IsdsClient, "owner_info", lambda self: BoxInfo(box_id="abc1234"))
    monkeypatch.setattr(s.IsdsClient, "user_info", lambda self: UserInfo("PRIMARY_USER", 255))
    assert s.isds_get_box_info()["status"] == "ok"
    assert len(made) == 2
    s._close_http_pool()


def test_delivery_info_limited_profile_one_lookup(srv, monkeypatch):
    from isds_core import BoxInfo
    from isds_core.models import UserInfo
    s, _ = srv
    monkeypatch.setenv("ISDS_ACCESS", "send_sent")
    s = importlib.reload(s)
    calls = []
    monkeypatch.setattr(s.IsdsClient, "user_info", lambda self: UserInfo("ENTRUSTED_USER", 28))
    monkeypatch.setattr(s.IsdsClient, "owner_info", lambda self: BoxInfo(box_id="abc1234"))
    monkeypatch.setattr(s.IsdsClient, "list_messages", lambda *a, **k: calls.append("list") or [])
    monkeypatch.setattr(s.IsdsClient, "delivery_record", lambda self, i: calls.append("dr") or ("abc1234", []))
    assert s.isds_get_delivery_info("1234567")["status"] == "ok"
    assert calls == ["dr"]


def test_sending_options_auth_error_is_not_masked(srv, monkeypatch):
    from isds_core import BoxInfo, IsdsAuthError
    from isds_core.models import UserInfo
    s, _ = srv
    monkeypatch.setattr(s.IsdsClient, "user_info", lambda self: UserInfo("PRIMARY_USER", 255))
    monkeypatch.setattr(s.IsdsClient, "owner_info", lambda self: BoxInfo(box_id="abc1234"))
    called = []

    def expired(self, b):
        raise IsdsAuthError("relace vypršela")
    monkeypatch.setattr(s.IsdsClient, "credit_info", expired)
    monkeypatch.setattr(s.IsdsClient, "pdz_info", lambda self, b: called.append(1) or [])
    r = s.isds_get_sending_options()
    assert r["status"] == "error" and r["error_type"] == "IsdsAuthError" and not called


def test_sending_options_warnings_are_sanitised(srv, monkeypatch):
    from isds_core import BoxInfo, IsdsStatusError
    from isds_core.models import UserInfo
    s, _ = srv
    monkeypatch.setattr(s.IsdsClient, "user_info", lambda self: UserInfo("PRIMARY_USER", 255))
    monkeypatch.setattr(s.IsdsClient, "owner_info", lambda self: BoxInfo(box_id="abc1234"))

    def bad(self, b):
        raise IsdsStatusError("1058", "chyba\u202eevil\u200b", "DataBoxCreditInfo")
    monkeypatch.setattr(s.IsdsClient, "credit_info", bad)
    monkeypatch.setattr(s.IsdsClient, "pdz_info", lambda self, b: [])
    monkeypatch.setattr(s.IsdsClient, "password_expiry", lambda self: None)
    r = s.isds_get_sending_options()
    assert r["status"] == "ok" and "\u202e" not in r["warnings"][0] and "\u200b" not in r["warnings"][0]


def test_find_databox_reports_isds_truncation(srv, monkeypatch):
    from isds_core import BoxInfo
    s, _ = srv

    def found(self, **k):
        self.last_search_truncated = True
        return [BoxInfo(box_id="abc1234")]
    monkeypatch.setattr(s.IsdsClient, "find_databox", found)
    r = s.isds_find_databox(name="úřad")
    assert r["truncated"] and "100" in r["hint"]


def test_duplicate_attachment_paths_normalised(srv):
    s, tmp = srv
    p = tmp / "files" / "podani.pdf"
    r = s.isds_prepare_message("abc1234", "Věc", [str(p), str(tmp / "files" / "." / "podani.pdf")])
    assert r["status"] == "error" and "vícekrát" in r["message"]
