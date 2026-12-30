import json
import os
from unittest.mock import Mock

import httpx
import pytest

from isds_core import BoxInfo, Environment, IsdsAuthError, IsdsClient, UserInfo, mobile_key
from isds_core.client import NS, SOAP_NS
from isds_core.models import MessageSummary
from isds_mcp import cli, config, secrets, server


@pytest.fixture
def account(tmp_path, monkeypatch):
    for key in list(os.environ):
        if key.startswith("ISDS_"):
            monkeypatch.delenv(key)
    monkeypatch.setenv("ISDS_STATE_DIR", str(tmp_path))
    monkeypatch.setattr(server, "_settings", None)
    monkeypatch.setattr(server, "_sessions", {})
    monkeypatch.setattr(server, "_last_login", {})
    monkeypatch.setattr(server, "_pending_logins", {}, raising=False)
    monkeypatch.setattr(httpx.Client, "send", lambda *a, **k: pytest.fail("unexpected network call"))
    records = {"office:username": "old-user", "office:secret": "old-code"}
    store = Mock(name="test-store", get=records.get, set=records.__setitem__,
                 delete=lambda k: records.pop(k, None), label="mock")
    monkeypatch.setattr(secrets, "_store", store)
    monkeypatch.setattr(IsdsClient, "list_messages", lambda *args, **kw: [MessageSummary("1")])
    monkeypatch.setattr(IsdsClient, "owner_info", lambda self: BoxInfo("abc1234"))
    monkeypatch.setattr(IsdsClient, "user_info", lambda self: UserInfo("test", 4 | 8 | 16))
    monkeypatch.setattr(cli, "_require_tty", lambda: None)

    def save(**fields):
        profile = {"method": "password", "environment": "test", **fields}
        config.save_profile_file(tmp_path, {"default": "office", "profiles": {"office": profile}})

    save()
    return save, records


def test_running_server_enforces_downgrade_and_removal(account, tmp_path):
    save, _ = account
    assert server.isds_list_messages()["status"] == "ok"
    save(access="send_sent")
    assert server.isds_download_message("1")["error_type"] == "PermissionError"
    assert server.isds_list_messages()["pending_only"] is True
    assert server.isds_list_messages(direction="sent")["status"] == "ok"
    config.save_profile_file(tmp_path, {"profiles": {}})
    assert server.isds_list_messages(direction="sent")["status"] == "error"
    assert server.isds_download_message("1", sent=True)["status"] == "error"


def test_receipt_requires_authenticated_sent_list(account, tmp_path, monkeypatch):
    save, _ = account
    save(access="send_sent")
    journal = {"result": "sent", "dm_id": "2", "profile": "other", "fingerprint": "other"}
    (tmp_path / "journal.jsonl").write_text(json.dumps(journal))
    senders = {"1": "abc1234", "2": "zzz9999"}  # the journal must not count: only ISDS attests the sender
    monkeypatch.setattr(IsdsClient, "delivery_record", lambda self, i: (senders[i], []))
    signed = Mock(return_value=b"zfo")
    monkeypatch.setattr(IsdsClient, "signed_delivery_info", signed)
    r = server.isds_get_delivery_info("2", save_zfo=True)
    assert r["error_type"] == "PermissionError" and "events" not in r
    signed.assert_not_called()
    assert server.isds_get_delivery_info("1")["status"] == "ok"


@pytest.mark.parametrize("method", ["password", "mobile_key"])
def test_privileges_rechecked_for_every_use(account, method, monkeypatch):
    save, _ = account
    save(method=method, access="send_only")
    if method == "mobile_key":
        session = mobile_key.MobileKeySession(Environment.TEST, httpx.Client(trust_env=False))
        monkeypatch.setattr(session, "logout", session.http.close)
        monkeypatch.setattr(mobile_key, "login", lambda *a, **k: session)
        assert server.isds_login()["status"] == "ok"
    search = Mock(return_value=[])
    monkeypatch.setattr(IsdsClient, "find_databox", search)
    assert server.isds_find_databox(box_id="abc1234")["status"] == "ok"
    monkeypatch.setattr(IsdsClient, "user_info", lambda self: UserInfo("test", 255))
    assert server.isds_find_databox(box_id="abc1234")["error_type"] == "PermissionError"
    assert search.call_count == 1


@pytest.mark.parametrize("method", ["password", "mobile_key"])
def test_pending_listing_rechecks_read_rights_with_override(account, method, monkeypatch):
    save, _ = account
    save(method=method, access="send_sent", allow_read_rights=True)
    if method == "mobile_key":
        session = mobile_key.MobileKeySession(Environment.TEST, httpx.Client(trust_env=False))
        monkeypatch.setattr(session, "logout", session.http.close)
        monkeypatch.setattr(mobile_key, "login", lambda *a, **k: session)
        assert server.isds_login()["status"] == "ok"

    calls = []

    def listing(self, direction, *args, **kwargs):
        calls.append(direction)
        return [MessageSummary("1", status=4)]

    monkeypatch.setattr(IsdsClient, "list_messages", listing)
    assert server.isds_list_messages()["pending_only"] is True
    assert calls == ["received"]

    # The account acquired read rights while the same restricted profile was active.
    monkeypatch.setattr(IsdsClient, "user_info", lambda self: UserInfo("test", 255))
    assert server.isds_list_messages().get("error_type") == "PermissionError"
    assert calls == ["received"]
    assert server.isds_list_messages(direction="sent")["status"] == "ok"
    assert calls == ["received", "sent"]
    if method == "mobile_key":
        assert server.isds_logout()["logged_out"]


@pytest.mark.parametrize("method", ["password", "mobile_key"])
@pytest.mark.parametrize("override,rights,allowed", [(False, 255, False), (True, 255, True), (False, 28, True)])
def test_cli_checks_rights_before_owner_lookup(account, monkeypatch, capsys, method, override, rights, allowed):
    save, _ = account
    save(method=method, access="send_sent", allow_read_rights=override)
    if method == "mobile_key":
        session = mobile_key.MobileKeySession(Environment.TEST, httpx.Client(trust_env=False))
        monkeypatch.setattr(session, "logout", session.http.close)
        monkeypatch.setattr(mobile_key, "login", lambda *a, **k: session)
    calls = []
    monkeypatch.setattr(IsdsClient, "user_info", lambda self: calls.append("user") or UserInfo("test", rights))
    monkeypatch.setattr(IsdsClient, "owner_info", lambda self: calls.append("owner") or BoxInfo("abc1234"))
    assert cli.login("office") == (0 if allowed else 1)
    assert calls == (["user", "owner"] if allowed else ["user"])
    out = capsys.readouterr().out
    assert "číst přijaté" in out
    assert ("abc1234" in out) == allowed
    if method == "mobile_key":
        assert session.http.is_closed


@pytest.mark.parametrize("during_login", [False, True])
def test_removing_profile_invalidates_mobile_session(account, tmp_path, monkeypatch, during_login):
    save, _ = account
    save(method="mobile_key")
    session = mobile_key.MobileKeySession(Environment.TEST, httpx.Client(trust_env=False))
    monkeypatch.setattr(session, "logout", session.http.close)

    def login(*args, **kwargs):
        if during_login:
            config.save_profile_file(tmp_path, {"profiles": {}})
        return session

    monkeypatch.setattr(mobile_key, "login", login)
    assert server.isds_login()["status"] == ("error" if during_login else "ok")
    if not during_login:
        assert server.isds_list_messages()["status"] == "ok"
        config.save_profile_file(tmp_path, {"profiles": {}})
    assert server.isds_list_messages()["status"] == "error"
    assert session.http.is_closed


def test_operation_denial_does_not_cancel_mobile_login(account, monkeypatch):
    save, _ = account
    save(method="mobile_key", access="send_sent")
    session = mobile_key.MobileKeySession(Environment.TEST, httpx.Client(trust_env=False))
    monkeypatch.setattr(session, "logout", session.http.close)

    def login(*args, **kwargs):
        assert server.isds_list_messages(direction="sent")["status"] == "error"
        return session

    monkeypatch.setattr(mobile_key, "login", login)
    monkeypatch.setattr(IsdsClient, "delivery_record", lambda self, i: ("zzz9999", []))
    assert server.isds_login()["status"] == "ok"
    assert server.isds_get_delivery_info("2")["error_type"] == "PermissionError"
    assert server.isds_list_messages(direction="sent")["status"] == "ok"
    assert server.isds_logout()["logged_out"]
    assert session.http.is_closed


@pytest.mark.parametrize("invalid", [{"allow_read_rights": "false"}, {"allow_read_rights": 1},
                                     {"revision": ""}, {"revision": "not-a-revision"}])
def test_invalid_profile_data_is_rejected(account, invalid):
    save, _ = account
    save(access="send_only", **invalid)
    with pytest.raises(RuntimeError):
        config.Settings.from_env()


@pytest.mark.parametrize("rights", [None, "", "-4", "1_2", "abc", "4294967296",
                                    "4</m:userPrivils><m:userPrivils>255"])
def test_missing_malformed_or_ambiguous_privileges_are_rejected(rights):
    field = "" if rights is None else f"<m:userPrivils>{rights}</m:userPrivils>"

    def reply(request):
        xml = (f'<s:Envelope xmlns:s="{SOAP_NS}" xmlns:m="{NS}"><s:Body>'
               f"<m:dbUserInfo>{field}</m:dbUserInfo></s:Body></s:Envelope>")
        return httpx.Response(200, text=xml)

    with IsdsClient("fixture", "fixture", transport=httpx.MockTransport(reply)) as c, pytest.raises(IsdsAuthError):
        c.user_info()


def test_valid_privileges_are_parsed():
    xml = (f'<s:Envelope xmlns:s="{SOAP_NS}" xmlns:m="{NS}"><s:Body>'
           "<m:dbUserInfo><m:userPrivils>28</m:userPrivils></m:dbUserInfo></s:Body></s:Envelope>")
    transport = httpx.MockTransport(lambda r: httpx.Response(200, text=xml))
    with IsdsClient("fixture", "fixture", transport=transport) as c:
        assert c.user_info().privileges == 28


def _setup_answers(monkeypatch):
    answers = iter(["office", "prod", "2", "3", "n", "new-user", "a", "n"])
    monkeypatch.setattr(cli, "_ask", lambda *args: next(answers))
    monkeypatch.setattr(cli.getpass, "getpass", lambda _: "new-code")


def test_rotation_and_removal_use_only_current_credentials(account, monkeypatch):
    _, records = account
    old = server.settings().profile("office")
    assert old.secret() == "old-code"
    _setup_answers(monkeypatch)
    assert cli.setup() == 0
    new = server.settings().profile("office")
    assert new.environment == Environment.PROD and new.access == "send_only"
    assert (new.username(), new.secret()) == ("new-user", "new-code")
    with server._client("office", "send") as c:
        assert c.environment == Environment.PROD
    assert set(records) == {f"office:{new.revision}:username", f"office:{new.revision}:secret"}
    with pytest.raises(RuntimeError):
        old.secret()
    with pytest.raises(PermissionError), server._client("office", "send", expected_profile=old):
        pytest.fail("old approvals must not switch to a different account")
    _setup_answers(monkeypatch)
    assert cli.setup() == 0
    assert server.settings().profile("office").revision != new.revision
    monkeypatch.setattr(cli, "_ask", lambda *args: "a")
    assert cli.remove("office") == 0
    assert records == {}
    assert not server.settings().profiles


def test_failed_rotation_keeps_working_credentials(account, monkeypatch):
    _, records = account
    original = records.copy()
    _setup_answers(monkeypatch)
    monkeypatch.setattr(cli, "save_profile_file", Mock(side_effect=OSError("write failed")))
    with pytest.raises(OSError):
        cli.setup()
    assert original == records
    assert server.settings().profile("office").secret() == "old-code"


def test_remove_reports_failed_credential_deletion(account, monkeypatch):
    monkeypatch.setattr(cli, "_ask", lambda *args: "a")
    monkeypatch.setattr(secrets.store(), "delete", lambda key: None)
    with pytest.raises(RuntimeError, match="nesmazalo"):
        cli.remove("office")
    assert not server.settings().profiles


def test_login_rate_limit_only_after_notification(account, monkeypatch):
    save, _ = account
    save(method="mobile_key")

    def bad_code(*a, **k):
        e = IsdsAuthError("neplatný kód")
        e.notification_sent = False
        raise e
    monkeypatch.setattr(mobile_key, "login", bad_code)
    assert server.isds_login()["error_type"] == "IsdsAuthError"
    assert server.isds_login()["error_type"] == "IsdsAuthError"  # not rate-limited: nothing reached the phone

    def timed_out(*a, **k):
        raise IsdsAuthError("nepotvrzeno včas")
    monkeypatch.setattr(mobile_key, "login", timed_out)
    assert server.isds_login()["error_type"] == "IsdsAuthError"
    r = server.isds_login()
    assert r["status"] == "error" and "za" in r["message"]  # a notification was sent: wait
