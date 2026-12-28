import json

import httpx
import pytest

from isds_core import IsdsAuthError, IsdsClient, mobile_key
from isds_core.client import NS

OWNER = (f'<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" xmlns:p="{NS}"><s:Body>'
         "<p:GetOwnerInfoFromLoginResponse><p:dbOwnerInfo><p:dbID>abc1234</p:dbID><p:dbType>FO</p:dbType>"
         "</p:dbOwnerInfo><p:dbStatus><p:dbStatusCode>0000</p:dbStatusCode></p:dbStatus>"
         "</p:GetOwnerInfoFromLoginResponse></s:Body></s:Envelope>")


def fake_isds(states, accept_code="kod"):
    log = []

    def h(req: httpx.Request):
        log.append((req.method, req.url.path, req.headers.get("cookie", "")))
        if req.url.path == "/as/processLogin":
            assert req.url.params["type"] == "mep-ws" and req.url.params["applicationName"] == "isds-mcp"
            auth = req.headers.get("authorization", "")
            import base64
            if base64.b64decode(auth.split()[1]).decode() != f"user:{accept_code}":
                return httpx.Response(401)
            if "S-COOKIE" in req.headers.get("cookie", ""):
                return httpx.Response(302, headers={"Set-Cookie": "IPCZ-X-COOKIE=sess; Path=/", "Location": "/apps"})
            return httpx.Response(302, headers={"Set-Cookie": "S-COOKIE=s1; Path=/", "Location": "/as/mepWsStateUpdate"})
        if req.url.path == "/as/mepWsStateUpdate":
            return httpx.Response(200, text=states.pop(0))
        if req.url.path == "/apps/DS/DsManage":
            assert "IPCZ-X-COOKIE=sess" in req.headers.get("cookie", "") and "authorization" not in req.headers
            return httpx.Response(200, text=OWNER)
        if req.url.path == "/as/processLogout":
            return httpx.Response(302, headers={"Location": "/"})
        return httpx.Response(404)
    return h, log


def test_mobile_key_login_flow():
    h, log = fake_isds(["1", "1", "2"])
    waited = []
    sess = mobile_key.login("user", "kod", "test", poll_s=0, transport=httpx.MockTransport(h),
                            on_waiting=lambda: waited.append(1))
    assert waited == [1]
    with IsdsClient.from_session(sess) as c:
        assert c.owner_info().box_id == "abc1234"
    sess.logout()
    assert [p for _, p, _ in log].count("/as/mepWsStateUpdate") == 3
    assert log[-1][1] == "/as/processLogout"


@pytest.mark.parametrize("states,msg", [(["3"], "vypršel"), (["-1"], "nerozpoznal")])
def test_mobile_key_failures(states, msg):
    h, _ = fake_isds(states)
    with pytest.raises(IsdsAuthError, match=msg):
        mobile_key.login("user", "kod", "test", poll_s=0, transport=httpx.MockTransport(h))


def test_mobile_key_wrong_code():
    h, _ = fake_isds(["2"])
    with pytest.raises(IsdsAuthError, match="komunikační kód"):
        mobile_key.login("user", "spatne", "test", poll_s=0, transport=httpx.MockTransport(h))


def test_keychain_profiles_and_tools(tmp_path, monkeypatch):
    import importlib

    store = {"osobni:username": "user", "osobni:secret": "kod"}
    monkeypatch.delenv("ISDS_USERNAME", raising=False)
    monkeypatch.setenv("ISDS_STATE_DIR", str(tmp_path))
    (tmp_path / "profiles.json").write_text(json.dumps(
        {"default": "osobni", "profiles": {"osobni": {"method": "mobile_key", "environment": "test"}}}))
    import isds_mcp.config as cfg
    monkeypatch.setattr(cfg, "keychain_get", lambda prof, item: store.get(f"{prof}:{item}"))
    import isds_mcp.server as s
    s = importlib.reload(s)
    s._sessions.clear()

    out = s.isds_list_profiles()
    assert out["profiles"] == [{"name": "osobni", "environment": "test", "method": "mobile_key", "access": "full",
                               "access_label": "odesílání i příjem", "logged_in": False}]
    assert "user" not in json.dumps(out) and "kod" not in json.dumps(out)
    r = s.isds_list_messages()
    assert r["status"] == "error" and "isds_login" in r["message"]

    h, _ = fake_isds(["2"])
    real = mobile_key.login
    monkeypatch.setattr(s.mobile_key, "login", lambda *a, **k: real(*a, **{**k, "poll_s": 0,
                                                                           "transport": httpx.MockTransport(h)}))
    r = s.isds_login()
    assert r["status"] == "ok" and r["box"]["box_id"] == "abc1234"
    assert "kod" not in json.dumps(r)
    assert s.isds_list_profiles()["profiles"][0]["logged_in"] is True
    assert s.isds_logout()["logged_out"] is True


def test_no_tool_accepts_secrets():
    import asyncio

    import isds_mcp.server as s
    for t in asyncio.run(s.mcp.list_tools()):
        props = json.dumps(t.input_schema if hasattr(t, "input_schema") else t.inputSchema).lower()
        for bad in ("password", "heslo", "secret", "communication", "username"):
            assert bad not in props, (t.name, bad)
