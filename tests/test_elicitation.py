import asyncio
import importlib
import json

import pytest
from mcp import types
from mcp.client import Client

from isds_core import BoxInfo


@pytest.mark.parametrize("mode", ["legacy", "auto"])
@pytest.mark.parametrize("answer,expect", [({"odeslat": True}, "sent"), ({"odeslat": False}, "neschválil"),
                                           (None, "decline")])
def test_send_asks_human_via_elicitation(tmp_path, monkeypatch, answer, expect, mode):
    (tmp_path / "f").mkdir(); (tmp_path / "f" / "a.pdf").write_bytes(b"%PDF x")
    for k, v in dict(ISDS_STATE_DIR=str(tmp_path / "s"), ISDS_FILE_ROOTS=str(tmp_path / "f"), ISDS_ALLOW_SEND="true",
                     ISDS_ALLOW_ENV_SECRETS="true", ISDS_USERNAME="u", ISDS_PASSWORD="p").items():
        monkeypatch.setenv(k, v)
    import isds_mcp.server as s
    s = importlib.reload(s)
    monkeypatch.setattr(s.IsdsClient, "owner_info", lambda self: BoxInfo(box_id="abc1234"))
    monkeypatch.setattr(s.IsdsClient, "find_databox", lambda self, **k: [])
    monkeypatch.setattr(s.IsdsClient, "send_message", lambda self, m: "999")
    seen = []

    async def cb(ctx, params):
        seen.append(params.message)
        if answer is None:
            return types.ElicitResult(action="decline")
        return types.ElicitResult(action="accept", content=answer)

    async def run():
        async with Client(s.mcp, mode=mode, elicitation_callback=cb) as c:
            d = await c.call_tool("isds_prepare_message", {"recipient_box_id": "abc1234", "subject": "Věc",
                                                           "files": [str(tmp_path / "f" / "a.pdf")]})
            did = json.loads(d.content[0].text)["draft_id"]
            r = await c.call_tool("isds_send_message", {"draft_id": did})
            return r.content[0].text

    out = asyncio.run(run())
    assert expect in out
    assert "abc1234" in seen[0] and "a.pdf" in seen[0]
