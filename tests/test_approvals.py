import asyncio
import importlib
from types import SimpleNamespace

import pytest
from mcp import types
from mcp.client import Client

from isds_core import BoxInfo


@pytest.fixture
def batch(tmp_path, monkeypatch):
    files = tmp_path / "files"
    files.mkdir()
    pdf = files / "a.pdf"
    pdf.write_bytes(b"%PDF-1.7 test")
    for k, v in dict(ISDS_STATE_DIR=str(tmp_path / "state"), ISDS_FILE_ROOTS=str(files), ISDS_ALLOW_SEND="true",
                     ISDS_ALLOW_ENV_SECRETS="true", ISDS_USERNAME="u", ISDS_PASSWORD="p", ISDS_BATCH_DELAY="0",
                     ISDS_REQUIRE_TERMINAL_APPROVAL="false").items():
        monkeypatch.setenv(k, v)
    import isds_mcp.server as s
    s = importlib.reload(s)
    sent = []

    def send(self, msg):
        sent.append(msg.subject)
        return str(len(sent))

    monkeypatch.setattr(s.IsdsClient, "owner_info", lambda self: BoxInfo(box_id="abc1234"))
    monkeypatch.setattr(s.IsdsClient, "find_databox", lambda self, **k: [])
    monkeypatch.setattr(s.IsdsClient, "send_message", send)
    drafts = [s.isds_prepare_message("def1234", subject, [str(pdf)]) for subject in ("První", "Druhý")]
    return s, [s._load_draft(d["draft_id"]) for d in drafts], sent


def approve(s, draft):
    s.approve_draft(draft["draft_id"], draft["fingerprint"])


def advance(s, monkeypatch, seconds):
    # Keep the MCP SDK's separate request-state expiry clock untouched.
    later = s.time.time() + seconds
    monkeypatch.setattr(s, "time", SimpleNamespace(time=lambda: later, monotonic=s.time.monotonic, sleep=s.time.sleep))


@pytest.mark.parametrize("mode", ["legacy", "auto"])
@pytest.mark.parametrize("action", ["expire", "decline", "terminal"])
def test_batch_dialog_covers_every_draft(batch, monkeypatch, mode, action):
    s, drafts, sent = batch
    approve(s, drafts[0])
    if action == "terminal":
        approve(s, drafts[1])
    seen = []

    async def cb(ctx, params):
        seen.append(params.message)
        if action == "decline":
            approve(s, drafts[1])  # a late terminal grant must not override a refusal
            return types.ElicitResult(action="decline")
        advance(s, monkeypatch, s.APPROVAL_TTL_S + 1)
        return types.ElicitResult(action="accept", content={"odeslat": True})

    async def run():
        async with Client(s.mcp, mode=mode, elicitation_callback=cb) as client:
            refs = [{"draft_id": d["draft_id"]} for d in drafts]
            return await client.call_tool("isds_send_batch", {"drafts": refs})

    asyncio.run(run())
    if action == "terminal":
        assert not seen
    else:
        assert len(seen) == 1
        for d in drafts:
            assert d["draft_id"] in seen[0] and d["fingerprint"] in seen[0] and d["subject"] in seen[0]
    assert sent == ([] if action == "decline" else ["První", "Druhý"])


@pytest.mark.parametrize("change", ["expired", "consumed", "draft_expired"])
def test_queued_send_rechecks_grant(batch, monkeypatch, change):
    s, drafts, sent = batch
    refs = [s.DraftRef(draft_id=d["draft_id"]) for d in drafts]
    answer = None
    if change == "draft_expired":
        ctx = SimpleNamespace(client_capabilities=SimpleNamespace(elicitation=SimpleNamespace(form={})))
        answer = s._ask_batch(ctx, refs).schema(odeslat=True)
    else:
        monkeypatch.setenv("ISDS_REQUIRE_TERMINAL_APPROVAL", "true")
        s._settings = None
        for d in drafts:
            approve(s, d)

    async def between_items(delay):
        if change == "consumed":
            s._approval_path(drafts[1]["draft_id"]).unlink()
        else:
            ttl = s.DRAFT_TTL_S if change == "draft_expired" else s.APPROVAL_TTL_S
            advance(s, monkeypatch, ttl + 1)

    monkeypatch.setattr(s.anyio, "sleep", between_items)
    result = asyncio.run(s.isds_send_batch(refs, approval=answer))
    assert sent == ["První"]
    assert result["results"][1]["result"] == "failed"


def test_dialog_cannot_authorize_another_draft_or_exceed_the_limit(batch, monkeypatch):
    s, drafts, sent = batch
    ctx = SimpleNamespace(client_capabilities=SimpleNamespace(elicitation=SimpleNamespace(form={})))
    first, second = [d["draft_id"] for d in drafts]
    answer = s._ask_one(ctx, first).schema(odeslat=True)
    assert asyncio.run(s.isds_send_message(second, answer))["error_type"] == "PermissionError"
    approve(s, drafts[0])
    refs = [s.DraftRef(draft_id=i) for i in [first, second]]
    batch_answer = s._ask_batch(ctx, refs).schema(odeslat=True)
    monkeypatch.setattr(s, "MAX_APPROVAL_BATCH", 1)
    assert s._ask_batch(ctx, refs) is None
    assert asyncio.run(s.isds_send_batch(refs, approval=batch_answer))["error_type"] == "PermissionError"
    assert not sent


def test_one_terminal_grant_cannot_be_consumed_by_two_waiters(batch):
    s, drafts, _ = batch
    draft = drafts[0]
    approve(s, draft)
    first = s._require_approval(None, [draft])
    second = s._require_approval(None, [draft])
    with s._locked():
        s._consume_approval(draft, first)
    with s._locked(), pytest.raises(PermissionError):
        s._consume_approval(draft, second)


def test_terminal_only_mode_refuses_dialog_consent(batch, monkeypatch):
    s, drafts, sent = batch
    ctx = SimpleNamespace(client_capabilities=SimpleNamespace(elicitation=SimpleNamespace(form={})))
    draft_id = drafts[0]["draft_id"]
    answer = s._ask_one(ctx, draft_id).schema(odeslat=True)
    monkeypatch.setenv("ISDS_REQUIRE_TERMINAL_APPROVAL", "true")
    s._settings = None
    assert s._ask_one(ctx, draft_id) is None
    assert asyncio.run(s.isds_send_message(draft_id, answer))["error_type"] == "PermissionError"
    assert not sent
