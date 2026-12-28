"""isds-mcp: local (stdio) MCP server for Czech data boxes (ISDS).

Safety model
------------
* Read-only by default. Sending requires ISDS_ALLOW_SEND=true.
* Sending is two-step: isds_prepare_message stores a draft and returns a draft_id and a
  confirmation_code; isds_send_message / isds_send_batch need both. Clients that ask the
  human before running destructive tools show the exact draft before anything is sent.
* Every send is written to an append-only journal; an identical draft is never sent twice.
* Files are read and written only inside ISDS_FILE_ROOTS / ISDS_DOWNLOAD_DIR.
* Credentials are read from env or the OS keychain and are never returned to the model.
"""

from __future__ import annotations

import hashlib
import json
import mimetypes
import sys
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations
from pydantic import Field

from isds_core import Attachment, IsdsAuthError, IsdsClient, IsdsError, OutgoingMessage, mobile_key
from isds_core.client import DEFAULT_MAX_MESSAGE_BYTES, validate_box_id, validate_dm_id

from .config import Settings

INSTRUCTIONS = """Nástroje pro práci s českou datovou schránkou (ISDS) uživatele.
Právní účinky: odeslání datové zprávy je nevratný právní úkon. Každé volání nástroje se přihlašuje do schránky;
přihlášení doručuje dodané dokumenty orgánů veřejné moci (zák. č. 300/2008 Sb., § 17 odst. 3) a může spustit lhůty. Pro odeslání nejprve připravte koncept (isds_prepare_message), ukažte ho uživateli a odešlete až po
jeho výslovném souhlasu."""

mcp = MCPServer(name="isds-mcp", title="Datové schránky (ISDS)", instructions=INSTRUCTIONS, version="0.2.0")
_settings: Settings | None = None


def settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = Settings.from_env()
    return _settings


_sessions: dict[str, mobile_key.MobileKeySession] = {}


class _SessionClient:
    """Context manager that reuses a Mobilní klíč session and refreshes its idle timer."""

    def __init__(self, name: str, session: mobile_key.MobileKeySession):
        self.name, self.session = name, session
        self.client = IsdsClient.from_session(session)

    def __enter__(self) -> IsdsClient:
        return self.client

    def __exit__(self, exc_type, exc, tb):
        if isinstance(exc, IsdsAuthError):
            _sessions.pop(self.name, None)
        else:
            self.session.touch()


def _client(profile: str | None):
    p = settings().profile(profile)
    if p.method == "mobile_key":
        sess = _sessions.get(p.name)
        if sess is None or sess.expired():
            _sessions.pop(p.name, None)
            raise RuntimeError(
                f"Profil '{p.name}' se přihlašuje Mobilním klíčem a není přihlášen. Zavolejte isds_login "
                "a požádejte uživatele, aby přihlášení potvrdil v aplikaci Mobilní klíč eGovernmentu."
            )
        return _SessionClient(p.name, sess)
    return IsdsClient(p.username(), p.secret(), p.environment)


def _ok(**data) -> dict:
    return {"status": "ok", **data}


def _err(e: Exception) -> dict:
    kind = e.__class__.__name__
    return {"status": "error", "error_type": kind, "message": str(e)}


def _guard(fn):
    """Convert exceptions into specific, human-readable errors (policy: no generic errors)."""
    import functools

    @functools.wraps(fn)
    def wrapper(*a, **kw):
        try:
            return fn(*a, **kw)
        except (IsdsError, ValueError, RuntimeError, PermissionError, FileNotFoundError) as e:
            return _err(e)

    return wrapper


Profile = Annotated[str | None, Field(description="Název profilu schránky z konfigurace; prázdné = výchozí.")]
DmId = Annotated[str, Field(description="ID datové zprávy (dmID), číslo.")]


def _ro(title: str, open_world: bool = True) -> ToolAnnotations:
    return ToolAnnotations(title=title, read_only_hint=True, destructive_hint=False, idempotent_hint=True,
                           open_world_hint=open_world)


# ============================================================== read tools
@mcp.tool(name="isds_list_profiles", title="Seznam profilů schránek", annotations=_ro("Seznam profilů schránek", False))
@_guard
def isds_list_profiles() -> dict:
    """Vypíše nakonfigurované profily datových schránek (bez hesel) a zda je povoleno odesílání."""
    s = settings()
    return _ok(default=s.default_profile, allow_send=s.allow_send,
               profiles=[{**p.public(), "logged_in": p.method == "password" or (
                   p.name in _sessions and not _sessions[p.name].expired())} for p in s.profiles.values()])


@mcp.tool(
    name="isds_login",
    title="Přihlásit Mobilním klíčem",
    annotations=ToolAnnotations(title="Přihlásit Mobilním klíčem", read_only_hint=False, destructive_hint=False,
                                idempotent_hint=True, open_world_hint=True),
)
@_guard
def isds_login(profile: Profile = None) -> dict:
    """Přihlásí profil Mobilním klíčem eGovernmentu. Uživatel dostane notifikaci do telefonu a musí přihlášení
    potvrdit (výchozí limit 2 minuty). Přihlášení do schránky může doručit dodané dokumenty."""
    s = settings()
    p = s.profile(profile)
    if p.method != "mobile_key":
        return _ok(profile=p.name, method=p.method, message="Profil používá jméno a heslo, přihlášení není potřeba.")
    old = _sessions.pop(p.name, None)
    if old:
        old.logout()
    sess = mobile_key.login(p.username(), p.secret(), p.environment, timeout_s=s.mobile_key_timeout_s)
    _sessions[p.name] = sess
    with IsdsClient.from_session(sess) as c:
        box = c.owner_info()
    return _ok(profile=p.name, method=p.method, box=box.to_dict(),
               message="Přihlášeno. Relace vyprší po 30 minutách nečinnosti.")


@mcp.tool(
    name="isds_logout",
    title="Odhlásit ze schránky",
    annotations=ToolAnnotations(title="Odhlásit ze schránky", read_only_hint=False, destructive_hint=False,
                                idempotent_hint=True, open_world_hint=True),
)
@_guard
def isds_logout(profile: Profile = None) -> dict:
    """Ukončí relaci Mobilního klíče a zneplatní přihlašovací cookie v ISDS."""
    p = settings().profile(profile)
    sess = _sessions.pop(p.name, None)
    if sess:
        sess.logout()
    return _ok(profile=p.name, logged_out=bool(sess))


@mcp.tool(name="isds_get_box_info", title="Údaje o vlastní schránce", annotations=_ro("Údaje o vlastní schránce"))
@_guard
def isds_get_box_info(profile: Profile = None) -> dict:
    """Vrátí ID, typ a vlastníka schránky, ke které patří přihlašovací údaje profilu."""
    with _client(profile) as c:
        return _ok(box=c.owner_info().to_dict())


@mcp.tool(name="isds_list_messages", title="Seznam datových zpráv", annotations=_ro("Seznam datových zpráv"))
@_guard
def isds_list_messages(
    direction: Annotated[str, Field(description="'received' (přijaté) nebo 'sent' (odeslané).")] = "received",
    from_date: Annotated[str | None, Field(description="Od data, YYYY-MM-DD. Bez data ISDS vrací ~90 dní.")] = None,
    to_date: Annotated[str | None, Field(description="Do data, YYYY-MM-DD.")] = None,
    limit: Annotated[int, Field(ge=1, le=200, description="Počet zpráv (max 200).")] = 20,
    offset: Annotated[int, Field(ge=1, description="Pořadí první zprávy, od 1 (stránkování).")] = 1,
    profile: Profile = None,
) -> dict:
    """Vypíše obálky přijatých nebo odeslaných zpráv (bez příloh). Přihlášení do schránky může doručit dodané dokumenty."""
    with _client(profile) as c:
        msgs = c.list_messages(direction, from_date, to_date, limit, offset)
    return _ok(count=len(msgs), next_offset=offset + len(msgs) if len(msgs) == limit else None,
               messages=[m.to_dict() for m in msgs])


@mcp.tool(name="isds_get_delivery_info", title="Doručenka zprávy", annotations=_ro("Doručenka zprávy"))
@_guard
def isds_get_delivery_info(dm_id: DmId, save_zfo: bool = False, profile: Profile = None) -> dict:
    """Vrátí události doručení zprávy (dodání, doručení, fikce). Volitelně uloží podepsanou doručenku (ZFO)."""
    with _client(profile) as c:
        events = c.delivery_info(dm_id)
        path = None
        if save_zfo:
            path = _save(f"{validate_dm_id(dm_id)}_dorucenka.zfo", c.signed_delivery_info(dm_id), dm_id)
    return _ok(dm_id=dm_id, events=[e.to_dict() for e in events], zfo_path=path)


@mcp.tool(name="isds_find_databox", title="Vyhledat datovou schránku", annotations=_ro("Vyhledat datovou schránku"))
@_guard
def isds_find_databox(
    name: Annotated[str | None, Field(description="Název subjektu (firmName).")] = None,
    ico: Annotated[str | None, Field(description="IČO, 8 číslic.")] = None,
    box_id: Annotated[str | None, Field(description="ID schránky, 7 znaků.")] = None,
    box_type: Annotated[str, Field(description="OVM, PO, PFO nebo FO.")] = "OVM",
    limit: Annotated[int, Field(ge=1, le=50)] = 10,
    profile: Profile = None,
) -> dict:
    """Vyhledá datovou schránku adresáta podle názvu, IČO nebo ID ve veřejném seznamu ISDS."""
    with _client(profile) as c:
        boxes = c.find_databox(name=name, ico=ico, box_id=box_id, box_type=box_type)
    return _ok(count=len(boxes), truncated=len(boxes) > limit, boxes=[b.to_dict() for b in boxes[:limit]])


# ============================================================== state-changing (non-destructive)
def _save(filename: str, data: bytes, dm_id: str) -> str:
    safe = "".join(ch if ch.isalnum() or ch in "._- " else "_" for ch in Path(filename).name)[:150] or "soubor"
    folder = settings().download_dir / validate_dm_id(dm_id)
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / safe
    i = 1
    while target.exists():
        target = folder / f"{target.stem}_{i}{target.suffix}"
        i += 1
    target.write_bytes(data)
    return str(target)


@mcp.tool(
    name="isds_download_message",
    title="Stáhnout datovou zprávu",
    annotations=ToolAnnotations(title="Stáhnout datovou zprávu", read_only_hint=False, destructive_hint=False,
                                idempotent_hint=True, open_world_hint=True),
)
@_guard
def isds_download_message(
    dm_id: DmId,
    sent: Annotated[bool, Field(description="True pro odeslanou zprávu.")] = False,
    save_zfo: Annotated[bool, Field(description="Uložit i podepsanou zprávu ZFO (archivní forma).")] = True,
    profile: Profile = None,
) -> dict:
    """Stáhne zprávu a přílohy do ISDS_DOWNLOAD_DIR a vrátí cesty k souborům (obsah nevrací)."""
    with _client(profile) as c:
        m = c.download_message(dm_id, sent=sent)
        files = [{**a.to_dict(), "path": _save(a.filename, a.content or b"", dm_id)} for a in m.attachments]
        zfo = _save(f"{dm_id}.zfo", c.signed_message(dm_id, sent=sent), dm_id) if save_zfo else None
    return _ok(message={**m.summary.to_dict(), "attachments": files}, zfo_path=zfo)


@mcp.tool(
    name="isds_mark_as_read",
    title="Označit zprávu jako přečtenou",
    annotations=ToolAnnotations(title="Označit zprávu jako přečtenou", read_only_hint=False, destructive_hint=False,
                                idempotent_hint=True, open_world_hint=True),
)
@_guard
def isds_mark_as_read(dm_id: DmId, profile: Profile = None) -> dict:
    """Označí přijatou zprávu v ISDS jako stáhnutou/přečtenou."""
    with _client(profile) as c:
        c.mark_as_downloaded(dm_id)
    return _ok(dm_id=dm_id)


# ============================================================== drafts and sending
def _drafts_dir() -> Path:
    d = settings().state_dir / "drafts"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _journal() -> Path:
    settings().state_dir.mkdir(parents=True, exist_ok=True)
    return settings().state_dir / "journal.jsonl"


def _sent_index() -> dict[str, dict]:
    j = _journal()
    if not j.exists():
        return {}
    out = {}
    for line in j.read_text(encoding="utf-8").splitlines():
        try:
            rec = json.loads(line)
            if rec.get("result") == "sent":
                out[rec["fingerprint"]] = rec
        except (json.JSONDecodeError, KeyError):
            continue
    return out


def _file_entry(path: str) -> dict:
    p = settings().check_path(path)
    data = p.read_bytes()
    mime = mimetypes.guess_type(p.name)[0] or "application/octet-stream"
    return {"path": str(p), "filename": p.name, "mime_type": mime, "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest()}


@mcp.tool(
    name="isds_prepare_message",
    title="Připravit koncept datové zprávy",
    annotations=ToolAnnotations(title="Připravit koncept datové zprávy", read_only_hint=False, destructive_hint=False,
                                idempotent_hint=True, open_world_hint=False),
)
@_guard
def isds_prepare_message(
    recipient_box_id: Annotated[str, Field(description="ID schránky adresáta (7 znaků).")],
    subject: Annotated[str, Field(description="Věc zprávy, max 255 znaků.")],
    files: Annotated[list[str], Field(description="Cesty k souborům; první je hlavní dokument.")],
    sender_ref: Annotated[str | None, Field(description="Naše číslo jednací.")] = None,
    sender_file_mark: Annotated[str | None, Field(description="Naše spisová značka.")] = None,
    recipient_ref: Annotated[str | None, Field(description="Číslo jednací adresáta.")] = None,
    recipient_file_mark: Annotated[str | None, Field(description="Spisová značka adresáta.")] = None,
    to_hands: Annotated[str | None, Field(description="K rukám.")] = None,
    personal_delivery: Annotated[bool, Field(description="Do vlastních rukou.")] = False,
    profile: Profile = None,
) -> dict:
    """Ověří adresáta a přílohy a uloží koncept. Nic neodesílá. Vrací draft_id a confirmation_code pro odeslání."""
    s = settings()
    prof = s.profile(profile)
    recipient_box_id = validate_box_id(recipient_box_id)
    if not files:
        raise ValueError("Připojte alespoň jeden soubor (hlavní dokument).")
    entries = [_file_entry(f) for f in files]
    total = sum(e["size"] for e in entries)
    if total > DEFAULT_MAX_MESSAGE_BYTES:
        raise ValueError(f"Přílohy mají {total / 1048576:.1f} MB, limit je {DEFAULT_MAX_MESSAGE_BYTES / 1048576:.0f} MB.")
    draft = {
        "profile": prof.name, "environment": prof.environment.value, "recipient_box_id": recipient_box_id,
        "subject": subject, "files": entries, "sender_ref": sender_ref, "sender_file_mark": sender_file_mark,
        "recipient_ref": recipient_ref, "recipient_file_mark": recipient_file_mark, "to_hands": to_hands,
        "personal_delivery": personal_delivery,
    }
    fp = hashlib.sha256(json.dumps(draft, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
    draft_id = fp[:16]
    draft["fingerprint"] = fp
    draft["created"] = datetime.now(UTC).isoformat()
    (_drafts_dir() / f"{draft_id}.json").write_text(json.dumps(draft, ensure_ascii=False, indent=1), encoding="utf-8")
    recipient = None
    try:
        with _client(profile) as c:
            found = c.find_databox(box_id=recipient_box_id, box_type="OVM") or \
                c.find_databox(box_id=recipient_box_id, box_type="PO")
            recipient = found[0].to_dict() if found else None
    except IsdsError:
        recipient = None
    already = _sent_index().get(fp)
    return _ok(draft_id=draft_id, confirmation_code=fp[16:22], recipient=recipient,
               summary={k: draft[k] for k in ("profile", "environment", "recipient_box_id", "subject", "to_hands",
                                              "personal_delivery", "sender_ref", "sender_file_mark")},
               files=[{k: e[k] for k in ("filename", "size")} for e in entries], total_bytes=total,
               already_sent_dm_id=already and already.get("dm_id"),
               send_enabled=s.allow_send)


def _load_draft(draft_id: str, code: str) -> dict:
    if not draft_id.isalnum():
        raise ValueError("Neplatné draft_id.")
    p = _drafts_dir() / f"{draft_id}.json"
    if not p.exists():
        raise FileNotFoundError(f"Koncept {draft_id} neexistuje. Připravte ho nástrojem isds_prepare_message.")
    d = json.loads(p.read_text(encoding="utf-8"))
    if d["fingerprint"][16:22] != (code or "").strip():
        raise PermissionError("Potvrzovací kód nesouhlasí s konceptem.")
    return d


def _send_draft(d: dict) -> dict:
    s = settings()
    if not s.allow_send:
        raise PermissionError("Odesílání je vypnuté. Uživatel ho musí povolit proměnnou ISDS_ALLOW_SEND=true.")
    prev = _sent_index().get(d["fingerprint"])
    if prev:
        return {"result": "duplicate", "dm_id": prev.get("dm_id"), "message": "Shodný koncept už byl odeslán."}
    atts = []
    for e in d["files"]:
        p = s.check_path(e["path"])
        data = p.read_bytes()
        if hashlib.sha256(data).hexdigest() != e["sha256"]:
            raise PermissionError(f"Soubor {p.name} se od přípravy konceptu změnil. Připravte koncept znovu.")
        atts.append(Attachment(filename=e["filename"], mime_type=e["mime_type"], content=data))
    msg = OutgoingMessage(
        recipient_box_id=d["recipient_box_id"], subject=d["subject"], attachments=atts,
        sender_ref=d.get("sender_ref"), sender_file_mark=d.get("sender_file_mark"),
        recipient_ref=d.get("recipient_ref"), recipient_file_mark=d.get("recipient_file_mark"),
        to_hands=d.get("to_hands"), personal_delivery=bool(d.get("personal_delivery")),
    )
    rec = {"time": datetime.now(UTC).isoformat(), "fingerprint": d["fingerprint"],
           "profile": d["profile"], "recipient_box_id": d["recipient_box_id"], "subject": d["subject"]}
    try:
        with _client(d["profile"]) as c:
            dm_id = c.send_message(msg)
        rec.update(result="sent", dm_id=dm_id)
    except Exception as e:
        rec.update(result="failed", error=str(e))
        raise
    finally:
        with _journal().open("a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return {"result": "sent", "dm_id": dm_id}


_DESTRUCTIVE = {"read_only_hint": False, "destructive_hint": True, "idempotent_hint": False, "open_world_hint": True}


@mcp.tool(name="isds_send_message", title="Odeslat datovou zprávu",
          annotations=ToolAnnotations(title="Odeslat datovou zprávu", **_DESTRUCTIVE))
@_guard
def isds_send_message(
    draft_id: Annotated[str, Field(description="draft_id z isds_prepare_message.")],
    confirmation_code: Annotated[str, Field(description="confirmation_code z isds_prepare_message.")],
) -> dict:
    """Odešle připravený koncept do ISDS. Nevratný právní úkon; použijte až po souhlasu uživatele s konceptem."""
    return _ok(draft_id=draft_id, **_send_draft(_load_draft(draft_id, confirmation_code)))


@mcp.tool(name="isds_send_batch", title="Hromadně odeslat koncepty",
          annotations=ToolAnnotations(title="Hromadně odeslat koncepty", **_DESTRUCTIVE))
@_guard
def isds_send_batch(
    drafts: Annotated[list[dict], Field(description="Seznam {draft_id, confirmation_code}. Max ISDS_MAX_BATCH.")],
    stop_on_error: bool = True,
) -> dict:
    """Odešle více připravených konceptů postupně s prodlevou. Již odeslané koncepty přeskočí. Nevratné."""
    s = settings()
    if len(drafts) > s.max_batch:
        raise ValueError(f"Dávka má {len(drafts)} zpráv, limit je {s.max_batch} (ISDS_MAX_BATCH).")
    loaded = [_load_draft(str(x.get("draft_id", "")), str(x.get("confirmation_code", ""))) for x in drafts]
    results = []
    for i, d in enumerate(loaded):
        try:
            results.append({"draft_id": d["fingerprint"][:16], **_send_draft(d)})
        except Exception as e:  # noqa: BLE001 - reported per item
            results.append({"draft_id": d["fingerprint"][:16], "result": "failed", "error": str(e)})
            if stop_on_error:
                break
        if i < len(loaded) - 1:
            time.sleep(s.batch_delay_s)
    return _ok(sent=sum(r["result"] == "sent" for r in results), total=len(loaded), results=results)


# ============================================================== CLI
def main(argv: list[str] | None = None) -> None:
    import logging

    logging.getLogger("httpx").setLevel(logging.WARNING)
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] in ("setup", "profiles", "remove", "login", "set-password", "doctor"):
        from . import cli

        raise SystemExit(cli.run(argv))
    if argv and argv[0] in ("-h", "--help"):
        print("Použití:\n"
              "  isds-mcp                    spustí MCP server (stdio)\n"
              "  isds-mcp setup              založí nebo upraví profil schránky (údaje do klíčenky)\n"
              "  isds-mcp profiles           vypíše profily (bez tajných údajů)\n"
              "  isds-mcp doctor             ukáže, kam se ukládají tajné údaje\n"
              "  isds-mcp login <profil>     vyzkouší přihlášení\n"
              "  isds-mcp remove <profil>    smaže profil i údaje z klíčenky")
        return
    mcp.run("stdio")


if __name__ == "__main__":
    main()
