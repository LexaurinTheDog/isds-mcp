"""Raw-XML SOAP client for ISDS (no WSDL, no zeep).

Derived from the author's ds-isds tooling. Endpoints and namespaces follow the
public ISDS web-service specification ("Provozní řád ISDS, příloha 2").
"""

from __future__ import annotations

import base64
import enum
import re
from xml.sax.saxutils import escape

import httpx
from defusedxml import ElementTree as ET

from .errors import IsdsAuthError, IsdsHttpError, IsdsStatusError
from .models import (
    Attachment,
    BoxInfo,
    DeliveryEvent,
    Message,
    MessageSummary,
    OutgoingMessage,
    UserInfo,
    status_text,
)


def quoteattr(v: str) -> str:
    return '"' + escape(_XML_ILLEGAL.sub("", v), {'"': "&quot;"}) + '"'


NS = "http://isds.czechpoint.cz/v20"
SOAP_NS = "http://schemas.xmlsoap.org/soap/envelope/"
BOX_ID_RE = re.compile(r"^[a-z0-9]{7}$")
DM_ID_RE = re.compile(r"^[0-9]{1,20}$")

# Per ISDS spec the total size of one message is limited; most boxes accept 20 MB,
# OVM recipients up to 50 MB (verify the current limit in the Provozní řád).
DEFAULT_MAX_MESSAGE_BYTES = 20 * 1024 * 1024
MAX_RESPONSE_BYTES = 100 * 1024 * 1024  # signed downloads base64 the message twice (~1.78× of 50 MB)
# XML 1.0 permits only tab, line feed and carriage return among the C0 controls.
_XML_ILLEGAL = re.compile("[" + "".join(chr(i) for i in range(32) if i not in (9, 10, 13)) + "]")


_PKCS7_DATA = bytes.fromhex("06092a864886f70d010701")


def _der_len(buf: bytes, i: int, end: int) -> tuple[int | None, int]:
    """Read a BER length at i; returns (length or None for indefinite, offset after it)."""
    if i >= end:
        raise ValueError("ZFO je zkrácené (chybí délka)")
    first = buf[i]
    if first < 0x80:
        return first, i + 1
    if first == 0x80:
        return None, i + 1
    n = first & 0x7F
    if n == 0x7F or n > 4 or i + 1 + n > end:
        raise ValueError("ZFO: neplatná délka ASN.1")
    return int.from_bytes(buf[i + 1:i + 1 + n], "big"), i + 1 + n


def _octets(buf: bytes, i: int, end: int, out: bytearray, limit: int, depth: int = 0) -> int:
    """Append the content of one OCTET STRING (primitive 0x04 or constructed 0x24, BER) at i; return next offset."""
    if depth > 8:
        raise ValueError("ZFO: příliš hluboké vnoření obsahu")
    if i >= end:
        raise ValueError("ZFO je zkrácené (chybí obsah)")
    tag = buf[i]
    length, i = _der_len(buf, i + 1, end)
    if tag == 0x04:
        if length is None or i + length > end:
            raise ValueError("ZFO je zkrácené nebo poškozené")
        if len(out) + length > limit:
            raise ValueError("ZFO: obsah překračuje povolenou velikost")
        out += buf[i:i + length]
        return i + length
    if tag != 0x24:
        raise ValueError("ZFO: nepodporované kódování obsahu")
    if length is not None:
        stop = i + length
        if stop > end:
            raise ValueError("ZFO je zkrácené nebo poškozené")
        while i < stop:
            i = _octets(buf, i, stop, out, limit, depth + 1)
        return stop
    while True:
        if i + 2 > end:
            raise ValueError("ZFO je zkrácené (chybí ukončení obsahu)")
        if buf[i] == 0 and buf[i + 1] == 0:
            return i + 2
        i = _octets(buf, i, end, out, limit, depth + 1)


def zfo_content(zfo: bytes, limit: int = 80 * 1024 * 1024) -> bytes:
    """Return the signed XML inside an ISDS ZFO (CMS SignedData, BER, possibly chunked OCTET STRING).

    Every read is bounds-checked; truncated or malformed input raises ValueError, never IndexError, and never
    returns partial content.
    """
    pos = zfo.find(_PKCS7_DATA)
    if pos < 0:
        raise ValueError("ZFO neobsahuje data zprávy")
    i = pos + len(_PKCS7_DATA)
    end = len(zfo)
    if i >= end or zfo[i] != 0xA0:
        raise ValueError("ZFO: chybí eContent")
    length, i = _der_len(zfo, i + 1, end)
    if length is not None:
        if i + length > end:
            raise ValueError("ZFO je zkrácené nebo poškozené")
        end = i + length
    out = bytearray()
    i = _octets(zfo, i, end, out, limit)
    if length is None and (i + 2 > len(zfo) or zfo[i:i + 2] != b"\x00\x00"):
        raise ValueError("ZFO je zkrácené (chybí ukončení eContent)")
    return bytes(out)


def _file_content(f, op: str) -> bytes:
    """dmFile carries either dmEncodedContent (base64) or dmXMLContent (inline XML); never save an empty file."""
    enc = f.find(_q("dmEncodedContent"))
    if enc is not None:
        return _b64(enc.text)
    xml = f.find(_q("dmXMLContent"))
    if xml is not None and len(xml):
        from xml.etree.ElementTree import tostring
        return b"".join(tostring(child, encoding="utf-8") for child in xml)
    raise IsdsStatusError("PARSE", f"příloha {f.get('dmFileDescr') or ''} nemá obsah", op)


def _b64(text: str | None) -> bytes:
    return base64.b64decode((text or "").replace("\n", "").replace("\r", "").replace(" ", ""), validate=True)


def _short(text: str | None, limit: int = 300) -> str:
    t = _XML_ILLEGAL.sub("", (text or "").strip())
    return t if len(t) <= limit else t[:limit] + "…"


class Environment(enum.StrEnum):
    PROD = "prod"
    TEST = "test"

    @property
    def base_url(self) -> str:
        return "https://ws1.mojedatovaschranka.cz" if self is Environment.PROD else "https://ws1.czebox.cz"


SERVICE_PATHS = {
    "operations": "/DS/dz",  # CreateMessage, MessageDownload, Signed*Download
    "info": "/DS/dx",  # GetListOf*Messages, MessageEnvelopeDownload, GetDeliveryInfo, MarkMessageAsDownloaded
    "search": "/DS/df",  # FindDataBox
    "access": "/DS/DsManage",  # GetOwnerInfoFromLogin
}


def _q(tag: str) -> str:
    return f"{{{NS}}}{tag}"


def _text(el, tag: str) -> str | None:
    if el is None:
        return None
    child = el.find(_q(tag))
    if child is not None and child.text is not None:
        return child.text.strip() or None
    attr = el.get(tag)
    return attr or None


def _int(v: str | None) -> int | None:
    try:
        return int(v) if v is not None else None
    except ValueError:
        return None


def _bool(v: str | None) -> bool | None:
    return None if v is None else v.strip().lower() in ("true", "1")


def _el(tag: str, value) -> str:
    if value is None or value == "":
        return ""
    if isinstance(value, bool):
        value = "true" if value else "false"
    return f"<v20:{tag}>{escape(_XML_ILLEGAL.sub('', str(value)))}</v20:{tag}>"


def validate_box_id(box_id: str) -> str:
    box_id = (box_id or "").strip().lower()
    if not BOX_ID_RE.match(box_id):
        raise ValueError(f"Neplatné ID datové schránky '{box_id}': očekáváno 7 znaků a-z, 0-9.")
    return box_id


def validate_dm_id(dm_id: str) -> str:
    dm_id = str(dm_id).strip()
    if not DM_ID_RE.match(dm_id):
        raise ValueError(f"Neplatné ID datové zprávy '{dm_id}': očekávána číslice.")
    return dm_id


def _version() -> str:
    try:
        from importlib.metadata import version
        return version("isds-mcp")
    except Exception:  # noqa: BLE001 - running from a source tree
        return "dev"


USER_AGENT = f"isds-mcp/{_version()} (+https://github.com/LexaurinTheDog/isds-mcp)"


class IsdsClient:
    """Synchronous ISDS client.

    * Password login: ``IsdsClient(username, password, env)`` - HTTP Basic over TLS on ws1.
    * Mobile key login: ``isds_core.mobile_key.login(...)`` returns a session; pass it as
      ``IsdsClient.from_session(session)``. Calls then go to ``/apps/DS/...`` with the cookie.
    """

    def __init__(self, username: str | None = None, password: str | None = None,
                 environment: Environment | str = Environment.TEST, timeout: float = 60.0,
                 transport: httpx.BaseTransport | None = None, *, http: httpx.Client | None = None,
                 path_prefix: str = "", owns_http: bool = True):
        self.environment = Environment(environment)
        self._prefix = path_prefix
        self._owns_http = owns_http
        self.verified_user: UserInfo | None = None  # set by callers that checked GetUserInfoFromLogin
        self.last_search_truncated = False
        if http is not None:
            self._http = http
        else:
            self._http = self.new_http(username, password, self.environment, timeout, transport)

    @staticmethod
    def new_http(username: str | None, password: str | None, environment: Environment | str,
                 timeout: float = 60.0, transport: httpx.BaseTransport | None = None) -> httpx.Client:
        """HTTP client for password login; can be shared by several IsdsClient(http=..., owns_http=False)."""
        if not (username and password):
            raise ValueError("Chybí přihlašovací jméno nebo heslo.")
        return httpx.Client(
            base_url=Environment(environment).base_url, auth=(username, password),
            timeout=httpx.Timeout(timeout, connect=10.0, pool=10.0), transport=transport,
            headers={"User-Agent": USER_AGENT}, trust_env=False, follow_redirects=False,
        )

    @classmethod
    def from_session(cls, session) -> IsdsClient:
        """Client bound to an authenticated Mobile key session (cookie). Does not close the session."""
        return cls(environment=session.environment, http=session.http, path_prefix="/apps", owns_http=False)

    def close(self) -> None:
        if self._owns_http:
            self._http.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # ------------------------------------------------------------------ transport
    def _call(self, service: str, operation: str, body_xml: str = ""):
        envelope = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            f'<soapenv:Envelope xmlns:soapenv="{SOAP_NS}" xmlns:v20="{NS}">'
            f"<soapenv:Header/><soapenv:Body><v20:{operation}>{body_xml}</v20:{operation}>"
            "</soapenv:Body></soapenv:Envelope>"
        )
        try:
            with self._http.stream("POST", self._prefix + SERVICE_PATHS[service], content=envelope.encode("utf-8"),
                                   headers={"Content-Type": "text/xml; charset=utf-8"}) as r:
                buf = bytearray()
                for chunk in r.iter_bytes():
                    buf += chunk
                    if len(buf) > MAX_RESPONSE_BYTES:
                        raise IsdsHttpError(r.status_code, f"{operation}: odpověď ISDS je příliš velká")
                content = bytes(buf)
        except httpx.HTTPError as e:
            raise IsdsHttpError(0, f"{operation}: spojení s ISDS selhalo ({e.__class__.__name__})") from e
        if r.status_code == 401 or (self._prefix and r.status_code in (301, 302, 303)):
            if self._prefix:
                raise IsdsAuthError("Relace Mobilního klíče vypršela nebo byla zrušena. Přihlaste se znovu.")
            raise IsdsAuthError("Přihlášení do ISDS selhalo (HTTP 401): zkontrolujte jméno, heslo a zda heslo nevypršelo.")
        if r.status_code != 200:
            raise IsdsHttpError(r.status_code, operation)
        try:
            root = ET.fromstring(content, forbid_dtd=True)
        except Exception as e:
            raise IsdsHttpError(r.status_code, f"{operation}: neplatná nebo nebezpečná XML odpověď") from e
        body = root.find(f"{{{SOAP_NS}}}Body")
        if body is None:
            raise IsdsHttpError(r.status_code, f"{operation}: odpověď bez SOAP Body")
        fault = body.find(f"{{{SOAP_NS}}}Fault")
        if fault is not None:
            raise IsdsStatusError("SOAP", _short(fault.findtext("faultstring")), operation)
        return body

    def _call_checked(self, service: str, operation: str, body_xml: str = "", ok_codes: tuple[str, ...] = ("0000",)):
        body = self._call(service, operation, body_xml)
        code = body.findtext(f".//{_q('dmStatusCode')}") or body.findtext(f".//{_q('dbStatusCode')}")
        if operation == "CreateMessage":
            # Only an unambiguous rejection can make it safe to retry.
            statuses = body.findall(f".//{_q('dmStatusCode')}")
            if (len(statuses) != 1 or len(statuses[0]) or body.find(f".//{_q('dbStatusCode')}") is not None
                    or not re.fullmatch(r"[0-9]{4}", code or "")
                    or (code != "0000" and body.find(f".//{_q('dmID')}") is not None)):
                raise IsdsHttpError(200, "CreateMessage: nejednoznačný výsledek, zkontrolujte odeslané zprávy")
        msg = body.findtext(f".//{_q('dmStatusMessage')}") or body.findtext(f".//{_q('dbStatusMessage')}")
        if code and code not in ok_codes:
            if code == "0001" or "authentic" in (msg or "").lower():
                raise IsdsAuthError(f"Autentizace selhala: {_short(msg)}")
            raise IsdsStatusError(code, _short(msg), operation)
        return body, code

    # ------------------------------------------------------------------ parsing
    @staticmethod
    def _summary(rec) -> MessageSummary:
        dm = rec.find(_q("dmDm"))
        src = dm if dm is not None else rec
        status = _int(_text(rec, "dmMessageStatus"))
        return MessageSummary(
            dm_id=_text(src, "dmID") or "",
            subject=_text(src, "dmAnnotation"),
            sender=_text(src, "dmSender"),
            sender_box_id=_text(src, "dbIDSender"),
            recipient=_text(src, "dmRecipient"),
            recipient_box_id=_text(src, "dbIDRecipient"),
            status=status,
            status_text=status_text(status),
            delivery_time=_text(rec, "dmDeliveryTime"),
            acceptance_time=_text(rec, "dmAcceptanceTime"),
            sender_ref=_text(src, "dmSenderRefNumber"),
            recipient_ref=_text(src, "dmRecipientRefNumber"),
            sender_file_mark=_text(src, "dmSenderIdent"),
            recipient_file_mark=_text(src, "dmRecipientIdent"),
            to_hands=_text(src, "dmToHands"),
            personal_delivery=_bool(_text(src, "dmPersonalDelivery")),
        )

    # ------------------------------------------------------------------ read API
    def owner_info(self) -> BoxInfo:
        """Info about the box the credentials belong to (GetOwnerInfoFromLogin)."""
        body, _ = self._call_checked("access", "GetOwnerInfoFromLogin", "<v20:dbDummy/>")
        info = body.find(f".//{_q('dbOwnerInfo')}")
        return self._box(info)

    def user_info(self) -> UserInfo:
        """Type and privileges of the logged-in user (GetUserInfoFromLogin).

        Per the ISDS WS documentation, access-data services such as this one do not cause delivery.
        """
        body, _ = self._call_checked("access", "GetUserInfoFromLogin", "<v20:dbDummy/>")
        users = body.findall(f".//{_q('dbUserInfo')}")
        if len(users) != 1:
            raise IsdsAuthError("ISDS nevrátil jednoznačné údaje o přihlášeném uživateli.")
        info = users[0]
        fields = info.findall(_q("userPrivils"))
        raw = _text(info, "userPrivils")
        if (len(fields) + int("userPrivils" in info.attrib) != 1 or any(len(f) for f in fields)
                or not raw or not re.fullmatch(r"[0-9]{1,10}", raw) or int(raw) > 0xFFFFFFFF):
            raise IsdsAuthError("ISDS nevrátil platná oprávnění přihlášeného uživatele.")
        return UserInfo(user_type=_text(info, "userType"), privileges=int(raw))

    def list_messages(self, direction: str = "received", from_time: str | None = None, to_time: str | None = None,
                      limit: int = 20, offset: int = 1, status_filter: int = -1) -> list[MessageSummary]:
        if direction not in ("received", "sent"):
            raise ValueError("direction musí být 'received' nebo 'sent'")
        op = "GetListOfReceivedMessages" if direction == "received" else "GetListOfSentMessages"
        xml = (
            _el("dmFromTime", _iso(from_time, start=True))
            + _el("dmToTime", _iso(to_time, start=False))
            + _el("dmStatusFilter", int(status_filter))
            + _el("dmOffset", max(1, int(offset)))
            + _el("dmLimit", max(1, min(int(limit), 1000)))
        )
        body, _ = self._call_checked("info", op, xml)
        return [self._summary(rec) for rec in body.iter(_q("dmRecord"))]

    def download_message(self, dm_id: str, sent: bool = False) -> Message:
        """MessageDownload, or for sent messages the signed ZFO (ISDS has no unsigned SentMessageDownload).

        NOTE: for received messages this may mark it as delivered.
        """
        dm_id = validate_dm_id(dm_id)
        zfo = None
        if sent:
            op = "SignedSentMessageDownload"
            zfo = self.signed_message(dm_id, sent=True)
            try:
                xml = zfo_content(zfo)
                # sent-message ZFOs wrap the v20 elements in the .../v20/SentMessage namespace
                xml = xml.replace(f"{NS}/SentMessage".encode(), NS.encode())
                body = ET.fromstring(xml, forbid_dtd=True)
            except (ValueError, ET.ParseError) as e:
                raise IsdsStatusError("PARSE", f"nelze přečíst ZFO odeslané zprávy: {e}", op) from e
        else:
            op = "MessageDownload"
            body, _ = self._call_checked("operations", op, _el("dmID", dm_id))
        returned = body if body.tag == _q("dmReturnedMessage") else body.find(f".//{_q('dmReturnedMessage')}")
        if returned is None:
            raise IsdsStatusError("PARSE", "odpověď neobsahuje dmReturnedMessage", op)
        summary = self._summary(returned)
        summary.dm_id = summary.dm_id or dm_id
        files = []
        for f in returned.iter(_q("dmFile")):
            raw = _file_content(f, op)
            files.append(Attachment(
                filename=f.get("dmFileDescr") or f"priloha_{len(files) + 1}",
                mime_type=f.get("dmMimeType"),
                meta_type=f.get("dmFileMetaType"),
                size=len(raw),
                content=raw,
            ))
        return Message(summary=summary, attachments=files, zfo=zfo)

    def message_envelope(self, dm_id: str) -> MessageSummary:
        """Envelope only (no attachments)."""
        dm_id = validate_dm_id(dm_id)
        body, _ = self._call_checked("info", "MessageEnvelopeDownload", _el("dmID", dm_id))
        returned = body.find(f".//{_q('dmReturnedMessageEnvelope')}")
        return self._summary(returned if returned is not None else body)

    def signed_message(self, dm_id: str, sent: bool = False) -> bytes:
        """Signed ZFO of the message (legally relevant archive form)."""
        dm_id = validate_dm_id(dm_id)
        op = "SignedSentMessageDownload" if sent else "SignedMessageDownload"
        body, _ = self._call_checked("operations", op, _el("dmID", dm_id))
        return _b64(body.findtext(f".//{_q('dmSignature')}"))

    def credit_info(self, box_id: str) -> int | None:
        """Current credit of the box in haléře (DataBoxCreditInfo). Needs no read rights."""
        box_id = validate_box_id(box_id)
        import datetime as _dt
        today = _dt.date.today()
        start = (today - _dt.timedelta(days=1)).isoformat()
        today = today.isoformat()
        body, _ = self._call_checked("search", "DataBoxCreditInfo", _el("dbID", box_id) + _el("ciFromDate", start)
                                     + _el("ciTodate", today))
        raw = body.findtext(f".//{_q('currentCredit')}")
        return int(raw) if raw and raw.strip().lstrip("-").isdigit() else None

    def pdz_info(self, box_id: str) -> list[dict]:
        """Ways this box may pay for commercial messages (PDZInfo). Needs no read rights."""
        box_id = validate_box_id(box_id)
        body, _ = self._call_checked("search", "PDZInfo", _el("PDZSender", box_id))
        fields = ("PDZType", "PDZRecip", "PDZPayer", "PDZExpire", "PDZCnt", "ODZIdent")
        return [{k: _text(r, k) for k in fields if _text(r, k) is not None} for r in body.iter(_q("dbPDZRecord"))]

    def password_expiry(self) -> str | None:
        """Expiry of the account password (GetPasswordInfo); None if it does not expire."""
        body, _ = self._call_checked("access", "GetPasswordInfo", "<v20:dbDummy/>")
        return body.findtext(f".//{_q('pswExpDate')}") or None

    def delivery_record(self, dm_id: str) -> tuple[str | None, list[DeliveryEvent]]:
        """GetDeliveryInfo: (sender box id, events). Does not serve documents."""
        dm_id = validate_dm_id(dm_id)
        body, _ = self._call_checked("info", "GetDeliveryInfo", _el("dmID", dm_id))
        sender = (body.findtext(f".//{_q('dbIDSender')}") or "").strip().lower() or None
        return sender, [DeliveryEvent(time=_text(ev, "dmEventTime"), description=_text(ev, "dmEventDescr"))
                        for ev in body.iter(_q("dmEvent"))]

    def delivery_info(self, dm_id: str) -> list[DeliveryEvent]:
        return self.delivery_record(dm_id)[1]

    def signed_delivery_info(self, dm_id: str) -> bytes:
        """Signed delivery receipt (doručenka) as ZFO."""
        dm_id = validate_dm_id(dm_id)
        body, _ = self._call_checked("info", "GetSignedDeliveryInfo", _el("dmID", dm_id))
        return _b64(body.findtext(f".//{_q('dmSignature')}"))

    def mark_as_downloaded(self, dm_id: str) -> None:
        dm_id = validate_dm_id(dm_id)
        self._call_checked("info", "MarkMessageAsDownloaded", _el("dmID", dm_id))

    @staticmethod
    def _box(info) -> BoxInfo:
        if info is None:
            return BoxInfo(box_id=None)
        name = _text(info, "firmName")
        last = _text(info, "pnLastName")
        if not name and last:
            name = " ".join(x for x in (_text(info, "pnFirstName"), last) if x)
        addr = ", ".join(x for x in (
            " ".join(y for y in (_text(info, "adStreet"), "/".join(
                z for z in (_text(info, "adNumberInMunicipality"), _text(info, "adNumberInStreet")) if z)) if y),
            _text(info, "adCity"), _text(info, "adZipCode")) if x) or None
        return BoxInfo(
            box_id=_text(info, "dbID"), name=name, box_type=_text(info, "dbType"), ico=_text(info, "ic"),
            address=addr, state=_text(info, "dbState"), effective_ovm=_bool(_text(info, "dbEffectiveOVM")),
            open_addressing=_bool(_text(info, "dbOpenAddressing")),
        )

    def find_databox(self, *, name: str | None = None, ico: str | None = None, box_id: str | None = None,
                     box_type: str = "OVM") -> list[BoxInfo]:
        """FindDataBox. ISDS requires dbType; name is matched against firmName."""
        box_type = (box_type or "OVM").upper()
        if box_type not in ("OVM", "PO", "PFO", "FO"):
            raise ValueError("box_type musí být OVM, PO, PFO nebo FO")
        if not (name or ico or box_id):
            raise ValueError("Zadejte alespoň name, ico nebo box_id.")
        if box_id:
            box_id = validate_box_id(box_id)
        if ico and not re.fullmatch(r"\d{8}", ico.strip()):
            raise ValueError("IČO musí mít 8 číslic.")
        xml = "<v20:dbOwnerInfo>" + _el("dbID", box_id) + _el("dbType", box_type) + _el("ic", ico and ico.strip()) \
            + _el("firmName", name) + "</v20:dbOwnerInfo>"
        # 0002 = no match, 0003 = more than 100 matches (ISDS returns the first 100)
        body, code = self._call_checked("search", "FindDataBox", xml, ok_codes=("0000", "0002", "0003"))
        self.last_search_truncated = code == "0003"
        if code == "0002":
            return []
        return [self._box(i) for i in body.iter(_q("dbOwnerInfo"))]

    def search_databoxes(self, text: str, scope: str = "ALL", page: int = 0, page_size: int = 10) -> dict:
        """ISDSSearch2: full-text search in the public list of data boxes (name, address, IČO)."""
        text = (text or "").strip()
        if not 3 <= len(text) <= 255:
            raise ValueError("Hledaný text musí mít 3 až 255 znaků.")
        scope = (scope or "ALL").upper()
        if scope not in ("ALL", "OVM", "OVM_MAIN"):
            raise ValueError("scope musí být ALL, OVM nebo OVM_MAIN")
        xml = (_el("searchText", text) + _el("searchType", "GENERAL") + _el("searchScope", scope)
               + _el("page", max(0, int(page))) + _el("pageSize", max(1, min(int(page_size), 100))))
        try:
            body, _ = self._call_checked("search", "ISDSSearch2", xml)
        except IsdsStatusError as e:
            if e.code == "0002":
                return {"total": 0, "last_page": True, "results": []}
            raise
        fields = {"dbID": "box_id", "dbType": "box_type", "dbName": "name", "dbAddress": "address", "dbICO": "ico",
                  "dbSendOptions": "send_options"}
        results = []
        for r in body.iter(_q("dbResult")):
            item = {v: _text(r, k) for k, v in fields.items() if _text(r, k) is not None}
            if _text(r, "dbEffectiveOVM") is not None:
                item["effective_ovm"] = _text(r, "dbEffectiveOVM") in ("1", "true")
            results.append(item)
        total = body.findtext(f".//{_q('totalCount')}")
        return {"total": int(total) if total and total.isdigit() else len(results),
                "last_page": (body.findtext(f".//{_q('lastPage')}") or "1") in ("1", "true"), "results": results}

    # ------------------------------------------------------------------ write API
    def build_create_message_xml(self, msg: OutgoingMessage) -> str:
        validate_box_id(msg.recipient_box_id)
        if not msg.subject or len(msg.subject) > 255:
            raise ValueError("Věc (subject) je povinná a nesmí přesáhnout 255 znaků.")
        if not msg.attachments:
            raise ValueError("Datová zpráva musí obsahovat alespoň jeden dokument.")
        # Element order follows the dmEnvelope XSD sequence.
        env = (
            _el("dbIDRecipient", msg.recipient_box_id.lower())
            + _el("dmToHands", msg.to_hands)
            + _el("dmAnnotation", msg.subject)
            + _el("dmRecipientRefNumber", msg.recipient_ref)
            + _el("dmSenderRefNumber", msg.sender_ref)
            + _el("dmRecipientIdent", msg.recipient_file_mark)
            + _el("dmSenderIdent", msg.sender_file_mark)
            + _el("dmLegalTitleLaw", msg.legal_title_law)
            + _el("dmLegalTitleYear", msg.legal_title_year)
            + _el("dmLegalTitleSect", msg.legal_title_sect)
            + _el("dmLegalTitlePar", msg.legal_title_par)
            + _el("dmLegalTitlePoint", msg.legal_title_point)
            + _el("dmPersonalDelivery", bool(msg.personal_delivery))
            + (_el("dmAllowSubstDelivery", msg.allow_subst_delivery) if msg.allow_subst_delivery is not None else "")
        )
        files = []
        for i, a in enumerate(msg.attachments):
            meta = a.meta_type or ("main" if i == 0 else "enclosure")
            content = base64.b64encode(a.content or b"").decode("ascii")
            files.append(
                f"<v20:dmFile dmMimeType={quoteattr(a.mime_type or 'application/octet-stream')} "
                f"dmFileMetaType={quoteattr(meta)} dmFileDescr={quoteattr(a.filename)}>"
                f"<v20:dmEncodedContent>{content}</v20:dmEncodedContent></v20:dmFile>"
            )
        return f"<v20:dmEnvelope>{env}</v20:dmEnvelope><v20:dmFiles>{''.join(files)}</v20:dmFiles>"

    def send_message(self, msg: OutgoingMessage) -> str:
        """CreateMessage. Returns the new dmID. This is an irreversible legal act."""
        body, code = self._call_checked("operations", "CreateMessage", self.build_create_message_xml(msg))
        ids = body.findall(f".//{_q('dmID')}")
        dm_id = (ids[0].text or "").strip() if len(ids) == 1 and not len(ids[0]) else ""
        if code != "0000" or not DM_ID_RE.fullmatch(dm_id):
            raise IsdsHttpError(200, "CreateMessage: neúplné potvrzení odeslání, zkontrolujte odeslané zprávy")
        return dm_id


def _iso(value: str | None, start: bool) -> str | None:
    if not value:
        return None
    v = value.strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", v):
        return v + ("T00:00:00.000" if start else "T23:59:59.999")
    return v
