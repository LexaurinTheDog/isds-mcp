import base64

import httpx
import pytest

from isds_core import Attachment, IsdsAuthError, IsdsClient, IsdsHttpError, IsdsStatusError, OutgoingMessage
from isds_core.client import NS, quoteattr


def soap(inner):
    return f'<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" xmlns:p="{NS}"><s:Body>{inner}</s:Body></s:Envelope>'

OK = "<p:dmStatus><p:dmStatusCode>0000</p:dmStatusCode><p:dmStatusMessage>OK</p:dmStatusMessage></p:dmStatus>"

def client(handler):
    return IsdsClient("u", "p", "test", transport=httpx.MockTransport(handler))

def test_list_received():
    seen = {}
    def h(req):
        seen["path"] = req.url.path; seen["body"] = req.content.decode()
        return httpx.Response(200, text=soap(f"<p:GetListOfReceivedMessagesResponse><p:dmRecords><p:dmRecord>"
            "<p:dmID>123</p:dmID><p:dbIDSender>abc1234</p:dbIDSender><p:dmSender>Soud &amp; spol</p:dmSender>"
            "<p:dmAnnotation>Usnesení</p:dmAnnotation><p:dmMessageStatus>5</p:dmMessageStatus>"
            f"</p:dmRecord></p:dmRecords>{OK}</p:GetListOfReceivedMessagesResponse>"))
    msgs = client(h).list_messages("received", from_time="2026-01-01", limit=5)
    assert seen["path"] == "/DS/dx" and "2026-01-01T00:00:00" in seen["body"]
    assert msgs[0].dm_id == "123" and msgs[0].sender == "Soud & spol" and msgs[0].status_text == "Doručena fikcí"

def test_download_attachments():
    data = base64.b64encode(b"%PDF-1").decode()
    def h(req):
        return httpx.Response(200, text=soap("<p:MessageDownloadResponse><p:dmReturnedMessage><p:dmDm><p:dmID>9</p:dmID>"
            f'<p:dmFiles><p:dmFile dmMimeType="application/pdf" dmFileMetaType="main" dmFileDescr="a.pdf">'
            f"<p:dmEncodedContent>{data}</p:dmEncodedContent></p:dmFile></p:dmFiles></p:dmDm></p:dmReturnedMessage>{OK}"
            "</p:MessageDownloadResponse>"))
    m = client(h).download_message("9")
    assert m.attachments[0].content == b"%PDF-1" and m.attachments[0].filename == "a.pdf"

def test_status_error_and_auth():
    bad = "<p:dmStatus><p:dmStatusCode>1219</p:dmStatusCode><p:dmStatusMessage>Zpráva neexistuje</p:dmStatusMessage></p:dmStatus>"
    with pytest.raises(IsdsStatusError) as e:
        client(lambda r: httpx.Response(200, text=soap(f"<p:X>{bad}</p:X>"))).delivery_info("1")
    assert e.value.code == "1219"
    with pytest.raises(IsdsAuthError):
        client(lambda r: httpx.Response(401)).delivery_info("1")

def test_create_message_xml_escapes_and_orders():
    c = client(lambda r: httpx.Response(500))
    xml = c.build_create_message_xml(OutgoingMessage(recipient_box_id="ABC1234", subject="A & <B>", to_hands="X",
        attachments=[Attachment(filename='n"a.pdf', mime_type="application/pdf", content=b"x")]))
    assert "A &amp; &lt;B&gt;" in xml and 'dmFileDescr="n&quot;a.pdf"' in xml
    assert xml.index("dbIDRecipient") < xml.index("dmToHands") < xml.index("dmAnnotation")

def test_xml_control_characters():
    assert quoteattr("".join(map(chr, range(32))) + " Ž") == '"\t\n\r Ž"'


def test_find_escapes_input_and_validates():
    body = {}
    def h(req):
        body["x"] = req.content.decode()
        return httpx.Response(200, text=soap("<p:FindDataBoxResponse><p:dbResults/><p:dbStatus><p:dbStatusCode>0002</p:dbStatusCode></p:dbStatus></p:FindDataBoxResponse>"))
    assert client(h).find_databox(name="A</v20:firmName><x>") == []
    assert "&lt;/v20:firmName&gt;" in body["x"]
    with pytest.raises(ValueError):
        client(h).find_databox(box_id="bad")

def test_rejects_xxe():
    evil = '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]><x>&e;</x>'
    with pytest.raises(IsdsHttpError):
        client(lambda r: httpx.Response(200, text=evil)).delivery_info("1")


@pytest.mark.parametrize("confirmation", [
    OK, OK + "<p:dmID>invalid</p:dmID>", "<p:dmID>42</p:dmID>", OK + "<p:dmID>42</p:dmID>" * 2,
    OK.replace("0000", "0"), OK.replace("0000", "1219") + "<p:dmID>42</p:dmID>",
    OK + OK.replace("0000", "1219") + "<p:dmID>42</p:dmID>",
])
def test_incomplete_send_confirmation_is_uncertain(confirmation):
    msg = OutgoingMessage(recipient_box_id="abc1234", subject="A", attachments=[Attachment(filename="a")])
    with pytest.raises(IsdsHttpError):
        client(lambda r: httpx.Response(200, text=soap(confirmation))).send_message(msg)
    good = soap(OK + "<p:dmID>42</p:dmID>")
    assert client(lambda r: httpx.Response(200, text=good)).send_message(msg) == "42"


def test_zfo_content_chunked_and_definite():
    from isds_core.client import _PKCS7_DATA, zfo_content
    payload = b"<a>" + b"x" * 2500 + b"</a>"
    chunks = b"".join(b"\x04\x82" + len(payload[i:i + 1000]).to_bytes(2, "big") + payload[i:i + 1000]
                      for i in range(0, len(payload), 1000))
    ber = b"\x30\x80" + _PKCS7_DATA + b"\xa0\x80\x24\x80" + chunks + b"\x00\x00\x00\x00"
    assert zfo_content(ber) == payload
    der = b"\x30\x10" + _PKCS7_DATA + b"\xa0\x05\x04\x03abc"
    assert zfo_content(der) == b"abc"
    import pytest
    with pytest.raises(ValueError):
        zfo_content(b"\x30\x80" + _PKCS7_DATA + b"\xa0\x80\x24\x80\x04\x82\xff\xffzz")


def _ber_zfo(payload: bytes, chunk: int = 1000) -> bytes:
    from isds_core.client import _PKCS7_DATA
    chunks = b"".join(b"\x04\x82" + len(payload[i:i + chunk]).to_bytes(2, "big") + payload[i:i + chunk]
                      for i in range(0, len(payload), chunk))
    return b"\x30\x80\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02\xa0\x80\x30\x80" + _PKCS7_DATA \
        + b"\xa0\x80\x24\x80" + chunks + b"\x00\x00" + b"\x00\x00" + b"\x00\x00\x00\x00\x00\x00"


def test_zfo_every_truncation_is_valueerror():
    import pytest

    from isds_core.client import _PKCS7_DATA, zfo_content
    payload = b"<a>" + b"y" * 2100 + b"</a>"
    full = _ber_zfo(payload)
    assert zfo_content(full) == payload
    cut = full.index(_PKCS7_DATA) + len(_PKCS7_DATA)
    for n in range(cut, len(full) - 8):
        with pytest.raises(ValueError):
            zfo_content(full[:n])


def test_zfo_constructed_definite_nested_and_limits():
    import pytest

    from isds_core.client import _PKCS7_DATA, zfo_content
    inner = b"\x24\x0a" + b"\x04\x03abc" + b"\x04\x03def"
    der = b"\x30\x20" + _PKCS7_DATA + b"\xa0" + bytes([len(inner)]) + inner
    assert zfo_content(der) == b"abcdef"
    nested = b"\x24\x80" + b"\x24\x05\x04\x03abc" + b"\x04\x01d" + b"\x00\x00"
    assert zfo_content(b"\x30\x80" + _PKCS7_DATA + b"\xa0\x80" + nested + b"\x00\x00") == b"abcd"
    with pytest.raises(ValueError):
        zfo_content(b"\x30\x10" + _PKCS7_DATA + b"\xa0\x05\x04\x03abc", limit=2)
    with pytest.raises(ValueError):  # declared length longer than data
        zfo_content(b"\x30\x10" + _PKCS7_DATA + b"\xa0\x05\x04\x10abc")
    deep = b"\x24\x80" * 12 + b"\x04\x01a" + b"\x00\x00" * 12
    with pytest.raises(ValueError):
        zfo_content(b"\x30\x80" + _PKCS7_DATA + b"\xa0\x80" + deep + b"\x00\x00")


def _sent_zfo_xml(file_xml: str) -> bytes:
    ns = "http://isds.czechpoint.cz/v20"
    return (f'<q:MessageDownloadResponse xmlns:q="{ns}/SentMessage" xmlns:p="{ns}"><q:dmReturnedMessage>'
            f'<p:dmDm><p:dmID>1234567</p:dmID><p:dmAnnotation>Věc</p:dmAnnotation><p:dmFiles>{file_xml}'
            f'</p:dmFiles></p:dmDm></q:dmReturnedMessage></q:MessageDownloadResponse>').encode()


def test_sent_download_fetches_zfo_once_and_reads_xml_content(monkeypatch):
    from isds_core.client import IsdsClient
    c = IsdsClient("u", "p")
    calls = []
    xml = _sent_zfo_xml('<p:dmFile dmMimeType="text/xml" dmFileMetaType="main" dmFileDescr="a.xml">'
                        '<p:dmXMLContent><x>1</x></p:dmXMLContent></p:dmFile>'
                        '<p:dmFile dmMimeType="application/pdf" dmFileMetaType="enclosure" dmFileDescr="b.pdf">'
                        '<p:dmEncodedContent>JVBERg==</p:dmEncodedContent></p:dmFile>')
    zfo = _ber_zfo(xml)
    monkeypatch.setattr(IsdsClient, "signed_message", lambda self, i, sent=False: calls.append(i) or zfo)
    m = c.download_message("1234567", sent=True)
    assert len(calls) == 1 and m.zfo == zfo
    assert [a.content for a in m.attachments] == [b"<x>1</x>", b"%PDF"]
    c.close()


def test_attachment_without_content_is_an_error(monkeypatch):
    import pytest

    from isds_core.client import IsdsClient, IsdsStatusError
    c = IsdsClient("u", "p")
    zfo = _ber_zfo(_sent_zfo_xml('<p:dmFile dmMimeType="application/pdf" dmFileDescr="x.pdf"/>'))
    monkeypatch.setattr(IsdsClient, "signed_message", lambda self, i, sent=False: zfo)
    with pytest.raises(IsdsStatusError):
        c.download_message("1234567", sent=True)
    c.close()


DB_OK = "<p:dbStatus><p:dbStatusCode>{c}</p:dbStatusCode><p:dbStatusMessage>x</p:dbStatusMessage></p:dbStatus>"


def test_find_databox_over_100_is_truncated_not_error():
    def h(req):
        return httpx.Response(200, text=soap("<p:FindDataBoxResponse><p:dbResults><p:dbOwnerInfo><p:dbID>abc1234"
                                             "</p:dbID><p:firmName>Úřad</p:firmName></p:dbOwnerInfo></p:dbResults>"
                                             + DB_OK.format(c="0003") + "</p:FindDataBoxResponse>"))
    c = client(h)
    boxes = c.find_databox(name="úřad", box_type="OVM")
    assert [b.box_id for b in boxes] == ["abc1234"] and c.last_search_truncated


def test_find_databox_no_match_is_empty():
    c = client(lambda req: httpx.Response(200, text=soap("<p:FindDataBoxResponse>" + DB_OK.format(c="0002")
                                                          + "</p:FindDataBoxResponse>")))
    assert c.find_databox(box_id="abc1234") == [] and not c.last_search_truncated


def test_search_databoxes_parses_results():
    def h(req):
        assert req.url.path == "/DS/df" and "<v20:searchText>okresní soud</v20:searchText>" in req.content.decode()
        return httpx.Response(200, text=soap(
            "<p:ISDSSearch2Response><p:totalCount>1</p:totalCount><p:lastPage>true</p:lastPage><p:dbResults>"
            "<p:dbResult><p:dbID>5h6abkg</p:dbID><p:dbType>OVM</p:dbType><p:dbName>Okresní soud</p:dbName>"
            "<p:dbICO>00024988</p:dbICO><p:dbEffectiveOVM>1</p:dbEffectiveOVM><p:dbSendOptions>DZ</p:dbSendOptions>"
            "</p:dbResult></p:dbResults>" + DB_OK.format(c="0000") + "</p:ISDSSearch2Response>"))
    r = client(h).search_databoxes("okresní soud")
    assert r["total"] == 1 and r["last_page"] and r["results"][0] == {
        "box_id": "5h6abkg", "box_type": "OVM", "name": "Okresní soud", "ico": "00024988",
        "send_options": "DZ", "effective_ovm": True}


def test_credit_and_pdz_validate_box_id():
    c = client(lambda req: pytest.fail("no request expected"))
    for fn in (c.credit_info, c.pdz_info):
        with pytest.raises(ValueError):
            fn(None)
        with pytest.raises(ValueError):
            fn("<x/>")


def test_user_agent_carries_package_version():
    from isds_core.client import USER_AGENT
    assert "/0.2 " not in USER_AGENT and USER_AGENT.startswith("isds-mcp/")


def test_delivery_record_returns_sender():
    c = client(lambda req: httpx.Response(200, text=soap(
        "<p:GetDeliveryInfoResponse><p:dmDelivery><p:dmDm><p:dbIDSender>ABC1234</p:dbIDSender></p:dmDm>"
        "<p:dmEvents><p:dmEvent><p:dmEventTime>2026-12-01T10:00:00</p:dmEventTime><p:dmEventDescr>EV1"
        "</p:dmEventDescr></p:dmEvent></p:dmEvents></p:dmDelivery>" + OK + "</p:GetDeliveryInfoResponse>")))
    sender, events = c.delivery_record("1234567")
    assert sender == "abc1234" and events[0].description == "EV1"


def test_mobile_key_bad_code_marks_no_notification():
    from isds_core import mobile_key
    t = httpx.MockTransport(lambda req: httpx.Response(401))
    with pytest.raises(IsdsAuthError) as e:
        mobile_key.login("u", "bad", "test", transport=t)
    assert e.value.notification_sent is False
