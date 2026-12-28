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
