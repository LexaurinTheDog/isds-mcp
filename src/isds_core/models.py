"""Plain dataclasses for ISDS objects (no pydantic dependency)."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

STATUS_TEXT = {
    1: "Podána",
    2: "Označena časovým razítkem",
    3: "Nedoručena (virus)",
    4: "Dodána",
    5: "Doručena fikcí",
    6: "Doručena přihlášením",
    7: "Přečtena",
    8: "Nedoručitelná (znepřístupněná schránka)",
    9: "Smazána",
    10: "V datovém trezoru",
}


def status_text(code: int | None) -> str | None:
    return STATUS_TEXT.get(code) if code is not None else None


class _Dict:
    def to_dict(self) -> dict:
        return {k: v for k, v in asdict(self).items() if v is not None}


@dataclass
class MessageSummary(_Dict):
    dm_id: str
    subject: str | None = None
    sender: str | None = None
    sender_box_id: str | None = None
    recipient: str | None = None
    recipient_box_id: str | None = None
    status: int | None = None
    status_text: str | None = None
    delivery_time: str | None = None
    acceptance_time: str | None = None
    sender_ref: str | None = None
    recipient_ref: str | None = None
    sender_file_mark: str | None = None
    recipient_file_mark: str | None = None
    to_hands: str | None = None
    personal_delivery: bool | None = None


@dataclass
class Attachment(_Dict):
    filename: str
    mime_type: str | None = None
    meta_type: str | None = None  # main | enclosure | signature | meta
    size: int | None = None
    content: bytes | None = field(default=None, repr=False)

    def to_dict(self) -> dict:
        d = super().to_dict()
        d.pop("content", None)
        return d


@dataclass
class Message(_Dict):
    summary: MessageSummary
    attachments: list[Attachment] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {**self.summary.to_dict(), "attachments": [a.to_dict() for a in self.attachments]}


@dataclass
class DeliveryEvent(_Dict):
    time: str | None
    description: str | None


@dataclass
class BoxInfo(_Dict):
    box_id: str | None
    name: str | None = None
    box_type: str | None = None
    ico: str | None = None
    address: str | None = None
    state: str | None = None
    effective_ovm: bool | None = None
    open_addressing: bool | None = None


@dataclass
class OutgoingMessage:
    recipient_box_id: str
    subject: str
    attachments: list[Attachment]
    sender_ref: str | None = None
    sender_file_mark: str | None = None
    recipient_ref: str | None = None
    recipient_file_mark: str | None = None
    to_hands: str | None = None
    personal_delivery: bool = False
    allow_subst_delivery: bool | None = None
    legal_title_law: str | None = None
    legal_title_year: str | None = None
    legal_title_sect: str | None = None
    legal_title_par: str | None = None
    legal_title_point: str | None = None
