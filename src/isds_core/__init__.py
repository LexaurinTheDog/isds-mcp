"""isds_core - minimal, dependency-light client for the Czech ISDS (datové schránky) SOAP API."""

from .client import Environment, IsdsClient
from .errors import IsdsAuthError, IsdsError, IsdsHttpError, IsdsStatusError
from .models import Attachment, BoxInfo, DeliveryEvent, Message, MessageSummary, OutgoingMessage, UserInfo

__all__ = [
    "Attachment",
    "BoxInfo",
    "UserInfo",
    "DeliveryEvent",
    "Environment",
    "IsdsAuthError",
    "IsdsClient",
    "IsdsError",
    "IsdsHttpError",
    "IsdsStatusError",
    "Message",
    "MessageSummary",
    "OutgoingMessage",
]

__version__ = "0.4.1"
