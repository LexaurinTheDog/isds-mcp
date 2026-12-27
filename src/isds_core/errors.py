"""Exceptions raised by isds_core. Messages are in Czech and English so agents can relay them."""


class IsdsError(Exception):
    """Base class for all ISDS errors."""


class IsdsHttpError(IsdsError):
    def __init__(self, status: int, operation: str):
        super().__init__(f"ISDS HTTP {status} for {operation}")
        self.status = status
        self.operation = operation


class IsdsAuthError(IsdsError):
    """Wrong credentials, locked account or expired password (ISDS rotates passwords every 90 days)."""


class IsdsStatusError(IsdsError):
    """ISDS returned a non-zero dmStatusCode / dbStatusCode."""

    def __init__(self, code: str, message: str | None, operation: str):
        super().__init__(f"ISDS chyba {code} ({operation}): {message or 'bez popisu'}")
        self.code = code
        self.isds_message = message
        self.operation = operation
