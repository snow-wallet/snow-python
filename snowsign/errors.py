"""Errors of the Snow API client."""

from __future__ import annotations

from typing import Union

from ._spec import Code


class APIError(Exception):
    """A response that was not a success.

    code is Snow's response code: a Code, or a plain int for a code newer
    than this client. message is Snow's error text, status the HTTP status,
    and request_id identifies the request to Snow's support.
    """

    def __init__(self, code: Union[Code, int], message: str, status: int, request_id: str = "") -> None:
        try:
            code = Code(code)
        except ValueError:
            pass
        self.code: Union[Code, int] = code
        self.message = message
        self.status = status
        self.request_id = request_id
        super().__init__(str(self))

    @property
    def name(self) -> str:
        """The code's name in the API reference, e.g. "auth_failed"."""
        if isinstance(self.code, Code):
            return self.code.name.lower()
        return f"code_{self.code}"

    def __str__(self) -> str:
        s = f"{self.name} ({int(self.code)}): {self.message}"
        if self.request_id:
            s += f" [request {self.request_id}]"
        return s


__all__ = ["APIError", "Code"]
