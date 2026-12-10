"""The Snow API client."""

from __future__ import annotations

import base64
import hashlib
import json
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from os import PathLike
from typing import Any, Optional, Union

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from . import _spec
from ._version import __version__
from .errors import APIError, Code

DEFAULT_BASE_URL = "https://api.snowsign.io"

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_MAX_RESPONSE_BYTES = 16 << 20

PrivateKey = Union[ec.EllipticCurvePrivateKey, bytes, str]


def load_private_key(pem: Union[bytes, str]) -> ec.EllipticCurvePrivateKey:
    """Reads an API key's private half from PEM, as openssl writes it.

    The key must be an unencrypted ECDSA P-384 key.
    """
    if isinstance(pem, str):
        pem = pem.encode()
    try:
        key = serialization.load_pem_private_key(pem, password=None)
    except TypeError as e:
        raise ValueError("the private key is encrypted; decrypt it first") from e
    except ValueError as e:
        raise ValueError("no private key in the PEM") from e
    return _check_key(key)


def _check_key(key: Any) -> ec.EllipticCurvePrivateKey:
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP384R1):
        raise ValueError("the private key must be an ECDSA P-384 key")
    return key


def signing_string(
    vault_id: str, key_id: str, timestamp: str, nonce: str, method: str, target: str, body: bytes = b""
) -> str:
    """The text a request's signature covers: eight lines joined by a newline.

    timestamp is Unix time in milliseconds, target the path and query as
    sent, body the bytes sent.
    """
    return "\n".join(
        [_spec.SCHEME, vault_id, key_id, timestamp, nonce, method, target, hashlib.sha384(body).hexdigest()]
    )


def _paged(target: str, limit: Optional[int], cursor: Optional[str], **filters: Any) -> str:
    """target with a page's query and a list's filters (those not None)."""
    query = {k: str(v) for k, v in filters.items() if v is not None}
    if limit is not None:
        query["limit"] = str(limit)
    if cursor:
        query["cursor"] = cursor
    return target + "?" + urllib.parse.urlencode(query) if query else target


@dataclass(frozen=True)
class Pong:
    """The answer to Client.ping."""

    #: "pong"
    message: str
    #: The vault and key the request was signed for.
    vault_id: str
    key_id: str
    #: The key's role: "read" or "write".
    role: str
    #: Snow's time, in Unix milliseconds.
    time_millis: int

    @property
    def time(self) -> datetime:
        """Snow's time when it answered."""
        return datetime.fromtimestamp(self.time_millis / 1000, tz=timezone.utc)


@dataclass(frozen=True)
class Account:
    """One account of the vault."""

    #: The account's ID.
    id: str
    #: The account's name in Snow.
    label: str
    #: When the account was created, in Unix milliseconds.
    created_at_millis: int

    @property
    def created_at(self) -> datetime:
        """When the account was created."""
        return datetime.fromtimestamp(self.created_at_millis / 1000, tz=timezone.utc)


@dataclass(frozen=True)
class AccountsPage:
    """One page of the vault's accounts."""

    accounts: list[Account]
    #: The next page's cursor, None on the last page.
    next_cursor: Optional[str]


def _millis(at: int) -> datetime:
    return datetime.fromtimestamp(at / 1000, tz=timezone.utc)


@dataclass(frozen=True)
class Balance:
    """What an account holds of one asset on one network, added up over the account's addresses there."""

    #: The account's ID.
    account_id: str
    #: The network's name.
    network: str
    #: The asset's ticker.
    asset: str
    #: The token's contract, mint or denom. None for the network's coin.
    contract: Optional[str]
    #: The amount held, in whole units, as a decimal.
    amount: str
    #: When Snow read the balance, in Unix milliseconds.
    as_of_millis: int

    @property
    def as_of(self) -> datetime:
        """When Snow read the balance."""
        return _millis(self.as_of_millis)


@dataclass(frozen=True)
class UnreadBalance:
    """A network Snow couldn't read for an account. What the account holds there is not among the balances."""

    account_id: str
    network: str


@dataclass(frozen=True)
class Balances:
    """A list of balances: by account (oldest first), then network, then asset, without zero balances."""

    balances: list[Balance]
    #: The networks Snow couldn't read.
    unavailable: list[UnreadBalance]
    #: The next page's cursor, None on the last page.
    next_cursor: Optional[str]


DIRECTION_IN = "in"
DIRECTION_OUT = "out"


@dataclass(frozen=True)
class Transaction:
    """One transfer of an asset into or out of an account, as Snow recorded it from the network.

    A network transaction that moves two assets is two of them with the same hash.
    """

    #: The transfer's ID.
    id: str
    #: The account's ID.
    account_id: str
    #: The network's name.
    network: str
    #: The network transaction's hash.
    hash: str
    #: DIRECTION_IN or DIRECTION_OUT.
    direction: str
    #: The asset's ticker, as the token reports it.
    asset: str
    #: The token's contract or mint. None for the network's coin.
    contract: Optional[str]
    #: The amount, in whole units, as a decimal.
    amount: str
    #: The account's address.
    address: str
    #: The other side's address. None when the network names none.
    counterparty: Optional[str]
    #: The network transaction failed, and nothing moved.
    failed: bool
    #: Snow doesn't trust the transfer (a token it doesn't list or holds for spam, a zero amount, a look-alike sender).
    flagged: bool
    #: The network's time for the transaction, in Unix milliseconds.
    time_millis: int

    @property
    def time(self) -> datetime:
        """The network's time for the transaction."""
        return _millis(self.time_millis)


@dataclass(frozen=True)
class TransactionsPage:
    """One page of transactions."""

    transactions: list[Transaction]
    #: The next page's cursor, None on the last page.
    next_cursor: Optional[str]


class Client:
    """Calls the Snow API for one vault with one API key.

    vault_id and key_id are lowercase UUIDs, as the vault's Connections
    page shows them. private_key is the key's private half: PEM (bytes or
    str) or a cryptography private key. Use Client.from_key_file to read it
    from a file.

    A request Snow refuses raises APIError, which carries Snow's response
    code. A connection that fails raises urllib.error.URLError.
    """

    def __init__(
        self,
        vault_id: str,
        key_id: str,
        private_key: PrivateKey,
        *,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = 30.0,
        user_agent: Optional[str] = None,
    ) -> None:
        if not isinstance(vault_id, str) or not _UUID.match(vault_id):
            raise ValueError(f"vault ID {vault_id!r} is not a lowercase UUID")
        if not isinstance(key_id, str) or not _UUID.match(key_id):
            raise ValueError(f"key ID {key_id!r} is not a lowercase UUID")
        if isinstance(private_key, (bytes, str)):
            self._key = load_private_key(private_key)
        else:
            self._key = _check_key(private_key)
        u = urllib.parse.urlsplit(base_url)
        if u.scheme not in ("https", "http") or not u.netloc:
            raise ValueError(f"base URL {base_url!r} is not an http(s) origin")
        if u.path.strip("/") or u.query or u.fragment:
            raise ValueError(f"base URL {base_url!r} must not have a path or query")
        self.vault_id = vault_id
        self.key_id = key_id
        self._base = f"{u.scheme}://{u.netloc}"
        self._timeout = timeout
        own = f"snow-python/{__version__}"
        self._user_agent = f"{user_agent.strip()} {own}" if user_agent else own

    @classmethod
    def from_key_file(cls, vault_id: str, key_id: str, path: Union[str, "PathLike[str]"], **options: Any) -> "Client":
        """A client whose private key is read from a PEM file."""
        with open(path, "rb") as f:
            return cls(vault_id, key_id, f.read(), **options)

    def ping(self) -> Pong:
        """Checks that the key works: GET /v1/ping. Any role may call it."""
        d = self.call("GET", "/v1/ping")
        return Pong(
            message=d["message"], vault_id=d["vault_id"], key_id=d["key_id"], role=d["role"], time_millis=d["time"]
        )

    def accounts(self) -> list[Account]:
        """Lists the vault's accounts, oldest first, without the archived ones: GET /v1/accounts, every page.

        Any role may call it.
        """
        out: list[Account] = []
        cursor = None
        while True:
            page = self.accounts_page(cursor=cursor)
            out.extend(page.accounts)
            cursor = page.next_cursor
            if not cursor:
                return out

    def accounts_page(self, *, limit: Optional[int] = None, cursor: Optional[str] = None) -> AccountsPage:
        """Reads one page of the vault's accounts.

        limit is how many to ask for (None leaves it to Snow), cursor the
        next_cursor of the page before (None asks for the first page).
        """
        d = self.call("GET", _paged("/v1/accounts", limit, cursor))
        return AccountsPage(
            accounts=[Account(id=a["id"], label=a["label"], created_at_millis=a["created_at"]) for a in d["accounts"]],
            next_cursor=d.get("next_cursor") or None,
        )

    def balances(self, *, account_id: Optional[str] = None, network: Optional[str] = None, asset: Optional[str] = None) -> Balances:
        """Lists what the vault's accounts hold, or with account_id one account: every page.

        GET /v1/balances or GET /v1/accounts/{account_id}/balances. network
        and asset (a ticker) narrow it. Any role may call it.
        """
        balances: list[Balance] = []
        unavailable: list[UnreadBalance] = []
        cursor = None
        while True:
            page = self.balances_page(account_id=account_id, network=network, asset=asset, cursor=cursor)
            balances.extend(page.balances)
            unavailable.extend(u for u in page.unavailable if u not in unavailable)
            cursor = page.next_cursor
            if not cursor:
                return Balances(balances=balances, unavailable=unavailable, next_cursor=None)

    def balances_page(
        self,
        *,
        account_id: Optional[str] = None,
        network: Optional[str] = None,
        asset: Optional[str] = None,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
    ) -> Balances:
        """Reads one page of balances. A page can hold fewer than its limit, or none, and still have a next page."""
        target = "/v1/balances" if account_id is None else f"/v1/accounts/{urllib.parse.quote(account_id, safe='')}/balances"
        d = self.call("GET", _paged(target, limit, cursor, network=network, asset=asset))
        return Balances(
            balances=[
                Balance(account_id=b["account_id"], network=b["network"], asset=b["asset"], contract=b.get("contract"), amount=b["amount"],
                        as_of_millis=b["as_of"])
                for b in d["balances"]
            ],
            unavailable=[UnreadBalance(account_id=u["account_id"], network=u["network"]) for u in d.get("unavailable") or []],
            next_cursor=d.get("next_cursor") or None,
        )

    def transactions(self, **filters: Any) -> list[Transaction]:
        """Lists the transfers into and out of the vault's accounts, or with account_id one account's: every page.

        GET /v1/transactions or GET /v1/accounts/{account_id}/transactions.
        Takes the filters of transactions_page. Any role may call it.
        """
        out: list[Transaction] = []
        cursor = None
        while True:
            page = self.transactions_page(cursor=cursor, **filters)
            out.extend(page.transactions)
            cursor = page.next_cursor
            if not cursor:
                return out

    def transactions_page(
        self,
        *,
        account_id: Optional[str] = None,
        direction: Optional[str] = None,
        network: Optional[str] = None,
        asset: Optional[str] = None,
        from_time: Optional[datetime] = None,
        to_time: Optional[datetime] = None,
        after: Optional[str] = None,
        limit: Optional[int] = None,
        cursor: Optional[str] = None,
    ) -> TransactionsPage:
        """Reads one page of transactions, the latest recorded first.

        direction is DIRECTION_IN or DIRECTION_OUT. from_time and to_time
        bound the network's time: at or after, and before. after is a
        transaction's ID: only the transfers Snow recorded after it, the
        earliest first.
        """
        target = "/v1/transactions" if account_id is None else f"/v1/accounts/{urllib.parse.quote(account_id, safe='')}/transactions"
        millis = lambda at: None if at is None else round(at.timestamp() * 1000)  # noqa: E731
        d = self.call("GET", _paged(target, limit, cursor, direction=direction, network=network, asset=asset, after=after,
                                    **{"from": millis(from_time), "to": millis(to_time)}))
        return TransactionsPage(
            transactions=[
                Transaction(id=t["id"], account_id=t["account_id"], network=t["network"], hash=t["hash"], direction=t["direction"], asset=t["asset"],
                            contract=t.get("contract"), amount=t["amount"], address=t["address"], counterparty=t.get("counterparty"),
                            failed=t["failed"], flagged=t["flagged"], time_millis=t["time"])
                for t in d["transactions"]
            ],
            next_cursor=d.get("next_cursor") or None,
        )

    def call(self, method: str, target: str, body: Any = None) -> Any:
        """Sends a signed request and returns the response's data.

        It is what the endpoint methods use, and reaches an endpoint this
        version of the client has no method for. target is the path with
        its query, as sent: "/v1/ping". body, unless None, is sent as JSON.
        """
        if not target.startswith("/"):
            raise ValueError(f"target {target!r} must start with /")
        raw = b""
        headers = {"Accept": "application/json", "User-Agent": self._user_agent}
        if body is not None:
            raw = json.dumps(body, separators=(",", ":")).encode()
            if len(raw) > _spec.MAX_BODY_BYTES:
                raise ValueError(f"the request body is {len(raw)} bytes, over the limit of {_spec.MAX_BODY_BYTES}")
            headers["Content-Type"] = "application/json"
        headers.update(self._sign(method, target, raw))
        req = urllib.request.Request(self._base + target, data=raw if body is not None else None, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self._timeout) as res:
                status, answer, request_id = res.status, res.read(_MAX_RESPONSE_BYTES + 1), res.headers.get(_spec.HEADER_REQUEST_ID, "")
        except urllib.error.HTTPError as e:
            # A refusal comes with an HTTP error status and the same envelope.
            with e:
                status, answer, request_id = e.code, e.read(_MAX_RESPONSE_BYTES + 1), e.headers.get(_spec.HEADER_REQUEST_ID, "")
        try:
            if len(answer) > _MAX_RESPONSE_BYTES:
                raise ValueError("too large")
            env = json.loads(answer)
            if not isinstance(env, dict) or not isinstance(env.get("success"), bool):
                raise ValueError("not an envelope")
        except ValueError:
            raise APIError(Code.UNKNOWN, "the response is not a Snow API response", status, request_id) from None
        if not env["success"]:
            raise APIError(env.get("code", Code.UNKNOWN), env.get("error", ""), status, request_id)
        return env.get("data")

    def _sign(self, method: str, target: str, body: bytes) -> dict[str, str]:
        timestamp = str(time.time_ns() // 1_000_000)
        nonce = secrets.token_hex(16)
        text = signing_string(self.vault_id, self.key_id, timestamp, nonce, method, target, body)
        signature = self._key.sign(text.encode(), ec.ECDSA(hashes.SHA384()))
        return {
            _spec.HEADER_VAULT: self.vault_id,
            _spec.HEADER_KEY: self.key_id,
            _spec.HEADER_TIMESTAMP: timestamp,
            _spec.HEADER_NONCE: nonce,
            _spec.HEADER_SIGNATURE: base64.b64encode(signature).decode(),
        }
