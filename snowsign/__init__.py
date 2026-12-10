"""A client for the Snow API (https://docs.snowsign.io).

A client acts for one vault with one API key: an ECDSA P-384 key whose
public half was added to the vault and approved by its owner. Every request
is signed with the private key.

    import snowsign

    client = snowsign.Client.from_key_file(vault_id, key_id, "snow-api-key.pem")
    print(client.ping())
"""

from ._spec import API_VERSION, ROLE_READ, ROLE_WRITE, SCHEME
from ._version import __version__
from .client import (
    DEFAULT_BASE_URL,
    DIRECTION_IN,
    DIRECTION_OUT,
    Account,
    AccountsPage,
    Balance,
    Balances,
    Client,
    Pong,
    REQUEST_APPROVAL,
    REQUEST_SWAP,
    REQUEST_TRANSFER,
    Request,
    STATUS_COMPLETED,
    STATUS_EXECUTING,
    STATUS_FAILED,
    STATUS_PENDING,
    STATUS_QUEUED,
    STATUS_REJECTED,
    Swap,
    SwapOffer,
    SwapQuote,
    SwapUnavailable,
    Transaction,
    TransactionsPage,
    UnreadBalance,
    load_private_key,
    signing_string,
)
from .errors import APIError, Code

__all__ = [
    "API_VERSION",
    "APIError",
    "Account",
    "AccountsPage",
    "Balance",
    "Balances",
    "Client",
    "Code",
    "DEFAULT_BASE_URL",
    "DIRECTION_IN",
    "DIRECTION_OUT",
    "Pong",
    "REQUEST_APPROVAL",
    "REQUEST_SWAP",
    "REQUEST_TRANSFER",
    "ROLE_READ",
    "ROLE_WRITE",
    "Request",
    "SCHEME",
    "STATUS_COMPLETED",
    "STATUS_EXECUTING",
    "STATUS_FAILED",
    "STATUS_PENDING",
    "STATUS_QUEUED",
    "STATUS_REJECTED",
    "Swap",
    "SwapOffer",
    "SwapQuote",
    "SwapUnavailable",
    "Transaction",
    "TransactionsPage",
    "UnreadBalance",
    "__version__",
    "load_private_key",
    "signing_string",
]
