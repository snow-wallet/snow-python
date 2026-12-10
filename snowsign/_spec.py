"""Generated from spec.json by scripts/generate. Do not edit."""

from enum import IntEnum

#: The API version this client speaks.
API_VERSION = 'v1'
#: The request signature scheme, the signing string's first line.
SCHEME = 'SNOW1-ECDSA-P384-SHA384'

HEADER_VAULT = 'Snow-Vault-Id'
HEADER_KEY = 'Snow-Key-Id'
HEADER_TIMESTAMP = 'Snow-Timestamp'
HEADER_NONCE = 'Snow-Nonce'
HEADER_SIGNATURE = 'Snow-Signature'
HEADER_REQUEST_ID = 'Snow-Request-Id'
HEADER_SERVER_TIME = 'Snow-Server-Time'

#: The largest request body Snow takes.
MAX_BODY_BYTES = 1048576
#: How far a request's timestamp may be from Snow's time.
TIMESTAMP_WINDOW_SECONDS = 30

ROLE_READ = 'read'
ROLE_WRITE = 'write'


class Code(IntEnum):
    """The response codes."""

    #: A response that carried no Snow response code, such as an error
    #: page from a proxy in between.
    UNKNOWN = -1
    #: The request succeeded. (HTTP 200)
    OK = 0
    #: The request is not valid. (HTTP 400)
    INVALID_REQUEST = 1000
    #: No such endpoint. (HTTP 404)
    NOT_FOUND = 1001
    #: This endpoint does not take this method. (HTTP 405)
    METHOD_NOT_ALLOWED = 1002
    #: Too many requests. (HTTP 429)
    RATE_LIMITED = 1003
    #: The request body is too large. (HTTP 413)
    BODY_TOO_LARGE = 1004
    #: An authentication header is missing or malformed. (HTTP 401)
    AUTH_HEADERS = 2000
    #: The key, vault or signature is wrong. (HTTP 401)
    AUTH_FAILED = 2001
    #: The timestamp is too far from Snow's time. (HTTP 401)
    TIMESTAMP_OUT_OF_WINDOW = 2002
    #: This nonce was already used. (HTTP 401)
    NONCE_REUSED = 2003
    #: This API key is revoked. (HTTP 401)
    KEY_REVOKED = 2004
    #: This address is not on the key's allowlist. (HTTP 403)
    IP_NOT_ALLOWED = 2005
    #: API access is off for this vault. (HTTP 403)
    API_ACCESS_OFF = 2006
    #: This key's role does not allow this. (HTTP 403)
    ROLE_NOT_ALLOWED = 2007
    #: This vault is not available. (HTTP 403)
    VAULT_UNAVAILABLE = 2008
    #: This API key is waiting for the owner's approval. (HTTP 401)
    KEY_PENDING = 2009
    #: The member who added this key can no longer sign in the vault. (HTTP 403)
    KEY_MEMBER_GONE = 2010
    #: No such account. (HTTP 404)
    ACCOUNT_NOT_FOUND = 3000
    #: No such transaction. (HTTP 404)
    TRANSACTION_NOT_FOUND = 3001
    #: No such quote. (HTTP 404)
    QUOTE_NOT_FOUND = 3002
    #: This quote expired. (HTTP 409)
    QUOTE_EXPIRED = 3003
    #: This quote was already used. (HTTP 409)
    QUOTE_USED = 3004
    #: No such request. (HTTP 404)
    REQUEST_NOT_FOUND = 3005
    #: The request can't be done. (HTTP 422)
    UNPROCESSABLE = 4000
    #: The price moved past the slippage. (HTTP 409)
    PRICE_MOVED = 4001
    #: The vault's policy refused this. (HTTP 403)
    POLICY_REFUSED = 4002
    #: The vault is frozen. (HTTP 403)
    VAULT_FROZEN = 4003
    #: No provider offers this swap. (HTTP 422)
    NO_ROUTE = 4004
    #: Something went wrong. Try again. (HTTP 500)
    INTERNAL = 9000
    #: A service Snow depends on failed. Try again. (HTTP 503)
    UNAVAILABLE = 9001
