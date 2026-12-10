# snow-python

The Python client for the [Snow API](https://docs.snowsign.io).

```sh
pip install git+https://github.com/snow-wallet/snow-python
```

Python 3.10 or later. The package is `snowsign`.

## Use

A client acts for one vault with one API key. Generate the key, add its public half in the vault's Connections, and have the owner approve it in Snow Signer ([API keys](https://docs.snowsign.io/keys/)).

```python
import snowsign

client = snowsign.Client.from_key_file(
    "0b7d1c9e-6f0a-4a53-9d0e-3c1f6a2b8e41",  # vault ID
    "5e2f8a34-1c7b-4d9e-8f60-2a9b7c4d1e03",  # key ID
    "snow-api-key.pem",
)
pong = client.ping()
print(pong.message, pong.role)
```

| Method | Endpoint |
|---|---|
| `client.ping()` | [`GET /v1/ping`](https://docs.snowsign.io/reference/ping/) |
| `client.accounts()` | [`GET /v1/accounts`](https://docs.snowsign.io/reference/accounts/), every page |
| `client.accounts_page(limit=, cursor=)` | [`GET /v1/accounts`](https://docs.snowsign.io/reference/accounts/), one page |
| `client.balances(account_id=, network=, asset=)` | [`GET /v1/balances`](https://docs.snowsign.io/reference/balances/), every page. With `account_id`, [one account's](https://docs.snowsign.io/reference/accounts/balances/) |
| `client.balances_page(..., limit=, cursor=)` | The same, one page |
| `client.transactions(account_id=, direction=, network=, asset=, from_time=, to_time=, after=)` | [`GET /v1/transactions`](https://docs.snowsign.io/reference/transactions/), every page. With `account_id`, [one account's](https://docs.snowsign.io/reference/accounts/transactions/) |
| `client.transactions_page(..., limit=, cursor=)` | The same, one page |
| `client.quote_swap(account_id, from_network=, to_network=, from_contract=, to_contract=, amount=, max=, to_account_id=)` | [`POST /v1/swaps/quote`](https://docs.snowsign.io/reference/swaps/quote/) |
| `client.swap(quote_id, slippage_bps=, provider=)` | [`POST /v1/swaps`](https://docs.snowsign.io/reference/swaps/). Needs the write role |
| `client.transfer(network=, amount=, source_account_id=, destination_account_id=, contract=, reference=)` | [`POST /v1/transfers`](https://docs.snowsign.io/reference/transfers/). Needs the write role |
| `client.request(request_id)` | [`GET /v1/requests/{request_id}`](https://docs.snowsign.io/reference/requests/) |

A list comes in [pages](https://docs.snowsign.io/pagination/). The plain method reads them all; the `_page` one returns one page and its `next_cursor`, `None` on the last.

Timestamps are Unix milliseconds (`created_at_millis`), with a `datetime` beside each (`created_at`).

`Client(vault_id, key_id, private_key)` takes the key as PEM or as a `cryptography` private key. Options: `base_url`, `timeout`, `user_agent`.

## Errors

A request Snow refuses raises `snowsign.APIError` with Snow's [response code](https://docs.snowsign.io/codes/), its message, the HTTP status and the request ID.

```python
try:
    client.ping()
except snowsign.APIError as e:
    if e.code is snowsign.Code.RATE_LIMITED:
        ...  # wait and retry
    print(e.message, e.request_id)
```

A connection that fails raises `urllib.error.URLError`.

## Endpoints without a method

`call` sends any signed request, for an endpoint newer than this version:

```python
data = client.call("GET", "/v1/ping")
```

## Versions

This package has its own [semantic versions](https://semver.org), apart from Snow's releases. A Snow release that changes the API brings a new version here: a patch for wording, a minor version for additions. See [CHANGELOG.md](CHANGELOG.md).

`spec.json` is the API's specification as Snow publishes it; `snowsign/_spec.py` is generated from it (`scripts/generate`). Run the tests with `scripts/test`.
