# Changelog

## v0.7.2

- `swap(order_expiry_secs=...)`: how long a swap by signed order stays open to be filled
- The version is set again: v0.7.0 and v0.7.1 shipped without one and do not install

## v0.7.0

- `quote_swap(to_address=...)`: a swap delivered to an address outside the vault, through NEAR Intents

## v0.6.2

- `SwapOffer.network_fee_usd`: a swap's network fee in US dollars, "0" for a swap the vault only signs messages for

## v0.6.0

The API as of Snow 25822fb.

- New limit quote_seconds: 300
- New limit slippage_max_bps: 500
- New limit slippage_min_bps: 10
- New endpoint POST /v1/swaps/quote
- New endpoint POST /v1/swaps
- New endpoint POST /v1/transfers
- New endpoint GET /v1/requests/{request_id}
- New response code 2010 key_member_gone
- New response code 3002 quote_not_found
- New response code 3003 quote_expired
- New response code 3004 quote_used
- New response code 3005 request_not_found
- New response code 4000 unprocessable
- New response code 4001 price_moved
- New response code 4002 policy_refused
- New response code 4003 vault_frozen
- New response code 4004 no_route
- New response code 9001 unavailable

## v0.5.0

The API as of Snow d7cb093.

- Network Arbitrum records tokens transfers, was tokens_in
- Network Base records tokens transfers, was tokens_in
- Network Polygon records tokens transfers, was tokens_in
- Network BSC records tokens transfers, was tokens_in
- Network Avalanche records all transfers, was tokens_in
- Network Mantle records all transfers, was tokens_in
- Network CronosChain records all transfers, was tokens_in
- Network Hyperliquid records tokens transfers, was tokens_in
- Network Sei records tokens transfers, was tokens_in
- Network Robinhood records tokens transfers, was tokens_in
- Network Monad records tokens transfers, was tokens_in
- Network THORChain records all transfers, was none
- Network MayaChain records all transfers, was none
- Network Cosmos records all transfers, was none
- Network Osmosis records all transfers, was none
- Network Dydx records all transfers, was none
- Network Noble records all transfers, was none
- Network Akash records all transfers, was none
- Network Terra records all transfers, was none
- Network TerraClassic records all transfers, was none
- Network Tron records all transfers, was none
- Network Ripple records all transfers, was none
- Network Sui records all transfers, was none
- Network Ton records all transfers, was none
- Network Polkadot records all transfers, was none
- Network Cardano records all transfers, was none
- Network Bittensor records all transfers, was none
- Network Near records all transfers, was none

## v0.4.0

The API as of Snow 1c2b990.

- New limit page_accounts: 50
- New endpoint GET /v1/balances
- New endpoint GET /v1/accounts/{account_id}/balances
- New endpoint GET /v1/transactions
- New endpoint GET /v1/accounts/{account_id}/transactions
- New response code 3000 account_not_found
- New response code 3001 transaction_not_found
- New network Ethereum
- New network Arbitrum
- New network Base
- New network Optimism
- New network Polygon
- New network BSC
- New network Avalanche
- New network Zksync
- New network Mantle
- New network CronosChain
- New network Hyperliquid
- New network Sei
- New network Robinhood
- New network Monad
- New network Bitcoin
- New network Litecoin
- New network Dogecoin
- New network Bitcoin-Cash
- New network Dash
- New network Zcash
- New network THORChain
- New network MayaChain
- New network Cosmos
- New network Osmosis
- New network Kujira
- New network Dydx
- New network Noble
- New network Akash
- New network Terra
- New network TerraClassic
- New network Solana
- New network Tron
- New network Ripple
- New network Sui
- New network Ton
- New network Polkadot
- New network Cardano
- New network Bittensor
- New network Near
- New network Pearl

## v0.3.0

The API as of Snow f3d89c4.

- New limit page_default: 100
- New limit page_max: 500
- GET /v1/accounts answers in pages

## v0.2.0

The API as of Snow 0713c7b.

- New endpoint GET /v1/accounts

## v0.1.1

Python 3.10 or later.

## v0.1.0

The first version: signed requests, `ping`, the response codes.
