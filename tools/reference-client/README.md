# The reference's client as a check

`check.mjs` starts this repository's example server (`examples/axum_server.rs`)
and drives it with the reference's own client: `AuthFetch` of `@bsv/sdk`,
pinned in `package.json` to the version of the reference this crate follows
(bsv-blockchain/ts-stack 57c5f13, `packages/sdk` 4.2.0). Its wallet is the
SDK's `ProtoWallet`, which signs, with `createAction` answered from
transactions the script writes: it needs no coins and broadcasts nothing.

```bash
cargo build --example axum_server
cd tools/reference-client
npm install
node check.mjs ../../target/debug/examples/axum_server
```

What it checks, each answer by its status and code:

- the BRC-103 handshake and a signed answer the client verifies (`GET /api/hello`);
- the 402 and its headers (`x-bsv-payment-version`, `-satoshis-required`, `-derivation-prefix`, `-transports`);
- a payment that is not Atomic BEEF: 400 `ERR_INVALID_PAYMENT`, its prefix kept;
- the same payment as Atomic BEEF: 200 and `x-bsv-payment-satoshis-paid`;
- the prefix presented twice: 409 `ERR_PAYMENT_REPLAYED`; a second transaction under it: 400 `ERR_INVALID_DERIVATION_PREFIX`;
- the client's own paid flow: the 402, its wallet's payment, the paid retry, 200.

Left out: anything that needs real coins. The payments spend transactions the
script writes and proves with a one-leaf proof whose root the example's header
service is given (`EXAMPLE_HEADER_ROOTS`); nothing is broadcast, and the
example's handler does not internalize the payment.
