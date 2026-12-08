# Where the Axum gate's answers differ from the reference

The reference is the open-source payment middleware of bsv-blockchain/ts-stack
at 57c5f13055b555b83c1ef368fff3650abd21b6ef,
`packages/middleware/payment-express-middleware/src/index.ts`. For every
situation the reference answers, the gate (`axum_layer::require_payment`)
answers the same status and the same code. This page lists the answers the
reference has none for, and the members the gate adds to a body or a
response.

| Situation | The reference's | Ours | The reason |
|---|---|---|---|
| A payment whose output 0 pays another key than the server's BRC-29 key for the remittance | No check of its own: its wallet's `internalizeAction` refuses it, 400 `ERR_PAYMENT_FAILED` (`index.ts:348-351`) | 400 `ERR_INVALID_PAYMENT`, the prefix kept | The gate checks the script before any wallet sees the payment; the status is the reference's. |
| A payment whose scripts, structure or merkle roots fail | No check of its own: its wallet refuses it, 400 `ERR_PAYMENT_FAILED` | 400 `ERR_INVALID_PAYMENT`, the prefix kept | The gate verifies the BEEF itself before the handler; the status is the reference's. |
| A spend this host declines at a bound of its own (a script memory budget; a coinbase or time lock judged against a tip the host does not name) | None | 422 `ERR_PAYMENT_NOT_JUDGED` | No verdict on the payment, and not the payer's fault: a client must not read it as a refusal of the payment. |
| The header service cannot answer (a root, the mining tip) | None (the wallet does this work) | 503 `ERR_PAYMENT_UNAVAILABLE`, `retryable: true`, `Retry-After: 5`, the prefix kept | A fault of the server's own service; the same payment succeeds when it answers. |
| No header service configured | None | 500 `ERR_SERVER_MISCONFIGURED` | A server fault, answered before the payment is read. |
| A payment larger than the host's figure (the header or body transport) | No bound on the header (the HTTP server's); 413 `ERR_MALFORMED_PAYMENT` for a multipart part over 4 MiB (`index.ts:267-273`) | 413 `ERR_PAYMENT_SIZE`, with `budget` and `size` | The gate does not read the multipart transport; its own bound on the header and body is a decline, not a malformed payment. The reference's client reads a 413 as `ERR_PAYMENT_SIZE`. |
| A body cut off in flight (the body transport) | None (no body transport) | 400 `ERR_INVALID_PAYMENT` | The body transport is this crate's own. |
| A payment presented under a prefix already spent, past its window, or never recorded by the gate's store | Prefixes are checked by their HMAC alone; replay is keyed on the txid: 409 `ERR_PAYMENT_REPLAYED` (`index.ts:333-336`) | 409 `ERR_PAYMENT_REPLAYED` | The same status and code; the gate also refuses a second transaction under one prefix (BRC-105: each prefix pays once). |
| The wallet does not newly accept the payment, or refuses it | 409 `ERR_PAYMENT_REPLAYED` (`index.ts:306-309`), 400 `ERR_PAYMENT_FAILED` (`index.ts:348-351`) | Not the gate's: the gate does not call a wallet | The handler internalizes `VerifiedPayment::transaction`; a host answers these two with the reference's statuses and codes. |
| A price of zero | Passes with a payment record of 0 satoshis | Passes; no `VerifiedPayment` is inserted | No payment was taken. |

## Members the gate adds

- Every 503 the gate answers (`ERR_PAYMENT_UNAVAILABLE`) carries
  `"retryable": true` in its body and `Retry-After: 5` in its headers. Each
  is meant to be retried with the same request: a challenge that could not be
  made or recorded, a store that could not spend a prefix, a header service
  that could not answer. The prefix is not spent by any of them. The
  reference's 503 carries neither.
- The descriptions are the gate's own words where they say more (what to
  send, what was not judged). The statuses and codes are the comparison.

## What the gate never answers

A payment the client presented is never answered with a 402. A client pays
on a 402, and its wallet has sent the payment before the paid request; a
fresh challenge would ask it to pay again. The gate answers 402 only to a
request that carries no payment, as the reference does (`index.ts:442-445`).
